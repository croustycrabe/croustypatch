//! Integration: two-factor authentication (TOTP) through the real HTTP API on a real database.
mod support;

use actix_web::cookie::Cookie;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::StatusCode;
use actix_web::test::{self, TestRequest};
use croustypatch_server::crypto::MasterKey;
use croustypatch_server::schema::users;
use croustypatch_server::totp;
use diesel::prelude::*;
use serde_json::{json, Value};

use support::http::*;

const PW: &str = "alice-new-password-1";

/// The code an authenticator would show `offset` steps from now.
fn code(secret_b32: &str, offset: i64) -> String {
    let raw = totp::base32_decode(secret_b32).unwrap();
    totp::code_for_step(&raw, totp::step_at(chrono::Utc::now().timestamp()) + offset)
}

async fn json_of<S>(app: &S, req: TestRequest) -> (StatusCode, Value, Vec<Cookie<'static>>)
where
    S: Service<actix_http::Request, Response = ServiceResponse, Error = actix_web::Error>,
{
    let resp = test::call_service(app, req.to_request()).await;
    let status = resp.status();
    let cookies: Vec<Cookie<'static>> = resp.response().cookies().map(|c| c.into_owned()).collect();
    let body = test::read_body(resp).await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null), cookies)
}

/// Create a local user with a changed password; returns its id.
async fn make_user<S>(app: &S, admin: &Cookie<'static>, name: &str, role: &str) -> String
where
    S: Service<actix_http::Request, Response = ServiceResponse, Error = actix_web::Error>,
{
    let (_, roles) = call(app, TestRequest::get().uri("/api/v1/roles").cookie(admin.clone())).await;
    let role_id = roles.as_array().unwrap().iter().find(|r| r["name"] == role).unwrap()["id"].clone();
    let (st, u) = call(app, TestRequest::post().uri("/api/v1/users").cookie(admin.clone()).set_json(json!({"username": name, "password": "temporary-pass-12", "role_id": role_id}))).await;
    assert_eq!(st, StatusCode::CREATED);
    let c = session(&login(app, name, "temporary-pass-12").await);
    let (st, _) = call(app, TestRequest::post().uri("/api/v1/auth/password").cookie(c).set_json(json!({"current_password": "temporary-pass-12", "new_password": PW}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    u["id"].as_str().unwrap().to_string()
}

/// Enrol `cookie`'s user; returns (secret, recovery codes). The confirming code is from the previous step so the
/// following logins can use the current and the next one.
async fn enrol<S>(app: &S, cookie: &Cookie<'static>) -> (String, Vec<String>)
where
    S: Service<actix_http::Request, Response = ServiceResponse, Error = actix_web::Error>,
{
    let (st, setup) = call(app, TestRequest::post().uri("/api/v1/auth/2fa/setup").cookie(cookie.clone()).set_json(json!({"password": PW}))).await;
    assert_eq!(st, StatusCode::OK, "{setup}");
    let secret = setup["secret"].as_str().unwrap().to_string();
    let (st, done) = call(app, TestRequest::post().uri("/api/v1/auth/2fa/enable").cookie(cookie.clone()).set_json(json!({"code": code(&secret, -1)}))).await;
    assert_eq!(st, StatusCode::OK, "{done}");
    let codes: Vec<String> = done["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    (secret, codes)
}

#[actix_web::test]
async fn enrol_login_replay_recovery_and_admin_reset() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let admin = admin(&app).await;
    let alice_id = make_user(&app, &admin, "alice", "operator").await;
    let alice = session(&login(&app, "alice", PW).await);

    // status before enrolment
    let (_, s) = call(&app, TestRequest::get().uri("/api/v1/auth/2fa").cookie(alice.clone())).await;
    assert_eq!((s["available"].clone(), s["enabled"].clone()), (json!(true), json!(false)));

    // setup needs the password
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/setup").cookie(alice.clone()).set_json(json!({"password": "not-the-password"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, setup) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/setup").cookie(alice.clone()).set_json(json!({"password": PW}))).await;
    assert_eq!(st, StatusCode::OK);
    let secret = setup["secret"].as_str().unwrap().to_string();
    assert!(setup["uri"].as_str().unwrap().starts_with("otpauth://totp/CroustyPatch:alice?secret="));

    // the secret is stored sealed: no plaintext (neither base32 nor raw bytes), and it opens with the master key
    let sealed: Option<String> = users::table.find(uuid::Uuid::parse_str(&alice_id).unwrap()).select(users::totp_secret).first(&mut db.conn()).unwrap();
    let sealed = sealed.expect("secret stored");
    assert!(!sealed.contains(&secret));
    let raw = totp::base32_decode(&secret).unwrap();
    assert_eq!(MasterKey::from_bytes([42; 32]).decrypt(&sealed).unwrap().to_vec(), raw);

    // still not active: login is a plain session
    let r = login(&app, "alice", PW).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.response().cookies().any(|c| c.name() == croustypatch_server::auth::COOKIE));

    // a wrong confirmation code is refused; the right one enables and returns 10 recovery codes
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/enable").cookie(alice.clone()).set_json(json!({"code": "000000"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, done) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/enable").cookie(alice.clone()).set_json(json!({"code": code(&secret, -1)}))).await;
    assert_eq!(st, StatusCode::OK, "{done}");
    let recovery: Vec<String> = done["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    assert_eq!(recovery.len(), 10);
    // recovery codes are stored as hashes only
    let stored: Value = users::table.find(uuid::Uuid::parse_str(&alice_id).unwrap()).select(users::totp_recovery).first(&mut db.conn()).unwrap();
    assert_eq!(stored.as_array().unwrap().len(), 10);
    assert!(recovery.iter().all(|c| !stored.to_string().contains(&totp::normalize_recovery(c))));
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/enable").cookie(alice.clone()).set_json(json!({"code": code(&secret, 0)}))).await;
    assert_eq!(st, StatusCode::CONFLICT, "already enabled");

    // the password alone no longer gives a session, only a signed challenge
    let (st, ch, cookies) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login").set_json(json!({"username": "alice", "password": PW}))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ch["mfa_required"], json!(true));
    assert!(cookies.iter().all(|c| c.name() != croustypatch_server::auth::COOKIE), "no session before the second factor");
    assert!(ch.get("permissions").is_none());
    let token = ch["mfa_token"].as_str().unwrap().to_string();
    // the challenge is not a session
    let (st, _) = call(&app, TestRequest::get().uri("/api/v1/auth/me").insert_header(("authorization", format!("Bearer {token}")))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(&app, TestRequest::get().uri("/api/v1/auth/me").cookie(Cookie::new(croustypatch_server::auth::COOKIE, token.clone()))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let verify = |token: String, code: String| {
        let app = &app;
        async move { json_of(app, TestRequest::post().uri("/api/v1/auth/login/2fa").set_json(json!({"mfa_token": token, "code": code}))).await }
    };
    // wrong code; a garbage token; the code used to enrol (replay protection)
    assert_eq!(verify(token.clone(), "000000".into()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(verify("garbage".into(), code(&secret, 0)).await.0, StatusCode::UNAUTHORIZED);
    // a valid code from the current step works once...
    let good = code(&secret, 0);
    let (st, me, cookies) = verify(token.clone(), good.clone()).await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["username"], json!("alice"));
    let sess = cookies.into_iter().find(|c| c.name() == croustypatch_server::auth::COOKIE).expect("session cookie");
    let (st, _) = call(&app, TestRequest::get().uri("/api/v1/hosts").cookie(sess)).await;
    assert_eq!(st, StatusCode::OK);
    // ...and not twice (replay), nor does an older step inside the window
    assert_eq!(verify(token.clone(), good).await.0, StatusCode::UNAUTHORIZED, "replayed code");
    assert_eq!(verify(token.clone(), code(&secret, -1)).await.0, StatusCode::UNAUTHORIZED, "older step than the last used");

    // a recovery code works once, case and dash insensitive
    let rc = recovery[0].to_uppercase().replace('-', " ");
    let (st, _, cookies) = verify(token.clone(), rc.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert!(cookies.iter().any(|c| c.name() == croustypatch_server::auth::COOKIE));
    assert_eq!(verify(token.clone(), rc).await.0, StatusCode::UNAUTHORIZED, "recovery codes are single-use");
    let (_, s) = call(&app, TestRequest::get().uri("/api/v1/auth/2fa").cookie(alice.clone())).await;
    assert_eq!(s["recovery_remaining"], json!(9));

    // failures and successes are in the audit log
    let (_, entries) = call(&app, TestRequest::get().uri("/api/v1/audit?action=auth.2fa").cookie(admin.clone())).await;
    let actions: Vec<&str> = entries.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for a in ["auth.2fa_enabled", "auth.2fa_failed", "auth.2fa_recovery_used"] {
        assert!(actions.contains(&a), "missing {a} in {actions:?}");
    }

    // the user list shows the status; an operator cannot reset it, the admin can (audited)
    let (_, list) = call(&app, TestRequest::get().uri("/api/v1/users").cookie(admin.clone())).await;
    assert_eq!(list.as_array().unwrap().iter().find(|u| u["username"] == "alice").unwrap()["two_factor"], json!(true));
    assert_eq!(list.as_array().unwrap().iter().find(|u| u["username"] == "admin").unwrap()["two_factor"], json!(false));
    let (st, _) = call(&app, TestRequest::delete().uri(&format!("/api/v1/users/{alice_id}/2fa")).cookie(alice.clone())).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, TestRequest::delete().uri(&format!("/api/v1/users/{}/2fa", uuid::Uuid::new_v4())).cookie(admin.clone())).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&app, TestRequest::delete().uri(&format!("/api/v1/users/{alice_id}/2fa")).cookie(admin.clone())).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, entries) = call(&app, TestRequest::get().uri("/api/v1/audit?action=user.2fa_reset").cookie(admin.clone())).await;
    assert_eq!(entries.as_array().unwrap().len(), 1);
    let (st, plain, _) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login").set_json(json!({"username": "alice", "password": PW}))).await;
    assert_eq!((st, plain.get("mfa_required").is_none()), (StatusCode::OK, true), "reset: password alone works again");
    let sealed: Option<String> = users::table.find(uuid::Uuid::parse_str(&alice_id).unwrap()).select(users::totp_secret).first(&mut db.conn()).unwrap();
    assert!(sealed.is_none(), "the secret is wiped");
}

#[actix_web::test]
async fn self_disable_needs_password_and_code_and_wrong_codes_lock_the_account() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let admin = admin(&app).await;
    make_user(&app, &admin, "bob", "operator").await;
    let bob = session(&login(&app, "bob", PW).await);
    let (secret, _) = enrol(&app, &bob).await;

    // wrong password, then wrong code: refused and still enabled
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/disable").cookie(bob.clone()).set_json(json!({"password": "nope-nope-nope", "code": code(&secret, 0)}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/disable").cookie(bob.clone()).set_json(json!({"password": PW, "code": "123456"}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (_, s) = call(&app, TestRequest::get().uri("/api/v1/auth/2fa").cookie(bob.clone())).await;
    assert_eq!(s["enabled"], json!(true));

    // the lockout counts second-factor failures: 3 more wrong codes at login (5 in all) lock the account
    let (_, ch, _) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login").set_json(json!({"username": "bob", "password": PW}))).await;
    let token = ch["mfa_token"].as_str().unwrap().to_string();
    for _ in 0..3 {
        let (st, _, _) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login/2fa").set_json(json!({"mfa_token": token, "code": "111111"}))).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let (st, _, _) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login/2fa").set_json(json!({"mfa_token": token, "code": code(&secret, 0)}))).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "locked: even the right code is refused");
    let (st, _, _) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login").set_json(json!({"username": "bob", "password": PW}))).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // the lockout lapses (simulated): the password alone still only yields a challenge, and the correct disable works
    diesel::update(users::table.filter(users::username.eq("bob"))).set((users::locked_until.eq(None::<chrono::DateTime<chrono::Utc>>), users::failed_logins.eq(0))).execute(&mut db.conn()).unwrap();
    let (st, ch, _) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login").set_json(json!({"username": "bob", "password": PW}))).await;
    assert_eq!((st, ch["mfa_required"].clone()), (StatusCode::OK, json!(true)));
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/auth/2fa/disable").cookie(bob.clone()).set_json(json!({"password": PW, "code": code(&secret, 1)}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, s) = call(&app, TestRequest::get().uri("/api/v1/auth/2fa").cookie(bob.clone())).await;
    assert_eq!(s["enabled"], json!(false));
    let (_, entries) = call(&app, TestRequest::get().uri("/api/v1/audit?action=auth.2fa_disabled").cookie(admin)).await;
    assert_eq!(entries.as_array().unwrap().len(), 1);
}

#[actix_web::test]
async fn require_2fa_forces_enrolment_but_not_for_api_tokens() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let admin = admin(&app).await;
    make_user(&app, &admin, "carol", "operator").await;
    let carol = session(&login(&app, "carol", PW).await);

    // a personal API token made before the policy
    let (st, tok) = call(&app, TestRequest::post().uri("/api/v1/auth/tokens").cookie(carol.clone()).set_json(json!({"name": "script", "days": 30}))).await;
    assert_eq!(st, StatusCode::CREATED);
    let bearer = format!("Bearer {}", tok["token"].as_str().unwrap());

    // off by default; invalid values are refused; operators cannot change it
    let (_, s) = call(&app, TestRequest::get().uri("/api/v1/settings").cookie(admin.clone())).await;
    assert_eq!(s["security"]["require_2fa"], json!(false));
    let (st, _) = call(&app, TestRequest::put().uri("/api/v1/settings/security").cookie(admin.clone()).set_json(json!({"require_2fa": "yes"}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(&app, TestRequest::put().uri("/api/v1/settings/security").cookie(carol.clone()).set_json(json!({"require_2fa": true}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(&app, TestRequest::put().uri("/api/v1/settings/security").cookie(admin.clone()).set_json(json!({"require_2fa": true}))).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // carol signs in: the response says enrolment is required and everything else is closed until she enrols
    let (st, me, cookies) = json_of(&app, TestRequest::post().uri("/api/v1/auth/login").set_json(json!({"username": "carol", "password": PW}))).await;
    assert_eq!((st, me["mfa_enroll_required"].clone()), (StatusCode::OK, json!(true)));
    let c = cookies.into_iter().find(|c| c.name() == croustypatch_server::auth::COOKIE).unwrap();
    let (st, body) = call(&app, TestRequest::get().uri("/api/v1/hosts").cookie(c.clone())).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    let (st, me) = call(&app, TestRequest::get().uri("/api/v1/auth/me").cookie(c.clone())).await;
    assert_eq!((st, me["mfa_enroll_required"].clone()), (StatusCode::OK, json!(true)));
    // the API token keeps working
    let (st, _) = call(&app, TestRequest::get().uri("/api/v1/hosts").insert_header(("authorization", bearer.clone()))).await;
    assert_eq!(st, StatusCode::OK, "API tokens are not held back by require_2fa");

    // enrolment is allowed, and then the session is complete
    enrol(&app, &c).await;
    let (st, _) = call(&app, TestRequest::get().uri("/api/v1/hosts").cookie(c.clone())).await;
    assert_eq!(st, StatusCode::OK);
    let (_, me) = call(&app, TestRequest::get().uri("/api/v1/auth/me").cookie(c)).await;
    assert_eq!((me["mfa_enroll_required"].clone(), me["two_factor"].clone()), (json!(false), json!(true)));

    // SSO accounts are exempt: an "oidc" account never has to enrol
    {
        let mut conn = db.conn();
        diesel::update(users::table.filter(users::username.eq("admin"))).set(users::auth_source.eq("oidc")).execute(&mut conn).unwrap();
    }
    let (st, _) = call(&app, TestRequest::get().uri("/api/v1/hosts").cookie(admin)).await;
    assert_eq!(st, StatusCode::OK, "a non-local account is not forced to enrol");
}
