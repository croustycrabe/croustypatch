//! Two-factor authentication for local accounts: enrolment, the second login step, self-service disable and the
//! admin reset. The maths lives in `totp`; the secret is sealed with the master key (AES-256-GCM) and recovery
//! codes are stored as keyed hashes, so the database never holds anything usable in clear.
//!
//! Failures (wrong code at login, at enable, at disable) count against the account's `failed_logins`, so the
//! normal lockout also bounds brute-forcing a 6-digit code.
use crate::audit::{self, Event};
use crate::auth::{client_ip, is_https, issue_session, json_strings, session_response, AuthUser};
use crate::crypto::verify_password;
use crate::error::{ApiError, ApiResult};
use crate::schema::{roles, users};
use crate::state::AppState;
use crate::totp;
use actix_web::{web, HttpRequest, HttpResponse};
use chrono::{DateTime, Duration, Utc};
use croustypatch_common::crypto::{ct_eq, hmac_sha256_hex};
use croustypatch_common::jwt::{self, Claims};
use diesel::prelude::*;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

const ISSUER: &str = "CroustyPatch";
/// How long the "password was right, now give the code" challenge stays valid.
const CHALLENGE_SECS: i64 = 300;
const MAX_FAILED: i32 = 5;
const LOCK_MINUTES: i64 = 15;
pub const CHALLENGE_ISS: &str = "mfa";

/// Is this (local) user obliged to enrol in 2FA and not yet done? SSO accounts are exempt: their IdP handles MFA.
pub fn enroll_required(c: &mut PgConnection, state: &AppState, user_id: Uuid) -> ApiResult<bool> {
    let (source, enabled): (String, bool) = users::table.find(user_id).select((users::auth_source, users::totp_enabled)).first(c)?;
    if source != "local" || enabled {
        return Ok(false);
    }
    let sec = crate::api::admin::load_setting(c, state, "security")?;
    Ok(sec.get("require_2fa").and_then(|v| v.as_bool()).unwrap_or(false))
}

/// Short-lived signed challenge returned instead of a session when the password was right.
pub fn challenge_token(state: &AppState, user_id: Uuid) -> ApiResult<String> {
    let now = Utc::now().timestamp();
    let claims = Claims { sub: user_id.to_string(), iss: CHALLENGE_ISS.into(), iat: now, exp: now + CHALLENGE_SECS, jti: Uuid::new_v4().to_string(), scope: None };
    jwt::sign_hs256(&state.session_secret, &claims).map_err(ApiError::internal)
}

fn recovery_key(state: &AppState) -> zeroize::Zeroizing<Vec<u8>> {
    state.master.derive("totp-recovery")
}

fn recovery_hash(state: &AppState, code: &str) -> String {
    hmac_sha256_hex(&recovery_key(state), totp::normalize_recovery(code).as_bytes())
}

struct Row {
    username: String,
    password_hash: Option<String>,
    source: String,
    disabled: bool,
    failed: i32,
    locked: Option<DateTime<Utc>>,
    secret: Option<String>,
    enabled: bool,
    recovery: Value,
    last_step: Option<i64>,
}

fn load(c: &mut PgConnection, id: Uuid) -> ApiResult<Row> {
    type R = (String, Option<String>, String, bool, i32, Option<DateTime<Utc>>, Option<String>, bool, Value, Option<i64>);
    let r: R = users::table
        .find(id)
        .select((users::username, users::password_hash, users::auth_source, users::disabled, users::failed_logins, users::locked_until, users::totp_secret, users::totp_enabled, users::totp_recovery, users::totp_last_step))
        .first(c)
        .map_err(|_| ApiError::NotFound("user"))?;
    Ok(Row { username: r.0, password_hash: r.1, source: r.2, disabled: r.3, failed: r.4, locked: r.5, secret: r.6, enabled: r.7, recovery: r.8, last_step: r.9 })
}

/// Count a failed attempt (lockout after `MAX_FAILED`) and audit it. Always followed by an error return, so it is
/// called outside any transaction.
fn record_failure(c: &mut PgConnection, id: Uuid, row: &Row, action: &str, reason: &str, ip: &str) -> ApiResult<()> {
    let now = Utc::now();
    let fails = row.failed + 1;
    let lock = (fails >= MAX_FAILED).then(|| now + Duration::minutes(LOCK_MINUTES));
    diesel::update(users::table.find(id)).set((users::failed_logins.eq(if lock.is_some() { 0 } else { fails }), users::locked_until.eq(lock))).execute(c)?;
    audit::record(c, Event::new(&row.username, action).target("user", &id.to_string()).details(json!({ "reason": reason, "locked": lock.is_some() })).ip(ip))?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Factor {
    Totp,
    Recovery,
}

/// Check a TOTP code (or, when `allow_recovery`, a recovery code). A TOTP step is accepted once; a recovery code is
/// removed when used. `Ok(None)` means "wrong code"; the caller records the failure.
fn check_code(c: &mut PgConnection, state: &AppState, id: Uuid, row: &Row, code: &str, allow_recovery: bool) -> ApiResult<Option<Factor>> {
    let Some(sealed) = row.secret.as_deref() else { return Ok(None) };
    let secret = state.master.decrypt(sealed).map_err(ApiError::internal)?;
    if let Some(step) = totp::verify(&secret, code, Utc::now().timestamp(), row.last_step) {
        // Compare-and-set: two concurrent requests with the same code cannot both pass.
        let n = diesel::update(users::table.find(id).filter(users::totp_last_step.is_null().or(users::totp_last_step.lt(step))))
            .set(users::totp_last_step.eq(Some(step)))
            .execute(c)?;
        return Ok((n == 1).then_some(Factor::Totp));
    }
    if allow_recovery && totp::looks_like_recovery(code) {
        let h = recovery_hash(state, code);
        let used = c.transaction::<bool, ApiError, _>(|c| {
            let list: Value = users::table.find(id).select(users::totp_recovery).for_update().first(c)?;
            let mut hashes = json_strings(&list);
            let Some(pos) = hashes.iter().position(|x| ct_eq(x.as_bytes(), h.as_bytes())) else { return Ok(false) };
            hashes.remove(pos);
            diesel::update(users::table.find(id)).set(users::totp_recovery.eq(json!(hashes))).execute(c)?;
            Ok(true)
        })?;
        return Ok(used.then_some(Factor::Recovery));
    }
    Ok(None)
}

fn locked(row: &Row) -> bool {
    row.locked.is_some_and(|l| l > Utc::now())
}

// ------------------------------------------------------------------- login, step 2

#[derive(Deserialize)]
pub struct VerifyBody {
    mfa_token: String,
    code: String,
}

/// POST /auth/login/2fa — the second step: the challenge from `login` plus a TOTP or recovery code gives the session.
pub async fn verify_login(req: HttpRequest, state: web::Data<AppState>, body: web::Json<VerifyBody>) -> ApiResult<HttpResponse> {
    let ip = client_ip(&req, &state.cfg);
    let secure = is_https(&req, &state);
    let b = body.into_inner();
    let claims = jwt::verify_claims_hs256(&state.session_secret, &b.mfa_token, Utc::now().timestamp(), 5).map_err(|_| ApiError::Unauthorized)?;
    if claims.iss != CHALLENGE_ISS {
        return Err(ApiError::Unauthorized);
    }
    let id: Uuid = claims.sub.parse().map_err(|_| ApiError::Unauthorized)?;
    let st = state.clone();
    let out = state
        .db(move |c| {
            let row = load(c, id).map_err(|_| ApiError::Unauthorized)?;
            if row.disabled || row.source != "local" || !row.enabled {
                return Err(ApiError::Unauthorized);
            }
            if locked(&row) {
                return Err(ApiError::TooManyRequests);
            }
            let Some(factor) = check_code(c, &st, id, &row, &b.code, true)? else {
                record_failure(c, id, &row, "auth.2fa_failed", "bad_code", &ip)?;
                return Err(ApiError::Unauthorized);
            };
            let now = Utc::now();
            diesel::update(users::table.find(id)).set((users::failed_logins.eq(0), users::locked_until.eq(None::<DateTime<Utc>>), users::last_login_at.eq(now))).execute(c)?;
            let method = if factor == Factor::Recovery { "recovery_code" } else { "totp" };
            audit::record(c, Event::new(&row.username, "auth.login").target("user", &id.to_string()).details(json!({ "second_factor": method })).ip(&ip))?;
            if factor == Factor::Recovery {
                let left = json_strings(&users::table.find(id).select(users::totp_recovery).first::<Value>(c)?).len();
                audit::record(c, Event::new(&row.username, "auth.2fa_recovery_used").target("user", &id.to_string()).details(json!({ "remaining": left })).ip(&ip))?;
            }
            session_response_data(c, &st, id)
        })
        .await?;
    let (token, body) = issue_session(&state, out.0, out.1)?;
    Ok(HttpResponse::Ok().cookie(crate::auth::session_cookie(token, secure, crate::auth::SESSION_HOURS * 3600)).json(body))
}

fn session_response_data(c: &mut PgConnection, state: &AppState, id: Uuid) -> ApiResult<(Uuid, Value)> {
    type L = (String, String, bool, String, Value);
    let (username, lang, must_change, role, perms): L = users::table
        .inner_join(roles::table)
        .filter(users::id.eq(id))
        .select((users::username, users::language, users::must_change_password, roles::name, roles::permissions))
        .first(c)?;
    let enroll = enroll_required(c, state, id)?;
    Ok((id, session_response(id, &username, &role, &perms, &lang, must_change, enroll)))
}

// ------------------------------------------------------------------- enrolment

#[derive(Deserialize)]
pub struct SetupBody {
    password: String,
}

/// POST /auth/2fa/setup — new secret (not active until confirmed). Needs the account password, so a stolen session
/// alone cannot bind an attacker's authenticator to the account.
pub async fn setup(state: web::Data<AppState>, user: AuthUser, body: web::Json<SetupBody>) -> ApiResult<HttpResponse> {
    let pw = body.into_inner().password;
    let st = state.clone();
    let (secret_b32, uri) = state
        .db(move |c| {
            let row = load(c, user.id)?;
            if row.source != "local" {
                return Err(ApiError::bad("2FA applies to local accounts only; single sign-on accounts use their identity provider's MFA"));
            }
            if locked(&row) {
                return Err(ApiError::TooManyRequests);
            }
            if row.enabled {
                return Err(ApiError::Conflict("two-factor authentication is already enabled".into()));
            }
            if !row.password_hash.as_deref().is_some_and(|h| verify_password(&pw, h)) {
                record_failure(c, user.id, &row, "auth.2fa_failed", "bad_password_setup", &user.ip)?;
                return Err(ApiError::forbidden("current password is incorrect"));
            }
            let secret = totp::generate_secret();
            let sealed = st.master.encrypt(&secret);
            diesel::update(users::table.find(user.id))
                .set((users::totp_secret.eq(Some(sealed)), users::totp_enabled.eq(false), users::totp_recovery.eq(json!([])), users::totp_last_step.eq(None::<i64>)))
                .execute(c)?;
            audit::record(c, Event::new(&user.username, "auth.2fa_setup_started").target("user", &user.id.to_string()).ip(&user.ip))?;
            let b32 = totp::base32_encode(&secret);
            let uri = totp::otpauth_uri(ISSUER, &user.username, &b32);
            Ok((b32, uri))
        })
        .await?;
    Ok(HttpResponse::Ok().json(json!({ "secret": secret_b32, "uri": uri, "issuer": ISSUER, "digits": totp::DIGITS, "period": totp::STEP_SECS })))
}

#[derive(Deserialize)]
pub struct CodeBody {
    code: String,
}

/// POST /auth/2fa/enable — confirm the enrolment with a first code; returns the recovery codes, once.
pub async fn enable(state: web::Data<AppState>, user: AuthUser, body: web::Json<CodeBody>) -> ApiResult<HttpResponse> {
    let code = body.into_inner().code;
    let st = state.clone();
    let codes: Vec<String> = state
        .db(move |c| {
            let row = load(c, user.id)?;
            if row.enabled {
                return Err(ApiError::Conflict("two-factor authentication is already enabled".into()));
            }
            if row.secret.is_none() {
                return Err(ApiError::bad("start the enrolment first"));
            }
            if locked(&row) {
                return Err(ApiError::TooManyRequests);
            }
            if check_code(c, &st, user.id, &row, &code, false)?.is_none() {
                record_failure(c, user.id, &row, "auth.2fa_failed", "bad_code_enable", &user.ip)?;
                return Err(ApiError::forbidden("invalid code"));
            }
            let codes: Vec<String> = (0..totp::RECOVERY_CODES).map(|_| totp::new_recovery_code()).collect();
            let hashes: Vec<String> = codes.iter().map(|x| recovery_hash(&st, x)).collect();
            diesel::update(users::table.find(user.id)).set((users::totp_enabled.eq(true), users::totp_recovery.eq(json!(hashes)), users::failed_logins.eq(0))).execute(c)?;
            audit::record(c, Event::new(&user.username, "auth.2fa_enabled").target("user", &user.id.to_string()).ip(&user.ip))?;
            Ok(codes)
        })
        .await?;
    Ok(HttpResponse::Ok().json(json!({ "recovery_codes": codes })))
}

#[derive(Deserialize)]
pub struct DisableBody {
    password: String,
    code: String,
}

/// POST /auth/2fa/disable — needs the password and a current code (or a recovery code).
pub async fn disable(state: web::Data<AppState>, user: AuthUser, body: web::Json<DisableBody>) -> ApiResult<HttpResponse> {
    let b = body.into_inner();
    let st = state.clone();
    state
        .db(move |c| {
            let row = load(c, user.id)?;
            if !row.enabled {
                return Err(ApiError::bad("two-factor authentication is not enabled"));
            }
            if locked(&row) {
                return Err(ApiError::TooManyRequests);
            }
            if !row.password_hash.as_deref().is_some_and(|h| verify_password(&b.password, h)) {
                record_failure(c, user.id, &row, "auth.2fa_failed", "bad_password_disable", &user.ip)?;
                return Err(ApiError::forbidden("current password is incorrect"));
            }
            if check_code(c, &st, user.id, &row, &b.code, true)?.is_none() {
                record_failure(c, user.id, &row, "auth.2fa_failed", "bad_code_disable", &user.ip)?;
                return Err(ApiError::forbidden("invalid code"));
            }
            clear(c, user.id)?;
            audit::record(c, Event::new(&user.username, "auth.2fa_disabled").target("user", &user.id.to_string()).details(json!({ "by": "self" })).ip(&user.ip))
        })
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

fn clear(c: &mut PgConnection, id: Uuid) -> ApiResult<()> {
    diesel::update(users::table.find(id))
        .set((users::totp_secret.eq(None::<String>), users::totp_enabled.eq(false), users::totp_recovery.eq(json!([])), users::totp_last_step.eq(None::<i64>)))
        .execute(c)?;
    Ok(())
}

/// GET /auth/2fa
pub async fn status(state: web::Data<AppState>, user: AuthUser) -> ApiResult<HttpResponse> {
    let st = state.clone();
    let v = state
        .db(move |c| {
            let row = load(c, user.id)?;
            let sec = crate::api::admin::load_setting(c, &st, "security")?;
            Ok(json!({
                "available": row.source == "local",
                "enabled": row.enabled,
                "pending": !row.enabled && row.secret.is_some(),
                "recovery_remaining": json_strings(&row.recovery).len(),
                "required": sec.get("require_2fa").and_then(|v| v.as_bool()).unwrap_or(false) && row.source == "local",
            }))
        })
        .await?;
    Ok(HttpResponse::Ok().json(v))
}

/// DELETE /users/{id}/2fa — an administrator resets (disables) a user's 2FA, e.g. after a lost phone.
pub async fn admin_reset(state: web::Data<AppState>, user: AuthUser, path: web::Path<Uuid>) -> ApiResult<HttpResponse> {
    user.require("users:write")?;
    let id = path.into_inner();
    state
        .db(move |c| {
            let row = load(c, id)?;
            clear(c, id)?;
            audit::record(c, Event::new(&user.username, "user.2fa_reset").target("user", &id.to_string()).details(json!({ "username": row.username, "was_enabled": row.enabled })).ip(&user.ip))
        })
        .await?;
    Ok(HttpResponse::NoContent().finish())
}
