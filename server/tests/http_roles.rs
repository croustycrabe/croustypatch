//! Integration: the permission catalogue behind the Roles page, and role deletion rules.
mod support;

use actix_web::http::StatusCode;
use actix_web::test::TestRequest;
use croustypatch_server::auth::{self, PERMISSION_CATALOGUE};
use serde_json::json;
use support::http::*;

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Every literal permission checked in the server sources must be offered by the catalogue.
#[test]
fn catalogue_covers_every_permission_the_server_checks() {
    let mut files = vec![];
    rust_files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    let re = regex::Regex::new(r#"(?:require|can)\("([a-z_]+):([a-z_]+)"\)"#).unwrap();
    let mut missing = vec![];
    let mut seen = 0;
    for f in files {
        let src = std::fs::read_to_string(&f).unwrap();
        for c in re.captures_iter(&src) {
            seen += 1;
            if !PERMISSION_CATALOGUE.iter().any(|(r, a)| *r == &c[1] && a.contains(&&c[2])) {
                missing.push(format!("{}:{} ({})", &c[1], &c[2], f.display()));
            }
        }
    }
    assert!(seen > 20, "the scan found only {seen} checks: did the source layout change?");
    assert!(missing.is_empty(), "add to auth::PERMISSION_CATALOGUE: {missing:?}");
    // the built-in roles only grant what exists
    for auth::BuiltinRole(name, _, perms) in auth::BUILTIN_ROLES {
        for p in *perms {
            let hits = PERMISSION_CATALOGUE.iter().any(|(r, a)| a.iter().any(|x| auth::pattern_allows(p, &format!("{r}:{x}"))));
            assert!(hits, "{name}: {p} matches nothing in the catalogue");
        }
    }
}

#[actix_web::test]
async fn permissions_endpoint_and_role_delete_refused_while_assigned() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let cookie = admin(&app).await;

    let (st, body) = call(&app, TestRequest::get().uri("/api/v1/roles/permissions").cookie(cookie.clone())).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let res = body["resources"].as_array().unwrap();
    assert_eq!(res.len(), PERMISSION_CATALOGUE.len());
    assert!(res.iter().any(|r| r["resource"] == "hosts" && r["actions"].as_array().unwrap().contains(&json!("write"))));

    let (st, role) = call(&app, TestRequest::post().uri("/api/v1/roles").cookie(cookie.clone()).set_json(json!({"name": "viewer-x", "permissions": ["hosts:read"]}))).await;
    assert_eq!(st, StatusCode::CREATED, "{role}");
    let rid = role["id"].as_str().unwrap().to_string();
    let (st, u) = call(&app, TestRequest::post().uri("/api/v1/users").cookie(cookie.clone()).set_json(json!({"username": "bob", "password": "a-long-password-12", "role_id": rid}))).await;
    assert_eq!(st, StatusCode::CREATED, "{u}");

    let (st, body) = call(&app, TestRequest::delete().uri(&format!("/api/v1/roles/{rid}")).cookie(cookie.clone())).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["message"].as_str().unwrap().contains("assigned to 1 user"), "{body}");

    let uid = u["id"].as_str().unwrap();
    let roles = call(&app, TestRequest::get().uri("/api/v1/roles").cookie(cookie.clone())).await.1;
    let op = roles.as_array().unwrap().iter().find(|r| r["name"] == "operator").unwrap()["id"].clone();
    let (st, _) = call(&app, TestRequest::patch().uri(&format!("/api/v1/users/{uid}")).cookie(cookie.clone()).set_json(json!({"role_id": op}))).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(&app, TestRequest::delete().uri(&format!("/api/v1/roles/{rid}")).cookie(cookie.clone())).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
}
