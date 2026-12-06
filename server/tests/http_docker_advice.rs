//! Integration (0.11): the Docker advisor. Findings and `update_kind` over HTTP (with and without the agent's facts),
//! the AI review (off = 409, a mock provider that must never receive an environment value, stored apart from the
//! inventory), the group scope (an invisible host is a 404) and the pin task.
mod support;

use actix_web::cookie::Cookie;
use actix_web::test::TestRequest;
use croustypatch_server::schema::{audit_log, docker_ai_review, host_group_members, host_groups, host_packages, hosts, tasks};
use diesel::prelude::*;
use serde_json::{json, Value};
use support::http::{admin, app, call, login, session};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

type Ck = Cookie<'static>;

fn add_host(c: &mut PgConnection, name: &str, group: Option<Uuid>) -> Uuid {
    let id: Uuid = diesel::insert_into(hosts::table)
        .values((hosts::hostname.eq(name), hosts::public_key_pem.eq("pem"), hosts::status.eq("online"), hosts::package_manager.eq("apt"), hosts::modules.eq(json!({"docker": true})), hosts::facts.eq(json!({"capabilities": croustypatch_common::protocol::capability::ALL}))))
        .returning(hosts::id)
        .get_result(c)
        .unwrap();
    if let Some(g) = group {
        diesel::insert_into(host_group_members::table).values((host_group_members::host_id.eq(id), host_group_members::group_id.eq(g))).execute(c).unwrap();
    }
    id
}

fn add_container(c: &mut PgConnection, host: Uuid, name: &str, meta: Value) {
    diesel::insert_into(host_packages::table)
        .values((host_packages::host_id.eq(host), host_packages::name.eq(format!("docker:{name}")), host_packages::source.eq("docker"), host_packages::version.eq(format!("{} @sha256:aaa", meta["image"].as_str().unwrap())), host_packages::meta.eq(meta)))
        .execute(c)
        .unwrap();
}

/// What a 0.11 agent reports for a postgres that has everything wrong with it.
fn pg_meta() -> Value {
    json!({
        "image": "postgres:17-alpine",
        "latest": { "tag": "18-alpine", "major": true, "same_major": "17.6-alpine" },
        "facts": {
            "restart": "no", "privileged": false, "network_mode": "bridge", "user": "", "healthcheck": false, "cap_add": [], "read_only_rootfs": false, "docker_sock": false,
            "mounts": [{ "type": "bind", "dest": "/etc/ssl/pg", "rw": false, "source_kind": "path", "source": "/srv/very-secret-host-path/certs" }],
            "ports": [{ "host_ip": "0.0.0.0", "host": 5432, "container": 5432, "proto": "tcp" }],
            "env_names": ["POSTGRES_PASSWORD", "POSTGRES_DB"], "memory_limit": false, "cpu_limit": false, "image_tag": "17-alpine", "pinned_digest": false
        },
        // an agent that misbehaves and sends values: none of it may reach the model
        "env": { "POSTGRES_PASSWORD": "hunter2-super-secret-value" }
    })
}

async fn fake_llm(content: &'static str) -> (String, tokio::sync::mpsc::UnboundedReceiver<Value>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", l.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![];
                let mut tmp = [0u8; 8192];
                loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_lowercase();
                        let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                        if buf.len() >= p + 4 + len {
                            let _ = tx.send(serde_json::from_slice(&buf[p + 4..p + 4 + len]).unwrap_or(Value::Null));
                            break;
                        }
                    }
                }
                let body = json!({ "choices": [{ "message": { "role": "assistant", "content": content } }] }).to_string();
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
            });
        }
    });
    (url, rx)
}

async fn set_ai<S>(app: &S, ck: &Ck, url: &str, id: &str)
where
    S: actix_web::dev::Service<actix_http::Request, Response = actix_web::dev::ServiceResponse, Error = actix_web::Error>,
{
    let body = json!({ "profiles": [{ "id": id, "name": id, "tier": "complex", "base_url": url, "model": "advisor-model", "api_key": "", "enabled": true }], "use": { "docker_advice": id } });
    let (st, b) = call(app, TestRequest::put().uri("/api/v1/settings/ai").cookie(ck.clone()).set_json(body)).await;
    assert!(st.is_success(), "{st} {b}");
}

fn ids(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap().to_string()).collect()
}

#[actix_web::test]
async fn findings_counts_and_update_kind_over_http_with_and_without_facts() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let ck = admin(&app).await;
    let host = {
        let mut c = db.conn();
        let h = add_host(&mut c, "docker-01", None);
        add_container(&mut c, h, "db", pg_meta());
        // an agent from before 0.11: no facts; floating tag; a pin the agent found
        add_container(&mut c, h, "old", json!({ "image": "nginx:latest", "pin": { "tag": "1.27.3", "same_digest": true }, "latest": { "tag": "1.28", "major": false } }));
        add_container(&mut c, h, "plain", json!({ "image": "ghcr.io/x/app:v1.0.0", "latest": { "tag": "v2.0.0", "major": true } }));
        h
    };

    let (st, r) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/db/advice")).cookie(ck.clone())).await;
    assert_eq!(st, 200, "{r}");
    let got = ids(&r["findings"]);
    for want in ["storage.none", "restart.none", "health.none", "user.root", "ports.public_db", "digest.unpinned", "limits.none", "env.inline_secrets"] {
        assert!(got.contains(&want.to_string()), "{want} missing from {got:?}");
    }
    assert!(!got.contains(&"tag.floating".to_string()));
    assert_eq!(r["update_kind"], json!("migration"), "postgres 17 to 18 is the console");
    assert_eq!(r["ai"]["available"], json!(false));
    assert_eq!(r["ai_review"], Value::Null);
    assert!(!r.to_string().contains("hunter2-super-secret-value"), "no value in any answer");

    // the old agent: only what the image shows, and the pin offered as the fix
    let (_, r) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/old/advice")).cookie(ck.clone())).await;
    assert_eq!(ids(&r["findings"]), vec!["tag.floating"], "{r}");
    assert_eq!(r["findings"][0]["fix"], json!({ "kind": "pin_tag", "tag": "1.27.3" }));
    assert_eq!(r["update_kind"], json!("version"));
    // the `docker:` prefix is accepted, an unknown container is a 404, a bad name a 400
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/docker:old/advice")).cookie(ck.clone())).await;
    assert_eq!(st, 200);
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/nope/advice")).cookie(ck.clone())).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/a%20b/advice")).cookie(ck.clone())).await;
    assert_eq!(st, 400);
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{}/db/advice", Uuid::new_v4())).cookie(ck.clone())).await;
    assert_eq!(st, 404);

    // the list carries the same summary
    let (_, d) = call(&app, TestRequest::get().uri("/api/v1/docker").cookie(ck.clone())).await;
    let row = |n: &str| d["containers"].as_array().unwrap().iter().find(|c| c["name"] == json!(n)).unwrap().clone();
    let (db_row, old, plain) = (row("db"), row("old"), row("plain"));
    assert_eq!(db_row["update_kind"], json!("migration"));
    assert_eq!(db_row["advice_count"]["high"], json!(2), "storage.none and ports.public_db: {db_row}");
    assert_eq!(db_row["facts"]["restart"], json!("no"));
    assert_eq!(db_row["pin"], Value::Null);
    assert_eq!((old["update_kind"].clone(), old["facts"].clone(), old["pin"].clone()), (json!("version"), Value::Null, json!({ "tag": "1.27.3", "same_digest": true })));
    assert_eq!(old["advice_count"], json!({ "high": 0, "medium": 1, "low": 0, "info": 0 }));
    assert_eq!(plain["update_kind"], json!("version"), "a major of an ordinary app is a version change");
    assert_eq!(plain["advice_count"], json!({ "high": 0, "medium": 0, "low": 0, "info": 0 }), "no facts, a version tag: nothing to say");
}

#[actix_web::test]
async fn the_ai_review_is_off_by_default_sends_facts_only_and_survives_the_inventory() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let ck = admin(&app).await;
    let host = {
        let mut c = db.conn();
        let h = add_host(&mut c, "docker-01", None);
        add_container(&mut c, h, "db", pg_meta());
        h
    };
    let uri = format!("/api/v1/docker/{host}/db/advice/ai");
    let (st, r) = call(&app, TestRequest::post().uri(&uri).cookie(ck.clone())).await;
    assert_eq!(st, 409, "no AI profile: {r}");

    let (url, mut rx) = fake_llm("{\"summary\": \"Mount the data on a named volume.\", \"suggestions\": [{\"title\": \"Data volume\", \"detail\": \"Keep pgdata.\", \"yaml\": \"volumes:\\n  - pgdata:/var/lib/postgresql/data\"}]}").await;
    set_ai(&app, &ck, &url, "adv").await;
    let (_, g) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/db/advice")).cookie(ck.clone())).await;
    assert_eq!(g["ai"]["available"], json!(true));

    let (st, r) = call(&app, TestRequest::post().uri(&uri).cookie(ck.clone())).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["model"], json!("advisor-model"));
    assert_eq!(r["text"], json!("Mount the data on a named volume."));
    assert_eq!(r["suggestions"][0], json!({ "title": "Data volume", "detail": "Keep pgdata.", "yaml": "volumes:\n  - pgdata:/var/lib/postgresql/data" }));
    assert!(r["at"].is_string());

    // what the provider received: facts, env NAMES, mount destinations; no value, no host path, no host name
    let sent = rx.recv().await.unwrap();
    let all = sent.to_string();
    assert!(!all.contains("hunter2-super-secret-value"), "an environment value reached the model: {all}");
    assert!(!all.contains("very-secret-host-path"), "a host path reached the model");
    assert!(!all.contains("docker-01"), "the host name reached the model");
    assert!(all.contains("POSTGRES_PASSWORD") && all.contains("/etc/ssl/pg") && all.contains("postgres:17-alpine") && all.contains("storage.none"), "{all}");
    assert_eq!(sent["model"], json!("advisor-model"));

    // cached, and kept when the agent's next inventory rewrites host_packages
    {
        let mut c = db.conn();
        diesel::delete(host_packages::table.filter(host_packages::host_id.eq(host))).execute(&mut c).unwrap();
        add_container(&mut c, host, "db", pg_meta());
    }
    let (_, g) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/db/advice")).cookie(ck.clone())).await;
    assert_eq!(g["ai_review"]["text"], json!("Mount the data on a named volume."), "{g}");
    assert_eq!(g["ai_review"]["suggestions"].as_array().unwrap().len(), 1);
    // asking again replaces it (one row)
    let (st, _) = call(&app, TestRequest::post().uri(&uri).cookie(ck.clone())).await;
    assert_eq!(st, 200);
    let n: i64 = docker_ai_review::table.count().get_result(&mut db.conn()).unwrap();
    assert_eq!(n, 1);

    // audited, with what was sent described (never the values)
    let details: Vec<Value> = audit_log::table.filter(audit_log::action.eq("docker.advice_ai_requested")).select(audit_log::details).load(&mut db.conn()).unwrap();
    assert_eq!(details.len(), 2);
    assert!(!details[0].to_string().contains("hunter2"));

    // deleting the host removes the review
    diesel::delete(hosts::table.find(host)).execute(&mut db.conn()).unwrap();
    let n: i64 = docker_ai_review::table.count().get_result(&mut db.conn()).unwrap();
    assert_eq!(n, 0, "ON DELETE CASCADE");
}

#[actix_web::test]
async fn a_bad_ai_answer_falls_back_to_plain_text_or_a_409() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let ck = admin(&app).await;
    let host = {
        let mut c = db.conn();
        let h = add_host(&mut c, "docker-01", None);
        add_container(&mut c, h, "db", pg_meta());
        h
    };
    let uri = format!("/api/v1/docker/{host}/db/advice/ai");
    let (url, _rx) = fake_llm("Use a named volume.\u{7} Do it now.").await;
    set_ai(&app, &ck, &url, "adv").await;
    let (st, r) = call(&app, TestRequest::post().uri(&uri).cookie(ck.clone())).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!((r["text"].clone(), r["suggestions"].clone()), (json!("Use a named volume.  Do it now."), json!([])), "plain text is kept, control characters removed");

    let (url, _rx) = fake_llm("   ").await;
    set_ai(&app, &ck, &url, "adv").await;
    let (st, r) = call(&app, TestRequest::post().uri(&uri).cookie(ck.clone())).await;
    assert_eq!(st, 409, "an empty answer is not a review: {r}");
    // the previous review is still there
    let (_, g) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{host}/db/advice")).cookie(ck.clone())).await;
    assert_eq!(g["ai_review"]["text"], json!("Use a named volume.  Do it now."));

    // a provider that is down
    set_ai(&app, &ck, "http://127.0.0.1:9/v1", "adv").await;
    let (st, _) = call(&app, TestRequest::post().uri(&uri).cookie(ck.clone())).await;
    assert_eq!(st, 409);
}

#[actix_web::test]
async fn the_advice_endpoints_follow_the_group_scope() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let root = admin(&app).await;
    let (g1, g2): (Uuid, Uuid) = {
        let mut c = db.conn();
        let mk = |c: &mut PgConnection, n: &str| diesel::insert_into(host_groups::table).values(host_groups::name.eq(n)).returning(host_groups::id).get_result::<Uuid>(c).unwrap();
        (mk(&mut c, "G1"), mk(&mut c, "G2"))
    };
    let (h1, h2) = {
        let mut c = db.conn();
        let (h1, h2) = (add_host(&mut c, "one", Some(g1)), add_host(&mut c, "two", Some(g2)));
        add_container(&mut c, h1, "db", pg_meta());
        add_container(&mut c, h2, "db", pg_meta());
        (h1, h2)
    };
    let (url, _rx) = fake_llm("{\"summary\": \"ok\"}").await;
    set_ai(&app, &root, &url, "adv").await;

    let perms = ["hosts:*", "tasks:*", "groups:read", "dashboard:*"];
    let mut users: Vec<(String, Ck)> = vec![];
    for (name, access) in [("rw", "write"), ("ro", "read")] {
        let (st, r) = call(&app, TestRequest::post().uri("/api/v1/roles").cookie(root.clone()).set_json(json!({"name": format!("scoped-{name}"), "permissions": perms, "all_groups": false, "group_access": [{"group_id": g1, "access": access}]}))).await;
        assert_eq!(st, 201, "{r}");
        let (st, u) = call(&app, TestRequest::post().uri("/api/v1/users").cookie(root.clone()).set_json(json!({"username": name, "password": "temporary-pass-12", "role_id": r["id"]}))).await;
        assert_eq!(st, 201, "{u}");
        let first = session(&login(&app, name, "temporary-pass-12").await);
        call(&app, TestRequest::post().uri("/api/v1/auth/password").cookie(first).set_json(json!({"current_password": "temporary-pass-12", "new_password": "a-new-password-123"}))).await;
        users.push((name.to_string(), session(&login(&app, name, "a-new-password-123").await)));
    }
    let rw = &users[0].1;
    let ro = &users[1].1;

    // outside the scope: the host does not exist
    for ck in [rw, ro] {
        let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{h2}/db/advice")).cookie(ck.clone())).await;
        assert_eq!(st, 404, "read");
        let (st, _) = call(&app, TestRequest::post().uri(&format!("/api/v1/docker/{h2}/db/advice/ai")).cookie(ck.clone())).await;
        assert_eq!(st, 404, "AI");
    }
    // inside: both read; only the writer asks the AI; a read-only grant gets 403
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{h1}/db/advice")).cookie(ro.clone())).await;
    assert_eq!(st, 200);
    let (st, _) = call(&app, TestRequest::post().uri(&format!("/api/v1/docker/{h1}/db/advice/ai")).cookie(ro.clone())).await;
    assert_eq!(st, 403);
    let (st, _) = call(&app, TestRequest::post().uri(&format!("/api/v1/docker/{h1}/db/advice/ai")).cookie(rw.clone())).await;
    assert_eq!(st, 200);
    // the cached review of an invisible host is not reachable either
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/docker/{h2}/db/advice")).cookie(rw.clone())).await;
    assert_eq!(st, 404);
    // and the pin task: a host outside the scope is a 404, a read-only grant a 403
    let pin = |h: Uuid| json!({"host_ids": [h], "scope": "docker", "packages": ["docker:db"], "pin": true});
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/tasks").cookie(rw.clone()).set_json(pin(h2))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/tasks").cookie(ro.clone()).set_json(pin(h1))).await;
    assert_eq!(st, 403);
}

#[actix_web::test]
async fn pin_tasks_use_the_retag_path_and_are_refused_without_a_pin() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let ck = admin(&app).await;
    let host = {
        let mut c = db.conn();
        let h = add_host(&mut c, "docker-01", None);
        add_container(&mut c, h, "web", json!({ "image": "nginx:latest", "pin": { "tag": "1.27.3", "same_digest": true } }));
        add_container(&mut c, h, "bare", json!({ "image": "ghcr.io/x/y", "pin": { "tag": "v2.1.0", "same_digest": true } }));
        add_container(&mut c, h, "nopin", json!({ "image": "nginx:latest", "latest": { "tag": "1.28", "major": false } }));
        add_container(&mut c, h, "evil", json!({ "image": "nginx:latest", "pin": { "tag": "1;rm -rf", "same_digest": true } }));
        h
    };
    let post = |pk: &[&str], extra: Value| {
        let mut b = json!({"host_ids": [host], "scope": "docker", "packages": pk, "pin": true});
        for (k, v) in extra.as_object().unwrap() {
            b[k] = v.clone();
        }
        TestRequest::post().uri("/api/v1/tasks").cookie(ck.clone()).set_json(b)
    };
    let last_task = |db: &support::TestDb| -> (String, Value, String) {
        tasks::table.filter(tasks::host_id.eq(host)).order(tasks::created_at.desc()).select((tasks::kind, tasks::exec, tasks::message)).first::<(String, Option<Value>, String)>(&mut db.conn()).map(|(k, e, m)| (k, e.unwrap(), m)).unwrap()
    };

    // no pin / an unusable pin: 409, nothing created
    for c in ["docker:nopin", "docker:evil"] {
        let (st, r) = call(&app, post(&[c], json!({}))).await;
        assert_eq!(st, 409, "{c}: {r}");
    }
    let n: i64 = tasks::table.count().get_result(&mut db.conn()).unwrap();
    assert_eq!(n, 0);
    // pin together with to_latest is a different request
    let (st, _) = call(&app, post(&["docker:web"], json!({"to_latest": true}))).await;
    assert_eq!(st, 400);
    // a host-wide request cannot sneak an image in: the tag comes from the inventory
    let (st, r) = call(&app, post(&["docker:web"], json!({"retag": {"docker:web": "evil/x:1"}, "image": "evil/x:1"}))).await;
    assert_eq!(st, 202, "{r}");
    let (kind, exec, msg) = last_task(&db);
    assert_eq!(kind, "docker");
    assert_eq!(exec["retag"], json!({"docker:web": "nginx:1.27.3"}));
    assert!(msg.contains("pinned"), "{msg}");
    // the existing open-task rule applies
    let (st, _) = call(&app, post(&["docker:bare"], json!({}))).await;
    assert_eq!(st, 409, "one container task at a time per host");
    diesel::update(tasks::table).set(tasks::status.eq("succeeded")).execute(&mut db.conn()).unwrap();
    // an untagged image gets the tag
    let (st, r) = call(&app, post(&["docker:bare"], json!({}))).await;
    assert_eq!(st, 202, "{r}");
    assert_eq!(last_task(&db).1["retag"], json!({"docker:bare": "ghcr.io/x/y:v2.1.0"}));

    let acts: Vec<String> = audit_log::table.select(audit_log::action).load(&mut db.conn()).unwrap();
    assert_eq!(acts.iter().filter(|a| *a == "docker.pin_requested").count(), 2, "{acts:?}");
    let d: Vec<Value> = audit_log::table.filter(audit_log::action.eq("task.patch_requested")).select(audit_log::details).load(&mut db.conn()).unwrap();
    assert!(d.iter().all(|x| x["pin"] == json!(true)));
}

#[actix_web::test]
async fn docker_advice_is_a_use_case_of_the_ai_setting() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let ck = admin(&app).await;
    let put = |v: Value| TestRequest::put().uri("/api/v1/settings/ai").cookie(ck.clone()).set_json(v);
    let p = json!({ "id": "p", "name": "p", "tier": "complex", "base_url": "http://x/v1", "model": "m", "enabled": true });
    let (st, _) = call(&app, put(json!({ "profiles": [p.clone()], "use": { "docker_advice": "p" } }))).await;
    assert_eq!(st, 204);
    let (_, s) = call(&app, TestRequest::get().uri("/api/v1/settings").cookie(ck.clone())).await;
    assert_eq!(s["ai"]["use"]["docker_advice"], json!("p"), "{s}");
    let (st, _) = call(&app, put(json!({ "profiles": [p], "use": { "docker_advice": "nope" } }))).await;
    assert_eq!(st, 400, "the mapping must point at a known profile");
    // the legacy shape also serves the new use
    let (st, _) = call(&app, put(json!({ "enabled": true, "base_url": "http://x/v1", "model": "m", "api_key": "k" }))).await;
    assert!(st.is_success());
    let (_, s) = call(&app, TestRequest::get().uri("/api/v1/settings").cookie(ck.clone())).await;
    assert_eq!(s["ai"]["use"]["docker_advice"], json!("default"), "{s}");
}
