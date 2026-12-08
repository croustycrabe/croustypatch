//! Integration (0.11): roles scoped to machine groups. Two roles, two groups: everything that exposes a host or data
//! derived from it hides it from a role without a grant (404, never 403), and a change needs a `write` grant.
mod support;

use actix_web::cookie::Cookie;
use actix_web::test::TestRequest;
use chrono::{Duration, Utc};
use croustypatch_server::schema::{host_group_members, host_groups, host_packages, hosts, tasks, vulnerabilities, waivers};
use diesel::prelude::*;
use serde_json::{json, Value};
use support::http::{admin, app, call, login, session};
use uuid::Uuid;

type Ck = Cookie<'static>;

fn add_host(c: &mut PgConnection, name: &str, group: Option<Uuid>) -> Uuid {
    let id: Uuid = diesel::insert_into(hosts::table)
        .values((hosts::hostname.eq(name), hosts::public_key_pem.eq("pem"), hosts::status.eq("online"), hosts::package_manager.eq("apt"), hosts::modules.eq(json!({"docker": true, "portal": true})), hosts::facts.eq(json!({"capabilities": croustypatch_common::protocol::capability::ALL}))))
        .returning(hosts::id)
        .get_result(c)
        .unwrap();
    if let Some(g) = group {
        diesel::insert_into(host_group_members::table).values((host_group_members::host_id.eq(id), host_group_members::group_id.eq(g))).execute(c).unwrap();
    }
    id
}

fn add_pkg(c: &mut PgConnection, host: Uuid, name: &str, source: &str, cves: Value, meta: Value) {
    diesel::insert_into(host_packages::table)
        .values((host_packages::host_id.eq(host), host_packages::name.eq(name), host_packages::source.eq(source), host_packages::version.eq("1.0"), host_packages::candidate.eq(Some("2.0")), host_packages::is_security.eq(true), host_packages::cves.eq(cves), host_packages::meta.eq(meta)))
        .execute(c)
        .unwrap();
}

fn add_task(c: &mut PgConnection, host: Uuid) -> Uuid {
    diesel::insert_into(tasks::table)
        .values((tasks::host_id.eq(host), tasks::kind.eq("patch"), tasks::status.eq("pending_approval"), tasks::message.eq("test"), tasks::requested_by.eq("someone")))
        .returning(tasks::id)
        .get_result(c)
        .unwrap()
}

async fn make_user<S>(app: &S, ck: &Ck, name: &str, role: &Value) -> Ck
where
    S: actix_web::dev::Service<actix_http::Request, Response = actix_web::dev::ServiceResponse, Error = actix_web::Error>,
{
    let (st, b) = call(app, TestRequest::post().uri("/api/v1/users").cookie(ck.clone()).set_json(json!({"username": name, "password": "temporary-pass-12", "role_id": role["id"]}))).await;
    assert_eq!(st, 201, "{b}");
    let first = session(&login(app, name, "temporary-pass-12").await);
    call(app, TestRequest::post().uri("/api/v1/auth/password").cookie(first).set_json(json!({"current_password": "temporary-pass-12", "new_password": "a-new-password-123"}))).await;
    session(&login(app, name, "a-new-password-123").await)
}

const PERMS: &[&str] = &[
    "hosts:*", "groups:*", "tasks:*", "policies:*", "vulnerabilities:read", "waivers:read", "waivers:create", "waivers:approve_ciso", "audit:read", "dashboard:*", "settings:*", "enrollment:*", "docker:shell", "roles:read", "roles:create",
];

async fn make_role<S>(app: &S, ck: &Ck, name: &str, grants: Value) -> Value
where
    S: actix_web::dev::Service<actix_http::Request, Response = actix_web::dev::ServiceResponse, Error = actix_web::Error>,
{
    let (st, b) = call(app, TestRequest::post().uri("/api/v1/roles").cookie(ck.clone()).set_json(json!({"name": name, "permissions": PERMS, "all_groups": false, "group_access": grants}))).await;
    assert_eq!(st, 201, "{b}");
    b
}

fn names(v: &Value, key: &str) -> Vec<String> {
    let mut n: Vec<String> = v.as_array().unwrap().iter().map(|x| x[key].as_str().unwrap().to_string()).collect();
    n.sort();
    n
}

#[actix_web::test]
async fn a_role_scoped_to_groups_sees_and_changes_only_its_own_hosts() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let root = admin(&app).await;

    // two groups; h1 in G1, h2 in G2, h3 in none
    let (g1, g2): (Uuid, Uuid) = {
        let mut c = db.conn();
        let mk = |c: &mut PgConnection, n: &str| diesel::insert_into(host_groups::table).values(host_groups::name.eq(n)).returning(host_groups::id).get_result::<Uuid>(c).unwrap();
        (mk(&mut c, "G1"), mk(&mut c, "G2"))
    };
    let (h1, h2, h3, t1, t2) = {
        let mut c = db.conn();
        let h1 = add_host(&mut c, "host-one", Some(g1));
        let h2 = add_host(&mut c, "host-two", Some(g2));
        let h3 = add_host(&mut c, "host-none", None);
        for (h, cve, pkg) in [(h1, "CVE-2026-1111", "openssl"), (h2, "CVE-2026-2222", "curl"), (h3, "CVE-2026-3333", "zlib")] {
            add_pkg(&mut c, h, pkg, "system", json!([cve]), json!({}));
            diesel::insert_into(vulnerabilities::table).values((vulnerabilities::cve_id.eq(cve), vulnerabilities::cvss.eq(Some(9.5)), vulnerabilities::severity.eq("critical"), vulnerabilities::summary.eq("test"), vulnerabilities::source.eq("t"))).execute(&mut c).unwrap();
        }
        add_pkg(&mut c, h1, "docker:web", "docker", json!([]), json!({"image": "nginx:1.27"}));
        add_pkg(&mut c, h2, "docker:db", "docker", json!([]), json!({"image": "postgres:16"}));
        let (t1, t2) = (add_task(&mut c, h1), add_task(&mut c, h2));
        // audit lines: one per host, and one that belongs to no host
        for (h, a) in [(Some(h1), "host.updated"), (Some(h2), "host.updated"), (None, "settings.updated")] {
            let mut e = croustypatch_server::audit::Event::new("root", a).target("host", "x");
            if let Some(h) = h {
                e = e.host(h);
            }
            croustypatch_server::audit::record(&mut c, e).unwrap();
        }
        // waivers: one on h1, one on h2
        for (h, cve) in [(h1, "CVE-2026-1111"), (h2, "CVE-2026-2222")] {
            diesel::insert_into(waivers::table)
                .values((waivers::host_id.eq(Some(h)), waivers::cve_id.eq(Some(cve)), waivers::reason.eq("a long enough reason"), waivers::compensating_controls.eq("a long enough control"), waivers::requested_by.eq("someone"), waivers::expires_at.eq(Utc::now() + Duration::days(10))))
                .execute(&mut c)
                .unwrap();
        }
        (h1, h2, h3, t1, t2)
    };
    // one whole-fleet report and one limited to G2
    for (n, gs) in [("fleet", json!([])), ("g2-only", json!([g2]))] {
        let (st, b) = call(&app, TestRequest::post().uri("/api/v1/reports").cookie(root.clone()).set_json(json!({"name": n, "group_ids": gs}))).await;
        assert_eq!(st, 201, "{b}");
    }

    // A: G1 write + G2 read.  B: G2 write only.
    let role_a = make_role(&app, &root, "scoped-a", json!([{"group_id": g1, "access": "write"}, {"group_id": g2, "access": "read"}])).await;
    let role_b = make_role(&app, &root, "scoped-b", json!([{"group_id": g2, "access": "write"}])).await;
    assert_eq!((role_a["all_groups"].clone(), role_a["group_access"].as_array().unwrap().len()), (json!(false), 2));
    let a = make_user(&app, &root, "ua", &role_a).await;
    let b = make_user(&app, &root, "ub", &role_b).await;

    let get = |ck: &Ck, uri: &str| TestRequest::get().uri(&format!("/api/v1{uri}")).cookie(ck.clone());
    let send = |m: &str, ck: &Ck, uri: &str, body: Value| {
        let r = match m {
            "POST" => TestRequest::post(),
            "PUT" => TestRequest::put(),
            "PATCH" => TestRequest::patch(),
            _ => TestRequest::delete(),
        };
        r.uri(&format!("/api/v1{uri}")).cookie(ck.clone()).set_json(body)
    };

    // ---------------------------------------------------------------- the account itself
    let (_, me) = call(&app, get(&b, "/auth/me")).await;
    assert_eq!((me["all_groups"].clone(), me["write_groups"].clone()), (json!(false), json!([g2])));
    let (_, roles) = call(&app, get(&root, "/roles")).await;
    assert!(roles.as_array().unwrap().iter().filter(|r| r["builtin"] == json!(true)).all(|r| r["all_groups"] == json!(true) && r["group_access"] == json!([])), "{roles}");

    // ---------------------------------------------------------------- hosts
    let (_, l) = call(&app, get(&root, "/hosts")).await;
    assert_eq!(l.as_array().unwrap().len(), 3);
    let (_, l) = call(&app, get(&b, "/hosts")).await;
    assert_eq!(names(&l, "hostname"), vec!["host-two"]);
    let (_, l) = call(&app, get(&a, "/hosts")).await;
    assert_eq!(names(&l, "hostname"), vec!["host-one", "host-two"], "a host in no group stays hidden");
    // group_ids shows only groups the role can see
    let (_, one) = call(&app, get(&b, &format!("/hosts/{h2}"))).await;
    assert_eq!(one["group_ids"], json!([g2]));
    for h in [h1, h3] {
        for uri in [format!("/hosts/{h}"), format!("/hosts/{h}/metrics"), format!("/hosts/{h}/patching"), format!("/portal/hosts/{h}")] {
            let (st, _) = call(&app, get(&b, &uri)).await;
            assert_eq!(st, 404, "B must not see {uri}");
        }
    }
    let (st, _) = call(&app, get(&a, &format!("/hosts/{h3}"))).await;
    assert_eq!(st, 404);
    // invisible host: every change is a 404
    for (m, uri, body) in [
        ("PATCH", format!("/hosts/{h1}"), json!({"ring": 2})),
        ("DELETE", format!("/hosts/{h1}"), json!(null)),
        ("POST", format!("/hosts/{h1}/scan"), json!(null)),
        ("POST", format!("/hosts/{h1}/quarantine"), json!(null)),
        ("POST", format!("/hosts/{h1}/release"), json!(null)),
        ("POST", format!("/hosts/{h1}/reboot"), json!({})),
        ("POST", format!("/hosts/{h1}/agent-update"), json!(null)),
        ("POST", "/portal/install".to_string(), json!({"host_id": h1, "app_id": Uuid::new_v4(), "action": "INSTALL"})),
        ("POST", "/policies/simulate".to_string(), json!({"host_id": h1, "definition": {}})),
    ] {
        let (st, r) = call(&app, send(m, &b, &uri, body)).await;
        assert_eq!(st, 404, "B {m} {uri}: {r}");
    }
    // read-only access: visible, but every change is a 403
    for (m, uri, body) in [
        ("PATCH", format!("/hosts/{h2}"), json!({"ring": 2})),
        ("DELETE", format!("/hosts/{h2}"), json!(null)),
        ("POST", format!("/hosts/{h2}/scan"), json!(null)),
        ("POST", format!("/hosts/{h2}/quarantine"), json!(null)),
        ("POST", format!("/hosts/{h2}/reboot"), json!({})),
        ("POST", format!("/hosts/{h2}/agent-update"), json!(null)),
        ("POST", "/portal/install".to_string(), json!({"host_id": h2, "app_id": Uuid::new_v4(), "action": "INSTALL"})),
        ("POST", "/tasks".to_string(), json!({"host_ids": [h2]})),
        ("POST", format!("/tasks/{t2}/approve"), json!(null)),
        ("POST", format!("/tasks/{t2}/reject"), json!(null)),
        ("POST", format!("/tasks/{t2}/cancel"), json!(null)),
        ("POST", format!("/tasks/{t2}/rollback"), json!(null)),
        ("POST", "/docker/shell".to_string(), json!({"host_id": h2, "container": "db", "steps": [{"title": "t", "command": "true"}]})),
    ] {
        let (st, r) = call(&app, send(m, &a, &uri, body)).await;
        assert_eq!(st, 403, "A (read-only on G2) {m} {uri}: {r}");
    }
    // ... while the writable group works
    let (st, r) = call(&app, send("PATCH", &a, &format!("/hosts/{h1}"), json!({"ring": 3}))).await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = call(&app, send("POST", &a, &format!("/hosts/{h1}/scan"), json!(null))).await;
    assert_eq!(st, 202, "{r}");
    let (st, r) = call(&app, send("POST", &b, &format!("/hosts/{h2}/scan"), json!(null))).await;
    assert_eq!(st, 202, "{r}");
    // moving a host between groups: only into groups the role can write, memberships it does not hold are kept
    let (st, _) = call(&app, send("PATCH", &a, &format!("/hosts/{h1}"), json!({"group_ids": [g2]}))).await;
    assert_eq!(st, 403, "G2 is read-only for A");
    let (st, _) = call(&app, send("PATCH", &b, &format!("/hosts/{h2}"), json!({"group_ids": [g1]}))).await;
    assert_eq!(st, 404, "B cannot even see G1");
    {
        let mut c = db.conn();
        diesel::insert_into(host_group_members::table).values((host_group_members::host_id.eq(h2), host_group_members::group_id.eq(g1))).execute(&mut c).unwrap();
    }
    let (st, _) = call(&app, send("PATCH", &b, &format!("/hosts/{h2}"), json!({"group_ids": [g2]}))).await;
    assert_eq!(st, 200);
    {
        let mut c = db.conn();
        let m: Vec<Uuid> = host_group_members::table.filter(host_group_members::host_id.eq(h2)).select(host_group_members::group_id).load(&mut c).unwrap();
        assert!(m.contains(&g1) && m.contains(&g2), "B kept the membership it cannot see");
        diesel::delete(host_group_members::table.filter(host_group_members::host_id.eq(h2)).filter(host_group_members::group_id.eq(g1))).execute(&mut c).unwrap();
    }

    // ---------------------------------------------------------------- groups and enrolment
    let (_, gl) = call(&app, get(&root, "/groups")).await;
    assert_eq!(gl.as_array().unwrap().len(), 2);
    let (_, gl) = call(&app, get(&b, "/groups")).await;
    assert_eq!(names(&gl, "name"), vec!["G2"]);
    let (st, _) = call(&app, send("PUT", &b, &format!("/groups/{g1}"), json!({"name": "x"}))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, send("DELETE", &b, &format!("/groups/{g1}"), json!(null))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, send("PUT", &a, &format!("/groups/{g2}"), json!({"name": "x"}))).await;
    assert_eq!(st, 403, "read-only group");
    let (st, _) = call(&app, send("POST", &b, "/groups", json!({"name": "mine"}))).await;
    assert_eq!(st, 403, "creating a group needs a role that reaches every group");
    let (st, _) = call(&app, send("POST", &b, "/enrollment-tokens", json!({}))).await;
    assert_eq!(st, 403, "a token without a group would enrol into the open");
    let (st, _) = call(&app, send("POST", &b, "/enrollment-tokens", json!({"group_id": g1}))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, send("POST", &a, "/enrollment-tokens", json!({"group_id": g2}))).await;
    assert_eq!(st, 403);
    let (st, _) = call(&app, send("POST", &b, "/enrollment-tokens", json!({"group_id": g2}))).await;
    assert_eq!(st, 201);
    let (_, tl) = call(&app, get(&a, "/enrollment-tokens")).await;
    assert_eq!(tl.as_array().unwrap().len(), 1, "A reads tokens of G2 (read) and none of G1");

    // ---------------------------------------------------------------- packages, vulnerabilities, docker
    let (_, p) = call(&app, get(&b, "/packages")).await;
    assert_eq!(names(&p["items"], "name"), vec!["curl", "docker:db"]);
    assert_eq!(p["total"], json!(2));
    let (_, p) = call(&app, get(&root, "/packages")).await;
    assert_eq!(p["total"], json!(5));
    let (_, ph) = call(&app, get(&b, "/packages/openssl/hosts")).await;
    assert_eq!(ph, json!([]));
    let (_, ph) = call(&app, get(&b, "/packages/curl/hosts")).await;
    assert_eq!(ph.as_array().unwrap().len(), 1);
    let (_, v) = call(&app, get(&b, "/vulnerabilities")).await;
    let ids: Vec<&str> = v.as_array().unwrap().iter().map(|x| x["vulnerability"]["cve_id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["CVE-2026-2222"], "only the CVEs of B's own hosts");
    let (_, v) = call(&app, get(&root, "/vulnerabilities")).await;
    assert_eq!(v.as_array().unwrap().len(), 3);
    let (st, _) = call(&app, send("PUT", &b, "/vulnerabilities", json!([{"cve_id": "CVE-2026-9999"}]))).await;
    assert_eq!(st, 403, "the CVE feed is global");
    let (_, d) = call(&app, get(&b, "/docker")).await;
    assert_eq!(names(&d["containers"], "name"), vec!["db"]);
    let (_, d) = call(&app, get(&a, "/docker")).await;
    assert_eq!(names(&d["containers"], "name"), vec!["db", "web"]);
    let (st, _) = call(&app, get(&b, &format!("/docker?host={h1}"))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, get(&b, &format!("/docker/migration?host_id={h1}&container=web"))).await;
    assert_eq!(st, 404);
    let (st, r) = call(&app, get(&a, &format!("/docker/migration?host_id={h2}&container=db&to=17"))).await;
    assert_eq!((st.as_u16(), r["can_run"].clone()), (200, json!(false)), "read-only: no run button");
    let (_, r) = call(&app, get(&a, &format!("/docker/migration?host_id={h1}&container=web&to=1.29"))).await;
    assert_eq!(r["can_run"], json!(true));
    let (st, _) = call(&app, send("POST", &b, "/docker/shell", json!({"host_id": h1, "container": "web", "steps": [{"title": "t", "command": "true"}]}))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, send("POST", &b, "/docker/migration-plan", json!({"host_id": h1, "container": "web"}))).await;
    assert_eq!(st, 404);

    // ---------------------------------------------------------------- tasks
    let (_, tl) = call(&app, get(&b, "/tasks")).await;
    let ids: Vec<&str> = tl.as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&t2.to_string().as_str()) && !ids.contains(&t1.to_string().as_str()), "{tl}");
    let (st, _) = call(&app, get(&b, &format!("/tasks?host_id={h1}"))).await;
    assert_eq!(st, 404);
    for (m, uri) in [("GET", format!("/tasks/{t1}")), ("POST", format!("/tasks/{t1}/approve")), ("POST", format!("/tasks/{t1}/reject")), ("POST", format!("/tasks/{t1}/cancel")), ("POST", format!("/tasks/{t1}/rollback")), ("POST", format!("/tasks/{t1}/ai-review"))] {
        let req = if m == "GET" { get(&b, &uri) } else { send(m, &b, &uri, json!(null)) };
        let (st, r) = call(&app, req).await;
        assert_eq!(st, 404, "{m} {uri}: {r}");
    }
    let (st, _) = call(&app, get(&a, &format!("/tasks/{t2}"))).await;
    assert_eq!(st, 200, "A can read G2's task");
    // creating patch tasks: all or nothing, an unseen host is a 404
    let n_before: i64 = tasks::table.count().get_result(&mut db.conn()).unwrap();
    let (st, _) = call(&app, send("POST", &b, "/tasks", json!({"host_ids": [h2, h1]}))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, send("POST", &b, "/tasks", json!({"host_ids": [h3]}))).await;
    assert_eq!(st, 404);
    assert_eq!(tasks::table.count().get_result::<i64>(&mut db.conn()).unwrap(), n_before, "nothing was created");
    let (st, r) = call(&app, send("POST", &b, "/tasks", json!({"host_ids": [h2]}))).await;
    assert_eq!(st, 202, "{r}");
    let (st, _) = call(&app, send("POST", &b, &format!("/tasks/{t2}/approve"), json!(null))).await;
    assert_eq!(st, 204);
    let (st, _) = call(&app, send("POST", &a, &format!("/tasks/{t1}/cancel"), json!(null))).await;
    assert_eq!(st, 204, "write on G1");

    // ---------------------------------------------------------------- audit, logs, dashboard, notifications
    let (_, au) = call(&app, get(&b, "/audit?limit=500")).await;
    assert!(au.as_array().unwrap().iter().all(|e| e["host_id"] == json!(h2)) && !au.as_array().unwrap().is_empty(), "{au}");
    let (st, _) = call(&app, get(&b, &format!("/audit?host_id={h1}"))).await;
    assert_eq!(st, 404);
    let (_, au) = call(&app, get(&root, "/audit?limit=500")).await;
    assert!(au.as_array().unwrap().iter().any(|e| e["host_id"].is_null()));
    for uri in ["/logs", "/notifications/history"] {
        let (st, _) = call(&app, get(&b, uri)).await;
        assert_eq!(st, 403, "{uri}");
    }
    let (_, dr) = call(&app, get(&root, "/dashboard")).await;
    assert_eq!(dr["fleet"]["total"], json!(3));
    let (st, db_b) = call(&app, get(&b, "/dashboard")).await;
    assert_eq!(st, 200);
    assert_eq!(db_b["fleet"]["total"], json!(1));
    assert_eq!(db_b["vulnerabilities"]["hosts_with_security_updates"], json!(1));
    assert_eq!(db_b["vulnerabilities"]["critical_cves_unpatched"], json!(1));
    assert_eq!(db_b["vulnerabilities"]["outdated_packages"], json!(2));
    assert!(db_b["activity"].as_array().unwrap().iter().all(|x| x["host_id"] == json!(h2)), "{db_b}");
    let (_, db_a) = call(&app, get(&a, "/dashboard")).await;
    assert_eq!(db_a["fleet"]["total"], json!(2));
    assert_eq!(db_a["patching"]["uncovered_hosts"], json!(2));

    // ---------------------------------------------------------------- policies, waivers, reports
    let (st, _) = call(&app, send("POST", &b, "/policies", json!({"name": "p", "definition": {}}))).await;
    assert_eq!(st, 403, "policies change patching across groups: all-groups roles only");
    let (_, wl) = call(&app, get(&b, "/waivers")).await;
    assert_eq!(wl.as_array().unwrap().len(), 1);
    assert_eq!(wl[0]["host_id"], json!(h2));
    let w1: Uuid = waivers::table.filter(waivers::host_id.eq(Some(h1))).select(waivers::id).first(&mut db.conn()).unwrap();
    for act in ["approve", "reject", "revoke"] {
        let (st, _) = call(&app, send("POST", &b, &format!("/waivers/{w1}/{act}"), json!(null))).await;
        assert_eq!(st, 404, "{act}");
    }
    let body = |h: Option<Uuid>, g: Option<Uuid>| json!({"host_id": h, "group_id": g, "cve_id": "CVE-2026-1111", "reason": "a long enough reason", "compensating_controls": "a long enough control", "expires_at": Utc::now() + Duration::days(5)});
    let (st, _) = call(&app, send("POST", &b, "/waivers", body(Some(h1), None))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, send("POST", &b, "/waivers", body(None, Some(g1)))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, send("POST", &a, "/waivers", body(Some(h2), None))).await;
    assert_eq!(st, 403, "read-only");
    let (st, _) = call(&app, send("POST", &b, "/waivers", body(Some(h2), None))).await;
    assert_eq!(st, 201);
    let (_, rl) = call(&app, get(&b, "/reports")).await;
    assert_eq!(names(&rl, "name"), vec!["g2-only"]);
    let (_, rl) = call(&app, get(&root, "/reports")).await;
    assert_eq!(rl.as_array().unwrap().len(), 2);
    let (st, _) = call(&app, send("POST", &b, "/reports", json!({"name": "mine", "group_ids": [g2]}))).await;
    assert_eq!(st, 403);
    let (st, _) = call(&app, send("POST", &b, "/reports/preview", json!({"name": "x"}))).await;
    assert_eq!(st, 403, "a whole-fleet preview would show hosts B cannot see");
    let (st, _) = call(&app, send("POST", &b, "/reports/preview", json!({"name": "x", "group_ids": [g1]}))).await;
    assert_eq!(st, 403);
    let (st, _) = call(&app, send("POST", &b, "/reports/preview", json!({"name": "x", "group_ids": [g2]}))).await;
    assert_eq!(st, 200);
    let fleet_report: Uuid = names_id(&call(&app, get(&root, "/reports")).await.1, "fleet");
    let (st, _) = call(&app, get(&b, &format!("/reports/{fleet_report}/runs"))).await;
    assert_eq!(st, 404);

    // ---------------------------------------------------------------- MCP and API tokens inherit the scope
    let (_, tk) = call(&app, send("POST", &b, "/auth/tokens", json!({"name": "mcp"}))).await;
    let token = tk["token"].as_str().unwrap().to_string();
    let rpc = |tool: &str, args: Value| {
        TestRequest::post().uri("/api/v1/mcp").insert_header(("authorization", format!("Bearer {token}"))).set_json(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}))
    };
    let (_, r) = call(&app, rpc("list_hosts", json!({}))).await;
    let hs = r["result"]["structuredContent"].as_array().unwrap();
    assert_eq!(hs.len(), 1);
    assert_eq!(hs[0]["hostname"], json!("host-two"));
    let (_, r) = call(&app, rpc("fleet_summary", json!({}))).await;
    assert_eq!(r["result"]["structuredContent"]["hosts_by_status"]["online"], json!(1));
    assert_eq!(r["result"]["structuredContent"]["pending_updates"], json!(2));
    for (tool, args) in [("get_host", json!({"host": "host-one"})), ("get_host", json!({"host": h1.to_string()})), ("get_task", json!({"task_id": t1.to_string()})), ("request_patch", json!({"host": "host-one", "reason": "because"}))] {
        let (_, r) = call(&app, rpc(tool, args.clone())).await;
        assert_eq!(r["result"]["isError"], json!(true), "{tool} {args}: {r}");
    }
    let (_, r) = call(&app, rpc("list_tasks", json!({"limit": 100}))).await;
    assert!(r["result"]["structuredContent"].as_array().unwrap().iter().all(|t| t["host"] == json!("host-two")), "{r}");
    let (_, r) = call(&app, rpc("request_patch", json!({"host": "host-two", "reason": "because"}))).await;
    assert!(r.to_string().contains("already has an open patch task"), "past the scope check, stopped only by the open task: {r}");

    // read-only A through MCP: it can read host-two but not ask for a patch
    let (_, tk) = call(&app, send("POST", &a, "/auth/tokens", json!({"name": "mcp"}))).await;
    let tok_a = tk["token"].as_str().unwrap().to_string();
    let rpc_a = |tool: &str, args: Value| TestRequest::post().uri("/api/v1/mcp").insert_header(("authorization", format!("Bearer {tok_a}"))).set_json(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}));
    let (_, r) = call(&app, rpc_a("get_host", json!({"host": "host-two"}))).await;
    assert_eq!(r["result"]["isError"], json!(false), "{r}");
    let (_, r) = call(&app, rpc_a("request_patch", json!({"host": "host-two", "reason": "because"}))).await;
    assert!(r.to_string().contains("read-only"), "{r}");
    // the same token as a plain API call
    let (st, l) = call(&app, TestRequest::get().uri("/api/v1/hosts").insert_header(("authorization", format!("Bearer {token}")))).await;
    assert_eq!((st.as_u16(), l.as_array().unwrap().len()), (200, 1));

    // an unrestricted role is unchanged
    let (_, l) = call(&app, get(&root, &format!("/hosts/{h3}"))).await;
    assert_eq!(l["host"]["hostname"], json!("host-none"));
}

fn names_id(v: &Value, name: &str) -> Uuid {
    v.as_array().unwrap().iter().find(|r| r["name"] == name).unwrap()["id"].as_str().unwrap().parse().unwrap()
}

#[actix_web::test]
async fn the_roles_api_reads_and_writes_group_access_and_stops_escalation() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let root = admin(&app).await;
    let g1: Uuid = diesel::insert_into(host_groups::table).values(host_groups::name.eq("G1")).returning(host_groups::id).get_result(&mut db.conn()).unwrap();
    let g2: Uuid = diesel::insert_into(host_groups::table).values(host_groups::name.eq("G2")).returning(host_groups::id).get_result(&mut db.conn()).unwrap();
    let post = |ck: &Ck, body: Value| TestRequest::post().uri("/api/v1/roles").cookie(ck.clone()).set_json(body);

    // default: every group, no grants
    let (st, r) = call(&app, post(&root, json!({"name": "plain", "permissions": ["hosts:read"]}))).await;
    assert_eq!((st.as_u16(), r["all_groups"].clone(), r["group_access"].clone()), (201, json!(true), json!([])), "{r}");
    // bad input
    for (body, why) in [
        (json!({"name": "x1", "permissions": [], "all_groups": false, "group_access": [{"group_id": g1, "access": "admin"}]}), "unknown access"),
        (json!({"name": "x2", "permissions": [], "all_groups": false, "group_access": [{"group_id": Uuid::new_v4(), "access": "read"}]}), "unknown group"),
        (json!({"name": "x3", "permissions": [], "all_groups": false, "group_access": [{"group_id": g1, "access": "read"}, {"group_id": g1, "access": "write"}]}), "duplicate group"),
    ] {
        let (st, r) = call(&app, post(&root, body)).await;
        assert_eq!(st, 400, "{why}: {r}");
    }
    // a scoped role with no grant sees nothing at all
    let (_, none) = call(&app, post(&root, json!({"name": "nothing", "permissions": ["hosts:read"], "all_groups": false}))).await;
    assert_eq!((none["all_groups"].clone(), none["group_access"].clone()), (json!(false), json!([])));
    // update replaces the grants
    let id = none["id"].as_str().unwrap();
    let (st, r) = call(&app, TestRequest::put().uri(&format!("/api/v1/roles/{id}")).cookie(root.clone()).set_json(json!({"name": "nothing", "permissions": ["hosts:read"], "all_groups": false, "group_access": [{"group_id": g1, "access": "read"}]}))).await;
    assert_eq!((st.as_u16(), r["group_access"].clone()), (200, json!([{"group_id": g1, "access": "read"}])), "{r}");
    let (st, r) = call(&app, TestRequest::put().uri(&format!("/api/v1/roles/{id}")).cookie(root.clone()).set_json(json!({"name": "nothing", "permissions": ["hosts:read"], "all_groups": false, "group_access": [{"group_id": g2, "access": "write"}]}))).await;
    assert_eq!((st.as_u16(), r["group_access"].clone()), (200, json!([{"group_id": g2, "access": "write"}])));
    let (_, list) = call(&app, TestRequest::get().uri("/api/v1/roles").cookie(root.clone())).await;
    let listed = list.as_array().unwrap().iter().find(|r| r["name"] == "nothing").unwrap();
    assert_eq!(listed["group_access"], json!([{"group_id": g2, "access": "write"}]));

    // a deleted group drops its grants
    diesel::delete(host_groups::table.find(g2)).execute(&mut db.conn()).unwrap();
    let (_, list) = call(&app, TestRequest::get().uri("/api/v1/roles").cookie(root.clone())).await;
    assert_eq!(list.as_array().unwrap().iter().find(|r| r["name"] == "nothing").unwrap()["group_access"], json!([]));

    // a scoped role manager cannot hand out more than it has
    let g3: Uuid = diesel::insert_into(host_groups::table).values(host_groups::name.eq("G3")).returning(host_groups::id).get_result(&mut db.conn()).unwrap();
    let mgr_role = make_role(&app, &root, "scoped-manager", json!([{"group_id": g1, "access": "write"}, {"group_id": g3, "access": "read"}])).await;
    let mgr = make_user(&app, &root, "mgr", &mgr_role).await;
    let base = |all: bool, grants: Value, n: &str| json!({"name": n, "permissions": ["hosts:read"], "all_groups": all, "group_access": grants});
    let (st, _) = call(&app, post(&mgr, base(true, json!([]), "m1"))).await;
    assert_eq!(st, 403, "a scoped role cannot create an all-groups role");
    let (st, _) = call(&app, post(&mgr, base(false, json!([{"group_id": g2, "access": "read"}]), "m2"))).await;
    assert_eq!(st, 400, "g2 was deleted");
    let g4: Uuid = diesel::insert_into(host_groups::table).values(host_groups::name.eq("G4")).returning(host_groups::id).get_result(&mut db.conn()).unwrap();
    let (st, _) = call(&app, post(&mgr, base(false, json!([{"group_id": g4, "access": "read"}]), "m3"))).await;
    assert_eq!(st, 403, "a group the manager does not hold");
    let (st, _) = call(&app, post(&mgr, base(false, json!([{"group_id": g3, "access": "write"}]), "m4"))).await;
    assert_eq!(st, 403, "read becomes write");
    let (st, _) = call(&app, post(&mgr, base(false, json!([{"group_id": g1, "access": "read"}, {"group_id": g3, "access": "read"}]), "m5"))).await;
    assert_eq!(st, 201);
}

#[actix_web::test]
async fn super_admin_and_the_built_in_roles_always_see_everything() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let root = admin(&app).await;
    // even if a row were changed by hand, super_admin keeps its reach
    diesel::sql_query("UPDATE roles SET all_groups = false WHERE name = 'super_admin'").execute(&mut db.conn()).unwrap();
    let h = add_host(&mut db.conn(), "any", None);
    let (st, r) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h}")).cookie(root.clone())).await;
    assert_eq!(st, 200, "{r}");
    // and the built-ins are reset on every start
    croustypatch_server::auth::ensure_roles(&mut db.conn()).unwrap();
    let (_, roles) = call(&app, TestRequest::get().uri("/api/v1/roles").cookie(root)).await;
    assert!(roles.as_array().unwrap().iter().all(|r| r["all_groups"] == json!(true) || r["builtin"] == json!(false)));
}
