//! Wazuh integration (0.11) against a MOCK indexer. Nothing here talks to a real Wazuh: the mock only reproduces the
//! documented shape of `wazuh-states-vulnerabilities*` search responses, `search_after` paging and basic auth.
mod support;

use actix_web::test::TestRequest;
use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer};
use base64::Engine;
use chrono::Utc;
use croustypatch_server::integrations::wazuh::{self, Client, Finding, WazuhConfig};
use croustypatch_server::planner::{self, Candidate};
use croustypatch_server::schema::{host_findings, host_group_members, host_groups, host_packages, hosts, vulnerabilities};
use diesel::prelude::*;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use support::http::{admin, app, call, login, session};
use uuid::Uuid;

// ------------------------------------------------------------------------------------------ mock indexer

struct Mock {
    docs: Mutex<Vec<Value>>,
    fail: AtomicBool,
    searches: AtomicUsize,
    sizes: Mutex<Vec<u64>>,
    auth: String,
}

fn doc(agent: &str, name: &str, pkg: &str, ver: &str, cve: &str, sev: &str, score: Option<f64>) -> Value {
    let mut v = json!({
        "agent": { "id": agent, "name": name },
        "package": { "name": pkg, "version": ver },
        "vulnerability": { "id": cve, "severity": sev, "description": format!("{cve} in {pkg}"), "detected_at": "2026-12-01T10:00:00.000Z", "published_at": "2026-11-20T00:00:00Z" },
        "host": { "os": { "full": "Debian 12" } },
    });
    if let Some(s) = score {
        v["vulnerability"]["score"] = json!({ "base": s });
    }
    v
}

fn key(d: &Value) -> Vec<String> {
    [("agent", "id"), ("vulnerability", "id"), ("package", "name"), ("package", "version")].iter().map(|(a, b)| d[a][b].as_str().unwrap_or("").to_string()).collect()
}

async fn root(m: web::Data<Mock>, req: HttpRequest) -> HttpResponse {
    if !authorized(&m, &req) {
        return HttpResponse::Unauthorized().finish();
    }
    HttpResponse::Ok().json(json!({ "name": "node-1", "version": { "number": "2.13.0", "distribution": "opensearch" } }))
}

fn authorized(m: &Mock, req: &HttpRequest) -> bool {
    req.headers().get("authorization").and_then(|h| h.to_str().ok()) == Some(m.auth.as_str())
}

async fn search(m: web::Data<Mock>, req: HttpRequest, body: web::Json<Value>) -> HttpResponse {
    if !authorized(&m, &req) {
        return HttpResponse::Unauthorized().finish();
    }
    if m.fail.load(Ordering::SeqCst) {
        return HttpResponse::InternalServerError().body("boom");
    }
    m.searches.fetch_add(1, Ordering::SeqCst);
    if body.get("aggs").is_some() {
        let n = m.docs.lock().unwrap().iter().map(|d| d["agent"]["id"].as_str().unwrap().to_string()).collect::<std::collections::HashSet<_>>().len();
        return HttpResponse::Ok().json(json!({ "hits": { "hits": [] }, "aggregations": { "agents": { "value": n } } }));
    }
    let size = body["size"].as_u64().unwrap_or(10);
    m.sizes.lock().unwrap().push(size);
    let mut docs = m.docs.lock().unwrap().clone();
    docs.sort_by_key(key);
    let after: Option<Vec<String>> = body.get("search_after").and_then(|a| a.as_array()).map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect());
    let hits: Vec<Value> = docs.into_iter().filter(|d| after.as_ref().is_none_or(|a| key(d) > *a)).take(size as usize).map(|d| json!({ "_index": "wazuh-states-vulnerabilities-x", "_id": "x", "sort": key(&d), "_source": d })).collect();
    HttpResponse::Ok().json(json!({ "took": 3, "hits": { "hits": hits } }))
}

/// Start the mock on a free port; returns its base URL.
async fn start_mock(docs: Vec<Value>) -> (web::Data<Mock>, String) {
    let auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("reader:s3cret"));
    let m = web::Data::new(Mock { docs: Mutex::new(docs), fail: AtomicBool::new(false), searches: AtomicUsize::new(0), sizes: Mutex::new(vec![]), auth });
    let m2 = m.clone();
    let srv = HttpServer::new(move || App::new().app_data(m2.clone()).route("/", web::get().to(root)).route("/{index}/_search", web::post().to(search))).workers(1).bind(("127.0.0.1", 0)).unwrap();
    let port = srv.addrs()[0].port();
    actix_web::rt::spawn(srv.run());
    (m, format!("http://127.0.0.1:{port}"))
}

fn cfg(url: &str) -> WazuhConfig {
    WazuhConfig::from_setting(&json!({ "wazuh": { "enabled": true, "indexer_url": url, "username": "reader", "password": "s3cret" } }))
}

// ------------------------------------------------------------------------------------------ pure logic

#[test]
fn a_documented_hit_is_parsed() {
    let page = json!({ "hits": { "hits": [
        { "_source": doc("001", "web-01", "openssl", "3.0.11", "CVE-2026-1111", "High", Some(8.1)), "sort": ["001", "CVE-2026-1111", "openssl", "3.0.11"] },
        { "_source": doc("001", "web-01", "curl", "7.88", "cve-2026-2222", "Untriaged", Some(9.8)) },
        { "_source": { "agent": { "id": "001" }, "vulnerability": { "id": "CVE-2026-3333" } } },
        { "_source": doc("", "x", "p", "1", "CVE-2026-4444", "Low", None) },
        { "_source": doc("002", "db", "zlib", "1", "NOT-A-CVE", "Low", None) },
        { "_source": doc("002", "db", "zlib", "1", "CVE-2026-5555", "", None) },
    ] } });
    let (f, last, n) = wazuh::parse_page(&page);
    assert_eq!(n, 6);
    assert!(last.is_none(), "the last hit has no sort in this fixture");
    assert_eq!(f.len(), 3, "malformed hits are skipped");
    assert_eq!((f[0].agent_id.as_str(), f[0].package.as_str(), f[0].cve_id.as_str(), f[0].severity.as_str(), f[0].cvss), ("001", "openssl", "CVE-2026-1111", "high", Some(8.1)));
    assert_eq!(f[0].version, "3.0.11");
    assert!(f[0].detected_at.is_some() && f[0].published_at.is_some());
    assert_eq!((f[1].cve_id.as_str(), f[1].severity.as_str()), ("CVE-2026-2222", "critical"), "an unknown severity falls back on the score");
    assert_eq!(f[2].severity, "unknown");
    assert_eq!(f[2].cvss, None);
}

#[test]
fn the_request_is_paged_and_sorted_deterministically() {
    let b = wazuh::search_body(None);
    assert!(b["size"].as_u64().unwrap() <= 1000);
    assert_eq!(b["sort"].as_array().unwrap().len(), 4);
    assert!(b.get("search_after").is_none());
    let b = wazuh::search_body(Some(&json!(["a", "b", "c", "d"])));
    assert_eq!(b["search_after"], json!(["a", "b", "c", "d"]));
}

fn h(n: u8, name: &str, ov: Option<&str>) -> (Uuid, String, Option<String>) {
    (Uuid::from_u128(n as u128), name.to_string(), ov.map(str::to_string))
}

#[test]
fn matching_follows_the_contract_order() {
    let hosts = vec![h(1, "Web-01.lab.local", None), h(2, "db-01", None), h(3, "pinned", Some("007")), h(4, "twin", None), h(5, "Twin.other", None)];
    let agents: Vec<(String, String)> = vec![
        ("001".into(), "web-01".into()),         // short name, case-insensitive
        ("002".into(), "DB-01.example.com".into()), // short name of the agent too
        ("007".into(), "anything-else".into()),  // override wins over the name
        ("008".into(), "twin".into()),           // two hosts share the short name: ambiguous
        ("009".into(), "ghost".into()),          // no host
    ];
    let m = wazuh::match_agents(&hosts, &agents);
    assert_eq!(m.matched.get("001"), Some(&Uuid::from_u128(1)));
    assert_eq!(m.matched.get("002"), Some(&Uuid::from_u128(2)));
    assert_eq!(m.matched.get("007"), Some(&Uuid::from_u128(3)));
    let mut un = m.unmatched.clone();
    un.sort();
    assert_eq!(un, vec!["008", "009"]);
}

#[test]
fn a_host_with_an_override_is_not_matched_by_name() {
    let hosts = vec![h(1, "web-01", Some("099"))];
    let m = wazuh::match_agents(&hosts, &[("001".into(), "web-01".into())]);
    assert!(m.matched.is_empty());
    assert_eq!(m.unmatched, vec!["001"]);
}

#[test]
fn two_agents_for_one_host_are_ambiguous() {
    let hosts = vec![h(1, "web-01", None)];
    let m = wazuh::match_agents(&hosts, &[("001".into(), "web-01".into()), ("002".into(), "web-01".into())]);
    assert!(m.matched.is_empty());
    assert_eq!(m.unmatched.len(), 2);
}

#[test]
fn the_setting_is_validated() {
    let ok = |w: Value| wazuh::validate_setting(&json!({ "wazuh": w })).is_ok();
    assert!(ok(json!({ "enabled": false })));
    assert!(ok(json!({ "enabled": true, "indexer_url": "https://wazuh:9200" })));
    assert!(!ok(json!({ "enabled": true, "indexer_url": "" })), "enabled needs a URL");
    assert!(!ok(json!({ "indexer_url": "ftp://x" })));
    assert!(!ok(json!({ "interval_minutes": 1 })));
    assert!(!ok(json!({ "verify_tls": "no" })));
    assert!(!ok(json!({ "ca_pem": "not a certificate" })));
    assert!(wazuh::validate_setting(&json!({})).is_err());
}

#[test]
fn a_sync_is_due_after_the_interval() {
    let now = Utc::now();
    assert!(wazuh::due(None, 60, now));
    assert!(!wazuh::due(Some(now - chrono::Duration::minutes(59)), 60, now));
    assert!(wazuh::due(Some(now - chrono::Duration::minutes(60)), 60, now));
}

// ------------------------------------------------------------------------------------------ client against the mock

#[actix_web::test]
async fn the_client_tests_the_connection_and_authenticates() {
    let (_m, url) = start_mock(vec![doc("001", "a", "p", "1", "CVE-2026-0001", "Low", None), doc("002", "b", "p", "1", "CVE-2026-0001", "Low", None)]).await;
    let (version, agents) = Client::new(cfg(&url)).unwrap().test().await.unwrap();
    assert_eq!((version.as_str(), agents), ("2.13.0", 2));
    let mut bad = cfg(&url);
    bad.password = "wrong".into();
    let e = Client::new(bad).unwrap().test().await.unwrap_err().to_string();
    assert!(e.contains("refused") && !e.contains("wrong"), "{e}");
}

#[actix_web::test]
async fn paging_walks_past_one_page_without_loss_or_duplicates() {
    // 2 300 documents: three pages of at most 1 000
    let mut docs = vec![];
    for a in 0..23 {
        for i in 0..100 {
            docs.push(doc(&format!("{a:03}"), "agent", &format!("pkg{}", i % 10), &format!("1.{i}"), &format!("CVE-2026-{:04}", i + 1000), "High", Some(7.5)));
        }
    }
    let (m, url) = start_mock(docs).await;
    let all = Client::new(cfg(&url)).unwrap().fetch_all().await.unwrap();
    assert_eq!(all.len(), 2300);
    let uniq: std::collections::HashSet<_> = all.iter().map(|f| (f.agent_id.clone(), f.cve_id.clone(), f.package.clone(), f.version.clone())).collect();
    assert_eq!(uniq.len(), 2300);
    assert_eq!(m.searches.load(Ordering::SeqCst), 3);
    assert!(m.sizes.lock().unwrap().iter().all(|s| *s <= 1000));
}

#[actix_web::test]
async fn an_indexer_error_is_reported() {
    let (m, url) = start_mock(vec![]).await;
    m.fail.store(true, Ordering::SeqCst);
    let e = Client::new(cfg(&url)).unwrap().fetch_all().await.unwrap_err().to_string();
    assert!(e.contains("HTTP 500"), "{e}");
}

// ------------------------------------------------------------------------------------------ storage

fn add_host(c: &mut PgConnection, name: &str, group: Option<Uuid>) -> Uuid {
    let id: Uuid = diesel::insert_into(hosts::table).values((hosts::hostname.eq(name), hosts::public_key_pem.eq("pem"), hosts::status.eq("online"))).returning(hosts::id).get_result(c).unwrap();
    if let Some(g) = group {
        diesel::insert_into(host_group_members::table).values((host_group_members::host_id.eq(id), host_group_members::group_id.eq(g))).execute(c).unwrap();
    }
    id
}

fn finding(agent: &str, name: &str, pkg: &str, cve: &str, cvss: Option<f64>) -> Finding {
    Finding { agent_id: agent.into(), agent_name: name.into(), package: pkg.into(), version: "1.0".into(), cve_id: cve.into(), severity: "high".into(), cvss, summary: format!("{cve} summary"), detected_at: None, published_at: None }
}

#[test]
fn apply_stores_matched_findings_deletes_stale_ones_and_upserts_cves() {
    let db = support::TestDb::new();
    let mut c = db.conn();
    let h1 = add_host(&mut c, "web-01", None);
    let _h2 = add_host(&mut c, "db-01", None);
    // CVE rows that exist before: an agent one (Wazuh wins), a feed import (left alone)
    for (cve, cvss, src) in [("CVE-2026-0001", Some(5.0), "agent"), ("CVE-2026-0002", Some(3.0), "import")] {
        diesel::insert_into(vulnerabilities::table).values((vulnerabilities::cve_id.eq(cve), vulnerabilities::cvss.eq(cvss), vulnerabilities::severity.eq("medium"), vulnerabilities::summary.eq("old"), vulnerabilities::source.eq(src))).execute(&mut c).unwrap();
    }
    let now = Utc::now();
    let first = vec![
        finding("001", "web-01.lab", "openssl", "CVE-2026-0001", Some(9.8)),
        finding("001", "web-01.lab", "curl", "CVE-2026-0002", Some(9.0)),
        finding("001", "web-01.lab", "zlib", "CVE-2026-0003", None),
        finding("099", "unknown-box", "bash", "CVE-2026-0004", Some(7.0)),
    ];
    let a = wazuh::apply(&mut c, &first, now).unwrap();
    assert_eq!((a.findings, a.matched_hosts), (3, 1));
    assert_eq!(a.unmatched, vec![("099".to_string(), "unknown-box".to_string(), 1)]);
    let n: i64 = host_findings::table.filter(host_findings::host_id.eq(h1)).count().get_result(&mut c).unwrap();
    assert_eq!(n, 3);
    let v1: (Option<f64>, String) = vulnerabilities::table.find("CVE-2026-0001").select((vulnerabilities::cvss, vulnerabilities::source)).first(&mut c).unwrap();
    assert_eq!(v1, (Some(9.8), "wazuh".to_string()), "Wazuh wins over an agent row");
    let v2: (Option<f64>, String) = vulnerabilities::table.find("CVE-2026-0002").select((vulnerabilities::cvss, vulnerabilities::source)).first(&mut c).unwrap();
    assert_eq!(v2, (Some(3.0), "import".to_string()), "a feed import is not overwritten");
    let v3: (Option<f64>, String) = vulnerabilities::table.find("CVE-2026-0003").select((vulnerabilities::cvss, vulnerabilities::source)).first(&mut c).unwrap();
    assert_eq!(v3, (None, "wazuh".to_string()));

    // second sync: curl and zlib are fixed (absent): their findings are removed, openssl stays
    let later = now + chrono::Duration::minutes(5);
    let a = wazuh::apply(&mut c, &[finding("001", "web-01.lab", "openssl", "CVE-2026-0001", Some(9.8))], later).unwrap();
    assert_eq!(a.findings, 1);
    let left: Vec<String> = host_findings::table.select(host_findings::cve_id).load(&mut c).unwrap();
    assert_eq!(left, vec!["CVE-2026-0001"]);
    // an empty (but successful) sync clears everything
    wazuh::apply(&mut c, &[], later + chrono::Duration::minutes(5)).unwrap();
    let n: i64 = host_findings::table.count().get_result(&mut c).unwrap();
    assert_eq!(n, 0);
}

#[test]
fn an_override_pins_a_host_to_an_agent() {
    let db = support::TestDb::new();
    let mut c = db.conn();
    let h1 = add_host(&mut c, "web-01", None);
    diesel::update(hosts::table.find(h1)).set(hosts::wazuh_agent_id.eq(Some("042"))).execute(&mut c).unwrap();
    let a = wazuh::apply(&mut c, &[finding("042", "totally-different", "openssl", "CVE-2026-0001", Some(8.0)), finding("001", "web-01", "curl", "CVE-2026-0002", Some(8.0))], Utc::now()).unwrap();
    assert_eq!(a.findings, 1);
    let pkgs: Vec<String> = host_findings::table.filter(host_findings::host_id.eq(h1)).select(host_findings::package).load(&mut c).unwrap();
    assert_eq!(pkgs, vec!["openssl"]);
    assert_eq!(a.unmatched.len(), 1, "agent 001 does not fall back on the name of a pinned host");
}

// ------------------------------------------------------------------------------------------ planner

fn candidate(c: &mut PgConnection, host: Uuid, name: &str, security: bool) -> Candidate {
    diesel::insert_into(host_packages::table)
        .values((host_packages::host_id.eq(host), host_packages::name.eq(name), host_packages::version.eq("1.0"), host_packages::candidate.eq(Some("1.1")), host_packages::is_security.eq(security), host_packages::cves.eq(json!([]))))
        .execute(c)
        .unwrap();
    let pkg = host_packages::table.filter(host_packages::host_id.eq(host)).filter(host_packages::name.eq(name)).select(croustypatch_server::models::HostPackage::as_select()).first(c).unwrap();
    Candidate { pkg, candidate: "1.1".into() }
}

#[test]
fn a_wazuh_cvss_raises_the_assessment_and_no_findings_changes_nothing() {
    let db = support::TestDb::new();
    let mut c = db.conn();
    let h1 = add_host(&mut c, "web-01", None);
    let batch = vec![candidate(&mut c, h1, "openssl", true)];
    let host: croustypatch_server::models::Host = hosts::table.find(h1).select(croustypatch_server::models::Host::as_select()).first(&mut c).unwrap();
    let max_cvss = |c: &mut PgConnection, batch: Vec<Candidate>| {
        let batch = planner::with_findings(c, h1, batch).unwrap();
        let info = planner::load_cve_info(c, &batch).unwrap();
        planner::assess_input(&host, &batch, &info).0.max_cvss
    };
    // no findings: the unscored security update counts as CVSS 5.0, exactly as before
    assert_eq!(planner::with_findings(&mut c, h1, batch.clone()).unwrap()[0].pkg.cves, json!([]));
    assert_eq!(max_cvss(&mut c, batch.clone()), 5.0);
    // Wazuh reports a 9.8 CVE for that package on that host
    wazuh::apply(&mut c, &[finding("001", "web-01", "openssl", "CVE-2026-7777", Some(9.8)), finding("001", "web-01", "other-pkg", "CVE-2026-8888", Some(10.0))], Utc::now()).unwrap();
    assert_eq!(max_cvss(&mut c, batch.clone()), 9.8, "matched by package name; the other package does not leak in");
    // another host with the same package is not affected
    let h2 = add_host(&mut c, "db-01", None);
    let b2 = vec![candidate(&mut c, h2, "openssl", true)];
    assert_eq!(planner::with_findings(&mut c, h2, b2).unwrap()[0].pkg.cves, json!([]));
}

// ------------------------------------------------------------------------------------------ HTTP

async fn put_wazuh<S>(app: &S, ck: &actix_web::cookie::Cookie<'static>, w: Value) -> (actix_web::http::StatusCode, Value)
where
    S: actix_web::dev::Service<actix_http::Request, Response = actix_web::dev::ServiceResponse, Error = actix_web::Error>,
{
    call(app, TestRequest::put().uri("/api/v1/settings/integrations").cookie(ck.clone()).set_json(json!({ "wazuh": w }))).await
}

#[actix_web::test]
async fn http_secret_is_masked_kept_and_the_status_has_its_shape() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let root = admin(&app).await;
    let (_m, url) = start_mock(vec![doc("001", "web-01", "openssl", "1", "CVE-2026-0001", "High", Some(8.0)), doc("777", "nobody", "curl", "1", "CVE-2026-0002", "Low", Some(2.0))]).await;
    {
        let mut c = db.conn();
        add_host(&mut c, "web-01", None);
    }
    // default setting
    let (st, b) = call(&app, TestRequest::get().uri("/api/v1/settings").cookie(root.clone())).await;
    assert_eq!(st, 200);
    assert_eq!(b["integrations"]["wazuh"]["enabled"], json!(false));
    assert_eq!(b["integrations"]["wazuh"]["interval_minutes"], json!(60));
    assert_eq!(b["integrations"]["wazuh"]["verify_tls"], json!(true));

    // a sync before enabling is refused
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/sync").cookie(root.clone())).await;
    assert_eq!(st, 409);

    let (st, b) = put_wazuh(&app, &root, json!({ "enabled": true, "indexer_url": url, "username": "reader", "password": "s3cret", "interval_minutes": 30 })).await;
    assert_eq!(st, 204, "{b}");
    let (_, b) = call(&app, TestRequest::get().uri("/api/v1/settings").cookie(root.clone())).await;
    let w = &b["integrations"]["wazuh"];
    assert_eq!((w["password"].as_str(), w["password_set"].as_bool()), (Some(""), Some(true)));
    assert!(!b.to_string().contains("s3cret"), "the secret is never returned");
    // saving again with an empty password keeps the stored one (the sync below still authenticates)
    let (st, _) = put_wazuh(&app, &root, json!({ "enabled": true, "indexer_url": url, "username": "reader", "password": "", "interval_minutes": 45 })).await;
    assert_eq!(st, 204);
    // the secret is encrypted at rest
    let stored: (Value, bool) = croustypatch_server::schema::settings::table.find("integrations").select((croustypatch_server::schema::settings::value, croustypatch_server::schema::settings::encrypted)).first(&mut db.conn()).unwrap();
    assert!(stored.1 && !stored.0.to_string().contains("s3cret"));

    // test without a body uses the saved settings, and never echoes the password
    let (st, b) = call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/test").cookie(root.clone())).await;
    assert_eq!(st, 200);
    assert_eq!((b["ok"].clone(), b["version"].clone(), b["agents"].clone()), (json!(true), json!("2.13.0"), json!(2)), "{b}");
    // test with unsaved form values and a wrong password fails cleanly
    let (_, b) = call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/test").cookie(root.clone()).set_json(json!({ "wazuh": { "password": "nope" } }))).await;
    assert_eq!(b["ok"], json!(false));
    assert!(!b.to_string().contains("nope"));

    let (st, b) = call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/sync").cookie(root.clone())).await;
    assert_eq!(st, 200, "{b}");
    assert_eq!((b["enabled"].clone(), b["ok"].clone(), b["findings"].clone(), b["matched_hosts"].clone()), (json!(true), json!(true), json!(1), json!(1)), "{b}");
    assert!(b["last_sync_at"].is_string());
    assert_eq!(b["unmatched_agents"], json!([{ "id": "777", "name": "nobody", "findings": 1 }]));
    let (st, b2) = call(&app, TestRequest::get().uri("/api/v1/integrations/wazuh/status").cookie(root.clone())).await;
    assert_eq!(st, 200);
    assert_eq!(b2, b);
}

#[actix_web::test]
async fn http_a_failed_sync_changes_nothing() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let root = admin(&app).await;
    let (m, url) = start_mock(vec![doc("001", "web-01", "openssl", "1", "CVE-2026-0001", "High", Some(8.0))]).await;
    let h1 = add_host(&mut db.conn(), "web-01", None);
    put_wazuh(&app, &root, json!({ "enabled": true, "indexer_url": url, "username": "reader", "password": "s3cret" })).await;
    let (_, b) = call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/sync").cookie(root.clone())).await;
    assert_eq!(b["findings"], json!(1));
    m.fail.store(true, Ordering::SeqCst);
    let (st, b) = call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/sync").cookie(root.clone())).await;
    assert_eq!(st, 200);
    assert_eq!(b["ok"], json!(false));
    assert!(b["error"].as_str().unwrap().contains("500"));
    assert_eq!(b["findings"], json!(1), "the findings of the last good sync are kept");
    let n: i64 = host_findings::table.filter(host_findings::host_id.eq(h1)).count().get_result(&mut db.conn()).unwrap();
    assert_eq!(n, 1);
}

#[actix_web::test]
async fn http_scope_findings_override_and_permissions() {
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
        (add_host(&mut c, "web-01", Some(g1)), add_host(&mut c, "web-02", Some(g2)))
    };
    let (_m, url) = start_mock(vec![
        doc("001", "web-01", "openssl", "1", "CVE-2026-0001", "High", Some(8.0)),
        doc("002", "web-02", "curl", "1", "CVE-2026-0002", "Critical", Some(9.5)),
        doc("003", "stranger", "bash", "1", "CVE-2026-0003", "Low", Some(2.0)),
    ])
    .await;
    put_wazuh(&app, &root, json!({ "enabled": true, "indexer_url": url, "username": "reader", "password": "s3cret" })).await;
    let (st, _) = call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/sync").cookie(root.clone())).await;
    assert_eq!(st, 200);
    diesel::update(vulnerabilities::table.find("CVE-2026-0002")).set(vulnerabilities::exploited.eq(true)).execute(&mut db.conn()).unwrap();

    // a role limited to G1 (read), with hosts and integrations permissions
    let mk_role = |name: &str, grants: Value, perms: Value| {
        let name = name.to_string();
        let root = root.clone();
        let app = &app;
        async move {
            let (st, b) = call(app, TestRequest::post().uri("/api/v1/roles").cookie(root).set_json(json!({ "name": name, "permissions": perms, "all_groups": false, "group_access": grants }))).await;
            assert_eq!(st, 201, "{b}");
            let (st, _) = call(app, TestRequest::post().uri("/api/v1/users").cookie(root_cookie(app).await).set_json(json!({ "username": name, "password": "temporary-pass-12", "role_id": b["id"] }))).await;
            assert_eq!(st, 201);
            let first = session(&login(app, &name, "temporary-pass-12").await);
            call(app, TestRequest::post().uri("/api/v1/auth/password").cookie(first).set_json(json!({"current_password": "temporary-pass-12", "new_password": "a-new-password-123"}))).await;
            session(&login(app, &name, "a-new-password-123").await)
        }
    };
    // (the admin cookie is reused: log in again to get a fresh one for user creation)
    async fn root_cookie<S>(app: &S) -> actix_web::cookie::Cookie<'static>
    where
        S: actix_web::dev::Service<actix_http::Request, Response = actix_web::dev::ServiceResponse, Error = actix_web::Error>,
    {
        session(&login(app, "admin", support::http::ADMIN_NEW_PW).await)
    }
    let reader = mk_role("g1_read", json!([{ "group_id": g1, "access": "read" }]), json!(["hosts:*", "integrations:read", "settings:read"])).await;
    let writer = mk_role("g1_write", json!([{ "group_id": g1, "access": "write" }]), json!(["hosts:*", "integrations:*"])).await;

    // findings: own host yes (with the exploited flag joined from the CVE table), other host is a 404
    let (st, b) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h1}/findings")).cookie(reader.clone())).await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(b.as_array().unwrap().len(), 1);
    let f = &b[0];
    assert_eq!((f["cve_id"].as_str(), f["package"].as_str(), f["severity"].as_str(), f["cvss"].as_f64(), f["source"].as_str(), f["exploited"].as_bool()), (Some("CVE-2026-0001"), Some("openssl"), Some("high"), Some(8.0), Some("wazuh"), Some(false)));
    for k in ["installed_version", "summary", "first_seen", "last_seen"] {
        assert!(f.get(k).is_some(), "{k}");
    }
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h2}/findings")).cookie(reader.clone())).await;
    assert_eq!(st, 404, "an invisible host does not exist");
    let (st, b) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h2}/findings")).cookie(root.clone())).await;
    assert_eq!((st.as_u16(), b[0]["exploited"].clone()), (200, json!(true)));
    let (st, _) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{}/findings", Uuid::new_v4())).cookie(root.clone())).await;
    assert_eq!(st, 404);

    // status: a scoped role sees counts for its own hosts only and no unmatched agents
    let (st, b) = call(&app, TestRequest::get().uri("/api/v1/integrations/wazuh/status").cookie(reader.clone())).await;
    assert_eq!(st, 200);
    assert_eq!((b["findings"].clone(), b["matched_hosts"].clone(), b["unmatched_agents"].clone()), (json!(1), json!(1), json!([])));
    let (_, b) = call(&app, TestRequest::get().uri("/api/v1/integrations/wazuh/status").cookie(root.clone())).await;
    assert_eq!((b["findings"].clone(), b["unmatched_agents"][0]["id"].clone()), (json!(2), json!("003")));

    // permissions: reader cannot test, sync or change the setting; the setting is hidden without integrations:read
    for uri in ["/api/v1/integrations/wazuh/test", "/api/v1/integrations/wazuh/sync"] {
        let (st, _) = call(&app, TestRequest::post().uri(uri).cookie(reader.clone())).await;
        assert_eq!(st, 403, "{uri}");
    }
    let (st, _) = put_wazuh(&app, &reader, json!({ "enabled": false })).await;
    assert_eq!(st, 403);
    let (_, b) = call(&app, TestRequest::get().uri("/api/v1/settings").cookie(reader.clone())).await;
    assert!(b.get("integrations").is_some(), "integrations:read shows it, still without the password");
    assert!(!b.to_string().contains("s3cret"));
    let nobody = mk_role("no_integrations", json!([{ "group_id": g1, "access": "read" }]), json!(["hosts:read", "settings:read"])).await;
    let (_, b) = call(&app, TestRequest::get().uri("/api/v1/settings").cookie(nobody.clone())).await;
    assert!(b.get("integrations").is_none(), "no integrations:read, no Wazuh URL or user");
    let (st, _) = call(&app, TestRequest::get().uri("/api/v1/integrations/wazuh/status").cookie(nobody)).await;
    assert_eq!(st, 403);

    // override: read-only on the host -> 403, invisible host -> 404, write -> 204 and it takes effect
    let (st, _) = call(&app, TestRequest::put().uri(&format!("/api/v1/hosts/{h1}/wazuh-agent")).cookie(reader.clone()).set_json(json!({ "agent_id": "003" }))).await;
    assert_eq!(st, 403);
    let (st, _) = call(&app, TestRequest::put().uri(&format!("/api/v1/hosts/{h2}/wazuh-agent")).cookie(writer.clone()).set_json(json!({ "agent_id": "003" }))).await;
    assert_eq!(st, 404);
    let (st, _) = call(&app, TestRequest::put().uri(&format!("/api/v1/hosts/{h1}/wazuh-agent")).cookie(writer.clone()).set_json(json!({ "agent_id": "003" }))).await;
    assert_eq!(st, 204);
    let (_, b) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h1}")).cookie(root.clone())).await;
    assert_eq!(b["host"]["wazuh_agent_id"], json!("003"));
    call(&app, TestRequest::post().uri("/api/v1/integrations/wazuh/sync").cookie(root.clone())).await;
    let (_, b) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h1}/findings")).cookie(root.clone())).await;
    assert_eq!(b.as_array().unwrap().iter().map(|f| f["package"].as_str().unwrap()).collect::<Vec<_>>(), vec!["bash"], "the pinned agent replaces the name match");
    let (st, _) = call(&app, TestRequest::put().uri(&format!("/api/v1/hosts/{h1}/wazuh-agent")).cookie(writer.clone()).set_json(json!({ "agent_id": null }))).await;
    assert_eq!(st, 204);
}
