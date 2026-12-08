//! 0.11.0: the `severity` field of the package lists.
mod support;

use actix_web::test::TestRequest;
use croustypatch_server::schema::{host_findings, host_packages, hosts, vulnerabilities};
use diesel::prelude::*;
use serde_json::{json, Value};
use support::http::{admin, app, call};
use uuid::Uuid;

#[actix_web::test]
async fn package_rows_carry_a_severity_from_security_flag_and_known_cves() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let ck = admin(&app).await;
    let host: Uuid;
    {
        let mut c = db.conn();
        host = diesel::insert_into(hosts::table).values((hosts::hostname.eq("srv-sev"), hosts::public_key_pem.eq("pem"), hosts::status.eq("online"))).returning(hosts::id).get_result(&mut c).unwrap();
        diesel::insert_into(vulnerabilities::table)
            .values(&[
                (vulnerabilities::cve_id.eq("CVE-2026-1111"), vulnerabilities::cvss.eq(Some(7.5)), vulnerabilities::severity.eq("high"), vulnerabilities::summary.eq("x"), vulnerabilities::source.eq("t")),
                (vulnerabilities::cve_id.eq("CVE-2026-2222"), vulnerabilities::cvss.eq(Some(3.0)), vulnerabilities::severity.eq("low"), vulnerabilities::summary.eq("x"), vulnerabilities::source.eq("t")),
            ])
            .execute(&mut c)
            .unwrap();
        // (name, candidate, security, cves)
        let rows: Vec<(&str, Option<&str>, bool, Value)> = vec![
            ("scored-high", Some("2"), true, json!(["CVE-2026-1111", "CVE-2026-2222"])),
            ("unscored-sec", Some("2"), true, json!([])),
            ("plain", Some("2"), false, json!([])),
            ("uptodate", None, true, json!(["CVE-2026-1111"])),
        ];
        for (name, cand, sec, cves) in rows {
            diesel::insert_into(host_packages::table)
                .values((host_packages::host_id.eq(host), host_packages::name.eq(name), host_packages::version.eq("1"), host_packages::candidate.eq(cand), host_packages::is_security.eq(sec), host_packages::cves.eq(cves)))
                .execute(&mut c)
                .unwrap();
        }
    }
    let sev_of = |v: &Value, name: &str| v.as_array().unwrap().iter().find(|r| r["name"] == name).unwrap()["severity"].clone();

    let (st, list) = call(&app, TestRequest::get().uri("/api/v1/packages?per_page=100").cookie(ck.clone())).await;
    assert_eq!(st, 200, "{list}");
    let items = &list["items"];
    assert_eq!(sev_of(items, "scored-high"), "high");
    assert_eq!(sev_of(items, "unscored-sec"), "medium");
    assert_eq!(sev_of(items, "plain"), "none");
    assert_eq!(sev_of(items, "uptodate"), "none");

    let (st, hosts_of) = call(&app, TestRequest::get().uri("/api/v1/packages/scored-high/hosts").cookie(ck.clone())).await;
    assert_eq!(st, 200, "{hosts_of}");
    assert_eq!(hosts_of[0]["severity"], "high");

    let (st, detail) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{host}")).cookie(ck)).await;
    assert_eq!(st, 200, "{detail}");
    assert_eq!(sev_of(&detail["packages"], "scored-high"), "high");
    assert_eq!(sev_of(&detail["packages"], "unscored-sec"), "medium");
    assert_eq!(sev_of(&detail["packages"], "uptodate"), "none");
}

#[actix_web::test]
async fn a_wazuh_finding_of_the_host_raises_the_badge_of_its_package_only() {
    let db = support::TestDb::new();
    let app = app(&db).await;
    let ck = admin(&app).await;
    let (h1, h2): (Uuid, Uuid);
    {
        let mut c = db.conn();
        let mk = |c: &mut PgConnection, n: &str| -> Uuid { diesel::insert_into(hosts::table).values((hosts::hostname.eq(n), hosts::public_key_pem.eq("pem"), hosts::status.eq("online"))).returning(hosts::id).get_result(c).unwrap() };
        h1 = mk(&mut c, "srv-w1");
        h2 = mk(&mut c, "srv-w2");
        for h in [h1, h2] {
            diesel::insert_into(host_packages::table)
                .values((host_packages::host_id.eq(h), host_packages::name.eq("openssl"), host_packages::version.eq("1"), host_packages::candidate.eq(Some("2")), host_packages::is_security.eq(true), host_packages::cves.eq(json!([]))))
                .execute(&mut c)
                .unwrap();
        }
        diesel::insert_into(host_findings::table)
            .values((host_findings::host_id.eq(h1), host_findings::cve_id.eq("CVE-2026-9999"), host_findings::package.eq("openssl"), host_findings::installed_version.eq("1"), host_findings::severity.eq("critical"), host_findings::cvss.eq(Some(9.8)), host_findings::summary.eq("x"), host_findings::source.eq("wazuh")))
            .execute(&mut c)
            .unwrap();
    }
    let sev = |d: &Value| d["packages"].as_array().unwrap().iter().find(|r| r["name"] == "openssl").unwrap()["severity"].clone();
    let (_, d1) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h1}")).cookie(ck.clone())).await;
    let (_, d2) = call(&app, TestRequest::get().uri(&format!("/api/v1/hosts/{h2}")).cookie(ck.clone())).await;
    assert_eq!(sev(&d1), "critical");
    assert_eq!(sev(&d2), "medium", "another host's findings must not leak");
    let (_, hosts_of) = call(&app, TestRequest::get().uri("/api/v1/packages/openssl/hosts").cookie(ck.clone())).await;
    let by = |id: Uuid| hosts_of.as_array().unwrap().iter().find(|r| r["host_id"] == id.to_string()).unwrap()["severity"].clone();
    assert_eq!(by(h1), "critical");
    assert_eq!(by(h2), "medium");
    let (_, list) = call(&app, TestRequest::get().uri("/api/v1/packages?per_page=100").cookie(ck)).await;
    assert_eq!(list["items"].as_array().unwrap().iter().find(|r| r["name"] == "openssl").unwrap()["severity"], "critical");
}
