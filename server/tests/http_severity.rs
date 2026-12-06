//! 0.11.0: the `severity` field of the package lists.
mod support;

use actix_web::test::TestRequest;
use croustypatch_server::schema::{host_packages, hosts, vulnerabilities};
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
