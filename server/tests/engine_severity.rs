//! Tests for `engine::severity`: the badge must agree with the planner's thresholds.
use croustypatch_common::model::RiskLevel;
use croustypatch_server::engine::severity::{classify, classify_cves, row_severity, CveFacts, Severity};
use serde_json::json;
use std::collections::HashMap;

#[test]
fn classify_table() {
    use Severity::{Critical, High, Low, Medium};
    let cases: &[(bool, Option<f64>, bool, Severity)] = &[
        (false, None, false, Severity::None),
        (true, None, false, Medium), // an unscored security update counts as CVSS 5.0
        (false, None, true, Critical),
        (true, Some(9.0), false, Critical),
        (false, Some(10.0), false, Critical),
        (true, Some(8.9), false, High),
        (true, Some(7.0), false, High),
        (false, Some(6.9), false, Medium),
        (false, Some(4.0), false, Medium),
        (false, Some(3.9), false, Low),
        (true, Some(0.1), false, Low),
        (false, Some(0.0), false, Severity::None),
        (true, Some(0.0), false, Low),
        (true, Some(2.0), true, Critical), // exploited beats the score
    ];
    for (sec, cvss, expl, want) in cases {
        assert_eq!(classify(*sec, *cvss, *expl), *want, "security={sec} cvss={cvss:?} exploited={expl}");
    }
}

#[test]
fn thresholds_match_the_risk_engine() {
    // every scored value gives the same level as RiskLevel::from_cvss, the base of the planner's assessment
    for tenth in 1..=100 {
        let s = tenth as f64 / 10.0;
        let want = match RiskLevel::from_cvss(s) {
            RiskLevel::Critical => Severity::Critical,
            RiskLevel::High => Severity::High,
            RiskLevel::Medium => Severity::Medium,
            _ => Severity::Low,
        };
        assert_eq!(classify(false, Some(s), false), want, "cvss {s}");
    }
}

#[test]
fn the_maximum_over_several_cves_wins_and_extra_inputs_join_in() {
    let f = |cvss, exploited| CveFacts { cvss, exploited };
    assert_eq!(classify_cves(true, [f(Some(3.0), false), f(Some(7.5), false)]), Severity::High);
    assert_eq!(classify_cves(false, [f(Some(3.0), false), f(None, true)]), Severity::Critical);
    assert_eq!(classify_cves(true, [f(None, false)]), Severity::Medium); // known but unscored: still unscored
    assert_eq!(classify_cves(false, []), Severity::None);

    let known: HashMap<String, CveFacts> = [("CVE-2026-1".to_string(), f(Some(5.0), false))].into();
    let cves = json!(["CVE-2026-1", "CVE-unknown"]);
    assert_eq!(row_severity(true, &cves, &known, &[]), Severity::Medium);
    assert_eq!(row_severity(true, &cves, &known, &[f(Some(9.8), false)]), Severity::Critical); // e.g. a Wazuh finding
}

#[test]
fn serialises_lowercase() {
    assert_eq!(serde_json::to_value(Severity::Critical).unwrap(), json!("critical"));
    assert_eq!(serde_json::to_value(Severity::None).unwrap(), json!("none"));
}
