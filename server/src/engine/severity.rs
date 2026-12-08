//! Built-in severity of a pending package, used when no EDR feeds findings (and as the floor when one does).
//!
//! The thresholds are those of `RiskLevel::from_cvss` (the base risk of `engine/risk.rs`) and the rule of
//! `planner.rs`: a security update with no scored CVE counts as CVSS 5.0, that is Medium. A badge shown in the UI
//! therefore never disagrees with what the planner will assess.
//!
//! Extra CVE sources (Wazuh findings of the same host and package) are plain additional [`CveFacts`] handed to
//! [`classify_cves`] / [`row_severity`]; nothing else has to change.
use crate::error::ApiResult;
use crate::schema::vulnerabilities;
use diesel::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Severity of a package update. Serialised lowercase: `none|low|medium|high|critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Not a security update and no known CVE: a plain update.
    None,
    Low,
    Medium,
    High,
    Critical,
}

/// What is known about one CVE: its CVSS score (if any) and whether it is known to be exploited.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct CveFacts {
    pub cvss: Option<f64>,
    pub exploited: bool,
}

/// Severity from the highest CVSS and the exploited flag. `cvss` is `None` when no CVE of the package is scored.
/// Exploited or CVSS >= 9 is Critical; >= 7 High; >= 4 Medium; > 0 Low; a security update with no score is Medium.
pub fn classify(is_security: bool, cvss: Option<f64>, exploited: bool) -> Severity {
    if exploited {
        return Severity::Critical;
    }
    match cvss {
        Some(s) if s >= 9.0 => Severity::Critical,
        Some(s) if s >= 7.0 => Severity::High,
        Some(s) if s >= 4.0 => Severity::Medium,
        Some(s) if s > 0.0 => Severity::Low,
        // scored 0: a security update is still Low (the planner counts it as known), anything else is a plain update
        Some(_) => {
            if is_security {
                Severity::Low
            } else {
                Severity::None
            }
        }
        None if is_security => Severity::Medium,
        None => Severity::None,
    }
}

/// Severity of a package given every CVE it carries (agent-reported, and later Wazuh findings): the maximum score
/// and any exploited flag, like the planner does over a batch.
pub fn classify_cves(is_security: bool, cves: impl IntoIterator<Item = CveFacts>) -> Severity {
    let (mut max, mut exploited) = (None::<f64>, false);
    for f in cves {
        if let Some(s) = f.cvss {
            max = Some(max.map_or(s, |m| m.max(s)));
        }
        exploited |= f.exploited;
    }
    classify(is_security, max, exploited)
}

/// CVSS and exploited flag of the given CVE ids, from the `vulnerabilities` table. Unknown ids are absent.
pub fn load_facts(c: &mut PgConnection, ids: HashSet<String>) -> ApiResult<HashMap<String, CveFacts>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(String, Option<f64>, bool)> = vulnerabilities::table
        .filter(vulnerabilities::cve_id.eq_any(ids.into_iter().collect::<Vec<_>>()))
        .select((vulnerabilities::cve_id, vulnerabilities::cvss, vulnerabilities::exploited))
        .load(c)?;
    Ok(rows.into_iter().map(|(id, cvss, exploited)| (id, CveFacts { cvss, exploited })).collect())
}

/// CVE ids of a `host_packages.cves` JSON array.
pub fn cve_ids(cves: &serde_json::Value) -> Vec<&str> {
    cves.as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default()
}

/// Severity of one pending package row. `extra` carries additional CVE inputs (e.g. Wazuh findings of that host).
pub fn row_severity(is_security: bool, cves: &serde_json::Value, known: &HashMap<String, CveFacts>, extra: &[CveFacts]) -> Severity {
    classify_cves(is_security, cve_ids(cves).into_iter().filter_map(|id| known.get(id).copied()).chain(extra.iter().copied()))
}

/// Wazuh findings (`host_findings`) of the given hosts as extra CVE inputs, keyed by (host, package name). The
/// exploited flag comes from the `vulnerabilities` table; a finding without a score takes the table's score.
pub fn finding_facts(c: &mut PgConnection, host_ids: &[uuid::Uuid]) -> ApiResult<HashMap<(uuid::Uuid, String), Vec<CveFacts>>> {
    use crate::schema::host_findings;
    if host_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(uuid::Uuid, String, String, Option<f64>)> = host_findings::table
        .filter(host_findings::host_id.eq_any(host_ids))
        .select((host_findings::host_id, host_findings::package, host_findings::cve_id, host_findings::cvss))
        .load(c)?;
    let known = load_facts(c, rows.iter().map(|r| r.2.clone()).collect())?;
    let mut out: HashMap<(uuid::Uuid, String), Vec<CveFacts>> = HashMap::new();
    for (host, pkg, cve, f_cvss) in rows {
        let k = known.get(&cve).copied().unwrap_or_default();
        out.entry((host, pkg)).or_default().push(CveFacts { cvss: f_cvss.or(k.cvss), exploited: k.exploited });
    }
    Ok(out)
}
