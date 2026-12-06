//! Wazuh integration (0.11). Reads the vulnerability state of the Wazuh **indexer** (OpenSearch, index pattern
//! `wazuh-states-vulnerabilities*`, HTTP basic auth), matches Wazuh agents to hosts and stores the findings per host.
//!
//! Contract: `docs/wazuh-contract.md`. Only exercised against a mock indexer so far, never against a real Wazuh.
use crate::error::{ApiError, ApiResult};
use crate::schema::{host_findings, hosts, settings, vulnerabilities};
use crate::state::AppState;
use actix_web::web;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub const INDEX: &str = "wazuh-states-vulnerabilities*";
pub const PAGE_SIZE: usize = 1000;
/// Safety stop: far above any realistic fleet, protects the server from a runaway index.
pub const MAX_FINDINGS: usize = 2_000_000;
const STATUS_KEY: &str = "integrations_status";

#[derive(Debug, Clone, PartialEq)]
pub struct WazuhConfig {
    pub enabled: bool,
    pub indexer_url: String,
    pub username: String,
    pub password: String,
    pub ca_pem: String,
    pub verify_tls: bool,
    pub interval_minutes: u64,
}

impl WazuhConfig {
    pub fn default_json() -> Value {
        json!({ "enabled": false, "indexer_url": "", "username": "", "password": "", "ca_pem": "", "verify_tls": true, "interval_minutes": 60 })
    }

    /// Read the `wazuh` object of the `integrations` setting, filling in defaults.
    pub fn from_setting(v: &Value) -> Self {
        let w = v.get("wazuh").cloned().unwrap_or_else(|| json!({}));
        let s = |k: &str| w.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        WazuhConfig {
            enabled: w.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false),
            indexer_url: s("indexer_url").trim().trim_end_matches('/').to_string(),
            username: s("username"),
            password: s("password"),
            ca_pem: s("ca_pem"),
            verify_tls: w.get("verify_tls").and_then(|x| x.as_bool()).unwrap_or(true),
            interval_minutes: w.get("interval_minutes").and_then(|x| x.as_u64()).unwrap_or(60).clamp(5, 1440),
        }
    }
}

/// Fill the defaults of the `integrations` setting (so an old or partial value still has every key).
pub fn normalize_setting(v: &Value) -> Value {
    let mut w = WazuhConfig::default_json();
    if let (Some(dst), Some(src)) = (w.as_object_mut(), v.get("wazuh").and_then(|x| x.as_object())) {
        for k in ["enabled", "indexer_url", "username", "password", "ca_pem", "verify_tls", "interval_minutes"] {
            if let Some(x) = src.get(k) {
                dst.insert(k.into(), x.clone());
            }
        }
    }
    json!({ "wazuh": w })
}

/// Validation of the `integrations` setting.
pub fn validate_setting(v: &Value) -> ApiResult<()> {
    let Some(w) = v.get("wazuh") else { return Err(ApiError::bad("integrations needs a `wazuh` object")) };
    let Some(o) = w.as_object() else { return Err(ApiError::bad("`wazuh` must be an object")) };
    for k in ["enabled", "verify_tls"] {
        if o.get(k).is_some_and(|x| !x.is_boolean()) {
            return Err(ApiError::bad(format!("wazuh.{k} must be a boolean")));
        }
    }
    for (k, max) in [("indexer_url", 500), ("username", 200), ("password", 500), ("ca_pem", 64 * 1024)] {
        if o.get(k).is_some_and(|x| x.as_str().is_none_or(|s| s.len() > max)) {
            return Err(ApiError::bad(format!("wazuh.{k} must be a string of at most {max} characters")));
        }
    }
    if let Some(i) = o.get("interval_minutes") {
        if !i.as_u64().is_some_and(|n| (5..=1440).contains(&n)) {
            return Err(ApiError::bad("wazuh.interval_minutes must be 5..=1440"));
        }
    }
    let url = o.get("indexer_url").and_then(|x| x.as_str()).unwrap_or("").trim();
    if !url.is_empty() && !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(ApiError::bad("wazuh.indexer_url must start with https:// or http://"));
    }
    if o.get("enabled") == Some(&json!(true)) && url.is_empty() {
        return Err(ApiError::bad("an enabled Wazuh integration needs an indexer URL"));
    }
    let ca = o.get("ca_pem").and_then(|x| x.as_str()).unwrap_or("");
    if !ca.trim().is_empty() && !ca.contains("-----BEGIN CERTIFICATE-----") {
        return Err(ApiError::bad("wazuh.ca_pem must be a PEM certificate (-----BEGIN CERTIFICATE-----)"));
    }
    Ok(())
}

/// One vulnerability of one package on one Wazuh agent.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub agent_id: String,
    pub agent_name: String,
    pub package: String,
    pub version: String,
    pub cve_id: String,
    /// Lowercase: low, medium, high, critical or unknown.
    pub severity: String,
    pub cvss: Option<f64>,
    pub summary: String,
    pub detected_at: Option<DateTime<Utc>>,
    pub published_at: Option<DateTime<Utc>>,
}

fn text(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for p in path {
        match cur.get(*p) {
            Some(x) => cur = x,
            None => return String::new(),
        }
    }
    cur.as_str().map(str::to_string).unwrap_or_else(|| cur.as_f64().map(|n| n.to_string()).unwrap_or_default())
}

fn when(v: &Value, path: &[&str]) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&text(v, path)).ok().map(|d| d.with_timezone(&Utc))
}

fn cvss_of(v: &Value) -> Option<f64> {
    let s = v.pointer("/vulnerability/score/base")?;
    let n = s.as_f64().or_else(|| s.as_str().and_then(|t| t.parse().ok()))?;
    (0.0..=10.0).contains(&n).then_some(n)
}

fn is_cve(s: &str) -> bool {
    let mut it = s.splitn(3, '-');
    matches!((it.next(), it.next(), it.next()), (Some("CVE"), Some(y), Some(n)) if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) && n.len() >= 4 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse one page of a `_search` response. Hits that miss the agent, package or a well-formed CVE id are skipped.
/// Returns the findings, the `sort` of the last hit (the `search_after` of the next page) and the number of hits.
pub fn parse_page(body: &Value) -> (Vec<Finding>, Option<Value>, usize) {
    let hits = body.pointer("/hits/hits").and_then(|h| h.as_array()).cloned().unwrap_or_default();
    let last = hits.last().and_then(|h| h.get("sort")).cloned();
    let n = hits.len();
    let mut out = Vec::with_capacity(n);
    for h in &hits {
        let Some(s) = h.get("_source") else { continue };
        let cve = text(s, &["vulnerability", "id"]).trim().to_ascii_uppercase();
        let agent_id = text(s, &["agent", "id"]);
        let package = text(s, &["package", "name"]);
        if agent_id.is_empty() || package.is_empty() || !is_cve(&cve) {
            continue;
        }
        let cvss = cvss_of(s);
        let sev = text(s, &["vulnerability", "severity"]).to_ascii_lowercase();
        let severity = match sev.as_str() {
            "low" | "medium" | "high" | "critical" => sev,
            // Wazuh sometimes says "Untriaged" or leaves it empty: fall back on the score
            _ => cvss.map(|c| croustypatch_common::model::RiskLevel::from_cvss(c).as_str().to_ascii_lowercase()).unwrap_or_else(|| "unknown".into()),
        };
        out.push(Finding {
            agent_id,
            agent_name: text(s, &["agent", "name"]),
            package,
            version: text(s, &["package", "version"]),
            cve_id: cve,
            severity,
            cvss,
            summary: text(s, &["vulnerability", "description"]).chars().take(2000).collect(),
            detected_at: when(s, &["vulnerability", "detected_at"]),
            published_at: when(s, &["vulnerability", "published_at"]),
        });
    }
    (out, last, n)
}

/// The request body of one page. Sorted on four keyword fields so that `search_after` is deterministic.
pub fn search_body(after: Option<&Value>) -> Value {
    let mut b = json!({
        "size": PAGE_SIZE,
        "track_total_hits": false,
        "_source": ["agent.id", "agent.name", "package.name", "package.version", "vulnerability.id", "vulnerability.severity", "vulnerability.score.base", "vulnerability.description", "vulnerability.detected_at", "vulnerability.published_at"],
        "query": { "match_all": {} },
        "sort": [ { "agent.id": "asc" }, { "vulnerability.id": "asc" }, { "package.name": "asc" }, { "package.version": "asc" } ],
    });
    if let Some(a) = after {
        b["search_after"] = a.clone();
    }
    b
}

/// Short host name: the part before the first dot, lowercase.
pub fn short_name(n: &str) -> String {
    n.trim().split('.').next().unwrap_or("").to_ascii_lowercase()
}

#[derive(Debug, Default, PartialEq)]
pub struct Matching {
    /// Wazuh agent id -> host
    pub matched: HashMap<String, Uuid>,
    /// Wazuh agent ids that match no host, or ambiguously
    pub unmatched: Vec<String>,
}

/// Match agents `(id, name)` to hosts `(id, hostname, override)`. Order: a host whose override equals the agent id; else
/// the short host names, case-insensitively, among the hosts without an override. Two hosts for one agent, or two agents
/// for one host, are ambiguous: not matched.
pub fn match_agents(hosts: &[(Uuid, String, Option<String>)], agents: &[(String, String)]) -> Matching {
    let mut by_override: HashMap<&str, Vec<Uuid>> = HashMap::new();
    let mut by_name: HashMap<String, Vec<Uuid>> = HashMap::new();
    for (id, name, ov) in hosts {
        match ov.as_deref().map(str::trim).filter(|o| !o.is_empty()) {
            Some(o) => by_override.entry(o).or_default().push(*id),
            None => by_name.entry(short_name(name)).or_default().push(*id),
        }
    }
    let mut cand: Vec<(&String, Option<Uuid>)> = vec![];
    for (aid, aname) in agents {
        let list: Vec<Uuid> = match by_override.get(aid.as_str()) {
            Some(v) => v.clone(),
            None => by_name.get(&short_name(aname)).filter(|_| !short_name(aname).is_empty()).cloned().unwrap_or_default(),
        };
        cand.push((aid, (list.len() == 1).then(|| list[0])));
    }
    let mut claims: HashMap<Uuid, usize> = HashMap::new();
    for (_, h) in &cand {
        if let Some(h) = h {
            *claims.entry(*h).or_default() += 1;
        }
    }
    let mut m = Matching::default();
    for (aid, h) in cand {
        match h {
            Some(h) if claims[&h] == 1 => {
                m.matched.insert(aid.clone(), h);
            }
            _ => m.unmatched.push(aid.clone()),
        }
    }
    m
}

// ------------------------------------------------------------------------------------------------ indexer client

pub struct Client {
    http: reqwest::Client,
    cfg: WazuhConfig,
}

impl Client {
    pub fn new(cfg: WazuhConfig) -> anyhow::Result<Self> {
        if cfg.indexer_url.is_empty() {
            anyhow::bail!("no indexer URL configured");
        }
        let mut b = reqwest::Client::builder().timeout(std::time::Duration::from_secs(60)).user_agent(concat!("croustypatch-server/", env!("CARGO_PKG_VERSION")));
        if !cfg.ca_pem.trim().is_empty() {
            let cert = reqwest::Certificate::from_pem(cfg.ca_pem.as_bytes()).map_err(|e| anyhow::anyhow!("the CA certificate is not valid PEM: {e}"))?;
            b = b.add_root_certificate(cert);
        }
        if !cfg.verify_tls {
            b = b.danger_accept_invalid_certs(true);
        }
        Ok(Client { http: b.build()?, cfg })
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let r = self.http.request(method, format!("{}{}", self.cfg.indexer_url, path));
        if self.cfg.username.is_empty() { r } else { r.basic_auth(&self.cfg.username, Some(&self.cfg.password)) }
    }

    async fn json(r: reqwest::RequestBuilder) -> anyhow::Result<Value> {
        let resp = r.send().await.map_err(|e| anyhow::anyhow!("cannot reach the indexer: {}", short_err(&e)))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            anyhow::bail!("the indexer refused the credentials, or the user may not read {INDEX} (HTTP {})", status.as_u16());
        }
        if !status.is_success() {
            anyhow::bail!("the indexer answered HTTP {}: {}", status.as_u16(), body.chars().take(300).collect::<String>());
        }
        serde_json::from_str(&body).map_err(|_| anyhow::anyhow!("the indexer did not answer JSON (is this the indexer port, usually 9200?)"))
    }

    /// Server version and the number of distinct agents that have findings.
    pub async fn test(&self) -> anyhow::Result<(String, u64)> {
        let root = Self::json(self.req(reqwest::Method::GET, "/")).await?;
        let version = root.pointer("/version/number").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if version.is_empty() {
            anyhow::bail!("the answer does not look like an OpenSearch/Wazuh indexer");
        }
        let agg = json!({ "size": 0, "track_total_hits": false, "aggs": { "agents": { "cardinality": { "field": "agent.id" } } } });
        let r = Self::json(self.req(reqwest::Method::POST, &format!("/{INDEX}/_search")).json(&agg)).await?;
        let agents = r.pointer("/aggregations/agents/value").and_then(|v| v.as_u64()).unwrap_or(0);
        Ok((version, agents))
    }

    /// Every finding, paged with `search_after` (the index can exceed the 10 000-hit window).
    pub async fn fetch_all(&self) -> anyhow::Result<Vec<Finding>> {
        let mut out: Vec<Finding> = vec![];
        let mut after: Option<Value> = None;
        loop {
            let body = search_body(after.as_ref());
            let page = Self::json(self.req(reqwest::Method::POST, &format!("/{INDEX}/_search")).json(&body)).await?;
            if let Some(e) = page.get("error") {
                anyhow::bail!("the indexer reported an error: {}", e.to_string().chars().take(300).collect::<String>());
            }
            let (mut f, last, n) = parse_page(&page);
            out.append(&mut f);
            if out.len() > MAX_FINDINGS {
                anyhow::bail!("more than {MAX_FINDINGS} findings: refusing to continue");
            }
            match last {
                Some(l) if n >= PAGE_SIZE => after = Some(l),
                _ => break,
            }
        }
        Ok(out)
    }
}

fn short_err(e: &reqwest::Error) -> String {
    use std::error::Error;
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(x) = src {
        s = format!("{s}: {x}");
        src = x.source();
    }
    s
}

// ------------------------------------------------------------------------------------------------ storage

/// Result of storing one full sync.
#[derive(Debug, Default)]
pub struct Applied {
    pub findings: usize,
    pub matched_hosts: usize,
    /// (agent id, agent name, findings)
    pub unmatched: Vec<(String, String, usize)>,
}

fn rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Store a complete, successful fetch: upsert the findings of matched hosts, delete the ones no longer reported
/// (stale, or whose host is no longer matched), and upsert the CVE data into `vulnerabilities`.
pub fn apply(c: &mut PgConnection, findings: &[Finding], now: DateTime<Utc>) -> ApiResult<Applied> {
    let host_rows: Vec<(Uuid, String, Option<String>)> = hosts::table.select((hosts::id, hosts::hostname, hosts::wazuh_agent_id)).load(c)?;
    let mut agents: HashMap<String, (String, usize)> = HashMap::new();
    for f in findings {
        let e = agents.entry(f.agent_id.clone()).or_insert_with(|| (f.agent_name.clone(), 0));
        e.1 += 1;
    }
    let mut agent_list: Vec<(String, String)> = agents.iter().map(|(k, v)| (k.clone(), v.0.clone())).collect();
    agent_list.sort();
    let m = match_agents(&host_rows, &agent_list);

    c.transaction::<Applied, ApiError, _>(|c| {
        // dedupe on the primary key; keep the highest score
        let mut rows: HashMap<(Uuid, String, String), &Finding> = HashMap::new();
        for f in findings {
            if let Some(h) = m.matched.get(&f.agent_id) {
                let e = rows.entry((*h, f.cve_id.clone(), f.package.clone())).or_insert(f);
                if f.cvss.unwrap_or(-1.0) > e.cvss.unwrap_or(-1.0) {
                    *e = f;
                }
            }
        }
        let new: Vec<_> = rows
            .iter()
            .map(|((h, cve, pkg), f)| {
                (
                    host_findings::host_id.eq(*h),
                    host_findings::cve_id.eq(cve.clone()),
                    host_findings::package.eq(pkg.clone()),
                    host_findings::installed_version.eq(f.version.clone()),
                    host_findings::severity.eq(f.severity.clone()),
                    host_findings::cvss.eq(f.cvss),
                    host_findings::summary.eq(f.summary.clone()),
                    host_findings::source.eq("wazuh"),
                    host_findings::first_seen.eq(f.detected_at.unwrap_or(now)),
                    host_findings::last_seen.eq(now),
                )
            })
            .collect();
        for chunk in new.chunks(2000) {
            diesel::insert_into(host_findings::table)
                .values(chunk)
                .on_conflict((host_findings::host_id, host_findings::cve_id, host_findings::package))
                .do_update()
                .set((
                    host_findings::installed_version.eq(diesel::upsert::excluded(host_findings::installed_version)),
                    host_findings::severity.eq(diesel::upsert::excluded(host_findings::severity)),
                    host_findings::cvss.eq(diesel::upsert::excluded(host_findings::cvss)),
                    host_findings::summary.eq(diesel::upsert::excluded(host_findings::summary)),
                    host_findings::source.eq("wazuh"),
                    host_findings::last_seen.eq(now),
                ))
                .execute(c)?;
        }
        diesel::delete(host_findings::table.filter(host_findings::source.eq("wazuh")).filter(host_findings::last_seen.lt(now))).execute(c)?;

        // CVE data of record: one row per CVE, the highest score and severity seen
        let mut cves: HashMap<&str, (Option<f64>, &str, &str, Option<DateTime<Utc>>)> = HashMap::new();
        for ((_, cve, _), f) in &rows {
            let e = cves.entry(cve.as_str()).or_insert((f.cvss, f.severity.as_str(), f.summary.as_str(), f.published_at));
            if f.cvss.unwrap_or(-1.0) > e.0.unwrap_or(-1.0) {
                e.0 = f.cvss;
            }
            if rank(&f.severity) > rank(e.1) {
                e.1 = f.severity.as_str();
            }
            if e.2.is_empty() {
                e.2 = f.summary.as_str();
            }
            if e.3.is_none() {
                e.3 = f.published_at;
            }
        }
        for (cve, (cvss, sev, summary, published)) in cves {
            use diesel::query_dsl::methods::FilterDsl;
            let ins = diesel::insert_into(vulnerabilities::table).values((
                vulnerabilities::cve_id.eq(cve),
                vulnerabilities::cvss.eq(cvss),
                vulnerabilities::severity.eq(sev),
                vulnerabilities::summary.eq(summary),
                vulnerabilities::published_at.eq(published),
                vulnerabilities::source.eq("wazuh"),
            ));
            // Wazuh wins over `agent` rows; a feed import (any other source) is left alone. An unscored finding
            // never erases a score that is already known.
            let target = vulnerabilities::source.eq_any(["agent", "wazuh"]);
            match cvss {
                Some(_) => FilterDsl::filter(
                    ins.on_conflict(vulnerabilities::cve_id).do_update().set((vulnerabilities::cvss.eq(cvss), vulnerabilities::severity.eq(sev), vulnerabilities::summary.eq(summary), vulnerabilities::published_at.eq(published), vulnerabilities::source.eq("wazuh"), vulnerabilities::updated_at.eq(now))),
                    target,
                )
                .execute(c)?,
                None => FilterDsl::filter(ins.on_conflict(vulnerabilities::cve_id).do_update().set((vulnerabilities::source.eq("wazuh"), vulnerabilities::updated_at.eq(now))), target).execute(c)?,
            };
        }
        let matched_hosts: HashSet<Uuid> = rows.keys().map(|k| k.0).collect();
        let unmatched: Vec<(String, String, usize)> = m.unmatched.iter().map(|a| (a.clone(), agents[a].0.clone(), agents[a].1)).collect();
        Ok(Applied { findings: rows.len(), matched_hosts: matched_hosts.len(), unmatched })
    })
}

// ------------------------------------------------------------------------------------------------ status

pub fn load_status(c: &mut PgConnection) -> ApiResult<Value> {
    let v: Option<Value> = settings::table.find(STATUS_KEY).select(settings::value).first(c).optional()?;
    Ok(v.unwrap_or_else(|| json!({ "last_sync_at": null, "ok": null, "error": "", "unmatched_agents": [] })))
}

fn save_status(c: &mut PgConnection, v: &Value) -> ApiResult<()> {
    diesel::insert_into(settings::table)
        .values((settings::key.eq(STATUS_KEY), settings::value.eq(v), settings::encrypted.eq(false)))
        .on_conflict(settings::key)
        .do_update()
        .set((settings::value.eq(v), settings::updated_at.eq(Utc::now())))
        .execute(c)?;
    Ok(())
}

/// The status object of the API. Counts are limited to the hosts the caller may see (`visible`, `None` = all); the
/// unmatched agents belong to no host, hence to no group, so only all-groups roles get them.
pub fn status_json(c: &mut PgConnection, enabled: bool, visible: Option<Vec<Uuid>>) -> ApiResult<Value> {
    let st = load_status(c)?;
    let mut q = host_findings::table.filter(host_findings::source.eq("wazuh")).into_boxed();
    if let Some(ids) = &visible {
        q = q.filter(host_findings::host_id.eq_any(ids.clone()));
    }
    let rows: Vec<Uuid> = q.select(host_findings::host_id).load(c)?;
    let matched: HashSet<Uuid> = rows.iter().copied().collect();
    Ok(json!({
        "enabled": enabled,
        "last_sync_at": st["last_sync_at"],
        "ok": st["ok"],
        "error": st["error"],
        "findings": rows.len(),
        "matched_hosts": matched.len(),
        "unmatched_agents": if visible.is_none() { st["unmatched_agents"].clone() } else { json!([]) },
    }))
}

/// Run one sync: fetch, then store. A failed fetch changes no finding; it only records the error.
pub async fn sync_now(state: &web::Data<AppState>, cfg: WazuhConfig) -> Result<(), String> {
    let started = Utc::now();
    let fetched = match Client::new(cfg) {
        Ok(cl) => cl.fetch_all().await,
        Err(e) => Err(e),
    };
    let result: Result<Applied, String> = match fetched {
        Err(e) => Err(format!("{e:#}")),
        Ok(f) => state.db(move |c| apply(c, &f, started)).await.map_err(|e| format!("{e:?}")),
    };
    let prev = state.db(load_status).await.unwrap_or_else(|_| json!({}));
    let status = match &result {
        Ok(a) => json!({
            "last_sync_at": started, "ok": true, "error": "",
            "unmatched_agents": a.unmatched.iter().map(|(id, name, n)| json!({ "id": id, "name": name, "findings": n })).collect::<Vec<_>>(),
        }),
        Err(e) => json!({ "last_sync_at": started, "ok": false, "error": e.chars().take(500).collect::<String>(), "unmatched_agents": prev["unmatched_agents"].clone() }),
    };
    let _ = state.db(move |c| save_status(c, &status)).await;
    result.map(|_| ())
}

/// Is a periodic sync due? (`interval_minutes` since the last attempt, failures included, so a broken indexer is not hammered.)
pub fn due(last: Option<DateTime<Utc>>, interval_minutes: u64, now: DateTime<Utc>) -> bool {
    last.is_none_or(|l| (now - l).num_minutes() >= interval_minutes as i64)
}

/// Called by the scheduler every tick: sync when the integration is enabled and due.
pub async fn tick(state: &web::Data<AppState>) {
    static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if RUNNING.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    tick_inner(state).await;
    RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
}

async fn tick_inner(state: &web::Data<AppState>) {
    let st = state.clone();
    let Ok((cfg, status)) = state.db(move |c| Ok((WazuhConfig::from_setting(&crate::api::admin::load_setting(c, &st, "integrations")?), load_status(c)?))).await else { return };
    if !cfg.enabled || cfg.indexer_url.is_empty() {
        return;
    }
    let last = status["last_sync_at"].as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&Utc));
    if !due(last, cfg.interval_minutes, Utc::now()) {
        return;
    }
    if let Err(e) = sync_now(state, cfg).await {
        tracing::warn!(error = %e, "wazuh sync failed");
    }
}
