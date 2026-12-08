//! Integrations API (0.11): Wazuh test, sync, status; findings and agent override of a host.
use super::admin::load_setting;
use crate::audit::{self, Event};
use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::integrations::wazuh::{self, WazuhConfig};
use crate::schema::{host_findings, hosts, vulnerabilities};
use crate::state::AppState;
use actix_web::{web, HttpResponse};
use diesel::prelude::*;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize, Default)]
pub struct TestBody {
    /// Unsaved form values; an empty password means "the stored one".
    #[serde(default)]
    wazuh: Option<Value>,
}

/// POST /integrations/wazuh/test: one round trip to the indexer with the form values (or the saved ones).
pub async fn test(state: web::Data<AppState>, user: AuthUser, body: Option<web::Json<TestBody>>) -> ApiResult<HttpResponse> {
    user.require("integrations:write")?;
    let st = state.clone();
    let saved = state.db(move |c| load_setting(c, &st, "integrations")).await?;
    let mut cfg = WazuhConfig::from_setting(&saved);
    if let Some(form) = body.and_then(|b| b.into_inner().wazuh) {
        let mut merged = saved["wazuh"].clone();
        for (k, v) in form.as_object().cloned().unwrap_or_default() {
            if k == "password" && v.as_str().is_none_or(str::is_empty) {
                continue;
            }
            merged[&k] = v;
        }
        wazuh::validate_setting(&json!({ "wazuh": merged }))?;
        cfg = WazuhConfig::from_setting(&json!({ "wazuh": merged }));
    }
    let res = match wazuh::Client::new(cfg) {
        Ok(cl) => cl.test().await,
        Err(e) => Err(e),
    };
    let out = match res {
        Ok((version, agents)) => json!({ "ok": true, "version": version, "agents": agents }),
        Err(e) => json!({ "ok": false, "error": format!("{e:#}") }),
    };
    let ok = out["ok"] == json!(true);
    state.db(move |c| audit::record(c, Event::new(&user.username, "integrations.wazuh_tested").target("integration", "wazuh").details(json!({ "ok": ok })).ip(&user.ip))).await?;
    Ok(HttpResponse::Ok().json(out))
}

async fn status_for(state: &web::Data<AppState>, user: &AuthUser) -> ApiResult<Value> {
    let st = state.clone();
    let u = user.clone();
    state
        .db(move |c| {
            let enabled = WazuhConfig::from_setting(&load_setting(c, &st, "integrations")?).enabled;
            let visible = u.host_ids(c, false)?;
            wazuh::status_json(c, enabled, visible)
        })
        .await
}

/// POST /integrations/wazuh/sync: one sync now. An error from the indexer is reported in the status (`ok: false`).
pub async fn sync(state: web::Data<AppState>, user: AuthUser) -> ApiResult<HttpResponse> {
    user.require("integrations:write")?;
    let st = state.clone();
    let cfg = WazuhConfig::from_setting(&state.db(move |c| load_setting(c, &st, "integrations")).await?);
    if !cfg.enabled || cfg.indexer_url.is_empty() {
        return Err(ApiError::Conflict("the Wazuh integration is not enabled (Settings > Integrations)".into()));
    }
    let res = wazuh::sync_now(&state, cfg).await;
    let ok = res.is_ok();
    let u = user.clone();
    state.db(move |c| audit::record(c, Event::new(&u.username, "integrations.wazuh_synced").target("integration", "wazuh").details(json!({ "ok": ok })).ip(&u.ip))).await?;
    Ok(HttpResponse::Ok().json(status_for(&state, &user).await?))
}

/// GET /integrations/wazuh/status
pub async fn status(state: web::Data<AppState>, user: AuthUser) -> ApiResult<HttpResponse> {
    user.require("integrations:read")?;
    Ok(HttpResponse::Ok().json(status_for(&state, &user).await?))
}

/// GET /hosts/{id}/findings: what Wazuh reports for this host (invisible host: 404).
pub async fn host_findings(state: web::Data<AppState>, user: AuthUser, path: web::Path<Uuid>) -> ApiResult<HttpResponse> {
    user.require("hosts:read")?;
    let id = path.into_inner();
    let out = state
        .db(move |c| {
            user.check_host(c, id, false)?;
            let known: i64 = hosts::table.find(id).count().get_result(c)?;
            if known == 0 {
                return Err(ApiError::NotFound("host"));
            }
            type R = (String, String, String, String, Option<f64>, Option<bool>, String, String, chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>);
            let rows: Vec<R> = host_findings::table
                .left_join(vulnerabilities::table.on(vulnerabilities::cve_id.eq(host_findings::cve_id)))
                .filter(host_findings::host_id.eq(id))
                .order((host_findings::cvss.desc().nulls_last(), host_findings::cve_id.asc(), host_findings::package.asc()))
                .select((
                    host_findings::cve_id,
                    host_findings::package,
                    host_findings::installed_version,
                    host_findings::severity,
                    host_findings::cvss,
                    vulnerabilities::exploited.nullable(),
                    host_findings::summary,
                    host_findings::source,
                    host_findings::first_seen,
                    host_findings::last_seen,
                ))
                .load(c)?;
            Ok(json!(rows
                .into_iter()
                .map(|(cve_id, package, installed_version, severity, cvss, exploited, summary, source, first_seen, last_seen)| json!({ "cve_id": cve_id, "package": package, "installed_version": installed_version, "severity": severity, "cvss": cvss, "exploited": exploited.unwrap_or(false), "summary": summary, "source": source, "first_seen": first_seen, "last_seen": last_seen }))
                .collect::<Vec<_>>()))
        })
        .await?;
    Ok(HttpResponse::Ok().json(out))
}

#[derive(Deserialize)]
pub struct AgentBody {
    agent_id: Option<String>,
}

/// PUT /hosts/{id}/wazuh-agent: pin the host to a Wazuh agent id (`null` goes back to matching by host name).
pub async fn set_agent(state: web::Data<AppState>, user: AuthUser, path: web::Path<Uuid>, body: web::Json<AgentBody>) -> ApiResult<HttpResponse> {
    user.require("hosts:write")?;
    let id = path.into_inner();
    let agent = body.into_inner().agent_id.map(|a| a.trim().to_string()).filter(|a| !a.is_empty());
    if agent.as_deref().is_some_and(|a| a.len() > 100 || a.chars().any(|c| c.is_control())) {
        return Err(ApiError::bad("not a valid Wazuh agent id"));
    }
    state
        .db(move |c| {
            user.check_host(c, id, true)?;
            let n = diesel::update(hosts::table.find(id)).set(hosts::wazuh_agent_id.eq(&agent)).execute(c)?;
            if n == 0 {
                return Err(ApiError::NotFound("host"));
            }
            audit::record(c, Event::new(&user.username, "host.wazuh_agent_set").target("host", &id.to_string()).host(id).details(json!({ "agent_id": agent })).ip(&user.ip))
        })
        .await?;
    Ok(HttpResponse::NoContent().finish())
}
