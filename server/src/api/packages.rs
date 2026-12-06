//! Fleet-wide package view: which packages are installed where, and which are out of date.
use crate::auth::AuthUser;
use crate::engine::severity::{self, Severity};
use crate::error::ApiResult;
use crate::schema::{host_packages, hosts};
use crate::state::AppState;
use actix_web::{web, HttpResponse};
use diesel::prelude::*;
use diesel::sql_types::{Array, BigInt, Bool, Nullable, Text};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

#[derive(QueryableByName, Serialize)]
struct PackageRow {
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    source: String,
    #[diesel(sql_type = BigInt)]
    hosts: i64,
    #[diesel(sql_type = BigInt)]
    outdated: i64,
    #[diesel(sql_type = Bool)]
    security: bool,
    #[diesel(sql_type = Nullable<Text>)]
    latest: Option<String>,
}

#[derive(Deserialize)]
pub struct PackageQuery {
    q: Option<String>,
    /// Only packages with at least one host needing an update.
    updates: Option<bool>,
    /// 1-based page, and how many rows to a page (default 50, at most 100).
    page: Option<i64>,
    per_page: Option<i64>,
}

#[derive(QueryableByName)]
struct Total {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

/// GET /packages: `{ items, total, page, per_page }`. The most urgent first (outdated, security, spread), then by name.
pub async fn list_packages(state: web::Data<AppState>, user: AuthUser, q: web::Query<PackageQuery>) -> ApiResult<HttpResponse> {
    user.require("hosts:read")?;
    let q = q.into_inner();
    let pattern = format!("%{}%", q.q.as_deref().unwrap_or("").trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
    let only = q.updates.unwrap_or(false);
    let per_page = q.per_page.unwrap_or(50).clamp(1, 100);
    let page = q.page.unwrap_or(1).clamp(1, 1_000_000);
    let (rows, total): (Vec<Value>, i64) = state
        .db(move |c| {
            // a scoped role counts only the packages of the hosts it may see
            let ids = user.host_ids(c, false)?;
            let (scoped, visible) = (ids.is_some(), ids.unwrap_or_default());
            let visible2 = visible.clone();
            let total: Total = diesel::sql_query(
                "SELECT COUNT(*)::bigint AS n FROM (SELECT 1 FROM host_packages WHERE name ILIKE $1 AND ($3 = false OR host_id = ANY($4)) GROUP BY name, source \
                 HAVING ($2 = false OR COUNT(*) FILTER (WHERE candidate IS NOT NULL) > 0)) x",
            )
            .bind::<Text, _>(pattern.clone())
            .bind::<Bool, _>(only)
            .bind::<Bool, _>(scoped)
            .bind::<Array<diesel::sql_types::Uuid>, _>(visible.clone())
            .get_result(c)?;
            let rows = diesel::sql_query(
                "SELECT name, source, COUNT(*)::bigint AS hosts, \
                        (COUNT(*) FILTER (WHERE candidate IS NOT NULL))::bigint AS outdated, \
                        COALESCE(bool_or(is_security) FILTER (WHERE candidate IS NOT NULL), false) AS security, \
                        MAX(candidate) AS latest \
                 FROM host_packages WHERE name ILIKE $1 AND ($3 = false OR host_id = ANY($4)) \
                 GROUP BY name, source \
                 HAVING ($2 = false OR COUNT(*) FILTER (WHERE candidate IS NOT NULL) > 0) \
                 ORDER BY outdated DESC, security DESC, hosts DESC, name ASC, source ASC LIMIT $5 OFFSET $6",
            )
            .bind::<Text, _>(pattern)
            .bind::<Bool, _>(only)
            .bind::<Bool, _>(scoped)
            .bind::<Array<diesel::sql_types::Uuid>, _>(visible)
            .bind::<BigInt, _>(per_page)
            .bind::<BigInt, _>((page - 1) * per_page)
            .load(c)?;
            // severity of the pending rows of the packages on this page, only over the hosts the role may see
            let names: Vec<String> = rows.iter().map(|r: &PackageRow| r.name.clone()).collect();
            let mut pq = host_packages::table.filter(host_packages::name.eq_any(names)).filter(host_packages::candidate.is_not_null()).into_boxed();
            if scoped {
                pq = pq.filter(host_packages::host_id.eq_any(visible2));
            }
            let pending: Vec<(String, String, bool, Value, Uuid)> = pq.select((host_packages::name, host_packages::source, host_packages::is_security, host_packages::cves, host_packages::host_id)).load(c)?;
            let wz = severity::finding_facts(c, &pending.iter().map(|p| p.4).collect::<HashSet<_>>().into_iter().collect::<Vec<_>>())?;
            let facts = severity::load_facts(c, pending.iter().flat_map(|p| severity::cve_ids(&p.3).into_iter().map(str::to_owned)).collect::<HashSet<_>>())?;
            let mut sev: HashMap<(String, String), Severity> = HashMap::new();
            for (name, source, is_sec, cves, host_id) in &pending {
                let s = severity::row_severity(*is_sec, cves, &facts, wz.get(&(*host_id, name.clone())).map(Vec::as_slice).unwrap_or(&[]));
                let e = sev.entry((name.clone(), source.clone())).or_insert(Severity::None);
                *e = (*e).max(s);
            }
            let items: Vec<Value> = rows
                .iter()
                .map(|r| {
                    let mut v = serde_json::to_value(r).unwrap_or_default();
                    v["severity"] = serde_json::json!(sev.get(&(r.name.clone(), r.source.clone())).copied().unwrap_or(Severity::None));
                    v
                })
                .collect();
            Ok((items, total.n))
        })
        .await?;
    Ok(HttpResponse::Ok().json(serde_json::json!({ "items": rows, "total": total, "page": page, "per_page": per_page })))
}

#[derive(Serialize)]
struct PackageHost {
    host_id: Uuid,
    hostname: String,
    version: String,
    candidate: Option<String>,
    is_security: bool,
    cves: Value,
    severity: Severity,
}

/// Every host carrying this package, with its installed and available version.
pub async fn package_hosts(state: web::Data<AppState>, user: AuthUser, path: web::Path<String>) -> ApiResult<HttpResponse> {
    user.require("hosts:read")?;
    let name = path.into_inner();
    let rows: Vec<PackageHost> = state
        .db(move |c| {
            let mut q = host_packages::table.inner_join(hosts::table).filter(host_packages::name.eq(&name)).into_boxed();
            if let Some(ids) = user.host_ids(c, false)? {
                q = q.filter(hosts::id.eq_any(ids));
            }
            let r: Vec<(Uuid, String, String, Option<String>, bool, Value)> = q
                .order((host_packages::candidate.is_null().asc(), hosts::hostname.asc()))
                .select((hosts::id, hosts::hostname, host_packages::version, host_packages::candidate, host_packages::is_security, host_packages::cves))
                .load(c)?;
            let facts = severity::load_facts(c, r.iter().filter(|x| x.3.is_some()).flat_map(|x| severity::cve_ids(&x.5).into_iter().map(str::to_owned)).collect::<HashSet<_>>())?;
            let wz = severity::finding_facts(c, &r.iter().map(|x| x.0).collect::<Vec<_>>())?;
            Ok(r.into_iter()
                .map(|(host_id, hostname, version, candidate, is_security, cves)| {
                    let severity = if candidate.is_some() { severity::row_severity(is_security, &cves, &facts, wz.get(&(host_id, name.clone())).map(Vec::as_slice).unwrap_or(&[])) } else { Severity::None };
                    PackageHost { host_id, hostname, version, candidate, is_security, cves, severity }
                })
                .collect())
        })
        .await?;
    Ok(HttpResponse::Ok().json(rows))
}
