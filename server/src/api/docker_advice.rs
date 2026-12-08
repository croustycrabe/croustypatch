//! Docker advisor endpoints (0.11): the deterministic findings for one container, and an optional AI review of its
//! configuration. Both go through the scope of the user (an invisible host is a 404); the AI review is advisory, built
//! from facts only (see `docker_advice::ai_facts`) and kept in `docker_ai_review`, not in `host_packages.meta`, because
//! every agent inventory deletes and rewrites those rows.
use crate::audit::{self, Event};
use crate::auth::AuthUser;
use crate::docker_advice as advice;
use crate::docker_migration;
use crate::error::{ApiError, ApiResult};
use crate::schema::{docker_ai_review, host_packages};
use crate::state::AppState;
use actix_web::{web, HttpResponse};
use chrono::Utc;
use diesel::prelude::*;
use serde_json::{json, Value};
use uuid::Uuid;

fn ai_config(c: &mut PgConnection, st: &AppState) -> Option<crate::ai::AiConfig> {
    crate::api::admin::load_setting(c, st, "ai").ok().and_then(|v| crate::ai::AiConfig::for_use(&v, crate::ai::UseCase::DockerAdvice))
}

/// (image, meta) of one container of a host.
fn load(c: &mut PgConnection, host: Uuid, name: &str) -> ApiResult<(String, Value)> {
    let (version, meta): (String, Value) = host_packages::table
        .filter(host_packages::host_id.eq(host))
        .filter(host_packages::source.eq("docker"))
        .filter(host_packages::name.eq(format!("docker:{name}")))
        .select((host_packages::version, host_packages::meta))
        .first(c)
        .map_err(|_| ApiError::NotFound("container"))?;
    let image = meta.get("image").and_then(|v| v.as_str()).map(str::to_owned).unwrap_or_else(|| version.split(" @").next().unwrap_or("").to_string());
    Ok((image, meta))
}

fn container_name(raw: &str) -> ApiResult<String> {
    let name = raw.trim_start_matches("docker:").to_string();
    if !docker_migration::valid_container(&name) {
        return Err(ApiError::bad("not a container name"));
    }
    Ok(name)
}

/// GET /docker/{host_id}/{container}/advice
pub async fn get(state: web::Data<AppState>, user: AuthUser, path: web::Path<(Uuid, String)>) -> ApiResult<HttpResponse> {
    user.require("hosts:read")?;
    let (host, raw) = path.into_inner();
    let name = container_name(&raw)?;
    let st = state.clone();
    let out = state
        .db(move |c| {
            user.check_host(c, host, false)?;
            let (image, meta) = load(c, host, &name)?;
            let findings = advice::advise(&meta, &image);
            let review: Option<Value> = docker_ai_review::table.find((host, &name)).select(docker_ai_review::review).first(c).optional()?;
            Ok(json!({
                "findings": findings, "update_kind": advice::update_kind(&meta, &image),
                "ai": { "available": ai_config(c, &st).is_some() },
                "ai_review": review,
            }))
        })
        .await?;
    Ok(HttpResponse::Ok().json(out))
}

/// POST /docker/{host_id}/{container}/advice/ai
pub async fn ask_ai(state: web::Data<AppState>, user: AuthUser, path: web::Path<(Uuid, String)>) -> ApiResult<HttpResponse> {
    user.require("hosts:write")?;
    let (host, raw) = path.into_inner();
    let name = container_name(&raw)?;
    let st = state.clone();
    let u = user.clone();
    let n = name.clone();
    let (facts, cfg) = state
        .db(move |c| {
            u.check_host(c, host, true)?;
            let (image, meta) = load(c, host, &n)?;
            let cfg = ai_config(c, &st).ok_or_else(|| ApiError::Conflict("no AI provider is configured or it is switched off: Settings > AI".into()))?;
            let facts = advice::ai_facts(&meta, &image, &advice::advise(&meta, &image));
            audit::record(
                c,
                Event::new(&u.username, "docker.advice_ai_requested")
                    .target("container", &format!("docker:{n}"))
                    .host(host)
                    .ip(&u.ip)
                    .details(json!({ "image": image, "model": cfg.model, "sent": ["image and tag", "mount destinations and kinds", "published ports", "flags (restart, privileged, network mode, user, health check, limits)", "environment variable names (never values)", "the ids of the rule findings"] })),
            )?;
            Ok((facts, cfg))
        })
        .await?;
    let text = crate::ai::complete(&cfg, advice::AI_SYSTEM, &advice::ai_prompt(&facts)).await.map_err(|e| ApiError::Conflict(format!("the AI provider did not answer: {e:#}")))?;
    let review = advice::parse_review(&text).map_err(|e| ApiError::Conflict(format!("the AI did not return a usable review: {e}")))?;
    let stored = json!({ "at": Utc::now(), "model": cfg.model, "text": review.text, "suggestions": review.suggestions });
    let saved = stored.clone();
    state
        .db(move |c| {
            // the host may have been deleted while the model was thinking: nothing to keep then
            diesel::insert_into(docker_ai_review::table)
                .values((docker_ai_review::host_id.eq(host), docker_ai_review::container.eq(&name), docker_ai_review::review.eq(&saved)))
                .on_conflict((docker_ai_review::host_id, docker_ai_review::container))
                .do_update()
                .set((docker_ai_review::review.eq(&saved), docker_ai_review::updated_at.eq(Utc::now())))
                .execute(c)
                .map_err(|_| ApiError::NotFound("host"))?;
            Ok(())
        })
        .await?;
    Ok(HttpResponse::Ok().json(stored))
}
