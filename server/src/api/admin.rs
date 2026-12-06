use super::name_ok;
use crate::audit::{self, Event};
use crate::auth::{check_password_policy, json_strings, AuthUser};
use crate::crypto::hash_password;
use crate::error::{ApiError, ApiResult};
use crate::models::{Role, User};
use crate::schema::{host_groups, role_group_access, roles, settings, users};
use crate::state::AppState;
use actix_web::{web, HttpResponse};
use chrono::Utc;
use diesel::prelude::*;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

// ------------------------------------------------------------------------ users

pub async fn list_users(state: web::Data<AppState>, user: AuthUser) -> ApiResult<HttpResponse> {
    user.require("users:read")?;
    let (rows, mfa): (Vec<User>, std::collections::HashMap<Uuid, bool>) = state
        .db(|c| {
            let rows: Vec<User> = users::table.order(users::username.asc()).select(User::as_select()).load(c)?;
            let mfa: Vec<(Uuid, bool)> = users::table.select((users::id, users::totp_enabled)).load(c)?;
            Ok((rows, mfa.into_iter().collect()))
        })
        .await?;
    // `two_factor` is added next to the row so the `User` model (shared with other screens) stays unchanged.
    let out: Vec<Value> = rows
        .into_iter()
        .map(|u| {
            let tf = mfa.get(&u.id).copied().unwrap_or(false);
            let mut v = serde_json::to_value(&u).unwrap_or_default();
            v["two_factor"] = json!(tf);
            v
        })
        .collect();
    Ok(HttpResponse::Ok().json(out))
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    #[serde(default)]
    display_name: String,
    email: Option<String>,
    password: String,
    role_id: Uuid,
}

pub async fn create_user(state: web::Data<AppState>, user: AuthUser, body: web::Json<NewUser>) -> ApiResult<HttpResponse> {
    user.require("users:create")?;
    let b = body.into_inner();
    name_ok("username", &b.username)?;
    if b.username.contains(char::is_whitespace) {
        return Err(ApiError::bad("username cannot contain spaces"));
    }
    check_password_policy(&b.password)?;
    let created: User = state
        .db(move |c| {
            ensure_can_assign_role(c, &user, b.role_id)?;
            let u: User = diesel::insert_into(users::table)
                .values((
                    users::username.eq(b.username.trim()),
                    users::display_name.eq(&b.display_name),
                    users::email.eq(&b.email),
                    users::password_hash.eq(hash_password(&b.password)),
                    users::role_id.eq(b.role_id),
                    users::must_change_password.eq(true),
                ))
                .returning(User::as_returning())
                .get_result(c)?;
            audit::record(c, Event::new(&user.username, "user.created").target("user", &u.id.to_string()).details(json!({"username": u.username, "role_id": u.role_id})).ip(&user.ip))?;
            Ok(u)
        })
        .await?;
    Ok(HttpResponse::Created().json(created))
}

#[derive(Deserialize)]
pub struct UserPatch {
    display_name: Option<String>,
    email: Option<String>,
    role_id: Option<Uuid>,
    disabled: Option<bool>,
    password: Option<String>,
}

pub async fn update_user(state: web::Data<AppState>, user: AuthUser, path: web::Path<Uuid>, body: web::Json<UserPatch>) -> ApiResult<HttpResponse> {
    user.require("users:write")?;
    let id = path.into_inner();
    let b = body.into_inner();
    if let Some(p) = &b.password {
        check_password_policy(p)?;
    }
    if id == user.id && (b.disabled == Some(true) || b.role_id.is_some()) {
        return Err(ApiError::bad("you cannot disable yourself or change your own role"));
    }
    let updated: User = state
        .db(move |c| {
            c.transaction::<_, ApiError, _>(|c| {
                if let Some(r) = b.role_id {
                    ensure_can_assign_role(c, &user, r)?;
                }
                if let Some(v) = &b.display_name {
                    diesel::update(users::table.find(id)).set(users::display_name.eq(v)).execute(c)?;
                }
                if let Some(v) = &b.email {
                    diesel::update(users::table.find(id)).set(users::email.eq(v)).execute(c)?;
                }
                if let Some(v) = b.role_id {
                    diesel::update(users::table.find(id)).set(users::role_id.eq(v)).execute(c)?;
                }
                if let Some(v) = b.disabled {
                    diesel::update(users::table.find(id)).set(users::disabled.eq(v)).execute(c)?;
                }
                if let Some(p) = &b.password {
                    diesel::update(users::table.find(id)).set((users::password_hash.eq(hash_password(p)), users::must_change_password.eq(true), users::failed_logins.eq(0), users::locked_until.eq(None::<chrono::DateTime<Utc>>))).execute(c)?;
                }
                let u: User = users::table.find(id).select(User::as_select()).first(c).map_err(|_| ApiError::NotFound("user"))?;
                audit::record(c, Event::new(&user.username, "user.updated").target("user", &id.to_string()).details(json!({"role_id": b.role_id, "disabled": b.disabled, "password_reset": b.password.is_some()})).ip(&user.ip))?;
                Ok(u)
            })
        })
        .await?;
    Ok(HttpResponse::Ok().json(updated))
}

pub async fn delete_user(state: web::Data<AppState>, user: AuthUser, path: web::Path<Uuid>) -> ApiResult<HttpResponse> {
    user.require("users:delete")?;
    let id = path.into_inner();
    if id == user.id {
        return Err(ApiError::bad("you cannot delete yourself"));
    }
    state
        .db(move |c| {
            let n = diesel::delete(users::table.find(id)).execute(c)?;
            if n == 0 {
                return Err(ApiError::NotFound("user"));
            }
            audit::record(c, Event::new(&user.username, "user.deleted").target("user", &id.to_string()).ip(&user.ip))
        })
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

// ------------------------------------------------------------------------ roles

/// A role as the API shows it: its columns plus `group_access` (`[{group_id, access}]`, `read` or `write`).
fn role_json(c: &mut PgConnection, r: &Role) -> ApiResult<Value> {
    let mut v = serde_json::to_value(r).map_err(ApiError::internal)?;
    v["group_access"] = crate::scope::grants_json(c, r.id)?;
    Ok(v)
}

pub async fn list_roles(state: web::Data<AppState>, user: AuthUser) -> ApiResult<HttpResponse> {
    user.require("roles:read")?;
    let out: Vec<Value> = state
        .db(|c| {
            let rows: Vec<Role> = roles::table.order(roles::name.asc()).select(Role::as_select()).load(c)?;
            rows.iter().map(|r| role_json(c, r)).collect::<ApiResult<Vec<_>>>()
        })
        .await?;
    Ok(HttpResponse::Ok().json(out))
}

#[derive(Deserialize, Clone)]
pub struct GroupGrant {
    group_id: Uuid,
    /// `read` or `write` (write implies read).
    access: String,
}

/// The permission catalogue: every resource and the actions the server really checks.
pub async fn role_permissions(user: AuthUser) -> ApiResult<HttpResponse> {
    user.require("roles:read")?;
    let resources: Vec<Value> = crate::auth::PERMISSION_CATALOGUE.iter().map(|(r, a)| json!({"resource": r, "actions": a})).collect();
    Ok(HttpResponse::Ok().json(json!({"resources": resources})))
}

#[derive(Deserialize)]
pub struct RoleBody {
    name: String,
    #[serde(default)]
    description: String,
    permissions: Vec<String>,
    /// Does the role see every machine group (the default)? When false only the groups in `group_access` are reachable.
    #[serde(default = "yes")]
    all_groups: bool,
    #[serde(default)]
    group_access: Vec<GroupGrant>,
}
fn yes() -> bool {
    true
}

fn check_grants(c: &mut PgConnection, user: &AuthUser, all_groups: bool, grants: &[GroupGrant]) -> ApiResult<()> {
    if grants.len() > 500 {
        return Err(ApiError::bad("at most 500 group grants"));
    }
    if let Some(g) = grants.iter().find(|g| !matches!(g.access.as_str(), "read" | "write")) {
        return Err(ApiError::bad(format!("group access must be read or write, not {}", g.access)));
    }
    let mut ids: Vec<Uuid> = grants.iter().map(|g| g.group_id).collect();
    ids.sort();
    ids.dedup();
    if ids.len() != grants.len() {
        return Err(ApiError::bad("a group appears twice in group_access"));
    }
    let found: i64 = host_groups::table.filter(host_groups::id.eq_any(&ids)).count().get_result(c)?;
    if found != ids.len() as i64 {
        return Err(ApiError::bad("group_access names a group that does not exist"));
    }
    // You cannot hand out more reach than you have.
    if all_groups {
        return user.require_all_groups();
    }
    for g in grants {
        let ok = if g.access == "write" { user.group_writable(g.group_id) } else { user.group_visible(g.group_id) };
        if !ok {
            return Err(ApiError::forbidden("you cannot grant access to a group you do not hold"));
        }
    }
    Ok(())
}

fn save_grants(c: &mut PgConnection, role: Uuid, grants: &[GroupGrant]) -> ApiResult<()> {
    diesel::delete(role_group_access::table.filter(role_group_access::role_id.eq(role))).execute(c)?;
    for g in grants {
        diesel::insert_into(role_group_access::table).values((role_group_access::role_id.eq(role), role_group_access::group_id.eq(g.group_id), role_group_access::access.eq(&g.access))).execute(c)?;
    }
    Ok(())
}

fn check_permissions(perms: &[String]) -> ApiResult<()> {
    let re = regex::Regex::new(r"^(\*|[a-z_*]+:[a-z_*]+)$").unwrap();
    if perms.len() > 200 || perms.iter().any(|p| !re.is_match(p)) {
        return Err(ApiError::bad("permissions must look like 'module:action', 'module:*', '*:action' or '*'"));
    }
    Ok(())
}

/// You cannot hand out more than you hold (a pattern is covered only by an equal or broader one).
fn ensure_can_grant(user: &AuthUser, perms: &[String]) -> ApiResult<()> {
    match perms.iter().find(|p| !user.can(p)) {
        Some(p) => Err(ApiError::forbidden(format!("you do not hold permission {p}"))),
        None => Ok(()),
    }
}

/// A user may only be given a role whose permissions the caller already holds.
fn ensure_can_assign_role(c: &mut PgConnection, user: &AuthUser, role_id: Uuid) -> ApiResult<()> {
    let (perms, name, all_groups): (Value, String, bool) = roles::table.find(role_id).select((roles::permissions, roles::name, roles::all_groups)).first(c).map_err(|_| ApiError::bad("unknown role"))?;
    ensure_can_grant(user, &json_strings(&perms))?;
    // ... nor more machine groups than you reach
    let target = crate::scope::Scope::load(c, role_id, all_groups || name == "super_admin")?;
    if !user.all_groups() && (target.all || target.read.iter().any(|g| !user.group_visible(*g)) || target.write.iter().any(|g| !user.group_writable(*g))) {
        return Err(ApiError::forbidden("that role reaches machine groups you do not hold"));
    }
    Ok(())
}

pub async fn create_role(state: web::Data<AppState>, user: AuthUser, body: web::Json<RoleBody>) -> ApiResult<HttpResponse> {
    user.require("roles:create")?;
    let b = body.into_inner();
    name_ok("name", &b.name)?;
    check_permissions(&b.permissions)?;
    ensure_can_grant(&user, &b.permissions)?;
    let out: Value = state
        .db(move |c| {
            c.transaction::<_, ApiError, _>(|c| {
                check_grants(c, &user, b.all_groups, &b.group_access)?;
                let r: Role = diesel::insert_into(roles::table)
                    .values((roles::name.eq(b.name.trim()), roles::description.eq(&b.description), roles::permissions.eq(json!(b.permissions)), roles::all_groups.eq(b.all_groups)))
                    .returning(Role::as_returning())
                    .get_result(c)?;
                save_grants(c, r.id, &b.group_access)?;
                audit::record(c, Event::new(&user.username, "role.created").target("role", &r.id.to_string()).details(json!({"name": r.name, "permissions": r.permissions, "all_groups": r.all_groups, "group_access": b.group_access.iter().map(|g| json!({"group_id": g.group_id, "access": g.access})).collect::<Vec<_>>()})).ip(&user.ip))?;
                role_json(c, &r)
            })
        })
        .await?;
    Ok(HttpResponse::Created().json(out))
}

pub async fn update_role(state: web::Data<AppState>, user: AuthUser, path: web::Path<Uuid>, body: web::Json<RoleBody>) -> ApiResult<HttpResponse> {
    user.require("roles:write")?;
    let id = path.into_inner();
    let b = body.into_inner();
    name_ok("name", &b.name)?;
    check_permissions(&b.permissions)?;
    ensure_can_grant(&user, &b.permissions)?;
    let out: Value = state
        .db(move |c| {
            c.transaction::<_, ApiError, _>(|c| {
                let builtin: bool = roles::table.find(id).select(roles::builtin).first(c).map_err(|_| ApiError::NotFound("role"))?;
                if builtin {
                    return Err(ApiError::bad("built-in roles cannot be edited; create a custom role instead"));
                }
                check_grants(c, &user, b.all_groups, &b.group_access)?;
                let r: Role = diesel::update(roles::table.find(id)).set((roles::name.eq(b.name.trim()), roles::description.eq(&b.description), roles::permissions.eq(json!(b.permissions)), roles::all_groups.eq(b.all_groups))).returning(Role::as_returning()).get_result(c)?;
                save_grants(c, id, &b.group_access)?;
                audit::record(c, Event::new(&user.username, "role.updated").target("role", &id.to_string()).details(json!({"permissions": r.permissions, "all_groups": r.all_groups, "group_access": b.group_access.iter().map(|g| json!({"group_id": g.group_id, "access": g.access})).collect::<Vec<_>>()})).ip(&user.ip))?;
                role_json(c, &r)
            })
        })
        .await?;
    Ok(HttpResponse::Ok().json(out))
}

pub async fn delete_role(state: web::Data<AppState>, user: AuthUser, path: web::Path<Uuid>) -> ApiResult<HttpResponse> {
    user.require("roles:delete")?;
    let id = path.into_inner();
    state
        .db(move |c| {
            let builtin: bool = roles::table.find(id).select(roles::builtin).first(c).map_err(|_| ApiError::NotFound("role"))?;
            if builtin {
                return Err(ApiError::bad("built-in roles cannot be deleted"));
            }
            let assigned: i64 = users::table.filter(users::role_id.eq(id)).count().get_result(c)?;
            if assigned > 0 {
                return Err(ApiError::bad(format!("this role is assigned to {assigned} user(s): move them to another role first")));
            }
            diesel::delete(roles::table.find(id)).execute(c)?;
            audit::record(c, Event::new(&user.username, "role.deleted").target("role", &id.to_string()).ip(&user.ip))
        })
        .await?;
    Ok(HttpResponse::NoContent().finish())
}

// ---------------------------------------------------------------------- settings

/// Settings whose value is encrypted at rest and never returned in clear.
const SECRET_KEYS: &[&str] = &["ai", "integrations"];
const KNOWN_KEYS: &[&str] = &["modules", "ai", "connectivity", "agent", "isolation", "security", "integrations"];

pub fn default_setting(key: &str) -> Value {
    match key {
        "modules" => json!({ "docker": false, "helper_script": false, "portal": false, "portal_updates": false, "notifications": false, "eco": true }),
        "ai" => json!({ "profiles": [], "use": {} }),
        "connectivity" => json!({ "mode": "connected" }),
        "agent" => json!({ "heartbeat_secs": 60 }),
        "security" => json!({ "require_2fa": false }),
        "integrations" => json!({ "wazuh": crate::integrations::wazuh::WazuhConfig::default_json() }),
        "isolation" => serde_json::to_value(croustypatch_common::protocol::IsolationSettings::default()).unwrap_or_default(),
        _ => json!({}),
    }
}

/// Load a setting (decrypting if needed), falling back to its default.
pub fn load_setting(c: &mut PgConnection, state: &AppState, key: &str) -> ApiResult<Value> {
    let row: Option<(Value, bool)> = settings::table.find(key).select((settings::value, settings::encrypted)).first(c).optional()?;
    match row {
        None => Ok(default_setting(key)),
        Some((v, false)) => Ok(normalize(key, v)),
        Some((v, true)) => {
            let ct = v.get("ct").and_then(|x| x.as_str()).ok_or_else(|| ApiError::internal("malformed encrypted setting"))?;
            let plain = state.master.decrypt_string(ct).map_err(ApiError::internal)?;
            serde_json::from_str(&plain).map_err(ApiError::internal).map(|v| normalize(key, v))
        }
    }
}

fn normalize(key: &str, v: Value) -> Value {
    match key {
        "ai" => crate::ai::normalize_setting(&v),
        "integrations" => crate::integrations::wazuh::normalize_setting(&v),
        _ => v,
    }
}

fn mask(key: &str, mut v: Value) -> Value {
    if key == "integrations" {
        if let Some(o) = v.get_mut("wazuh").and_then(|w| w.as_object_mut()) {
            let set = o.get("password").and_then(|k| k.as_str()).is_some_and(|k| !k.is_empty());
            o.insert("password".into(), json!(""));
            o.insert("password_set".into(), json!(set));
        }
    }
    if key == "ai" {
        for p in v.get_mut("profiles").and_then(|p| p.as_array_mut()).into_iter().flatten() {
            if let Some(o) = p.as_object_mut() {
                let set = o.get("api_key").and_then(|k| k.as_str()).is_some_and(|k| !k.is_empty());
                o.insert("api_key".into(), json!(""));
                o.insert("api_key_set".into(), json!(set));
            }
        }
    }
    v
}

pub async fn modules(state: web::Data<AppState>, _user: AuthUser) -> ApiResult<HttpResponse> {
    let st = state.clone();
    let v = state.db(move |c| load_setting(c, &st, "modules")).await?;
    Ok(HttpResponse::Ok().json(v))
}

pub async fn get_settings(state: web::Data<AppState>, user: AuthUser) -> ApiResult<HttpResponse> {
    user.require("settings:read")?;
    let st = state.clone();
    let out = state
        .db(move |c| {
            let mut m = serde_json::Map::new();
            for k in KNOWN_KEYS {
                // the Wazuh URL, user and CA belong to those who may read integrations
                if *k == "integrations" && !user.can("integrations:read") {
                    continue;
                }
                m.insert((*k).into(), mask(k, load_setting(c, &st, k)?));
            }
            Ok(Value::Object(m))
        })
        .await?;
    Ok(HttpResponse::Ok().json(out))
}

pub async fn put_setting(state: web::Data<AppState>, user: AuthUser, path: web::Path<String>, body: web::Json<Value>) -> ApiResult<HttpResponse> {
    let key = path.into_inner();
    user.require(if key == "integrations" { "integrations:write" } else { "settings:write" })?;
    if !KNOWN_KEYS.contains(&key.as_str()) {
        return Err(ApiError::bad("unknown setting"));
    }
    let mut value = body.into_inner();
    if !value.is_object() {
        return Err(ApiError::bad("setting must be a JSON object"));
    }
    validate_setting(&key, &value)?;
    if key == "integrations" {
        // the secret may be left empty (kept), the rest must still be consistent
        crate::integrations::wazuh::validate_setting(&value)?;
    }
    // Agents carry the isolation rules themselves (a double failure isolates the host without asking the server).
    let push_to_agents = key == "isolation" || key == "connectivity";
    let st = state.clone();
    state
        .db(move |c| {
            // offline mode and the Docker module need a local registry (Settings > Docker registries)
            crate::docker_registry::check_setting_change(c, &key, &value)?;
            // An empty api_key in an update means "keep the stored one".
            // Per profile, matched by id. A legacy-shaped body is migrated first.
            if key == "ai" {
                value = crate::ai::normalize_setting(&value);
                let old = load_setting(c, &st, "ai")?;
                for p in value["profiles"].as_array_mut().into_iter().flatten() {
                    let kept = p.get("api_key").and_then(|k| k.as_str()).is_none_or(str::is_empty);
                    if kept {
                        let prev = old["profiles"].as_array().and_then(|a| a.iter().find(|o| o["id"] == p["id"])).and_then(|o| o.get("api_key")).cloned();
                        p["api_key"] = prev.unwrap_or(json!(""));
                    }
                    p.as_object_mut().map(|o| o.remove("api_key_set"));
                }
            }
            if key == "integrations" {
                value = crate::integrations::wazuh::normalize_setting(&value);
                let old = load_setting(c, &st, "integrations")?;
                if value["wazuh"]["password"].as_str().is_none_or(str::is_empty) {
                    value["wazuh"]["password"] = old["wazuh"]["password"].clone();
                }
                if let Some(o) = value["wazuh"].as_object_mut() {
                    o.remove("password_set");
                }
            }
            let encrypted = SECRET_KEYS.contains(&key.as_str());
            let stored = if encrypted { json!({ "ct": st.master.encrypt(value.to_string().as_bytes()) }) } else { value.clone() };
            diesel::insert_into(settings::table)
                .values((settings::key.eq(&key), settings::value.eq(&stored), settings::encrypted.eq(encrypted)))
                .on_conflict(settings::key)
                .do_update()
                .set((settings::value.eq(&stored), settings::encrypted.eq(encrypted), settings::updated_at.eq(Utc::now())))
                .execute(c)?;
            // Log which keys changed, never the values (they may be secrets).
            let fields: Vec<String> = value.as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default();
            audit::record(c, Event::new(&user.username, "settings.updated").target("setting", &key).details(json!({"fields": fields})).ip(&user.ip))
        })
        .await?;
    if push_to_agents {
        for h in state.hub.connected_hosts() {
            crate::modules::push_settings(&state, h).await;
        }
    }
    Ok(HttpResponse::NoContent().finish())
}

fn validate_setting(key: &str, v: &Value) -> ApiResult<()> {
    match key {
        "modules" => {
            let o = v.as_object().unwrap();
            if o.values().any(|x| !x.is_boolean()) {
                return Err(ApiError::bad("module flags must be booleans"));
            }
        }
        "ai" => {
            let n = crate::ai::normalize_setting(v);
            let ps = n["profiles"].as_array().cloned().unwrap_or_default();
            if ps.len() > 20 {
                return Err(ApiError::bad("at most 20 AI profiles"));
            }
            let mut ids = std::collections::HashSet::new();
            for p in &ps {
                let id = p["id"].as_str().unwrap_or("");
                if !ids.insert(id.to_string()) {
                    return Err(ApiError::bad("AI profile ids must be unique"));
                }
                if p["name"].as_str().is_none_or(|n| n.trim().is_empty() || n.len() > 80) {
                    return Err(ApiError::bad("each AI profile needs a name (80 characters at most)"));
                }
                if p.get("enabled").is_some_and(|e| !e.is_boolean()) {
                    return Err(ApiError::bad("AI profile `enabled` must be a boolean"));
                }
                if p["enabled"] == json!(true) && (p["base_url"].as_str().is_none_or(|u| !(u.starts_with("http://") || u.starts_with("https://"))) || p["model"].as_str().is_none_or(|m| m.trim().is_empty())) {
                    return Err(ApiError::bad("an enabled AI profile needs an http(s) base_url and a model"));
                }
            }
            if let Some(m) = n["use"].as_object() {
                if m.values().any(|id| !ids.contains(id.as_str().unwrap_or(""))) {
                    return Err(ApiError::bad("`use` refers to an unknown AI profile"));
                }
            }
        }
        "connectivity" => super::one_of("mode", v.get("mode").and_then(|m| m.as_str()).unwrap_or(""), &["connected", "air_gapped"])?,
        "isolation" => {
            let iso: croustypatch_common::protocol::IsolationSettings = serde_json::from_value(v.clone()).map_err(|_| ApiError::bad("isolation needs keep_ssh (bool), ssh_port (1-65535) and ssh_sources (list)"))?;
            if iso.ssh_port == 0 || iso.ssh_sources.len() > 50 {
                return Err(ApiError::bad("ssh_port must be 1-65535 and ssh_sources at most 50 entries"));
            }
            if let Some(bad) = iso.ssh_sources.iter().find(|s| croustypatch_common::protocol::parse_cidr(s).is_none()) {
                return Err(ApiError::bad(format!("not an address or network: {bad} (e.g. 10.0.10.0/24)")));
            }
        }
        "security" => {
            if !v.get("require_2fa").is_some_and(|b| b.is_boolean()) {
                return Err(ApiError::bad("require_2fa must be a boolean"));
            }
        }
        "agent" => {
            let hb = v.get("heartbeat_secs").and_then(|h| h.as_i64()).unwrap_or(0);
            if !(10..=3600).contains(&hb) {
                return Err(ApiError::bad("heartbeat_secs must be 10..=3600"));
            }
        }
        _ => {}
    }
    Ok(())
}
