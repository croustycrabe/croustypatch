//! Docker advisor (0.11): deterministic checks on one container, `update_kind`, and the facts/prompt/answer handling of
//! the optional AI review. Contract: `docs/docker-advice-contract.md`.
//!
//! The checks read what the agent reported in the container's inventory entry: `meta.image`, `meta.pin` and, for agents
//! that have it, `meta.facts`. **A rule that needs a fact is skipped when `meta.facts` is absent** (an older agent):
//! nothing is guessed. The advisor only suggests; the one change CroustyPatch can make itself is the pin task.
//!
//! Nothing here ever sees an environment *value*: the agent sends variable names only, and the model gets those names
//! plus mount destinations and kinds, ports and flags, never a host path, a file content or a value.
use crate::docker_migration;
use serde::Serialize;
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    pub id: &'static str,
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
    /// `null`, `{kind: "pin_tag", tag}` or `{kind: "snippet", yaml}`.
    pub fix: Option<Value>,
}

fn finding(id: &'static str, severity: &'static str, title: &str, detail: impl Into<String>, fix: Option<Value>) -> Finding {
    Finding { id, severity, title: title.into(), detail: detail.into(), fix }
}

fn snippet(yaml: impl Into<String>) -> Option<Value> {
    Some(json!({ "kind": "snippet", "yaml": yaml.into() }))
}

// ------------------------------------------------------------------------------------------------ what an image is

/// The words of the last path component of the repository (`ghcr.io/immich-app/immich-server:v1` gives immich, server);
/// for a bare `server`, `app` or `core` the parent component too (`vaultwarden/server`).
fn words(image: &str) -> Vec<String> {
    let repo = image.split('@').next().unwrap_or(image);
    let repo = match repo.rfind(':') {
        Some(i) if repo.rfind('/').is_none_or(|s| i > s) => &repo[..i],
        _ => repo,
    };
    let repo = repo.to_ascii_lowercase();
    let mut parts = repo.rsplit('/');
    let base = parts.next().unwrap_or("").to_string();
    let split = |s: &str| s.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_owned).collect::<Vec<_>>();
    let mut out = split(&base);
    if matches!(base.as_str(), "server" | "app" | "core") {
        if let Some(p) = parts.next() {
            out.extend(split(p));
        }
    }
    out
}

/// Words that make an image a helper of a database or an application, not the thing that holds data.
const NOT_STATEFUL: &[&str] = &["exporter", "proxy", "operator", "backup", "client", "cli", "manager", "learning", "pgadmin", "pgbouncer", "sidecar"];

fn helper(w: &[String]) -> bool {
    w.iter().any(|x| NOT_STATEFUL.contains(&x.as_str()))
}

/// A database or store of the kinds the advisor knows (for `ports.public_db`).
pub fn is_db(image: &str) -> bool {
    let w = words(image);
    !helper(&w)
        && w.iter().any(|x| {
            matches!(
                x.as_str(),
                "postgres" | "postgresql" | "postgis" | "pgvector" | "pgvecto" | "vectorchord" | "timescale" | "timescaledb" | "mysql" | "mariadb" | "percona" | "mongo" | "mongodb" | "redis" | "valkey" | "keydb" | "dragonfly" | "influxdb" | "elasticsearch" | "opensearch" | "clickhouse" | "couchdb" | "cassandra" | "mssql" | "memcached"
            )
        })
}

/// The directories where a known stateful image keeps what must survive a recreate; None for any other image.
pub fn stateful_dirs(image: &str) -> Option<&'static [&'static str]> {
    let w = words(image);
    if helper(&w) {
        return None;
    }
    let has = |names: &[&str]| w.iter().any(|x| names.contains(&x.as_str()));
    Some(if has(&["postgres", "postgresql", "postgis", "pgvector", "pgvecto", "vectorchord", "timescale", "timescaledb"]) {
        &["/var/lib/postgresql"]
    } else if has(&["mysql", "mariadb", "percona"]) {
        &["/var/lib/mysql"]
    } else if has(&["mongo", "mongodb"]) {
        &["/data/db"]
    } else if has(&["redis", "valkey", "keydb", "dragonfly"]) {
        &["/data"]
    } else if has(&["influxdb"]) {
        &["/var/lib/influxdb", "/var/lib/influxdb2"]
    } else if has(&["elasticsearch"]) {
        &["/usr/share/elasticsearch/data"]
    } else if has(&["opensearch"]) {
        &["/usr/share/opensearch/data"]
    } else if has(&["rabbitmq"]) {
        &["/var/lib/rabbitmq"]
    } else if has(&["minio"]) {
        &["/data"]
    } else if has(&["couchdb"]) {
        &["/opt/couchdb/data"]
    } else if has(&["clickhouse"]) {
        &["/var/lib/clickhouse"]
    } else if has(&["nextcloud"]) {
        &["/var/www/html"]
    } else if has(&["gitea", "forgejo"]) {
        &["/data"]
    } else if has(&["immich"]) {
        &["/usr/src/app/upload", "/data"]
    } else if has(&["vaultwarden"]) {
        &["/data"]
    } else if has(&["grafana"]) {
        &["/var/lib/grafana"]
    } else if has(&["prometheus"]) {
        &["/prometheus", "/etc/prometheus/data"]
    } else {
        return None;
    })
}

// ------------------------------------------------------------------------------------------------ the checks

fn facts_of(meta: &Value) -> Option<&Map<String, Value>> {
    meta.get("facts").and_then(|f| f.as_object()).filter(|f| !f.is_empty())
}

fn s<'a>(f: &'a Map<String, Value>, k: &str) -> &'a str {
    f.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

fn b(f: &Map<String, Value>, k: &str) -> Option<bool> {
    f.get(k).and_then(|v| v.as_bool())
}

fn list<'a>(f: &'a Map<String, Value>, k: &str) -> &'a [Value] {
    f.get(k).and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[])
}

/// The tag of the running image: the agent's own reading when it has one, else what `meta.image` shows.
fn tag_of_container<'a>(meta: &'a Value, image: &'a str) -> &'a str {
    match facts_of(meta).and_then(|f| f.get("image_tag")).and_then(|t| t.as_str()) {
        Some(t) => t,
        None => docker_migration::tag_of(image).unwrap_or(""),
    }
}

/// `meta.pin.tag` when the agent found a version tag with the running image's digest.
pub fn pin_tag(meta: &Value) -> Option<&str> {
    let p = meta.get("pin")?;
    let t = p.get("tag")?.as_str()?;
    (docker_migration::valid_tag(t) && p.get("same_digest").and_then(|v| v.as_bool()) != Some(false)).then_some(t)
}

fn healthcheck_snippet(image: &str) -> String {
    let w = words(image);
    let has = |n: &[&str]| w.iter().any(|x| n.contains(&x.as_str()));
    let test = if has(&["postgres", "postgresql", "postgis", "pgvector", "pgvecto", "vectorchord", "timescale", "timescaledb"]) {
        "[\"CMD-SHELL\", \"pg_isready -U $${POSTGRES_USER:-postgres}\"]"
    } else if has(&["mariadb"]) {
        "[\"CMD\", \"healthcheck.sh\", \"--connect\", \"--innodb_initialized\"]"
    } else if has(&["mysql", "percona"]) {
        "[\"CMD\", \"mysqladmin\", \"ping\", \"-h\", \"localhost\"]"
    } else if has(&["redis", "valkey", "keydb"]) {
        "[\"CMD\", \"redis-cli\", \"ping\"]"
    } else {
        "[\"CMD-SHELL\", \"curl -fsS http://localhost:8080/ || exit 1\"]  # adapt to what this application answers"
    };
    format!("healthcheck:\n  test: {test}\n  interval: 30s\n  timeout: 5s\n  retries: 3\n  start_period: 30s")
}

fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 80 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

fn secret_name(n: &str) -> bool {
    let u = n.to_ascii_uppercase();
    name_ok(n) && !u.ends_with("_FILE") && ["PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY", "PRIVATE_KEY", "ACCESS_KEY"].iter().any(|k| u.contains(k))
}

/// The checks. `meta` is the container's inventory entry (`host_packages.meta`), `image` its image reference.
pub fn advise(meta: &Value, image: &str) -> Vec<Finding> {
    let mut out = vec![];
    let facts = facts_of(meta);
    let pinned_digest = facts.and_then(|f| b(f, "pinned_digest")).unwrap_or(false) || image.contains("@sha256:");

    // tag.floating: readable from the image reference alone, so it works for old agents too
    let tag = tag_of_container(meta, image);
    if !pinned_digest && (tag.is_empty() || tag == "latest") && !image.is_empty() {
        let what = if tag.is_empty() { "has no tag (Docker reads that as `latest`)" } else { "runs the `latest` tag" };
        match pin_tag(meta) {
            Some(t) => out.push(finding(
                "tag.floating",
                "medium",
                "Floating image tag",
                format!("The image {what}: the next pull can bring any version, and a rollback cannot say which one you had. The registry has the version tag `{t}` with exactly the running image: pinning to it changes nothing about what runs."),
                Some(json!({ "kind": "pin_tag", "tag": t })),
            )),
            None => out.push(finding(
                "tag.floating",
                "medium",
                "Floating image tag",
                format!("The image {what}: the next pull can bring any version, and a rollback cannot say which one you had. Pick a version tag of this image and put it in the compose file. No version tag with the same digest was found, so this cannot be pinned automatically."),
                None,
            )),
        }
    }

    // Everything below needs the agent's facts: skipped, not guessed, for an agent that does not send them.
    let Some(f) = facts else { return out };
    let dirs = stateful_dirs(image);
    let mounts = list(f, "mounts");
    let dest_of = |m: &Value| m.get("dest").and_then(|d| d.as_str()).unwrap_or("").to_string();
    let kind_of = |m: &Value| m.get("source_kind").and_then(|d| d.as_str()).unwrap_or("").to_string();
    let type_of = |m: &Value| m.get("type").and_then(|d| d.as_str()).unwrap_or("").to_string();
    let is_sock = |m: &Value| dest_of(m).ends_with("docker.sock");
    let anonymous = |m: &Value| type_of(m) == "volume" && kind_of(m) == "anonymous";
    let persistent = |m: &Value| (type_of(m) == "volume" || type_of(m) == "bind") && kind_of(m) != "anonymous" && m.get("rw").and_then(|r| r.as_bool()).unwrap_or(true) && !is_sock(m);
    let has_anon = mounts.iter().any(anonymous);
    let has_persistent = mounts.iter().any(persistent);
    let covers = |dest: &str, dir: &str| dest == dir || dest.strip_prefix(dir).is_some_and(|r| r.starts_with('/'));
    let data_persisted = |d: &[&str]| mounts.iter().filter(|m| persistent(m)).any(|m| d.iter().any(|dir| covers(&dest_of(m), dir)));

    let mut storage_none = false;
    if let Some(d) = dirs {
        if !data_persisted(d) {
            storage_none = true;
            let anon_note = if has_anon { " Its data is only on an anonymous volume, which has no name: it is easy to lose track of and is orphaned when the container is recreated." } else { "" };
            let vol = format!("{}_data", words(image).first().cloned().unwrap_or_else(|| "app".into()));
            out.push(finding(
                "storage.none",
                "high",
                "No persistent storage for the data of a stateful image",
                format!("This image keeps its data in {}; no named volume or bind mount covers it, so removing or recreating the container loses the data.{anon_note}", d.join(" or ")),
                snippet(format!("volumes:\n  - {vol}:{}\n\n# and at the top level of the compose file:\nvolumes:\n  {vol}:", d[0])),
            ));
        }
    } else if has_anon && !has_persistent {
        storage_none = true;
        out.push(finding(
            "storage.none",
            "medium",
            "Only anonymous volumes",
            "Every volume of this container is anonymous (no name, no host path): the data is orphaned when the container is recreated. If the container holds anything worth keeping, give it a named volume or a bind mount.",
            snippet("volumes:\n  - app_data:/path/in/the/container\n\n# and at the top level of the compose file:\nvolumes:\n  app_data:"),
        ));
    }
    if has_anon && !storage_none {
        out.push(finding(
            "storage.anonymous",
            "low",
            "Anonymous volume",
            "A volume without a name was created for this container (often by the image's VOLUME instruction). It is orphaned when the container is recreated; name it in the compose file if it holds anything you need.",
            None,
        ));
    }

    if matches!(s(f, "restart"), "" | "no") {
        out.push(finding("restart.none", "low", "No restart policy", "After a reboot or a crash of the Docker daemon this container stays down.", snippet("restart: unless-stopped")));
    }
    if b(f, "healthcheck") == Some(false) {
        out.push(finding("health.none", "low", "No health check", "Without a health check Docker (and CroustyPatch's post-update probe) only knows that the process runs, not that it works.", snippet(healthcheck_snippet(image))));
    }
    if b(f, "privileged") == Some(true) {
        out.push(finding("privileged", "high", "Privileged container", "A privileged container has nearly the same access as root on the host. Remove `privileged: true` and add only the capabilities (`cap_add`) or devices it needs.", None));
    }
    if b(f, "docker_sock") == Some(true) || mounts.iter().any(is_sock) {
        out.push(finding("docker_sock", "high", "Docker socket mounted", "Whoever controls this container controls the Docker daemon, which means root on the host. Mount the socket read-only through a socket proxy that allows only what is needed, or drop the mount.", None));
    }
    if s(f, "network_mode") == "host" {
        out.push(finding("net.host", "medium", "Host network", "The container shares the host's network stack: every port it opens is exposed on the host and there is no network isolation. Use a bridge network with published ports unless the application needs the host network.", None));
    }
    if matches!(s(f, "user"), "" | "root" | "0" | "0:0" | "root:root") {
        out.push(finding(
            "user.root",
            "low",
            "Runs as root",
            "The main process runs as root inside the container. If the image supports it, run it as an unprivileged user (some images need root at start and drop it themselves: check the image's documentation).",
            snippet("user: \"1000:1000\"   # a user that owns the mounted data"),
        ));
    }
    if is_db(image) {
        let exposed: Vec<(u64, u64, String)> = list(f, "ports")
            .iter()
            .filter(|p| matches!(p.get("host_ip").and_then(|i| i.as_str()).unwrap_or(""), "" | "0.0.0.0" | "::" | "[::]"))
            .filter_map(|p| Some((p.get("host")?.as_u64()?, p.get("container")?.as_u64()?, p.get("proto").and_then(|x| x.as_str()).unwrap_or("tcp").to_string())))
            .collect();
        if let Some((host, cport, _)) = exposed.first() {
            let all = exposed.iter().map(|(h, _, p)| format!("{h}/{p}")).collect::<Vec<_>>().join(", ");
            out.push(finding(
                "ports.public_db",
                "high",
                "Database published on every interface",
                format!("A database port ({all}) is published on all the host's addresses: anything that can reach the host can try to log in. Bind it to 127.0.0.1, or do not publish it and let the other containers use the Docker network."),
                snippet(format!("ports:\n  - \"127.0.0.1:{host}:{cport}\"")),
            ));
        }
    }
    if !pinned_digest && b(f, "pinned_digest") == Some(false) {
        out.push(finding("digest.unpinned", "info", "Image not pinned by digest", "A tag can be moved by its publisher. Pinning the digest (`image: name:tag@sha256:...`) makes the image immutable, at the price of updating it by hand or through CroustyPatch's version updates.", None));
    }
    if b(f, "memory_limit") == Some(false) && b(f, "cpu_limit") == Some(false) {
        out.push(finding("limits.none", "info", "No memory or CPU limit", "A runaway container can use all the memory of the host and get other services killed. A memory limit is the one that matters most.", snippet("mem_limit: 1g\ncpus: 1.0")));
    }
    let secrets: Vec<&str> = list(f, "env_names").iter().filter_map(|n| n.as_str()).filter(|n| secret_name(n)).take(10).collect();
    if !secrets.is_empty() {
        out.push(finding(
            "env.inline_secrets",
            "info",
            "Secrets passed as environment variables",
            format!("Variables that look like secrets ({}) are set in the container's environment, where `docker inspect` shows them to anyone with Docker access. Where the image supports a `_FILE` variant, use it with a Docker secret or a file. Values are never read by CroustyPatch.", secrets.join(", ")),
            None,
        ));
    }
    out
}

pub fn counts(findings: &[Finding]) -> Value {
    let n = |sev: &str| findings.iter().filter(|f| f.severity == sev).count();
    json!({ "high": n("high"), "medium": n("medium"), "low": n("low"), "info": n("info") })
}

// ------------------------------------------------------------------------------------------------ update_kind

/// `migration` only when the update is a database's next major (the new image cannot open the old data), which is what
/// the migration console is for and what the plain version path (`create_retag_tasks`) refuses; everything else, every
/// ordinary version bump and every container without a known newer version, is `version`.
///
/// It reuses `docker_migration` for the PostgreSQL case: the same major (`pg_move` = `SameMajor`, as with TimescaleDB's
/// own version moving inside one `pgNN`) is a plain version change even when the registry check called it a major.
pub fn update_kind(meta: &Value, image: &str) -> &'static str {
    let Some(tag) = meta.pointer("/latest/tag").and_then(|t| t.as_str()) else { return "version" };
    if meta.pointer("/latest/major").and_then(|m| m.as_bool()) != Some(true) || !croustypatch_common::model::is_database_image(image) {
        return "version";
    }
    if docker_migration::family(image) == docker_migration::Family::Postgres && !docker_migration::is_supabase(image) {
        let ctx = docker_migration::Ctx { container: String::new(), image: image.to_string(), to_tag: tag.to_string(), project: None, service: None, compose_dir: None, compose_files: vec![] };
        if docker_migration::pg_move(&ctx) == docker_migration::PgMove::SameMajor {
            return "version";
        }
    }
    "migration"
}

// ------------------------------------------------------------------------------------------------ the AI review

pub const AI_SYSTEM: &str = "You review the configuration of ONE Docker container for a system administrator. You receive only facts: the image \
reference and tag, mount destinations and kinds, published ports, flags (restart policy, privileged, network mode, user, health check, \
limits) and the NAMES of the environment variables (never their values), plus the ids of the findings a rule engine already made. Add what the \
rules cannot see (for instance the right data directory or health check for this image, or a hardening step that suits it). \
Do not repeat the findings. You only advise: a person decides. Do not ask for secrets and do not invent values. \
Answer with ONE JSON object and nothing else: {\"summary\": \"plain text, at most 8 sentences\", \"suggestions\": [up to 5 of \
{\"title\": \"short\", \"detail\": \"plain text, at most 3 sentences\", \"yaml\": \"optional docker compose snippet, at most 15 lines, or empty\"}]}.";

fn graphic(s: &str, max: usize) -> String {
    s.chars().filter(|c| c.is_ascii_graphic()).take(max).collect()
}

/// The only things the model is told. Mount sources (host paths) are left out, environment variables are names only
/// (and a "name" that is not a plain identifier is dropped, in case an agent sent `NAME=value` by mistake), and neither
/// the container's name nor the host's is included.
pub fn ai_facts(meta: &Value, image: &str, findings: &[Finding]) -> Value {
    let mut out = json!({
        "image": graphic(image, 300),
        "image_tag": graphic(tag_of_container(meta, image), 128),
        "rule_findings": findings.iter().map(|f| json!({ "id": f.id, "severity": f.severity })).collect::<Vec<_>>(),
        "facts_available": false,
    });
    let Some(f) = facts_of(meta) else { return out };
    out["facts_available"] = json!(true);
    for k in ["restart", "network_mode", "user"] {
        out[k] = json!(graphic(s(f, k), 80));
    }
    for k in ["privileged", "healthcheck", "read_only_rootfs", "docker_sock", "memory_limit", "cpu_limit", "pinned_digest"] {
        if let Some(v) = b(f, k) {
            out[k] = json!(v);
        }
    }
    let text = |m: &Value, k: &str| m.get(k).and_then(|d| d.as_str()).unwrap_or("").to_string();
    out["cap_add"] = json!(list(f, "cap_add").iter().filter_map(|c| c.as_str()).filter(|c| name_ok(c)).take(30).collect::<Vec<_>>());
    out["mounts"] = json!(list(f, "mounts")
        .iter()
        .take(40)
        .map(|m| json!({ "dest": graphic(&text(m, "dest"), 200), "type": graphic(&text(m, "type"), 10), "rw": m.get("rw").and_then(|r| r.as_bool()).unwrap_or(true), "source_kind": graphic(&text(m, "source_kind"), 10) }))
        .collect::<Vec<_>>());
    out["ports"] = json!(list(f, "ports")
        .iter()
        .take(40)
        .map(|p| json!({
            "host_ip": text(p, "host_ip").chars().filter(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '[' | ']')).take(45).collect::<String>(),
            "host": p.get("host").and_then(|h| h.as_u64()), "container": p.get("container").and_then(|h| h.as_u64()),
            "proto": text(p, "proto").chars().filter(|c| c.is_ascii_alphabetic()).take(5).collect::<String>(),
        }))
        .collect::<Vec<_>>());
    out["env_names"] = json!(list(f, "env_names").iter().filter_map(|n| n.as_str()).filter(|n| name_ok(n)).take(60).collect::<Vec<_>>());
    out
}

/// The text of the request: the facts as JSON, nothing else.
pub fn ai_prompt(facts: &Value) -> String {
    serde_json::to_string_pretty(facts).unwrap_or_default()
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Suggestion {
    pub title: String,
    pub detail: String,
    /// A compose snippet, or empty.
    pub yaml: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Review {
    pub text: String,
    pub suggestions: Vec<Suggestion>,
}

const MAX_TEXT: usize = 1500;
const MAX_YAML: usize = 1200;

/// Plain text: no control characters (newlines kept), no markdown fences, at most one blank line in a row, bounded.
fn clean_block(s: &str, max_chars: usize, max_lines: usize) -> String {
    let mut lines: Vec<String> = vec![];
    for l in s.replace('\r', "").lines() {
        let l: String = l.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        let l = l.trim_end().to_string();
        if l.trim_start().starts_with("```") {
            continue;
        }
        if l.is_empty() && lines.last().is_none_or(|p| p.is_empty()) {
            continue;
        }
        lines.push(l);
    }
    lines.truncate(max_lines);
    lines.join("\n").trim().chars().take(max_chars).collect()
}

fn one_line(s: &str, max: usize) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(max).collect()
}

/// Validate what the model answered. A JSON object is used field by field (bounded, cleaned); text that is not JSON is
/// kept as a plain review without suggestions; an answer with nothing usable in it is an error.
pub fn parse_review(raw: &str) -> Result<Review, String> {
    let json_obj = raw.find('{').zip(raw.rfind('}')).filter(|(a, z)| a < z).and_then(|(a, z)| serde_json::from_str::<Value>(&raw[a..=z]).ok()).filter(|v| v.is_object());
    let Some(v) = json_obj else {
        let text = clean_block(raw, MAX_TEXT, 30);
        return if text.is_empty() { Err("the answer is empty".into()) } else { Ok(Review { text, suggestions: vec![] }) };
    };
    let text_of = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|t| clean_block(t, MAX_TEXT, 30)).unwrap_or_default();
    let mut text = text_of("summary");
    if text.is_empty() {
        text = text_of("text");
    }
    let suggestions: Vec<Suggestion> = v
        .get("suggestions")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| {
                    let title = one_line(s.get("title")?.as_str()?, 120);
                    let detail = clean_block(s.get("detail").and_then(|d| d.as_str()).unwrap_or(""), 600, 8);
                    let yaml = clean_block(s.get("yaml").and_then(|d| d.as_str()).unwrap_or(""), MAX_YAML, 15);
                    (!title.is_empty()).then_some(Suggestion { title, detail, yaml })
                })
                .take(5)
                .collect()
        })
        .unwrap_or_default();
    if text.is_empty() && suggestions.is_empty() {
        return Err("the answer has no summary and no suggestion".into());
    }
    Ok(Review { text, suggestions })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|x| x.id).collect()
    }

    /// A healthy container: every rule that needs facts is satisfied.
    fn good() -> Value {
        json!({ "image": "nginx:1.27", "facts": {
            "restart": "unless-stopped", "privileged": false, "network_mode": "bridge", "user": "1000:1000", "healthcheck": true, "cap_add": [], "read_only_rootfs": false, "docker_sock": false,
            "mounts": [], "ports": [], "env_names": [], "memory_limit": true, "cpu_limit": true, "image_tag": "1.27", "pinned_digest": true } })
    }

    fn with(mut m: Value, k: &str, v: Value) -> Value {
        m["facts"][k] = v;
        m
    }

    #[test]
    fn a_clean_container_has_no_finding() {
        assert!(advise(&good(), "nginx:1.27").is_empty());
    }

    #[test]
    fn tag_floating_with_and_without_a_pin_and_without_facts() {
        // no facts at all (old agent): readable from the image
        let old = json!({ "image": "nginx:latest" });
        let f = advise(&old, "nginx:latest");
        assert_eq!(ids(&f), vec!["tag.floating"], "only what the image shows");
        assert!(f[0].fix.is_none());
        assert_eq!(ids(&advise(&json!({}), "nginx")), vec!["tag.floating"], "untagged");
        assert!(advise(&json!({}), "nginx:1.27").is_empty());
        assert!(advise(&json!({}), "registry:5000/nginx").iter().any(|f| f.id == "tag.floating"), "a registry port is not a tag");
        // a pin from the agent becomes the fix
        let pinned = json!({ "image": "nginx:latest", "pin": { "tag": "1.27.3", "same_digest": true } });
        assert_eq!(advise(&pinned, "nginx:latest")[0].fix, Some(json!({ "kind": "pin_tag", "tag": "1.27.3" })));
        // an unusable pin tag is not offered
        let bad = json!({ "image": "nginx:latest", "pin": { "tag": "1.27;rm", "same_digest": true } });
        assert!(advise(&bad, "nginx:latest")[0].fix.is_none());
        // a digest pin is not floating
        let d = with(with(good(), "pinned_digest", json!(true)), "image_tag", json!("latest"));
        assert!(advise(&d, "nginx@sha256:abc").is_empty());
    }

    #[test]
    fn rules_that_need_facts_are_skipped_without_them() {
        let old = json!({ "image": "postgres:17" });
        assert!(advise(&old, "postgres:17").is_empty(), "no storage, restart, health, privileged... guess without facts");
        assert!(advise(&json!({ "facts": {} }), "postgres:17").is_empty(), "an empty facts object is no facts");
    }

    #[test]
    fn storage_rules() {
        let pg = |mounts: Value| with(good(), "mounts", mounts);
        let none = advise(&pg(json!([])), "postgres:17");
        assert_eq!(ids(&none), vec!["storage.none"]);
        assert_eq!(none[0].severity, "high");
        assert!(none[0].fix.as_ref().unwrap()["yaml"].as_str().unwrap().contains("/var/lib/postgresql"));
        let ok = |m: Value| advise(&pg(json!([m])), "postgres:17");
        assert!(ok(json!({ "type": "volume", "dest": "/var/lib/postgresql/data", "rw": true, "source_kind": "named" })).is_empty());
        assert!(ok(json!({ "type": "bind", "dest": "/var/lib/postgresql", "rw": true, "source_kind": "path" })).is_empty(), "pg 18 layout");
        assert_eq!(ids(&ok(json!({ "type": "volume", "dest": "/var/lib/postgresql/data", "rw": true, "source_kind": "anonymous" }))), vec!["storage.none"], "anonymous at the data dir");
        assert_eq!(ids(&ok(json!({ "type": "bind", "dest": "/etc/postgresql.conf", "rw": true, "source_kind": "path" }))), vec!["storage.none"], "a config mount is not the data");
        assert_eq!(ids(&ok(json!({ "type": "tmpfs", "dest": "/var/lib/postgresql/data", "rw": true, "source_kind": "" }))), vec!["storage.none"], "tmpfs is not persistent");
        // a stateless image with only an anonymous volume
        let anon = json!([{ "type": "volume", "dest": "/cache", "rw": true, "source_kind": "anonymous" }]);
        let f = advise(&with(good(), "mounts", anon.clone()), "ghcr.io/x/app:1");
        assert_eq!((ids(&f), f[0].severity), (vec!["storage.none"], "medium"));
        // an anonymous volume next to a persistent one is only noted
        let mixed = json!([{ "type": "volume", "dest": "/data", "rw": true, "source_kind": "named" }, anon[0].clone()]);
        assert_eq!(ids(&advise(&with(good(), "mounts", mixed), "ghcr.io/x/app:1")), vec!["storage.anonymous"]);
        // a stateless image with no volume at all is fine
        assert!(advise(&good(), "ghcr.io/x/app:1").is_empty());
        // helpers of a database are not databases
        assert!(advise(&good(), "prometheuscommunity/postgres-exporter:v0.15").is_empty());
        assert!(advise(&good(), "ghcr.io/immich-app/immich-machine-learning:v1").is_empty());
        assert_eq!(ids(&advise(&good(), "ghcr.io/immich-app/immich-server:v1")), vec!["storage.none"]);
        assert_eq!(ids(&advise(&good(), "vaultwarden/server:1.32")), vec!["storage.none"], "the parent component names it");
        assert_eq!(ids(&advise(&good(), "grafana/grafana:11")), vec!["storage.none"]);
        assert!(advise(&good(), "grafana/loki:3").is_empty());
    }

    #[test]
    fn one_rule_each() {
        let one = |k: &str, v: Value| ids(&advise(&with(good(), k, v), "ghcr.io/x/app:1"));
        assert_eq!(one("restart", json!("no")), vec!["restart.none"]);
        assert_eq!(one("restart", json!("")), vec!["restart.none"]);
        assert!(one("restart", json!("on-failure")).is_empty());
        assert_eq!(one("healthcheck", json!(false)), vec!["health.none"]);
        assert_eq!(one("privileged", json!(true)), vec!["privileged"]);
        assert_eq!(one("docker_sock", json!(true)), vec!["docker_sock"]);
        assert_eq!(one("network_mode", json!("host")), vec!["net.host"]);
        assert!(one("network_mode", json!("container:abc")).is_empty());
        for u in ["", "root", "0", "0:0"] {
            assert_eq!(one("user", json!(u)), vec!["user.root"], "{u:?}");
        }
        assert!(one("user", json!("postgres")).is_empty());
        assert_eq!(one("pinned_digest", json!(false)), vec!["digest.unpinned"]);
        assert!(one("memory_limit", json!(false)).is_empty(), "limits.none needs both missing");
        let mut m = with(good(), "memory_limit", json!(false));
        m["facts"]["cpu_limit"] = json!(false);
        assert_eq!(ids(&advise(&m, "ghcr.io/x/app:1")), vec!["limits.none"]);
        // the socket is also found from a mount
        let sock = json!([{ "type": "bind", "dest": "/var/run/docker.sock", "rw": false, "source_kind": "path" }]);
        assert_eq!(ids(&advise(&with(good(), "mounts", sock), "ghcr.io/x/app:1")), vec!["docker_sock"]);
    }

    #[test]
    fn public_database_ports() {
        let db = |ip: &str| {
            let mut m = with(good(), "mounts", json!([{ "type": "volume", "dest": "/var/lib/postgresql/data", "rw": true, "source_kind": "named" }]));
            m["facts"]["ports"] = json!([{ "host_ip": ip, "host": 5432, "container": 5432, "proto": "tcp" }]);
            ids(&advise(&m, "postgres:17"))
        };
        assert_eq!(db("0.0.0.0"), vec!["ports.public_db"]);
        assert_eq!(db(""), vec!["ports.public_db"]);
        assert_eq!(db("::"), vec!["ports.public_db"]);
        assert!(db("127.0.0.1").is_empty());
        // a web server on all interfaces is the normal case
        let mut web = good();
        web["facts"]["ports"] = json!([{ "host_ip": "0.0.0.0", "host": 80, "container": 80, "proto": "tcp" }]);
        assert!(advise(&web, "nginx:1.27").is_empty());
    }

    #[test]
    fn secret_looking_env_names_are_informational_and_files_are_fine() {
        let f = advise(&with(good(), "env_names", json!(["POSTGRES_PASSWORD", "TZ", "DB_PASSWORD_FILE", "API_TOKEN", "X_PASSWORD=hunter2"])), "ghcr.io/x/app:1");
        assert_eq!(ids(&f), vec!["env.inline_secrets"]);
        assert!(f[0].detail.contains("POSTGRES_PASSWORD") && f[0].detail.contains("API_TOKEN") && !f[0].detail.contains("DB_PASSWORD_FILE") && !f[0].detail.contains("hunter2"));
        assert_eq!(f[0].severity, "info");
    }

    #[test]
    fn counts_by_severity() {
        let f = advise(&with(with(good(), "privileged", json!(true)), "restart", json!("no")), "ghcr.io/x/app:1");
        assert_eq!(counts(&f), json!({ "high": 1, "medium": 0, "low": 1, "info": 0 }));
    }

    fn kind(image: &str, latest: Value) -> &'static str {
        update_kind(&json!({ "image": image, "latest": latest }), image)
    }

    #[test]
    fn update_kind_table() {
        // every ordinary version bump
        assert_eq!(kind("nginx:1.27.1", json!({ "tag": "1.27.3", "major": false })), "version");
        assert_eq!(kind("nginx:1.27", json!({ "tag": "1.28", "major": false })), "version");
        assert_eq!(kind("ghcr.io/x/app:v3.3.1", json!({ "tag": "v4.0.0", "major": true })), "version", "a major of a stateless app is still a version change");
        assert_eq!(kind("redis:7.2", json!({ "tag": "8.0", "major": true })), "version", "not a database for the migration console");
        // databases: minor and patch are versions
        assert_eq!(kind("postgres:17.1", json!({ "tag": "17.2", "major": false })), "version");
        assert_eq!(kind("mariadb:11.4", json!({ "tag": "11.4.5", "major": false })), "version");
        // databases: a next major is the console
        assert_eq!(kind("postgres:17-alpine", json!({ "tag": "18-alpine", "major": true })), "migration");
        assert_eq!(kind("mysql:8.4", json!({ "tag": "9.0", "major": true })), "migration");
        assert_eq!(kind("mongo:7", json!({ "tag": "8", "major": true })), "migration");
        assert_eq!(kind("ghcr.io/immich-app/postgres:16-vectorchord0.3", json!({ "tag": "18-vectorchord0.4", "major": true })), "migration");
        assert_eq!(kind("clickhouse/clickhouse-server:24.3", json!({ "tag": "25.1", "major": true })), "migration");
        // the migration templates see the same PostgreSQL major: not a migration
        assert_eq!(kind("timescale/timescaledb:2.16.1-pg16", json!({ "tag": "3.0.0-pg16", "major": true })), "version");
        // supabase has no automatic path, so it is the console (read-only look)
        assert_eq!(kind("supabase/postgres:15.1.0", json!({ "tag": "17.0.0", "major": true })), "migration");
        // nothing newer known
        assert_eq!(update_kind(&json!({ "image": "postgres:17" }), "postgres:17"), "version");
        assert_eq!(kind("postgres:17", json!(null)), "version");
    }

    #[test]
    fn ai_facts_hold_no_value_and_no_host_path() {
        let meta = json!({ "image": "postgres:17", "env": { "POSTGRES_PASSWORD": "hunter2-value" }, "facts": {
            "restart": "no", "user": "", "network_mode": "bridge", "privileged": false,
            "mounts": [{ "type": "bind", "dest": "/var/lib/postgresql/data", "rw": true, "source_kind": "path", "source": "/srv/secret-dir/pg" }],
            "ports": [{ "host_ip": "0.0.0.0", "host": 5432, "container": 5432, "proto": "tcp" }],
            "env_names": ["POSTGRES_PASSWORD", "POSTGRES_PASSWORD=hunter2-value", "has space"] } });
        let f = ai_facts(&meta, "postgres:17", &advise(&meta, "postgres:17"));
        let text = ai_prompt(&f);
        assert!(!text.contains("hunter2-value") && !text.contains("secret-dir"), "{text}");
        assert!(text.contains("POSTGRES_PASSWORD") && text.contains("/var/lib/postgresql/data"));
        assert_eq!(f["env_names"], json!(["POSTGRES_PASSWORD"]), "a malformed name is dropped");
        assert_eq!(ai_facts(&json!({}), "nginx", &[])["facts_available"], json!(false));
    }

    #[test]
    fn the_review_is_validated_bounded_and_falls_back() {
        let r = parse_review("```json\n{\"summary\": \"Looks fine.\\n\\n\\n\\nMount the data.\", \"suggestions\": [{\"title\": \"Name the volume\", \"detail\": \"d\", \"yaml\": \"```yaml\\nvolumes:\\n  - a:/b\\n```\"}, {\"detail\": \"no title\"}, 7]}\n```").unwrap();
        assert_eq!(r.text, "Looks fine.\n\nMount the data.");
        assert_eq!(r.suggestions.len(), 1, "an entry without a title is dropped");
        assert_eq!(r.suggestions[0].yaml, "volumes:\n  - a:/b", "fences removed");
        // bounds
        let big = json!({ "summary": "x".repeat(10_000), "suggestions": (0..20).map(|i| json!({ "title": format!("t{i}"), "detail": "d".repeat(5000), "yaml": "y: 1\n".repeat(100) })).collect::<Vec<_>>() }).to_string();
        let r = parse_review(&big).unwrap();
        assert!(r.text.chars().count() <= MAX_TEXT && r.suggestions.len() == 5);
        assert!(r.suggestions.iter().all(|s| s.detail.chars().count() <= 600 && s.yaml.lines().count() <= 15 && s.yaml.chars().count() <= MAX_YAML));
        // control characters never get through
        let r = parse_review("{\"summary\": \"a\\u0007b\\u001b[31mc\"}").unwrap();
        assert!(!r.text.chars().any(|c| c.is_control()), "{:?}", r.text);
        // plain text instead of JSON: kept as the review
        assert_eq!(parse_review("Use a named volume.").unwrap(), Review { text: "Use a named volume.".into(), suggestions: vec![] });
        // nothing usable
        assert!(parse_review("").is_err() && parse_review("   ").is_err() && parse_review("{\"summary\": \"\", \"suggestions\": []}").is_err());
    }
}
