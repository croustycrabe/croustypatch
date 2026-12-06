//! Docker advisor inputs (0.11.0 contract): `meta.facts` from `docker inspect`, and `meta.pin` for floating tags.
use croustypatch_agent::modules::{docker, registry};
use serde_json::{json, Value};

const SECRET: &str = "s3cr3t-value-that-must-never-leave";

fn postgres() -> Value {
    json!({
        "Name": "/db", "Image": "sha256:1111", "Mounts": [
            { "Type": "volume", "Name": "pgdata", "Source": "/var/lib/docker/volumes/pgdata/_data", "Destination": "/var/lib/postgresql/data", "Driver": "local", "RW": true },
            { "Type": "volume", "Name": "a".repeat(64), "Source": "/var/lib/docker/volumes/x/_data", "Destination": "/tmp/scratch", "RW": true }
        ],
        "Config": { "Image": "postgres:16.4", "User": "", "Env": [format!("POSTGRES_PASSWORD={SECRET}"), "PATH=/usr/bin", "NOEQUALS"],
            "Cmd": ["postgres", "-c", format!("password={SECRET}")], "Labels": { "secret": SECRET },
            "Healthcheck": { "Test": ["CMD-SHELL", "pg_isready"], "Interval": 30000000000i64 } },
        "HostConfig": { "RestartPolicy": { "Name": "unless-stopped", "MaximumRetryCount": 0 }, "NetworkMode": "default", "Privileged": false,
            "CapAdd": null, "ReadonlyRootfs": false, "Memory": 536870912, "NanoCpus": 0,
            "PortBindings": { "5432/tcp": [{ "HostIp": "", "HostPort": "5432" }] } },
        "NetworkSettings": { "Ports": { "5432/tcp": [{ "HostIp": "0.0.0.0", "HostPort": "5432" }, { "HostIp": "::", "HostPort": "5432" }] } }
    })
}

fn nginx_host() -> Value {
    json!({
        "Name": "/web", "Image": "sha256:2222", "Mounts": [],
        "Config": { "Image": "nginx", "User": "", "Env": ["NGINX_VERSION=1.27.3"], "Healthcheck": { "Test": ["NONE"] } },
        "HostConfig": { "RestartPolicy": { "Name": "" }, "NetworkMode": "host", "Privileged": false, "CapAdd": [], "ReadonlyRootfs": true, "Memory": 0, "NanoCpus": 0, "PortBindings": {} },
        "NetworkSettings": { "Ports": {} }
    })
}

fn sock_privileged() -> Value {
    json!({
        "Name": "/agentx", "Image": "sha256:3333", "Mounts": [
            { "Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "Mode": "", "RW": true },
            { "Type": "bind", "Source": "/etc/localtime", "Destination": "/etc/localtime", "RW": false },
            { "Type": "tmpfs", "Destination": "/run", "RW": true }
        ],
        "Config": { "Image": "ghcr.io/acme/tool:2.1@sha256:abcdef", "User": "root", "Env": ["API_TOKEN=abc"] },
        "HostConfig": { "RestartPolicy": { "Name": "always" }, "NetworkMode": "container:abc123", "Privileged": true, "CapAdd": ["NET_ADMIN", "SYS_PTRACE"], "NanoCpus": 1500000000i64 },
        "NetworkSettings": { "Ports": { "8080/tcp": null } }
    })
}

fn facts(v: &Value) -> Value {
    docker::container_from_inspect(v, vec![]).unwrap().facts
}

#[test]
fn postgres_with_a_named_volume() {
    let f = facts(&postgres());
    assert_eq!(f["restart"], "unless-stopped");
    assert_eq!(f["network_mode"], "bridge", "`default` is the bridge network");
    assert_eq!((f["privileged"].as_bool(), f["healthcheck"].as_bool(), f["docker_sock"].as_bool()), (Some(false), Some(true), Some(false)));
    assert_eq!(f["image_tag"], "16.4");
    assert_eq!(f["pinned_digest"], false);
    assert_eq!(f["memory_limit"], true);
    assert_eq!(f["cpu_limit"], false);
    assert_eq!(f["user"], "");
    assert_eq!(f["mounts"][0], json!({ "type": "volume", "dest": "/var/lib/postgresql/data", "rw": true, "source_kind": "named" }));
    assert_eq!(f["mounts"][1]["source_kind"], "anonymous");
    assert_eq!(f["ports"].as_array().unwrap().len(), 2);
    assert_eq!(f["ports"][0], json!({ "host_ip": "0.0.0.0", "host": 5432, "container": 5432, "proto": "tcp" }));
    assert_eq!(f["env_names"], json!(["POSTGRES_PASSWORD", "PATH", "NOEQUALS"]));
    assert_eq!(f["cap_add"], json!([]));
}

#[test]
fn nginx_on_latest_with_host_network_and_nothing_mounted() {
    let f = facts(&nginx_host());
    assert_eq!(f["restart"], "no", "an empty policy is `no`");
    assert_eq!(f["network_mode"], "host");
    assert_eq!(f["image_tag"], "", "no tag written");
    assert_eq!(f["healthcheck"], false, "a health check of NONE is none");
    assert_eq!(f["read_only_rootfs"], true);
    assert_eq!(f["mounts"], json!([]));
    assert_eq!(f["ports"], json!([]));
    assert!(docker::is_floating("nginx") && docker::is_floating("nginx:latest") && docker::is_floating("ghcr.io/a/b:latest"));
    assert!(!docker::is_floating("nginx:1.27") && !docker::is_floating("nginx@sha256:abc") && !docker::is_floating("localhost:5000/nginx:1"));
    assert!(docker::is_floating("localhost:5000/nginx"), "a registry port is not a tag");
}

#[test]
fn docker_socket_and_privileged() {
    let f = facts(&sock_privileged());
    assert_eq!(f["docker_sock"], true);
    assert_eq!(f["privileged"], true);
    assert_eq!(f["user"], "root");
    assert_eq!(f["network_mode"], "container:abc123");
    assert_eq!(f["cap_add"], json!(["NET_ADMIN", "SYS_PTRACE"]));
    assert_eq!(f["cpu_limit"], true);
    assert_eq!(f["pinned_digest"], true);
    assert_eq!(f["image_tag"], "2.1");
    assert_eq!(f["mounts"][0]["source_kind"], "path");
    assert_eq!(f["mounts"][1]["rw"], false);
    assert_eq!(f["mounts"][2]["type"], "tmpfs");
    assert_eq!(f["ports"], json!([]), "an exposed but unpublished port is not a published one");
}

#[test]
fn no_environment_value_label_or_command_ever_reaches_the_inventory_entry() {
    for v in [postgres(), nginx_host(), sock_privileged()] {
        let c = docker::container_from_inspect(&v, vec![]).unwrap();
        let e = docker::entry(&c, None);
        let text = serde_json::to_string(&e).unwrap();
        assert!(!text.contains(SECRET), "leak in {text}");
        assert!(!text.contains("abc\""), "the API_TOKEN value leaked: {text}");
        assert!(!text.contains("/usr/bin"), "the PATH value leaked: {text}");
        assert!(!text.contains("pg_isready"), "the health check command leaked");
        assert!(!text.contains("1.27.3\"") || !text.contains("NGINX_VERSION=1.27.3"));
        assert!(!text.contains("NGINX_VERSION=") && !text.contains("POSTGRES_PASSWORD="));
        assert!(e.meta["facts"].is_object(), "the entry carries meta.facts");
    }
}

#[test]
fn facts_stay_bounded() {
    let env: Vec<String> = (0..500).map(|i| format!("VAR_{i}_{}=v", "x".repeat(300))).collect();
    let mounts: Vec<Value> = (0..300).map(|i| json!({ "Type": "bind", "Source": format!("/s/{i}"), "Destination": format!("/d/{i}/{}", "y".repeat(500)), "RW": true })).collect();
    let mut v = postgres();
    v["Config"]["Env"] = json!(env);
    v["Mounts"] = json!(mounts);
    v["Config"]["User"] = json!("u".repeat(1000));
    let f = facts(&v);
    assert_eq!(f["env_names"].as_array().unwrap().len(), 60);
    assert!(f["env_names"][0].as_str().unwrap().len() <= 80);
    assert_eq!(f["mounts"].as_array().unwrap().len(), 40);
    assert!(f["mounts"][0]["dest"].as_str().unwrap().len() <= 200);
    assert!(f["user"].as_str().unwrap().len() <= 64);
    assert!(serde_json::to_string(&f).unwrap().len() < 16_000);
}

#[test]
fn a_minimal_inspect_still_gives_facts_and_an_old_server_just_sees_a_json_value() {
    let c = docker::container_from_inspect(&json!({ "Name": "/x", "Image": "sha256:1", "Config": { "Image": "x", "Labels": {} } }), vec![]).unwrap();
    assert_eq!(c.facts["restart"], "no");
    // meta is a free-form JSON value: the entry round-trips through the protocol type with or without facts
    let e = docker::entry(&c, None);
    let back: croustypatch_common::protocol::PackageEntry = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
    assert_eq!(back.meta["facts"]["image_tag"], "");
    let none = docker::Container { facts: Value::Null, ..c };
    assert!(docker::entry(&none, None).meta.get("facts").is_none());
}

fn t(tag: &str, digest: &str) -> (String, String) {
    (tag.to_string(), digest.to_string())
}

#[test]
fn pin_resolution_by_digest() {
    let running = vec!["nginx@sha256:aaa".to_string()];
    // found, most specific tag wins over its aliases
    let tags = [t("1", "sha256:aaa"), t("1.27", "sha256:aaa"), t("1.27.3", "sha256:aaa"), t("1.27.4", "sha256:bbb"), t("1.28.0", "sha256:ccc")];
    assert_eq!(docker::resolve_pin(&running, &tags).as_deref(), Some("1.27.3"));
    assert_eq!(docker::resolve_pin(&running, &[t("v2.1", "sha256:aaa")]).as_deref(), Some("v2.1"));
    // not found: the running image is older than every candidate
    assert_eq!(docker::resolve_pin(&running, &[t("1.27.4", "sha256:bbb")]), None);
    // only non-release tags share the digest
    assert_eq!(docker::resolve_pin(&running, &[t("latest", "sha256:aaa"), t("1.27-alpine", "sha256:aaa"), t("stable", "sha256:aaa")]), None);
    // no digest known locally
    assert_eq!(docker::resolve_pin(&[], &tags), None);
}

/// A registry with a tag list and a digest per tag (HEAD on manifests); counts the requests.
async fn registry_with(digests: Vec<(&'static str, &'static str)>) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let (log, digests) = (log.clone(), digests.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut it = head.lines().next().unwrap_or("").split_whitespace();
                let (method, path) = (it.next().unwrap_or("").to_string(), it.next().unwrap_or("").to_string());
                log.lock().unwrap().push(format!("{method} {path}"));
                let (status, extra, body) = if path.contains("/tags/list") {
                    let names: Vec<&str> = digests.iter().map(|(t, _)| *t).collect();
                    ("200 OK", String::new(), json!({ "name": "acme/web", "tags": names }).to_string())
                } else if let Some(d) = path.rsplit('/').next().and_then(|tag| digests.iter().find(|(t, _)| *t == tag)) {
                    ("200 OK", format!("docker-content-digest: {}\r\n", d.1), String::new())
                } else {
                    ("404 Not Found", String::new(), String::new())
                };
                let body_len = if method == "HEAD" { 0 } else { body.len() };
                let _ = s.write_all(format!("HTTP/1.1 {status}\r\n{extra}content-type: application/json\r\ncontent-length: {body_len}\r\nconnection: close\r\n\r\n{body}").as_bytes()).await;
            });
        }
    });
    (format!("127.0.0.1:{port}"), seen)
}

fn container(image: &str, digests: Vec<String>) -> docker::Container {
    let mut v = nginx_host();
    v["Config"]["Image"] = json!(image);
    docker::container_from_inspect(&v, digests).unwrap()
}

#[tokio::test]
async fn a_floating_container_gets_the_version_tag_with_its_digest() {
    let (host, seen) = registry_with(vec![("latest", "sha256:aaa"), ("1.26.0", "sha256:old"), ("1.27", "sha256:aaa"), ("1.27.3", "sha256:aaa"), ("1.27.3-alpine", "sha256:zzz"), ("stable", "sha256:old")]).await;
    let t = registry::parse(&format!("{host}/acme/web:latest")).unwrap();
    let c = container(&format!("{host}/acme/web"), vec![format!("{host}/acme/web@sha256:aaa")]);
    let pin = docker::pin_lookup(&c, &t).await;
    assert_eq!(pin.as_deref(), Some("1.27.3"));
    let e = docker::with_pin(docker::entry(&c, Some("sha256:aaa")), pin.as_deref());
    assert_eq!(e.meta["pin"], json!({ "tag": "1.27.3", "same_digest": true }));
    let calls = seen.lock().unwrap().iter().filter(|p| !p.starts_with("GET /token")).count();
    assert!(calls <= 1 + 8, "one listing and at most eight digest reads, got {calls}: {:?}", seen.lock().unwrap());
    // asked once: the answer is kept
    let before = seen.lock().unwrap().len();
    assert_eq!(docker::pin_lookup(&c, &t).await.as_deref(), Some("1.27.3"));
    assert_eq!(seen.lock().unwrap().len(), before, "cached");
}

#[tokio::test]
async fn no_pin_when_no_version_tag_has_the_running_digest() {
    let (host, _) = registry_with(vec![("latest", "sha256:new"), ("1.27.3", "sha256:new"), ("1.27.2", "sha256:other")]).await;
    let t = registry::parse(&format!("{host}/acme/web:latest")).unwrap();
    let c = container(&format!("{host}/acme/web:latest"), vec![format!("{host}/acme/web@sha256:running")]);
    assert_eq!(docker::pin_lookup(&c, &t).await, None);
    assert!(docker::with_pin(docker::entry(&c, None), None).meta.get("pin").is_none(), "absent, not null");
}

#[tokio::test]
async fn a_container_that_is_not_floating_makes_no_registry_call() {
    let (host, seen) = registry_with(vec![("1.27.3", "sha256:aaa")]).await;
    let t = registry::parse(&format!("{host}/acme/web:1.27.3")).unwrap();
    let c = container(&format!("{host}/acme/web:1.27.3"), vec![format!("{host}/acme/web@sha256:aaa")]);
    assert_eq!(docker::pin_lookup(&c, &t).await, None);
    let pinned = container(&format!("{host}/acme/web@sha256:aaa"), vec![format!("{host}/acme/web@sha256:aaa")]);
    assert_eq!(docker::pin_lookup(&pinned, &t).await, None);
    assert!(seen.lock().unwrap().is_empty(), "no request: {:?}", seen.lock().unwrap());
}

#[test]
fn offline_mode_leaves_no_registry_to_ask_so_no_pin_lookup_happens() {
    // `inventory` calls `pin_lookup` only for a registry `targets` returned; offline with no local registry: none
    let regs = registry::Registries { profiles: vec![], offline: true };
    assert!(regs.targets(&registry::parse("nginx:latest").unwrap()).is_empty());
}
