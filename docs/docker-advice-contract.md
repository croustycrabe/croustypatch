# 0.11.0 step 3: Docker advisor + version-only updates without the migration console (working contract)

Three agents build this in parallel (A = agent side, B = server, F = frontend). Change this file only through the manager.

## Goals
1. A container advisor: deterministic checks always (no AI needed), AI explanation/proposals when an AI profile is configured. It reports problems such as: image on `latest` or untagged, no persistent storage for a stateful image, no restart policy, no healthcheck, privileged / docker.sock mounted / host network, running as root, secrets in env names, unpinned digest. It SUGGESTS changes; the user decides.
2. One-click fixes only where safe: **pin a floating tag** (`latest`/untagged -> the version tag that has the same digest) through the existing compose retag path. Everything else is advice with a copy-paste compose snippet; nothing else edits the user's files.
3. An update that only changes a version number (the usual case) needs NO migration console: the Docker page offers the normal "apply version" button (existing retag flow). The migration console stays for stateful majors only (see `update_kind`).

## Agent facts (agent A; `agent/src/modules/docker.rs`; goes into the container inventory entry `meta.facts`, no protocol change; bounded size; NEVER env values, only names)
```
meta.facts = {
  "restart": "no|always|unless-stopped|on-failure",
  "privileged": bool, "network_mode": "bridge|host|none|container:..|<name>", "user": "" | "1000:1000" | "root",
  "healthcheck": bool,
  "cap_add": ["NET_ADMIN", ...], "read_only_rootfs": bool,
  "docker_sock": bool,                       // /var/run/docker.sock mounted
  "mounts": [ {"type":"volume|bind|tmpfs","dest":"/var/lib/postgresql/data","rw":true,"source_kind":"named|anonymous|path"} ],
  "ports": [ {"host_ip":"0.0.0.0","host":8080,"container":80,"proto":"tcp"} ],
  "env_names": ["POSTGRES_PASSWORD", ...],   // names only, max 60
  "memory_limit": bool, "cpu_limit": bool,
  "image_tag": "latest" | "" (no tag) | "1.2.3", "pinned_digest": bool   // image ref contains @sha256
}
meta.pin = { "tag": "1.27.3", "same_digest": true }   // only when the running image is floating (latest/untagged) and the registry check found a version tag with the SAME digest as the running image; absent otherwise
```
Old agents simply lack `facts`: the server must degrade (advice limited to what `meta.image` shows).

## Server (agent B; new `server/src/docker_advice.rs`, `server/src/api/docker_advice.rs`)
- `engine`: `advise(container_meta, image, known_stateful) -> Vec<Finding>`, `Finding { id, severity: "info|low|medium|high", title, detail, fix: null | {kind:"pin_tag", tag} | {kind:"snippet", yaml} }`. Rule ids (stable): `tag.floating`, `storage.none` (stateful image: postgres, mysql, mariadb, mongo, redis, valkey, influxdb, elasticsearch/opensearch, rabbitmq, minio, couchdb, clickhouse, nextcloud, gitea/forgejo, immich, vaultwarden, grafana, prometheus ... with no volume/bind on its data dir; plus ANY container with only anonymous volumes), `storage.anonymous`, `restart.none`, `health.none`, `privileged`, `docker_sock`, `net.host`, `user.root`, `ports.public_db` (db image published on 0.0.0.0), `digest.unpinned` (info), `limits.none` (info).
- `update_kind(container) -> "version" | "migration"`: `migration` only for a stateful DB-like image (postgres, mysql, mariadb, mongo, clickhouse, influx, elasticsearch, opensearch) whose `latest.major` is true, or an image the migration console templates (`docker_migration.rs`) treat as a cross-major step; same-major bumps and everything else are `version`.
- `GET /docker` rows gain: `facts` (as stored), `advice_count: {high, medium, low, info}`, `update_kind`, `pin` (from meta).
- `GET /docker/{host_id}/{container}/advice` -> `{findings:[...], update_kind, ai: {available: bool}, ai_review: null | {at, model, text, suggestions:[{title, detail, yaml}]}}` (hosts:read + read scope; invisible host -> 404).
- `POST /docker/{host_id}/{container}/advice/ai` -> runs the AI (`UseCase::DockerAdvice`, which resolves like `DockerUpgrade`: complex tier first; add it to `ai.rs` and the use-case selector `ai.use.docker_advice`), sends ONLY facts (never env values, never compose secrets), stores the result in the host_packages meta `ai_review`, returns it. Permission `hosts:write` + write scope; 409 when no AI profile. Output must be validated (bounded length, plain text + optional yaml suggestions) and is advisory only.
- Pin apply: `POST /tasks` gets `pin: true` for scope docker: the server takes `meta.pin.tag` of each named container and runs the existing retag path with `retag_ref(image, pin.tag)`, no major check needed (same digest). 409 if the container has no `meta.pin`. Same scope/permission checks as the existing retag.
- All endpoints go through `server/src/scope.rs`. New permission strings (add to PERMISSION_CATALOGUE if any); prefer reusing `hosts:read`/`hosts:write`.
- Audit events for the AI call and for pin tasks.

## Frontend (agent F; `frontend/src/components/DockerList.tsx`, `DockerAdvice.tsx` new, docker page, `AiProfiles.tsx` only to add the `docker_advice` use-case selector, messages fr+en in your own commented block)
- Each container row: an advice badge (highest severity + count) opening a drawer/dialog with the findings, severity tags, snippet with a Copy button, "Pin to <tag>" button where `fix.kind=="pin_tag"` (queues the pin task), and "Ask the AI" button when `ai.available` (shows the review, cached; says it is advisory).
- The migration console button shows only when `update_kind == "migration"` (and the existing permission). Otherwise the normal apply-version flow is the only action. Keep the console reachable for super_admin under a small "Advanced" link per container so nothing is lost.
- Docs: `docs/ai.md` (new use case), `docs/ui.md`.

## File ownership
A: `agent/**` only (+ tests). B: `server/**`, `docs/ai.md` server part. F: `frontend/**`, `docs/ui.md`. Shared: `messages.ts`, `types.ts` (append own blocks).

## Tests
A: unit tests on `container_from_inspect` fixtures (incl. no env values leak), pin resolution. B: unit tests per rule, `update_kind` table, HTTP tests (scope 404, AI off 409, no env values sent to the AI mock, pin task, pin 409), mock AI provider (see existing tests in `server/tests/http_ai_mcp.rs`). F: build + type check; e2e script updates if existing ones touch the Docker page.
