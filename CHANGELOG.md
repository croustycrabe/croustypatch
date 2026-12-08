# Changelog

All notable changes to CroustyPatch. Versions follow the server, agent and desktop app, which are released together.
The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [0.11.0]

### Added
- **AI profiles**: Settings > AI holds several named endpoints, each *simple* (context validation) or *complex* (Docker
  upgrade plans), with a per-use selector and a test button per profile. A previous single endpoint becomes one profile.
- **Two-factor authentication (TOTP)** for local accounts: enrolment with QR code and recovery codes in Account, admin
  reset in Users, optional "require 2FA" setting. SSO accounts are exempt.
- **Roles page** with a permission matrix (served by the server so it never drifts from the checks) and a machine-group
  scope editor.
- **Roles scoped to machine groups**: a role sees only the machines of the groups it was granted (read or write);
  hidden machines answer 404. Enforced on hosts, tasks, packages, Docker, app portal, audit, reports, dashboard, MCP.
- **Wazuh integration** (Wazuh 4.8+ indexer): vulnerability findings per machine, shown on the host page and fed to the
  risk assessment; manual agent override and unmatched-agent list. Tested against a mock indexer only. See `docs/wazuh.md`.
- **Built-in severity** (none/low/medium/high/critical) on every pending package, from the security flag, known CVEs
  and Wazuh findings, using the same thresholds as the planner. Works without any EDR.
- **Docker advisor**: every container gets deterministic checks (floating `latest`/untagged image, no persistent storage
  for a stateful image, no restart policy or healthcheck, privileged, `docker.sock`, host network, public database port,
  root user, inline secrets) with copy-paste compose snippets, and an optional AI review (complex-tier profile; it sees
  facts only, never env values, host paths or names). One safe fix is applied for you: **pin** a floating tag to the
  version tag with the same digest. Needs agents 0.11.0 (they report `meta.facts` and `meta.pin`).
- A plain version bump no longer goes through the migration console: only stateful database majors do (the console stays
  under "Advanced" for super_admin).
- Ansible collection `croustypatch.fleet` (`ansible/`): `agent` installs and enrols an agent, verifies it against the
  server (right server, known agent id, seen running) and removes it; `host_info` reads host records. See `docs/ansible.md`.
- Enrolment tokens can be tied to one hostname (`hostname` in `POST /enrollment-tokens`): another host cannot spend them.
- `croustypatch-agent status` (JSON) and `croustypatch-agent uninstall [--purge]`; installer option
  `CROUSTYPATCH_IF_MISSING=1` (enrol only when the host has no identity yet).

### Removed
- The **Vulnerabilities** page and menu (the data, API, waivers and planner inputs stay). `/vulnerabilities` redirects.

### Migrations
- 000019 (enrolment token hostname), 000020 (TOTP columns on users), 000021 (role group scope), 000022 (host findings, hosts.wazuh_agent_id), 000023 (Docker AI reviews). All additive.

## [0.10.3]

### Fixed
- A system update that failed **without changing anything** (for example because another `pacman` window held the
  database lock) was treated as a broken update: the rollback failed for the same reason and the agent isolated the host
  from the network. It now just reports the failure, with the package manager's own message. On Arch a held lock is
  refused before anything starts.
- Arch Linux: pending updates were only as recent as the last `pacman -Sy` or `-Syu` typed on the machine, so a host
  could show no updates for days while there were many. Without `checkupdates` (pacman-contrib) the agent read the
  system's repository database, which nothing refreshes. The agent now keeps its own copy in
  `/var/cache/croustypatch/pacman-sync` (the system database is never touched), syncs it with the hourly inventory and
  on *Scan now*, and no longer needs pacman-contrib. If the mirrors cannot be reached it keeps the last list and
  logs a warning (a host that has never reached them shows the system database's view).

## [0.10.2]

### Fixed
- Agents behind a reverse proxy that relays only WebSocket data frames (Zoraxy, as seen after a domain change) saw no
  frame from the server for 90 s, took the tunnel for dead and reconnected every 90 s, flapping online/offline. The
  server now sends a `keepalive` text frame every 30 s next to the WebSocket ping. Agents before 0.10.2 ignore it
  (they log it as an unreadable message and stay connected).

### Documentation
- Behind Zoraxy, **WebSocket Custom Headers** must be on for the agents' WebSocket (the `Authorization` header is not
  copied otherwise, which gives every agent a 401).

## [0.10.1]

### Fixed
- **Docker migration console broke databases it should not have touched.** A patch update of a PostgreSQL image on
  the same major version (Supabase 17.6 to 17.11) moved the data directory aside and restored a near-empty dump into
  a fresh cluster, leaving the stack without its roles and databases. The templates now read the major version from
  the tag: on the same major only the image changes, after a backup.
- **PostgreSQL 18 and later.** Those images refuse a data mount on `/var/lib/postgresql/data`, so the container restarted
  in a loop after a 16 to 18 migration (Immich). The compose edit now moves the mount to `/var/lib/postgresql`, and
  refuses (restoring the file) if it cannot find exactly one data mount.
- A failed migration no longer leaves the database stopped: when a step fails after the first change, agents 0.10.1
  roll back by themselves (old data directory and compose file back, old image started) and say so.
- The wait step stops early, with the container's logs, when the container keeps restarting, instead of waiting two
  minutes and reporting only "restarting".
- A container with a migration console run in progress now shows as *updating* on the Docker page.

### Changed
- Supabase's database image across major versions is only offered the read-only look and an explanation (restoring a
  dump into a new cluster is not an upgrade path its image supports).
- The migration console shows advice for the container (same major, PostgreSQL 18 mount, Supabase) and whether the
  agent will roll back by itself.

## [0.10.0]

### Added
- Docker: newer-image detection now works on very large registries (successor probing when the tag list is partial,
  `-sha-` tags compared by version, credentials read from `~/.docker/config.json`), with a per-container explanation
  of why no update is suggested.
- Docker: a migration console with templates (PostgreSQL, MySQL, MariaDB, MongoDB, Redis, other, read-only) and a
  live log; the exact commands are audited. New permission `docker:shell`, super administrators only by default.
- Docker: an AI-drafted migration plan, validated server side and always reviewed by a person; environment values are
  never sent to the model.
- Docker registries (Settings): local and distant registries, pull-through mirrors, project path prefix, logins. In
  offline mode only local registries are used and at least one is required to enable the Docker features.
- App center: filters (All, Installed, Needs update, Not installed, with counts) and a sort by status in the web
  portal, the terminal app center and the desktop app.
- `deploy/`: a ready-to-use Docker Compose stack (server and PostgreSQL 17) with `.env.example` and a README.
- GitHub Actions: a workflow that builds the server image and publishes it to GitHub Container Registry on version
  tags, and a CI workflow (clippy, tests against PostgreSQL, web type check and build).
- `LICENSE` (MIT) and this changelog.

### Removed
- **Compliance / OpenSCAP**: the agent module, the audits, reports and notifications, the SCAP content bundled in the
  image and the web pages. Migration `000016` drops the compliance tables and deletes compliance tasks: take a
  database backup before upgrading.
- **FreeBSD** support (`pkg` backend, rc.d installer, `pf` quarantine rules, agent platform). Migration `000018`
  removes the `pkg` key from stored app recipes.
- The homelab-specific deployment files; use `deploy/` instead.

### Changed
- Agents on 0.9.0 keep working with a 0.10.0 server; update them with *Update agent* to get the Docker console,
  registries and the new detection (older agents get a 409 on the console).

## [0.9.0]
- Administration > Logs: a server log view (in-memory ring of recent lines).
- App updates are shown in the web and terminal app centers (installed version against the latest known).
- Debian and Ubuntu SCAP content bundled with the server image (later removed with compliance, see 0.10.0).

## [0.8.0]
- Separate alerts for system updates and Docker updates; clean HTML digest e-mail.
- Offline (air-gapped) mode is pushed to the agents: no registry or AUR lookups.
- Planned audits and per-host audit reporting; OpenSCAP on newer Ubuntu releases (removed in 0.10.0).

## [0.7.x]
- 0.7.6: the agent reopens a dead tunnel after 90 s of silence (suspend, Wi-Fi changes).
- 0.7.5: no database major upgrade through one click, per-container "updating" state, app updates visible.
- 0.7.4: Visual Studio Code from the AUR on Arch, apply a suggested Docker version by editing the compose file.
- 0.7.3: Visual Studio Code and Zed in the app center, server version shown in the interfaces.
- 0.7.2: update the system, Docker, or both; newer Docker versions shown as suggestions.
- 0.7.1: newer Docker versions, logos in the app center, paged package lists.
- 0.7.0: Docker menu, app-center updates and notifications, app icons.

## [0.6.x]
- 0.6.1: host resources and hardware, customisable dashboard, package views, desktop language and theme.
- 0.6.0: patch days that actually run (first-match shadowing fixed), monthly repeat and time zones, scheduled reports,
  mail recipients; policies can include or exclude Docker.

## [0.5.x]
- 0.5.1: compose stacks from containerised managers, no isolation when nothing changed, SSH kept during isolation.
- 0.5.0: desktop app center (Tauri) and machine-type detection.

## [0.4.0]
- Per-host modules, app-center recipes and commands, suggestions, agent self-update.

## [0.1.0] to [0.3.x]
- First milestones: server, agent and web UI; enrolment with one-time tokens; TLS 1.3; pull (WebSocket tunnel) and
  push modes; apt and pacman inventory; policy engine with risk scoring, windows, rings and waivers; remediation
  pipeline with restore point, soak and automatic rollback; hash-chained audit log; roles and RBAC; notifications;
  AI risk assessment and MCP server.
