# 0.11.0 step 2: Wazuh integration + built-in classification (working contract)

Two agents build this in parallel. This file is the shared contract; change it only by telling the manager.

## Decisions
- The agent does NOT scan. It keeps reporting `is_security` and CVE ids it already gets (apt/dnf metadata, `arch-audit` if installed). No agent or protocol change in this step.
- CVE/severity data of record comes from Wazuh when connected; without an EDR the server classifies from what it has (see Classification).
- The Vulnerabilities MENU and PAGE are removed (route redirects to `/`). The `vulnerabilities` table, `PUT/GET /vulnerabilities` API, waivers, planner, dashboard counters and MCP stay. The permission `vulnerabilities:*` stays (built-in roles unchanged).
- Wazuh is read through the **indexer** (OpenSearch, default port 9200, HTTP basic auth), index pattern `wazuh-states-vulnerabilities*`. Wazuh 4.8+ stores vulnerability state there. Documented fields (confirmed from Wazuh docs, sample document): `agent.id`, `agent.name`, `package.name`, `package.version`, `vulnerability.id`, `vulnerability.severity` (Low/Medium/High/Critical), `vulnerability.score.base`, `vulnerability.description`, `vulnerability.detected_at`, `vulnerability.published_at`, `host.os.full`. NOT confirmed by docs: paging beyond the 10 000-hit window. Use `search_after` with a deterministic sort and `size` <= 1000, and say in the report that it was only tested against a mock. Wazuh does not list Ubuntu 26.04 as supported: findings may be empty for such hosts (document it in the UI hint).
- TLS: verify by default; optional `ca_pem` (custom CA); `verify_tls=false` must be an explicit, warned choice.

## Data model (migration `2026-12-06-000022_findings`, owned by agent W)
- `host_findings(host_id uuid fk hosts on delete cascade, cve_id text, package text, installed_version text, severity text, cvss float8 null, summary text, source text, first_seen timestamptz, last_seen timestamptz, primary key(host_id, cve_id, package))`.
- `hosts.wazuh_agent_id text null` (manual override of the matching).
- Do NOT merge Wazuh CVEs into `host_packages.cves` (rewritten by every agent inventory). `planner::load_cve_info` / `assess_input` read agent CVE ids AND `host_findings` for the same host, matched by package name. Wazuh CVSS/severity are upserted into `vulnerabilities` with `source='wazuh'` (Wazuh wins over `agent` rows; a manual feed import with source other than agent/wazuh is not overwritten).
- Findings absent from a full successful sync are deleted (stale); a failed sync changes nothing.

## Settings
Key `integrations` in the settings table (add to KNOWN_KEYS, default, validation; `password` in SECRET_KEYS with the same mask-and-keep handling as the `ai` keys):
`{ wazuh: { enabled: false, indexer_url: "", username: "", password: "", ca_pem: "", verify_tls: true, interval_minutes: 60 } }`

## API (all under /api/v1; permission strings: add `integrations:read`, `integrations:write` to `PERMISSION_CATALOGUE` and to the built-in roles that have `settings:*` today)
- `POST /integrations/wazuh/test` -> `{ok, version?, agents?, error?}` (integrations:write)
- `POST /integrations/wazuh/sync` -> runs one sync now, returns the status object below (integrations:write)
- `GET /integrations/wazuh/status` -> `{enabled, last_sync_at, ok, error, findings, matched_hosts, unmatched_agents:[{id,name,findings}]}`; `unmatched_agents` only for roles with all_groups (others get `[]`)
- `PUT /hosts/{id}/wazuh-agent` body `{agent_id: string|null}` (hosts:write + write scope on the host)
- `GET /hosts/{id}/findings` -> `[{cve_id, package, installed_version, severity, cvss, exploited, summary, source, first_seen, last_seen}]` (hosts:read + read scope; invisible host -> 404)
- Host matching order: `hosts.wazuh_agent_id` equals Wazuh `agent.id`; else case-insensitive equality of the short hostname (part before the first dot) of both; ambiguous matches (two hosts) are NOT matched and listed as unmatched.
- Every endpoint tied to a host goes through `server/src/scope.rs`.

## Classification (no EDR needed; owned by agent C)
`server/src/engine/severity.rs`: `classify(is_security, cvss: Option<f64>, exploited: bool) -> Severity { None, Low, Medium, High, Critical }` reusing the thresholds of `engine/risk.rs` and the rule of `planner.rs` ("a security update with no scored CVE counts as CVSS 5.0 = Medium"): exploited or cvss >= 9 Critical; >= 7 High; >= 4 Medium; > 0 Low; security update unscored Medium; non-security None (shown as "update"). A pending package row exposes `severity` (lowercase string `none|low|medium|high|critical`, the max over its CVEs incl. Wazuh findings of that host/package) in the packages API (`/packages`, host package lists). The UI shows a small severity badge on the Packages page and the host page package table.

## File ownership (avoid collisions)
- Agent W (Wazuh): `server/src/integrations/**`, `server/src/api/integrations.rs`, migration 000022, scheduler hook, planner changes, `admin.rs` settings entries, `auth.rs` catalogue entries, `frontend/src/components/WazuhCard.tsx` (+ one mount line in the settings page), `frontend/src/app/(app)/host/page.tsx` (ALL host page edits: findings panel, wazuh agent override, severity badges on its package table using the `severity` field), `docs/wazuh.md`, tests incl. a mock indexer.
- Agent C (classification + menu): `server/src/engine/severity.rs`, `server/src/api/packages.rs` and the host package list API (the field only), `frontend/src/components/Shell.tsx`, deletion of `frontend/src/app/(app)/vulnerabilities/page.tsx` + redirect, packages page, dashboard page, `docs/ui.md`, `specs/ui.md`, `frontend/e2e/*`, orphaned messages. The existing import UI (`vuln.import`) goes away with the page; the API stays.
- `messages.ts` / `types.ts`: both add keys; append in your own clearly commented block to ease the merge.
