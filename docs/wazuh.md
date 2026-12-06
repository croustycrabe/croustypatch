# Wazuh integration (0.11)

CroustyPatch can read the vulnerabilities that [Wazuh](https://wazuh.com) detected and use them as CVE data of record:
they appear on the machine page, feed the `vulnerabilities` table and raise the assessment of the matching updates.

The agent does not scan. Without Wazuh the server classifies from what the agents already report (security flag, CVE ids
from the package metadata); see `docs/wazuh-contract.md` for the decisions and `docs/policies.md` for the assessment.

> **Status: tested against a mock indexer only.** The client, the paging, the matching, the storage and the API are
> covered by tests that run against a small fake OpenSearch server reproducing the documented response shape. It has
> **not** been run against a real Wazuh indexer. The field names come from the Wazuh documentation (sample document);
> paging beyond the 10 000-hit window with `search_after` is what OpenSearch documents but was not confirmed on Wazuh.
> Try *Test the connection* and *Sync now* first and read the status line.

## How it works

- The server queries the **indexer** (OpenSearch, default port **9200**, HTTP basic auth), index pattern
  `wazuh-states-vulnerabilities*`. This index exists with Wazuh 4.8 and later (vulnerability state).
- Fields read: `agent.id`, `agent.name`, `package.name`, `package.version`, `vulnerability.id`,
  `vulnerability.severity`, `vulnerability.score.base`, `vulnerability.description`, `vulnerability.detected_at`,
  `vulnerability.published_at`.
- Paging: `search_after` with a sort on `agent.id`, `vulnerability.id`, `package.name`, `package.version`, pages of
  1 000 documents at most.
- A sync runs from the scheduler every `interval_minutes` (5 to 1 440, default 60) while the integration is enabled, and
  on demand (*Sync now*). It takes the whole index each time.
- A sync that fails (indexer down, wrong credentials, invalid answer) **changes nothing**: the findings of the last good
  sync stay, and the status shows the error. A sync that succeeds deletes the findings that are no longer reported
  (fixed, or the host is no longer matched).

### Matching Wazuh agents to machines

1. A machine whose **Wazuh agent id** override (machine page > Settings > Wazuh) equals the agent's `agent.id`. A machine
   with an override is never matched by name.
2. Otherwise the **short host name** (the part before the first dot, case-insensitive) of the machine and of the agent.
3. Two machines for one agent, or two agents for one machine, are ambiguous and are **not** matched. They are listed in
   Settings > Wazuh under *Wazuh agents without a matching machine*, with their finding count: set the override on the
   machine to link them.

### What is stored

- `host_findings(host_id, cve_id, package, installed_version, severity, cvss, summary, source, first_seen, last_seen)`.
  They are **not** merged into the package's own CVE list (every agent inventory rewrites that one).
- `vulnerabilities`: one row per CVE with the highest score and severity seen, `source = 'wazuh'`. Wazuh replaces rows
  whose source is `agent`; a row from a manual feed import (any other source) is **not** overwritten. A finding without a
  score never erases a score that is already known. A finding without a score and without a usable severity stays
  unscored: the assessment then falls back on "a security update with no scored CVE counts as CVSS 5.0".
- The planner (`planner::with_findings`) adds the CVE ids that Wazuh reports for **that machine and that package name**
  to the update batch before reading the scores, so a 9.8 reported by Wazuh raises the contextual risk of the update. With
  no finding for a machine, nothing changes.

## Create a read-only indexer user

Do not give CroustyPatch an administrator account. In the Wazuh dashboard: *Indexer management > Security > Roles*, create
a role `croustypatch_read` with:

- cluster permissions: none needed (the *Test the connection* button reads `GET /`, which works for any authenticated user
  on a default install);
- index permissions: index pattern `wazuh-states-vulnerabilities*`, permissions `read` (or `search` and `indices:data/read/*`).

Then *Internal users > Create*, for example `croustypatch`, with a long random password, and map it to the role
(*Roles > croustypatch_read > Mapped users*). The same can be done with `securityadmin` or the security REST API.

## Configuration (Settings > Wazuh)

| Field | Meaning |
|---|---|
| Synchronisation enabled | Off by default. Needed for the periodic sync and for *Sync now*. |
| Indexer URL | `https://host:9200`. |
| User, password | Basic auth. The password is encrypted at rest (AES-256-GCM, like the AI key) and never returned: the form shows only that one is stored, and an empty field keeps it. |
| Certificate authority (PEM) | The CA that signed the indexer certificate (Wazuh installs generate their own). Added to the trusted roots for this connection only. |
| Verify the TLS certificate | **On by default.** Turning it off is possible and the UI warns: anyone on the path can then pose as the indexer and read the password. Prefer the CA field. |
| Interval | Minutes between syncs, 5 to 1 440. |

*Test the connection* uses the values currently typed (an empty password means the stored one) and reports the indexer
version and how many agents have findings. *Sync now* needs the saved configuration.

## API

All under `/api/v1`.

| Call | Permission | Notes |
|---|---|---|
| `PUT /settings/integrations` | `integrations:write` | `{ wazuh: { enabled, indexer_url, username, password, ca_pem, verify_tls, interval_minutes } }`. `GET /settings` returns it (password blank, `password_set`) only to roles with `integrations:read`. |
| `POST /integrations/wazuh/test` | `integrations:write` | Optional body `{ wazuh: {...} }` with unsaved values. Answers `{ ok, version?, agents?, error? }`. |
| `POST /integrations/wazuh/sync` | `integrations:write` | One sync now (409 when not enabled). Answers the status object. |
| `GET /integrations/wazuh/status` | `integrations:read` | `{ enabled, last_sync_at, ok, error, findings, matched_hosts, unmatched_agents: [{id, name, findings}] }`. |
| `GET /hosts/{id}/findings` | `hosts:read` + read scope | `[{ cve_id, package, installed_version, severity, cvss, exploited, summary, source, first_seen, last_seen }]`. |
| `PUT /hosts/{id}/wazuh-agent` | `hosts:write` + write scope | `{ agent_id: string \| null }`. |

`integrations:read` and `integrations:write` are in the permission catalogue and in the built-in `admin` role (and
`super_admin`, `*`; `auditor` and `ciso` get `integrations:read` through `*:read`).

### Group scope

A host-tied endpoint goes through `server/src/scope.rs`: a machine outside the role's groups answers **404**, a visible
machine the role may only read answers **403** to the override. Counts in the status are limited to the machines the role
sees; `unmatched_agents` (which belong to no machine, hence to no group) are returned only to roles that see every group,
others get `[]`. The Wazuh URL and user are part of the `integrations` setting, hidden from roles without
`integrations:read`.

## Limits

- **Ubuntu 26.04** is not in Wazuh's list of supported systems: its vulnerability detector may produce no findings for
  such machines. Matching still works; the findings are just empty. The Settings card says so.
- Wazuh reports the package names it inventories. A finding is matched to an update by **package name**, so a source
  package name that differs from the installed binary package name will not match.
- Only the vulnerability state is read; nothing is written to Wazuh.
- The whole index is fetched on every sync (no incremental mode). Very large fleets mean a longer sync, bounded by a
  safety limit of 2 million findings.
- Findings are not stored for agents that match no machine.

## Tests

`server/tests/wazuh.rs`, against a mock indexer served by actix: response parsing (including malformed hits), request
shape and `search_after` paging over 2 300 documents, basic auth, error reporting, matching rules (override, short name,
ambiguity), storage (stale deletion, `vulnerabilities` upsert rules), the planner (a Wazuh CVSS raises the assessment;
no finding changes nothing), and HTTP behaviour (secret masking and keeping, status shape, a failed sync changing
nothing, group scope, permissions, override).
