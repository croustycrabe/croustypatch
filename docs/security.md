# Security model

## Channels

- **TLS 1.3 only** (rustls) for the API, the web UI and the agent tunnel. Behind a reverse proxy, the proxy
  must enforce it. Agents use TLS 1.3 only and trust either the public roots or the one pinned certificate.
- **Agent identity**: each agent generates its own RSA-2048 key at enrolment; the server stores only the
  public key. Every request carries an RS256 JWT (≤ 10 minutes, unique `jti`, replays refused).
- **Commands are signed by the server** (RSA-3072, PKCS#1 v1.5 / SHA-256) and bound to one agent, a validity
  window of 10 minutes and a nonce. The agent verifies all of it, refuses replays, and never runs a task id
  twice.
- **Enrolment tokens** are stored hashed, shown once, limited in uses and lifetime, and revocable. A token can be tied
  to a hostname, but a host reports its own name when it enrols: that only prevents accidental reuse. Whoever holds a
  token can claim any name, so keep tokens short lived and single use (the Ansible collection mints one per host and
  revokes it right after).
- **Installer and agent downloads** (`/api/v1/agent/install.sh`, `/agent/download/*`) are public on purpose, since a
  new host has no credentials yet, and contain no secret: the token is supplied by the operator on the host. The
  script refuses to install a binary whose SHA-256 differs from the server's, and is only ever generated for a plain
  host name (never from a hostile `Host` header). Piping a script into a root shell trusts whoever serves it: the TLS
  certificate is what authenticates the server, so use the HTTPS address, and read the script first if in doubt.
  The checksum is served by the same server, so it detects a corrupted download, not a compromised server.

## Agent confinement

The agent runs as root but executes only fixed programs from system directories, without a shell, with a
wiped environment, a timeout and arguments passed one by one. Package names are validated against a strict
character set before use. Health probes accept only `tcp`, `http(s)` and service-status checks.

## Server

- Passwords: Argon2id; lockout after 5 failures for 15 minutes; a password change is forced on first login.
- Sessions: HS256 JWT in an `HttpOnly`, `SameSite=Strict` cookie (`Secure` over HTTPS); state-changing
  requests from a browser must come from the same origin (also correct over HTTP/2, where there is no `Host` header).
- RBAC: `module:action` permissions with wildcards; a user can only create roles or assign roles whose
  permissions they hold themselves. Roles can be limited to machine groups (see below).
- Secrets in the database (AI API key) are encrypted with AES-256-GCM using the master key and wiped from
  memory after use. Settings never return a stored secret.
- **Audit log**: append-only (database triggers refuse update, delete and truncate) and hash-chained, so a
  row edited by someone who disables the triggers is detected at verification. The check proves
  tampering after the fact; it cannot prove the *latest* entries were not removed unless you also record the
  head hash elsewhere (export it periodically).

## Roles scoped to machine groups (0.11)

A role either sees every machine (`all_groups`, the default; the built-in roles and `super_admin` always do) or only
the machines that belong to a group it holds a grant on. The grants are `role_group_access(role_id, group_id, access)`
with `access` = `read` or `write`; `write` implies `read`. The effective right is **permission AND group scope**: a
grant never gives a permission, and a permission never reaches a machine outside the scope.

- A machine is visible when it is a member of at least one group the role may read; it is changeable when it is a
  member of at least one group the role may write. A machine in no group is visible only to all-groups roles.
- A machine outside the scope does not exist for the user: every endpoint answers **404**, the same as for an
  unknown id. A visible machine the role may only read answers **403** to any change (host edit or delete, scan,
  quarantine, release, reboot, agent update, patch tasks, approve/reject/cancel/rollback, app center install,
  Docker migration console, waivers on it).
- The scope is loaded with the user on each request (`AuthUser.scope`, `server/src/scope.rs`) and API tokens and
  MCP calls use their user's scope. Helpers: `user.check_host(c, id, write)`, `user.check_task`, `user.check_group`,
  `user.host_ids(c, write)` (`None` = no filtering) and `user.require_all_groups()`.
- Filtered by scope: hosts, host detail, metrics and patching explanation, groups (and their member ids), packages
  and the hosts of a package, vulnerabilities (only CVEs present on visible machines, with the visible exposure),
  tasks and their detail, the Docker menu and migration console, the app center view of a host, waivers, the audit
  log (only entries about visible machines), the dashboard counters, activity and patch calendar, enrolment tokens
  (only those enrolling into a visible group), policies (only those that reach a visible group), reports (only those
  limited to visible groups) and the MCP tools.
- Not available to a scoped role (403), because the data or the effect is global: server logs, notification history,
  creating a group, creating, changing or deleting policies, importing the CVE feed, creating, changing, deleting or
  sending reports, and an enrolment token without a group. Settings, the catalog and notification channels stay
  governed by their permissions only: give those to a scoped role only if the whole configuration may be seen.
- Changing a machine's groups needs `write` on every group it is put into; memberships in groups the role cannot see
  are left untouched.
- A role manager cannot grant more reach than it has: a scoped role cannot create an all-groups role, grant a group it
  does not hold, or raise `read` to `write`, and cannot assign a role that reaches more than its own.
- Roles API: `GET/POST /roles` and `PUT /roles/{id}` carry `all_groups: bool` and `group_access: [{group_id, access}]`
  (the PUT replaces the grants). Deleting a group removes its grants. `GET /auth/me` returns `all_groups`,
  `read_groups` and `write_groups`.

## App center self-service (0.7)

Updates started from the desktop app center need no approval, so the server limits what they can do: the request
comes from the agent's own signed identity (a host only ever acts on itself), the local user comes from the socket's
peer credentials, the app center and the host's **Updates from the app center** switch must be on, the host must not
be pending or quarantined, one patch or rollback at a time, and every name must be a pending *system* update of that
machine. Everything is audited (`portal.update_requested`, task requested by `local:<user>@<host>`). Uploaded app
icons are checked by content, size-limited and only shown through `<img>`.

## Applying a Docker version (0.7.4)

The only thing the agent writes outside its own directories is the `image:` line of a compose file, and only when asked
by a signed command that the server builds from the container's own inventory (never from an image name in a request).
The agent re-checks that the new reference is the running one with another tag, edits one literal line it can identify
without doubt, keeps the original for the rollback and leaves any file that changed since alone. A major version needs an
explicit confirmation. See `modules.md`.

## Two-factor authentication (0.11)

Local accounts can enable TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30 s; works with Google Authenticator, Aegis, 2FAS,
Authy). The secret is sealed with the master key (AES-256-GCM, `users.totp_secret`), recovery codes are kept as
HMAC-SHA256 hashes under a key derived from the master key, and the last accepted time-step is stored so a code works
once (replay protection). One step of clock drift either way is accepted.

- **Login.** `POST /auth/login` with a correct password answers `{ "mfa_required": true, "mfa_token": ... }` instead of a
  session when the account has 2FA. The token is a 5-minute JWT with issuer `mfa`; it is not a session and the API
  rejects it everywhere else. `POST /auth/login/2fa { mfa_token, code }` (a TOTP code or a recovery code) sets the
  session cookie. Wrong codes count against `failed_logins` like wrong passwords (5 failures lock the account for 15
  minutes); the counter is only reset once both factors passed.
- **Enrolment (Account page).** `POST /auth/2fa/setup { password }` returns the secret and the `otpauth://` URI (the UI
  draws the QR code in the browser), `POST /auth/2fa/enable { code }` confirms and returns 10 recovery codes, shown once.
  `POST /auth/2fa/disable { password, code }` turns it off; `GET /auth/2fa` gives the status.
- **Admin.** `DELETE /users/{id}/2fa` (permission `users:write`) disables a user's 2FA (lost phone). The Users page shows
  the status per account.
- **Policy.** Setting `security.require_2fa` (off by default, Users page switch, `settings:write`): local accounts without
  2FA are sent to `/two-factor/` right after sign-in and every other call of their browser session answers 403
  "two-factor enrollment required" until they enrol (same pattern as `must_change_password`). Single sign-on accounts
  are exempt (their identity provider handles MFA). Personal API tokens (`cpat_`) are not affected.
- **Audit.** `auth.password_ok_2fa_pending`, `auth.2fa_failed` (with a reason), `auth.2fa_setup_started`,
  `auth.2fa_enabled`, `auth.2fa_disabled`, `auth.2fa_recovery_used`, `user.2fa_reset`.

## Known limits

- The server → PostgreSQL link is not TLS-protected (the client library is compiled without OpenSSL). Keep it on a private network or a unix socket.
- No per-IP rate limit on sign-in (account lockout only); put a proxy rate limit in front.
- The web UI's content-security policy allows inline scripts (required by the static export).
- Operational messages written by the server and agents (task messages, risk reasoning, audit actions) are
  in English whatever the UI language; the UI's own text is fully bilingual.
- A task in flight is lost if the agent restarts; the server marks it failed after 90 minutes of silence.
- OIDC/SSO, SMTP/SMS, SIEM export and Vault are not implemented yet.
- Verified on Linux with the mock package backend and unit-tested parsers. The apt and pacman paths
  run real commands that were not exercised on those systems here; `nft` rule generation is tested
  but the rules were not applied on a live host.
