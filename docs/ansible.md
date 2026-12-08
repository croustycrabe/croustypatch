# Ansible collection

`croustypatch.fleet` (in `ansible/ansible_collections/croustypatch/fleet/`) installs and enrols agents from a
playbook, checks them against the server, and removes them again.

## What it does

`croustypatch.fleet.agent` makes sure that a host has the agent installed, is enrolled with *your* server, and that the
server sees it running. The check is made against the server, not only the host:

1. The host reports its state with `croustypatch-agent status` (no network call): installed, enrolled, agent id,
   server URL, service state.
2. The controller asks the server whether that agent id exists (`GET /hosts/{id}`) and whether the host is enrolled with
   the server the playbook names.
3. Only when something is missing, the controller creates a single-use enrolment token for that host name (valid one
   hour), the host runs the installer with it, and the token is revoked right after. A host deleted on the server, or enrolled
   with another server, is enrolled again.
4. After a fresh enrolment it waits until the server sees the agent running (an open tunnel in pull mode, a new message
   in push mode).

The API token stays on the controller. A second run changes nothing (`changed: false`); check mode reports what would
be done. `state: absent` runs `croustypatch-agent uninstall --purge` on the host and, with `delete_host: true`, deletes
the host record (and its history) on the server.

`croustypatch.fleet.host_info` reads host records (all, by name or by agent id) from the server.

## Install the collection

It is not published on Galaxy. Install it from the repository, replacing `<ref>` with a tag or branch that contains it:

```sh
ansible-galaxy collection install "git+https://github.com/croustycrabe/croustypatch.git#/ansible/ansible_collections/croustypatch/fleet/,<ref>"
```

The controller needs ansible-core 2.15 or newer.

## Setup

1. In the web UI create a role with these permissions, and an account with that role:
   `enrollment:create`, `enrollment:delete`, `hosts:read`, plus `groups:read` to use `group:` and `hosts:delete`
   to use `delete_host:`. Give the role access to **all machine groups**. A role limited to some groups gets a 403 on a
   task without `group:`, and a host in a group it cannot see looks deleted to the playbook, which would enrol it again
   and create a duplicate record.
2. Sign in as that account and create an API token (account menu > API tokens; `cpat_…`).
3. Give the controller the server address and the token: either as options on each task, or once in the environment.

A play's `environment:` keyword does not work for this: it applies to the managed host, not to the controller. To keep the
settings in the playbook, use `module_defaults` with the `api_url` and `api_token` options.

```sh
export CROUSTYPATCH_URL=https://patch.example.org      # as the controller reaches it
export CROUSTYPATCH_API_TOKEN=cpat_xxxxxxxx            # keep it in Ansible Vault
export CROUSTYPATCH_CA_FILE=/etc/ssl/my-ca.pem         # only for a private CA
```

```yaml
- hosts: all
  become: true
  tasks:
    - croustypatch.fleet.agent:
        group: web             # host group, optional
        host_environment: production
        # server_url: https://patch.internal   # when the hosts reach the server at another address
        # ca_file: /etc/croustypatch/ca.pem    # PEM on the host that the agent pins (copy it there first)
```

An agent older than this release (no `status` command) is upgraded in place first; its identity and server are read
from its files, so it is never enrolled twice. The server must be a release with host-bound tokens, or the play stops
before enrolling anything.

The managed hosts need root (`become`), Python, `curl` or `wget`, and a route to the server.

## Server side additions

- Enrolment tokens accept a `hostname`: a host reporting another name gets the same 401 as for a bad token, and the
  token is not consumed. This only guards against accidental reuse, because a host states its own name when it enrols.
  The real protection of a token is that it is single use, short lived and revoked after use.
- `croustypatch-agent status` prints the installation as JSON; `croustypatch-agent uninstall [--purge]` removes the
  agent (the host record on the server is not touched).
- The installer accepts `CROUSTYPATCH_IF_MISSING=1`: enrol only when the host has no identity yet, even with a token.

## Tested, and not

Against a real server and a throwaway Debian container: enrol (pull and push, with the wait), second run unchanged,
host deleted on the server (re-enrolled), agent not running (the play fails with a clear message), an agent without
`status` (upgraded in place, no duplicate host), HTTPS with a private CA (download and agent pinning), check mode,
removal with `delete_host`, a token revoked after a failed install, and a server without host-bound tokens (refused).

Not covered: the container had no systemd (a stub `systemctl` that really starts and stops the agent stood in), so the
unit itself was not exercised; `state: latest` (upgrade the agent from the playbook) does not exist yet, use the web
UI's *Update agent*; `ansible-test sanity` has not been run; the collection is not published to Galaxy.
