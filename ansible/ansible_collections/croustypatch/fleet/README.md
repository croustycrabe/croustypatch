# Ansible Collection: croustypatch.fleet

Install, enrol and remove [CroustyPatch](../../../../README.md) agents from Ansible, and read the fleet state.

| Name | Purpose |
|---|---|
| `croustypatch.fleet.agent` | Agent installed, enrolled with your server and seen running (or `state: absent`) |
| `croustypatch.fleet.host_info` | Host records from the server |

Both run their API calls on the controller; the API token never reaches a managed host. Full guide, required API
permissions and design notes: [docs/ansible.md](../../../../docs/ansible.md).

Set the connection on the controller: `module_defaults` as below, or the `CROUSTYPATCH_URL` and
`CROUSTYPATCH_API_TOKEN` environment variables of the shell that runs `ansible-playbook`. A play's `environment:` keyword
does not work, it applies to the managed host.

```yaml
- hosts: all
  become: true
  module_defaults:
    croustypatch.fleet.agent:
      api_url: https://patch.example.org
      api_token: "{{ vault_croustypatch_token }}"
  tasks:
    - croustypatch.fleet.agent:
        group: web
```

Requires ansible-core 2.15 or newer on the controller and an agent/server of CroustyPatch 0.11 or newer (the
hostname-bound enrolment tokens and `croustypatch-agent status`).
