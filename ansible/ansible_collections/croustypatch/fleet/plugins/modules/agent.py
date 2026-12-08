#!/usr/bin/python
# -*- coding: utf-8 -*-
# MIT License (see the repository LICENSE)
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: agent
short_description: Install and enrol (or remove) the CroustyPatch agent on a host
version_added: "0.1.0"
description:
  - Makes sure the CroustyPatch agent is installed on the host, enrolled with your server, and seen as online by it.
  - "The check is made against the server, not only the host: the agent id the host reports must exist on the server,
    and the host must be enrolled with the server given in O(server_url).
    A host deleted on the server, or enrolled elsewhere, is enrolled again."
  - Enrolment uses a single-use token created through the API for this host name, valid for one hour and revoked as
    soon as the host has used it (or the run failed). The host name guards against accidental reuse; the single use,
    short life and revocation are the real protection, since a host reports its own name. The API token stays on the
    controller and never reaches the managed host.
  - Needs root on the host (use C(become=true)). The host must be able to reach O(server_url).
  - This is an action plugin; the part that runs on the host is the module of the same name.
options:
  state:
    description:
      - V(present) installs and enrols when needed. V(absent) removes the agent from the host.
    type: str
    choices: [present, absent]
    default: present
  server_url:
    description:
      - URL of the server as the managed hosts reach it. Defaults to O(api_url).
    type: str
  api_url:
    description:
      - URL of the server as the controller reaches it. Defaults to the E(CROUSTYPATCH_URL) environment variable.
    type: str
  api_token:
    description:
      - CroustyPatch API token (C(cpat_...)). Defaults to the E(CROUSTYPATCH_API_TOKEN) environment variable.
      - The account needs C(enrollment:create) and C(hosts:read) (plus C(groups:read) for O(group) and
        C(hosts:delete) for O(delete_host)). A dedicated account with only those permissions is advised.
    type: str
  validate_certs:
    description: Check the server certificate (controller side and, with O(ca_file), host side).
    type: bool
    default: true
  api_ca_file:
    description:
      - PEM file on the controller to trust for the API (private CA or self-signed). Defaults to
        E(CROUSTYPATCH_CA_FILE).
    type: path
  ca_file:
    description:
      - PEM file B(on the managed host) that the agent pins as the only trust anchor for the server (copy it there
        first, for example with C(ansible.builtin.copy)).
    type: path
  group:
    description: Name of the host group the host joins when it enrols.
    type: str
  host_environment:
    description: Environment recorded for the host at enrolment.
    type: str
    choices: [production, staging, dev]
  mode:
    description: V(pull) keeps a tunnel open to the server, V(push) sends telemetry periodically.
    type: str
    choices: [pull, push]
  modules:
    description:
      - Optional modules for this host, as in the web UI's Add agent wizard. The keys are module names and the values
        booleans (for example docker and openscap set to true).
    type: dict
  portal_gui:
    description: Install the desktop app center. Omit to let the installer decide (laptops and workstations).
    type: bool
  dry_run:
    description: Install an agent that only logs what it would do.
    type: bool
    default: false
  wait:
    description:
      - Seconds to wait, after a fresh enrolment, for proof that the agent runs (an open tunnel in pull mode, a message in push
        mode). V(0) skips the wait. In push mode the first message comes after one heartbeat (60 s by default), so keep
        this above it.
    type: int
    default: 90
  delete_host:
    description: With O(state=absent), also delete the host record (and its history) on the server.
    type: bool
    default: false
author:
  - CroustyPatch contributors
notes:
  - Supports check mode.
"""

EXAMPLES = r"""
- name: Enrol every host of the group
  hosts: all
  become: true
  environment:
    CROUSTYPATCH_URL: https://patch.example.org
    CROUSTYPATCH_API_TOKEN: "{{ vault_croustypatch_token }}"
  tasks:
    - croustypatch.fleet.agent:
        group: web
        host_environment: production

- name: Remove an agent and its record
  croustypatch.fleet.agent:
    state: absent
    delete_host: true
"""

RETURN = r"""
agent_id:
  description: Id of the host on the server.
  returned: when enrolled
  type: str
version:
  description: Agent version installed on the host.
  returned: when installed
  type: str
host:
  description: The server's record of the host (status, last_seen_at, group_ids, ...).
  returned: when state=present
  type: dict
actions:
  description: What was done, in order.
  returned: always
  type: list
  elements: str
"""

from ansible.module_utils.basic import AnsibleModule


def main():
    # The work is done by the action plugin of the same name (plugins/action/agent.py), which runs on the controller.
    AnsibleModule(argument_spec={}, supports_check_mode=True).fail_json(msg="croustypatch.fleet.agent is an action plugin: it can't be run as a bare module")


if __name__ == "__main__":
    main()
