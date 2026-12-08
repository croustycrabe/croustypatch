#!/usr/bin/python
# -*- coding: utf-8 -*-
# MIT License (see the repository LICENSE)
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: host_info
short_description: Read host records from the CroustyPatch server
version_added: "0.1.0"
description:
  - Lists the hosts the server knows, or looks one up by name or agent id. Runs on the controller (it does not
    connect to the managed host), so it works from any play.
options:
  api_url:
    description: Server URL. Defaults to the E(CROUSTYPATCH_URL) environment variable.
    type: str
  api_token:
    description: API token with C(hosts:read). Defaults to E(CROUSTYPATCH_API_TOKEN).
    type: str
  validate_certs:
    description: Check the server certificate.
    type: bool
    default: true
  api_ca_file:
    description: PEM file on the controller to trust for the API. Defaults to E(CROUSTYPATCH_CA_FILE).
    type: path
  hostname:
    description: Only the host with this name.
    type: str
  agent_id:
    description: Only the host with this agent id. Exclusive with O(hostname).
    type: str
author:
  - CroustyPatch contributors
"""

EXAMPLES = r"""
- croustypatch.fleet.host_info:
    hostname: "{{ ansible_hostname }}"
  register: info
  delegate_to: localhost
"""

RETURN = r"""
hosts:
  description: Host records (id, hostname, status, last_seen_at, group_ids, updates, security_updates, ...).
  returned: always
  type: list
  elements: dict
"""

from ansible.module_utils.basic import AnsibleModule


def main():
    AnsibleModule(argument_spec={}, supports_check_mode=True).fail_json(msg="croustypatch.fleet.host_info is an action plugin: it can't be run as a bare module")


if __name__ == "__main__":
    main()
