#!/usr/bin/python
# -*- coding: utf-8 -*-
# MIT License (see the repository LICENSE)
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
---
module: agent_host
short_description: Host-side helper of croustypatch.fleet.agent (internal)
version_added: "0.1.0"
description:
  - Runs on the managed host for the C(croustypatch.fleet.agent) action plugin. It reports the agent's status, runs the
    installer, or uninstalls. Not meant to be called directly, use M(croustypatch.fleet.agent) instead.
options:
  phase:
    description: What to do.
    type: str
    required: true
    choices: [status, install, uninstall]
  server_url:
    description: Server URL as the host reaches it (install).
    type: str
  enroll_token:
    description: Single-use enrolment token (install).
    type: str
  force:
    description: Enrol again even if the host already has an identity (install).
    type: bool
    default: false
  mode:
    description: Agent mode (install).
    type: str
    choices: [pull, push]
  ca_file:
    description: PEM file on the host the agent pins for the server (install).
    type: path
  ca_path:
    description: PEM file on the host used to verify the server while downloading the installer.
    type: path
  portal_gui:
    description: Install the desktop app center (install).
    type: bool
  dry_run:
    description: Install an agent that only logs (install).
    type: bool
    default: false
  purge:
    description: Also delete the identity, state and configuration (uninstall).
    type: bool
    default: true
  validate_certs:
    description: Check the server certificate while downloading the installer.
    type: bool
    default: true
author:
  - CroustyPatch contributors
"""

EXAMPLES = r"""
# Called by croustypatch.fleet.agent.
"""

RETURN = r"""
status:
  description: The agent's own report (installed, enrolled, agent_id, version, server_url, service_active) and the host's kernel hostname.
  returned: always
  type: dict
"""

import json
import os
import re
import socket
import tempfile

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.urls import fetch_url

BIN = "/usr/local/bin/croustypatch-agent"


def _legacy_status():
    """An agent from before the status command: what it keeps in its files says who it is and where it is enrolled."""
    agent_id = server_url = None
    try:
        with open("/var/lib/croustypatch/identity.json") as f:
            agent_id = json.load(f).get("agent_id")
    except (IOError, OSError, ValueError):
        pass
    try:
        with open("/etc/croustypatch/agent.toml") as f:
            m = re.search(r'^\s*server_url\s*=\s*"([^"]*)"', f.read(), re.M)
            server_url = m.group(1) if m else None
    except (IOError, OSError):
        pass
    return {"installed": True, "enrolled": bool(agent_id and server_url), "legacy": True, "version": None, "agent_id": agent_id, "server_url": server_url}


def run_status(module):
    st = _agent_status(module)
    # The name the agent will register under (it reads the same kernel hostname): the token is tied to it.
    st["hostname"] = socket.gethostname()
    return st


def _agent_status(module):
    if not os.path.isfile(BIN):
        return {"installed": False, "enrolled": False}
    rc, out, err = module.run_command([BIN, "status"])
    if rc != 0:
        return _legacy_status()
    return json.loads(out)


def do_install(module):
    p = module.params
    if os.geteuid() != 0:
        module.fail_json(msg="installing the agent needs root: use become: true")
    server = p["server_url"].rstrip("/")
    resp, info = fetch_url(module, server + "/api/v1/agent/install.sh", method="GET", ca_path=p["ca_path"])
    if info["status"] != 200:
        module.fail_json(msg="cannot download the installer from %s: %s %s" % (server, info["status"], info.get("msg")))
    fd, path = tempfile.mkstemp(prefix="croustypatch-install-", suffix=".sh")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(resp.read())
        env = {"CROUSTYPATCH_ENROLL_TOKEN": p["enroll_token"], "CROUSTYPATCH_MODE": p["mode"] or "pull"}
        if not p["force"]:
            env["CROUSTYPATCH_IF_MISSING"] = "1"
        if p["ca_file"]:
            env["CROUSTYPATCH_CA_FILE"] = p["ca_file"]
        if p["dry_run"]:
            env["CROUSTYPATCH_DRY_RUN"] = "1"
        if p["portal_gui"] is not None:
            env["CROUSTYPATCH_PORTAL_GUI"] = "1" if p["portal_gui"] else "0"
        rc, out, err = module.run_command(["sh", path], environ_update=env)
    finally:
        os.unlink(path)
    if rc != 0:
        module.fail_json(msg="the installer failed (rc=%s): %s" % (rc, (err or out).strip()[-600:]))
    return run_status(module)


def main():
    module = AnsibleModule(
        argument_spec=dict(
            phase=dict(type="str", required=True, choices=["status", "install", "uninstall"]),
            server_url=dict(type="str"),
            enroll_token=dict(type="str", no_log=True),
            force=dict(type="bool", default=False),
            mode=dict(type="str", choices=["pull", "push"]),
            ca_file=dict(type="path"),
            ca_path=dict(type="path"),
            portal_gui=dict(type="bool"),
            dry_run=dict(type="bool", default=False),
            purge=dict(type="bool", default=True),
            validate_certs=dict(type="bool", default=True),
        ),
        supports_check_mode=True,
    )
    phase = module.params["phase"]
    if phase == "status":
        module.exit_json(changed=False, status=run_status(module))
    if module.check_mode:
        module.exit_json(changed=True, status=run_status(module))
    if phase == "install":
        module.exit_json(changed=True, status=do_install(module))
    if os.geteuid() != 0:
        module.fail_json(msg="removing the agent needs root: use become: true")
    if not os.path.isfile(BIN):
        module.exit_json(changed=False, status={"installed": False, "enrolled": False})
    args = [BIN, "uninstall"] + (["--purge"] if module.params["purge"] else [])
    rc, out, err = module.run_command(args)
    if rc != 0:
        module.fail_json(msg="uninstall failed: %s" % (err or out).strip()[-600:])
    module.exit_json(changed=True, status={"installed": False, "enrolled": False})


if __name__ == "__main__":
    main()
