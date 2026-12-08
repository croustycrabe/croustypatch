# -*- coding: utf-8 -*-
# MIT License (see the repository LICENSE)
"""Controller side of croustypatch.fleet.agent: talks to the CroustyPatch API (the token never leaves the
controller) and drives the host-side module croustypatch.fleet.agent_host."""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import time
from datetime import datetime, timedelta

from ansible.errors import AnsibleActionFail
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ansible.plugins.action import ActionBase

from ansible_collections.croustypatch.fleet.plugins.module_utils.api import ApiError, Client, normalize_url

SPEC = dict(
    state=dict(type="str", default="present", choices=["present", "absent"]),
    server_url=dict(type="str"),
    api_url=dict(type="str"),
    api_token=dict(type="str", no_log=True),
    validate_certs=dict(type="bool", default=True),
    api_ca_file=dict(type="path"),
    ca_file=dict(type="path"),
    group=dict(type="str"),
    host_environment=dict(type="str", choices=["production", "staging", "dev"]),
    mode=dict(type="str", choices=["pull", "push"]),
    modules=dict(type="dict"),
    portal_gui=dict(type="bool"),
    dry_run=dict(type="bool", default=False),
    wait=dict(type="int", default=90),
    delete_host=dict(type="bool", default=False),
)

HOST = "croustypatch.fleet.agent_host"


class ActionModule(ActionBase):
    _supports_check_mode = True
    _requires_connection = True

    def _host(self, task_vars, **args):
        args = dict((k, v) for k, v in args.items() if v is not None)
        res = self._execute_module(module_name=HOST, module_args=args, task_vars=task_vars)
        if res.get("failed") or "status" not in res:
            raise AnsibleActionFail(res.get("msg") or res.get("module_stderr") or "the host-side module failed: %s" % res)
        return res

    def run(self, tmp=None, task_vars=None):
        result = super(ActionModule, self).run(tmp, task_vars)
        task_vars = task_vars or {}
        check = self._task.check_mode or (self._play_context.check_mode if hasattr(self._play_context, "check_mode") else False)
        validator = ArgumentSpecValidator(SPEC)
        checked = validator.validate(dict(self._task.args))
        if checked.error_messages:
            raise AnsibleActionFail("; ".join(checked.error_messages))
        a = checked.validated_parameters
        try:
            client = Client(a["api_url"], a["api_token"], a["validate_certs"], a["api_ca_file"])
        except ApiError as e:
            raise AnsibleActionFail(str(e))
        server_url = (a["server_url"] or client.url).rstrip("/")
        validate = a["validate_certs"]
        actions = []
        try:
            status = self._host(task_vars, phase="status")["status"]
            if a["state"] == "absent":
                return self._absent(a, client, status, task_vars, check, actions, result)
            return self._present(a, client, server_url, validate, status, task_vars, check, actions, result)
        except ApiError as e:
            raise AnsibleActionFail(str(e))

    # ------------------------------------------------------------------ present
    def _present(self, a, client, server_url, validate, status, task_vars, check, actions, result):
        changed = False
        fresh = False
        # An agent too old to report its status: let the installer upgrade the binary (it keeps the enrolment).
        if status.get("legacy"):
            actions.append("upgrade the agent binary")
            changed = True
            if not check:
                status = self._install(a, server_url, validate, "", False, task_vars)
        reason = self._enrolment_problem(status, server_url, client)
        if reason:
            actions.append("enrol the host (%s)" % reason)
            changed = True
            if check:
                result.update(changed=True, actions=actions, msg="would " + "; ".join(actions))
                return result
            fresh = True
            group_id = client.group_id(a["group"]) if a["group"] else None
            hostname = status["hostname"]
            token, token_id = client.mint_token(hostname, "ansible: %s" % hostname, group_id, a["host_environment"], a["mode"], a["modules"])
            try:
                status = self._install(a, server_url, validate, token, status.get("enrolled", False), task_vars)
            finally:
                # The token is single use and short lived; revoking it now just closes the window if the run failed.
                client.revoke_token(token_id)
            reason = self._enrolment_problem(status, server_url, client)
            if reason:
                raise AnsibleActionFail("the agent was installed but is not correctly enrolled: %s" % reason)
        host = client.get_host(status["agent_id"]) if status.get("agent_id") else None
        if fresh and host and a["wait"] > 0:
            # Right after enrolment the server shows the host online even if the agent never starts, so wait for
            # proof it is running: an open tunnel (pull) or a message newer than the install (push).
            deadline = time.time() + a["wait"]
            while not self._alive(host) and time.time() < deadline:
                time.sleep(3)
                host = client.get_host(status["agent_id"]) or host
            if not self._alive(host):
                raise AnsibleActionFail("the host is enrolled (%s) but the server does not see its agent running after %ss (status: %s, connected: %s); check 'systemctl status croustypatch-agent' on the host" % (status["agent_id"], a["wait"], host.get("status"), host.get("connected")))
        result.update(changed=changed, actions=actions, agent_id=status.get("agent_id"), version=status.get("version"), host=host or {})
        return result

    @staticmethod
    def _ts(value):
        try:
            return datetime.strptime(value.rstrip("Z").split(".")[0], "%Y-%m-%dT%H:%M:%S")
        except (ValueError, AttributeError):
            return None

    def _alive(self, host):
        """Proof that the agent runs. Enrolment itself marks the host online and 'seen', so that proves nothing."""
        if host.get("status") != "online":
            return False
        if host.get("comm_mode") == "pull":
            return bool(host.get("connected"))
        # Push: a message that came after enrolment. Both timestamps are the server's, so clocks do not matter.
        seen, enrolled = self._ts(host.get("last_seen_at")), self._ts(host.get("enrolled_at"))
        return bool(seen and enrolled and seen >= enrolled + timedelta(seconds=5))

    def _enrolment_problem(self, status, server_url, client):
        """Why this host is not correctly enrolled, or None. Verified against the server, not just the files."""
        if not status.get("installed"):
            return "the agent is not installed"
        if not status.get("enrolled") or not status.get("agent_id"):
            return "no identity on the host"
        if normalize_url(status.get("server_url")) != normalize_url(server_url):
            return "enrolled with another server (%s)" % status.get("server_url")
        if client.get_host(status["agent_id"]) is None:
            return "the server does not know agent %s (host deleted?)" % status["agent_id"]
        return None

    def _install(self, a, server_url, validate, token, force, task_vars):
        args = dict(phase="install", server_url=server_url, enroll_token=token, force=force, mode=a["mode"], ca_file=a["ca_file"], ca_path=a["ca_file"], portal_gui=a["portal_gui"], dry_run=a["dry_run"], validate_certs=validate)
        return self._host(task_vars, **args)["status"]

    # ------------------------------------------------------------------- absent
    def _absent(self, a, client, status, task_vars, check, actions, result):
        changed = False
        agent_id = status.get("agent_id")
        if status.get("installed"):
            actions.append("uninstall the agent")
            changed = True
            if not check:
                self._host(task_vars, phase="uninstall", purge=True)
        if a["delete_host"] and agent_id and client.get_host(agent_id) is not None:
            actions.append("delete the host record %s" % agent_id)
            changed = True
            if not check:
                client.delete_host(agent_id)
        result.update(changed=changed, actions=actions, agent_id=agent_id)
        return result
