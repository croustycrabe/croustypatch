# -*- coding: utf-8 -*-
# MIT License (see the repository LICENSE)
"""Runs on the controller: reads host records from the CroustyPatch API."""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

from ansible.errors import AnsibleActionFail
from ansible.module_utils.common.arg_spec import ArgumentSpecValidator
from ansible.plugins.action import ActionBase

from ansible_collections.croustypatch.fleet.plugins.module_utils.api import ApiError, Client

SPEC = dict(
    api_url=dict(type="str"),
    api_token=dict(type="str", no_log=True),
    validate_certs=dict(type="bool", default=True),
    api_ca_file=dict(type="path"),
    hostname=dict(type="str"),
    agent_id=dict(type="str"),
)


class ActionModule(ActionBase):
    _supports_check_mode = True
    _requires_connection = False

    def run(self, tmp=None, task_vars=None):
        result = super(ActionModule, self).run(tmp, task_vars)
        checked = ArgumentSpecValidator(SPEC, mutually_exclusive=[("hostname", "agent_id")]).validate(dict(self._task.args))
        if checked.error_messages:
            raise AnsibleActionFail("; ".join(checked.error_messages))
        a = checked.validated_parameters
        try:
            client = Client(a["api_url"], a["api_token"], a["validate_certs"], a["api_ca_file"])
            if a["agent_id"]:
                host = client.get_host(a["agent_id"])
                hosts = [host] if host else []
            elif a["hostname"]:
                hosts = client.find_hosts(a["hostname"])
            else:
                _, hosts = client.call("GET", "/hosts")
        except ApiError as e:
            raise AnsibleActionFail(str(e))
        result.update(changed=False, hosts=hosts or [])
        return result
