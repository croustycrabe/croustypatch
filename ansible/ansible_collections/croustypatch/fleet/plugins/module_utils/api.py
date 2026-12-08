# -*- coding: utf-8 -*-
# MIT License (see the repository LICENSE)
"""Small CroustyPatch API client (standard library only). It runs on the Ansible controller: the API token never
reaches a managed host."""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

import json
import os
import ssl
from urllib import error, request

ENV_URL = "CROUSTYPATCH_URL"
ENV_TOKEN = "CROUSTYPATCH_API_TOKEN"
ENV_CA = "CROUSTYPATCH_CA_FILE"


class ApiError(Exception):
    def __init__(self, message, status=None):
        super(ApiError, self).__init__(message)
        self.status = status


def normalize_url(url):
    return (url or "").strip().rstrip("/").lower()


class Client(object):
    def __init__(self, url=None, token=None, validate_certs=True, ca_path=None, timeout=30):
        self.url = (url or os.environ.get(ENV_URL, "")).strip().rstrip("/")
        self.token = token or os.environ.get(ENV_TOKEN, "")
        ca_path = ca_path or os.environ.get(ENV_CA) or None
        if not self.url:
            raise ApiError("api_url is not set (task option or the %s environment variable)" % ENV_URL)
        if not self.token:
            raise ApiError("api_token is not set (task option or the %s environment variable)" % ENV_TOKEN)
        if not self.url.startswith(("https://", "http://")):
            raise ApiError("api_url must start with https:// (or http:// behind a trusted network)")
        if not validate_certs:
            self.ctx = ssl._create_unverified_context()
        else:
            self.ctx = ssl.create_default_context(cafile=ca_path)
        self.timeout = timeout

    def call(self, method, path, body=None, ok_404=False):
        """Returns (status, parsed JSON or None). 404 is returned instead of raised when ok_404 is set."""
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = request.Request(self.url + "/api/v1" + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + self.token)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            resp = request.urlopen(req, timeout=self.timeout, context=self.ctx)
            raw = resp.read()
            return resp.status, (json.loads(raw.decode("utf-8")) if raw else None)
        except error.HTTPError as e:
            if e.code == 404 and ok_404:
                return 404, None
            detail = ""
            try:
                detail = json.loads(e.read().decode("utf-8")).get("error", "")
            except Exception:
                pass
            hint = {401: " (is the API token valid and not expired?)", 403: " (the token's account lacks a permission)"}.get(e.code, "")
            raise ApiError("%s %s: HTTP %s %s%s" % (method, path, e.code, detail, hint), e.code)
        except (error.URLError, ssl.SSLError, OSError) as e:
            raise ApiError("cannot reach %s: %s" % (self.url, getattr(e, "reason", e)))

    def get_host(self, agent_id):
        """The host record for an agent id, or None when the server does not know it."""
        status, body = self.call("GET", "/hosts/%s" % agent_id, ok_404=True)
        return (body or {}).get("host") if status == 200 else None

    def group_id(self, name):
        """The id of the host group with this name (needs groups:read)."""
        _, groups = self.call("GET", "/groups")
        for g in groups or []:
            if g.get("name") == name:
                return g["id"]
        raise ApiError("there is no host group named %r on the server" % name)

    def find_hosts(self, hostname):
        """Host records whose hostname matches exactly (case-insensitive)."""
        from urllib.parse import quote

        _, hosts = self.call("GET", "/hosts?q=%s" % quote(hostname))
        return [h for h in (hosts or []) if (h.get("hostname") or "").lower() == hostname.lower()]

    def mint_token(self, hostname, label, group_id=None, environment=None, mode=None, modules=None, hours=1):
        body = {"label": label, "hostname": hostname, "max_uses": 1, "hours": hours}
        for key, val in (("group_id", group_id), ("environment", environment), ("comm_mode", mode), ("modules", modules)):
            if val is not None:
                body[key] = val
        _, resp = self.call("POST", "/enrollment-tokens", body)
        if (resp["details"].get("hostname") or "").lower() != hostname.lower():
            # An older server ignores the field and would hand out an unbound token: do not use it.
            self.revoke_token(resp["details"]["id"])
            raise ApiError("this server does not support host-bound enrolment tokens (CroustyPatch 0.11 or newer is needed)")
        return resp["token"], resp["details"]["id"]

    def revoke_token(self, token_id):
        try:
            self.call("DELETE", "/enrollment-tokens/%s" % token_id, ok_404=True)
        except ApiError:
            pass

    def delete_host(self, agent_id):
        self.call("DELETE", "/hosts/%s" % agent_id, ok_404=True)
