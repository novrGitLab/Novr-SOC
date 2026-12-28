"""NetBird management API client for PRIVATE NETWORK connectors (server-side only; the browser never sees it).

NovrSOC provisions each customer connector as a managed NetBird peer and limits what it can reach:
  * one group per registered network holds that network's connector peers;
  * a single-use, short-lived setup key (auto-assigning that group) enrolls each connector; only its id is kept;
  * a route exists ONLY for an approved address range, distributed ONLY to the platform scanner group;
  * one access policy per network lets the platform scanner group reach that network's group in ONE direction.
There is no policy between customer networks, none towards customer peers from anything but the scanner group, and nothing
here touches any other NetBird object (names are prefixed `nv-` and only objects NovrSOC created are changed).

Least privilege: NETBIRD_API_TOKEN belongs to a service user restricted to groups, routes, policies, setup keys and peers.
TLS verification is always on (NETBIRD_CA_CERT / NETBIRD_TLS_SERVERNAME). Reads and deletes retry with backoff; creates never do
(a repeated POST could create a second object), and a create is looked up by name first so a retry from the caller is safe.
Configuration: NETBIRD_URL, NETBIRD_API_TOKEN, NETBIRD_MANAGEMENT_URL (what connectors dial), NETBIRD_SCANNER_GROUP.
"""
from __future__ import annotations

import re
import threading
from collections.abc import Mapping
from typing import Any

from app.connectors.base import ConnectorError, ConnectorRejected, ConnectorUnavailable, ConnectorUnconfigured, load_endpoint
from app.connectors.wazuh_live import HttpService

CREDENTIALS = ("NETBIRD_API_TOKEN",)
NAME = re.compile(r"^nv-[a-z0-9-]{1,60}$")
OBJECT_ID = re.compile(r"^[A-Za-z0-9]{6,40}$")
PREFIX = "nv-"


class NetbirdRejected(ConnectorError):
    """The service refused the operation itself (name taken, invalid object)."""


class Netbird:
    def __init__(self, reads: HttpService, writes: HttpService, token: str, management_url: str, scanner_group: str):
        self.reads, self.writes = reads, writes
        self._auth = {"Authorization": f"Token {token}"}
        self.management_url, self.scanner_group_name = management_url, scanner_group
        self._scanner_group_id: str | None = None
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- plumbing
    def _call(self, method: str, path: str, *, json: Any = None, params: Mapping[str, Any] | None = None, ok_missing: bool = False) -> Any:
        http = self.reads if method in ("GET", "DELETE") else self.writes
        r = http.request(method, path, headers=self._auth, params=params, json=json)
        if r.status_code == 404 and ok_missing:
            return None
        if r.status_code >= 400:
            detail = ""
            try:
                body = r.json()
                detail = str(body.get("message") or "")[:160] if isinstance(body, dict) else ""
            except ValueError:
                pass
            raise NetbirdRejected(f"the private network service refused the request ({r.status_code}){': ' + detail if detail else ''}")
        if not r.content:
            return None
        try:
            return r.json()
        except ValueError:
            raise ConnectorUnavailable("the private network service returned a response that is not JSON") from None

    @staticmethod
    def _id(obj: Any) -> str:
        v = str((obj or {}).get("id") or "") if isinstance(obj, dict) else ""
        if not OBJECT_ID.match(v):
            raise ConnectorUnavailable("the private network service returned an unexpected object")
        return v

    @staticmethod
    def _owned(name: str) -> str:
        if not NAME.match(name):
            raise NetbirdRejected("invalid object name")
        return name

    def health(self) -> None:
        self._call("GET", "/api/groups")

    # ---------------------------------------------------------------- groups
    def _group_named(self, name: str) -> dict | None:
        for g in self._call("GET", "/api/groups", params={"name": name}, ok_missing=True) or []:
            if isinstance(g, dict) and g.get("name") == name:
                return g
        return None

    def scanner_group_id(self) -> str:
        """The platform scanner group (must already exist: it is the only source allowed to reach customer networks)."""
        with self._lock:
            if self._scanner_group_id is None:
                g = self._group_named(self.scanner_group_name)
                if g is None:
                    raise ConnectorUnconfigured("the platform scanner group does not exist in the private network service")
                self._scanner_group_id = self._id(g)
            return self._scanner_group_id

    def ensure_group(self, name: str) -> str:
        self._owned(name)
        g = self._group_named(name)
        return self._id(g) if g else self._id(self._call("POST", "/api/groups", json={"name": name, "peers": []}))

    def delete_group(self, group_id: str) -> None:
        self._call("DELETE", f"/api/groups/{self._safe(group_id)}", ok_missing=True)

    # ---------------------------------------------------------------- setup keys and peers
    def create_setup_key(self, name: str, group_id: str, ttl_seconds: int) -> tuple[str, str]:
        """A one-off key that auto-assigns `group_id`. Returns (key id, key); the key is returned to the installer once.
        The service refuses lifetimes under one day, so the key is also single-use and NovrSOC revokes it when the connector first reports in."""
        self._owned(name)
        body = self._call("POST", "/api/setup-keys", json={"name": name, "type": "one-off", "expires_in": max(86400, int(ttl_seconds)), "revoked": False,
                                                           "auto_groups": [self._safe(group_id)], "usage_limit": 1, "ephemeral": False})
        key = str((body or {}).get("key") or "") if isinstance(body, dict) else ""
        if not key:
            raise ConnectorUnavailable("the private network service did not return a setup key")
        return self._id(body), key

    def revoke_setup_key(self, key_id: str) -> None:
        self._call("DELETE", f"/api/setup-keys/{self._safe(key_id)}", ok_missing=True)

    def find_peer(self, name: str) -> str | None:
        for p in self._call("GET", "/api/peers", params={"name": name}, ok_missing=True) or []:
            if isinstance(p, dict) and p.get("name") == name:
                return self._id(p)
        return None

    def delete_peer(self, peer_id: str) -> None:
        self._call("DELETE", f"/api/peers/{self._safe(peer_id)}", ok_missing=True)

    # ---------------------------------------------------------------- access: policy and routes
    def ensure_policy(self, name: str, network_group: str) -> str:
        """ONE-direction access from the platform scanner group to the network's group; nothing else."""
        self._owned(name)
        for p in self._call("GET", "/api/policies") or []:
            if isinstance(p, dict) and p.get("name") == name:
                return self._id(p)
        rule = {"name": name, "description": "NovrSOC scanner access to one customer network", "enabled": True, "action": "accept",
                "bidirectional": False, "protocol": "all", "sources": [self.scanner_group_id()], "destinations": [self._safe(network_group)]}
        return self._id(self._call("POST", "/api/policies", json={"name": name, "description": "Managed by NovrSOC", "enabled": True, "rules": [rule]}))

    def delete_policy(self, policy_id: str) -> None:
        self._call("DELETE", f"/api/policies/{self._safe(policy_id)}", ok_missing=True)

    def ensure_route(self, label: str, cidr: str, network_group: str) -> str:
        """A route for ONE approved range, served by the network's connector group, distributed to the scanner group only."""
        self._owned(label)
        for r in self._call("GET", "/api/routes") or []:
            if isinstance(r, dict) and r.get("network_id") == label:
                return self._id(r)
        body = {"description": "Managed by NovrSOC", "network_id": label, "enabled": True, "peer_groups": [self._safe(network_group)],
                "network": cidr, "metric": 9999, "masquerade": True, "groups": [self.scanner_group_id()], "keep_route": True}
        return self._id(self._call("POST", "/api/routes", json=body))

    def delete_route(self, route_id: str) -> None:
        self._call("DELETE", f"/api/routes/{self._safe(route_id)}", ok_missing=True)

    @staticmethod
    def _safe(object_id: str) -> str:
        if not OBJECT_ID.match(object_id or ""):
            raise NetbirdRejected("invalid object id")
        return object_id


def netbird_from_env(env: Mapping[str, str], app_env: str, *, transport=None, sleep=None) -> Netbird:
    ep = load_endpoint("NETBIRD", env, app_env=app_env, credential_names=CREDENTIALS)
    mgmt = (env.get("NETBIRD_MANAGEMENT_URL") or "").strip().rstrip("/")
    if not mgmt.startswith("https://"):
        raise ConnectorUnconfigured("NETBIRD_MANAGEMENT_URL must be an https address")
    scanner = (env.get("NETBIRD_SCANNER_GROUP") or "").strip()
    if not scanner:
        raise ConnectorUnconfigured("NETBIRD_SCANNER_GROUP is not set")
    kw = {"transport": transport} | ({"sleep": sleep} if sleep else {})
    return Netbird(HttpService(ep, retries=2, **kw), HttpService(ep, retries=0, **kw), env["NETBIRD_API_TOKEN"], mgmt, scanner)
