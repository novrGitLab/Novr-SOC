"""A stateful in-memory stand-in for the NetBird management API, used ONLY by tests (the production client always talks to the real service)."""
import json
import re
import uuid

import httpx


def oid() -> str:
    return uuid.uuid4().hex[:20]


class FakeNetbird:
    def __init__(self, scanner_group="novrsoc-scanners"):
        self.groups, self.keys, self.peers, self.policies, self.routes = {}, {}, {}, {}, {}
        self.networks: dict[str, dict] = {}                # id -> {"id","name","resources":{id:obj},"routers":{id:obj}}
        self.calls: list[tuple[str, str]] = []
        self.fail: dict[str, int] = {}                     # "METHOD /api/path-prefix" -> status to answer with
        self.scanner = self.add_group(scanner_group)
        self.scanner_peer = self.add_peer("scanner-host")
        self.groups[self.scanner]["peers"] = [{"id": self.scanner_peer, "name": "scanner-host"}]

    def add_group(self, name):
        gid = oid()
        self.groups[gid] = {"id": gid, "name": name, "peers": []}
        return gid

    def add_peer(self, name, connected=True):
        pid = oid()
        self.peers[pid] = {"id": pid, "name": name, "connected": connected, "last_seen": "2026-12-28T10:00:00Z"}
        return pid

    def _networks(self, method, nid, sub, item, body):
        if nid is None:
            if method == "GET":
                return httpx.Response(200, json=[{k: v for k, v in n.items() if k not in ("resources", "routers")} for n in self.networks.values()])
            if method == "POST":
                n = {**body, "id": oid(), "resources": {}, "routers": {}}
                self.networks[n["id"]] = n
                return httpx.Response(200, json={k: v for k, v in n.items() if k not in ("resources", "routers")})
        n = self.networks.get(nid)
        if n is None:
            return httpx.Response(404, json={"message": "network not found"})
        if sub is None:
            if method == "GET":
                return httpx.Response(200, json={k: v for k, v in n.items() if k not in ("resources", "routers")})
            if method == "DELETE":
                for pid in [p for p, pol in self.policies.items() if any((r.get("destinationResource") or {}).get("id") in n["resources"] for r in pol.get("rules", []))]:
                    raise AssertionError("a network was deleted while a policy still points at one of its resources")
                del self.networks[nid]
                return httpx.Response(200, json={})
        coll = n[sub]
        if item is None:
            if method == "GET":
                return httpx.Response(200, json=list(coll.values()))
            if method == "POST":
                if sub == "routers" and not (body.get("peer") or body.get("peer_groups")):
                    return httpx.Response(422, json={"message": "a router needs a peer or peer groups"})
                if sub == "resources" and not body.get("groups"):
                    return httpx.Response(422, json={"message": "a resource needs groups"})
                o = {**body, "id": oid()}
                coll[o["id"]] = o
                return httpx.Response(200, json=o)
        else:
            if item not in coll:
                return httpx.Response(404, json={"message": "not found"})
            if method == "GET":
                return httpx.Response(200, json=coll[item])
            if method == "DELETE":
                del coll[item]
                return httpx.Response(200, json={})
        return httpx.Response(405, json={"message": "unsupported"})

    def transport(self):
        return httpx.MockTransport(self.handle)

    def handle(self, req: httpx.Request) -> httpx.Response:
        method, path = req.method, req.url.path
        self.calls.append((method, path))
        for k, status in self.fail.items():
            m, prefix = k.split(" ", 1)
            if m == method and path.startswith(prefix):
                return httpx.Response(status, json={"message": "injected failure"})
        if req.headers.get("Authorization", "") != "Token test-token":
            return httpx.Response(401, json={"message": "unauthorized"})
        body = json.loads(req.content) if req.content else {}
        name = req.url.params.get("name")
        nm = re.match(r"^/api/networks(?:/([A-Za-z0-9]+)(?:/(resources|routers)(?:/([A-Za-z0-9]+))?)?)?$", path)
        if nm:
            return self._networks(method, nm.group(1), nm.group(2), nm.group(3), body)
        kind = {"groups": self.groups, "setup-keys": self.keys, "peers": self.peers, "policies": self.policies, "routes": self.routes}
        m = re.match(r"^/api/(groups|setup-keys|peers|policies|routes)(?:/([A-Za-z0-9]+))?$", path)
        if not m:
            return httpx.Response(404, json={"message": "not found"})
        coll, item = kind[m.group(1)], m.group(2)
        if method == "GET" and item is None:
            found = [v for v in coll.values() if name is None or v.get("name") == name]
            if name is not None and not found and m.group(1) in ("groups", "peers"):
                # the real service answers a name filter with no match as 404, not an empty list
                return httpx.Response(404, json={"message": f"{m.group(1)[:-1]}: {name} not found"})
            return httpx.Response(200, json=found)
        if method == "GET" and item is not None:
            return httpx.Response(200, json=coll[item]) if item in coll else httpx.Response(404, json={"message": "not found"})
        if method == "DELETE":
            if item not in coll:
                return httpx.Response(404, json={"message": "not found"})
            del coll[item]
            return httpx.Response(200, json={})
        if method == "POST" and item is None:
            obj = {**body, "id": oid()}
            if m.group(1) == "setup-keys":
                obj["key"] = "KEY-" + uuid.uuid4().hex
            coll[obj["id"]] = obj
            return httpx.Response(200, json=obj)
        return httpx.Response(405, json={"message": "unsupported"})
