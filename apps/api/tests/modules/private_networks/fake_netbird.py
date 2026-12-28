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
        self.calls: list[tuple[str, str]] = []
        self.fail: dict[str, int] = {}                     # "METHOD /api/path-prefix" -> status to answer with
        self.scanner = self.add_group(scanner_group)

    def add_group(self, name):
        gid = oid()
        self.groups[gid] = {"id": gid, "name": name, "peers": []}
        return gid

    def add_peer(self, name):
        pid = oid()
        self.peers[pid] = {"id": pid, "name": name}
        return pid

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
