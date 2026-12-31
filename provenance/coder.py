"""Minimal Coder API client that talks over the private Unix socket."""
import http.client, json, socket


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("coder.internal", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Coder:
    def __init__(self, sock, token=None):
        self.sock, self.token = sock, token

    def get(self, path, token=None):
        """Return (status, parsed JSON or None)."""
        c = UnixHTTP(self.sock)
        try:
            c.request("GET", "/api/v2" + path, headers={"Coder-Session-Token": token or self.token})
            r = c.getresponse()
            body = r.read()
            return r.status, json.loads(body) if r.status == 200 else None
        finally:
            c.close()

    def must(self, path):
        status, data = self.get(path)
        if status != 200:
            raise RuntimeError(f"Coder returned {status} for {path}")
        return data

    def me(self, token):
        status, u = self.get("/users/me", token)
        return {"id": u["id"], "name": u["username"]} if status == 200 else None

    def workspace_of_agent(self, agent_id):
        offset = 0
        while True:
            page = self.must(f"/workspaces?limit=100&offset={offset}")["workspaces"]
            for w in page:
                for res in w["latest_build"].get("resources") or []:
                    if any(a["id"] == agent_id for a in res.get("agents") or []):
                        return w["id"]
            if len(page) < 100:
                return None
            offset += 100
