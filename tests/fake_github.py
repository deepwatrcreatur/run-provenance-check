"""A stand-in for the parts of GitHub's API the check uses, on a real Git repository.

It enforces the ruleset we plan to use: merging needs one approval from someone
with write access, and a passing check from one specific App on the exact head.
"""
import json, re, subprocess, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {"alice": 101, "bob": 102, "carol": 103, "eve": 104}
APP, APP_ID = "run-provenance[bot]", 1
WRITE = {"alice", "bob", "carol"}


class FakeGitHub(ThreadingHTTPServer):
    def __init__(self, git_dir, port=0):
        self.git_dir, self.pulls, self.checks = git_dir, {}, []
        super().__init__(("127.0.0.1", port), Handler)

    def handle_error(self, *a):
        pass   # the caller sees a dropped connection

    def git(self, *a):
        return subprocess.run(["git", "--git-dir", self.git_dir, *a], check=True, capture_output=True, text=True).stdout.strip()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        s = self.server
        who = self.headers.get("Authorization", "").removeprefix("Bearer ")   # the token is just the name
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        path, _, query = self.path.removeprefix("/repos/lab/demo").partition("?")
        head = lambda p: s.git("rev-parse", f"refs/heads/{p['branch']}")
        if self.command == "POST" and path == "/pulls":
            n = len(s.pulls) + 1
            s.pulls[n] = {"number": n, "branch": body["head"], "author": who, "reviews": []}
            return self.send(201, {"number": n})
        if path == "/pulls":
            return self.send(200, [{"number": n} for n, p in s.pulls.items() if not p.get("closed")] if "page=1" in query.split("&") else [])
        if m := re.fullmatch(r"/commits/([0-9a-f]{40})/check-runs", path):
            # Returns every App's results, so the caller's own filtering gets tested.
            return self.send(200, {"check_runs": [c for c in s.checks if c["head_sha"] == m[1]]})
        if m := re.fullmatch(r"/git/commits/([0-9a-f]{40})", path):
            return self.send(200, {"tree": {"sha": s.git("rev-parse", m[1] + "^{tree}")}})
        if m := re.fullmatch(r"/collaborators/([\w-]+)/permission", path):
            return self.send(200, {"permission": "write" if m[1] in WRITE else "read"})
        if self.command == "POST" and path == "/check-runs":
            if who != APP:
                return self.send(403, {"message": "You must authenticate via a GitHub App."})
            s.checks.append({**body, "id": len(s.checks) + 1, "app": {"id": APP_ID}})
            return self.send(201, {})
        m = re.fullmatch(r"/pulls/(\d+)(/reviews|/merge)?", path)
        if not m or int(m[1]) not in s.pulls:
            return self.send(404, {})
        p = s.pulls[int(m[1])]
        if not m[2]:
            return self.send(200, {"number": p["number"], "head": {"sha": head(p)}})
        if m[2] == "/reviews" and self.command == "POST":
            if who == p["author"]:
                return self.send(422, {"message": "Can not approve your own pull request"})
            p["reviews"].append({"user": {"login": who, "id": USERS.get(who, 900), "type": "User" if who in USERS else "Bot"},
                                 "state": body["event"], "commit_id": head(p)})
            return self.send(200, {})
        if m[2] == "/reviews":
            return self.send(200, p["reviews"] if "page=1" in query.split("&") else [])
        mine = [c for c in s.checks if c["head_sha"] == head(p) and c["app"]["id"] == APP_ID]
        approved = any(r["state"] == "APPROVED" and r["user"]["login"] in WRITE for r in p["reviews"])
        ok = approved and mine and mine[-1]["conclusion"] == "success"
        self.send(200 if ok else 405, {"merged": bool(ok), "message": "" if ok else "Required check or approval is missing"})

    do_GET = do_POST = do_PUT = handle_any


if __name__ == "__main__":
    FakeGitHub(sys.argv[1], int(sys.argv[2])).serve_forever()
