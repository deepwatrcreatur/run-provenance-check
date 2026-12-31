"""Try to get past the recorder. The fake Coder notes every request it receives."""
import json, os, socket, socketserver, tempfile, threading, time, unittest

from provenance import log as eventlog
from provenance.coder import Coder
from provenance.recorder import Recorder

WS, AGENT = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
PTY = f"/api/v2/workspaceagents/{AGENT}/pty"
USERS = {"alicetoken": "alice", "bobtoken00": "bob", "admintoken": "admin"}


class FakeCoder(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class H(socketserver.StreamRequestHandler):
    def handle(self):
        while line := self.rfile.readline():
            method, target, _ = line.decode().split(" ")
            headers = {}
            while (h := self.rfile.readline().decode().strip()):
                k, v = h.split(":", 1)
                headers[k.lower()] = v.strip()
            body = self.rfile.read(int(headers.get("content-length", 0)))
            user = USERS.get(headers.get("coder-session-token"))
            path = target.split("?")[0]
            if user != "admin" and path != "/api/v2/users/me":
                self.server.seen.append((method, target, user, headers, body))
            if path == "/api/v2/users/me":
                status, data = (200, {"id": "c-" + user, "username": user}) if user else (401, {})
            elif path == "/api/v2/workspaces":
                status, data = 200, {"workspaces": [{"id": WS, "latest_build": {"resources": [{"agents": [{"id": AGENT}]}]}}]}
            elif headers.get("upgrade") and not self.server.refuse:
                self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                while d := self.request.recv(100):
                    self.wfile.write(d.upper())
                return
            else:
                status, data = (403 if self.server.refuse else 200), {"id": "b1", "latest_build": {"id": "b1"}}
            data = json.dumps(data).encode()
            self.wfile.write(f"HTTP/1.1 {status} X\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)
            if headers.get("connection") == "close":
                return


class RecorderTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        sock = self.dir.name + "/c.sock"
        self.coder = FakeCoder(sock, H)
        self.coder.seen, self.coder.refuse = [], False
        self.path = self.dir.name + "/log"
        self.log = eventlog.Log(self.path)
        self.rec = Recorder(("127.0.0.1", 0), sock, Coder(sock, "admintoken"), self.log, "coder.test")
        for s in (self.coder, self.rec):
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)

    def raw(self, data, more=None):
        with socket.create_connection(self.rec.server_address, timeout=3) as s:
            s.sendall(data)
            out = b""
            try:
                if more:
                    out += s.recv(4096)
                    s.sendall(more)
                while d := s.recv(4096):
                    out += d
                    if more and more.upper() in out:
                        break
            except (TimeoutError, ConnectionError):
                pass
            return out

    def ask(self, method, path, *headers, body=b""):
        lines = [f"{method} {path} HTTP/1.1", "Host: x", *headers, f"Content-Length: {len(body)}"]
        return int((self.raw("\r\n".join(lines).encode() + b"\r\n\r\n" + body) or b"x 0").split(b" ")[1])

    def events(self, type):
        return [e for e in eventlog.read(self.path) if e["type"] == type]

    BOB = "Coder-Session-Token: bobtoken00"
    WSUP = ("Connection: Upgrade", "Upgrade: websocket")

    def test_connection_is_logged_and_works_both_ways(self):
        out = self.raw(f"GET {PTY} HTTP/1.1\r\n{self.BOB}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode(), b"hello")
        self.assertIn(b"HELLO", out)
        e, = self.events("connect")
        self.assertEqual((e["user"]["name"], e["workspace"], e["via"]), ("bob", WS, "pty"))
        self.assertEqual(self.events("result")[0]["status"], 101)

    def test_every_token_position_is_attributed(self):
        for path, h in ((PTY + "?coder_session_token=bobtoken00", "X-A: b"), (PTY + "?access_token=bobtoken00", "X-A: b"),
                        (PTY, "Authorization: Bearer bobtoken00"), (PTY, "Cookie: a=b; coder_session_token=bobtoken00"), (PTY, self.BOB)):
            self.assertEqual(self.ask("GET", path, h), 200)
        self.assertEqual([e["user"]["name"] for e in self.events("connect")], ["bob"] * 5)
        for _, target, user, headers, _ in self.coder.seen:   # Coder sees one credential, in one place
            self.assertEqual(user, "bob")
            self.assertNotIn("bobtoken00", target + str(headers.get("cookie")) + str(headers.get("authorization")))

    def test_refused_without_reaching_coder(self):
        cases = [
            ("GET", PTY, "X-A: b"),                                             # nobody
            ("GET", PTY, "Coder-Session-Token: nosuchuser"),
            ("GET", PTY, self.BOB, "Cookie: coder_session_token=alicetoken"),   # two people
            ("GET", PTY + "?coder_session_token=alicetoken", self.BOB),
            ("GET", PTY, self.BOB, "Coder-Session-Token: alicetoken"),
            ("GET", PTY + "?coder_signed_app_token_23db1dde=abc", self.BOB),    # skips the user's token
            ("GET", PTY, self.BOB, "Cookie: coder_signed_app_token=abc"),
            ("GET", "/api/v2/tailnet", self.BOB, *self.WSUP),                   # Coder Desktop
            ("GET", "/@alice/one/apps/code/", self.BOB),                        # web apps
            ("POST", "/api/experimental/mcp/http/", self.BOB),
            ("GET", "/api/experimental/chats", self.BOB),
            ("POST", "/api/v2/users/alice/keys/tokens", self.BOB),              # act as someone else
            ("PUT", "/api/v2/users/alice/password", self.BOB),
            ("PUT", "/api/v2/workspacebuilds/" + WS + "/state", self.BOB),
            ("GET", PTY.replace("pty", "%70ty"), self.BOB),                     # disguised paths
            ("GET", PTY.replace("/pty", "//pty"), self.BOB),
            ("GET", "/api/v2/users/../workspaceagents/" + AGENT + "/pty", self.BOB),
            ("GET", "http://x" + PTY, self.BOB),
            ("GET", "/api/v2/users/me/unlisted", self.BOB, *self.WSUP),
            ("GET", PTY + "?a=1;coder_session_token=alicetoken", self.BOB),
        ]
        for method, path, *headers in cases:
            with self.subTest(path=path, headers=headers):
                self.assertGreaterEqual(self.ask(method, path, *headers), 400)
        self.assertEqual(self.coder.seen, [])

    def test_smuggled_second_request(self):
        hidden = f"GET {PTY} HTTP/1.1\r\n{self.BOB}\r\n\r\n".encode()
        first = f"GET /api/v2/users/bob HTTP/1.1\r\n{self.BOB}\r\n"
        self.raw(first.encode() + b"\r\n" + hidden)                                             # pipelined
        self.raw(first.encode() + b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + hidden)
        self.raw(first.encode() + b"Content-Length: 0\r\nContent-Length: 9\r\n\r\n" + hidden)
        self.raw(first.encode() + b"X: y\nCoder-Session-Token: alicetoken\r\n\r\n")             # bare newline
        self.coder.refuse = True   # an upgrade Coder turns down must not leave an open pipe
        self.raw(f"GET {PTY} HTTP/1.1\r\n{self.BOB}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".encode() + hidden)
        self.assertEqual([s[1] for s in self.coder.seen], ["/api/v2/users/bob", PTY])
        self.assertEqual(len(self.events("connect")), 1)

    def test_chunked_body_arrives_intact(self):
        self.raw(f"PATCH /api/v2/workspaces/{WS}/acl HTTP/1.1\r\n{self.BOB}\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
                 + b"5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n")
        self.assertEqual(self.coder.seen[0][4], b'{"a":1}')
        self.assertEqual(self.events("share")[0]["change"], {"a": 1})

    def test_no_log_no_connection(self):
        os.close(self.log.fd)
        self.log.fd = os.open("/dev/full", os.O_WRONLY)
        self.ask("GET", PTY, self.BOB)
        self.assertEqual(self.coder.seen, [])


class LogTest(unittest.TestCase):
    def test_tampering_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            log = eventlog.Log(d + "/log")
            for i in range(4):
                log.add("x", n=i)
            good = open(d + "/log").read().splitlines(True)
            self.assertEqual(len(eventlog.read(d + "/log")), 4)
            for bad in (good[1:], good[:1] + good[2:], [good[0].replace('"n": 0', '"n": 9')] + good[1:],
                        [good[1], good[0]] + good[2:], good + ["{half"]):
                with open(d + "/bad", "w") as f:
                    f.writelines(bad)
                with self.assertRaises(ValueError):
                    eventlog.read(d + "/bad")


if __name__ == "__main__":
    unittest.main()
