"""A recording proxy: the only way to reach Coder.

Every request is tied to the Coder user whose token it carries. Requests that
touch a run are written to the log BEFORE they are forwarded. If the log cannot
be written, the user cannot be identified, or the request is not on the
allowlist, it is refused.

Each client connection carries exactly one request. That is slower, but it means
no second request can hide behind the first.
"""
import argparse, json, os, re, socket, socketserver, tempfile, threading, time
from urllib.parse import parse_qsl, urlencode

from .coder import Coder
from .log import Log
from .routes import classify

MAX_HEAD, MAX_BODY = 64 * 1024, 110 * 1024 * 1024
TOKEN_NAMES = {"coder_session_token", "access_token"}
# Signed app tokens would let a request in without the user's own token.
SIGNED = "coder_signed_app_token"
TOKEN = re.compile(r"[A-Za-z0-9-]{8,128}\Z")
QUERY = re.compile(r"(?:[A-Za-z0-9._~!$'()*+,:@/?&=\[\]-]|%[0-9A-Fa-f]{2})*\Z")   # no ";" and no broken escapes
HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
DROP = {"host", "connection", "cookie", "authorization", "coder-session-token", "content-length",
        "transfer-encoding", "keep-alive", "proxy-connection", "te", "trailer", "expect", "derp-fast-start", "origin",
        "forwarded", "x-real-ip", "true-client-ip", "cf-connecting-ip", "http2-settings"}


class Refused(Exception):
    def __init__(self, status, why):
        self.status, self.why = status, why


def read_head(sock):
    """Read up to the blank line. Returns (head, any bytes after it)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(8192)
        if not chunk:
            raise Refused(400, "incomplete request")
        data += chunk
        if len(data) > MAX_HEAD:
            raise Refused(431, "headers too large")
    head, rest = data.split(b"\r\n\r\n", 1)
    return head, rest


def parse_head(head):
    try:
        lines = head.decode("ascii").split("\r\n")
        method, target, version = lines[0].split(" ")
    except ValueError:
        raise Refused(400, "malformed request") from None
    if version != "HTTP/1.1" or any(c in l for l in lines for c in "\r\n\0"):
        raise Refused(400, "malformed request")
    headers = []
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not HEADER.match(name):
            raise Refused(400, "malformed header")
        headers.append((name.lower(), value.strip()))
    return method, target, headers


def one(headers, name):
    values = [v for n, v in headers if n == name]
    if len(values) > 1:
        raise Refused(400, f"repeated {name} header")
    return values[0] if values else ""


def take_token(headers, query):
    """Find the one credential in a request. Two different ones are refused,
    because Coder might act on one while we record the other."""
    found = {v for n, v in query if n in TOKEN_NAMES and v}
    if any(n.startswith(SIGNED) for n, _ in query):
        raise Refused(403, "signed app tokens are not accepted")
    for n, v in headers:
        if n == "coder-session-token" and v:
            found.add(v)
        elif n == "authorization":
            if not v.lower().startswith("bearer "):
                raise Refused(400, "unsupported authorization")
            found.add(v[7:].strip())
        elif n == "cookie":
            for part in v.split(";"):
                name, _, value = part.strip().partition("=")
                if name.startswith(SIGNED):
                    raise Refused(403, "signed app tokens are not accepted")
                if name.lower().endswith("session_token") and value:
                    found.add(value)
    if len(found) > 1:
        raise Refused(400, "request carries more than one credential")
    token = found.pop() if found else ""
    if token and not TOKEN.match(token):
        raise Refused(400, "malformed credential")
    return token


class Body:
    """Reads a request body to a temporary file, so its length is certain."""

    def __init__(self, sock, rest, headers):
        self.sock, self.buf = sock, rest
        self.file, self.size = tempfile.SpooledTemporaryFile(1 << 20), 0
        length, chunked = one(headers, "content-length"), one(headers, "transfer-encoding").lower()
        if length and chunked or chunked not in ("", "chunked") or length and not re.fullmatch(r"\d{1,10}", length):
            raise Refused(400, "ambiguous body length")
        if chunked:
            while True:
                size = self.line()
                if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size):
                    raise Refused(400, "bad chunk")
                size = int(size, 16)
                if not size:
                    if self.line():
                        raise Refused(400, "trailers are not accepted")
                    break
                self.copy(size)
                if self.line():
                    raise Refused(400, "bad chunk")
        elif length:
            self.copy(int(length))
        self.file.seek(0)

    def more(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise Refused(400, "incomplete body")
        self.buf += chunk

    def line(self):
        while b"\r\n" not in self.buf:
            if len(self.buf) > 1024:
                raise Refused(400, "bad chunk")
            self.more()
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def copy(self, n):
        self.size += n
        if self.size > MAX_BODY:
            raise Refused(413, "body too large")
        while n:
            if not self.buf:
                self.more()
            part, self.buf = self.buf[:n], self.buf[n:]
            self.file.write(part)
            n -= len(part)


def pump(src, dst):
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(60)
            self.serve()
        except Refused as e:
            body = json.dumps({"message": "Recorder: " + e.why}).encode()
            self.reply(f"HTTP/1.1 {e.status} Refused\r\nContent-Type: application/json\r\n"
                       f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        except OSError:
            pass

    def reply(self, data):
        try:
            self.request.sendall(data)
        except OSError:
            pass

    def serve(self):
        s = self.server
        head, rest = read_head(self.request)
        method, target, headers = parse_head(head)
        path, _, raw_query = target.partition("?")
        try:
            if not QUERY.match(raw_query):
                raise ValueError
            query = parse_qsl(raw_query, keep_blank_values=True, max_num_fields=100)
        except ValueError:
            raise Refused(400, "malformed query") from None
        upgrade = one(headers, "upgrade")
        if upgrade and upgrade.lower() not in ("websocket", "derp"):
            raise Refused(400, "unsupported upgrade")
        token = take_token(headers, query)
        kind, match = classify(method, path, bool(upgrade))
        if kind is None:
            self.refuse(token, method, path, match)
        user = None
        if kind not in ("open", "agent"):
            user = s.who(token)
            if user is None and path != "/api/v2/derp-map":
                raise Refused(401, "unknown user")

        body = Body(self.request, rest if not upgrade else b"", [] if upgrade else headers)
        event = None
        if kind not in ("open", "agent", "read"):
            event = self.record(kind, method, path, match, user, body)

        out = [f"{method} {path}" + (f"?{urlencode(q)}" if (q := [(n, v) for n, v in query if n not in TOKEN_NAMES]) else "") + " HTTP/1.1",
               f"Host: {s.host}"]
        out += [f"{n}: {v}" for n, v in headers if n not in DROP and n != "upgrade" and not n.startswith("x-forwarded")]
        if token:
            out.append(f"Coder-Session-Token: {token}")
        out += [f"Upgrade: {upgrade}", "Connection: Upgrade"] if upgrade else ["Connection: close", f"Content-Length: {body.size}"]
        up = socket.socket(socket.AF_UNIX)
        try:
            up.connect(s.upstream)
            up.sendall(("\r\n".join(out) + "\r\n\r\n").encode())
            while data := body.file.read(65536):
                up.sendall(data)
            reply_head, reply_rest = read_head(up)
            status = int(reply_head.split(b" ", 2)[1])
            if event and kind in ("create", "build"):
                while data := up.recv(65536):   # small JSON: read it to learn the IDs
                    reply_rest += data
            if event:
                s.log.add("result", of=event["seq"], status=status, **self.ids(kind, status, reply_rest))
            self.request.sendall(reply_head + b"\r\n\r\n" + reply_rest)
            if upgrade and status == 101:
                self.request.settimeout(None)
                if rest:
                    up.sendall(rest)
                threading.Thread(target=pump, args=(self.request, up), daemon=True).start()
            # Without a 101, nothing more from the client is forwarded.
            pump(up, self.request)
        finally:
            up.close()

    def refuse(self, token, method, path, why):
        user = self.server.who(token) if token else None
        self.server.log.add("refused", user=user, method=method, path=path[:200], why=why)
        raise Refused(403, why)

    def record(self, kind, method, path, match, user, body):
        s, found = self.server, match.groupdict()
        data = {"user": user, "method": method, "path": path}
        if kind == "connect":
            data["workspace"] = s.coder.workspace_of_agent(found["agent"])
            data["via"] = path.rsplit("/", 1)[1]
            if data["workspace"] is None:
                raise Refused(403, "cannot tell which workspace this is")
        elif found.get("ws"):
            data["workspace"] = found["ws"]
        if kind in ("share", "roles", "schedule") and body.size < 65536:
            try:
                data["change"] = json.loads(body.file.read() or b"null")
            except ValueError:
                raise Refused(400, "malformed JSON") from None
            body.file.seek(0)
        return s.log.add(kind, **data)

    @staticmethod
    def ids(kind, status, raw):
        if kind not in ("create", "build") or status not in (200, 201):
            return {}
        try:
            d = json.loads(raw[raw.index(b"{"):raw.rindex(b"}") + 1])
            return {"workspace": d["id"], "build": d["latest_build"]["id"]} if kind == "create" else {"build": d["id"]}
        except (ValueError, KeyError):
            return {"unreadable": True}


class Recorder(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, address, upstream, coder, log, host):
        self.upstream, self.coder, self.log, self.host = upstream, coder, log, host
        self.users = {}
        if isinstance(address, str):
            self.address_family = socket.AF_UNIX
            if os.path.exists(address):
                os.unlink(address)   # left behind by a crash; the TCP port already stops two recorders running
        super().__init__(address, Handler)

    def who(self, token):
        """A token belongs to one user for life, so the answer can be kept.
        Coder still checks on every request that the token is valid."""
        if token and token not in self.users:
            user = self.coder.me(token)
            if user is None:
                return None
            self.users[token] = user
        return self.users.get(token)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tcp", required=True, help="host:port for people")
    p.add_argument("--unix", required=True, help="socket for workspaces")
    p.add_argument("--upstream", required=True, help="Coder's private socket")
    p.add_argument("--token-file", required=True, help="token that can list all workspaces")
    p.add_argument("--log", required=True)
    p.add_argument("--host", required=True, help="Host header to send to Coder")
    p.add_argument("--heartbeat", type=float, default=5)
    a = p.parse_args()
    log = Log(a.log)

    class LateToken(Coder):   # the first admin is created through the recorder
        token = property(lambda self: open(a.token_file).read().strip(), lambda self, v: None)

    log.add("recorder-start", heartbeat=a.heartbeat)
    host, port = a.tcp.rsplit(":", 1)
    for address in ((host, int(port)), a.unix):
        server = Recorder(address, a.upstream, LateToken(a.upstream), log, a.host)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        while True:
            time.sleep(a.heartbeat)
            log.add("heartbeat")
    except OSError:
        os._exit(3)


if __name__ == "__main__":
    main()
