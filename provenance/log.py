"""Append-only, hash-chained event log. One JSON object per line."""
import hashlib, json, os, threading, time

ZERO = "0" * 64


def digest(event):
    body = {k: v for k, v in event.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read(path):
    """Return every event, or raise ValueError if the chain is broken anywhere."""
    events, prev = [], ZERO
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f):
            try:
                e = json.loads(line)
            except ValueError:
                raise ValueError(f"log line {n + 1} is not valid JSON") from None
            if e.get("seq") != n or e.get("prev") != prev or e.get("hash") != digest(e):
                raise ValueError(f"log chain is broken at line {n + 1}")
            prev = e["hash"]
            events.append(e)
    return events


class Log:
    def __init__(self, path):
        old = read(path) if os.path.exists(path) else []
        self.seq, self.prev = len(old), old[-1]["hash"] if old else ZERO
        self.fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self.lock = threading.Lock()

    def add(self, type, **data):
        """Write and flush an event. Raises if it could not be stored."""
        with self.lock:
            e = {"seq": self.seq, "time": round(time.time(), 3), "type": type, "prev": self.prev, **data}
            e["hash"] = digest(e)
            line = (json.dumps(e, sort_keys=True) + "\n").encode()
            if os.write(self.fd, line) != len(line):
                os._exit(3)  # a partial line makes the chain unusable: stop serving
            os.fsync(self.fd)
            self.seq, self.prev = self.seq + 1, e["hash"]
            return e
