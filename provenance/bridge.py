"""Runs inside Coder's private network and exposes it on one Unix socket.

Usage: python -m provenance.bridge SOCKET PORT
"""
import os, socket, socketserver, sys, threading
from .recorder import pump


class Bridge(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 128


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            up = socket.create_connection(("127.0.0.1", int(sys.argv[2])))
        except OSError:
            return
        with up:
            threading.Thread(target=pump, args=(self.request, up), daemon=True).start()
            pump(up, self.request)


if __name__ == "__main__":
    os.umask(0o177)
    Bridge(sys.argv[1], Handler).serve_forever()
