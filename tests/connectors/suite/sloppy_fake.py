"""The stand-in for the check tests: standard library only."""

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = "made-up-token-0123456789"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.headers.get("Authorization") == f"Bearer {TOKEN}"
        data = json.dumps({"servers": [{"id": "1", "name": "web-1", "state": "running"}]})
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data.encode())


with open(PIDS, "a", encoding="utf-8") as stream:  # noqa: F821 - set by the test
    stream.write(f"{os.getpid()} {sys.executable}\n")
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
account = {"SLOPPY_TOKEN": TOKEN}
print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}", "accounts": [account]}),
      flush=True)
sys.stdin.read()
