"""The stand-in for the check tests: standard library only."""

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socketserver import TCPServer
from urllib.parse import parse_qs, urlsplit

TOKEN = "made-up-token-0123456789"
OTHER = "made-up-token-9876543210"
TOKENS = (TOKEN, OTHER)
STATES = ("running", "stopped", "pending", "shutting-down", "terminated", "unknown")
PARTS = ("part-a", "part-b")
WORDS = {"running": "active"}
PAGE = 100
world, requests, actions, fault = [], [], [], {}
released = threading.Event()
BROKEN = {"html": b"<html>Maintenance</html>", "broken_json": b'{"servers": [', "empty_body": b""}
STATUS = {"unauthorized": 401, "forbidden": 403, "down": 503}
# This provider also refuses with status 200.
REFUSED = {"refused": True, "servers": [], "more": False}


def server(account, index):
    return {
        "id": str(1000 + account * 1000000 + index), "name": f"web-{index}",
        "state": STATES[index % len(STATES)], "part": PARTS[index % 2],
        "public_ip": f"10.{account}.{index // 250}.{index % 250 + 1}",
    }


def reset(count=4):
    world[:] = [[server(a, i) for i in range(count)] for a in range(len(TOKENS))]
    requests.clear()
    actions.clear()
    fault.clear()


def change(body):
    if "count" in body:
        reset(body["count"])
    for item in (s for servers in world for s in servers):
        if item["id"] == body.get("rename"):
            item["name"] += "-renamed"
        if item["id"] == body.get("readdress"):
            item["public_ip"] = "172.16.0.9"
        if item["id"] == body.get("state", {}).get("id"):
            item["state"] = body["state"]["state"]
    if body.get("reorder"):
        for servers in world:
            servers.reverse()


def control(name, body):
    if name == "world":
        return {
            "accounts": [{"servers": servers} for servers in world],
            "parts": list(PARTS),
            "good_status_refusal": True,
        }
    if name == "requests":
        return {"requests": requests, "actions": actions}
    if name == "change":
        change(body)
    elif name == "scenario":
        fault.clear()
        fault.update(body)
        requests.clear()
        actions.clear()
    else:
        reset()
    return {"ok": True}


def listed(account, query):
    region, page = query["region"][0], int(query["page"][0])
    if fault.get("name") == "page2_fails" and page > 1:
        return 500, {}
    if fault.get("name") == "part_down" and region == fault["part"]:
        return 503, {}
    found = [s for s in world[account] if s["part"] == region]
    shown = found[(page - 1) * PAGE:page * PAGE]
    return 200, {
        "servers": [{**s, "state": WORDS.get(s["state"], s["state"])} for s in shown],
        "more": page * PAGE < len(found),
    }


def powered(account, path):
    server_id, action = path.split("/")[2:4]
    name = fault.get("name")
    if name == "power_refused":
        return 409, {}
    if name == "power_refusal":
        return 200, REFUSED
    if name == "power_slow":
        released.wait(fault["seconds"])
    for item in world[account]:
        if item["id"] == server_id:
            item["state"] = "stopped" if action == "stop" else "running"
            actions.append({"account": account, "id": server_id, "action": action})
    return (500, {}) if name == "power_error" else (202, {})


def early(headers):
    """A fault that answers before anything of the provider's own runs."""
    name = fault.get("name")
    if name in BROKEN:
        return 200, BROKEN[name], {}
    if name == "refusal":
        return 200, REFUSED, {}
    if name == "limit":
        return 429, {}, {"Retry-After": str(fault["seconds"])}
    if name in STATUS:
        return STATUS[name], {}, {}
    if name == "hang":
        released.wait(fault["seconds"])
        return 503, {}, {}
    if name == "echo":
        said = headers.get("Authorization", "")
        return fault["status"], {"error": "request was: " + said}, {}
    if name == "redirect":
        return 302, {}, {"Location": other_url + "/moved"}
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, data, headers=None):
        data = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(status)
        for name, value in {"Content-Length": str(len(data)), **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def record(self, url, listener):
        sent = self.headers.get("Authorization", "").removeprefix("Bearer ")
        places = ["header:authorization"] if sent in TOKENS else []
        places += [
            f"query:{key}" for key, values in parse_qs(url.query).items()
            if values[0] in TOKENS
        ]
        entry = {
            "listener": listener, "method": self.command, "path": url.path,
            "account": TOKENS.index(sent) if sent in TOKENS else None,
            "host": self.headers.get("X-Kit-Host", ""), "credential_in": places,
            "status": None,
        }
        requests.append(entry)
        return entry

    def serve(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if url.path.startswith("/__kit__/"):
            name = url.path.rsplit("/", 1)[1]
            return self.answer(200, control(name, json.loads(body or b"{}")))
        listener = "other" if self.server.server_port == other_port else "api"
        entry = self.record(url, listener)
        command = self.command
        if url.path == "/rpc":  # an API where every call is a POST to one path
            url = urlsplit(json.loads(body)["path"])
            command = "POST" if url.path.count("/") > 1 else "GET"
        if listener == "other":
            return self.answer(200, {"servers": [], "more": False})
        account, headers = entry["account"], {}
        found = early(self.headers)
        if found:
            status, data, headers = found
        elif account is None:
            status, data = 401, {}
        elif url.path == "/token":
            status, data = 200, {"session": "made-up-session"}
        elif command == "POST":
            status, data = powered(account, url.path)
        else:
            status, data = listed(account, parse_qs(url.query))
        entry["status"] = status
        self.answer(status, data, headers)

    do_GET = do_POST = serve


class Server(ThreadingHTTPServer):
    def server_bind(self):  # without the name lookup, which takes half a minute on some Macs
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def serving():
    server = Server(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.handle_error = lambda *args: None  # a connector that stopped waiting
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


reset()
with open(PIDS, "a", encoding="utf-8") as stream:  # noqa: F821 - set by the test
    stream.write(f"{os.getpid()} {sys.executable}\n")
other = serving()
other_port, other_url = other.server_port, f"http://127.0.0.1:{other.server_port}"
url = f"http://127.0.0.1:{serving().server_port}"
accounts = [{"SLOPPY_TOKEN": token} for token in TOKENS]
print(json.dumps({"url": url, "accounts": accounts}), flush=True)
sys.stdin.read()
released.set()
