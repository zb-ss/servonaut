"""A connector for the check tests: standard library only, with switchable faults."""

import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from .fault import FAULT, PIDS

HERE = Path(__file__).parent
TOKEN = os.environ.get("SLOPPY_TOKEN", "")


def note(pid):
    with open(PIDS, "a", encoding="utf-8") as stream:
        stream.write(f"{pid} {sys.executable}\n")


def send(number, result):
    print(json.dumps({"jsonrpc": "2.0", "id": number, "result": result}), flush=True)


def answer(number, data, failed=False):
    send(number, {"content": [], "structuredContent": data, "isError": failed})


def servers():
    request = urllib.request.Request(
        os.environ["SERVONAUT_CONNECTOR_TEST_API"] + "/servers",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as reply:
        return json.load(reply)["servers"]


def shared_file():
    """A file the copies of one account share, broken by a second copy."""
    path = Path(os.environ["HOME"]) / "owner"
    if path.exists() and getattr(shared_file, "wrote", False):
        if path.read_text() != str(os.getpid()):
            raise RuntimeError("the token file is broken")
    path.write_text(str(os.getpid()))
    shared_file.wrote = True


def listed():
    if FAULT == "optional":
        os.environ["SLOPPY_ZONE"]
    if FAULT == "writes":
        (HERE / "cache.json").write_text("{}")
    if FAULT == "shared":
        shared_file()
    return {"servers": servers(), "complete": True, "problems": []}


def tools():
    names = ["servonaut_describe", "servonaut_list_servers", "servonaut_server_state"]
    names += ["resize"] if FAULT != "no_tool" else []
    names += ["wipe"] if FAULT == "extra_tool" else []
    found = [{"name": name, "inputSchema": {"type": "object"}} for name in names]
    if FAULT == "schema":
        found[-1]["outputSchema"] = {"type": "object"}
    return {"tools": found}


def description():
    return {
        "contract": 1,
        "family": "other" if FAULT == "family" else "sloppy",
        "version": "9.9.9" if FAULT == "version" else "1.0.0",
        "capabilities": ["list", "tools"] if FAULT == "capabilities"
        else ["list", "state", "tools"],
    }


def call(number, name):
    if name == "servonaut_describe":
        return answer(number, description())
    try:
        answer(number, listed())
    except Exception as exc:
        answer(number, {"error": {"code": "internal", "message": type(exc).__name__}}, True)


def handle(message):
    number, method = message.get("id"), message.get("method")
    if number is None:
        return
    if method == "initialize":
        if FAULT == "slow":
            time.sleep(5.3)
        send(number, {
            "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
            "serverInfo": {"name": "sloppy", "version": "1.0.0"},
        })
    elif method == "tools/list":
        send(number, tools())
    elif method == "tools/call":
        call(number, message["params"]["name"])
    else:
        send(number, {})


def main():
    note(os.getpid())
    if FAULT in ("exit", "leak"):
        print("missing a library: acme-sdk", file=sys.stderr)
        if FAULT == "leak":
            import base64

            print(f"token {TOKEN} {base64.b64encode(TOKEN.encode()).decode()}", file=sys.stderr)
        sys.exit(1)
    if FAULT in ("child", "stays"):
        quiet = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.DEVNULL)
        if FAULT == "child":
            note(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], **quiet).pid)
    if FAULT == "junk":
        print("hello", flush=True)
        print("world", flush=True)
    if FAULT == "hang":
        time.sleep(60)
    for line in sys.stdin:
        handle(json.loads(line))
    if FAULT == "stays":
        time.sleep(60)
