"""Program behind the fake ``az`` on the suite's PATH.

Azure's sign-in library runs ``az account get-access-token`` for the machine's
login. This stand-in asks the fake (``fake_providers/azure.py``) for the token,
so a journey signs the machine out by flipping a switch there. Called like
``shim_runner.py``::

    <python> -I azure_cli_shim.py <shim-dir> az [arguments...]

and records each call in the same ``argv.jsonl``. Standard library only; it
runs in Python's isolated mode, unguarded, so it talks to loopback only.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

_LOGIN_URL_ENV = "SERVONAUT_AZURE_LOGIN_URL"
_LOOPBACK = "127.0.0.1"
_TIMEOUT_SECONDS = 10
_LOGGED_OUT = "ERROR: Please run 'az login' to set up an account."


def _record(shim_dir: str, args: list[str]) -> None:
    line = json.dumps({
        "tool": "az", "argv": args, "cwd": os.getcwd(), "time": time.time(),
        "rule": None, "sequence": time.monotonic_ns(),
    })
    with open(os.path.join(shim_dir, "argv.jsonl"), "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def _option(args: list[str], name: str) -> str:
    return args[args.index(name) + 1] if name in args[:-1] else ""


def _ask(url: str, body: dict[str, str]) -> Any:
    request = urllib.request.Request(
        url, data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=_TIMEOUT_SECONDS) as response:
        return json.load(response)


def main(argv: list[str]) -> int:
    shim_dir, args = argv[1], argv[3:]
    _record(shim_dir, args)
    if args[:2] != ["account", "get-access-token"]:
        sys.stderr.write(f"e2e az: not provided: {' '.join(args)}\n")
        return 2
    login_url = os.environ.get(_LOGIN_URL_ENV, "")
    if urlsplit(login_url).hostname != _LOOPBACK:
        sys.stderr.write("e2e az: no local sign-in address\n")
        return 1
    body = {"resource": _option(args, "--resource"), "tenant": _option(args, "--tenant")}
    try:
        token = _ask(f"{login_url}/cli-token", body)
    except urllib.error.HTTPError as refused:
        sys.stderr.write(json.load(refused).get("message", _LOGGED_OUT) + "\n")
        return 1
    except (urllib.error.URLError, ValueError):
        sys.stderr.write(_LOGGED_OUT + "\n")
        return 1
    sys.stdout.write(json.dumps(token))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
