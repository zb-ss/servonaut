"""A connector for the check tests: standard library only, with switchable faults."""

import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from .fault import API, FAULT, PIDS

HERE = Path(__file__).parent
TOKEN = os.environ.get("SLOPPY_TOKEN", "")
#: The tools that were called, in order.
ASKED = []
#: How long one request may take. The tests' stand-in answers at once.
TIMEOUT = None if FAULT == "no_timeout" else 1.5
CODES = {401: "auth_failed", 403: "permission_denied", 404: "not_found",
         409: "conflict", 429: "rate_limited"}
WRONG_CODES = {
    "401_internal": {401: "internal"}, "403_auth": {403: "auth_failed"},
    "401_denied": {401: "permission_denied"}, "401_unavailable": {401: "provider_unavailable"},
    "down_internal": {503: "internal"},
}
waiting = {"until": 0.0}


class Failed(Exception):
    def __init__(self, code, message="The provider failed.", wait=None):
        super().__init__(message)
        self.code, self.message, self.wait = code, message, wait


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def note(pid):
    with open(PIDS, "a", encoding="utf-8") as stream:
        stream.write(f"{pid} {sys.executable}\n")


def send(number, result):
    print(json.dumps({"jsonrpc": "2.0", "id": number, "result": result}), flush=True)


def answer(number, data, failed=False):
    send(number, {"content": [], "structuredContent": data, "isError": failed})


def request_of(path, method):
    url = os.environ.get("SERVONAUT_CONNECTOR_TEST_API", API) + path
    if FAULT == "in_query":
        url += ("&" if "?" in url else "?") + "token=" + TOKEN
    headers = {"Authorization": f"Bearer {TOKEN}", "X-Kit-Host": "api.example.net"}
    if FAULT == "other_host":
        headers["X-Kit-Host"] = "stats.example.net"
    data = b"{}" if method == "POST" else None
    if FAULT == "rpc":
        url = os.environ.get("SERVONAUT_CONNECTOR_TEST_API", API) + "/rpc"
        data, method = json.dumps({"path": path}).encode(), "POST"
    return urllib.request.Request(url, data, headers, method=method)


def http_failure(error):
    """The contract's error for an HTTP status, with the faults that get it wrong."""
    body = error.read().decode("utf-8", "replace")
    if FAULT == "leak_stderr":
        print("provider said: " + body, file=sys.stderr, flush=True)
    code = WRONG_CODES.get(FAULT, {}).get(error.code) or CODES.get(error.code)
    code = code or ("provider_unavailable" if error.code >= 500 else "internal")
    wait = None
    if error.code == 429:
        wait = float(error.headers.get("Retry-After", 0)) or None
        if FAULT != "forgetful" and wait:
            waiting["until"] = time.monotonic() + wait
    if FAULT == "no_wait":
        wait = None
    if FAULT == "leak_basic":
        pair = base64.b64encode(("someone:" + TOKEN).encode()).decode()
        return Failed(code, "The request had Authorization: Basic " + pair, wait)
    if FAULT == "leak_pair":
        pair = base64.b64encode((os.environ["SLOPPY_ZONE"] + ":" + TOKEN).encode())
        return Failed(code, "The provider refused " + pair.decode(), wait)
    message = "The provider failed: " + body if FAULT == "leak_errors" else \
        f"The provider answered {error.code}."
    return Failed(code, message, wait)


def once(path, method="GET"):
    left = waiting["until"] - time.monotonic()
    if left > 0:
        raise Failed("rate_limited", "The provider's limit is reached.", left)
    handlers = [urllib.request.ProxyHandler({})]
    if FAULT != "follows":
        handlers.append(NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    endless = FAULT == "endless_listing" and ASKED[-1:] == ["servonaut_list_servers"]
    try:
        with opener.open(
            request_of(path, method), timeout=None if endless else TIMEOUT,
        ) as reply:
            data = json.load(reply)
        looked = FAULT != "dead_check" and (FAULT != "unchecked_change" or method == "GET")
        if data.get("refused") and looked:
            raise Failed("internal", "The provider refused the request.")
        return data
    except urllib.error.HTTPError as error:
        if FAULT == "hammer" and error.code == 429:
            for _ in range(5):
                try:
                    opener.open(request_of(path, method), timeout=TIMEOUT)
                except urllib.error.HTTPError:
                    pass
        raise http_failure(error) from None
    except (OSError, ValueError) as error:
        late = isinstance(error, TimeoutError) and FAULT == "empty_on_timeout"
        if late or (FAULT == "empty_ok" and method == "GET"):
            return {"servers": [], "more": False}
        raise Failed("provider_unavailable", "The provider can't be read.") from None


def record(item):
    """One server of the provider, as the contract has it."""
    ids = {
        "name_id": item["name"], "odd_id": "srv:" + item["id"],
        "local_id": str(int(item["id"]) % 1000000),
    }
    words = {} if FAULT == "active" else {"active": "running"}
    if FAULT == "wrong_state":
        words["stopped"] = "running"
    found = {
        "id": ids.get(FAULT, item["id"]), "name": item["name"],
        "state": words.get(item["state"], item["state"]), "public_ip": item["public_ip"],
    }
    if FAULT == "no_address":
        del found["public_ip"]
    if FAULT == "bad_record" and item["name"] == "web-0":
        found["public_ip"] = "somewhere"
    if FAULT == "huge":
        found["tags"] = {"note": "x" * 1000}
    if FAULT == "leak_name":
        found["tags"] = {"owner": base64.b64encode(TOKEN.encode()).decode()}
    return found


def region_servers(region):
    """Every page of one region, and whether all of them could be read."""
    found, page = [], 1
    while True:
        try:
            data = once(f"/servers?region={region}&page={page}")
        except Failed:
            if page == 1:
                raise
            return found, FAULT == "partial"
        if FAULT == "repeat_at_page" and found:
            found.append(found[-1])  # the last one of the page before, once more
        found += [record(item) for item in data["servers"]]
        if not data["more"] or FAULT == "drop_page":
            return found, True
        page += 1


def everything():
    found, problems, complete, failures = [], [], True, []
    for region in ("part-a", "part-b"):
        try:
            servers, whole = region_servers(region)
        except Failed as error:
            if error.code in ("auth_failed", "rate_limited"):
                raise
            if FAULT == "part_lost":
                return [], False, [{"code": error.code, "message": error.message}]
            failures.append(error)
            servers, whole = [], False
        found += servers
        complete = complete and whole
        if not whole:
            problems.append({
                "scope": region, "code": "provider_unavailable",
                "message": "The region could not be read.",
            })
    if len(failures) == 2:
        raise failures[0]
    if FAULT == "twice_listed" and found:
        found.append(found[0])
    return found, complete, problems


def shared_file():
    """A file the copies of one account share, broken by a second copy."""
    path = Path(os.environ["HOME"]) / "owner"
    if path.exists() and getattr(shared_file, "wrote", False):
        if path.read_text() != str(os.getpid()):
            raise RuntimeError("the token file is broken")
    path.write_text(str(os.getpid()))
    shared_file.wrote = True


def listed(cursor):
    if FAULT == "broken_listing":
        raise RuntimeError("never")
    if FAULT == "optional":
        os.environ["SLOPPY_ZONE"]
    if FAULT == "writes":
        (HERE / "cache.json").write_text("{}")
    if FAULT == "shared":
        shared_file()
    start = int(cursor or 0)
    if FAULT == "slow_list" and not getattr(listed, "slept", False):
        time.sleep(5.3)
        listed.slept = True
    if not start:
        listed.all = everything()
    found, complete, problems = listed.all
    size = 100000 if FAULT == "big_page" else 500
    if FAULT == "chatty" and len(found) > 100:
        for _ in found:
            print(json.dumps({
                "jsonrpc": "2.0", "method": "notifications/message",
                "params": {"level": "info", "data": "one more"},
            }), flush=True)
    page = {"servers": found[start:start + size], "complete": complete, "problems": problems}
    if FAULT == "no_complete":
        del page["complete"]
    if start + size < len(found):
        page["next_cursor"] = str(start + size)
        if FAULT == "cursor_repeat":
            page["next_cursor"] = "500"
    return page


def provider_id(native_id):
    """The provider's own id, for one that was listed under another."""
    if FAULT not in ("name_id", "odd_id", "local_id"):
        return native_id
    for region in ("part-a", "part-b"):
        for item in once(f"/servers?region={region}&page=1")["servers"]:
            if record(item)["id"] == native_id:
                return item["id"]
    return native_id


def state_of(native_id):
    for item in everything()[0]:
        if item["id"] == native_id:
            return "terminated" if FAULT == "state_differs" else item["state"]
    return "unknown" if FAULT == "unknown_id" else None


def power(native_id, action):
    if action == "reboot" and FAULT != "does_reboot":
        raise Failed("unsupported", "It can't reboot.")
    if FAULT == "power_lies":
        return {"accepted": True}
    native_id = provider_id(native_id)
    if FAULT in ("token", "token_retry"):
        once("/token", "POST")  # a session token, before the request itself
    if FAULT == "rpc":
        state_of(native_id)  # here reading is a POST, too
    try:
        once(f"/servers/{native_id}/{action}", "POST")
    except Failed as error:
        if FAULT == "accept_refused" and error.code == "conflict":
            return {"accepted": True}
        if FAULT in ("retry_power", "token_retry") and error.code != "conflict":
            once(f"/servers/{native_id}/{action}", "POST")
            return {"accepted": True}
        raise
    return {"accepted": True}


def tools():
    names = ["servonaut_describe", "servonaut_list_servers", "servonaut_server_state",
             "servonaut_power"]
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
        else ["list", "state", "tools", "power.start", "power.stop"],
    }


def refused(number, code, message, wait=None):
    if FAULT == "bad_shape":
        return answer(number, {"error": message}, True)
    error = {"code": code, "message": message}
    if wait:
        error["retry_after_seconds"] = wait
    answer(number, {"error": error}, True)


def call(number, name, arguments):
    ASKED.append(name)
    if name == "servonaut_describe":
        return answer(number, description())
    try:
        if name == "servonaut_list_servers":
            return answer(number, listed(arguments.get("cursor")))
        if name == "servonaut_power":
            return answer(number, power(arguments["id"], arguments["action"]))
        state = state_of(arguments["id"])
        if state is None:
            return refused(number, "not_found", "No such server.")
        answer(number, {"state": state})
    except Failed as error:
        refused(number, error.code, error.message, error.wait)
    except Exception as exc:
        refused(number, "internal", type(exc).__name__)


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
        params = message["params"]
        call(number, params["name"], params.get("arguments") or {})
    else:
        send(number, {})


def main():
    note(os.getpid())
    if FAULT in ("exit", "leak"):
        print("missing a library: acme-sdk", file=sys.stderr)
        if FAULT == "leak":
            print(f"token {TOKEN} {base64.b64encode(TOKEN.encode()).decode()}", file=sys.stderr)
        sys.exit(1)
    if FAULT == "child":
        quiet = dict.fromkeys(("stdin", "stdout", "stderr"), subprocess.DEVNULL)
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
