"""A real connector process, spoken to over its standard streams."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from conftest import EXAMPLES, Reply
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from servonaut_connector import _stdio
from servonaut_connector._stdio import _module_target, place

SOURCE = Path(__file__).parents[1] / "src"
TOKEN = "fake-token-0123456789"
NOISY = '''\
import os, sys, subprocess
from servonaut_connector import Connector, Server, bearer

connector = Connector(__name__)
print("author import", os.environ["ACME_TOKEN"])
sys.__stdout__.write("underneath\\n"); sys.__stdout__.flush()
subprocess.run([sys.executable, "-c", "print('from a child')"])
os.write(1, b"raw write\\n")
api = connector.api("https://api.acme.test", auth=bearer("token"))


@connector.list_servers
def list_servers():
    import logging
    logging.basicConfig(level=logging.DEBUG)
    print("listing", os.environ["ACME_TOKEN"])
    print("stdin holds", repr(sys.stdin.read()))
    logging.getLogger("mine").warning("token %s", os.environ["ACME_TOKEN"])
    api.get("/servers")
    return [Server(id="1", name="web-1")]
'''


def environment(extra: dict, *paths: Path) -> dict:
    path = os.pathsep.join(str(item) for item in (SOURCE, *paths))
    keep = {name: os.environ[name] for name in ("PATH", "HOME", "SYSTEMROOT") if name in os.environ}
    return {**keep, "PYTHONPATH": path, **extra}


async def session_run(module: str, env: dict, work, errors: Path):
    parameters = StdioServerParameters(command=sys.executable, args=["-m", module], env=env)
    with errors.open("w") as log:
        async with stdio_client(parameters, errlog=log) as (read, write):
            async with ClientSession(read, write) as session:
                start = await session.initialize()
                return await work(start, session)


def noisy_package(tmp_path: Path, source: str) -> Path:
    from conftest import MANIFEST

    folder = tmp_path / "noisy"
    folder.mkdir()
    (folder / "__init__.py").write_text(source)
    (folder / "__main__.py").write_text("from . import connector\n\nconnector.run()\n")
    (folder / "connector.toml").write_text(
        MANIFEST.format(capabilities='["list"]', hosts='["api.acme.test"]', extra=""),
    )
    return tmp_path


def test_prints_and_logs_never_reach_the_protocol(tmp_path, server):
    server.handle = lambda request: Reply(data={})
    root = noisy_package(tmp_path, NOISY)
    env = environment(
        {"ACME_TOKEN": TOKEN, "SERVONAUT_CONNECTOR_TEST_API": server.url}, root,
    )

    async def work(start, session):
        return await session.call_tool("servonaut_list_servers", {})

    lines: list[str] = []
    process = subprocess.run(
        [sys.executable, "-m", "noisy"], input="", capture_output=True, text=True,
        env=env, timeout=30,
    )
    assert process.stdout == "" and process.returncode == 0
    errors = tmp_path / "errors.log"
    result = asyncio.run(session_run("noisy", env, work, errors))
    assert result.structuredContent["servers"] == [{"id": "1", "name": "web-1", "state": "unknown"}]
    lines = errors.read_text()
    for text in ("author import", "from a child", "raw write", "listing"):
        assert text in lines, text
    # Raw writes to the number are not the helper's to clean; the rest is.
    assert TOKEN not in lines
    assert "Authorization" not in lines and "HTTP Request" not in lines
    assert "stdin holds ''" in lines


def test_a_broken_message_is_not_written_to_the_log(tmp_path):
    root = noisy_package(tmp_path, (
        "from servonaut_connector import Connector\nconnector = Connector(__name__)\n"
        "connector.list_servers(lambda: [])\n"
    ))
    start = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"}}}
    broken = {"jsonrpc": "2.0", "id": 1, "method": "nonsense", "params": {"x": "private words"}}
    process = subprocess.Popen(
        [sys.executable, "-m", "noisy"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=environment({}, root),
    )
    try:
        for message in (json.dumps(start), "not json private words", json.dumps(broken)):
            process.stdin.write(message + "\n")
        process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n")
        process.stdin.flush()
        for _ in range(10):
            if json.loads(process.stdout.readline()).get("id") == 2:
                break
        process.stdin.close()
        errors = process.stderr.read()
        assert process.wait(10) == 0
    finally:
        process.kill()
        process.wait()
    assert "private words" not in errors


def test_an_error_at_start_names_the_place_without_the_text(tmp_path):
    source = (
        "from servonaut_connector import Connector\nconnector = Connector(__name__)\n"
        "raise RuntimeError('secret text')\n"
    )
    root = noisy_package(tmp_path, source)
    process = subprocess.run(
        [sys.executable, "-m", "noisy"], input="", capture_output=True, text=True,
        env=environment({}, root), timeout=30,
    )
    assert process.returncode != 0 and process.stdout == ""
    assert "RuntimeError at __init__.py, line 3" in process.stderr
    assert "secret text" not in process.stderr


def test_it_ends_when_input_closes_while_a_call_hangs(tmp_path, server):
    release = threading.Event()
    server.handle = lambda request: (release.wait(30), Reply(data=[]))[1]
    source = (
        "from servonaut_connector import Connector\nconnector = Connector(__name__)\n"
        "api = connector.api('https://api.acme.test', timeout=60)\n"
        "@connector.list_servers\ndef list_servers():\n    api.get('/servers')\n    return []\n"
    )
    root = noisy_package(tmp_path, source)
    env = environment({"SERVONAUT_CONNECTOR_TEST_API": server.url}, root)
    requests = [
        {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "servonaut_list_servers", "arguments": {}}},
    ]
    process = subprocess.Popen(
        [sys.executable, "-m", "noisy"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=env,
    )
    try:
        process.stdin.write("".join(json.dumps(item) + "\n" for item in requests))
        process.stdin.flush()
        assert json.loads(process.stdout.readline())["id"] == 0
        for _ in range(500):
            if server.seen:
                break
            release.wait(0.02)
        assert server.seen
        process.stdin.close()
        assert process.wait(10) == 0
    finally:
        release.set()
        process.kill()
        process.wait()


@pytest.mark.parametrize("module, settings, hosts", [
    ("servonaut_examplecloud", {"EXAMPLECLOUD_TOKEN": TOKEN}, "api.examplecloud.test"),
    ("servonaut_harborcloud", {
        "HARBORCLOUD_ACCESS_KEY": "access-0123456789", "HARBORCLOUD_SECRET_KEY": TOKEN,
    }, "api.harborcloud.test"),
])
def test_the_examples_speak_mcp_to_the_stock_client(tmp_path, server, module, settings, hosts):
    server.handle = lambda request: Reply(data={"servers": [], "zones": [{"id": "z1"}], "instances": []})
    env = environment({**settings, "SERVONAUT_CONNECTOR_TEST_API": server.url}, EXAMPLES)

    async def work(start, session):
        tools = (await session.list_tools()).tools
        described = await session.call_tool("servonaut_describe", {})
        listed = await session.call_tool("servonaut_list_servers", {})
        return start, tools, described, listed

    start, tools, described, listed = asyncio.run(
        session_run(module, env, work, tmp_path / "errors.log"),
    )
    assert start.protocolVersion == "2025-11-25"
    assert [tool.name for tool in tools] == [
        "servonaut_describe", "servonaut_list_servers", "servonaut_server_state",
        "servonaut_power",
    ]
    assert all(tool.outputSchema is None for tool in tools)
    assert [tool.annotations.destructiveHint for tool in tools] == [False, False, False, True]
    assert described.structuredContent["contract"] == 1
    assert json.loads(described.content[0].text) == described.structuredContent
    assert listed.structuredContent == {"servers": [], "complete": True, "problems": []}
    assert {request.headers["X-Kit-Host"] for request in server.seen} == {hosts}


def test_a_cancelled_call_that_still_waits_is_never_carried_out(tmp_path):
    source = (
        "import pathlib, time\nfrom servonaut_connector import Connector\n"
        "connector = Connector(__name__)\nhere = pathlib.Path(__file__).parent\n"
        "@connector.list_servers\ndef list_servers():\n"
        "    (here / 'listing').touch()\n    time.sleep(1)\n    return []\n"
        "@connector.power\ndef power(id, action):\n    (here / 'powered').touch()\n"
    )
    root = noisy_package(tmp_path, source)
    manifest = root / "noisy" / "connector.toml"
    manifest.write_text(manifest.read_text().replace('["list"]', '["list", "power.stop"]'))

    def call(number, name, arguments):
        return {"jsonrpc": "2.0", "id": number, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}

    start = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"}}}
    process = subprocess.Popen(
        [sys.executable, "-m", "noisy"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=environment({}, root),
    )

    def send(*messages):
        process.stdin.write("".join(json.dumps(item) + "\n" for item in messages))
        process.stdin.flush()

    try:
        send(start, {"jsonrpc": "2.0", "method": "notifications/initialized"},
             call(1, "servonaut_list_servers", {}))
        for _ in range(500):
            if (root / "noisy" / "listing").exists():
                break
            threading.Event().wait(0.02)
        send(call(2, "servonaut_power", {"id": "1", "action": "stop"}))
        threading.Event().wait(0.3)  # it is waiting behind the listing now
        send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}})
        # The listing answers, and a later call runs after the cancelled one had its turn.
        send(call(3, "servonaut_list_servers", {}))
        for _ in range(10):
            if json.loads(process.stdout.readline()).get("id") == 3:
                break
        threading.Event().wait(0.3)
        process.stdin.close()
        assert process.wait(10) == 0
    finally:
        process.kill()
        process.wait()
    assert not (root / "noisy" / "powered").exists()


@pytest.mark.skipif(os.name == "nt", reason="making a link needs a right on Windows")
def test_the_authors_own_line_is_named_when_the_folder_is_reached_through_a_link(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "own.py").write_text("import json\n\ndef read():\n    json.loads('x')\n")
    (tmp_path / "link").symlink_to(real, target_is_directory=True)
    names: dict = {}
    source = str(tmp_path / "link" / "own.py")
    exec(compile((real / "own.py").read_text(), source, "exec"), names)
    with pytest.raises(ValueError) as caught:
        names["read"]()
    assert place(caught.value.__traceback__, str(real)).startswith("own.py, line 4")


PLAIN = (
    "from servonaut_connector import Connector\nconnector = Connector(__name__)\n"
    "connector.list_servers(lambda: [])\n"
)
OWN_PROGRAM = "import sys\nprint('said ' + sys.stdin.read())\n"


@pytest.mark.parametrize("options", [[], ["-X", "utf8", "-B"], ["-Xutf8"]])
def test_a_module_inside_the_package_keeps_its_streams(tmp_path, options):
    root = noisy_package(tmp_path, PLAIN)
    (root / "noisy" / "fake.py").write_text(OWN_PROGRAM)
    done = subprocess.run(
        [sys.executable, *options, "-m", "noisy.fake"], input="hello", capture_output=True,
        text=True, env=environment({}, root), timeout=30,
    )
    assert done.stdout == "said hello\n", done.stderr


@pytest.mark.parametrize("command, target", [
    (["py", "-m", "acme"], "acme"),
    (["py", "-I", "-X", "utf8", "-u", "-B", "-m", "acme"], "acme"),
    (["py", "-Bm", "acme.fake"], "acme.fake"),
    (["py", "-macme.__main__"], "acme.__main__"),
    (["py", "-W", "error", "-m", "acme"], "acme"),
    (["py", "script.py", "-m", "x.y"], "x.y"),
    (["py"], ""),
])
def test_the_target_of_m_is_read_from_the_command_line(command, target):
    assert _module_target(command) == target


@pytest.mark.parametrize("target, protected", [
    ("acme", True), ("acme.__main__", True), ("acme.fake", False), ("acme.tools.x", False),
])
def test_only_the_package_itself_is_protected(monkeypatch, target, protected):
    calls = []
    monkeypatch.setattr(_stdio, "protect", lambda: calls.append(1))
    monkeypatch.setattr(sys, "argv", ["-m"])
    monkeypatch.setattr(sys, "orig_argv", ["python", "-m", target])
    _stdio.protect_if_starting()
    assert bool(calls) == protected


@pytest.mark.parametrize("thread", [
    "threading.Thread(target=threading.Event().wait).start()",
    "from concurrent.futures import ThreadPoolExecutor\n"
    "ThreadPoolExecutor().submit(threading.Event().wait)",
])
def test_it_ends_although_a_thread_of_the_authors_still_runs(tmp_path, thread):
    root = noisy_package(tmp_path, f"import threading\n{thread}\n{PLAIN}")
    done = subprocess.run(
        [sys.executable, "-m", "noisy"], input="", capture_output=True, text=True,
        env=environment({}, root), timeout=10,
    )
    assert done.returncode == 0


def test_a_start_that_fails_ends_although_a_thread_still_runs(tmp_path):
    root = noisy_package(tmp_path, (
        "import threading\nthreading.Thread(target=threading.Event().wait).start()\n"
        "from servonaut_connector import Connector\nconnector = Connector(__name__)\n"
    ))
    done = subprocess.run(
        [sys.executable, "-m", "noisy"], input="", capture_output=True, text=True,
        env=environment({}, root), timeout=10,
    )
    assert done.returncode == 1 and done.stdout == ""
    assert done.stderr.count("@connector.list_servers") == 1


def test_an_error_python_ignores_is_written_without_its_text(tmp_path):
    source = PLAIN + (
        "class Session:\n    def __del__(self):\n"
        "        raise ValueError('secret session words')\n\n\nSession()\n"
    )
    root = noisy_package(tmp_path, source)
    done = subprocess.run(
        [sys.executable, "-m", "noisy"], input="", capture_output=True, text=True,
        env=environment({}, root), timeout=30,
    )
    assert "An error was ignored: ValueError at" in done.stderr
    assert "secret session words" not in done.stderr
