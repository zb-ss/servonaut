"""Journeys: the local QA sandbox (``python -m e2e.sandbox``) from ``up`` to ``down``.

The sandbox runs as a child of the test with its root inside the journey's
folder, and a person's environment of its own (home, state directory with
the per-user pointer). The tests drive it as a person does: ``status``, the
CLI through ``run``, one MCP tool through ``mcp-call``, the desktop child in
headless Chromium with the printed start snippet, then ``down``. Afterwards
none of the sandbox's processes runs, its root is gone, and nothing was left
outside it: the pointer was the only file written there, and ``down``
removed it again.

With ``--teams`` the sandbox also holds a second person, a member to be:
the owner invites them, ``accept-invite`` stands in for their browser,
``run --as member`` signs them in and sets up their Vault identity in their
own home, and after the owner's grants they reach the team's shared server
with a certificate of their own.

The others cover what can go wrong around it: a pointer naming a process
that is no longer the owner (never signalled), a stop request during
start-up, and a long-lived host (the TUI inside an MCP server) that outlives
``down`` and must not bring the sandbox directory back.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

import pytest

from e2e.harness import hetzner_firewalls
from e2e.harness.bootstrap import REPO_ROOT, Sandbox
from e2e.harness.load_balancer_fleet import BALANCER_NAME, EMPTY, PRIMARY, PRIMARY_BALANCER, SECOND, SECOND_BALANCER, UNAVAILABLE
from e2e.harness.processes import armed_records
from e2e.sandbox import client, state
from tests.format2_position import SWITCHED_ON

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd]

READY_TIMEOUT = 90.0
COMMAND_TIMEOUT = 90.0
OWNER_REAP_SECONDS = 5.0
JOURNEY_TIMEOUT = 240


def _files(base: Path) -> set[str]:
    return {str(path.relative_to(base)) for path in base.rglob("*") if path.is_file()}


class QaSandbox:
    """One ``up`` child and the commands that drive it."""

    def __init__(self, journey, root: Path) -> None:
        self.person: Sandbox = journey.new_sandbox("person")
        self.env = journey.child_env(self.person)
        self.root = root
        self.stderr = journey.staging / "qa-sandbox-up.stderr.log"
        self.owner: Optional[subprocess.Popen] = None

    @property
    def pointer(self) -> Path:
        return state.pointer_path(self.env)

    def argv(self, *args: str) -> list[str]:
        return [sys.executable, "-m", "e2e.sandbox", *args]

    def start(self, *args: str) -> subprocess.Popen:
        """``up`` in the background, without waiting for it to be ready."""
        if SWITCHED_ON and "--newer-format" not in args:  # the sandbox follows the run
            args = (*args, "--newer-format")
        self.stderr.parent.mkdir(parents=True, exist_ok=True)
        with self.stderr.open("w", encoding="utf-8") as stderr:
            self.owner = subprocess.Popen(
                self.argv("up", "--root", str(self.root), *args),
                cwd=REPO_ROOT, env=self.env, stdout=subprocess.PIPE, stderr=stderr, text=True,
            )
        return self.owner

    async def up(self, *args: str) -> dict:
        self.start(*args)
        assert self.owner is not None and self.owner.stdout is not None
        line = await asyncio.wait_for(asyncio.to_thread(self.owner.stdout.readline), READY_TIMEOUT)
        assert line.startswith(f"SANDBOX READY {self.root / state.STATE_FILE}"), (
            line or self.stderr.read_text(encoding="utf-8")
        )
        return json.loads((self.root / state.STATE_FILE).read_text(encoding="utf-8"))

    async def command(self, *args: str) -> subprocess.CompletedProcess:
        return await asyncio.to_thread(
            subprocess.run, self.argv(*args), cwd=REPO_ROOT, env=self.env,
            capture_output=True, text=True, timeout=COMMAND_TIMEOUT,
        )

    async def down(self) -> None:
        stopped = await self.command("down")
        assert stopped.returncode == 0, stopped.stdout + stopped.stderr
        assert self.owner is not None
        # `down` returns only once the owner itself has exited. Its exit
        # status can still be on the way: Linux shows an exited main thread
        # as a zombie while the process's other threads finish dying, and
        # only then can the parent collect the status. Allow a moment for it.
        try:
            returncode = self.owner.wait(timeout=OWNER_REAP_SECONDS)
        except subprocess.TimeoutExpired:
            raise AssertionError("the owner still ran when down returned") from None
        assert returncode == 0, f"the owner exited with {returncode}"

    def close(self) -> None:
        """Stop an owner a failed journey left running."""
        if self.owner is None or self.owner.poll() is not None:
            return
        subprocess.run(self.argv("down"), cwd=REPO_ROOT, env=self.env, capture_output=True,
                       timeout=COMMAND_TIMEOUT)
        if self.owner.poll() is None:
            self.owner.kill()
        self.owner.wait()

    def assert_gone(self, files_before: set[str]) -> None:
        assert not self.root.exists()
        assert not self.pointer.exists()
        assert state.sandbox_pids(self.root) == []
        assert _files(self.person.base) - files_before == set()


@pytest.fixture
def qa_sandbox(journey):
    sandbox = QaSandbox(journey, journey.directory / "qa-root")
    yield sandbox
    sandbox.close()


async def _screen(page) -> str:
    """The visible terminal text, as the printed ``text()`` helper reads it."""
    return await page.page.evaluate("() => window.servonautQa.text()")


# The fleet list says how fresh it is ("just now", "14 s ago", "6 min ago",
# "2 h ago") and keeps that current by itself, so two reads of an otherwise
# unchanged screen can differ in the age alone.
_RELATIVE_AGE = re.compile(r"(?:just now|\d+ (?:s|min|h) ago)")


def _without_relative_ages(screen: str) -> str:
    """*screen* with each relative age replaced by one marker.

    The words change width ("just now" to "12 s ago"), so the blanks around an
    age are collapsed too; everything else must still match exactly.
    """
    lines = []
    for line in screen.splitlines():
        if _RELATIVE_AGE.search(line):
            line = re.sub(r" {2,}", " ", _RELATIVE_AGE.sub("<age>", line))
        lines.append(line)
    return "\n".join(lines)


async def _screen_until(page, predicate, desc: str, timeout: float = 20.0) -> str:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        screen = await _screen(page)
        if predicate(screen):
            return screen
        assert loop.time() < deadline, f"timed out waiting for {desc}:\n{screen}"
        await asyncio.sleep(0.05)


def _references(current: dict) -> dict[str, dict]:
    return {entry["reference"]: entry for entry in current["fleet"]}


def _fleet_settled(screen: str) -> bool:
    """Whether the fleet list has no provider refresh running.

    Each refresh is marked as running when the list opens, before its first
    row is drawn, and one that ends adds its rows and clears the refresh line.
    """
    return "Refreshing" not in screen and "Loading servers" not in screen


# How long the screen text must stay the same to count as settled. A change
# can take a second update to finish drawing: when a refresh ends, its line
# goes first and the side panel is laid out again on a later update.
_QUIET = 1.0


async def _settled_screen(page, predicate, desc: str, timeout: float = 20.0) -> str:
    """The screen once *predicate* holds and its text has stopped changing."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    last, since = None, loop.time()
    while True:
        screen = await _screen(page)
        now, text = loop.time(), _without_relative_ages(screen)
        if text != last:
            last, since = text, now
        elif predicate(screen) and now - since >= _QUIET:
            return screen
        assert now < deadline, f"timed out waiting for {desc}:\n{screen}"
        await asyncio.sleep(0.05)


@pytest.mark.needs_browser
@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_every_surface_from_up_to_down(qa_sandbox, desktop):
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up()
    assert current["scenario"] == state.SINGLE
    assert state.read_json(qa_sandbox.pointer)["state"] == str(qa_sandbox.root / state.STATE_FILE)
    fleet = _references(current)
    assert fleet["custom/web-1"]["ssh"] and fleet["aws/app-1"]["ssh"]
    assert fleet["hetzner/cache-1"]["shown"] == "cache-1"

    status = await qa_sandbox.command("status")
    assert status.returncode == 0, status.stderr
    assert "QA sandbox: running" in status.stdout and "custom/web-1" in status.stdout
    assert current.get("bitwarden") is None
    assert "BW_SESSION" not in current["env"]
    assert "bitwarden" not in status.stdout

    # One sandbox per person: a second one is refused while the first runs.
    second = await qa_sandbox.command("up", "--root", str(qa_sandbox.root.with_name("other")))
    assert second.returncode == 2 and "already running" in second.stderr

    listed = await qa_sandbox.command("run", "--", "servonaut", "hetzner", "list")
    assert listed.returncode == 0, listed.stderr
    assert "cache-1" in listed.stdout and "build-1" in listed.stdout

    called = await qa_sandbox.command("mcp-call", "list_instances")
    assert called.returncode == 0, called.stderr
    for name in ("app-1", "cache-1", "mail-1", "web-1"):
        assert name in called.stdout

    # Two requests at once share one desktop child: one starts it, one reuses it.
    answers = await asyncio.gather(*(qa_sandbox.command("desktop", "--json") for _ in range(2)))
    assert [answer.returncode for answer in answers] == [0, 0], [a.stderr for a in answers]
    infos = [json.loads(answer.stdout) for answer in answers]
    assert infos[0]["pid"] == infos[1]["pid"]
    assert sorted(info["reused"] for info in infos) == [False, True]
    assert list((qa_sandbox.root / state.CONTROL_DIR).iterdir()) == []
    info = infos[0]
    async with desktop.browser() as browser:
        page = await browser.new_page()
        assert await page.open(info["origin"]) == 200
        # The printed start snippet returns once the terminal painted, focused.
        started = await page.page.evaluate(client.start_session_js(info["token"]))
        assert started == {
            "columns": page.dimensions["width"], "rows": page.dimensions["height"], "text": True,
        }
        assert await page.page.evaluate(
            "() => document.activeElement.classList.contains('xterm-helper-textarea')"
        )
        await page.page.evaluate("() => window.servonautQa.waitForText('app-1')")
        # The footer follows the terminal's focus, which the browser may still
        # give or take away while the page starts: Textual blurs the focused
        # widget while the terminal is unfocused, and the fleet table's Enter
        # shortcut then shows instead of `o`. Settle it, unfocused, first.
        await page.page.evaluate("() => document.activeElement.blur()")
        screen = await _settled_screen(
            page, lambda text: "⏎ Actions" in text and _fleet_settled(text), "fleet loaded, footer without focus"
        )
        assert len(screen.splitlines()) == started["rows"] and "cache-1" in screen

        # Running the snippet again changes nothing and says why.
        rerun = await page.page.evaluate(
            f"async () => {{ try {{ await ({client.start_session_js(info['token'])})(); }}"
            " catch (error) { return error.message; } }"
        )
        assert rerun.startswith("this page already started its session")
        assert _without_relative_ages(await _screen(page)) == _without_relative_ages(screen)
        await page.page.evaluate("() => window.servonautQa.focus()")
        await _screen_until(page, lambda text: "o Actions" in text, "the fleet table focused again")
        # Without a captured terminal, waitForText says so at once.
        unavailable = await page.page.evaluate(
            """async () => {
              const qa = window.servonautQa, terminal = qa.terminal, started = Date.now();
              qa.terminal = null;
              try { await qa.waitForText('app-1'); return null; }
              catch (error) { return [error.message, Date.now() - started]; }
              finally { qa.terminal = terminal; }
            }"""
        )
        assert unavailable[0] == "screen text unavailable: judge from screenshots"
        assert unavailable[1] < 1000

        # Keys typed straight into the page reach the app: "/" focuses the fleet
        # search, typing narrows. The box takes "q" as text, so "Quit" leaving
        # the footer shows it has focus; the footer also changes without it
        # ("⏎" replaces "o" for Actions when nothing is focused), and typing
        # then would run the fleet's one-key shortcuts instead.
        assert "Quit" in screen.splitlines()[-1]
        await page.page.keyboard.press("/")
        await _screen_until(
            page, lambda text: "Quit" not in text.splitlines()[-1], "search box focus"
        )
        await page.page.keyboard.type("cache")
        narrowed = await _screen_until(page, lambda text: "app-1" not in text, "search applied")
        assert "cache-1" in narrowed

        # The printed click helper aims where the harness's own click_cell does.
        size = {"columns": started["columns"], "rows": started["rows"]}
        box = await page.page.locator(".xterm-screen").bounding_box()
        center = await page.page.evaluate(client.cell_center_js(3, 2))
        assert center["x"] == pytest.approx(box["x"] + 3.5 * box["width"] / size["columns"])
        assert center["y"] == pytest.approx(box["y"] + 2.5 * box["height"] / size["rows"])

        # Xterm's alternate screen retains allocated cells when the window
        # shrinks. The observation helper must read only visible cell columns.
        viewport = page.page.viewport_size
        assert viewport is not None
        grown = await page.resize(viewport["width"] + 400, viewport["height"])
        assert grown["width"] > started["columns"]
        await page.page.wait_for_function(
            """columns => {
              const t = window.servonautQa.terminal, b = t.buffer.active;
              return t.cols > columns && Array.from({length:t.rows}, (_, y) =>
                b.getLine(b.viewportY + y)?.translateToString(true, columns, t.cols) || ''
              ).some(text => text.trim().length > 0);
            }""",
            arg=started["columns"],
        )
        shrunk = await page.resize(viewport["width"], viewport["height"])
        assert shrunk == {"width": started["columns"], "height": started["rows"]}
        observed = await page.page.evaluate(
            """() => {
              const qa = window.servonautQa, t = qa.terminal, b = t.buffer.active;
              const lines = Array.from({length:t.rows}, (_, y) => b.getLine(b.viewportY + y));
              return {
                columns:t.cols, rows:t.rows, qaColumns:qa.columns, qaRows:qa.rows,
                allocated:lines.map(line => line ? line.length : 0),
                unbounded:lines.map(line => line ? line.translateToString(true) : '').join('\\n'),
                visible:lines.map(line => line ? line.translateToString(true, 0, t.cols) : '').join('\\n'),
                actual:qa.text(),
              };
            }"""
        )
        assert observed["columns"] == observed["qaColumns"] == shrunk["width"]
        assert observed["rows"] == observed["qaRows"] == shrunk["height"]
        assert max(observed["allocated"]) > observed["columns"], observed
        assert observed["unbounded"] != observed["visible"], observed
        assert observed["actual"] == observed["visible"], observed
        assert len(observed["actual"].splitlines()) == observed["rows"]
        assert "cache-1" in observed["actual"]
        assert page.errors() == []

    guard_log = Path(current["logs"]["guard"])
    assert not guard_log.exists() or guard_log.read_text(encoding="utf-8") == ""
    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_multi_account_scenario_names_every_account(qa_sandbox):
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up("--scenario", state.MULTI_ACCOUNT)
    fleet = _references(current)
    for reference in ("prod/web-1", "staging/web-1", "backup/web-1", "aws/web-1", "custom/web-1"):
        assert reference in fleet, reference
    assert fleet["staging/web-1"]["shown"] == "staging/web-1"
    assert fleet["custom/web-1"]["shown"] == "web-1"

    listed = await qa_sandbox.command("run", "--", "hetzner", "list")
    assert listed.returncode == 0, listed.stderr
    assert "staging/web-1" in listed.stdout and "hetzner/web-1" in listed.stdout

    listed = await qa_sandbox.command(
        "run", "--", "hetzner", "firewalls", "list", "--account", hetzner_firewalls.STAGING, "--json",
    )
    assert listed.returncode == 0, listed.stderr
    firewalls = json.loads(listed.stdout)["firewalls"]
    assert {row["id"] for row in firewalls} == {hetzner_firewalls.SHARED_FIREWALL_ID, hetzner_firewalls.UNUSED_FIREWALL_ID}
    edge = next(row for row in firewalls if row["id"] == hetzner_firewalls.SHARED_FIREWALL_ID)
    assert edge["effective_server_ids"] == [
        hetzner_firewalls.STAGING_DIRECT_SERVER_ID, hetzner_firewalls.STAGING_SELECTED_SERVER_ID,
    ]
    assert any(row["type"] == "label_selector" for row in edge["assignments"])

    # The shared name is refused with the references to use instead.
    ambiguous = await qa_sandbox.command("run", "--", "ssh", "web-1", "--", "true")
    assert ambiguous.returncode != 0 and "prod/web-1" in ambiguous.stdout + ambiguous.stderr
    reached = await qa_sandbox.command("run", "--", "ssh", "custom/web-1", "--", "hostname")
    assert reached.returncode == 0 and reached.stdout.strip() == "web-1", reached.stderr

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_marketplace_scenario_serves_a_list_and_takes_a_switch(qa_sandbox):
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up("--scenario", state.MARKETPLACE)
    assert {"registry", "connector_package_index"} <= set(current["urls"])

    found = await qa_sandbox.command("run", "--", "connector", "search")
    assert found.returncode == 0, found.stderr
    assert "Journey Cloud 1.0.0" in found.stdout and "2 connectors match." in found.stdout

    switched = await qa_sandbox.command("registry", "new-version")
    assert switched.returncode == 0, switched.stderr
    found = await qa_sandbox.command("run", "--", "connector", "search")
    assert "Journey Cloud 1.1.0" in found.stdout, found.stdout + found.stderr

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
@pytest.mark.parametrize("scenario", [state.SINGLE, state.MULTI_ACCOUNT])
async def test_sandbox_load_balancers_are_seeded_for_the_configured_projects(qa_sandbox, scenario: str) -> None:
    before = _files(qa_sandbox.person.base)
    await qa_sandbox.up("--scenario", scenario)
    projects = [(PRIMARY, PRIMARY_BALANCER)]
    if scenario == state.MULTI_ACCOUNT:
        projects.append((SECOND, SECOND_BALANCER))
    for account, identifier in projects:
        listed = await qa_sandbox.command("run", "--", "hetzner", "load-balancers", "list", "--account", account, "--json")
        assert listed.returncode == 0, listed.stderr
        assert (identifier, BALANCER_NAME, account) in {
            (resource["id"], resource["name"], resource["account"]) for resource in json.loads(listed.stdout)
        }
    if scenario == state.MULTI_ACCOUNT:
        empty = await qa_sandbox.command("run", "--", "hetzner", "load-balancers", "list", "--account", EMPTY, "--json")
        assert empty.returncode == 0 and json.loads(empty.stdout) == []
        failed = await qa_sandbox.command("run", "--", "hetzner", "load-balancers", "list", "--account", UNAVAILABLE, "--json")
        assert failed.returncode == 1 and "Error:" in failed.stderr
    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_recording_options_name_the_account_and_the_sign_in_page(qa_sandbox):
    """--account-email, --verification-uri and --user-code: what a recording shows instead of
    blanks, 127.0.0.1 or the test suite's own sign-in code."""
    from e2e.harness.fake_cloud.state import USER_CODE

    email, page, code = "you@example.com", "https://example.com/device", "WDJB-MJHT"
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up(
        "--signed-in", "--account-email", email, "--verification-uri", page, "--hostname", "laptop",
        "--user-code", code,
    )
    session = Path(current["sandbox"]["home"]) / ".servonaut" / "auth.json"
    assert json.loads(session.read_text(encoding="utf-8"))["email"] == email

    # Signing in again names the given page, never the local address, and the
    # sandbox still approves it. BROWSER keeps the page from being opened.
    qa_sandbox.env["BROWSER"] = "true"
    logout = await qa_sandbox.command("run", "--", "logout")
    assert logout.returncode == 0, logout.stderr
    login = await qa_sandbox.command("run", "--", "login", "--no-browser")
    assert login.returncode == 0, login.stderr
    assert page in login.stdout and "127.0.0.1" not in login.stdout, login.stdout
    assert code in login.stdout and USER_CODE not in login.stdout, login.stdout
    assert json.loads(session.read_text(encoding="utf-8"))["email"] == email

    # Names derived from the machine name use the given one: the relay's
    # client ID starts with it.
    started = await qa_sandbox.command("run", "--", "connect", "--bg")
    assert started.returncode == 0, started.stderr
    try:
        for _ in range(40):  # until the first heartbeat lands
            status = await qa_sandbox.command("run", "--", "connect", "--status")
            if "Backend view: connected" in status.stdout:
                break
            await asyncio.sleep(0.5)
        assert "laptop-" in status.stdout and os.uname().nodename not in status.stdout, status.stdout
    finally:
        await qa_sandbox.command("run", "--", "connect", "--stop")

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_an_ai_script_answers_chat_quota_and_conversations(qa_sandbox, journey):
    """--ai-script FILE: what `servonaut ai` shows, written in advance."""
    bad = journey.directory / "bad-ai.json"
    bad.write_text('{"turns": [{"text": "no reply key"}]}', encoding="utf-8")
    refused = await qa_sandbox.command("up", "--ai-script", str(bad), "--root", str(qa_sandbox.root))
    assert refused.returncode == 2 and "turns must be a list" in refused.stderr, refused.stderr

    script = journey.directory / "ai.json"
    script.write_text(json.dumps({
        "model": "hosted-model",
        "topup_url": "https://checkout.stripe.com/c/pay/cs_example",
        "quota": {"tokens_used": 41200, "resets_in_days": 18},
        "turns": [{"reply": "Two servers are stopped: db-1 and build-1."}],
        "conversations": [{
            "id": "conv-1", "title": "Stopped servers", "minutes_ago": 45,
            "messages": [{"role": "user", "content": "Which servers are stopped?"},
                         {"role": "assistant", "content": "db-1 and build-1."}],
        }],
    }), encoding="utf-8")
    before = _files(qa_sandbox.person.base)
    await qa_sandbox.up("--signed-in", "--ai-script", str(script))

    # Streamed: the fake service answers chat as a stream only.
    chat = await qa_sandbox.command("run", "--", "ai", "chat", "--stream", "Which servers are stopped?")
    assert chat.returncode == 0, chat.stderr
    assert "Two servers are stopped: db-1 and build-1." in chat.stdout, chat.stdout
    assert "model=hosted-model" in chat.stderr and "e2e" not in chat.stderr, chat.stderr
    quota = await qa_sandbox.command("run", "--", "ai", "quota")
    assert quota.returncode == 0, quota.stderr
    assert re.search(r"Resets: in 1[78] days", quota.stdout), quota.stdout
    listed = await qa_sandbox.command("run", "--", "ai", "conversations", "list")
    assert listed.returncode == 0, listed.stderr
    assert "Stopped servers" in listed.stdout and "2030" not in listed.stdout, listed.stdout
    topup = await qa_sandbox.command("run", "--", "ai", "topup", "pack_small")
    assert topup.returncode == 0, topup.stderr
    assert "https://checkout.stripe.com/c/pay/cs_example" in topup.stdout, topup.stdout

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_teams_option_seeds_an_owned_team_and_its_shared_server(qa_sandbox, journey):
    from e2e.harness.ca_sshd import ADMIN_USER, BOOTSTRAP_KEY_NAME, HOST_NAME, LOGIN
    from e2e.harness.fake_cloud.routes_vault import TEAM_SLUG
    from e2e.sandbox import owner

    # A root too long for a certificate login's SSH agent socket is refused
    # before anything is claimed or started.
    assert owner.teams_root_problem(qa_sandbox.root) is not None
    refused = await qa_sandbox.command("up", "--teams", "--root", str(qa_sandbox.root))
    assert refused.returncode == 2 and "--teams needs a shorter --root" in refused.stderr, refused.stderr
    assert not qa_sandbox.root.exists() and not qa_sandbox.pointer.exists()

    qa_sandbox.root = journey.ctx.root / f"q{journey.directory.name[:2]}"
    if owner.teams_root_problem(qa_sandbox.root):
        pytest.skip(f"the e2e root is too long for a --teams sandbox: {journey.ctx.root}")
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up("--signed-in", "--teams")
    teams = current["teams"]
    server = teams["shared_server"]
    assert (teams["plan"], teams["team"], teams["role"]) == ("teams", TEAM_SLUG, "owner")
    assert (server["name"], server["login"], server["admin_login"]) == (HOST_NAME, LOGIN, ADMIN_USER)
    assert current["urls"]["ssh_team_host"] == server["address"]
    assert server["admin_key"] == str(Path(current["sandbox"]["home"]) / ".ssh" / BOOTSTRAP_KEY_NAME)
    # Vault custody works in every child (the sandbox has no OS keyring).
    assert current["env"][owner.VAULT_DEVICE_KEY_ENV]

    status = await qa_sandbox.command("status")
    assert status.returncode == 0, status.stderr
    assert ", teams," in status.stdout.splitlines()[0]
    assert f"you own the team {TEAM_SLUG}" in status.stdout
    assert f"shared server {HOST_NAME} listens on {server['address']}" in status.stdout
    assert f"for the login {LOGIN}" in status.stdout

    # Nothing of the Vault or the CA is set up yet: that is what a person walks.
    vault = await qa_sandbox.command("run", "--", "vault", "status")
    assert vault.returncode == 0 and "Run: servonaut vault setup" in vault.stdout, vault.stdout + vault.stderr

    # The service lists the shared server at the loopback host, and the owner's
    # existing credential (admin key, trusted host key) reaches it.
    reached = await qa_sandbox.command("run", "--", "ssh", HOST_NAME, "--", "hostname")
    assert reached.returncode == 0, reached.stdout + reached.stderr
    assert reached.stdout.splitlines()[-1] == HOST_NAME
    sessions = [json.loads(line) for line in Path(current["logs"]["ssh_sessions"]).read_text().splitlines()]
    logins = [entry for entry in sessions if entry.get("host") == HOST_NAME and entry.get("event") == "auth"]
    assert logins and all(
        (entry["user"], entry["accepted"], entry["reason"]) == (ADMIN_USER, True, "authorized key")
        for entry in logins
    ), logins

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_vault_capabilities_option_announces_only_known_features(qa_sandbox):
    """--vault-capabilities: walk the vault screens against a service with its optional features."""
    before = _files(qa_sandbox.person.base)
    refused = await qa_sandbox.command("up", "--vault-capabilities", "item_usage,nope")
    assert refused.returncode == 2 and "unknown vault capability nope" in refused.stderr, refused.stderr

    current = await qa_sandbox.up("--signed-in", "--vault-capabilities", "item_usage,delete_refuses_bound")
    assert current["vault_capabilities"] == ["item_usage", "delete_refuses_bound"]

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_identity_confirmation_option_waits_for_the_e_mailed_link(qa_sandbox, journey):
    """--identity-confirmation email: a new vault identity waits until `confirm-identity`."""
    from e2e.sandbox import owner

    # --teams gives the sandbox's children a vault custody key (they have no OS
    # keyring); it needs a short root for the member's agent socket.
    qa_sandbox.root = journey.ctx.root / "qi"
    if owner.teams_root_problem(qa_sandbox.root):
        pytest.skip(f"the e2e root is too long for a --teams sandbox: {journey.ctx.root}")
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up("--signed-in", "--teams", "--identity-confirmation", "email")
    assert current["identity_confirmation"] == "email"

    early = await qa_sandbox.command("confirm-identity")
    assert early.returncode == 1 and "owner has no vault identity yet" in early.stderr, early.stderr
    member = await qa_sandbox.command("confirm-identity", "--as", "member")
    assert member.returncode == 1 and "member has no vault identity yet" in member.stderr, member.stderr
    nobody = await qa_sandbox.command("confirm-identity", "--as", "someone")
    assert nobody.returncode == 1 and "no person called 'someone'" in nobody.stderr, nobody.stderr

    code, text = await asyncio.to_thread(_on_terminal, qa_sandbox, ("run", "--", "vault", "setup"), _recovery_groups)
    assert code == 0, text
    waiting = await qa_sandbox.command("run", "--", "vault", "status")
    assert "Confirm your vault identity" in waiting.stdout, waiting.stdout + waiting.stderr

    confirmed = await qa_sandbox.command("confirm-identity")
    assert confirmed.returncode == 0, confirmed.stderr
    assert "owner opened the e-mailed link" in confirmed.stdout
    ready = await qa_sandbox.command("run", "--", "vault", "status")
    assert ready.returncode == 0 and "Confirm your vault identity" not in ready.stdout, ready.stdout

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_bitwarden_option_seeds_fleet_keys_and_forwards_session(qa_sandbox):
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up("--signed-in", "--bitwarden")
    assert current["bitwarden"] is not None
    items = current["bitwarden"]["items"]
    by_name = {item["name"]: item["id"] for item in items}
    assert "ops-key" in by_name
    long_name = "staging-bastion-us-east-1-extended-production-service-management-gateway-access-key"
    assert long_name in by_name
    assert "\x1b[31mred-key" in by_name

    # BW_SESSION forwarded in the child environment
    assert current["env"].get("BW_SESSION")

    # Key material for ops-key matches what the sandbox wrote for the servers
    home_key = (Path(current["sandbox"]["home"]) / ".ssh" / "ops-key.pem").read_text(encoding="utf-8")
    bw_state = json.loads((Path(current["root"]) / "shims" / "bitwarden.json").read_text(encoding="utf-8"))
    ops_item = next(it for it in bw_state["bw"]["items"] if it["name"] == "ops-key")
    assert ops_item["sshKey"]["privateKey"] == home_key

    # status lists the Bitwarden items (name and id; never key material)
    status = await qa_sandbox.command("status")
    assert status.returncode == 0, status.stderr
    assert ", bitwarden," in status.stdout.splitlines()[0]
    assert "ops-key" in status.stdout
    assert by_name["ops-key"] in status.stdout
    assert "PRIVATE KEY" not in status.stdout
    assert "\x1b" not in status.stdout
    assert "\\x1b[31mred-key" in status.stdout

    # run -- vault import bitwarden ... sees BW_SESSION and imports the key
    code, text = await asyncio.to_thread(_on_terminal, qa_sandbox, ("run", "--", "vault", "setup"), _recovery_groups)
    assert code == 0, text
    created = await qa_sandbox.command("run", "--", "vault", "create", "--name", "Personal", "--json")
    assert created.returncode == 0, created.stdout + created.stderr
    vault_id = json.loads(created.stdout)["vault_id"]

    res = await qa_sandbox.command(
        "run", "--", "vault", "import", "bitwarden",
        "--vault", vault_id,
        "--item", by_name["ops-key"],
        "--json",
    )
    assert res.returncode == 0, res.stdout + res.stderr
    imported_item = json.loads(res.stdout)
    assert imported_item.get("type") == "ssh_key"
    assert imported_item.get("item_id")

    # The long-name item is also importable with real key material
    res_long = await qa_sandbox.command(
        "run", "--", "vault", "import", "bitwarden",
        "--vault", vault_id,
        "--item", by_name[long_name],
        "--json",
    )
    assert res_long.returncode == 0, res_long.stdout + res_long.stderr
    imported_long = json.loads(res_long.stdout)
    assert imported_long.get("type") == "ssh_key"
    assert imported_long.get("item_id")

    # The imported keys retain their Bitwarden item names in the vault
    listed = await qa_sandbox.command("run", "--", "vault", "items", "--vault", vault_id, "--names", "--json")
    assert listed.returncode == 0, listed.stdout + listed.stderr
    vault_data = json.loads(listed.stdout).get("data", [])
    names = {it.get("name") for it in vault_data}
    assert "ops-key" in names
    assert long_name in names

    # Call log in shims recorded the bw call with BW_SESSION present
    call_log = (Path(current["root"]) / "shims" / "argv.jsonl").read_text(encoding="utf-8")
    calls = [json.loads(line) for line in call_log.splitlines() if line.strip()]
    bw_calls = [c for c in calls if c.get("tool") == "bw"]
    assert bw_calls
    assert bw_calls[0].get("env", {}).get("BW_SESSION") is True

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


_RECOVERY_KEY = re.compile(r"(SVRK1-(?:[A-Z0-9]+-)+[A-Z0-9]+)")
_RECOVERY_PROMPT = re.compile(r"Re-enter recovery group (\d+):")


def _on_terminal(qa_sandbox: QaSandbox, args: tuple[str, ...], reply) -> tuple[int, str]:
    """Run ``python -m e2e.sandbox <args>`` on a terminal, as a person types into it.

    *reply(screen, sent)* returns what to type next once its prompt is on
    the screen (``sent`` replies so far), or None to keep reading.
    """
    from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty

    process, master = _start_on_pty(qa_sandbox.argv(*args), env=qa_sandbox.env, cwd=REPO_ROOT,
                                    size=(160, 50))
    screen, sent = _PlainText(), 0
    deadline = time.monotonic() + COMMAND_TIMEOUT
    try:
        while True:
            answer = reply(screen.text, sent)
            if answer is not None:
                os.write(master, (answer + "\n").encode("ascii"))
                sent += 1
                continue
            if not _read_until(master, screen, lambda text: reply(text, sent) is not None, deadline,
                               " ".join(args)):
                break
        code = process.wait(timeout=30)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    return code, screen.text


def _recovery_groups(screen: str, sent: int) -> Optional[str]:
    """``vault setup``: the recovery-key group each confirmation prompt asks for."""
    key, prompts = _RECOVERY_KEY.search(screen), _RECOVERY_PROMPT.findall(screen)
    if key is None or len(prompts) <= sent or sent >= 2:
        return None
    return key.group(1).split("-")[int(prompts[sent]) - 1]


def _host_confirmation(screen: str, sent: int) -> Optional[str]:
    """``ca enroll``: the host address typed to confirm the job."""
    return "127.0.0.1" if sent == 0 and "Type 127.0.0.1 to continue:" in screen else None


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT * 2)
async def test_teams_member_joins_by_invitation_and_reaches_the_shared_server(qa_sandbox, journey):
    import httpx

    from e2e.harness.ca_sshd import HOST_NAME, LOGIN
    from e2e.harness.fake_cloud.routes_vault import MEMBER_USER_ID, TEAM_SLUG
    from e2e.harness.session_seed import read_session
    from e2e.sandbox import owner

    qa_sandbox.root = journey.ctx.root / "qm"
    if owner.teams_root_problem(qa_sandbox.root):
        pytest.skip(f"the e2e root is too long for a --teams sandbox: {journey.ctx.root}")
    before = _files(qa_sandbox.person.base)
    current = await qa_sandbox.up("--signed-in", "--teams")
    member = current["personas"][owner.MEMBER]
    member_home = Path(member["sandbox"]["home"])
    owner_home = Path(current["sandbox"]["home"])
    assert (member["email"], member["user_id"]) == (owner.MEMBER_EMAIL, MEMBER_USER_ID)
    assert member_home == qa_sandbox.root.resolve() / owner.MEMBER / "home"
    assert current["teams"]["member"] == {"email": owner.MEMBER_EMAIL, "home": str(member_home)}
    assert member["env"]["HOME"] == str(member_home)
    # Each person keeps their own Vault custody key.
    assert member["env"][owner.VAULT_DEVICE_KEY_ENV] != current["env"][owner.VAULT_DEVICE_KEY_ENV]
    # A new teammate has no AWS credentials, so their server list starts empty.
    assert not {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} & set(member["env"])

    status = await qa_sandbox.command("status")
    assert status.returncode == 0, status.stderr
    assert f"member:     {member_home} ({owner.MEMBER_EMAIL}; run --as member)" in status.stdout
    assert f"accept-invite {owner.MEMBER_EMAIL}" in status.stdout

    # Nobody invited the member yet, and only the people the sandbox has can act.
    early = await qa_sandbox.command("accept-invite", owner.MEMBER_EMAIL)
    assert early.returncode == 1 and f"no pending invitation for {owner.MEMBER_EMAIL}" in early.stderr, early.stderr
    nobody = await qa_sandbox.command("run", "--as", "nobody", "--", "vault", "status")
    assert nobody.returncode == 1 and "no person called 'nobody'" in nobody.stderr, nobody.stderr
    assert read_session(member_home) is None

    # The owner invites the member (the call the Teams screen makes); they accept.
    trusted = ssl.create_default_context(cafile=current["env"]["SSL_CERT_FILE"])
    async with httpx.AsyncClient(verify=trusted, timeout=30) as http:
        invited = await http.post(
            f"{current['urls']['servonaut_api']}/api/v1/teams/{TEAM_SLUG}/members",
            json={"email": owner.MEMBER_EMAIL, "role": "member"},
            headers={"Authorization": f"Bearer {read_session(owner_home)['access_token']}"},
        )
    assert invited.status_code == 201, invited.text
    accepted = await qa_sandbox.command("accept-invite", owner.MEMBER_EMAIL)
    assert accepted.returncode == 0, accepted.stderr
    assert f"now a member of {TEAM_SLUG} with the role member" in accepted.stdout

    # The member signs in as themselves, in their own home.
    login = await qa_sandbox.command("run", "--as", "member", "--", "login", "--no-browser")
    assert login.returncode == 0 and "Signed in successfully (plan: Teams)" in login.stdout, login.stdout + login.stderr
    assert read_session(member_home)["user_id"] == MEMBER_USER_ID
    assert read_session(owner_home)["user_id"] != MEMBER_USER_ID

    # The owner: Vault identity, team vault, SSH CA on server-1.
    code, text = await asyncio.to_thread(_on_terminal, qa_sandbox, ("run", "--", "vault", "setup"), _recovery_groups)
    assert code == 0, text
    created = await qa_sandbox.command("run", "--", "vault", "create", "--team", TEAM_SLUG, "--json")
    assert created.returncode == 0, created.stdout + created.stderr
    vault_id = json.loads(created.stdout)["vault_id"]
    enabled = await qa_sandbox.command("run", "--", "ca", "enable", "--team", TEAM_SLUG, "--yes")
    assert enabled.returncode == 0, enabled.stdout + enabled.stderr
    code, text = await asyncio.to_thread(
        _on_terminal, qa_sandbox, ("run", "--", "ca", "enroll", HOST_NAME, "--team", TEAM_SLUG), _host_confirmation,
    )
    assert code == 0 and "is enrolled: it accepts" in text, text

    # The member's Vault identity; the owner's client grants them the team vault.
    code, text = await asyncio.to_thread(
        _on_terminal, qa_sandbox, ("run", "--as", "member", "--", "vault", "setup"), _recovery_groups,
    )
    assert code == 0, text
    granted = await qa_sandbox.command("run", "--", "vault", "grants", "process", "--yes", "--json")
    assert granted.returncode == 0, granted.stdout + granted.stderr
    assert [g["recipient_user_id"] for r in json.loads(granted.stdout) for g in r["accepted"]] == [MEMBER_USER_ID]
    listed = await qa_sandbox.command("run", "--as", "member", "--", "vault", "list", "--json")
    assert listed.returncode == 0, listed.stdout + listed.stderr
    [team_vault] = [row for row in json.loads(listed.stdout) if row["vault_id"] == vault_id]
    assert team_vault["my_role"] == "member" and team_vault["my_grant"] is not None

    # The member logs in to the shared server with a certificate for their own device.
    reached = await qa_sandbox.command("run", "--as", "member", "--", "ssh", "-v", HOST_NAME, "--", "hostname")
    assert reached.returncode == 0, reached.stdout + reached.stderr
    assert reached.stdout.splitlines()[-1] == HOST_NAME
    assert "SSH resolution tier: ca" in reached.stderr
    sessions = [json.loads(line) for line in Path(current["logs"]["ssh_sessions"]).read_text().splitlines()]
    certificate_logins = [entry for entry in sessions if entry.get("host") == HOST_NAME
                          and entry.get("event") == "auth"
                          and str(entry.get("key", "")).startswith("certificate serial")]
    assert certificate_logins, sessions
    last = certificate_logins[-1]
    assert (last["user"], last["accepted"], last["reason"]) == (LOGIN, True, "trusted CA"), last

    await qa_sandbox.down()
    qa_sandbox.assert_gone(before)


def _write_stale_sandbox(qa_sandbox: QaSandbox, root: Path, pid: int) -> None:
    """A pointer and root left by an owner that died, naming a pid now used by *pid*."""
    record = {
        "schema": state.SCHEMA, "root": str(root), "state": str(root / state.STATE_FILE),
        "repo_root": str(REPO_ROOT), "owner_pid": pid,
        "owner_identity": state.process_identity(pid), "started_at": "2026-01-01T00:00:00+00:00",
    }
    root.mkdir(parents=True)
    state.write_json(root / state.MARKER, {**record, "phase": state.RUNNING})
    state.write_json(root / state.STATE_FILE, {**record, "keep": False})
    state.write_json(qa_sandbox.pointer, record)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_a_stale_pointer_never_gets_its_pid_signalled(qa_sandbox, journey):
    # A live process that is not a sandbox owner, under the number a dead owner had.
    stranger = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.read()"],
        env=qa_sandbox.env, stdin=subprocess.PIPE,
    )
    try:
        stale = journey.directory / "stale-root"
        _write_stale_sandbox(qa_sandbox, stale, stranger.pid)

        status = await qa_sandbox.command("status")
        assert status.returncode == 1 and "no longer running" in status.stderr
        refused = await qa_sandbox.command("desktop")
        assert refused.returncode == 1 and "no longer running" in refused.stderr
        cleaned = await qa_sandbox.command("down")
        assert cleaned.returncode == 0, cleaned.stderr
        assert "had already stopped" in cleaned.stdout
        assert not stale.exists() and not qa_sandbox.pointer.exists()
        assert stranger.poll() is None

        # A directory without the marker is left alone, with advice.
        leftover = journey.directory / "leftover"
        (leftover / "user").mkdir(parents=True)
        blocked = await qa_sandbox.command("up", "--root", str(leftover))
        assert blocked.returncode == 2 and "no sandbox marker" in blocked.stderr
        assert f"rm -r {leftover}" in blocked.stderr and (leftover / "user").is_dir()

        # A new sandbox replaces a stale pointer and removes the root it named.
        _write_stale_sandbox(qa_sandbox, stale, stranger.pid)
        await qa_sandbox.up()
        assert not stale.exists()
        assert f"removed {stale}" in qa_sandbox.stderr.read_text(encoding="utf-8")
        await qa_sandbox.down()
        assert stranger.poll() is None
    finally:
        stranger.kill()
        stranger.wait()


async def _until(predicate, desc: str, timeout: float = READY_TIMEOUT) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        assert loop.time() < deadline, f"timed out waiting for {desc}"
        await asyncio.sleep(0.05)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
@pytest.mark.parametrize("ending", ["down", "terminate"])
async def test_qa_vault_agent_outside_the_root_is_stopped(journey, qa_sandbox, ending):
    """The owner's ledger covers short sockets even when /proc environ is hidden."""
    from e2e.harness.agent_cleanup import _stop_record, process_identity, record_agent
    from e2e.harness.bootstrap import load_guard
    from e2e.harness.sshd import find_openssh

    current = await qa_sandbox.up()
    executable = find_openssh()["ssh-agent"]
    socket = str(journey.ctx.root / "orphan-agent.sock")
    command = [executable, "-a", socket, "-s"]
    guard = load_guard()
    # Start exactly one real daemon with a short socket outside the QA root,
    # as happens for a long home. The test records this exact launch only.
    guard.allow_ssh_agent_tool(executable, command)
    try:
        launched = subprocess.run(command, env=current["env"], capture_output=True, text=True, check=True, timeout=10)
    finally:
        guard.allow_ssh_agent_tool(executable, [])
    pid = int(re.search(r"SSH_AGENT_PID=(\d+);", launched.stdout)[1])
    record = {"pid": pid, "executable": executable, "socket": socket,
              "started": process_identity(pid, executable, socket)}
    try:
        record_agent(qa_sandbox.root, qa_sandbox.root / "orphaned-client", pid, executable, socket)
        if ending == "down":
            await qa_sandbox.down()
        else:
            qa_sandbox.owner.terminate()
            assert await asyncio.to_thread(qa_sandbox.owner.wait, COMMAND_TIMEOUT) == 0
        assert process_identity(pid, executable, socket) is None
        assert not qa_sandbox.root.exists()
        assert not qa_sandbox.pointer.exists()
        log = qa_sandbox.stderr.read_text(encoding="utf-8")
        assert "could not" not in log and "Traceback" not in log, log
    finally:
        _stop_record(record)


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
@pytest.mark.parametrize("keep", [False, True], ids=["removed", "kept"])
async def test_a_stop_during_start_up_cleans_up(qa_sandbox, keep):
    owner = qa_sandbox.start(*(["--keep"] if keep else []))
    # The pointer is written as soon as the sandbox is claimed, well before it is ready.
    await _until(qa_sandbox.pointer.exists, "the pointer")
    owner.terminate()
    assert await asyncio.to_thread(owner.wait, COMMAND_TIMEOUT) == 0
    log = qa_sandbox.stderr.read_text(encoding="utf-8")
    assert "Traceback" not in log and "could not" not in log, log
    assert not qa_sandbox.pointer.exists()
    assert not qa_sandbox.root.exists()
    assert state.sandbox_pids(qa_sandbox.root) == []
    kept = list(qa_sandbox.root.parent.glob(f"{qa_sandbox.root.name}.kept-*"))
    assert len(kept) == int(keep)
    # A kept root is set aside: the next sandbox here starts fresh and leaves it alone.
    if keep:
        await qa_sandbox.up()
        await qa_sandbox.down()
        assert kept[0].is_dir()


# Stands in for the TUI host inside an MCP server: it outlives `down`, with
# the sandbox's environment and guard but without the owner watchdog.
_HOST_STAND_IN = """
import os, sys
from pathlib import Path
from e2e.harness import child_guard
from e2e.sandbox import state

current = state.load_live_state()
os.environ.clear()
os.environ.update(current["env"])
child_guard.arm(watch_owner=False)
owner = {"owner_pid": current["owner_pid"], "started_at": current["started_at"]}
state.watch_owner(
    Path(current["root"]),
    lambda: (child_guard.guard_module().restrict_writes([sys.argv[1]]),
             print("confined", flush=True)),
    owner=owner, interval=float(sys.argv[2]),
)
print("armed", flush=True)
for line in sys.stdin:
    target = Path(line.strip())
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("written")
        print("wrote", flush=True)
    except PermissionError:
        print("refused", flush=True)
"""


class HostStandIn:
    """The stand-in above, as a child of the test."""

    def __init__(self, qa_sandbox: QaSandbox, captures: Path, interval: float) -> None:
        self.process = subprocess.Popen(
            [sys.executable, "-c", _HOST_STAND_IN, str(captures), str(interval)],
            cwd=REPO_ROOT, env=qa_sandbox.env, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        )

    async def line(self, timeout: float = 30) -> str:
        assert self.process.stdout is not None
        return (await asyncio.wait_for(asyncio.to_thread(self.process.stdout.readline), timeout)).strip()

    async def write(self, path: Path) -> str:
        assert self.process.stdin is not None
        self.process.stdin.write(f"{path}\n")
        self.process.stdin.flush()
        return await self.line()

    def close(self) -> None:
        self.process.kill()
        self.process.wait()


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_a_host_that_outlives_the_sandbox_cannot_bring_it_back(qa_sandbox, journey):
    current = await qa_sandbox.up()
    home = Path(current["sandbox"]["home"])
    captures = journey.directory / "captures"
    host = HostStandIn(qa_sandbox, captures, interval=0.5)
    try:
        assert await host.line() == "armed"
        assert await host.write(home / "early.txt") == "wrote"
        await qa_sandbox.down()
        assert await host.line() == "confined"
        assert await host.write(home / "late.txt") == "refused"
        assert not qa_sandbox.root.exists()
        assert await host.write(captures / "snapshot.svg") == "wrote"
    finally:
        host.close()


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_a_host_notices_a_restart_at_the_same_root(qa_sandbox, journey):
    await qa_sandbox.up()
    # A long watch interval: the restart completes between two looks, so the
    # lock is held again when the host next checks, by a new owner.
    host = HostStandIn(qa_sandbox, journey.directory / "captures", interval=8.0)
    try:
        assert await host.line() == "armed"
        await qa_sandbox.down()
        restarted = await qa_sandbox.up()
        assert await host.line(timeout=20) == "confined"
        fresh_home = Path(restarted["sandbox"]["home"])
        assert await host.write(fresh_home / "late.txt") == "refused"
        assert not (fresh_home / "late.txt").exists()
        await qa_sandbox.down()
    finally:
        host.close()


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_a_pointer_from_another_version_is_left_alone(qa_sandbox, journey):
    root = journey.directory / "other-version"
    root.mkdir()
    record = {"schema": 99, "root": str(root), "owner_pid": os.getpid(), "repo_root": "elsewhere"}
    state.write_json(qa_sandbox.pointer, record)
    for args, code in ((("status",), 1), (("down",), 1), (("up", "--root", str(root)), 2)):
        answer = await qa_sandbox.command(*args)
        assert answer.returncode == code, (args, answer.stdout, answer.stderr)
        assert "another version of this tool" in answer.stderr, (args, answer.stderr)
    assert state.read_json(qa_sandbox.pointer) == record and root.is_dir()


# What the textual-pilot-mcp specs run first (import_path.require_clean), in a
# process whose import path holds a directory inside src/servonaut.
_PATH_CHECK = """
import sys
from e2e.sandbox import import_path

if sys.argv[1] == "late":
    import secrets  # before the check: Servonaut's own secrets.py stands in
try:
    import_path.require_clean()
except ImportError as exc:
    print("refused:", exc)
    raise SystemExit(0)
import secrets
print("secrets:", secrets.__file__)
"""


@pytest.mark.parametrize("when", ["early", "late"])
def test_a_directory_inside_the_package_stays_off_the_import_path(journey, when):
    env = journey.child_env(journey.new_sandbox("path-check"))
    # An empty entry is the working directory, as for a shell whose
    # PYTHONPATH starts with ":".
    env["PYTHONPATH"] = os.pathsep.join([env["PYTHONPATH"], str(REPO_ROOT), ""])
    result = subprocess.run(
        [sys.executable, "-c", _PATH_CHECK, when],
        cwd=REPO_ROOT / "src" / "servonaut" / "config", env=env,
        capture_output=True, text=True, timeout=COMMAND_TIMEOUT,
    )
    assert result.returncode == 0, result.stderr
    if when == "early":
        assert result.stdout.startswith("secrets:") and "servonaut" not in result.stdout
    else:
        assert result.stdout.startswith("refused:") and "from the checkout root" in result.stdout


def test_only_the_package_itself_counts_as_inside_it(journey, monkeypatch):
    from e2e.sandbox import import_path

    def checkout(root: Path) -> Path:
        (root / "src" / "servonaut" / "config").mkdir(parents=True)
        (root / "src" / "servonaut" / "__init__.py").write_text("")
        return root

    # One checkout in an ordinary folder, one that lives at .../src/servonaut.
    plain = checkout(journey.directory / "work" / "servonaut-checkout")
    nested = checkout(journey.directory / "home" / "src" / "servonaut")
    for root in (plain, nested):
        assert not import_path.inside_package(str(root))
        assert not import_path.inside_package(str(root / "src"))
        assert import_path.inside_package(str(root / "src" / "servonaut"))
        assert import_path.inside_package(str(root / "src" / "servonaut" / "config"))
    kept = [str(nested), str(nested / "src"), str(plain / "src")]
    dropped = [str(nested / "src" / "servonaut" / "config"), str(plain / "src" / "servonaut")]
    monkeypatch.setattr(sys, "path", [*kept, *dropped])
    assert import_path.drop_package_dirs() == dropped
    assert sys.path == kept


# A sandbox process without /proc (as on macOS): its PATH holds only fake
# tools and its guard refuses other programs, yet `ps` must still answer.
_WITHOUT_PROC = """
import json, os, sys
from e2e.sandbox import state

state.can_list_processes = lambda: False
target = int(sys.argv[1])
identity = state.process_identity(target)
print(json.dumps({
    "identity": identity,
    "alive": state.process_alive(target, identity),
    "command": state.process_command(target),
}))
"""


def _without_proc(journey, pid: int, **env: str) -> dict:
    child_env = journey.child_env(journey.new_sandbox("no-proc"))
    child_env["PYTHONPATH"] = os.pathsep.join([child_env["PYTHONPATH"], str(REPO_ROOT)])
    result = subprocess.run(
        [sys.executable, "-c", _WITHOUT_PROC, str(pid)], cwd=REPO_ROOT,
        env={**child_env, **env}, capture_output=True, text=True, timeout=COMMAND_TIMEOUT,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_process_identity_without_proc_works_inside_a_sandbox(journey):
    if shutil.which("ps", path="/bin:/usr/bin") is None:
        pytest.skip("needs the system ps")
    subject = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE,
        env=journey.child_env(journey.new_sandbox("subject")),
    )
    try:
        # Asked from two time zones, the same process has the same identity:
        # its start time. (The state beside it is read live, running or
        # sleeping, and only ever used to tell a zombie apart.)
        east = _without_proc(journey, subject.pid, TZ="Pacific/Auckland")
        west = _without_proc(journey, subject.pid, TZ="America/New_York")
        assert east["identity"] and west["identity"]
        assert east["identity"][1] == west["identity"][1]
        assert east["identity"][0] not in ("Z", "X")
        assert east["alive"] and west["alive"]
        assert "sys.stdin.read()" in east["command"]
    finally:
        subject.kill()
        subject.wait()
    # Once it is gone, it is gone.
    assert _without_proc(journey, subject.pid)["identity"] is None


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_up_waits_for_a_down_that_holds_the_pointer(qa_sandbox):
    def said(text: str) -> bool:
        return text in qa_sandbox.stderr.read_text(encoding="utf-8")

    # The pointer lock, as a `down` holds it while it stops survivors.
    with state.pointer_lock(qa_sandbox.pointer):
        # A stop while waiting ends the wait at once.
        waiting = qa_sandbox.start()
        await _until(lambda: said("waiting for another QA sandbox command"), "the wait")
        waiting.terminate()
        assert await asyncio.to_thread(waiting.wait, COMMAND_TIMEOUT) == 2
        assert said("stopped while waiting")
        assert not qa_sandbox.root.exists() and not qa_sandbox.pointer.exists()

        owner = qa_sandbox.start()
        await _until(lambda: said("waiting for another QA sandbox command"), "the wait")
    assert owner.stdout is not None
    line = await asyncio.wait_for(asyncio.to_thread(owner.stdout.readline), READY_TIMEOUT)
    assert line.startswith("SANDBOX READY"), qa_sandbox.stderr.read_text(encoding="utf-8")
    await qa_sandbox.down()


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
async def test_unusable_roots_are_refused_with_the_reason(qa_sandbox, journey):
    # A regular file where the root should be: its marker cannot even be opened.
    not_a_directory = journey.directory / "not-a-directory"
    not_a_directory.write_text("")
    refused = await qa_sandbox.command("up", "--root", str(not_a_directory))
    assert refused.returncode == 2 and "Not a directory" in refused.stderr, refused.stderr
    assert "flock" not in refused.stderr

    record = {"schema": state.SCHEMA, "root": str(not_a_directory), "owner_pid": os.getpid()}
    state.write_json(qa_sandbox.pointer, record)
    status = await qa_sandbox.command("status")
    assert status.returncode == 1 and "Cannot tell whether" in status.stderr, status.stderr
    assert "Not a directory" in status.stderr
    qa_sandbox.pointer.unlink()

    # Inside the checkout only the ignored top-level .qa-sandbox* names are allowed.
    for inside in (REPO_ROOT / "qa-root", REPO_ROOT / "e2e" / ".qa-sandbox"):
        refused = await qa_sandbox.command("up", "--root", str(inside))
        assert refused.returncode == 2 and "is inside the checkout" in refused.stderr
        assert not inside.exists()


def test_a_long_root_gives_the_children_a_short_temp_dir(journey, monkeypatch):
    """A Vault key's private SSH agent needs room for its socket under TMPDIR.

    Under a deep checkout the sandbox's own temp directory leaves too little
    room, and the agent's fallback (/tmp) is outside the guard's write roots,
    so such a sandbox gives its children a short private temp directory.
    """
    from e2e.sandbox import owner

    short_base = journey.directory / "s"
    short_base.mkdir()
    monkeypatch.setattr(owner, "_SHORT_TMP_BASE", str(short_base))
    monkeypatch.delenv("SERVONAUT_E2E_WRITE_ROOTS", raising=False)
    deep = journey.directory / ("d" * 60) / "user"
    shallow = journey.directory / "u"

    assert owner.needs_short_temp_dir(Sandbox(deep).tmp)
    # Only a temp directory that is too long gets a short stand-in.
    assert (owner.make_short_temp_dir(shallow) is None) == (not owner.needs_short_temp_dir(Sandbox(shallow).tmp))

    made = owner.make_short_temp_dir(deep)
    assert made is not None and made.parent == short_base.resolve()
    assert made.is_dir() and (made.stat().st_mode & 0o777) == 0o700
    # The real base, /tmp, leaves room for the socket.
    assert not owner.needs_short_temp_dir(Path("/tmp/servonaut-qa-abcdefgh"))


def test_a_confined_sandbox_never_reaches_outside_its_write_roots(journey, monkeypatch):
    """A sandbox started inside a guarded journey keeps to that journey's roots."""
    from e2e.sandbox import owner

    deep = journey.directory / ("d" * 60) / "user"
    monkeypatch.setenv("SERVONAUT_E2E_WRITE_ROOTS", str(journey.directory / ("r" * 60)))
    assert owner.make_short_temp_dir(deep) is None

    short_root = journey.directory / "s2"
    short_root.mkdir()
    monkeypatch.setattr(owner, "_SHORT_TMP_BASE", "/nonexistent-base")
    monkeypatch.setenv("SERVONAUT_E2E_WRITE_ROOTS", os.pathsep.join([str(journey.directory / ("r" * 60)), str(short_root)]))
    made = owner.make_short_temp_dir(deep)
    if owner.needs_short_temp_dir(short_root / "servonaut-qa-xxxxxxxx"):
        assert made is None  # even the shortest root is too long here
    else:
        assert made is not None and made.parent == short_root.resolve()


@pytest.mark.asyncio
@pytest.mark.timeout(JOURNEY_TIMEOUT)
@pytest.mark.parametrize("flag", [("--newer-format",), ()], ids=["with the flag", "without"])
async def test_the_newer_format_flag_reaches_the_sandbox_commands(qa_sandbox, flag):
    if SWITCHED_ON and not flag:
        pytest.skip("holds with format 2 off only: a switched-on run always passes the flag")
    record = await qa_sandbox.up(*flag)

    status = await qa_sandbox.command("status")
    upgrade = await qa_sandbox.command("run", "--", "vault", "upgrade", "--help")

    assert record.get("newer_format") is (True if flag else None)
    assert ("newer vault format switched on" in status.stdout) is bool(flag), status.stdout
    # The command exists only with the newer format on.
    assert (upgrade.returncode == 0) is bool(flag), upgrade.stderr

    # The TUI host builds the app in a process of its own, the desktop child in another.
    host = await asyncio.to_thread(
        subprocess.run, [sys.executable, "-c", _HOST_SWITCH], cwd=REPO_ROOT, env=qa_sandbox.env,
        capture_output=True, text=True, timeout=COMMAND_TIMEOUT,
    )
    assert host.stdout.strip().splitlines()[-1:] == [f"switched on: {bool(flag)}"], host.stderr
    opened = await qa_sandbox.command("desktop", "--json")
    assert opened.returncode == 0, opened.stderr
    pid = json.loads(opened.stdout)["pid"]
    (command,) = [r["cmdline"] for r in armed_records(Path(record["logs"]["armed"])) if r["pid"] == pid]
    assert any(word.endswith("format2_desktop_child.py") for word in command) is bool(flag), command
    await qa_sandbox.down()


# Builds the app as the MCP server's host would; only the server's own AppSpec is stood in for.
_HOST_SWITCH = """
import sys, types
sys.modules["textual_pilot_mcp"] = types.SimpleNamespace(AppSpec=types.SimpleNamespace)
from e2e.sandbox import tpmcp_host

tpmcp_host.make_spec((100, 30)).factory()
from servonaut.services.format2_switch import release_switch

print(f"switched on: {release_switch().ready}")
"""
