"""Journeys: run commands on a server from the Console's Run tab.

``web-1`` is a custom server on the loopback SSH target, reached with the real
OpenSSH client. ``c`` on a fleet row opens the Console on its Run tab. Every
command is its own SSH run that starts in the working folder and prints its
exit code and duration; ``cd`` is checked on the server and moves the folder;
programs that need a terminal are not run; ``ctrl+t`` runs a command that
never ends in a tab of its own.
"""

from __future__ import annotations

import json
import re

import pytest

from e2e.harness import console_screen as cs
from e2e.harness import remote_fleet

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

WEB_1 = remote_fleet.fleet.WEB_1
SITE = "/var/www/site"
TICKER_NAME = "ticker-4f2a.log"
TICKER = f"/var/log/app/{TICKER_NAME}"
EXIT_OK = re.compile(r"^✓ exit 0 · \d+\.\d s$")


def _seed(seed, sshd, **config):
    remote = sshd.target.remote
    remote.write(f"{SITE}/index.html", "<h1>site</h1>\n")
    remote.write(TICKER, "tick one\ntick two\n")
    remote_fleet.seed_web_1(sshd, seed, seed.home, **config)
    seed.cache([], fresh=True)


def _history(seed) -> dict:
    """The command history file, or {} while it does not exist or is mid-write."""
    try:
        return json.loads((seed.data_dir / "command_history.json").read_text())
    except (FileNotFoundError, ValueError):
        return {}


def _picker_entries(t) -> list[str]:
    options = t.on_screen("#picker_list")
    return [str(options.get_option_at_index(i).prompt) for i in range(options.option_count)]


def _output_after(t, echoed: str) -> list[str]:
    """The Run tab's lines after the echoed command line *echoed*, up to its exit line."""
    lines = cs.pane(t).lines
    start = max(i for i, line in enumerate(lines) if line == echoed)
    result = []
    for line in lines[start + 1:]:
        if line.startswith(cs.EXIT_MARKS):
            break
        if line.startswith("Warning: Permanently added"):
            continue  # ssh's first-connection notice, shown once
        result.append(line)
    return result


async def test_run_commands_and_see_their_exit(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)
        assert cs.active_tab_id(t) == cs.RUN_TAB_ID
        assert cs.tab_labels(t) == ["Run"]
        assert cs.prompt(t) == f"{WEB_1.name}:~ $"

        line = await cs.run_and_wait(t, "pwd")
        assert EXIT_OK.match(line), line
        assert _output_after(t, f"{WEB_1.name}:~ $ pwd") == [f"/home/{WEB_1.username}"]

        line = await cs.run_and_wait(t, "echo hello from the server")
        assert EXIT_OK.match(line), line
        assert _output_after(t, f"{WEB_1.name}:~ $ echo hello from the server") == [
            "hello from the server"
        ]

        # A failing command keeps its own error output and shows its exit code.
        line = await cs.run_and_wait(t, "ls /no-such-folder", text="exit 2")
        assert line.startswith("✗ exit 2 · ")
        assert any("no-such-folder" in ln for ln in _output_after(t, f"{WEB_1.name}:~ $ ls /no-such-folder"))

        # A command that does not exist exits 127.
        line = await cs.run_and_wait(t, "not-a-real-command", text="exit 127")
        assert line.startswith("✗ exit 127 · ")

        # Esc moves focus from the input to the output; it does not leave.
        await t.press("escape")
        await t.wait_until(lambda: cs.pane(t).output.has_focus, desc="output focus")
        assert t.screen_name() == "ConsoleScreen"

    # Each command was its own SSH run of an interactive shell.
    assert cs.commands_containing(sshd, WEB_1.username, "bash -ic", "pwd")


async def test_cd_sets_the_working_folder_for_later_commands(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)
        unchanged = f"{WEB_1.name}:~ $"
        assert cs.prompt(t) == unchanged

        # A folder that does not exist: an error, and the folder is unchanged.
        await t.type("cd /does-not-exist")
        await t.press("enter")
        await t.wait_until(
            lambda: not cs.console(t)._run_busy
            and any("does-not-exist" in ln and "$" not in ln for ln in cs.pane(t).lines),
            desc="the failed cd reported",
        )
        assert "working folder is now" not in cs.text_of(t)
        assert cs.prompt(t) == unchanged

        # A folder that exists: the message, the prompt, then commands run there.
        await t.type(f"cd {SITE}")
        await t.press("enter")
        await t.wait_until(
            lambda: f"working folder is now {SITE}" in cs.text_of(t), desc="the cd confirmed"
        )
        await t.wait_until(lambda: not cs.console(t)._run_busy, desc="Run idle")
        assert cs.prompt(t) == f"{WEB_1.name}:{SITE} $"

        assert EXIT_OK.match(await cs.run_and_wait(t, "pwd"))
        assert _output_after(t, f"{WEB_1.name}:{SITE} $ pwd") == [SITE]
        assert EXIT_OK.match(await cs.run_and_wait(t, "ls"))
        assert _output_after(t, f"{WEB_1.name}:{SITE} $ ls") == ["index.html"]

        # A relative cd is taken from the working folder.
        await t.type("cd ..")
        await t.press("enter")
        await t.wait_until(
            lambda: "working folder is now /var/www" in cs.text_of(t), desc="cd .. confirmed"
        )
        await t.wait_until(lambda: not cs.console(t)._run_busy, desc="Run idle")
        assert cs.prompt(t) == f"{WEB_1.name}:/var/www $"

    # Every run was prefixed with a cd into the folder it was started in.
    assert cs.commands_containing(sshd, WEB_1.username, "bash -ic", "cd --", SITE, "pwd")


async def test_history_saved_commands_and_the_picker(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)
        await cs.run_and_wait(t, "echo recall-me")
        history = await t.wait_until(
            lambda: _history(seed).get("history"), desc="command history written"
        )
        assert history["_global"] == ["echo recall-me"]

        # Up / Down walk the history in the input.
        field = t.on_screen("#console_input")
        await t.press("up")
        await t.wait_until(lambda: field.value == "echo recall-me", desc="previous command")
        await t.press("down")
        await t.wait_until(lambda: field.value == "", desc="back to an empty input")

        # ctrl+r: pick the command from recent history and run it again.
        await t.press("ctrl+r")
        await t.wait_for_screen("CommandPickerModal")
        await t.wait_until(
            lambda: any("echo recall-me" in e for e in _picker_entries(t)),
            desc="the command listed under recent commands",
        )
        await t.press("enter")
        await t.wait_for_screen("ConsoleScreen")
        await t.wait_until(lambda: field.value == "echo recall-me", desc="picked command typed")
        before = len(cs.exit_lines(t))
        await t.press("enter")
        await cs.wait_exit(t, before, text="exit 0")
        assert cs.pane(t).lines.count("recall-me") == 2

        # ctrl+s: save the typed command under a name.
        await t.wait_until(lambda: t.focused_id() == "console_input", desc="input focus")
        await t.type("df -h")
        await t.press("ctrl+s")
        await t.wait_for_screen("SaveCommandModal")
        await t.type("disk usage")
        await t.press("enter")
        await t.wait_for_toast("Saved: disk usage")
        saved = await t.wait_until(
            lambda: _history(seed).get("saved_commands"), desc="saved command written"
        )
        assert saved == [{"name": "disk usage", "command": "df -h"}]
        await t.wait_for_screen("ConsoleScreen")


async def test_programs_that_need_a_terminal_are_not_run(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)
        assert not t.on_screen("#console_ssh_connect").display
        runs = len(sshd.target.commands(user=WEB_1.username))

        await t.type("vim x")
        await t.press("enter")
        await t.wait_until(
            lambda: "vim needs a real terminal and is not run here" in cs.text_of(t),
            desc="the refusal",
        )
        assert "Use SSH connect to open an SSH session." in cs.text_of(t)
        # SSH connect is offered as a button, and nothing ran on the server.
        await t.wait_until(lambda: t.on_screen("#console_ssh_connect").display, desc="SSH connect")
        await t.wait_for_text("SSH connect")
        assert not cs.exit_lines(t)
        assert len(sshd.target.commands(user=WEB_1.username)) == runs

        # Other programs of that kind are refused the same way, even under sudo.
        # (The refusal leaves focus on the output, so that s can connect.)
        await t.click("#console_input")
        await t.wait_until(lambda: t.focused_id() == "console_input", desc="input focus")
        await t.type("sudo -u deploy htop")
        await t.press("enter")
        await t.wait_until(lambda: "htop needs a real terminal" in cs.text_of(t), desc="htop")
        assert len(sshd.target.commands(user=WEB_1.username)) == runs
        assert not any("vim" in c or "htop" in c for c in sshd.target.commands(user=WEB_1.username))


async def test_a_command_that_never_ends_runs_in_its_own_tab(tui, seed, journey, sshd):
    _seed(seed, sshd)
    remote = sshd.target.remote

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)

        # ctrl+t: the typed command goes to a tab of its own; Run stays usable.
        await t.type(f"tail -f {TICKER}")
        await t.press("ctrl+t")
        tab_id = (await t.wait_until(lambda: cs.stream_tab_ids(t), desc="a new tab"))[0]
        assert cs.active_tab_id(t) == tab_id
        assert len(cs.tab_labels(t)) == 2 and cs.tab_labels(t)[0] == "Run"
        await cs.wait_lines(t, tab_id, "tick one", "tick two")
        await cs.wait_tail(t, TICKER_NAME)
        assert cs.pane(t, tab_id).lines[0] == f"{WEB_1.name}:~ $ tail -f {TICKER}"

        remote.append(TICKER, "tick three\n")
        await cs.wait_lines(t, tab_id, "tick three")

        # Back on Run, a command runs while the other tab keeps streaming.
        await cs.show_tab(t, cs.RUN_TAB_ID)
        await t.wait_until(lambda: t.focused_id() == "console_input", desc="input focus")
        assert EXIT_OK.match(await cs.run_and_wait(t, "echo still usable"))
        assert cs.server_tails(TICKER_NAME)

        # Ctrl+C in the tab stops its command; the process ends on the server.
        await cs.show_tab(t, tab_id)
        await t.press("ctrl+c")
        await t.wait_until(
            lambda: any(ln.startswith("■ stopped") for ln in cs.pane(t, tab_id).lines),
            desc="the stopped line",
        )
        await cs.wait_no_tail(t, TICKER_NAME)
        assert not cs.pane(t, tab_id).running

        # The tab stays for reading; Ctrl+W closes it.
        await t.press("ctrl+w")
        await t.wait_until(lambda: not cs.stream_tab_ids(t), desc="the tab closed")
        assert cs.active_tab_id(t) == cs.RUN_TAB_ID


async def test_ctrl_c_stops_a_running_command_on_the_run_tab(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)
        before = await cs.run(t, f"tail -f {TICKER}")
        await cs.wait_tail(t, TICKER_NAME)
        await t.wait_until(lambda: "tick two" in cs.text_of(t), desc="the file's lines")

        # One command at a time on Run: another Enter says so and runs nothing.
        await t.type("pwd")
        await t.press("enter")
        await t.wait_for_toast("A command is still running")
        assert len(cs.exit_lines(t)) == before
        await t.press("ctrl+u")

        await t.press("ctrl+c")
        line = await cs.wait_exit(t, before, text="stopped")
        assert line.startswith("■ stopped · ")
        await cs.wait_no_tail(t, TICKER_NAME)
        # Run is free again.
        await t.wait_until(lambda: not cs.console(t)._run_busy, desc="Run idle")
        assert EXIT_OK.match(await cs.run_and_wait(t, "echo again"))


async def test_commands_run_as_the_servers_login(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)
        await cs.run_and_wait(t, "whoami")

    runs = [e for e in sshd.target.sessions("exec") if "whoami" in (e.get("command") or "")]
    assert runs and runs[-1]["user"] == WEB_1.username
