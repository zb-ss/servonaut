"""Journeys: follow server logs in Console tabs.

``l`` on a fleet row opens the Console and its log picker. The picker lists the
logs probed over real SSH and the ones a background scan finds; a chosen log
streams live in a tab of its own, named after the file. A tab that is not
showing keeps streaming and counts the new lines; a tab can be paused,
filtered, sent to AI analysis and closed. Closing a tab, leaving the Console
and quitting the app each end the ``tail`` process on the server.
"""

from __future__ import annotations

import re

import pytest

from e2e.harness import console_screen as cs
from e2e.harness import files_screen as fs
from e2e.harness import remote_fleet

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

WEB_1 = remote_fleet.fleet.WEB_1
FRESH = "app[812]: fresh line written during the journey"
SITE = "/var/www/site"

# Unique base names: the process checks look for these on the server.
TICKER_NAME = "ticker-4f2a.log"
TICKER = f"/var/log/app/{TICKER_NAME}"
OTHER = "/var/log/app/other-71c0.log"
CLOSING_NAME = "closing-9c1e.log"
CLOSING = f"/var/log/app/{CLOSING_NAME}"
FILTERED = "/var/log/app/filtered-2d58.log"
CUSTOM_NAME = "custom-3b7d.log"
CUSTOM = f"/srv/app/{CUSTOM_NAME}"
TAIL = re.compile(r"^tail -n \d+ -f (?P<path>\S+)$")


def _seed(seed, sshd, paths=(TICKER, OTHER, CLOSING, FILTERED), **config):
    remote = sshd.target.remote
    remote.write(TICKER, "tick one\ntick two\n")
    remote.write(OTHER, "other one\n")
    remote.write(CLOSING, "closing one\n")
    remote.write(FILTERED, "alpha ok\nbeta error one\ngamma ok\ndelta error two\n")
    remote.write(CUSTOM, "custom one\n")
    config.setdefault("log_viewer_default_paths", list(paths))
    remote_fleet.seed_web_1(sshd, seed, seed.home, **config)
    seed.cache([], fresh=True)


async def _open_picker(t) -> None:
    """From the fleet list: select web-1 and press ``l``."""
    await t.wait_and_select_instance(WEB_1.name)
    await t.press("l")
    await t.wait_for_screen("LogPickerModal")


async def _follow(t, path: str) -> str:
    """With the picker open, follow *path*; returns the new tab's id."""
    name = path.rsplit("/", 1)[1]
    tab_id = await cs.follow_from_picker(t, name, path)
    assert cs.active_tab_id(t) == tab_id
    return tab_id


def _picker_entries(t) -> list[str]:
    options = t.on_screen("#log_picker_list")
    return [
        str(options.get_option_at_index(i).prompt).strip() for i in range(options.option_count)
    ]


async def test_follow_a_log_in_its_own_tab(tui, seed, journey, sshd):
    _seed(seed, sshd)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_picker(t)
        tab_id = await _follow(t, TICKER)

        # The tab is named after the file, after Run, and streams its tail.
        assert cs.tab_labels(t) == ["Run", TICKER_NAME]
        assert cs.pane(t, tab_id).full_path == TICKER
        await cs.wait_lines(t, tab_id, "tick one", "tick two")
        await t.wait_for_text(f"streaming {TICKER}")
        await cs.wait_tail(t, TICKER_NAME)

        remote.append(TICKER, "tick three\n")
        await cs.wait_lines(t, tab_id, "tick three")

        # On Run, the log tab keeps streaming and counts what it has not shown.
        await cs.show_tab(t, cs.RUN_TAB_ID)
        remote.append(TICKER, "tick four\ntick five\ntick six\n")
        await cs.wait_lines(t, tab_id, "tick six")
        await t.wait_until(
            lambda: re.search(r"\+3$", cs.tab_label(t, tab_id)), desc="a +3 badge on the log tab"
        )
        assert cs.tab_label(t, tab_id) == f"{TICKER_NAME} +3"
        # Showing the tab clears the badge.
        await cs.show_tab(t, tab_id)
        await t.wait_until(lambda: cs.tab_label(t, tab_id) == TICKER_NAME, desc="badge cleared")

        # p pauses (the tab shows a pause mark); lines wait; p again shows them.
        await t.wait_until(lambda: cs.pane(t, tab_id).output.has_focus, desc="output focus")
        await t.press("p")
        await t.wait_until(lambda: cs.pane(t, tab_id).paused, desc="paused")
        await t.wait_until(lambda: "⏸" in cs.tab_label(t, tab_id), desc="pause mark")
        remote.append(TICKER, "held back line\n")
        await cs.wait_queued(t, tab_id)
        assert "held back line" not in cs.text_of(t, tab_id)
        await t.press("p")
        await cs.wait_lines(t, tab_id, "held back line")
        assert "⏸" not in cs.tab_label(t, tab_id)

    commands = sshd.target.commands(user=WEB_1.username)
    assert any(
        (m := TAIL.match(c)) and m["path"] == TICKER for c in commands
    ), commands


async def test_the_picker_lists_probed_and_discovered_logs(tui, seed, journey, sshd):
    # The sandbox's own logs, with the default probe list.
    remote_fleet.seed_web_1(sshd, seed, seed.home)
    seed.cache([], fresh=True)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_picker(t)
        entries = _picker_entries(t)
        assert "/var/log/syslog" in " ".join(entries)
        assert "/var/log/nginx/access.log" in entries
        # Nothing follows until a log is chosen.
        assert cs.tab_labels(t) == ["Run"]
        await t.press("escape")
        await t.wait_for_screen("ConsoleScreen")
        await t.wait_for_toast("^Discovered 1 additional log files$")

        # Reopened from the Console (the output has focus after Esc on the input).
        await t.press("escape")
        await t.wait_until(lambda: cs.pane(t).output.has_focus, desc="output focus")
        await t.press("l")
        await t.wait_for_screen("LogPickerModal")
        assert "/var/log/app/worker.log" in _picker_entries(t)  # found by the background scan
        syslog = await _follow(t, "/var/log/syslog")
        await cs.wait_lines(t, syslog, "CRON[901]")
        remote.append("/var/log/syslog", f"Jan 01 10:05:00 {WEB_1.name} {FRESH}\n")
        await cs.wait_lines(t, syslog, FRESH)

        # A second log gets a second tab; the first keeps streaming.
        await t.press("l")
        await t.wait_for_screen("LogPickerModal")
        worker = await _follow(t, "/var/log/app/worker.log")
        await cs.wait_lines(t, worker, "worker: job 2 done")
        assert FRESH not in cs.text_of(t, worker)
        assert cs.tab_labels(t) == ["Run", "syslog", "worker.log"]
        assert cs.pane(t, syslog).running and cs.pane(t, worker).running

        # Choosing a log that already has a tab shows that tab.
        await t.press("l")
        await t.wait_for_screen("LogPickerModal")
        await t.wait_until(lambda: t.focused_id() == "log_picker_search", desc="picker search focus")
        await t.type("syslog")
        await t.wait_until(
            lambda: [e for e in _picker_entries(t) if e.startswith("/")] == ["/var/log/syslog"],
            desc="picker filtered to syslog",
        )
        await t.press("down", "enter")
        await t.wait_for_screen("ConsoleScreen")
        await t.wait_until(lambda: cs.active_tab_id(t) == syslog, desc="the syslog tab showing")
        assert cs.tab_labels(t) == ["Run", "syslog", "worker.log"]

    commands = sshd.target.commands(user=WEB_1.username)
    assert commands[0].startswith("test -r /var/log/syslog && printf '%s\\n' /var/log/syslog;")
    assert "find /var/log -maxdepth 2 -type f -readable 2>/dev/null | sort -u" in commands
    assert any(
        (m := TAIL.match(c)) and m["path"] == "/var/log/app/worker.log" for c in commands
    ), commands


async def test_a_custom_path_is_added_and_followed(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await _open_picker(t)
        await t.press("escape")
        await t.wait_for_screen("ConsoleScreen")
        await t.press("escape")  # input -> output, so + is not typed into the field
        await t.wait_until(lambda: cs.pane(t).output.has_focus, desc="output focus")

        known = set(cs.stream_tab_ids(t))
        await t.press("plus")
        await t.wait_for_screen("AddPathModal")
        await t.wait_until(lambda: t.focused_id() == "add_path_input", desc="path input focus")
        await t.type(CUSTOM)
        await t.press("enter")
        await t.wait_for_screen("ConsoleScreen")
        tab_id = (await t.wait_until(
            lambda: [i for i in cs.stream_tab_ids(t) if i not in known], desc="the custom log tab"
        ))[0]
        await cs.wait_lines(t, tab_id, "custom one")
        assert cs.tab_labels(t)[-1] == CUSTOM_NAME
        # The path is remembered for this server.
        saved = t.app.log_viewer_service.get_custom_paths(t.screen.server_id)
        assert CUSTOM in saved


async def test_a_server_without_readable_logs_says_so(tui, seed, journey, sshd):
    _seed(seed, sshd, paths=["/var/log/none.log"])

    async with tui() as t:
        await t.wait_and_select_instance(WEB_1.name)
        await t.press("l")
        await t.wait_for_toast("^No readable log files found$", severity="warning")
        # The picker still opens (a path can be added there); nothing is followed.
        await t.wait_for_screen("LogPickerModal")
        assert not any(e == "/var/log/none.log" for e in _picker_entries(t))
        await t.press("escape")
        await t.wait_for_screen("ConsoleScreen")
        assert cs.tab_labels(t) == ["Run"]


async def test_filter_highlights_hides_and_never_stops_the_stream(tui, seed, journey, sshd):
    _seed(seed, sshd)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_picker(t)
        tab_id = await _follow(t, FILTERED)
        await cs.wait_lines(t, tab_id, "delta error two")
        tab = cs.pane(t, tab_id)
        await t.wait_until(lambda: tab.output.has_focus, desc="output focus")

        # / opens the filter; matches are counted and the other lines stay.
        await cs.open_filter(t, "error")
        await t.wait_until(lambda: cs.filter_count(t) == "2 of 4", desc="2 of 4")
        assert "alpha ok" in cs.shown_text(t)

        # n / N jump between the matches.
        await t.press("n")
        await t.wait_until(lambda: tab.current_match_index is not None, desc="first match")
        first = tab.current_match_index
        assert "error" in tab.lines[first]
        await t.press("n")
        await t.wait_until(lambda: tab.current_match_index != first, desc="second match")
        assert "error" in tab.lines[tab.current_match_index]
        await t.press("N")
        await t.wait_until(lambda: tab.current_match_index == first, desc="back to the first")

        # 'only matching lines' hides the rest.
        await t.click(tab.query_one(".console-filter-only"))
        await t.wait_until(lambda: "alpha ok" not in cs.shown_text(t), desc="other lines hidden")
        assert cs.shown_text(t).splitlines()[-2:] == ["beta error one", "delta error two"]

        # The stream goes on: a matching line shows, another is only counted.
        remote.append(FILTERED, "epsilon error three\nzeta fine\n")
        await cs.wait_lines(t, tab_id, "zeta fine")
        await t.wait_until(lambda: cs.filter_count(t) == "3 of 6", desc="3 of 6")
        assert "epsilon error three" in cs.shown_text(t)
        assert "zeta fine" not in cs.shown_text(t)
        assert tab.running

        # Send to AI sends what the tab shows, not what the filter hides.
        await t.click(tab.output)
        await t.wait_until(lambda: tab.output.has_focus, desc="output focus")
        await t.press("a")
        screen = await t.wait_for_screen("AIAnalysisScreen")
        await t.wait_until(lambda: screen.query_one("#ai_text_input").text, desc="the text")
        sent = screen.query_one("#ai_text_input").text.splitlines()
        assert sent == ["beta error one", "delta error two", "epsilon error three"]
        await t.press("escape")
        await t.wait_for_screen("ConsoleScreen")


async def test_closing_a_tab_stops_the_process_on_the_server(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await _open_picker(t)
        tab_id = await _follow(t, CLOSING)
        await cs.wait_lines(t, tab_id, "closing one")
        await cs.wait_tail(t, CLOSING_NAME)
        controller = cs.pane(t, tab_id).controller

        await t.press("ctrl+w")
        await t.wait_until(lambda: not cs.stream_tab_ids(t), desc="the tab closed")
        assert cs.tab_labels(t) == ["Run"] and cs.active_tab_id(t) == cs.RUN_TAB_ID
        await cs.wait_no_tail(t, CLOSING_NAME)
        assert not controller.running
        # Run still works after the tab is gone.
        assert (await cs.run_and_wait(t, "echo alive")).startswith("✓ exit 0")


async def test_leaving_the_console_stops_every_tail(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await _open_picker(t)
        await _follow(t, CLOSING)
        await cs.wait_tail(t, CLOSING_NAME)
        await t.press("l")
        await t.wait_for_screen("LogPickerModal")
        other = await _follow(t, OTHER)
        await cs.wait_tail(t, "other-71c0.log")
        await t.wait_until(lambda: cs.pane(t, other).output.has_focus, desc="output focus")

        # Esc on the output goes back to the fleet list.
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")
        await cs.wait_no_tail(t, CLOSING_NAME)
        await cs.wait_no_tail(t, "other-71c0.log")


async def test_quitting_the_app_stops_the_tail(tui, seed, journey, sshd):
    _seed(seed, sshd)

    async with tui() as t:
        await _open_picker(t)
        tab_id = await _follow(t, CLOSING)
        await cs.wait_tail(t, CLOSING_NAME)
        await t.wait_until(lambda: cs.pane(t, tab_id).output.has_focus, desc="output focus")
        await t.press("q")
        await t.wait_until(lambda: not t.app.is_running or t.app._exit, desc="the app quitting")

    # The app has gone; only the server is left to ask.
    await cs.wait_no_tail_after_exit(CLOSING_NAME)


async def test_console_and_files_open_each_other_on_one_folder(tui, seed, journey, sshd):
    _seed(seed, sshd)
    remote = sshd.target.remote
    remote.write(f"{SITE}/assets/app.js", "console.log(1)\n")

    async with tui() as t:
        await cs.open_run(t, WEB_1.name)
        await t.type(f"cd {SITE}")
        await t.press("enter")
        await t.wait_until(
            lambda: f"working folder is now {SITE}" in cs.text_of(t) and not cs.console(t)._run_busy,
            desc="working folder set",
        )

        # Ctrl+O opens Files on the working folder.
        await t.press("ctrl+o")
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "remote", path=SITE, has=["assets"])
        assert t.stack_names().count("ConsoleScreen") == 1

        # Into a subfolder, then c: back to the same Console, now in that folder.
        await fs.open_folder(t, "remote", "assets")
        await fs.focus_pane(t, "remote")
        await t.press("c")
        await t.wait_for_screen("ConsoleScreen")
        await t.wait_until(
            lambda: f"working folder is now {SITE}/assets" in cs.text_of(t),
            desc="working folder follows Files",
        )
        await t.wait_until(lambda: cs.prompt(t) == f"{WEB_1.name}:{SITE}/assets $", desc="prompt")
        assert t.stack_names().count("ConsoleScreen") == 1
        assert t.stack_names().count("FilesScreen") == 0
        assert cs.active_tab_id(t) == cs.RUN_TAB_ID
        # And a command runs there.
        await t.wait_until(lambda: not cs.console(t)._run_busy, desc="Run idle")
        await cs.run_and_wait(t, "ls")
        assert "app.js" in cs.text_of(t)
