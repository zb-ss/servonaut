"""Journeys: the Files screen, this computer next to a server, with a transfer queue.

``web-1`` is a custom server on the loopback SSH target, reached with the real
OpenSSH client and the real ``scp``. ``b`` on the fleet list opens Files: the
left pane is this computer, the right one the server. Listings, sizes and
folder operations go through one shared SSH connection; copies run in the
background queue and are checked byte for byte on both sides.
"""

from __future__ import annotations

import os
import time

import pytest

from e2e.harness import files_screen as fs
from e2e.harness import remote_fleet

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

WEB_1 = remote_fleet.fleet.WEB_1
HOME = f"/home/{WEB_1.username}"
PAYLOAD = bytes(range(256)) * 16  # every byte value, 4 KiB


def _seed(seed, sshd, roots: tuple[str, ...] = ("/var/www/",), **config):
    """web-1 with extra scan paths for web servers; a local Downloads folder."""
    from servonaut.config.schema import ScanRule

    remote = sshd.target.remote
    remote.write(f"{HOME}/notes.txt", "deploy notes\n")
    remote.write(f"{HOME}/releases/v1.txt", "release one\n")
    rules = [
        ScanRule(name="web roots", match_conditions={"name_contains": "web-"},
                 scan_paths=list(roots))
    ]
    remote_fleet.seed_web_1(sshd, seed, seed.home, scan_rules=rules, **config)
    seed.cache([], fresh=True)
    downloads = seed.home / "Downloads"
    downloads.mkdir(exist_ok=True)
    return downloads


async def _open_files(t):
    await t.wait_and_select_instance(WEB_1.name)
    await t.press("b")
    await t.wait_for_screen("FilesScreen")
    await fs.wait_listing(t, "local")
    await fs.wait_listing(t, "remote")


# ---------------------------------------------------------------------------
# Browsing
# ---------------------------------------------------------------------------


async def test_browse_both_panes(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    (downloads / "reports").mkdir()
    (downloads / "alpha.txt").write_text("alpha")
    sshd.target.remote.write("/var/www/readme.txt", "hello")

    async with tui() as t:
        await _open_files(t)

        # Right: the server at its first scan path; folders first, '..' on top.
        await fs.wait_listing(t, "remote", path="/var/www")
        assert fs.names(t, "remote") == ["..", "html", "readme.txt"]
        assert fs.columns(t, "remote") == ["", "Name ▲", "Size", "Modified", "Perms"]
        # Left: this computer, at a folder that was seeded.
        assert fs.pane(t, "local").path == str(downloads)
        assert fs.names(t, "local") == ["..", "reports", "alpha.txt"]
        assert fs.columns(t, "local") == ["", "Name ▲", "Size", "Modified"]
        assert t.screen._active_side == "local"
        await t.wait_for_text("This computer", WEB_1.name, "2 items")

        # Enter opens a folder, Backspace goes up; the other pane is left alone.
        await fs.open_folder(t, "remote", "html")
        assert fs.names(t, "remote") == ["..", "index.html"]
        assert t.screen._active_side == "remote"
        await fs.go_up(t, "remote")
        assert fs.pane(t, "remote").path == "/var/www"
        await fs.open_folder(t, "remote", "..")
        assert fs.pane(t, "remote").path == "/var"
        await fs.open_folder(t, "remote", "www")

        # Tab switches the active pane (and with it the highlighted border).
        await t.press("tab")
        await t.wait_until(lambda: t.screen._active_side == "local", desc="local active")
        assert fs.pane(t, "local").has_class("-active")
        assert not fs.pane(t, "remote").has_class("-active")
        await fs.open_folder(t, "local", "reports")
        assert fs.pane(t, "local").path == str(downloads / "reports")


def _aged(path, size: int, days: float) -> None:
    """A file of *size* bytes last changed *days* ago."""
    path.write_bytes(b"x" * size)
    stamp = time.time() - days * 86400
    os.utime(path, (stamp, stamp))


async def test_headers_and_keys_sort_each_pane(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    # The real ls prints recent files as "Mon D HH:MM" and older ones as
    # "Mon D YYYY": the server's Modified order needs both read as dates.
    # Name, Modified and Size each give a different order of the three.
    for name, size, days in (("newest.log", 300, 0.01), ("old.log", 10, 400), ("recent.log", 2000, 3)):
        _aged(remote.path(f"/var/www/{name}"), size, days)
    for name, size, days in (("a.bin", 50, 30), ("b.bin", 500, 1)):
        _aged(downloads / name, size, days)

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["newest.log"])
        assert fs.names(t, "remote") == ["..", "html", "newest.log", "old.log", "recent.log"]

        # A header click sorts newest first, a second click reverses; folders stay on top.
        await fs.click_header(t, "remote", "modified")
        assert fs.columns(t, "remote") == ["", "Name", "Size", "Modified ▼", "Perms"]
        assert fs.names(t, "remote") == ["..", "html", "newest.log", "recent.log", "old.log"]
        await fs.click_header(t, "remote", "modified")
        assert fs.columns(t, "remote") == ["", "Name", "Size", "Modified ▲", "Perms"]
        assert fs.names(t, "remote") == ["..", "html", "old.log", "recent.log", "newest.log"]
        await fs.click_header(t, "remote", "size")
        assert fs.names(t, "remote") == ["..", "html", "recent.log", "newest.log", "old.log"]

        # Keys sort the active pane only: s moves to the next column, S reverses it.
        await fs.focus_pane(t, "local")
        await t.press("s")
        await t.wait_until(lambda: fs.names(t, "local") == ["..", "b.bin", "a.bin"],
                           desc="local pane newest first")
        assert fs.columns(t, "local") == ["", "Name", "Size", "Modified ▼"]
        await t.press("S")
        await t.wait_until(lambda: fs.names(t, "local") == ["..", "a.bin", "b.bin"],
                           desc="local pane oldest first")
        assert fs.sort_state(t, "remote") == ("size", True)

        # Leaving Files and coming back keeps each pane's order.
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["newest.log"])
        assert fs.names(t, "remote") == ["..", "html", "recent.log", "newest.log", "old.log"]
        assert fs.columns(t, "local") == ["", "Name", "Size", "Modified ▲"]


async def test_the_order_is_saved_on_quit_and_used_next_time(tui, seed, journey, sshd):
    _seed(seed, sshd, default_scan_paths=[])

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www")
        await fs.click_header(t, "remote", "modified")
        # Quitting straight from Files is the moment the order is written.
        await t.press("q")
        await t.wait_until(lambda: t.app.return_code is not None, desc="app exit")
    assert seed.read_config()["files_sort"] == {"remote": "modified descending"}

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www")
        assert fs.columns(t, "remote") == ["", "Name", "Size", "Modified ▼", "Perms"]
        assert fs.columns(t, "local") == ["", "Name ▲", "Size", "Modified"]


async def test_places_lists_the_scan_paths_and_jumps(tui, seed, journey, sshd):
    _seed(seed, sshd, roots=("/var/www/", "/var/log/app/"))

    async with tui() as t:
        await _open_files(t)
        # The default scan path (~) is the starting point: the login home.
        await fs.wait_listing(t, "remote", path=HOME, has=["notes.txt", "releases"])

        await t.click(fs.pane(t, "remote").query_one(".pane-places"))
        await fs.wait_dialog(t, "ChoiceMenuModal")
        listed = [
            str(t.on_screen("#choice_list").get_option_at_index(i).prompt)
            for i in range(t.on_screen("#choice_list").option_count)
        ]
        assert listed == ["~/", "/var/www/", "/var/log/app/"]
        await t.press("down", "down", "enter")
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "remote", path="/var/log/app", has=["worker.log"])


async def test_a_missing_scan_path_falls_back_to_home(tui, seed, journey, sshd):
    _seed(seed, sshd, roots=("/srv/gone/",), default_scan_paths=[])

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path=HOME, has=["notes.txt"])


async def test_ctrl_l_goes_to_a_typed_path(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd)
    (seed.home / "Documents").mkdir()
    sshd.target.remote.write("/srv/app/current/app.conf", "x=1\n")

    async with tui() as t:
        await _open_files(t)
        await fs.focus_pane(t, "remote")
        await t.press("ctrl+l")
        await fs.answer_name(t, "/srv/app/current")
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "remote", path="/srv/app/current", has=["app.conf"])

        await fs.focus_pane(t, "local")
        await t.press("ctrl+l")
        await fs.answer_name(t, str(seed.home / "Documents"))
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "local", path=str(seed.home / "Documents"))

        # A path that is not a folder is refused and nothing moves.
        await t.press("ctrl+l")
        await fs.answer_name(t, str(downloads / "nowhere"))
        await t.wait_for_toast("is not a folder on this computer", severity="error")
        assert fs.pane(t, "local").path == str(seed.home / "Documents")


async def test_slash_filters_the_active_pane(tui, seed, journey, sshd):
    _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/var/www/app.log", "a")
    remote.write("/var/www/app.conf", "b")
    remote.write("/var/www/other.txt", "c")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["app.log", "other.txt"])
        await fs.focus_pane(t, "remote")
        await t.press("slash")
        await t.wait_until(lambda: t.focused_id() == "files_filter_input", desc="filter focus")
        await t.type("app")
        await fs.wait_listing(t, "remote", path="/var/www", lacks=["other.txt", "html"])
        assert fs.names(t, "remote") == ["..", "app.conf", "app.log"]
        # The other pane keeps its full list.
        assert "alpha" not in "".join(fs.names(t, "local"))

        await t.press("enter")  # keep the filter, give the list the keys back
        await t.wait_until(lambda: fs.pane(t, "remote").table.has_focus, desc="list focused")
        await t.press("escape")  # first Esc clears the filter ...
        await fs.wait_listing(t, "remote", has=["other.txt", "html"])
        assert t.screen_name() == "FilesScreen"


# ---------------------------------------------------------------------------
# Copying
# ---------------------------------------------------------------------------


async def test_upload_two_marked_files(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    (downloads / "one.bin").write_bytes(PAYLOAD)
    (downloads / "two words.bin").write_bytes(PAYLOAD[::-1])
    (downloads / "skipped.txt").write_text("not marked")
    remote = sshd.target.remote

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www")
        await fs.mark(t, "local", "one.bin", "two words.bin")
        assert fs.marked_names(t, "local") == {"one.bin", "two words.bin"}
        await t.wait_for_text("2 marked", "Copy 2 → web-1")

        await t.press("f5")
        await fs.wait_queue(t, {"one.bin": "done", "two words.bin": "done"})
        rows = fs.queue_rows(t)
        assert [r.direction for r in rows] == ["upload", "upload"]
        assert {r.destination for r in rows} == {
            "/var/www/one.bin", "/var/www/two words.bin",
        }
        assert remote.read_bytes("/var/www/one.bin") == PAYLOAD
        assert remote.read_bytes("/var/www/two words.bin") == PAYLOAD[::-1]
        assert not remote.path("/var/www/skipped.txt").exists()

        # The server pane lists them without a manual refresh; marks are cleared.
        await fs.wait_listing(t, "remote", has=["one.bin", "two words.bin"])
        assert fs.marked_names(t, "local") == set()
        await t.wait_for_text("one.bin", "two words.bin", "done")


async def test_download_a_marked_server_file(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/var/www/report it's [1].bin", PAYLOAD)
    remote.write("/var/www/other.bin", b"other")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["report it's [1].bin"])
        await fs.mark(t, "remote", "report it's [1].bin")
        await t.wait_until(
            lambda: "Copy 1 ← this computer" in t.on_screen("#files_copy").label.plain,
            desc=f"copy button label; now {t.on_screen('#files_copy').label.plain!r}",
        )
        await t.press("f5")
        await fs.wait_queue(t, {"report it's [1].bin": "done"})
        assert fs.queue_rows(t)[0].direction == "download"
        assert (downloads / "report it's [1].bin").read_bytes() == PAYLOAD
        assert not (downloads / "other.bin").exists()
        await fs.wait_listing(t, "local", has=["report it's [1].bin"])


async def test_folders_are_copied_both_ways(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    folder = downloads / "site"
    (folder / "nested").mkdir(parents=True)
    (folder / "nested" / "part[1].bin").write_bytes(PAYLOAD[::-1])
    remote = sshd.target.remote
    remote.write("/var/www/release folder/inner/data.bin", PAYLOAD)

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["release folder"])
        await fs.mark(t, "local", "site")
        await t.press("f5")
        await fs.wait_queue(t, {"site": "done"})
        assert remote.read_bytes("/var/www/site/nested/part[1].bin") == PAYLOAD[::-1]

        await fs.mark(t, "remote", "release folder")
        await t.press("f5")
        await fs.wait_queue(t, {"release folder": "done"})
        assert (downloads / "release folder" / "inner" / "data.bin").read_bytes() == PAYLOAD


# ---------------------------------------------------------------------------
# The copy conflict dialog
# ---------------------------------------------------------------------------

OLD_TIME = 1_500_000_000  # 2017
FUTURE_TIME = 4_000_000_000  # 2096


def _conflict_files(seed, sshd, downloads, *, remote_is_newer: bool = False) -> None:
    """``a.txt`` exists on both sides with different content; ``b.txt`` only here."""
    remote = sshd.target.remote
    (downloads / "a.txt").write_text("local a")
    (downloads / "b.txt").write_text("local b")
    remote.write("/var/www/a.txt", "server a")
    stamp = FUTURE_TIME if remote_is_newer else OLD_TIME
    os.utime(remote.path("/var/www/a.txt"), (stamp, stamp))


async def _upload_marked(t, *names: str) -> None:
    await fs.mark(t, "local", *names)
    await t.press("f5")


async def _conflict_dialog(t):
    await fs.wait_dialog(t, "CopyConflictModal")
    await t.wait_until(lambda: t.focused_id() == "conflict_overwrite_if_newer",
                       desc="Overwrite if newer is focused")


async def test_conflict_dialog_compares_and_cancel_changes_nothing(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    _conflict_files(seed, sshd, downloads)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["a.txt"])
        await _upload_marked(t, "a.txt", "b.txt")
        await _conflict_dialog(t)
        shown = await t.wait_for_text(
            "a.txt", "On this computer", f"On {WEB_1.name}", "newer", "Skip existing",
            "Overwrite all", "Overwrite if newer", "Use this answer for the rest of this session",
            screen_only=True,
        )
        assert "b.txt is new" in shown
        assert not t.on_screen("#conflict_remember").value

        await t.click("#conflict_cancel")
        await t.wait_for_screen("FilesScreen")
        await t.settle(5)
        assert fs.queue_rows(t) == []
        assert remote.read_bytes("/var/www/a.txt") == b"server a"
        assert not remote.path("/var/www/b.txt").exists()


async def test_conflict_skip_existing_copies_only_the_new_file(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    _conflict_files(seed, sshd, downloads)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["a.txt"])
        await _upload_marked(t, "a.txt", "b.txt")
        await _conflict_dialog(t)
        await t.click("#conflict_skip_existing")
        await fs.wait_queue(t, {"b.txt": "done"})
        assert list(fs.queue_states(t)) == ["b.txt"]
        assert remote.read_bytes("/var/www/b.txt") == b"local b"
        assert remote.read_bytes("/var/www/a.txt") == b"server a"


async def test_conflict_overwrite_all_replaces_even_a_newer_server_file(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    _conflict_files(seed, sshd, downloads, remote_is_newer=True)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["a.txt"])
        await _upload_marked(t, "a.txt", "b.txt")
        await _conflict_dialog(t)
        await t.wait_for_text("newer", screen_only=True)  # the server side is the newer one
        await t.click("#conflict_overwrite_all")
        await fs.wait_queue(t, {"a.txt": "done", "b.txt": "done"})
        assert remote.read_bytes("/var/www/a.txt") == b"local a"


async def test_conflict_overwrite_if_newer_is_the_default_answer(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    (downloads / "fresh.txt").write_text("local fresh")
    (downloads / "stale.txt").write_text("local stale")
    remote.write("/var/www/fresh.txt", "server fresh")
    remote.write("/var/www/stale.txt", "server stale")
    os.utime(remote.path("/var/www/fresh.txt"), (OLD_TIME, OLD_TIME))
    os.utime(remote.path("/var/www/stale.txt"), (FUTURE_TIME, FUTURE_TIME))

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["fresh.txt"])
        await _upload_marked(t, "fresh.txt", "stale.txt")
        await _conflict_dialog(t)
        await t.press("enter")  # the focused default
        await fs.wait_queue(t, {"fresh.txt": "done"})
        assert list(fs.queue_states(t)) == ["fresh.txt"]
        assert remote.read_bytes("/var/www/fresh.txt") == b"local fresh"
        assert remote.read_bytes("/var/www/stale.txt") == b"server stale"


async def test_conflict_answer_can_be_kept_for_the_session(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    _conflict_files(seed, sshd, downloads)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["a.txt"])
        await _upload_marked(t, "a.txt", "b.txt")
        await _conflict_dialog(t)
        await t.click("#conflict_remember")
        await t.wait_until(lambda: t.on_screen("#conflict_remember").value, desc="remember ticked")
        await t.click("#conflict_skip_existing")
        await fs.wait_queue(t, {"b.txt": "done"})

        # The same conflict again asks nothing and applies the kept answer.
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "remote", has=["b.txt"])
        await _upload_marked(t, "a.txt")
        await t.wait_for_toast("every item was skipped")
        assert t.screen_name() == "FilesScreen"
        assert list(fs.queue_states(t)) == ["b.txt"]
        assert remote.read_bytes("/var/www/a.txt") == b"server a"


async def test_download_conflict_overwrites_the_local_file(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    (downloads / "a.txt").write_text("local a")
    os.utime(downloads / "a.txt", (OLD_TIME, OLD_TIME))
    remote.write("/var/www/a.txt", "server a")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["a.txt"])
        await fs.mark(t, "remote", "a.txt")
        await t.press("f5")
        await _conflict_dialog(t)
        await t.press("enter")  # the server copy is newer
        await fs.wait_queue(t, {"a.txt": "done"})
        assert (downloads / "a.txt").read_text() == "server a"


# ---------------------------------------------------------------------------
# Delete, new folder, rename, move
# ---------------------------------------------------------------------------


async def test_delete_on_the_server_needs_a_deliberate_confirmation(tui, seed, journey, sshd):
    _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/var/www/old release/one.txt", "1")
    remote.write("/var/www/old release/sub/two.txt", "22")
    remote.write("/var/www/keep.txt", "keep")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["old release"])
        await fs.cursor_to(t, "remote", "old release")
        await t.press("space")  # mark it; the cursor moves down
        await t.press("f8")
        await fs.wait_dialog(t, "DeleteConfirmModal")
        await t.wait_for_text(
            "Delete 1 item on web-1?", "/var/www/old release", "folder · 2 files",
            "can't be undone", screen_only=True,
        )
        assert t.focused_id() == "delete_cancel"

        # Enter on the focused Cancel deletes nothing.
        await t.press("enter")
        await t.wait_for_screen("FilesScreen")
        await t.settle(3)
        assert remote.path("/var/www/old release/sub/two.txt").exists()
        assert "old release" in fs.names(t, "remote")

        # Esc cancels as well.
        await t.press("f8")
        await fs.wait_dialog(t, "DeleteConfirmModal")
        await t.press("escape")
        await t.wait_for_screen("FilesScreen")
        assert remote.path("/var/www/old release").exists()

        # Choosing the delete button removes the folder on the server.
        await t.press("f8")
        await fs.wait_dialog(t, "DeleteConfirmModal")
        await t.click("#delete_confirm")
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "remote", lacks=["old release"])
        assert not remote.path("/var/www/old release").exists()
        assert remote.read_bytes("/var/www/keep.txt") == b"keep"


async def test_delete_without_marks_uses_the_cursor_row_and_lists_every_path(tui, seed, journey, sshd):
    _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/var/www/a.txt", "a")
    remote.write("/var/www/b.txt", "b")
    remote.write("/var/www/c.txt", "c")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["a.txt", "c.txt"])
        await fs.mark(t, "remote", "a.txt", "c.txt")
        await t.press("f8")
        await fs.wait_dialog(t, "DeleteConfirmModal")
        await t.wait_for_text(
            "Delete 2 items on web-1?", "/var/www/a.txt", "/var/www/c.txt", screen_only=True,
        )
        assert "/var/www/b.txt" not in t.rendered_text(screen_only=True)
        await t.click("#delete_confirm")
        await fs.wait_listing(t, "remote", lacks=["a.txt", "c.txt"])
        assert remote.path("/var/www/b.txt").exists()


async def test_new_folder_rename_and_move_on_the_server(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/var/www/draft.txt", "draft")
    (downloads / "move me.txt").write_text("moved bytes")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["draft.txt"])

        # F7: the prompt shows the full path of the folder it will make.
        await fs.focus_pane(t, "remote")
        await t.press("f7")
        await fs.wait_dialog(t, "NameInputModal")
        await fs.paste(t, "#name_input", "inbox 2")
        await t.wait_for_text("/var/www/inbox 2", screen_only=True)
        await t.press("enter")
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "remote", has=["inbox 2"])
        assert remote.path("/var/www/inbox 2").is_dir()

        # F2 renames the row under the cursor.
        await fs.cursor_to(t, "remote", "draft.txt")
        await t.press("f2")
        await fs.wait_dialog(t, "NameInputModal")
        await fs.paste(t, "#name_input", "final.txt")
        await t.wait_for_text("/var/www/final.txt", screen_only=True)
        await t.press("enter")
        await t.wait_for_screen("FilesScreen")
        await fs.wait_listing(t, "remote", has=["final.txt"], lacks=["draft.txt"])
        assert remote.read_bytes("/var/www/final.txt") == b"draft"
        assert not remote.path("/var/www/draft.txt").exists()

        # A name with a slash is refused in the prompt and nothing happens.
        await t.press("f2")
        await fs.wait_dialog(t, "NameInputModal")
        await fs.paste(t, "#name_input", "a/b")
        await t.press("enter")
        await t.wait_for_text("cannot contain '/'", screen_only=True)
        await t.press("escape")
        await t.wait_for_screen("FilesScreen")
        assert remote.path("/var/www/final.txt").exists()

        # F6 copies, checks the copy and then removes the original.
        await fs.mark(t, "local", "move me.txt")
        await t.press("f6")
        await fs.wait_queue(t, {"move me.txt": "done"})
        assert remote.read_bytes("/var/www/move me.txt") == b"moved bytes"
        await fs.wait_listing(t, "local", lacks=["move me.txt"])
        assert not (downloads / "move me.txt").exists()


async def test_local_pane_operations(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    (downloads / "old.txt").write_text("x")
    (downloads / "gone.txt").write_text("y")

    async with tui() as t:
        await _open_files(t)
        await t.press("f7")
        await fs.answer_name(t, "made here")
        await fs.wait_listing(t, "local", has=["made here"])
        assert (downloads / "made here").is_dir()

        await fs.cursor_to(t, "local", "old.txt")
        await t.press("f2")
        await fs.answer_name(t, "new.txt")
        await fs.wait_listing(t, "local", has=["new.txt"], lacks=["old.txt"])

        await fs.mark(t, "local", "gone.txt")
        await t.press("f8")
        await fs.wait_dialog(t, "DeleteConfirmModal")
        await t.wait_for_text(f"{downloads}/gone.txt", "on this computer", screen_only=True)
        await t.click("#delete_confirm")
        await fs.wait_listing(t, "local", lacks=["gone.txt"])
        assert not (downloads / "gone.txt").exists()
        assert (downloads / "new.txt").exists()


# ---------------------------------------------------------------------------
# Hostile names, symlinks, permission-denied folders
# ---------------------------------------------------------------------------

HOSTILE = [
    "two words.txt",
    "it's.txt",
    "$HOME.txt",
    "`id`.txt",
    "$(touch pwned).txt",
    "-rf",
    "semi;colon.txt",
    "glob[1]*.txt",
]


async def test_hostile_names_list_copy_rename_and_delete_literally(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    for name in HOSTILE:
        remote.write(f"/var/www/{name}", name)
    (downloads / "-rf").write_text("local dash")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=HOSTILE)

        # Download one of each kind: the bytes land under the same literal name.
        await fs.mark(t, "remote", "it's.txt", "$(touch pwned).txt", "glob[1]*.txt")
        await t.press("f5")
        await fs.wait_queue(t, {
            "it's.txt": "done", "$(touch pwned).txt": "done", "glob[1]*.txt": "done",
        })
        assert (downloads / "it's.txt").read_text() == "it's.txt"
        assert (downloads / "$(touch pwned).txt").read_text() == "$(touch pwned).txt"
        assert (downloads / "glob[1]*.txt").read_text() == "glob[1]*.txt"

        # Rename a leading-dash name and a name with a variable in it.
        await fs.cursor_to(t, "remote", "-rf")
        await t.press("f2")
        await fs.answer_name(t, "-also $HOME `x`.txt")
        await fs.wait_listing(t, "remote", has=["-also $HOME `x`.txt"], lacks=["-rf"])
        assert remote.read_bytes("/var/www/-also $HOME `x`.txt") == b"-rf"

        # Delete the dangerous-looking ones: only exactly those paths go.
        await fs.mark(t, "remote", "$HOME.txt", "`id`.txt", "$(touch pwned).txt", "semi;colon.txt")
        await t.press("f8")
        await fs.wait_dialog(t, "DeleteConfirmModal")
        await t.click("#delete_confirm")
        await fs.wait_listing(
            t, "remote", lacks=["$HOME.txt", "`id`.txt", "$(touch pwned).txt", "semi;colon.txt"],
        )
        left = sorted(p.name for p in remote.path("/var/www").iterdir())
        assert left == sorted(
            ["html", "two words.txt", "it's.txt", "glob[1]*.txt", "-also $HOME `x`.txt"],
        )
        # Nothing was executed by any of the names.
        assert not remote.path("/var/www/pwned").exists()
        assert not remote.path(f"{HOME}/pwned").exists()
        assert not (downloads / "pwned").exists()
        # Uploading a leading-dash file name is read as a name, not an option.
        await fs.mark(t, "local", "-rf")
        await t.press("f5")
        await fs.wait_queue(t, {"-rf": "done"})
        assert remote.read_bytes("/var/www/-rf") == b"local dash"


async def test_a_name_with_a_newline_stays_one_row_and_deletes_alone(tui, seed, journey, sshd):
    _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/var/www/line\nbreak.txt", "x")
    remote.write("/var/www/break.txt", "y")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["break.txt"])
        await fs.wait_listing(t, "remote", has=["line\nbreak.txt"])
        shown = fs.names(t, "remote")
        assert sorted(n for n in shown if "break" in n) == ["break.txt", "line\nbreak.txt"]
        await fs.mark(t, "remote", "line\nbreak.txt")
        await t.press("f8")
        await fs.wait_dialog(t, "DeleteConfirmModal")
        await t.click("#delete_confirm")
        await fs.wait_listing(t, "remote", lacks=["line\nbreak.txt"])
        assert remote.path("/var/www/break.txt").exists()
        assert not remote.path("/var/www/line\nbreak.txt").exists()


async def test_symlinked_folders_open_and_resolve(tui, seed, journey, sshd):
    _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/srv/releases/1/report.bin", PAYLOAD)
    remote.path("/srv/current").symlink_to("releases/1", target_is_directory=True)
    remote.write("/var/www/note.txt", "n")
    remote.path("/var/www/note-link").symlink_to("note.txt")

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www", has=["note-link"])
        assert fs.entry(t, "remote", "note-link")["type"] == "file"

        await fs.focus_pane(t, "remote")
        await t.press("ctrl+l")
        await fs.answer_name(t, "/srv")
        await fs.wait_listing(t, "remote", path="/srv", has=["current", "releases"])
        assert fs.entry(t, "remote", "current")["type"] == "directory"
        await fs.open_folder(t, "remote", "current")
        assert fs.names(t, "remote") == ["..", "report.bin"]


async def test_a_folder_that_cannot_be_read_shows_its_error_and_recovers(tui, seed, journey, sshd):
    if os.geteuid() == 0:
        pytest.skip("a root account can read every folder")
    _seed(seed, sshd, default_scan_paths=[])
    remote = sshd.target.remote
    remote.write("/var/www/locked/secret.txt", "s")
    locked = remote.path("/var/www/locked")
    locked.chmod(0o000)
    try:
        async with tui() as t:
            await _open_files(t)
            await fs.wait_listing(t, "remote", path="/var/www", has=["locked"])
            await fs.cursor_to(t, "remote", "locked")
            await t.press("enter")
            message = await fs.wait_listing_error(t, "remote")
            assert "locked" in message or "Permission denied" in message
            await t.wait_for_text("Retry")

            # The server pane shows the error; the other pane still works.
            assert fs.names(t, "local")[0] == ".."
            locked.chmod(0o755)
            await t.click(fs.pane(t, "remote").query_one(".pane-retry"))
            await fs.wait_listing(t, "remote", path="/var/www/locked", has=["secret.txt"])
    finally:
        locked.chmod(0o755)


# ---------------------------------------------------------------------------
# The queue outlives the screen
# ---------------------------------------------------------------------------


@pytest.fixture
def held_scp(monkeypatch):
    """Hold every scp run until the journey releases it (a transfer that stays running)."""
    import asyncio

    from servonaut.services.transfer_queue import SubprocessScpRunner

    original = SubprocessScpRunner.run
    release = asyncio.Event()

    async def held(self, command):
        await release.wait()
        return await original(self, command)

    monkeypatch.setattr(SubprocessScpRunner, "run", held)
    yield release
    release.set()


async def test_transfers_survive_leaving_files(tui, seed, journey, sshd, held_scp):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    (downloads / "big.bin").write_bytes(PAYLOAD * 64)
    (downloads / "second.bin").write_bytes(PAYLOAD)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www")
        await fs.mark(t, "local", "big.bin", "second.bin")
        await t.press("f5")
        await fs.wait_queue(t, {"big.bin": "running", "second.bin": "queued"})

        # Leave Files: the queue goes on and the fleet list says so.
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")
        await t.wait_for_text("2 transfers", "Show")
        button = t.on_screen("#workspace_transfers")
        assert button.display and t.is_reachable(button)
        assert t.app.transfer_manager.has_active()

        # Quitting with transfers running asks first, and Esc keeps everything.
        await t.press("q")
        await t.wait_for_screen("ConfirmActionScreen")
        await t.wait_for_text("1 running · 1 queued", screen_only=True)
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")
        assert t.app.transfer_manager.has_active()

        # "Show" opens Files with the queue.
        await t.click("#workspace_transfers")
        await t.wait_for_screen("FilesScreen")
        await t.wait_for_text("big.bin", "second.bin")
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")

        held_scp.set()
        await fs.wait_queue(t, {"big.bin": "done", "second.bin": "done"})
        await t.wait_until(lambda: not t.on_screen("#workspace_transfers").display,
                           desc="transfer indicator gone")
        assert remote.read_bytes("/var/www/big.bin") == PAYLOAD * 64
        assert remote.read_bytes("/var/www/second.bin") == PAYLOAD


async def test_pause_all_and_clear_done(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    (downloads / "first.bin").write_bytes(PAYLOAD)
    (downloads / "later.bin").write_bytes(PAYLOAD)
    remote = sshd.target.remote

    async with tui() as t:
        await _open_files(t)
        await fs.wait_listing(t, "remote", path="/var/www")
        await t.click("#transfers_pause")
        await t.wait_until(lambda: t.app.transfer_manager.paused, desc="paused")
        await _upload_marked(t, "first.bin", "later.bin")
        await fs.wait_queue(t, {"first.bin": "queued", "later.bin": "queued"})
        await t.settle(10)
        assert fs.queue_states(t) == {"first.bin": "queued", "later.bin": "queued"}
        assert not remote.path("/var/www/first.bin").exists()

        await t.click("#transfers_pause")  # now "Resume"
        await fs.wait_queue(t, {"first.bin": "done", "later.bin": "done"})
        await t.click("#transfers_clear")
        await t.wait_until(lambda: fs.queue_rows(t) == [], desc="done rows cleared")


async def test_a_failed_transfer_offers_details_and_retry(tui, seed, journey, sshd):
    if os.geteuid() == 0:
        pytest.skip("a root account can write everywhere")
    downloads = _seed(seed, sshd, default_scan_paths=[])
    (downloads / "report.bin").write_bytes(PAYLOAD)
    remote = sshd.target.remote
    remote.write("/srv/locked/keep.txt", "k")
    locked = remote.path("/srv/locked")
    locked.chmod(0o555)
    try:
        async with tui() as t:
            await _open_files(t)
            await fs.focus_pane(t, "remote")
            await t.press("ctrl+l")
            await fs.answer_name(t, "/srv/locked")
            await fs.wait_listing(t, "remote", path="/srv/locked", has=["keep.txt"])
            await _upload_marked(t, "report.bin")
            await fs.wait_queue(t, {"report.bin": "failed"})
            assert fs.queue_rows(t)[0].error
            await t.wait_for_text("Retry", "Details")

            await t.click(t.screen.query_one(".transfer-details"))
            await fs.wait_dialog(t, "TransferDetailsModal")
            details = t.on_screen("#details_text").text
            assert "report.bin" in details and "/srv/locked/report.bin" in details
            assert "ermission denied" in details or "ailure" in details
            await t.press("escape")
            await t.wait_for_screen("FilesScreen")

            locked.chmod(0o755)
            await t.click(t.screen.query_one(".transfer-retry"))
            await fs.wait_queue(t, {"report.bin": "done"})
            assert remote.read_bytes("/srv/locked/report.bin") == PAYLOAD
    finally:
        locked.chmod(0o755)


async def test_files_at_100_by_30_shows_name_and_size_and_one_queue_line(tui, seed, journey, sshd):
    downloads = _seed(seed, sshd, default_scan_paths=[])
    (downloads / "small.bin").write_bytes(PAYLOAD)

    async with tui(size=(100, 30)) as t:
        await _open_files(t)
        assert fs.columns(t, "remote") == ["", "Name ▲", "Size"]
        assert fs.columns(t, "local") == ["", "Name ▲", "Size"]
        await fs.mark(t, "local", "small.bin")
        await t.press("f5")
        await fs.wait_queue(t, {"small.bin": "done"})
        await t.wait_for_text("Show transfers")
        await t.click("#transfers_show")
        await t.wait_for_text("Hide transfers", "small.bin")
