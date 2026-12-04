"""Journeys: the Files screen between two servers.

``web-1`` (a custom server) and ``app-1`` (the AWS entry reached through
``bastion-1``) both reach the same loopback SSH server and the same files, but
they are two fleet entries, so a copy between them runs through this computer
as two real ``ssh`` processes. The left pane shows ``app-1``, the right one
``web-1``. Results are checked byte for byte on the server's disk.
"""

from __future__ import annotations

import os

import pytest

from e2e.harness import files_screen as fs
from e2e.harness import remote_fleet
from servonaut.services import relay_commands

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

WEB_1 = remote_fleet.fleet.WEB_1
APP_1 = remote_fleet.APP_1
PAYLOAD = bytes(range(256)) * 16  # every byte value, 4 KiB
OUTBOX = "/srv/outbox"
INBOX = "/var/www"
STAMP = 1_600_000_000
ODD_NAME = "it's $(touch pwned) [1].bin"


def _seed(seed, sshd) -> None:
    seed_fleet = remote_fleet.seed_web_1_and_app_1
    seed_fleet(sshd, seed, seed.home, default_scan_paths=[])
    sshd.target.remote.write(f"{INBOX}/index.keep", "keep")


async def _in_folder(t, side: str, path: str) -> None:
    await fs.focus_pane(t, side)
    await t.press("ctrl+l")
    await fs.answer_name(t, path)
    await t.wait_for_screen("FilesScreen")
    await fs.wait_listing(t, side, path=path)


async def _open_two_servers(t, left: str = OUTBOX, right: str = INBOX) -> None:
    """Files on web-1 (right), app-1 shown on the left, each pane in its folder."""
    await t.wait_and_select_instance(WEB_1.name)
    await t.press("b")
    await t.wait_for_screen("FilesScreen")
    await fs.wait_listing(t, "remote")
    await fs.show_server(t, "local", APP_1.name)
    await _in_folder(t, "local", left)
    await _in_folder(t, "remote", right)


# ---------------------------------------------------------------------------
# Copy
# ---------------------------------------------------------------------------


async def test_copy_between_two_servers(tui, seed, journey, sshd):
    _seed(seed, sshd)
    remote = sshd.target.remote
    remote.write(f"{OUTBOX}/data.bin", PAYLOAD, mode=0o640)
    os.utime(remote.path(f"{OUTBOX}/data.bin"), (STAMP, STAMP))
    remote.write(f"{OUTBOX}/{ODD_NAME}", b"odd name")
    remote.write(f"{OUTBOX}/tree/nested/leaf.bin", PAYLOAD[::-1])
    names = ["data.bin", ODD_NAME, "tree"]

    async with tui() as t:
        await _open_two_servers(t)
        await fs.mark(t, "local", *names)
        await t.wait_for_text("app-1 ⇄ web-1", "Copy 3 → web-1")

        await t.press("f5")
        await fs.wait_queue(t, dict.fromkeys(names, "done"))
        rows = fs.queue_rows(t)
        assert [r.direction for r in rows] == ["relay"] * 3

        assert remote.read_bytes(f"{INBOX}/data.bin") == PAYLOAD
        assert remote.read_bytes(f"{INBOX}/{ODD_NAME}") == b"odd name"
        assert remote.read_bytes(f"{INBOX}/tree/nested/leaf.bin") == PAYLOAD[::-1]
        copied = remote.path(f"{INBOX}/data.bin").stat()
        assert copied.st_mode & 0o777 == 0o640
        assert int(copied.st_mtime) == STAMP
        assert not list(remote.base.rglob("pwned*"))
        assert fs.partial_folders(remote, INBOX) == []

        # The target pane lists the new entries without a manual refresh.
        await fs.wait_listing(t, "remote", has=names)
        await t.wait_for_text("app-1 → web-1:/var/www/")


async def test_same_server_in_both_panes_copies_on_the_server(tui, seed, journey, sshd):
    _seed(seed, sshd)
    remote = sshd.target.remote
    remote.write(f"{OUTBOX}/same.bin", PAYLOAD)

    async with tui() as t:
        await _open_two_servers(t)
        await fs.show_server(t, "local", WEB_1.name)
        await _in_folder(t, "local", OUTBOX)
        await fs.mark(t, "local", "same.bin")
        await t.press("f5")
        await fs.wait_queue(t, {"same.bin": "done"})
        assert [r.direction for r in fs.queue_rows(t)] == ["in_place"]
        assert remote.read_bytes(f"{INBOX}/same.bin") == PAYLOAD
        assert fs.partial_folders(remote, INBOX) == []


# ---------------------------------------------------------------------------
# Move
# ---------------------------------------------------------------------------


async def test_move_between_two_servers_asks_first(tui, seed, journey, sshd):
    _seed(seed, sshd)
    remote = sshd.target.remote
    remote.write(f"{OUTBOX}/move-me.bin", PAYLOAD)

    async with tui() as t:
        await _open_two_servers(t)
        await fs.mark(t, "local", "move-me.bin")

        await t.press("f6")
        await fs.wait_dialog(t, "MoveConfirmModal")
        await t.wait_for_text(
            "app-1:/srv/outbox", "web-1:/var/www", f"{OUTBOX}/move-me.bin", "down and",
            screen_only=True,
        )
        assert t.focused_id() == "move_cancel"

        # Enter on the focused Cancel queues nothing and keeps the file.
        await t.press("enter")
        await t.wait_for_screen("FilesScreen")
        await t.settle(5)
        assert fs.queue_rows(t) == []
        assert remote.path(f"{OUTBOX}/move-me.bin").exists()

        await t.press("f6")
        await fs.wait_dialog(t, "MoveConfirmModal")
        await t.click("#move_confirm")
        await fs.wait_queue(t, {"move-me.bin": "done"})
        assert remote.read_bytes(f"{INBOX}/move-me.bin") == PAYLOAD
        assert not remote.path(f"{OUTBOX}/move-me.bin").exists()


def _partials_under(remote, folder: str) -> list[str]:
    """Hidden partial folders anywhere below *folder* (as paths relative to it)."""
    root = remote.path(folder)
    return sorted(str(p.relative_to(root)) for p in root.rglob(".servonaut-partial-*"))


async def test_a_move_into_a_subfolder_of_itself_is_refused_and_loses_nothing(
    tui, seed, journey, sshd,
):
    """app-1 and web-1 reach the same disk: the target is inside the folder being moved."""
    _seed(seed, sshd)
    remote = sshd.target.remote
    files = {
        f"{OUTBOX}/tree/top.bin": PAYLOAD,
        f"{OUTBOX}/tree/sub/keep.bin": PAYLOAD[::-1],
        f"{OUTBOX}/tree/nested/deep/leaf.bin": PAYLOAD[::2],
    }
    for path, data in files.items():
        remote.write(path, data)

    async with tui() as t:
        await _open_two_servers(t, right=f"{OUTBOX}/tree/sub")
        await fs.mark(t, "local", "tree")
        await t.press("f6")
        await fs.wait_dialog(t, "MoveConfirmModal")
        await t.click("#move_confirm")
        await fs.wait_queue(t, {"tree": "failed"})
        (row,) = fs.queue_rows(t)
        assert row.direction == "relay"
        assert row.error == "The target folder is inside the source folder"
        for path, data in files.items():
            assert remote.read_bytes(path) == data
        assert not remote.path(f"{OUTBOX}/tree/sub/tree").exists()
        assert _partials_under(remote, OUTBOX) == []


async def test_a_move_into_the_same_folder_through_two_entries_is_refused(
    tui, seed, journey, sshd,
):
    """Both panes show /srv/outbox through different entries: nothing may be replaced by itself."""
    _seed(seed, sshd)
    remote = sshd.target.remote
    remote.write(f"{OUTBOX}/data.bin", PAYLOAD)
    remote.write(f"{OUTBOX}/tree/leaf.bin", PAYLOAD[::-1])

    async with tui() as t:
        await _open_two_servers(t, right=OUTBOX)
        await fs.mark(t, "local", "data.bin", "tree")
        await t.press("f6")
        await fs.wait_dialog(t, "CopyConflictModal")  # both panes list the same entries
        await t.click("#conflict_overwrite_all")
        await fs.wait_dialog(t, "MoveConfirmModal")
        await t.click("#move_confirm")
        await fs.wait_queue(t, {"data.bin": "failed", "tree": "failed"})
        assert {r.error for r in fs.queue_rows(t)} == {relay_commands.SAME_FOLDER_TEXT}
        assert remote.read_bytes(f"{OUTBOX}/data.bin") == PAYLOAD
        assert remote.read_bytes(f"{OUTBOX}/tree/leaf.bin") == PAYLOAD[::-1]
        assert _partials_under(remote, OUTBOX) == []


# ---------------------------------------------------------------------------
# Failure
# ---------------------------------------------------------------------------


async def test_a_failed_copy_names_the_server_and_leaves_nothing(tui, seed, journey, sshd):
    if os.geteuid() == 0:
        pytest.skip("a root account can write everywhere")
    _seed(seed, sshd)
    remote = sshd.target.remote
    remote.write(f"{OUTBOX}/report.bin", PAYLOAD)
    remote.write("/srv/locked/keep.txt", "k")
    locked = remote.path("/srv/locked")
    locked.chmod(0o555)
    try:
        async with tui() as t:
            await _open_two_servers(t, right="/srv/locked")
            await fs.mark(t, "local", "report.bin")
            await t.press("f5")
            await fs.wait_queue(t, {"report.bin": "failed"})
            assert fs.queue_rows(t)[0].error.startswith("web-1: ")
            await t.wait_for_text("Retry", "Details")

            await t.click(t.screen.query_one(".transfer-details"))
            await fs.wait_dialog(t, "TransferDetailsModal")
            details = t.on_screen("#details_text").text
            assert "ermission denied" in details and "/srv/locked" in details
            await t.press("escape")
            await t.wait_for_screen("FilesScreen")

            assert remote.read_bytes(f"{OUTBOX}/report.bin") == PAYLOAD
            assert fs.partial_folders(remote, "/srv/locked") == []
            assert not remote.path("/srv/locked/report.bin").exists()

            locked.chmod(0o755)
            await t.click(t.screen.query_one(".transfer-retry"))
            await fs.wait_queue(t, {"report.bin": "done"})
            assert remote.read_bytes("/srv/locked/report.bin") == PAYLOAD
    finally:
        locked.chmod(0o755)


# ---------------------------------------------------------------------------
# Narrow terminal
# ---------------------------------------------------------------------------


async def test_two_servers_at_100_by_30(tui, seed, journey, sshd):
    _seed(seed, sshd)
    sshd.target.remote.write(f"{OUTBOX}/small.bin", PAYLOAD)

    async with tui(size=(100, 30)) as t:
        await _open_two_servers(t)
        assert fs.columns(t, "local") == ["", "Name ▲", "Size"]
        assert fs.columns(t, "remote") == ["", "Name ▲", "Size"]
        await t.wait_for_text("app-1 ⇄ web-1")
