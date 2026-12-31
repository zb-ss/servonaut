"""Two accounts use one computer: the second never replaces the first one's vault key file.

Real CLI child processes against the hermetic FakeCloud. Each account signs in
on the same home in turn; the second one has its vault identity on a computer
of its own. At the end the person does what the refusal says: moves the file
away, uses the second account, and swaps the two files to switch back.
"""
from __future__ import annotations

import os
import signal
import time
from typing import Any

import pytest

from e2e.harness.processes import require_armed
from e2e.harness.session_seed import seed_session
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.journeys.vault.test_cli_vault import _assert_only_getpass_tty_access, _setup_with_recovery_confirmation
from e2e.journeys.vault.test_identity_approval import MEMBER_ID, _json, start_team

pytestmark = [pytest.mark.e2e_pr]

_REFUSED = "belong to another Servonaut account, so they were not replaced"
_MOVE = "or move ~/.servonaut/vault/vault_keys.json somewhere safe to use this account here"


@pytest.mark.timeout(300)
@pytest.mark.asyncio
async def test_a_second_account_leaves_the_first_ones_vault_keys_alone(
    journey: Any, fake_cloud: Any, cli: Any, servonaut_cmd: Any,
) -> None:
    cast = await start_team(
        journey, fake_cloud, cli, servonaut_cmd, invited={MEMBER_ID: ("member@example.com", "member")},
    )
    elsewhere = cast.sign_in("m", MEMBER_ID)
    setup, recovery_key = _setup_with_recovery_confirmation(journey, elsewhere, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)

    def devices_of_the_second() -> list[tuple[str, str]]:
        listed = _json(cli(elsewhere, "vault", "devices", "list", "--json"))
        return [(row["device_id"], row["status"]) for row in listed]

    devices = devices_of_the_second()
    shared = cast.owner
    key_file = shared.home / ".servonaut" / "vault" / "vault_keys.json"
    written = key_file.read_bytes()

    def sign_in_the_second() -> None:
        fake_cloud.sign_in_next_as(MEMBER_ID)
        login = cli(shared, "login", "--no-browser", "--force")
        assert login.returncode == 0, login.describe()

    sign_in_the_second()
    status = _json(cli(shared, "vault", "status", "--json"))["next_step"]
    assert status["code"] == "keys_other_account" and _MOVE in status["message"]

    for command in (
        ("devices", "add", "--device-name", "second-device"), ("recover",), ("setup",),
        ("reset-identity", "--reason", "rotate", "--yes"),
    ):
        refused = cli(shared, "vault", *command)
        assert refused.returncode == 1, refused.describe()
        assert _REFUSED in refused.stderr and _MOVE in refused.stderr, refused.describe()
        # No question and no prompt for a recovery key came first.
        assert "recovery key" not in f"{refused.stdout}{refused.stderr}".lower(), refused.describe()
        assert key_file.read_bytes() == written

    assert devices_of_the_second() == devices

    def items_of_the_first() -> list[str]:
        seed_session(shared.home, fake_cloud)  # the first account signs in again
        listed = _json(cli(shared, "vault", "items", "--vault", cast.vault_id, "--names", "--json"))
        return [row["item_id"] for row in listed["data"]]

    assert items_of_the_first() == cast.item_ids

    first_file, second_file = key_file.with_name("first.json"), key_file.with_name("second.json")
    key_file.rename(first_file)
    sign_in_the_second()
    _recover(journey, shared, servonaut_cmd, recovery_key)
    assert len(devices_of_the_second()) == len(devices) + 1

    key_file.rename(second_file)
    first_file.rename(key_file)
    assert items_of_the_first() == cast.item_ids

    key_file.rename(first_file)
    second_file.rename(key_file)
    sign_in_the_second()
    status = _json(cli(shared, "vault", "status", "--json"))
    assert status["next_step"]["code"] != "keys_other_account" and status["local_identity"], status


def _recover(journey: Any, home: Any, servonaut_cmd: list[str], recovery_key: str) -> None:
    """``vault recover`` on a real terminal, with the recovery key typed at its question."""
    process, master = _start_on_pty(
        [*servonaut_cmd, "vault", "recover", "--device-name", "shared", "--platform", "linux"],
        env=journey.child_env(home), cwd=home.base, size=(200, 50),
    )
    screen = _PlainText()
    try:
        _read_until(master, screen, lambda text: "recovery key (starts with" in text, time.monotonic() + 30, "the key prompt")
        os.write(master, f"{recovery_key}\n".encode("ascii"))
        _read_until(master, screen, lambda _text: False, time.monotonic() + 30, "recovery to end")
        assert process.wait(timeout=30) == 0, screen.text
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    _assert_only_getpass_tty_access(journey)
