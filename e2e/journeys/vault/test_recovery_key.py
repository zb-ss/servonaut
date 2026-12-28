"""A sole owner loses every computer and gets the team vault back with its recovery key."""
from __future__ import annotations

import os
import re
import signal
import time

import pytest

from e2e.harness.processes import require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty

from .test_cli_vault import _assert_only_getpass_tty_access
from .test_identity_approval import OWNER_ID, _json, on_terminal, start_team

pytestmark = [pytest.mark.e2e_pr]

_KEY = re.compile(r"(SVTR1-(?:[A-Z0-9]+-)+[A-Z0-9]+)")
_RECOVERY_KEY = re.compile(r"(SVRK1-(?:[A-Z0-9]+-)+[A-Z0-9]+)")
_GROUP = re.compile(r"Re-enter recovery group (\d+):")


def _on_pty(journey, home, servonaut_cmd, answers, *args) -> tuple[int, str]:
    """Run a command on a terminal; *answers* replies to what it has printed, until it gives None."""
    process, master = _start_on_pty(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base, size=(200, 50))
    screen = _PlainText()
    given = 0
    try:
        while True:
            reply = answers(screen.text, given)
            if reply is None:
                break
            if reply:
                os.write(master, (reply + "\n").encode("ascii"))
                given += 1
                continue
            if not _read_until(
                    master, screen, lambda _text: bool(answers(screen.text, given)),
                    time.monotonic() + 40, "a prompt"):
                break
        _read_until(master, screen, lambda _text: False, time.monotonic() + 40, "the command to end")
        returncode = process.wait(timeout=40)
        require_armed(journey.armed_log, pid=process.pid)
        return returncode, screen.text
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)


def _confirm_groups(text: str, given: int) -> str | None:
    key, prompts = _KEY.search(text), _GROUP.findall(text)
    if given >= 2:
        return None
    if key is None or len(prompts) <= given:
        return ""
    return key.group(1).split("-")[int(prompts[given]) - 1]


_REPORTED = 'The recovery key "Office safe" opens the vault with the new vault key too.'


@pytest.mark.asyncio
@pytest.mark.parametrize("reported", [False, True], ids=["reset", "reported-as-stolen"])
async def test_a_new_recovery_key_opens_the_vault_after_everything_else_is_lost(
    journey, fake_cloud, cli, servonaut_cmd, reported,
):
    cast = await start_team(journey, fake_cloud, cli, servonaut_cmd, invited={})
    vault_id, item_id = cast.vault_id, cast.item_ids[0]

    code, text = _on_pty(
        journey, cast.owner, servonaut_cmd, _confirm_groups,
        "vault", "escrow", "setup", "--vault", vault_id, "--label", "Office safe")
    assert code == 0, text
    _assert_only_getpass_tty_access(journey)
    assert "It can open this vault" in text, text
    recovery_key = _KEY.search(text).group(1)

    # A changed vault key goes to the recovery key too, in the same step.
    rotated = cli(cast.owner, "vault", "rotate", "--vault", vault_id, "--yes")
    assert rotated.returncode == 0, rotated.describe()
    assert "recovery key" not in rotated.stdout, rotated.describe()
    processed = cli(cast.owner, "vault", "grants", "process", "--vault", vault_id)
    assert processed.returncode == 0 and "recovery key" not in processed.stdout, processed.describe()

    # Every computer and the identity are gone; a new one is set up.
    cast.cloud.retire_identity(OWNER_ID, reported=reported)
    new_home = cast.home("n", signed_in=True)
    cast.setup(new_home)
    assert cast.names(new_home).returncode != 0

    def recover() -> tuple[int, str]:
        code, text = _on_pty(
            journey, new_home, servonaut_cmd,
            lambda shown, given: None if given else (recovery_key if "Escrow recovery key:" in shown else ""),
            "vault", "escrow", "recover", "--vault", vault_id, "--yes")
        _assert_only_getpass_tty_access(journey)
        return code, text

    # The new computer never saw the earlier identity, which signed the vault:
    # it is approved first, as the message says.
    code, text = recover()
    assert code == 1 and "servonaut vault grants process" in text, text
    approved = on_terminal(journey, new_home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id)
    assert approved.prompts, approved.text

    code, text = recover()
    assert code == 0, text

    revealed = cast.reveal(new_home, item_id)
    assert revealed.returncode == 0, revealed.describe()
    assert _json(cast.names(new_home))["data"][0]["item_id"] == item_id
    assert cast.version() == 2  # only the change made before everything was lost

    # The vault key can be changed again, and the printed recovery key gets the new one too.
    rotated = cli(new_home, "vault", "rotate", "--vault", vault_id, "--yes")
    assert rotated.returncode == 0, rotated.describe()
    # A key made with an identity that was reported is named; a plain reset says nothing.
    assert (_REPORTED in rotated.stdout) is reported, rotated.describe()
    assert cast.version() == 3
    assert [key["grant"]["version"] for key in cast.cloud._vaults[vault_id]["escrow"].values()] == [3]
    assert cast.reveal(new_home, item_id).returncode == 0

    answer = _json(cli(new_home, "vault", "rotate", "--vault", vault_id, "--yes", "--json"))
    labels = [key["label"] for key in answer.get("reported_recovery_keys", [])]
    assert labels == (["Office safe"] if reported else []), answer


def _confirm_new_identity_key(text: str, given: int) -> str | None:
    key, prompts = _RECOVERY_KEY.search(text), _GROUP.findall(text)
    if given >= 2:
        return None
    if key is None or len(prompts) <= given:
        return ""
    return key.group(1).split("-")[int(prompts[given]) - 1]


@pytest.mark.asyncio
async def test_a_reset_counts_the_recovery_key_that_holds_the_vault_key(journey, fake_cloud, cli, servonaut_cmd):
    cast = await start_team(journey, fake_cloud, cli, servonaut_cmd, invited={})
    code, text = _on_pty(
        journey, cast.owner, servonaut_cmd, _confirm_groups,
        "vault", "escrow", "setup", "--vault", cast.vault_id, "--label", "Office safe")
    assert code == 0, text
    # Refused after the warning, so the command does not wait for an e-mail.
    fake_cloud.vault.refuse_identity_reset(True)

    code, text = _on_pty(
        journey, cast.owner, servonaut_cmd, _confirm_new_identity_key,
        "vault", "reset-identity", "--reason", "rotate", "--yes")
    _assert_only_getpass_tty_access(journey)

    assert code == 1 and "belongs to nothing" in text, text
    said = " ".join(text.split())
    assert "only with its recovery key" in said, text
    assert "to give up" not in said and "may not open it" not in said, text
