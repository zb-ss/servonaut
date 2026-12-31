"""A sole owner loses every computer and gets the team vault back with its recovery key."""
from __future__ import annotations

import os
import re
import signal
import time

import pytest

from e2e.harness.processes import require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from tests.format2_position import SWITCHED_ON

from .test_cli_vault import _assert_only_getpass_tty_access
from .test_identity_approval import OWNER_ID, PROMPT, _json, on_terminal, start_team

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
@pytest.mark.parametrize("reported", [pytest.param(False, id="reset"), pytest.param(True, id="reported-as-stolen")])
@pytest.mark.timeout(300)  # dozens of commands, each with its own limit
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

    def recover(*, asks: bool = True) -> tuple[int, str]:
        code, text = _on_pty(
            journey, new_home, servonaut_cmd,
            lambda shown, given: None if given else (recovery_key if "Vault recovery key (starts with SVTR):" in shown else ""),
            "vault", "escrow", "recover", "--vault", vault_id, "--yes")
        assert ("Vault recovery key (starts with SVTR):" in text) is asks, text
        if asks:
            _assert_only_getpass_tty_access(journey)
        else:
            assert journey.take_escapes() == []
        return code, text

    # The new computer never saw the earlier identity, which signed the vault:
    # it is approved first, as the message says.
    # With the newer format on, that is said before the recovery key is asked for.
    code, text = recover(asks=not SWITCHED_ON)
    assert code == 1 and "servonaut vault grants process" in text, text
    approved = on_terminal(journey, new_home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id)
    assert approved.prompts, approved.text

    # The recovery key is all that opens the vault now, so it can't be removed.
    listed = _json(cli(new_home, "vault", "escrow", "list", "--vault", vault_id, "--json"))["recovery_keys"]
    kept = cli(new_home, "vault", "escrow", "remove", "--vault", vault_id, "--key", listed[0]["id"], "--yes")
    assert kept.returncode != 0 and "can only be opened with a vault recovery key" in kept.stderr, kept.describe()
    assert cast.cloud._escrows[vault_id] == [listed[0]["escrow_id"]]

    code, text = recover()
    assert code == 0, text

    revealed = cast.reveal(new_home, item_id)
    assert revealed.returncode == 0, revealed.describe()
    assert _json(cast.names(new_home))["data"][0]["item_id"] == item_id
    assert cast.version() == 2  # only the change made before everything was lost

    # The vault key can be changed again, and the printed recovery key gets the new one too.
    if SWITCHED_ON and reported:
        # What a reported identity saved is kept only when somebody says so.
        stopped = cli(new_home, "vault", "rotate", "--vault", vault_id, "--yes")
        assert stopped.returncode != 0 and "somebody has to say whether to keep" in stopped.stderr, stopped.describe()
        assert "owner-key.pem" in stopped.stderr and cast.version() == 2, stopped.describe()
        # The recovery key is asked about too, and takes another answer than yes.
        keep_key = "Enter = not now] "
        asked = on_terminal(
            journey, new_home, servonaut_cmd, "vault", "rotate", "--vault", vault_id, markers=(PROMPT, keep_key),
            answer=lambda block: "k" if keep_key in block else "y")
        assert asked.returncode == 0, asked.text
        assert any("owner-key.pem" in block for block, _typed in asked.prompts), asked.text
        said = asked.text
    else:
        rotated = cli(new_home, "vault", "rotate", "--vault", vault_id, "--yes")
        assert rotated.returncode == 0, rotated.describe()
        said = rotated.stdout
    # A key made with an identity that was reported is named; a plain reset says nothing.
    assert (_REPORTED in said) is reported, said
    assert cast.version() == 3
    assert [row["item_id"] for row in _json(cast.names(new_home))["data"]] == [item_id]
    kept = [cast.cloud._recovery_records[escrow_id] for escrow_id in cast.cloud._escrows[vault_id]]
    assert [key["_grant"]["version"] for key in kept] == [3]
    assert cast.reveal(new_home, item_id).returncode == 0
    answer = _json(cli(new_home, "vault", "rotate", "--vault", vault_id, "--yes", "--json"))
    labels = [key["label"] for key in answer.get("reported_recovery_keys", [])]
    assert labels == (["Office safe"] if reported else []), answer

    if SWITCHED_ON and reported:
        # The same paper still opens the vault after the changes, for yet another identity.
        cast.cloud.retire_identity(OWNER_ID)
        new_home = cast.home("m", signed_in=True)
        cast.setup(new_home)
        approved = on_terminal(journey, new_home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id)
        assert approved.prompts, approved.text
        code, text = recover()
        assert code == 0, text
        assert cast.reveal(new_home, item_id).returncode == 0


@pytest.mark.asyncio
async def test_a_removed_recovery_key_never_gets_the_vault_key_again(journey, fake_cloud, cli, servonaut_cmd):
    cast = await start_team(journey, fake_cloud, cli, servonaut_cmd, invited={})
    vault_id = cast.vault_id
    code, text = _on_pty(
        journey, cast.owner, servonaut_cmd, _confirm_groups,
        "vault", "escrow", "setup", "--vault", vault_id, "--label", "Office safe")
    assert code == 0, text
    _assert_only_getpass_tty_access(journey)
    listed = _json(cli(cast.owner, "vault", "escrow", "list", "--vault", vault_id, "--json"))["recovery_keys"]
    assert [(key["label"], key["state"]) for key in listed] == [("Office safe", "listed")]
    escrow_id, key_id = listed[0]["escrow_id"], listed[0]["id"]

    version = cast.version()
    refused = cli(cast.owner, "vault", "escrow", "remove", "--vault", vault_id, "--key", key_id)
    assert refused.returncode != 0 and cast.cloud._escrows[vault_id] == [escrow_id], refused.describe()
    assert cast.version() == version

    removed = cli(cast.owner, "vault", "escrow", "remove", "--vault", vault_id, "--key", key_id, "--yes")
    assert removed.returncode == 0, removed.describe()
    assert 'Removed the vault recovery key "Office safe".' in removed.stdout
    assert "vault escrow setup" in removed.stderr and escrow_id not in cast.cloud._escrows.get(vault_id, [])
    assert cast.version() == version + 1

    # The service lists the removed key again: nothing is sealed to it, and it is said.
    kept = cast.cloud._recovery_records[escrow_id]
    cast.cloud._escrows.setdefault(vault_id, []).append(escrow_id)
    kept.pop("revoked_at", None)
    stopped = cli(cast.owner, "vault", "rotate", "--vault", vault_id, "--yes")
    assert stopped.returncode != 0 and "was removed on this computer" in stopped.stderr, stopped.describe()
    assert f"--key {key_id}`" in stopped.stderr and cast.version() == version + 1

    again = cli(cast.owner, "vault", "escrow", "remove", "--vault", vault_id, "--key", key_id, "--yes")
    assert again.returncode == 0, again.describe()
    assert cast.version() == version + 2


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
