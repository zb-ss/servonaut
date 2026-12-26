"""``servonaut vault reset-identity`` when a team depends on this identity: a real terminal."""

from __future__ import annotations

import os
import signal
import time

import pytest

from e2e.harness.processes import require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.journeys.vault.test_cli_vault import (
    _RECOVERY_KEY,
    _RECOVERY_PROMPT,
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)

pytestmark = [pytest.mark.e2e_pr]

_OTHER_USER = 4243
_NAME_PROMPT = 'to give up the team vault "Team vault", or press Enter to stop:'


def _only_holder(journey, fake_cloud, account_home, servonaut_cmd):
    """A computer whose identity alone holds the key of a team vault."""
    _configure_test_custody(journey)
    home = account_home("reset-warning-cli")
    setup, _key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    vault = fake_cloud.vault
    (me,) = vault._identities
    vault.seed_identity(_OTHER_USER)
    team = vault.seed_team(_OTHER_USER, me)
    seeded = vault._vaults[team["vault_id"]]
    del seeded["grants"][_OTHER_USER]
    for entry in seeded["roster"]:
        if entry["user_id"] == _OTHER_USER:
            entry.update(status="awaiting_grant", grant_status="awaiting_grant")
    return home


def _reset_at_terminal(journey, home, servonaut_cmd, name, *, confirms_key=False):
    """Type *name* for the vault; with *confirms_key* also prove the new recovery key."""
    process, master = _start_on_pty(
        [*servonaut_cmd, "vault", "reset-identity", "--reason", "rotate", "--yes"],
        env=journey.child_env(home), cwd=home.base, size=(200, 50))
    screen = _PlainText()

    def wait(wanted, what):
        if not _read_until(master, screen, wanted, time.monotonic() + 30, what):
            raise AssertionError(f"the command ended before {what}:\n{screen.text}")

    try:
        wait(lambda text: _NAME_PROMPT in text, "the question")
        os.write(master, f"{name}\n".encode())
        if confirms_key:
            wait(lambda text: _RECOVERY_KEY.search(text) is not None, "the recovery key")
            groups = _RECOVERY_KEY.search(screen.text).group(1).split("-")
            for number in range(2):
                wait(lambda text, at=number: len(_RECOVERY_PROMPT.findall(text)) > at, "a group prompt")
                asked = int(_RECOVERY_PROMPT.findall(screen.text)[number])
                os.write(master, f"{groups[asked - 1]}\n".encode())
        _read_until(master, screen, lambda _text: False, time.monotonic() + 30, "the command to end")
        returncode = process.wait(timeout=30)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.children.append(f"$ vault reset-identity\n[exit {returncode}]\n--- pty ---\n{screen.text}")
    return returncode, screen.text


def _reset_requests(fake_cloud):
    return [r for r in fake_cloud.requests(method="POST") if r["path"].endswith("/identity/reset")]


@pytest.mark.parametrize("named", [True, False])
def test_a_team_vault_is_given_up_by_name_or_not_at_all(
    journey, fake_cloud, cli, account_home, servonaut_cmd, named,
):
    fake_cloud.vault.name_last_holders(named)
    home = _only_holder(journey, fake_cloud, account_home, servonaut_cmd)

    scripted = cli(home, "vault", "reset-identity", "--reason", "rotate", "--yes")
    assert scripted.returncode == 5, scripted.describe()
    for said in ('"Team vault"', f'Waiting for access: "User {_OTHER_USER}', "--yes does not skip that"):
        assert said in scripted.stderr, scripted.describe()

    returncode, text = _reset_at_terminal(journey, home, servonaut_cmd, "")
    assert returncode == 5 and "Nothing was reset" in text, text
    assert _reset_requests(fake_cloud) == []


def test_a_refused_reset_says_the_key_just_shown_is_worthless(
    journey, fake_cloud, account_home, servonaut_cmd,
):
    home = _only_holder(journey, fake_cloud, account_home, servonaut_cmd)
    fake_cloud.vault.refuse_identity_reset(True)

    returncode, text = _reset_at_terminal(journey, home, servonaut_cmd, "Team vault", confirms_key=True)

    assert returncode == 1 and "belongs to nothing: destroy your copy" in text, text
    assert len(_reset_requests(fake_cloud)) == 1
    _assert_only_getpass_tty_access(journey)
