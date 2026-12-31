"""``vault grants process`` for an admin whose own identity was reported: real commands, a real terminal."""
from __future__ import annotations

import base64
import os
import signal
import time
import uuid

import pytest
from nacl.public import PrivateKey
from nacl.signing import SigningKey

from e2e.harness.fake_cloud.routes_vault import _lp
from e2e.harness.processes import require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
pytestmark = [pytest.mark.e2e_pr]

_OWNER = 4243


def _register_recovery_key(vault, vault_id, owner) -> None:
    """A recovery key of the team vault that has no copy of the vault key yet."""
    escrow_id, public_key = str(uuid.uuid4()), bytes(PrivateKey.generate().public_key)
    message = _lp("svn-tv-escrow-v1", vault_id, escrow_id, public_key, "Paper copy",
                         owner["identity"]["identity_id"])
    signature = SigningKey(base64.b64decode(owner["identity_signing_key"])).sign(message).signature
    status, answer = vault.register_recovery_key(vault_id, {
        "escrow_id": escrow_id, "label": "Paper copy", "signature": base64.b64encode(signature).decode(),
        "enc_public_key": base64.b64encode(public_key).decode(),
    }, _OWNER)
    assert status == 201, answer


def _answer_yes(journey, home, servonaut_cmd, *args):
    """Run at a pseudo-terminal, answering every yes/no question with yes."""
    process, master = _start_on_pty(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base, size=(200, 50))
    screen, answered = _PlainText(), 0
    try:
        while _read_until(master, screen, lambda text: text.count("[y/N]") > answered,
                          time.monotonic() + 40, "a question or the end"):
            answered += 1
            os.write(master, b"y\n")
        returncode = process.wait(timeout=40)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.children.append(f"$ {' '.join(args)}\n[exit {returncode}]\n--- pty ---\n{screen.text}")
    return returncode, screen.text


def test_a_reported_admin_lets_the_owner_in_and_changes_nothing_else(
    journey, fake_cloud, account_home, servonaut_cmd,
):
    _configure_test_custody(journey)
    home = account_home("reported-identity-cli")
    vault = fake_cloud.vault
    me = vault._user_id()
    owner = vault.seed_identity(_OWNER)
    setup, _key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    vault_id = vault.seed_team(_OWNER, me)["vault_id"]
    vault.set_member_role(vault_id, me, "admin")
    _register_recovery_key(vault, vault_id, owner)
    seeded = vault._vaults[vault_id]
    del seeded["grants"][_OWNER]
    for entry in seeded["roster"]:
        if entry["user_id"] == _OWNER:
            entry.update(status="awaiting_grant", grant_status="awaiting_grant")
    vault.report_identity_compromised(me)

    returncode, text = _answer_yes(journey, home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id)

    assert returncode == 0, text
    assert _OWNER in seeded["grants"], text
    assert "an owner or admin whose vault identity was not reported can" in " ".join(text.split()), text
    posted = fake_cloud.requests(method="POST")
    assert not [r for r in posted if r["path"].endswith("/rotate")]
    assert seeded["current_version"] == 1
    # Nobody sealed anything for the recovery key, alone or beside the owner.
    without_grant = vault.recovery_keys_without_grant(vault_id)
    assert without_grant and all(without_grant), text
    assert len([r for r in posted if r["path"].endswith(f"/{vault_id}/grants")]) == 1, text
