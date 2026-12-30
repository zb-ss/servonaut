"""A team vault whose only key holder was reported: the owner gets it back at a real terminal."""

from __future__ import annotations

import base64
import json
import os
import signal
import time
import uuid

import pytest
from nacl.public import PrivateKey, SealedBox
from nacl.signing import SigningKey

from e2e.harness.processes import require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
from servonaut.services.vault import crypto
from tests.format2_position import SWITCHED_ON

pytestmark = [pytest.mark.e2e_pr]

_OTHER_USER = 4243
_ITEM_ID = str(uuid.uuid4())
_THEIR_ITEM_ID = str(uuid.uuid4())
_UNCONFIRMED_ITEM_ID = str(uuid.uuid4())
_THIRD_USER = 4244


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


def _write_item(vault, vault_id, keys, item_id=_ITEM_ID, value="kept-value", name="Deploy token"):
    """One secret, saved with the identity of *keys*."""
    seeded = vault._vaults[vault_id]
    identity_id = keys["identity"]["identity_id"]
    seed = base64.b64decode(keys["identity_signing_key"])
    grant = seeded["grants"][keys["identity"]["user_id"]]
    vault_key = SealedBox(PrivateKey(base64.b64decode(keys["identity_encryption_key"]))).decrypt(
        base64.b64decode(grant["sealed_private_key"]))
    item_key = os.urandom(32)
    plaintext = json.dumps({"name": name, "notes": "", "value": value}).encode()
    nonce, ciphertext = crypto.encrypt_item(item_key, plaintext, crypto.item_aad(vault_id, item_id, "secret", 1))
    wrapped = crypto.seal(item_key, bytes(PrivateKey(vault_key).public_key))
    content = crypto.item_content_message(vault_id, item_id, "secret", 1, nonce, ciphertext, None, identity_id)
    wrap = crypto.item_wrap_message(vault_id, item_id, 1, 1, wrapped, ciphertext, identity_id)
    status, answer = vault.put_item(vault_id, item_id, {
        "type": "secret", "expected_revision": 0, "revision": 1, "key_version": 1, "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext), "public_fingerprint": None, "author_identity_id": identity_id,
        "content_signature": _b64(SigningKey(seed).sign(content).signature),
        "wrapped_item_key": _b64(wrapped), "wrapper_identity_id": identity_id,
        "wrap_signature": _b64(SigningKey(seed).sign(wrap).signature),
    }, keys["identity"]["user_id"])
    assert status in (200, 201), answer


def _answer_yes_at_terminal(journey, home, servonaut_cmd, *args, questions):
    process, master = _start_on_pty(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base, size=(200, 50))
    screen = _PlainText()
    try:
        for number in range(questions):
            if not _read_until(master, screen, lambda text, at=number: text.count("[y/N]") > at,
                               time.monotonic() + 30, "a question"):
                raise AssertionError(screen.text)
            os.write(master, b"y\n")
        _read_until(master, screen, lambda _text: False, time.monotonic() + 40, "the command to end")
        returncode = process.wait(timeout=30)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.children.append(f"$ {' '.join(args)}\n[exit {returncode}]\n--- pty ---\n{screen.text}")
    return returncode, screen.text


def test_the_owner_takes_access_back_and_changes_the_key(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    _configure_test_custody(journey)
    home = account_home("reported-holder-cli")
    vault = fake_cloud.vault
    me = vault._user_id()
    first = vault.seed_identity(me)
    theirs = vault.seed_identity(_OTHER_USER)
    vault_id = vault.seed_team(me, _OTHER_USER)["vault_id"]
    vault.set_member_role(vault_id, _OTHER_USER, "admin")
    _write_item(vault, vault_id, first)
    _write_item(vault, vault_id, theirs, _THEIR_ITEM_ID, "their-value", "Their token")
    vault.lose_identity(me)
    vault.report_identity_compromised(_OTHER_USER)
    setup, _key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    vault.grant_from(vault_id, _OTHER_USER, me)

    scripted = cli(home, "vault", "grants", "process", "--vault", vault_id, "--yes")
    assert vault._vaults[vault_id]["current_version"] == 1, scripted.describe()

    # With the newer format on, the run also asks whether to keep what the report touches, and whether
    # to change the key although the reported member gets none.
    returncode, text = _answer_yes_at_terminal(
        journey, home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id,
        questions=4 if SWITCHED_ON else 2)

    assert returncode == 0, text
    for question in ("Keep them in the vault?", "Change the vault key?"):
        assert (question in text) == SWITCHED_ON, text
    assert "was reported as lost or compromised" in text and "Safety number" in text, text
    assert "can't tell whether" in text, text
    # Switched on, the item is called by its name; before that, by its id.
    theirs_said = ('1 item was last saved with a vault identity reported as lost or compromised: "Their token".'
                   if SWITCHED_ON else
                   f"1 item was last saved under the reported vault identity: secret {_THEIR_ITEM_ID}")
    assert theirs_said in text, text
    changed = vault._vaults[vault_id]
    assert changed["current_version"] == 2, text
    # The reported member is left out of the new key.
    assert [user for user, grant in changed["grants"].items() if grant["version"] == 2] == [me]
    shown = cli(home, "vault", "show", "--vault", vault_id, _ITEM_ID, "--reveal", "--yes")
    assert shown.returncode == 0 and "kept-value" in shown.stdout, shown.describe()
    assert "Change the vault key now" not in shown.stderr, shown.describe()
    # The reported member's item went through the key change too.
    other = cli(home, "vault", "show", "--vault", vault_id, _THEIR_ITEM_ID, "--reveal", "--yes")
    assert other.returncode == 0 and "their-value" in other.stdout, other.describe()


def _recover_on(journey, home, servonaut_cmd, recovery_key):
    process, master = _start_on_pty(
        [*servonaut_cmd, "vault", "recover", "--device-name", "second", "--platform", "linux"],
        env=journey.child_env(home), cwd=home.base, size=(200, 50))
    screen = _PlainText()
    try:
        _read_until(master, screen, lambda text: "recovery key (starts with" in text, time.monotonic() + 30, "the key prompt")
        os.write(master, f"{recovery_key}\n".encode())
        _read_until(master, screen, lambda _text: False, time.monotonic() + 30, "recovery to end")
        assert process.wait(timeout=30) == 0, screen.text
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)


def test_the_owner_changes_the_key_and_confirms_items_and_members_again(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    """An item and a member to confirm again, and the owner's second computer."""
    _configure_test_custody(journey)
    home = account_home("reported-member")
    vault = fake_cloud.vault
    me = vault._user_id()
    first = vault.seed_identity(me)
    theirs = vault.seed_identity(_OTHER_USER)
    vault.seed_identity(_THIRD_USER)
    vault_id = vault.seed_team(me, _OTHER_USER)["vault_id"]
    vault.set_member_role(vault_id, _OTHER_USER, "admin")
    _write_item(vault, vault_id, first)
    _write_item(vault, vault_id, theirs, _UNCONFIRMED_ITEM_ID, "unconfirmed")
    unconfirmed = vault._items[vault_id][_UNCONFIRMED_ITEM_ID]
    unconfirmed["content_signature"] = unconfirmed["wrap_signature"] = _b64(b"0" * 64)
    vault.add_waiting_member(vault_id, _THIRD_USER, approved_by=_OTHER_USER)
    vault.lose_identity(me)
    vault.report_identity_compromised(_OTHER_USER)
    setup, recovery_key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    vault.grant_from(vault_id, _OTHER_USER, me)

    # The second computer accepts the same grant while the key is not due for a change.
    second = account_home("reported-member-second")
    _recover_on(journey, second, servonaut_cmd, recovery_key)
    _assert_only_getpass_tty_access(journey)
    due = dict(vault._vaults[vault_id]["rotation"])
    vault._vaults[vault_id]["rotation"] = {**due, "required": False}
    returncode, text = _answer_yes_at_terminal(
        journey, second, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id, questions=2)
    assert returncode == 0 and "was reported as lost or compromised" in text, text
    vault._vaults[vault_id]["rotation"] = due
    waiting = cli(second, "vault", "show", "--vault", vault_id, _ITEM_ID, "--reveal", "--yes")
    assert waiting.returncode == 0 and "Change the vault key now" in waiting.stderr, waiting.describe()

    # The first computer: approve both identities, then the key change meets the item that is not confirmed.
    returncode, text = _answer_yes_at_terminal(
        journey, home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id, questions=2)
    assert "--unverified" in text and vault._vaults[vault_id]["current_version"] == 1, text

    removed = cli(home, "vault", "delete", _UNCONFIRMED_ITEM_ID, "--vault", vault_id, "--unverified", "--yes")
    assert removed.returncode == 0, removed.describe()
    changed = cli(home, "vault", "rotate", "--vault", vault_id, "--yes")
    assert changed.returncode == 0, changed.describe()
    assert "Not given the new key yet: User 4244" in changed.stdout, changed.describe()
    state = vault._vaults[vault_id]
    assert [user for user, grant in state["grants"].items() if grant["version"] == 2] == [me]

    # Nothing lets the third member in without a question.
    quiet = cli(home, "vault", "grants", "process", "--vault", vault_id, "--yes")
    assert _THIRD_USER not in vault._vaults[vault_id]["grants"], quiet.describe()

    # The other computer sees the change and has nothing left to do.
    settled = cli(second, "vault", "show", "--vault", vault_id, _ITEM_ID, "--reveal", "--yes")
    assert settled.returncode == 0 and "kept-value" in settled.stdout, settled.describe()
    assert "Change the vault key now" not in settled.stderr, settled.describe()
