"""Journeys: Ctrl-C at a question ends the command, says what is true and shows no traceback."""
from __future__ import annotations

import os
import signal
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, PrivateFormat

from e2e.harness.bootstrap import Sandbox
from e2e.harness.processes import require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty, _wait_reading_terminal
from e2e.journeys.custody.test_move_key_to_vault import _assert_untouched, _passphrase_account
from e2e.journeys.vault.test_identity_approval import start_team

pytestmark = [pytest.mark.e2e_pr]

NOTHING = "Stopped. Nothing was changed."


def _ctrl_c_at(
    journey: Any, home: Sandbox, servonaut_cmd: list[str], question: str, *args: str, status: int = 130,
    answers: tuple[tuple[str, str], ...] = (), key: bytes = b"\x03",
) -> str:
    """Run a command on a terminal, press Ctrl-C when *question* waits, and return what was shown.

    *answers* are the questions before it, each with what to type.
    """
    process, master = _start_on_pty(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base, size=(160, 50),
    )
    screen = _PlainText()
    try:
        deadline = time.monotonic() + 60
        for asked, typed in answers:
            assert _read_until(master, screen, lambda text: asked in text, deadline, asked), screen.text
            _wait_reading_terminal(process.pid, deadline, asked)
            os.write(master, f"{typed}\n".encode())
        assert _read_until(master, screen, lambda text: question in text, deadline, question), screen.text
        _wait_reading_terminal(process.pid, deadline, question)
        os.write(master, key)
        _read_until(master, screen, lambda _text: False, time.monotonic() + 30, "the command to end")
        code = process.wait(timeout=30)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.children.append(f"$ {' '.join(process.args)}\n[exit {code}]\n--- pty ---\n{screen.text}")
    for escape in journey.take_escapes():
        assert escape.get("target") == "open /dev/tty", escape
    assert code == status, screen.text
    for noise in ("Traceback", "KeyboardInterrupt", "never retrieved", "Exception ignored"):
        assert noise not in screen.text, screen.text
    return screen.text


@pytest.mark.timeout(300)
@pytest.mark.asyncio
async def test_ctrl_c_at_each_kind_of_vault_question(journey, fake_cloud, cli, servonaut_cmd):
    cast = await start_team(journey, fake_cloud, cli, servonaut_cmd, invited={})
    owner, vault_id = cast.owner, cast.vault_id
    version = cast.version()

    def stop(question: str, *args: str, home: Sandbox = owner, status: int = 130) -> str:
        return _ctrl_c_at(journey, home, servonaut_cmd, question, *args, status=status)

    assert NOTHING in stop("[y/N]", "vault", "rotate", "--vault", vault_id)
    assert cast.version() == version
    assert NOTHING in stop("Identity recovery key (starts with SVRK1-):", "vault", "recover")
    # Ctrl-D ends the input at a hidden question: the command stops as it does for Ctrl-C.
    ended = _ctrl_c_at(journey, owner, servonaut_cmd, "Identity recovery key (starts with SVRK1-):", "vault", "recover", key=b"\x04")
    assert NOTHING in ended and "terminal is needed" not in ended
    fake_cloud.add_user(4299, email="new@example.com", name="New")
    fresh = cast.sign_in("f", 4299)
    assert NOTHING in stop("Re-enter recovery group", "vault", "setup", home=fresh)
    assert cli(fresh, "vault", "status", "--json").returncode == 0
    assert 4299 not in cast.cloud._identities

    locked = owner.home / "locked.pem"
    locked.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        Encoding.PEM, PrivateFormat.OpenSSH, BestAvailableEncryption(b"a passphrase")))
    locked.chmod(0o600)
    said = stop("Passphrase for", "vault", "import", "ssh", "--vault", vault_id, "--path", str(locked))
    assert "Import cancelled; nothing was stored." in said

    said = stop("or press Enter to stop", "vault", "reset-identity", "--reason", "rotate")
    assert "Stopped. Nothing was reset." in said
    assert fake_cloud.vault.pending_reset(4242) is None

    assert NOTHING in stop("[y/N]", "ca", "enable", "--team", "example-team")
    # The move keeps its own word and exit status for every way of stopping it.
    assert "Cancelled." in stop("[y/N]", "memory", "move-key-to-vault", status=5)
    assert cast.version() == version
    assert Path(owner.home).is_dir()


@pytest.mark.timeout(300)
@pytest.mark.asyncio
async def test_ctrl_c_at_the_secrets_of_the_key_move(tui, seed, fake_cloud, journey, servonaut_cmd, monkeypatch):
    account = await _passphrase_account(tui, seed, fake_cloud, journey, servonaut_cmd, monkeypatch)
    home = journey.ctx.sandbox
    move = ("memory", "move-key-to-vault", "--yes")

    assert "Cancelled." in _ctrl_c_at(journey, home, servonaut_cmd, "Identity recovery key (starts with SVRK1-):", *move, status=5)
    assert "Cancelled." in _ctrl_c_at(
        journey, home, servonaut_cmd, "Memory Sync passphrase:", *move, status=5,
        answers=(("Identity recovery key (starts with SVRK1-):", account.recovery_key),),
    )
    _assert_untouched(fake_cloud, seed, account)
