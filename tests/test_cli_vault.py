"""Focused parser and command-boundary tests for ``servonaut vault``."""
from __future__ import annotations

import io
import argparse
import asyncio
import base64
import json
import sys
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from tests.format2_position import SWITCHED_ON
from servonaut.services.vault.reset_impact import ResetImpact, VaultAtStake
from servonaut.cli import vault, vault_words
from servonaut.cli.prompting import StoppedAtQuestion
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import VaultUserError, add_done_before, note_key_change, say_key_changed
from servonaut.services.vault.key_change_questions import about_recovery_key
from servonaut.services.vault.recovery_key_v2 import RecoveryKeyQuestion
from servonaut.services.vault.team_vault_client import VaultKeyChangeUnknown, VaultRecoveryUnknown
from servonaut.services.api_client import APIError
from servonaut.services.vault.pins_blob import Conflict

VAULT_ID = "5a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="subcommand")
    vault.add_vault_parser(subparsers)
    return parser


def test_vault_parser_accepts_identity_confirm() -> None:
    args = _parser().parse_args(["vault", "identity", "confirm"])

    assert vault.is_vault_command(args)
    assert args.vault_command == "identity"
    assert args.vault_identity_command == "confirm"


def test_vault_parser_requires_explicit_reveal_flag() -> None:
    args = _parser().parse_args(["vault", "show", "item-1", "--vault", VAULT_ID])

    assert args.reveal is False
    assert args.vault == VAULT_ID


def test_vault_parser_accepts_pending_device_add() -> None:
    args = _parser().parse_args(["vault", "devices", "add", "--device-name", "laptop"])

    assert args.vault_devices_command == "add"
    assert args.device_name == "laptop"


def test_vault_parser_takes_only_platform_names_the_service_accepts(capsys) -> None:
    for command in (["setup"], ["recover"], ["devices", "add"]):
        assert _parser().parse_args(["vault", *command, "--platform", "macos"]).platform == "macos"
        # What platform.system() says on a Mac: refused here, not by the service later.
        with pytest.raises(SystemExit):
            _parser().parse_args(["vault", *command, "--platform", "darwin"])
    assert "invalid choice: 'darwin'" in capsys.readouterr().err


def test_vault_status_dispatches_through_injected_service(capsys) -> None:
    class Service:
        store = SimpleNamespace(identity=SimpleNamespace(fingerprint="ab" * 32))

        async def status(self):
            return {"local_identity": "ab" * 32, "recovery_wrap": {"present": True}}

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "status"])
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert capsys.readouterr().out.strip().startswith("Your safety number: ")


def test_vault_json_redacts_revealed_value(capsys) -> None:
    class Service:
        async def show_item(self, **_kwargs):
            return {"item_id": "item-1", "value": "do-not-export"}

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "--json", "show", "item-1", "--vault", VAULT_ID, "--reveal", "--yes"])
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    output = capsys.readouterr().out
    assert "do-not-export" not in output
    assert "revealed only on terminal" in output


def test_vault_error_does_not_echo_service_message(capsys) -> None:
    class Service:
        close = MagicMock()

        async def status(self):
            raise APIError(code="invalid", message="recovery-secret", status=403)

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "status"])
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "HTTP 403" in error
    assert "recovery-secret" not in error
    Service.close.assert_called_once_with()


def test_declined_device_approval_says_why(capsys) -> None:
    from servonaut.services.vault.errors import VaultUserError

    class Service:
        close = MagicMock()

        async def approve_device(self, **_kwargs):
            raise VaultUserError("device safety number was not confirmed; registration was rejected")

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "devices", "approve", "device-1"])
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "safety number was not confirmed; registration was rejected" in error
    assert "RuntimeError" not in error


_NOT_CONFIRMED = "The request was not confirmed as rejected: start `servonaut vault devices add`"


@pytest.mark.parametrize("outcome, said", [
    ("rejected", "The request was rejected: start `servonaut vault devices add` on the other computer again."),
    ("no_answer", _NOT_CONFIRMED),
    ("refused", _NOT_CONFIRMED),
    ("not_sent", _NOT_CONFIRMED),
])
def test_ctrl_c_at_the_device_safety_number_rejects_the_request(capsys, monkeypatch, outcome, said) -> None:
    from servonaut.services.api_client import APIError
    from servonaut.services.vault.errors import VaultDeviceRejected
    from servonaut.services.vault.identity_store import IdentityStoreError

    failures = {
        "rejected": VaultDeviceRejected("registration was rejected"),
        "no_answer": ConnectionError("no route"),
        "refused": APIError(code="approval_in_progress", message="x", status=409),
        "not_sent": IdentityStoreError("the key store failed"),
    }
    answers: list[bool] = []

    def stop(_sas):
        raise StoppedAtQuestion

    class Service:
        close = MagicMock()

        async def approve_device(self, *, device_id, confirmation):
            answers.append(confirmation("063 920"))
            raise failures[outcome]

    monkeypatch.setattr(vault, "_confirm_sas", stop)
    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "devices", "approve", "device-1"])
        assert vault.handle_vault_command(args) == 130
    finally:
        vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert answers == [False]
    assert said in error
    assert "Nothing was changed" not in error


def test_rejected_pending_device_says_the_other_device_rejected_it(capsys) -> None:
    class Service:
        close = MagicMock()

        async def status(self):
            raise APIError(
                code="device_not_active", message="server-text", status=403,
                details={"status": "rejected"},
            )

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "status"])
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "the other device rejected this registration" in error
    assert "server-text" not in error


def test_device_add_polls_at_configured_interval_and_closes_runtime(monkeypatch, capsys) -> None:
    expires_at = "2030-01-01T00:00:00+00:00"

    class Service:
        config = SimpleNamespace(
            vault=SimpleNamespace(
                approval_poll_initial_seconds=2.0,
                approval_poll_max_seconds=10.0,
            )
        )
        close = MagicMock()

        def __init__(self) -> None:
            self.polls = 0
            self.finished = None

        def approval_poll_delay(self, attempt):
            return min(10.0, 2.0 * (2 ** attempt))

        async def add_device(self, **_kwargs):
            return {"identity": {"identity_id": "identity-1"}, "expires_at": expires_at}

        async def poll_pending_device(self, **_kwargs):
            self.polls += 1
            if self.polls == 1:
                return {"state": "revealed", "safety_number": "12345"}
            return {"state": "approved", "approval": {"approval_id": "approval-1"}}

        async def finish_pending_device(self, **kwargs):
            self.finished = kwargs
            return {"device_id": "device-1"}

    service = Service()
    sleep = AsyncMock()
    monkeypatch.setattr(vault.asyncio, "sleep", sleep)
    vault.set_vault_service_factory(lambda: service)
    try:
        args = _parser().parse_args(["vault", "devices", "add"])
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert sleep.await_args.args == (2.0,)
    assert service.finished == {
        "approval": {"approval_id": "approval-1"},
        "identity": {"identity_id": "identity-1"},
    }
    Service.close.assert_called_once_with()
    assert "Safety number: 12345" in capsys.readouterr().err


def test_device_add_json_is_one_redacted_document(monkeypatch, capsys) -> None:
    class Service:
        close = MagicMock()

        def approval_poll_delay(self, _attempt):
            return 0.1

        async def add_device(self, **_kwargs):
            return {"identity": {"identity_id": "identity-1"}, "expires_at": "2030-01-01T00:00:00Z"}

        async def poll_pending_device(self, **_kwargs):
            return {"state": "approved", "approval": {"approval_id": "approved-1"}}

        async def finish_pending_device(self, **_kwargs):
            return {"device_id": "device-1", "recovery_key": "never-export"}

    vault.set_vault_service_factory(Service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "devices", "add", "--json"])) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert json.loads(capsys.readouterr().out) == {
        "device_id": "device-1", "recovery_key": "[revealed only on terminal]"
    }


def test_escrow_setup_requires_one_time_recovery_confirmation_and_redacts_json(monkeypatch, capsys) -> None:
    recorded: list[str] = []

    class Service:
        close = MagicMock()

        async def refuse_closed_vault(self, **_kwargs):
            return None

        async def others_can_read(self, **_kwargs):
            return True

        async def setup_escrow(self, *, recovery_confirmation, **_kwargs):
            recovery_key = "SVTR1-ABCDE-FGHIJ"
            assert recovery_confirmation(recovery_key) is True
            return {"escrow_id": "escrow-1", "recovery_key": recovery_key}

    monkeypatch.setattr(vault, "_confirm_recovery_key", lambda key: recorded.append(key) or True)
    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(
            ["vault", "escrow", "setup", "--vault", VAULT_ID, "--label", "offline", "--json"]
        )
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    output = capsys.readouterr().out
    assert recorded == ["SVTR1-ABCDE-FGHIJ"]
    assert "SVTR1-ABCDE-FGHIJ" not in output
    assert "[revealed only on terminal]" in output
    Service.close.assert_called_once_with()


def test_a_stopped_escrow_setup_says_what_was_done_before(monkeypatch, capsys) -> None:
    stopped = VaultUserError("escrow recovery key was not confirmed")
    add_done_before(stopped, ["The old key was removed and the vault key was changed."])

    class Service:
        close = MagicMock()

        async def refuse_closed_vault(self, **_kwargs):
            return None

        async def others_can_read(self, **_kwargs):
            return True

        async def setup_escrow(self, **_kwargs):
            raise stopped

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "escrow", "setup", "--vault", VAULT_ID, "--label", "offline"])
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    first, second = capsys.readouterr().err.splitlines()[-2:]
    assert first == "The old key was removed and the vault key was changed."
    assert "escrow recovery key was not confirmed" in second


@pytest.mark.parametrize("command, method", [
    (["escrow", "setup", "--vault", VAULT_ID, "--label", "offline"], "setup_escrow"),
    (["rotate", "--vault", VAULT_ID, "--yes"], "rotate"),
], ids=["a new recovery key", "a new vault key"])
@pytest.mark.parametrize("done", [True, False], ids=["after a removal", "before anything"])
def test_ctrl_c_never_says_that_nothing_was_changed_after_a_removal(
    monkeypatch, capsys, command: list[str], method: str, done: bool,
) -> None:
    note = "The old key was removed."

    async def stopped(**_kwargs):
        stop = StoppedAtQuestion()
        if done:
            add_done_before(stop, [note])
        raise stop

    service = SimpleNamespace(
        close=MagicMock(), refuse_closed_vault=AsyncMock(return_value=None),
        others_can_read=AsyncMock(return_value=True), **{method: stopped})
    monkeypatch.setattr(vault, "_say_first_recipients", AsyncMock())
    vault.set_vault_service_factory(lambda: service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", *command])) == 130
    finally:
        vault.set_vault_service_factory(None)

    said = capsys.readouterr().err
    assert ("Nothing was changed" in said, said.count(note)) == (not done, int(done)), said
    assert ("Nothing more was changed" in said) is done


def test_setup_json_keeps_recovery_key_off_stdout(monkeypatch, capsys) -> None:
    class Service:
        close = MagicMock()

        async def setup(self, *, recovery_confirmation, **_kwargs):
            assert recovery_confirmation("SVTR1-ABCDE-FGHIJ")
            return {"device_id": "device-1", "recovery_key": "SVTR1-ABCDE-FGHIJ"}

    answers = iter(("ABCDE", "FGHIJ"))
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(vault.secrets.SystemRandom, "sample", lambda _self, _population, _count: [1, 2])
    monkeypatch.setattr("getpass.getpass", lambda *_args, **_kwargs: next(answers))
    vault.set_vault_service_factory(Service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "setup", "--json"])) == 0
    finally:
        vault.set_vault_service_factory(None)

    captured = capsys.readouterr()
    assert json.loads(captured.out) == {
        "device_id": "device-1", "recovery_key": "[revealed only on terminal]"
    }
    assert "SVTR1-ABCDE-FGHIJ" not in captured.out
    assert "SVTR1-ABCDE-FGHIJ" in captured.err


def test_exposure_rotation_requires_explicit_hosts_and_dispatches_remediation(capsys) -> None:
    class Service:
        close = MagicMock()

        async def rotate_ssh_key(self, **kwargs):
            self.kwargs = kwargs
            return {"rotated": True, "hosts": [{"server_id": "server-1", "status": "rotated"}]}

    service = Service()
    vault.set_vault_service_factory(lambda: service)
    try:
        args = _parser().parse_args(
            [
                "vault", "exposures", "--vault", VAULT_ID, "--rotate-ssh", "item-1",
                "--team", "ops", "--server", "server-1", "--server", "server-2", "--yes",
            ]
        )
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert service.kwargs == {
        "vault_id": VAULT_ID,
        "item_id": "item-1",
        "team": "ops",
        "servers": ["server-1", "server-2"],
    }
    assert "server-1" in capsys.readouterr().out
    Service.close.assert_called_once_with()


def test_personal_binding_requires_explicit_host_pins_and_dispatches(capsys) -> None:
    class Service:
        close = MagicMock()

        async def bind_personal(self, **kwargs):
            self.kwargs = kwargs
            return {"source": "servonaut_vault", "valid": True}

    service = Service()
    vault.set_vault_service_factory(lambda: service)
    try:
        args = _parser().parse_args(
            [
                "vault", "bind-personal", "--vault", VAULT_ID, "--item", "item-1",
                "--provider", "aws", "--instance-id", "i-123", "--hostname", "host.example",
                "--login", "ubuntu", "--host-key", "ssh-ed25519 AAAA", "--yes",
            ]
        )
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert service.kwargs == {
        "vault_id": VAULT_ID,
        "item_id": "item-1",
        "provider": "aws",
        "instance_id": "i-123",
        "hostname": "host.example",
        "port": 22,
        "login": "ubuntu",
        "host_keys": ["ssh-ed25519 AAAA"],
    }
    assert "now use this vault key" in capsys.readouterr().out


def test_identity_reset_polls_until_confirmed_before_runtime_closes(monkeypatch, capsys) -> None:
    class Service:
        close = MagicMock()
        reset_impact = AsyncMock(return_value=ResetImpact(has_personal_vault=False))

        def __init__(self) -> None:
            self.polls = 0

        async def reset_identity(self, *, recovery_confirmation, **_kwargs):
            assert recovery_confirmation("SVRK1-ABCDE-FGHIJ") is True
            return {"reset": {"state": "pending_reset"}, "recovery_key": "SVRK1-ABCDE-FGHIJ"}

        async def poll_reset_identity(self):
            self.polls += 1
            if self.polls == 1:
                return {"state": "pending_reset"}
            return {"state": "confirmed", "fingerprint": "fp", "device_id": "device-1"}

        def approval_poll_delay(self, attempt):
            assert attempt == 0
            return 2.0

    service = Service()
    sleep = AsyncMock()
    monkeypatch.setattr(vault, "_confirm_recovery_key", lambda _key: True)
    monkeypatch.setattr(vault.asyncio, "sleep", sleep)
    vault.set_vault_service_factory(lambda: service)
    try:
        args = _parser().parse_args(["vault", "reset-identity", "--reason", "rotate", "--yes"])
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert sleep.await_args.args == (2.0,)
    assert "Your vault identity was reset." in capsys.readouterr().out
    Service.close.assert_called_once_with()


def test_a_wait_of_hours_for_the_reset_email_keeps_going(monkeypatch, capsys) -> None:
    # Attempt 1,024 is the first whose power of two no float can hold.
    waits = 1100

    class Service:
        config = SimpleNamespace(vault=SimpleNamespace(
            approval_poll_initial_seconds=2.0, approval_poll_max_seconds=10.0,
        ))
        approval_poll_delay = VaultCommandService.approval_poll_delay
        close = MagicMock()
        reset_impact = AsyncMock(return_value=ResetImpact(has_personal_vault=False))
        polls = 0

        async def reset_identity(self, **_kwargs):
            return {"state": "pending_reset", "recovery_key": "offline-only"}

        async def poll_reset_identity(self):
            self.polls += 1
            if self.polls <= waits:
                return {"state": "pending_reset"}
            return {"state": "confirmed", "device_id": "device-1"}

    slept: list[float] = []

    async def stand_in_sleep(seconds: float) -> None:
        slept.append(seconds)

    service = Service()
    monkeypatch.setattr(vault, "_confirm_recovery_key", lambda _key: True)
    monkeypatch.setattr(vault.asyncio, "sleep", stand_in_sleep)
    vault.set_vault_service_factory(lambda: service)
    try:
        assert vault.handle_vault_command(_parser().parse_args([
            "vault", "reset-identity", "--reason", "rotate", "--yes", "--json",
        ])) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert len(slept) == waits
    assert slept[:4] == [2.0, 4.0, 8.0, 10.0] and set(slept[3:]) == {10.0}
    assert json.loads(capsys.readouterr().out) == {"state": "confirmed", "device_id": "device-1"}


def test_identity_reset_json_emits_only_confirmed_result(monkeypatch, capsys) -> None:
    class Service:
        close = MagicMock()
        reset_impact = AsyncMock(return_value=ResetImpact(has_personal_vault=False))

        def __init__(self) -> None:
            self.polls = 0

        def approval_poll_delay(self, _attempt):
            return 0.1

        async def reset_identity(self, **_kwargs):
            return {"state": "pending_reset", "recovery_key": "offline-only"}

        async def poll_reset_identity(self):
            self.polls += 1
            if self.polls == 1:
                return {"state": "pending_reset"}
            return {"state": "confirmed", "device_id": "device-1"}

    service = Service()
    monkeypatch.setattr(vault, "_confirm_recovery_key", lambda _key: True)
    monkeypatch.setattr(vault.asyncio, "sleep", AsyncMock())
    vault.set_vault_service_factory(lambda: service)
    try:
        assert vault.handle_vault_command(_parser().parse_args([
            "vault", "reset-identity", "--reason", "rotate", "--yes", "--json",
        ])) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert json.loads(capsys.readouterr().out) == {"state": "confirmed", "device_id": "device-1"}


def test_human_output_strips_terminal_control_characters() -> None:
    hostile = "safe\x1b[31mtext\x7f\x9f"

    lines = vault_words.devices([{"name": hostile, "status": "active", "device_id": hostile}])

    assert "safe[31mtext" in lines[1] and "\x1b" not in "".join(lines) and "\x9f" not in "".join(lines)


def test_recovery_proof_never_selects_the_public_format_prefix(monkeypatch) -> None:
    candidate_indices: list[int] = []
    prompts: list[str] = []
    answers = iter(("ABCDE", "FGHIJ"))

    def sample(_self, population, _count):
        candidate_indices.extend(population)
        return [1, 2]

    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(vault.secrets.SystemRandom, "sample", sample)
    monkeypatch.setattr(
        "getpass.getpass",
        lambda prompt, **_kwargs: prompts.append(prompt) or next(answers),
    )

    assert vault._confirm_recovery_key("SVRK1-ABCDE-FGHIJ")
    assert candidate_indices == [1, 2]
    assert prompts == ["Re-enter recovery group 2: ", "Re-enter recovery group 3: "]


def _ask_recovery_groups(monkeypatch, capsys, answers: list[str]) -> tuple[bool, list[str], str]:
    remaining = iter(answers)
    prompts: list[str] = []
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(vault.secrets.SystemRandom, "sample", lambda _self, _population, _count: [1, 2])
    monkeypatch.setattr(
        "getpass.getpass", lambda prompt, **_kwargs: prompts.append(prompt) or next(remaining),
    )
    confirmed = vault._confirm_recovery_key("SVRK1-ABCDE-FGHIJ")
    return confirmed, prompts, capsys.readouterr().err


def test_recovery_proof_asks_again_for_a_group_that_does_not_match(monkeypatch, capsys) -> None:
    confirmed, prompts, err = _ask_recovery_groups(monkeypatch, capsys, ["WRONG", "abcde", "fghij"])

    assert confirmed
    assert prompts == ["Re-enter recovery group 2: "] * 2 + ["Re-enter recovery group 3: "]
    assert "Group 2 does not match. Check what you wrote down and try again." in err


def test_recovery_proof_gives_up_on_a_group_after_three_tries(monkeypatch, capsys) -> None:
    confirmed, prompts, err = _ask_recovery_groups(monkeypatch, capsys, ["x", "y", "z"])

    assert confirmed is False
    assert prompts == ["Re-enter recovery group 2: "] * 3
    assert err.count("does not match") == 2


def test_recovery_proof_requires_two_secret_groups(monkeypatch) -> None:
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)

    assert vault._confirm_recovery_key("SVRK1-ABCDE") is False


def test_identity_reset_cancel_does_not_start_a_reset(monkeypatch) -> None:
    class Service:
        close = MagicMock()
        reset_impact = AsyncMock(return_value=ResetImpact(has_personal_vault=False))
        reset_identity = AsyncMock()

    monkeypatch.setattr(vault, "_confirm", lambda *_args: False)
    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "reset-identity", "--reason", "compromised"])
        assert vault.handle_vault_command(args) == 5
    finally:
        vault.set_vault_service_factory(None)

    Service.reset_identity.assert_not_awaited()
    Service.close.assert_called_once_with()


def test_bind_refuses_a_host_key_line_with_a_host_field_before_any_request(capsys) -> None:
    class Service:
        close = MagicMock()
        bind = AsyncMock()

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args([
            "vault", "bind", "server-1", "item-1", "--vault", VAULT_ID, "--team", "team-a",
            "--host-key", "[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDkr", "--yes",
        ])
        assert vault.handle_vault_command(args) == 2
    finally:
        vault.set_vault_service_factory(None)

    assert "--host-key takes one OpenSSH public key" in capsys.readouterr().err
    Service.bind.assert_not_called()


@pytest.mark.parametrize("typed", [False, True])
def test_bind_pin_host_key_also_looks_at_your_own_servers(monkeypatch, typed: bool) -> None:
    own = [{"id": "i-0123456789abcdef0", "name": "web-1", "public_ip": "9.9.9.9"}]
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: own)

    class Service:
        close = MagicMock()
        bind = AsyncMock(return_value={"source": "servonaut_vault"})

    host_key = ["--host-key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDkr"] if typed else []
    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args([
            "vault", "bind", "server-1", "item-1", "--vault", VAULT_ID, "--team", "team-a",
            "--pin-host-key", *host_key, "--yes",
        ])
        assert vault.handle_vault_command(args) == 0
    finally:
        vault.set_vault_service_factory(None)

    # Typed keys are pinned as given: the fleet is only read to find trusted ones.
    assert Service.bind.await_args.kwargs["own_rows"] == ([] if typed else own)


def test_incomplete_ssh_rotation_warns_and_exits_non_zero(capsys) -> None:
    class Service:
        close = MagicMock()
        rotate_ssh_key = AsyncMock(return_value={
            "rotated": False, "hosts": [{"server_id": "server-1", "status": "failed", "error": "x"}],
        })

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args([
            "vault", "exposures", "--vault", VAULT_ID, "--rotate-ssh", "item-1",
            "--team", "team-a", "--server", "server-1", "--yes",
        ])
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "did not finish" in error and "server-1" in error
    assert "The exposure stays open" in error


def _rotate_ssh(result: dict, capsys) -> tuple[int, str, str]:
    class Service:
        close = MagicMock()
        rotate_ssh_key = AsyncMock(return_value=result)

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args([
            "vault", "exposures", "--vault", VAULT_ID, "--rotate-ssh", "item-1",
            "--team", "team-a", "--server", "server-1", "--server", "server-2", "--yes",
        ])
        code = vault.handle_vault_command(args)
    finally:
        vault.set_vault_service_factory(None)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_rotation_stopped_before_saving_says_nothing_changed_on_the_servers(capsys) -> None:
    code, _out, err = _rotate_ssh({
        "rotated": False, "item_written": False, "public_fingerprint": "SHA256:new",
        "error": "the vault key must be rotated first",
        "hosts": [{"server_id": "server-1", "status": "new_key_removed"},
                  {"server_id": "server-2", "status": "new_key_removed"}],
    }, capsys)

    assert code == 1
    assert "did not finish (the vault key must be rotated first)." in err
    assert "Nothing changed on the servers: the old key is still in place" in err
    assert "The exposure stays open; run the rotation again once the cause is fixed." in err
    assert "remove the old key" not in err


def test_rotation_stopped_before_saving_names_the_hosts_that_kept_the_new_key(capsys) -> None:
    code, _out, err = _rotate_ssh({
        "rotated": False, "item_written": False, "public_fingerprint": "SHA256:new",
        "error": "HTTP 409, vault_rotation_required",
        "hosts": [{"server_id": "server-1", "status": "new_key_removed"},
                  {"server_id": "server-2", "status": "new_key_left", "error": "RuntimeError"}],
    }, capsys)

    assert code == 1
    assert "the unused new key (SHA256:new) could not be removed from: server-2;" in err
    assert "delete its line from authorized_keys there" in err
    assert "server-1" not in err.split("could not be removed from:")[1]
    assert "remove the old key" not in err


def test_rotation_stopped_after_saving_keeps_the_old_key_advice_with_the_reason(capsys) -> None:
    code, _out, err = _rotate_ssh({
        "rotated": False, "item_written": True, "error": "HTTP 500, server_error",
        "hosts": [{"server_id": "server-1", "status": "old_key_removed"},
                  {"server_id": "server-2", "status": "failed", "error": "EnrollmentError"}],
    }, capsys)

    assert code == 1
    assert "did not finish (HTTP 500, server_error). The exposed key may still log in to: server-2." in err
    assert "remove the old key from those servers, then run the rotation again." in err


def test_rotation_that_rotated_the_vault_key_first_says_so(capsys) -> None:
    code, out, _err = _rotate_ssh({
        "rotated": True, "vault_key_rotated": True, "item_written": True,
        "hosts": [{"server_id": "server-1", "status": "old_key_removed"}],
        "exposures": {"resolved": [], "needs_owner": False, "failed": []},
    }, capsys)

    assert code == 0
    assert "The vault key was rotated first, as the service required (usually after a member leaves)." in out


def test_rotation_refused_before_any_host_shows_the_fixed_reason(capsys) -> None:
    from servonaut.services.vault.errors import VAULT_ROTATION_NOT_PERMITTED, VaultUserError

    message = VAULT_ROTATION_NOT_PERMITTED.format(vault_id=VAULT_ID)

    class Service:
        close = MagicMock()
        rotate_ssh_key = AsyncMock(side_effect=VaultUserError(message))

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args([
            "vault", "exposures", "--vault", VAULT_ID, "--rotate-ssh", "item-1",
            "--team", "team-a", "--server", "server-1", "--yes",
        ])
        code = vault.handle_vault_command(args)
    finally:
        vault.set_vault_service_factory(None)

    err = capsys.readouterr().err
    assert code == 1
    assert f"Vault operation failed ({message})." in err
    assert f"`servonaut vault rotate --vault {VAULT_ID}`" in err and "no server was changed" in err


def test_break_glass_import_requires_a_source_network_and_vice_versa(capsys) -> None:
    class Service:
        close = MagicMock()
        import_keys = AsyncMock()

    vault.set_vault_service_factory(Service)
    try:
        without_network = _parser().parse_args(["vault", "import", "ssh", "--vault", VAULT_ID, "--path", "k", "--break-glass"])
        without_flag = _parser().parse_args(["vault", "import", "ssh", "--vault", VAULT_ID, "--path", "k", "--from-cidr", "10.0.0.0/8"])
        assert vault.handle_vault_command(without_network) == 2
        assert vault.handle_vault_command(without_flag) == 2
    finally:
        vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "needs at least one --from-cidr" in error and "only used with --break-glass" in error
    Service.import_keys.assert_not_called()


def test_vault_command_without_a_local_identity_says_how_to_get_one(capsys) -> None:
    from servonaut.services.vault.errors import NO_LOCAL_IDENTITY
    from servonaut.services.vault.team_vault_client import VaultIdentityMissingError

    class Service:
        close = MagicMock()

        async def list_vaults(self):
            raise VaultIdentityMissingError(NO_LOCAL_IDENTITY)

    vault.set_vault_service_factory(Service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "list"])) == 1
    finally:
        vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "servonaut vault setup" in error and "vault devices add" in error and "vault recover" in error


def _rotate_with(outcome: dict, capsys) -> tuple[int, str, str]:
    class Service:
        close = MagicMock()
        rotate_ssh_key = AsyncMock(return_value={
            "rotated": True, "hosts": [{"server_id": "server-1", "status": "old_key_removed"}], "exposures": outcome,
        })

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args([
            "vault", "exposures", "--vault", VAULT_ID, "--rotate-ssh", "item-1",
            "--team", "team-a", "--server", "server-1", "--yes",
        ])
        code = vault.handle_vault_command(args)
    finally:
        vault.set_vault_service_factory(None)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_completed_rotation_reports_the_resolved_exposure(capsys) -> None:
    code, out, _err = _rotate_with({"resolved": ["e-1"], "needs_owner": False, "failed": []}, capsys)

    assert code == 0
    assert "Exposure e-1 resolved as rotated." in out


def test_completed_rotation_asks_an_owner_to_resolve_when_not_allowed(capsys) -> None:
    code, _out, err = _rotate_with({"resolved": [], "needs_owner": True, "failed": []}, capsys)

    assert code == 0
    assert "Rotation done; ask an owner or admin to resolve the exposure." in err


def test_completed_rotation_with_an_unresolved_exposure_says_how_to_resolve_it(capsys) -> None:
    code, _out, err = _rotate_with(
        {"resolved": [], "needs_owner": False, "failed": [{"exposure_id": "e-1", "reason": "HTTP 500, server_error"}]},
        capsys,
    )

    assert code == 1
    assert "could not be marked resolved (HTTP 500, server_error)" in err
    assert f"servonaut vault exposures --vault {VAULT_ID} --resolve e-1 --resolution rotated" in err


def test_exposure_listing_notes_a_key_replaced_in_the_vault(capsys) -> None:
    class Service:
        close = MagicMock()
        list_exposures = AsyncMock(return_value={"data": [
            {"exposure_id": "e-1", "key_replaced": True}, {"exposure_id": "e-2", "key_replaced": False},
        ]})

    vault.set_vault_service_factory(Service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "exposures", "--vault", VAULT_ID])) == 0
    finally:
        vault.set_vault_service_factory(None)

    out = capsys.readouterr().out
    assert "Note: exposure e-1: key replaced in the vault; the old key may still be on servers." in out
    assert "exposure e-2: key replaced" not in out


def _run_vault(service_class, argv: list[str]) -> int:
    vault.set_vault_service_factory(service_class)
    try:
        return vault.handle_vault_command(_parser().parse_args(argv))
    finally:
        vault.set_vault_service_factory(None)


_CONFIRM_STEP = {"code": "confirm_identity", "message": "Confirm your vault identity: open the link.",
                 "command": "servonaut vault identity confirm", "action": "vault_confirm_identity"}


def test_vault_status_ends_with_the_next_step(capsys) -> None:
    class Service:
        async def status(self):
            return {"fingerprint": "abc", "remote": {"identity": {"trust_status": "pending_confirmation"}}}

        async def next_step(self, *, status):
            assert status["fingerprint"] == "abc"
            return _CONFIRM_STEP

    assert _run_vault(Service, ["vault", "status"]) == 0

    out = capsys.readouterr().out.splitlines()
    assert out[:2] == ["Next step: Confirm your vault identity: open the link.",
                       "  Run: servonaut vault identity confirm"]
    assert out[-1] == "This computer holds no vault keys, so it cannot show your safety number."


def test_vault_status_json_carries_the_next_step(capsys) -> None:
    class Service:
        async def status(self):
            return {"fingerprint": "abc"}

        async def next_step(self, *, status):
            return _CONFIRM_STEP

    assert _run_vault(Service, ["vault", "status", "--json"]) == 0

    assert json.loads(capsys.readouterr().out)["next_step"]["code"] == "confirm_identity"


def test_vault_status_still_works_when_the_next_step_cannot_be_read(capsys) -> None:
    class Service:
        store = SimpleNamespace(identity=SimpleNamespace(fingerprint="ab" * 32))

        async def status(self):
            return {"local_identity": "ab" * 32}

        async def next_step(self, *, status):
            raise APIError(code="server_error", message="x", status=500)

    assert _run_vault(Service, ["vault", "status"]) == 0

    out = capsys.readouterr().out
    assert "Your safety number: " in out
    assert "Next step" not in out


def test_vault_setup_says_how_to_confirm_a_new_identity(capsys) -> None:
    class Service:
        async def setup(self, **_kwargs):
            return {"identity": {"fingerprint": "abc"}, "confirmation": {"state": "pending_confirmation"}}

    assert _run_vault(Service, ["vault", "setup"]) == 0

    out = capsys.readouterr().out
    assert "Confirm your vault identity: open the link we e-mailed to you" in out
    assert "servonaut vault identity confirm" in out


def test_vault_identity_confirm_explains_an_e_mailed_link(capsys) -> None:
    class Service:
        async def confirm_identity(self):
            return {"confirmation": {"state": "email_sent", "expires_at": "2026-10-07T10:00:00Z"}}

    assert _run_vault(Service, ["vault", "identity", "confirm"]) == 0

    out = capsys.readouterr().out
    assert "We e-mailed you a new confirmation link (valid until 2026-10-07 10:00 UTC)" in out
    assert "sign in again with two-factor" in out


def test_vault_identity_confirm_reports_a_confirmed_identity(capsys) -> None:
    class Service:
        async def confirm_identity(self):
            return {"confirmation": {"state": "confirmed", "expires_at": None}}

    assert _run_vault(Service, ["vault", "identity", "confirm"]) == 0

    assert "Your vault identity is confirmed." in capsys.readouterr().out


def _encrypted_key(path, passphrase: bytes) -> str:
    """Write a passphrase-protected OpenSSH key; return its public line."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        BestAvailableEncryption, Encoding, PrivateFormat, PublicFormat,
    )

    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, BestAvailableEncryption(passphrase)))
    return key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")


class _ImportService:
    def __init__(self) -> None:
        self.imported: list[dict] = []

    async def import_keys(self, **kwargs):
        # Copy before the CLI wipes its buffer after the call.
        self.imported.append({**kwargs, "private_key": bytes(kwargs["private_key"])})
        return {"item_id": "item-1", "type": "ssh_key"}


def _run_import(service, *argv: str) -> int:
    vault.set_vault_service_factory(lambda: service)
    try:
        return vault.handle_vault_command(_parser().parse_args(["vault", "import", "ssh", "--vault", VAULT_ID, *argv]))
    finally:
        vault.set_vault_service_factory(None)


def test_import_ssh_names_the_key_file_and_bind_names_the_team(capsys) -> None:
    for argv in (
        ["vault", "import", "ssh", "--vault", VAULT_ID],
        ["vault", "bind", "server-1", "item-1", "--vault", VAULT_ID],
    ):
        try:
            _parser().parse_args(argv)
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError(f"{argv} parsed without its required option")
    err = capsys.readouterr().err
    assert "the following arguments are required: --path" in err
    assert "the following arguments are required: --team" in err


def test_import_asks_for_the_passphrase_and_stores_the_unlocked_key(tmp_path, monkeypatch, capsys) -> None:
    from servonaut.services.bw_key_import import is_encrypted_key, load_unencrypted_key

    key_path = tmp_path / "web_ed25519"
    public_line = _encrypted_key(key_path, b"correct horse")
    answers = iter(["wrong", "correct horse"])
    prompts: list[str] = []
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt, stream=None: prompts.append(prompt) or next(answers))
    service = _ImportService()

    assert _run_import(service, "--path", str(key_path)) == 0

    assert prompts == ["Passphrase for web_ed25519 (Enter to cancel): "] * 2
    assert "Wrong passphrase." in capsys.readouterr().err
    stored = service.imported[0]
    assert stored["path"] == str(key_path) and stored["source"] == "ssh"
    assert not is_encrypted_key(stored["private_key"])
    assert load_unencrypted_key(stored["private_key"]).public_key.split()[:2] == public_line.split()[:2]


def test_import_of_a_passphrase_key_outside_a_terminal_says_why(tmp_path, monkeypatch, capsys) -> None:
    key_path = tmp_path / "web_ed25519"
    _encrypted_key(key_path, b"correct horse")
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: False)
    service = _ImportService()

    assert _run_import(service, "--path", str(key_path)) == 1

    assert "this SSH key has a passphrase; run the import in a terminal to enter it" in capsys.readouterr().err
    assert service.imported == []


def test_import_cancelled_at_the_passphrase_prompt_stores_nothing(tmp_path, monkeypatch, capsys) -> None:
    key_path = tmp_path / "web_ed25519"
    _encrypted_key(key_path, b"correct horse")
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt, stream=None: "")
    service = _ImportService()

    assert _run_import(service, "--path", str(key_path)) == 5

    assert "Import cancelled; nothing was stored." in capsys.readouterr().err
    assert service.imported == []


def test_import_gives_up_after_three_wrong_passphrases(tmp_path, monkeypatch, capsys) -> None:
    key_path = tmp_path / "web_ed25519"
    _encrypted_key(key_path, b"correct horse")
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt, stream=None: "wrong")
    service = _ImportService()

    assert _run_import(service, "--path", str(key_path)) == 1

    assert "the passphrase was wrong three times; nothing was imported" in capsys.readouterr().err
    assert service.imported == []


def test_import_normalises_a_pem_key_and_reports_an_unreadable_file(tmp_path, capsys) -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    pem_path = tmp_path / "legacy.pem"
    pem_path.write_bytes(Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    service = _ImportService()

    assert _run_import(service, "--path", str(pem_path)) == 0
    assert service.imported[0]["private_key"].startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")

    assert _run_import(service, "--path", str(tmp_path / "missing")) == 1
    assert "could not import missing: Could not read file)." in capsys.readouterr().err


def test_a_vault_name_is_resolved_once_before_the_command_runs(capsys) -> None:
    calls: list[tuple[str, str]] = []

    class Service:
        async def resolve_vault_id(self, *, reference):
            calls.append(("resolve", reference))
            return VAULT_ID

        async def list_items(self, *, vault_id, include_deleted=False):
            calls.append(("items", vault_id))
            return {"data": []}

    vault.set_vault_service_factory(Service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "items", "--vault", "Personal"])) == 0
        assert vault.handle_vault_command(_parser().parse_args(["vault", "items", "--vault", VAULT_ID])) == 0
    finally:
        vault.set_vault_service_factory(None)

    assert calls == [("resolve", "Personal"), ("items", VAULT_ID), ("items", VAULT_ID)]


class _AutoBindService:
    """The vault service as ``vault auto-bind`` uses it."""

    HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

    def __init__(self) -> None:
        self.binds: list[dict] = []

    async def list_vaults(self):
        return getattr(
            self,
            "vaults",
            [{"vault_id": VAULT_ID, "label": "Personal", "kind": "personal"}],
        )

    async def resolve_vault_id(self, *, reference):
        return reference

    async def own_personal_vault_id(self, *, vaults):
        return next((row["vault_id"] for row in vaults if row.get("kind") == "personal"), None)

    async def vault_choices(self, *, team=None):
        return [{"vault_id": VAULT_ID, "label": "Personal", "kind": "personal"}]

    async def ssh_key_choices(self, *, vault_id, name_limit):
        assert (vault_id, name_limit) == (VAULT_ID, None)
        return getattr(
            self,
            "keys",
            [{"item_id": "k1", "label": "web-1", "name": "web-1.pem", "fingerprint": "SHA256:a"}],
        )

    def records_new_host_keys(self) -> bool:
        return True

    async def visit_for_host_key(self, instance, login=None, known_hosts_path=None):
        if known_hosts_path:
            host = instance.get("public_ip") or instance.get("name") or instance.get("id")
            with open(known_hosts_path, "a") as f:
                f.write(f"{host} {self.HOST_KEY}\n")
        return None

    def ssh_destination(self, instance):
        return instance.get("public_ip"), 22

    def ssh_login(self, instance):
        return "ubuntu"

    async def personal_binding(self, instance):
        return None

    async def bind_personal(self, **kwargs):
        self.binds.append(kwargs)
        return {"source": "servonaut_vault"}


def _auto_bind(monkeypatch, argv: list[str]) -> tuple[int, _AutoBindService]:
    from servonaut.services.vault import auto_bind

    service = _AutoBindService()
    servers = [
        {"id": "i-web1", "name": "web-1", "public_ip": "198.51.100.1"},
        {"id": "i-db1", "name": "db-1", "public_ip": "198.51.100.2"},
    ]
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: servers)
    monkeypatch.setattr(auto_bind, "trusted_host_keys", lambda instance, host, port: [service.HOST_KEY])
    vault.set_vault_service_factory(lambda: service)
    try:
        return vault.handle_vault_command(_parser().parse_args(["vault", "auto-bind", *argv])), service
    finally:
        vault.set_vault_service_factory(None)


def test_auto_bind_dry_run_shows_the_plan_and_binds_nothing(monkeypatch, capsys) -> None:
    code, service = _auto_bind(monkeypatch, ["--dry-run"])

    out = capsys.readouterr()
    assert code == 0 and service.binds == []
    assert "web-1: web-1.pem (by server name) ubuntu@198.51.100.1 - ready" in out.out
    assert "host key SHA256:" in out.out
    assert "db-1: No vault key" in out.out
    assert "1 of 2 servers can get a vault key." in out.err


def test_auto_bind_refuses_without_yes_when_not_interactive(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: False))
    code, service = _auto_bind(monkeypatch, [])

    assert code != 0 and service.binds == []
    assert "Refusing in a non-interactive shell without --yes" in capsys.readouterr().err


def test_auto_bind_yes_binds_the_ready_servers_and_reports_json(monkeypatch, capsys) -> None:
    code, service = _auto_bind(monkeypatch, ["--yes", "--json"])

    assert code == 0
    (bound,) = service.binds
    assert (bound["provider"], bound["instance_id"], bound["item_id"], bound["replace_existing"]) == ("aws", "i-web1", "k1", False)
    report = json.loads(capsys.readouterr().out)
    results = {server["server"]: (server["status"], server["result"]) for server in report["servers"]}
    assert results == {"web-1": ("ready", "bound"), "db-1": ("no_key", None)}


def test_auto_bind_fetch_host_keys_refuses_without_yes_when_not_interactive(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: False))
    code, service = _auto_bind(monkeypatch, ["--fetch-host-keys"])
    assert code != 0 and service.binds == []
    assert "Refusing to bind fetched host keys without confirmation. Run interactively or pass --yes to bind only verified keys." in capsys.readouterr().err


def test_auto_bind_fetch_host_keys_dry_run_fetches_and_binds_nothing(monkeypatch, capsys) -> None:
    from servonaut.services.vault import auto_bind

    servers = [
        {"id": "i-web1", "name": "web-1", "public_ip": "198.51.100.1"},
        {"id": "i-web2", "name": "web-2", "public_ip": "198.51.100.2"},
    ]
    keys = [
        {"item_id": "k1", "label": "web-1", "name": "web-1.pem", "fingerprint": "SHA256:a"},
        {"item_id": "k2", "label": "web-2", "name": "web-2.pem", "fingerprint": "SHA256:b"},
    ]
    service = _AutoBindService()
    service.keys = keys
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: servers)
    # web-1 trusted, web-2 has no trusted key
    monkeypatch.setattr(
        auto_bind, "trusted_host_keys",
        lambda inst, h, p: [service.HOST_KEY] if inst["id"] == "i-web1" else [],
    )

    async def fake_fetch(svc, rows, on_progress=None, accounts=None):
        for r in rows:
            r.status = auto_bind.FETCHED
            r.host_keys = [service.HOST_KEY]
            r.verified = False

    monkeypatch.setattr(auto_bind, "fetch_host_keys_for_rows", fake_fetch)
    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--dry-run", "--fetch-host-keys"])
        )
    finally:
        vault.set_vault_service_factory(None)

    out = capsys.readouterr()
    assert code == 0 and service.binds == []
    assert "web-1: web-1.pem" in out.out
    assert "web-2: web-2.pem" in out.out
    assert "not verified: compare with the server's console or your provider" in out.out
    assert "2 of 2 servers can get a vault key." in out.err


def test_auto_bind_fetch_host_keys_yes_binds_only_verified_rows(monkeypatch, capsys) -> None:
    from servonaut.services.vault import auto_bind

    servers = [
        {"id": "i-web1", "name": "web-1", "public_ip": "198.51.100.1"},
        {"id": "i-web2", "name": "web-2", "public_ip": "198.51.100.2"},
        {"id": "i-web3", "name": "web-3", "public_ip": "198.51.100.3"},
    ]
    keys = [
        {"item_id": "k1", "label": "web-1", "name": "web-1.pem", "fingerprint": "SHA256:a"},
        {"item_id": "k2", "label": "web-2", "name": "web-2.pem", "fingerprint": "SHA256:b"},
        {"item_id": "k3", "label": "web-3", "name": "web-3.pem", "fingerprint": "SHA256:c"},
    ]
    service = _AutoBindService()
    service.keys = keys
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: servers)
    # web-1 trusted from before
    monkeypatch.setattr(
        auto_bind, "trusted_host_keys",
        lambda inst, h, p: [service.HOST_KEY] if inst["id"] == "i-web1" else [],
    )

    # web-2 verified by AWS, web-3 unverified
    async def fake_fetch(svc, rows, on_progress=None, accounts=None):
        for r in rows:
            r.status = auto_bind.FETCHED
            r.host_keys = [service.HOST_KEY]
            if r.instance["id"] == "i-web2":
                r.verified = True
                r.verification_source = "verified by AWS console output"
            else:
                r.verified = False

    monkeypatch.setattr(auto_bind, "fetch_host_keys_for_rows", fake_fetch)
    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--yes", "--fetch-host-keys"])
        )
    finally:
        vault.set_vault_service_factory(None)

    out = capsys.readouterr()
    assert code == 0
    # web-1 (trusted) and web-2 (verified) bound; web-3 (unverified) skipped
    bound_ids = [b["instance_id"] for b in service.binds]
    assert bound_ids == ["i-web1", "i-web2"]
    assert "Skipped 1 unverified server: run without --yes to check their fingerprints." in out.err


def test_auto_bind_fetch_host_keys_interactive_confirm_binds_all_when_confirmed(monkeypatch, capsys) -> None:
    from servonaut.services.vault import auto_bind

    servers = [
        {"id": "i-web1", "name": "web-1", "public_ip": "198.51.100.1"},
        {"id": "i-web2", "name": "web-2", "public_ip": "198.51.100.2"},
    ]
    keys = [
        {"item_id": "k1", "label": "web-1", "name": "web-1.pem", "fingerprint": "SHA256:a"},
        {"item_id": "k2", "label": "web-2", "name": "web-2.pem", "fingerprint": "SHA256:b"},
    ]
    service = _AutoBindService()
    service.keys = keys
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: servers)
    monkeypatch.setattr(
        auto_bind, "trusted_host_keys",
        lambda inst, h, p: [service.HOST_KEY] if inst["id"] == "i-web1" else [],
    )

    async def fake_fetch(svc, rows, on_progress=None, accounts=None):
        for r in rows:
            r.status = auto_bind.FETCHED
            r.host_keys = [service.HOST_KEY]
            r.verified = False

    monkeypatch.setattr(auto_bind, "fetch_host_keys_for_rows", fake_fetch)
    # TTY with "y" response
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True, readline=lambda: "y\n"))
    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--fetch-host-keys"])
        )
    finally:
        vault.set_vault_service_factory(None)

    out = capsys.readouterr()
    assert code == 0
    bound_ids = [b["instance_id"] for b in service.binds]
    assert bound_ids == ["i-web1", "i-web2"]
    assert "Bound vault keys to 2 of 2 servers." in out.err


def test_auto_bind_fetch_host_keys_yes_reports_skipped_in_json(monkeypatch, capsys) -> None:
    from servonaut.services.vault import auto_bind

    servers = [
        {"id": "i-web1", "name": "web-1", "public_ip": "198.51.100.1"},
        {"id": "i-web2", "name": "web-2", "public_ip": "198.51.100.2"},
    ]
    keys = [
        {"item_id": "k1", "label": "web-1", "name": "web-1.pem", "fingerprint": "SHA256:a"},
        {"item_id": "k2", "label": "web-2", "name": "web-2.pem", "fingerprint": "SHA256:b"},
    ]
    service = _AutoBindService()
    service.keys = keys
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: servers)
    monkeypatch.setattr(
        auto_bind, "trusted_host_keys",
        lambda inst, h, p: [service.HOST_KEY] if inst["id"] == "i-web1" else [],
    )

    async def fake_fetch(svc, rows, on_progress=None, accounts=None):
        for r in rows:
            r.status = auto_bind.FETCHED
            r.host_keys = [service.HOST_KEY]
            r.verified = False

    monkeypatch.setattr(auto_bind, "fetch_host_keys_for_rows", fake_fetch)
    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--yes", "--fetch-host-keys", "--json"])
        )
    finally:
        vault.set_vault_service_factory(None)

    out = capsys.readouterr()
    assert code == 0
    report = json.loads(out.out)
    by_name = {s["server"]: s for s in report["servers"]}
    assert by_name["web-1"]["result"] == "bound"
    assert by_name["web-2"]["skipped"] == "not verified"


def test_auto_bind_prints_fetch_error_and_mismatch_detail(capsys) -> None:
    row_err = SimpleNamespace(
        instance={"id": "i-1", "name": "web-err"},
        match=SimpleNamespace(item_id="k1", name="k1.pem", matched_by="server name", ambiguous=False),
        login="ubuntu",
        host="198.51.100.1",
        port=22,
        host_keys=[],
        ready=False,
        status="fetch_failed",
        status_text="could not connect: timed out",
        fetch_error="timed out after 10s",
        result=None,
    )
    row_mismatch = SimpleNamespace(
        instance={"id": "i-2", "name": "web-mismatch"},
        match=SimpleNamespace(item_id="k2", name="k2.pem", matched_by="server name", ambiguous=False),
        login="ubuntu",
        host="198.51.100.2",
        port=22,
        host_keys=[],
        ready=False,
        status="host_key_mismatch",
        status_text="host key mismatch",
        mismatch_detail="differs from AWS console fingerprints",
        result=None,
    )
    vault._print_auto_bind([row_err, row_mismatch], results=False)
    out = capsys.readouterr().out
    assert "fetch error: timed out after 10s" in out
    assert "mismatch: differs from AWS console fingerprints" in out


def test_auto_bind_fetch_error_not_duplicated_when_in_status_text(capsys) -> None:
    from servonaut.cli import vault
    from servonaut.services.vault.auto_bind import FETCH_FAILED, HOST_KEY_MISMATCH, AutoBindRow, KeyMatch

    row_err = AutoBindRow(
        instance={"id": "i-1", "name": "web-1"},
        status=FETCH_FAILED,
        match=KeyMatch(item_id="k1", name="k1.pem", matched_by="server name"),
        login="ubuntu",
        host="198.51.100.1",
        fetch_error="ssh: connect to host 198.51.100.1 port 22: Connection refused",
    )
    row_mismatch = AutoBindRow(
        instance={"id": "i-2", "name": "web-2"},
        status=HOST_KEY_MISMATCH,
        match=KeyMatch(item_id="k2", name="k2.pem", matched_by="server name"),
        login="ubuntu",
        host="198.51.100.2",
        mismatch_detail="The server answered with a different host key than AWS recorded at first boot: do not bind, check the server.",
    )
    vault._print_auto_bind([row_err, row_mismatch], results=False)
    out = capsys.readouterr().out
    assert "Could not fetch host key: ssh: connect to host 198.51.100.1 port 22: Connection refused" in out
    assert "fetch error:" not in out
    assert "The server answered with a different host key than AWS recorded at first boot: do not bind, check the server." in out
    assert "mismatch:" not in out


def test_auto_bind_fetch_host_keys_builds_account_registry_and_calls_client_factory(monkeypatch, capsys) -> None:
    from unittest.mock import MagicMock
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from servonaut.services.vault import auto_bind
    from servonaut.services.vault.ec2_host_keys import BEGIN_KEYS, END_KEYS

    server = {
        "id": "i-web1",
        "name": "web-1",
        "public_ip": "198.51.100.1",
        "provider": "aws",
        "account": "prod-acc",
        "region": "us-east-1",
    }
    priv = ed25519.Ed25519PrivateKey.generate()
    key_openssh = priv.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode("ascii")
    keys = [{"item_id": "k1", "label": "web-1", "name": "web-1.pem", "fingerprint": "SHA256:a"}]

    service = _AutoBindService()
    service.keys = keys

    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [server])
    monkeypatch.setattr(auto_bind, "trusted_host_keys", lambda inst, h, p: [])

    mock_client = MagicMock()
    # botocore returns the base64-decoded console output text directly in Output
    mock_client.get_console_output.return_value = {
        "Output": f"console boot\n{BEGIN_KEYS}\n{key_openssh}\n{END_KEYS}\n"
    }
    mock_factory = MagicMock()
    mock_factory.client.return_value = mock_client
    mock_accounts = MagicMock()
    mock_accounts.aws_client_factory.return_value = mock_factory

    monkeypatch.setattr(
        "servonaut.services.accounts.headless.build_account_registry",
        lambda cfg: mock_accounts,
    )

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--dry-run", "--fetch-host-keys"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0
    mock_accounts.aws_client_factory.assert_called_once_with("prod-acc")
    mock_factory.client.assert_called_once_with("ec2", "us-east-1")
    mock_client.get_console_output.assert_called_once_with(InstanceId="i-web1")
    out = capsys.readouterr().out
    assert "verified by AWS console output" in out


def test_auto_bind_fetch_host_keys_when_registry_fails_reports_not_verified_and_never_calls_boto3(monkeypatch, caplog, capsys) -> None:
    import logging
    from unittest.mock import MagicMock
    from servonaut.services.vault import auto_bind

    server = {
        "id": "i-web1",
        "name": "web-1",
        "public_ip": "198.51.100.1",
        "provider": "aws",
        "account": "prod-acc",
        "region": "us-east-1",
    }
    keys = [{"item_id": "k1", "label": "web-1", "name": "web-1.pem", "fingerprint": "SHA256:a"}]

    service = _AutoBindService()
    service.keys = keys

    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [server])

    calls = 0

    def fake_trusted(inst, h, p):
        nonlocal calls
        calls += 1
        return [] if calls <= 1 else [service.HOST_KEY]

    monkeypatch.setattr(auto_bind, "trusted_host_keys", fake_trusted)
    monkeypatch.setattr(auto_bind, "read_host_keys_from_file", lambda *args, **kwargs: [service.HOST_KEY])

    def bad_registry(cfg):
        raise RuntimeError("cannot initialize account store")

    monkeypatch.setattr("servonaut.services.accounts.headless.build_account_registry", bad_registry)

    mock_boto = MagicMock()
    monkeypatch.setattr("boto3.client", mock_boto, raising=False)
    monkeypatch.setattr("boto3.Session", mock_boto, raising=False)

    vault.set_vault_service_factory(lambda: service)
    with caplog.at_level(logging.DEBUG):
        try:
            code = vault.handle_vault_command(
                _parser().parse_args(["vault", "auto-bind", "--dry-run", "--fetch-host-keys"])
            )
        finally:
            vault.set_vault_service_factory(None)

    assert code == 0
    assert mock_boto.call_count == 0
    assert any("Failed to build account registry" in record.message for record in caplog.records)
    out = capsys.readouterr().out
    assert "not verified" in out


def test_auto_bind_team_resolves_team_vault_and_binds_shared_servers(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock
    from servonaut.services.vault import auto_bind

    shared_server = {
        "id": "srv-1",
        "name": "dev-box",
        "hostname": "198.51.100.2",
        "is_shared": True,
        "team_slug": "devs",
        "login_user": "ubuntu",
    }
    keys = [{"item_id": "k-dev", "label": "dev-box", "name": "dev-box.pem", "fingerprint": "SHA256:dev"}]

    service = _AutoBindService()
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": "tv-devs", "kind": "team", "team": {"slug": "devs"}, "my_grant": {"sealed_key": "s1"}},
    ])
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "admin", "name": "Devs"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[shared_server])
    service.ssh_key_choices = AsyncMock(return_value=keys)
    service.bind = AsyncMock(return_value={"source": "servonaut_vault"})

    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [shared_server])
    monkeypatch.setattr(auto_bind, "trusted_host_keys", lambda inst, h, p: [service.HOST_KEY])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0
    service.bind.assert_awaited_once_with(
        vault_id="tv-devs",
        server="srv-1",
        item_id="k-dev",
        team="devs",
        login="ubuntu",
        pin_host_key=False,
        host_keys=[service.HOST_KEY],
        replace_existing=False,
    )
    out = capsys.readouterr()
    assert "Bound vault keys to 1 of 1 servers." in out.err


def test_auto_bind_team_no_vault_returns_error(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock

    service = _AutoBindService()
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": VAULT_ID, "kind": "personal", "label": "Personal"},
    ])
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "admin", "name": "devs"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 1
    assert "You have no team vault for devs yet: run `servonaut vault create --team devs`." in capsys.readouterr().err


def test_auto_bind_team_vault_waiting_for_grant_approval_returns_error(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock

    service = _AutoBindService()
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": "tv-devs", "kind": "team", "team": {"slug": "devs"}, "my_grant": None},
    ])
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "admin", "name": "Devs"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 1
    assert "Your access to the team vault for Devs is still waiting for approval." in capsys.readouterr().err


def test_auto_bind_team_dry_run_and_json(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock
    from servonaut.services.vault import auto_bind

    shared_server = {
        "id": "srv-1",
        "name": "dev-box",
        "hostname": "198.51.100.2",
        "is_shared": True,
        "team_slug": "devs",
        "login_user": "ubuntu",
    }
    keys = [{"item_id": "k-dev", "label": "dev-box", "name": "dev-box.pem", "fingerprint": "SHA256:dev"}]

    service = _AutoBindService()
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": "tv-devs", "kind": "team", "team": {"slug": "devs"}, "my_grant": {"sealed_key": "s1"}},
    ])
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "admin", "name": "Devs"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[shared_server])
    service.ssh_key_choices = AsyncMock(return_value=keys)
    service.bind = AsyncMock(return_value={"source": "servonaut_vault"})

    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [shared_server])
    monkeypatch.setattr(auto_bind, "trusted_host_keys", lambda inst, h, p: [service.HOST_KEY])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--dry-run", "--json"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0
    assert service.bind.call_count == 0
    report = json.loads(capsys.readouterr().out)
    assert report["vault_id"] == "tv-devs"
    assert len(report["servers"]) == 1
    assert report["servers"][0]["server"] == "dev-box"
    assert report["servers"][0]["team"] == "devs"
    assert report["servers"][0]["status"] == "ready"


def test_auto_bind_team_loads_shared_servers_via_team_service(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock
    from servonaut.services.vault import auto_bind

    shared_server = {
        "id": "srv-remote",
        "name": "api-box",
        "hostname": "198.51.100.5",
        "is_shared": True,
        "team_slug": "devs",
        "login": "ubuntu",
    }
    keys = [{"item_id": "k-api", "label": "api-box", "name": "api-box.pem", "fingerprint": "SHA256:api"}]

    service = _AutoBindService()
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": "tv-devs", "kind": "team", "team": {"slug": "devs"}, "my_grant": {"sealed_key": "s1"}},
    ])
    service.ssh_key_choices = AsyncMock(return_value=keys)
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "admin", "name": "Devs"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[shared_server])

    own_server = {"id": "i-local", "name": "web-local", "public_ip": "198.51.100.1"}
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [own_server])
    monkeypatch.setattr(auto_bind, "trusted_host_keys", lambda inst, h, p: [service.HOST_KEY])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--dry-run", "--json"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert len(report["servers"]) == 1
    assert report["servers"][0]["server"] == "api-box"


def test_auto_bind_team_matches_shared_server_through_own_key_pair(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock
    from servonaut.services.vault import auto_bind

    shared_server = {
        "id": "srv-1",
        "instance_id": "i-own1",
        "name": "server-1",
        "hostname": "198.51.100.1",
        "is_shared": True,
        "team_slug": "devs",
        "login": "ubuntu",
    }
    keys = [{"item_id": "k-ops", "label": "ops-key", "name": "ops-key.pem", "fingerprint": "SHA256:ops"}]

    service = _AutoBindService()
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": "tv-devs", "kind": "team", "team": {"slug": "devs"}, "my_grant": {"sealed_key": "s1"}},
    ])
    service.ssh_key_choices = AsyncMock(return_value=keys)
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "admin", "name": "Devs"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[shared_server])

    own_server = {"id": "i-own1", "name": "edge-1", "key_name": "ops-key", "public_ip": "198.51.100.1"}
    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [own_server])
    monkeypatch.setattr(auto_bind, "trusted_host_keys", lambda inst, h, p: [service.HOST_KEY])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--dry-run", "--json"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert len(report["servers"]) == 1
    assert report["servers"][0]["server"] == "server-1"
    assert report["servers"][0]["key_name"] == "ops-key.pem"
    assert report["servers"][0]["matched_by"] == "key pair"



def test_auto_bind_team_refuses_member_role(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock

    service = _AutoBindService()
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "member", "name": "Devs"}])
    service.bind = AsyncMock()

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 1
    assert "Only team owners and admins can bind vault keys for Devs." in capsys.readouterr().err
    assert service.bind.call_count == 0


def test_auto_bind_team_list_teams_failure_uses_failure_reason(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock
    from servonaut.services.api_client import APIError

    service = _AutoBindService()
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(side_effect=APIError(code="forbidden", message="Forbidden", status=403))

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 1
    err = capsys.readouterr().err
    assert "Could not load your teams (HTTP 403, forbidden)." in err


def test_auto_bind_team_unknown_team_returns_error(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock

    service = _AutoBindService()
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "other", "role": "admin"}])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 1
    assert "You are not in a team called devs." in capsys.readouterr().err


def test_auto_bind_team_shared_servers_failure_returns_error(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock

    service = _AutoBindService()
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "devs", "role": "admin"}])
    service.teams.list_shared_servers = AsyncMock(side_effect=RuntimeError("network timeout"))

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "devs", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 1
    assert "Could not load shared servers for devs" in capsys.readouterr().err


def test_auto_bind_team_with_personal_vault_refused(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock

    service = _AutoBindService()
    service.resolve_vault_id = AsyncMock(return_value=VAULT_ID)
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": VAULT_ID, "kind": "personal", "label": "Personal"},
        {"vault_id": "tv-ops", "kind": "team", "team": {"slug": "ops"}},
    ])
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "ops", "role": "admin"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[])
    service.bind = AsyncMock()

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "ops", "--vault", "Personal keys", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 1
    err = capsys.readouterr().err
    assert '"Personal keys" is not ops\'s team vault: leave out --vault to use the team\'s vault.' in err
    assert service.bind.call_count == 0


def test_auto_bind_team_with_matching_team_vault_accepted(monkeypatch, capsys) -> None:
    from unittest.mock import AsyncMock, MagicMock
    from servonaut.services.vault import auto_bind

    shared_server = {
        "id": "srv-ops",
        "name": "ops-box",
        "hostname": "198.51.100.3",
        "is_shared": True,
        "team_slug": "ops",
        "login_user": "ubuntu",
    }
    keys = [{"item_id": "k-ops", "label": "ops-box", "name": "ops-box.pem", "fingerprint": "SHA256:ops"}]

    service = _AutoBindService()
    service.list_vaults = AsyncMock(return_value=[
        {"vault_id": "tv-ops", "kind": "team", "team": {"slug": "ops"}},
    ])
    service.teams = MagicMock()
    service.teams.list_teams = AsyncMock(return_value=[{"slug": "ops", "role": "owner", "name": "Ops"}])
    service.teams.list_shared_servers = AsyncMock(return_value=[shared_server])
    service.ssh_key_choices = AsyncMock(return_value=keys)
    service.bind = AsyncMock(return_value={"source": "servonaut_vault"})

    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [shared_server])
    monkeypatch.setattr(auto_bind, "trusted_host_keys", lambda inst, h, p: [service.HOST_KEY])

    vault.set_vault_service_factory(lambda: service)
    try:
        code = vault.handle_vault_command(
            _parser().parse_args(["vault", "auto-bind", "--team", "ops", "--vault", "tv-ops", "--yes"])
        )
    finally:
        vault.set_vault_service_factory(None)

    assert code == 0
    service.bind.assert_awaited_once()



def _vault_record(name, kind, vault_id, team=None, items=0):
    """A vault as the service lists it, with the signed material a person never needs to read."""
    return {
        "vault_id": vault_id, "kind": kind, "name": name, "team": team,
        "counts": {"items": items, "open_exposures": 0, "pending_recipients": 0},
        "my_grant": {"sealed_private_key": "c2VhbGVk", "signature": "c2lnbmF0dXJl"},
        "versions": [{"version": 1, "signature": "c2lnbmF0dXJl", "creator_identity_id": "creator-1"}],
    }


TEAM_VAULT_ID = "6b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e"  # synthetic fixture  leak-guard:allow


def _run_with(service, argv):
    vault.set_vault_service_factory(lambda: service)
    try:
        return vault.handle_vault_command(_parser().parse_args(argv))
    finally:
        vault.set_vault_service_factory(None)


def test_vault_list_shows_one_line_per_vault(capsys) -> None:
    service = SimpleNamespace(list_vaults=AsyncMock(return_value=[
        _vault_record("Personal", "personal", VAULT_ID, items=2),
        _vault_record("Team vault", "team", TEAM_VAULT_ID, team={"slug": "example-team"}),
    ]))

    assert _run_with(service, ["vault", "list"]) == 0

    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["Name", "Kind", "State", "Items", "Open", "exposures", "Vault", "ID"]
    assert lines[1].split() == ["Personal", "personal", "open", "2", "0", VAULT_ID]
    assert lines[2].split() == ["Team", "vault", "team", "example-team", "open", "0", "0", TEAM_VAULT_ID]
    assert len(lines) == 3


def test_vault_list_says_which_vaults_cannot_be_opened(capsys) -> None:
    personal = {**_vault_record("Personal", "personal", VAULT_ID), "my_grant": None,
                "access_recovery": {"state": "locked_out"}}
    team = {**_vault_record("Team vault", "team", TEAM_VAULT_ID, team={"slug": "example-team"}),
            "my_grant": None, "my_role": "owner",
            "access_recovery": {"state": "held_by_member", "member_user_ids": [7]}}
    service = SimpleNamespace(list_vaults=AsyncMock(return_value=[personal, team]))

    assert _run_with(service, ["vault", "list"]) == 0

    lines = capsys.readouterr().out.splitlines()
    assert "cannot be opened" in lines[1]
    assert "held by a member" in lines[2]


@pytest.mark.parametrize("capabilities, named", [(["discard_vault"], True), ([], False)])
def test_vault_status_names_start_over_only_when_the_service_can_remove_a_vault(
    capsys, capabilities, named,
) -> None:
    status = {"remote": {"identity": {"trust_status": "confirmed"}, "pending_reset": None},
              "local_identity": "local-fingerprint"}
    vaults = [{"vault_id": VAULT_ID, "kind": "personal", "my_grant": None,
               "access_recovery": {"state": "locked_out"}, "capabilities": capabilities}]
    facade = SimpleNamespace(
        list_vaults=AsyncMock(return_value=vaults), can_create_personal_vault=lambda: True,
        add_holder_names=AsyncMock(return_value=vaults), vaults=None,
    )

    async def next_step(status):
        return await VaultCommandService.next_step(facade, status)

    service = SimpleNamespace(status=AsyncMock(return_value=status), next_step=next_step)

    assert _run_with(service, ["vault", "status"]) == 0

    out = capsys.readouterr().out
    assert "Next step: Your personal vault cannot be opened any more" in out
    assert ("Run: servonaut vault start-over" in out) is named
    assert ("start-over" in out) is named


def test_vault_list_without_vaults_says_how_to_create_one(capsys) -> None:
    assert _run_with(SimpleNamespace(list_vaults=AsyncMock(return_value=[])), ["vault", "list"]) == 0

    assert capsys.readouterr().out.strip() == "You have no vaults yet: run `servonaut vault create`."


def test_vault_list_json_keeps_the_full_records(capsys) -> None:
    record = _vault_record("Personal", "personal", VAULT_ID)
    assert _run_with(SimpleNamespace(list_vaults=AsyncMock(return_value=[record])), ["vault", "list", "--json"]) == 0

    assert json.loads(capsys.readouterr().out) == [record]


def test_vault_create_names_the_vault_and_the_next_step(capsys) -> None:
    created = _vault_record("Personal", "personal", VAULT_ID)
    service = SimpleNamespace(create_vault=AsyncMock(return_value=created))

    assert _run_with(service, ["vault", "create", "--name", "Personal"]) == 0

    assert capsys.readouterr().out.splitlines() == [
        f'Created your personal vault "Personal" (ID {VAULT_ID}).',
        f"Next: import an SSH key with `servonaut vault import ssh --vault {VAULT_ID} --path ~/.ssh/<key>`.",
    ]


def test_vault_create_by_a_reported_identity_points_to_the_status(capsys) -> None:
    refused = APIError(code="identity_compromised", message="Identity is compromised", status=409)
    service = SimpleNamespace(create_vault=AsyncMock(side_effect=refused))

    assert _run_with(service, ["vault", "create", "--name", "Personal"]) == 1

    said = capsys.readouterr().err
    assert "`servonaut vault status`" in said and "try again" not in said


def test_vault_create_for_a_team_names_the_team(capsys) -> None:
    created = _vault_record("Team vault", "team", TEAM_VAULT_ID, team={"slug": "example-team"})
    service = SimpleNamespace(create_vault=AsyncMock(return_value=created))

    assert _run_with(service, ["vault", "create", "--team", "example-team", "--name", "Team vault"]) == 0

    first = capsys.readouterr().out.splitlines()[0]
    assert first == f'Created the team vault "Team vault" for example-team (ID {TEAM_VAULT_ID}).'


def test_vault_grants_process_says_what_happened(capsys) -> None:
    results = [{
        "accepted": [{"recipient_user_id": 7, "recipient_identity_id": "identity-7"}],
        "skipped": [],
        "pending_confirmation": [{"user_id": 8, "identity_id": "identity-8", "safety_number": "12345",
                                  "identity_changed": False}],
    }]
    service = SimpleNamespace(process_grants=AsyncMock(return_value=results))

    assert _run_with(service, ["vault", "grants", "process", "--yes"]) == 0

    out = capsys.readouterr().out
    assert out.strip() == "Granted access to 1 member. 1 member still needs approval before getting access."
    assert "identity-7" not in out


def _real_grant_service(*, member_status: str = "identity_changed"):
    """A facade whose grant run is the real processor over a real client and real pins.

    The owner pinned user 3's former identity; the roster now lists a new
    grantable one. Only the signed transport is faked.
    """
    from servonaut.services.vault import crypto
    from servonaut.services.vault.grant_processor import GrantProcessor
    from servonaut.services.vault.roster_pins import RosterPins
    from servonaut.services.vault.team_vault_client import TeamVaultClient
    from tests.services.vault.fake_state import FakeState

    def identity(seed: bytes, enc: bytes, identity_id: str, user_id: int) -> dict:
        sig, enc_public = crypto.public_from_seed(seed), crypto.x25519_public(enc)
        return {
            "identity_id": identity_id, "user_id": user_id, "grantable": True,
            "sig_public_key": base64.b64encode(sig).decode(),
            "enc_public_key": base64.b64encode(enc_public).decode(),
            "fingerprint": crypto.identity_fingerprint(sig, enc_public).hex(),
            "self_signature": base64.b64encode(crypto.self_signature(seed, identity_id, user_id, sig, enc_public)).decode(),
        }

    owner_id = "11111111-1111-4111-8111-111111111111"
    member_id = "55555555-5555-4555-8555-555555555555"
    former_id = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow — neutral placeholder id
    owner_seed, owner_enc = b"a" * 32, b"b" * 32
    owner = identity(owner_seed, owner_enc, owner_id, 1)
    member = identity(b"e" * 32, b"f" * 32, member_id, 3)
    former = identity(b"g" * 32, b"h" * 32, former_id, 3)
    vault_id, scope = "22222222-2222-4222-8222-222222222222", "team:33333333-3333-4333-8333-333333333333"
    vault_public, vault_secret = crypto.x25519_public(b"v" * 32), b"v" * 32
    version_message = crypto.version_message(vault_id, scope, 1, vault_public, crypto.ZERO_HASH, owner_id)
    version_signature = crypto.sign(owner_seed, version_message)
    sealed = crypto.seal(vault_secret, crypto.x25519_public(owner_enc))
    vault = {
        "vault_id": vault_id, "kind": "team", "scope": scope, "current_version": 1, "name": "Team vault",
        "versions": [{
            "version": 1, "public_key": base64.b64encode(vault_public).decode(),
            "prev_hash": base64.b64encode(crypto.ZERO_HASH).decode(),
            "record_hash": base64.b64encode(crypto.record_hash(version_message, version_signature)).decode(),
            "creator_identity_id": owner_id, "signature": base64.b64encode(version_signature).decode(),
        }],
        "identities": {owner_id: owner, member_id: member},
        "roster": [
            {"user_id": 1, "role": "owner", "status": "granted", "identity": owner},
            {"user_id": 3, "role": "member", "status": member_status, "identity": member,
             "display_name": "Member Two", "email": "member@example.com"},
        ],
        "my_grant": {
            "version": 1, "sealed_private_key": base64.b64encode(sealed).decode(), "granter_identity_id": owner_id,
            "signature": base64.b64encode(crypto.sign(owner_seed, crypto.grant_message(
                vault_id, scope, 1, vault_public, 1, owner_id, bytes.fromhex(owner["fingerprint"]), sealed, owner_id,
            ))).decode(),
        },
    }
    local = SimpleNamespace(
        identity_id=owner_id, user_id=1, signing_seed=owner_seed,
        encryption_secret_key=owner_enc, fingerprint=owner["fingerprint"],
    )
    pin_data: dict[str, str] = {}
    pins = RosterPins(lambda: pin_data, lambda value: pin_data.update(value))
    pins.observe(former)
    client = TeamVaultClient(
        None, SimpleNamespace(identity=local), pins,
        FakeState(
            pins=lambda: pin_data, record_item_revision=lambda *_: None,
            ask_before_access=lambda _vault_id: None, confirm_access=lambda *_: None,
            record_vault_head=lambda *_, **__: None,
        ),
    )
    client._signed = AsyncMock(return_value={"accepted": [], "skipped": []})
    processor = GrantProcessor(client)

    async def process_grants(*, vault_id=None, interactive=False, approval=None):
        return [await processor.process_auto_grants(vault, approval=approval)]

    return SimpleNamespace(process_grants=process_grants), client, pins, member, former


def test_vault_grants_process_reports_a_changed_identity_as_pending_not_as_a_failure(capsys) -> None:
    # Regression: verify_vault raised IdentityPinChangedError for a member who
    # set up a new identity, so the whole command failed with exit 1.
    service, client, pins, member, former = _real_grant_service()

    assert _run_with(service, ["vault", "grants", "process", "--yes"]) == 0

    captured = capsys.readouterr()
    assert captured.out.startswith(
        "1 member still needs approval before getting access (1 with a changed vault identity)."
    )
    assert "Vault operation failed" not in captured.err
    client._signed.assert_not_awaited()
    assert pins.is_pinned(former)
    assert not pins.is_pinned(member)


def test_vault_grants_process_says_a_granted_member_with_a_changed_identity_needs_approval(capsys) -> None:
    service, client, pins, member, _former = _real_grant_service(member_status="granted")

    assert _run_with(service, ["vault", "grants", "process", "--yes"]) == 0

    out = capsys.readouterr().out
    assert out.startswith("1 member has a changed vault identity that needs approval.")
    assert "waiting for access" not in out and "before getting access" not in out
    client._signed.assert_not_awaited()
    assert not pins.is_pinned(member)


def test_auto_bind_notes_print_under_their_server_and_go_in_the_json(capsys) -> None:
    from servonaut.cli import vault
    from servonaut.services.vault.auto_bind import READY, AutoBindRow, KeyMatch

    note = "The key file set for this server (web-1-new.pem) is not in this vault: import it."
    row = AutoBindRow(
        instance={"id": "i-1", "name": "web-1"},
        status=READY,
        match=KeyMatch(item_id="k1", name="kp-a", matched_by="key pair"),
        login="ubuntu",
        host="198.51.100.1",
        notes=[note],
    )
    vault._print_auto_bind([row], results=False)

    assert f"    note: {note}" in capsys.readouterr().out
    assert vault._auto_bind_record(row)["notes"] == [note]


def test_auto_bind_output_says_where_the_login_comes_from(capsys) -> None:
    from servonaut.cli import vault
    from servonaut.services.vault.auto_bind import READY, AutoBindRow, KeyMatch

    row = AutoBindRow(
        instance={"id": "i-1", "name": "web-1"},
        status=READY,
        match=KeyMatch(item_id="k1", name="web-1", matched_by="server name"),
        login="deploy",
        login_source="connection rule",
        host="198.51.100.1",
    )
    vault._print_auto_bind([row], results=False)

    assert "web-1: web-1 (by server name) deploy@198.51.100.1 (login from connection rule) - ready" in (
        capsys.readouterr().out
    )
    assert vault._auto_bind_record(row)["login_source"] == "connection rule"


class _Tty:
    """A terminal on stdin that answers *answer*."""

    def __init__(self, answer: str, *, tty: bool = True) -> None:
        self.answer = answer
        self.tty = tty
        self.asked = 0

    def isatty(self) -> bool:
        return self.tty

    def readline(self) -> str:
        self.asked += 1
        return self.answer


_PENDING_MEMBER = {
    "user_id": 8, "display_name": "Member Two", "email": "member@example.com", "role": "member",
    "status": "identity_changed",
}


def _grants_service(decisions: list) -> SimpleNamespace:
    """A facade whose grant run asks *approval* about one member, as GrantProcessor does."""

    async def process_grants(*, vault_id=None, interactive=False, approval=None, key_change=None):
        # The question about a key change goes only with a run that asks, and only with the newer format.
        assert key_change is None or (SWITCHED_ON and approval is not None)
        if approval is not None:
            decisions.append(approval(_PENDING_MEMBER, "12345 67890", True))
        else:
            decisions.append(("not asked", interactive))
        return [{"accepted": [], "skipped": [], "pending_confirmation": []}]

    return SimpleNamespace(process_grants=process_grants)


@pytest.mark.parametrize("answer, approved", [("y\n", True), ("yes\n", True), ("n\n", False), ("\n", False)])
def test_vault_grants_process_asks_on_a_terminal_and_approves_only_on_yes(
    monkeypatch, capsys, answer, approved,
) -> None:
    # Regression: the approval callback always declined, so a member who
    # needed a local approval stayed "still needs approval" forever.
    stdin = _Tty(answer)
    monkeypatch.setattr("sys.stdin", stdin)
    decisions: list = []

    assert _run_with(_grants_service(decisions), ["vault", "grants", "process"]) == 0

    assert decisions == [approved]
    err = capsys.readouterr().err
    assert "Member Two <member@example.com> (member) is waiting for access to this vault." in err
    assert "Their vault identity changed since this computer last saw it." in err
    assert "Safety number: 12345 67890" in err
    assert "Approve this member? [y/N]" in err


@pytest.mark.parametrize("argv, tty, interactive", [
    (["vault", "grants", "process"], False, True),
    (["vault", "grants", "process", "--yes"], True, False),
])
def test_vault_grants_process_never_approves_without_a_terminal_or_with_yes(
    monkeypatch, argv, tty, interactive,
) -> None:
    stdin = _Tty("y\n", tty=tty)
    monkeypatch.setattr("sys.stdin", stdin)
    decisions: list = []

    assert _run_with(_grants_service(decisions), argv) == 0

    assert decisions == [("not asked", interactive)]
    assert stdin.asked == 0


@pytest.mark.parametrize("looked_up, flags", [(True, ["--host-key"]), (False, ["--pin-host-key", "--host-key"])])
def test_bind_without_host_keys_names_the_cli_flags(monkeypatch, capsys, looked_up: bool, flags: list[str]) -> None:
    from servonaut.services.vault.errors import HostKeysNeeded

    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [])

    class Service:
        close = MagicMock()
        bind = AsyncMock(side_effect=HostKeysNeeded(looked_up_trusted_keys=looked_up))

    vault.set_vault_service_factory(Service)
    try:
        argv = ["vault", "bind", "server-1", "item-1", "--vault", VAULT_ID, "--team", "team-a", "--yes"]
        args = _parser().parse_args(argv + (["--pin-host-key"] if looked_up else []))
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    err = capsys.readouterr().err
    assert all(flag in err for flag in flags)


def test_personal_binding_refusal_is_reported_on_stderr(capsys) -> None:
    from servonaut.services.vault.errors import OWN_SERVER_PERSONAL_VAULT_ONLY, VaultUserError

    class Service:
        close = MagicMock()

        async def bind_personal(self, **kwargs):
            raise VaultUserError(OWN_SERVER_PERSONAL_VAULT_ONLY)

    service = Service()
    vault.set_vault_service_factory(lambda: service)
    try:
        args = _parser().parse_args(
            [
                "vault", "bind-personal", "--vault", VAULT_ID, "--item", "item-1",
                "--provider", "aws", "--instance-id", "i-123", "--hostname", "host.example",
                "--login", "ubuntu", "--host-key", "ssh-ed25519 AAAA", "--yes",
            ]
        )
        assert vault.handle_vault_command(args) != 0
    finally:
        vault.set_vault_service_factory(None)

    assert (
        "Vault operation failed (this Servonaut service only lets your own servers use keys "
        "from your personal vault)." in capsys.readouterr().err
    )


# --- Servonaut key items (Memory Sync, config sync) -------------------------------

def _run_with_service(service_class, *argv: str) -> int:
    vault.set_vault_service_factory(service_class)
    try:
        return vault.handle_vault_command(_parser().parse_args(["vault", *argv]))
    finally:
        vault.set_vault_service_factory(None)


def _app_key_rows() -> list[dict]:
    return [
        {"item_id": "m-1", "type": "memory_key", "revision": 1, "public_fingerprint": "a" * 64},
        {"item_id": "c-1", "type": "config_sync_key", "revision": 2, "public_fingerprint": "b" * 64},
        {"item_id": "s-1", "type": "secret", "revision": 3, "public_fingerprint": None},
    ]


@pytest.mark.parametrize("names", [False, True])
def test_items_list_labels_servonaut_keys_in_both_modes(capsys, names) -> None:
    class Service:
        async def list_items(self, *, vault_id, include_deleted=False):
            return {"data": _app_key_rows()}

        async def ssh_key_choices(self, **_kwargs):
            return []

    argv = ["--json", "items", "--vault", VAULT_ID] + (["--names"] if names else [])
    assert _run_with_service(Service, *argv) == 0

    rows = {row["item_id"]: row for row in json.loads(capsys.readouterr().out)["data"]}
    assert rows["m-1"]["name"] == "Servonaut Memory Sync key"
    assert rows["c-1"]["name"] == "Servonaut config sync key"
    assert "name" not in rows["s-1"] or rows["s-1"]["name"] is None


def test_items_list_human_output_shows_the_labels(capsys) -> None:
    class Service:
        async def list_items(self, *, vault_id, include_deleted=False):
            return {"data": _app_key_rows()}

    assert _run_with_service(Service, "items", "--vault", VAULT_ID) == 0

    out = capsys.readouterr().out
    assert "Servonaut Memory Sync key" in out and "Servonaut config sync key" in out


def test_show_reveal_of_a_servonaut_key_is_refused_with_its_fixed_text(capsys) -> None:
    from servonaut.services.vault.errors import APP_KEY_NOT_SHOWN, VaultUserError

    class Service:
        close = MagicMock()

        async def show_item(self, **kwargs):
            assert kwargs["reveal"] is True
            raise VaultUserError(APP_KEY_NOT_SHOWN)

    assert _run_with_service(Service, "show", "m-1", "--vault", VAULT_ID, "--reveal", "--yes") == 1

    err = capsys.readouterr().err
    assert "holds a Servonaut key and cannot be shown" in err


@pytest.mark.parametrize("code,text", [
    ("memory_key_in_use", "still in use"),
    ("config_key_in_use", "snapshots still use it"),
    ("item_type_exists", "current and a next key"),
    ("device_signature_required", "unlock or add this device"),
])
def test_cli_reports_the_client_text_for_servonaut_key_refusals(capsys, code, text) -> None:
    class Service:
        close = MagicMock()

        async def list_items(self, **_kwargs):
            raise APIError(code=code, message="The service's own wording.", status=409)

    assert _run_with_service(Service, "items", "--vault", VAULT_ID) == 1

    err = capsys.readouterr().err
    assert text in err and "own wording" not in err


# --- vault identity approval --------------------------------------------------------------------------------

def _identity_request(*, retired: bool):
    from servonaut.services.vault.display import IdentityApprovalRequest

    return IdentityApprovalRequest(
        user_id=3, display_name="Admin Three", role="admin", retired=retired, blocks_vault=True,
    )


def _identity_service(decisions: list, *, retired: bool = False, pending=None, blocked: bool = True) -> SimpleNamespace:
    async def process_grants(*, vault_id=None, interactive=False, approval=None, key_change=None):
        # The question about a key change goes only with a run that asks, and only with the newer format.
        assert key_change is None or (SWITCHED_ON and approval is not None)
        if approval is not None:
            decisions.append(approval(_identity_request(retired=retired), "11111 22222", True))
        else:
            decisions.append(("not asked", interactive))
        waiting = [{"user_id": 3, "identity_id": "x", "safety_number": "11111 22222",
                    "retired": retired, "blocks_vault": True}]
        return [{
            "accepted": [], "skipped": [], "pending_confirmation": [],
            "identity_approvals": {"approved": [], "pending": waiting if pending is None else pending},
            "vault_blocked": blocked,
        }]

    return SimpleNamespace(process_grants=process_grants)


@pytest.mark.parametrize("retired, title_line, last_line", [
    (False, "has a changed vault identity that needs your approval.",
     "Their vault identity changed since this computer last saw it."),
    (True, "An earlier vault identity of", "Approve only if someone you trust confirms exactly this safety number"),
])
@pytest.mark.parametrize("answer, approved", [("y\n", True), ("yes\n", True), ("n\n", False), ("\n", False), ("sure\n", False)])
def test_grants_process_asks_about_an_identity_and_approves_only_on_yes(
    monkeypatch, capsys, retired, title_line, last_line, answer, approved,
) -> None:
    monkeypatch.setattr("sys.stdin", _Tty(answer))
    decisions: list = []

    assert _run_with(_identity_service(decisions, retired=retired), ["vault", "grants", "process"]) == 0

    assert decisions == [approved]
    err = capsys.readouterr().err
    assert title_line in err and last_line in err
    assert "Safety number: 11111 22222" in err
    assert "Approve this identity? [y/N]" in err
    assert "Approve this member?" not in err


@pytest.mark.parametrize("argv, tty", [
    (["vault", "grants", "process", "--yes"], True),
    (["vault", "grants", "process"], False),
])
def test_grants_process_without_a_prompt_approves_nothing_prints_the_hint_and_exits_zero(
    monkeypatch, capsys, argv, tty,
) -> None:
    stdin = _Tty("y\n", tty=tty)
    monkeypatch.setattr("sys.stdin", stdin)
    decisions: list = []

    assert _run_with(_identity_service(decisions), argv) == 0

    assert stdin.asked == 0 and decisions[0][0] == "not asked"
    captured = capsys.readouterr()
    assert (
        "Nothing was approved. Run `servonaut vault grants process` in a terminal to compare safety numbers."
        in captured.err
    )
    assert "cannot be opened on this computer until a vault identity is approved." in captured.out


def test_grants_process_without_waiting_identities_prints_no_hint(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin", _Tty("y\n", tty=False))

    assert _run_with(_identity_service([], pending=[], blocked=False), ["vault", "grants", "process", "--yes"]) == 0

    assert "Nothing was approved" not in capsys.readouterr().err


def test_grants_process_json_carries_the_identity_keys(monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.stdin", _Tty("y\n", tty=False))

    assert _run_with(_identity_service([]), ["vault", "grants", "process", "--yes", "--json"]) == 0

    run = json.loads(capsys.readouterr().out)[0]
    assert run["vault_blocked"] is True
    assert run["identity_approvals"]["pending"][0]["safety_number"] == "11111 22222"


def test_verify_member_prints_the_approval_state_and_earlier_identities(capsys) -> None:
    service = SimpleNamespace(verify_member=AsyncMock(return_value={
        "user_id": 3, "display_name": "Admin Three", "safety_number": "11111 22222", "approved_here": False,
        "earlier_identities": [
            {"identity_id": "e", "safety_number": "33333 44444", "approved_here": True},
            {"identity_id": "f", "safety_number": None, "approved_here": False},
        ],
    }))

    assert _run_with(service, ["vault", "verify-member", "3"]) == 0

    out = capsys.readouterr().out
    assert "Safety number of Admin Three: 11111 22222" in out
    assert "Not approved on this computer yet." in out
    assert "Earlier identity of Admin Three: safety number 33333 44444 (approved on this computer)" in out
    assert "Earlier identity of Admin Three: not approved on this computer, so its safety number cannot be confirmed from here." in out


def test_item_names_of_a_closed_vault_print_the_reason_and_exit_one(capsys) -> None:
    from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded

    class _Closed:
        # As the real service: listing item metadata needs no vault key, reading the names does.
        async def list_items(self, *, vault_id, include_deleted=False):
            return {"data": []}

        async def ssh_key_choices(self, *, vault_id, name_limit=None):
            raise VaultIdentityApprovalNeeded(vault_id, [])

        async def list_vaults(self):
            return [{"vault_id": VAULT_ID, "name": "Personal", "kind": "personal"}]

    assert _run_with(_Closed(), ["vault", "items", "--vault", VAULT_ID, "--names"]) == 1

    err = capsys.readouterr().err
    assert "cannot be opened on this computer yet" in err and "servonaut vault grants process" in err


def test_verify_member_without_earlier_identities_prints_the_number_and_the_approval(capsys) -> None:
    service = SimpleNamespace(verify_member=AsyncMock(return_value={
        "vault_id": VAULT_ID, "user_id": 3, "display_name": "Admin Three", "identity_id": "i-1",
        "fingerprint": "ab" * 32, "safety_number": "11111 22222", "grantable": True, "approved_here": True,
        "earlier_identities": [],
    }))

    assert _run_with(service, ["vault", "verify-member", "3"]) == 0

    assert capsys.readouterr().out.splitlines() == [
        "Safety number of Admin Three: 11111 22222", "Approved on this computer.",
    ]


class _KindImportService(_ImportService):
    """An import service that knows whether others can read VAULT_ID."""

    def __init__(self, kind: str | None) -> None:
        super().__init__()
        self.kind = kind
        self.events: list[str] = []

    async def others_can_read(self, *, vault_id):
        assert vault_id == VAULT_ID
        self.events.append("check")
        if self.kind is None:
            raise RuntimeError("offline")
        return self.kind == "team"

    async def import_keys(self, **kwargs):
        self.events.append("import")
        return await super().import_keys(**kwargs)


def _plain_key(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    path = tmp_path / "id_ed25519"
    path.write_bytes(Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return path


def test_importing_into_a_team_vault_warns_on_stderr_before_the_import(tmp_path, capsys) -> None:
    from servonaut.services.vault.display import TEAM_VAULT_KEY_NOTE

    service = _KindImportService("team")
    assert _run_import(service, "--path", str(_plain_key(tmp_path)), "--json") == 0
    captured = capsys.readouterr()
    assert TEAM_VAULT_KEY_NOTE in captured.err
    assert "reveal and copy" in captured.err
    assert TEAM_VAULT_KEY_NOTE not in captured.out
    assert json.loads(captured.out)["imported"] is True
    assert service.events == ["check", "import"]


@pytest.mark.parametrize(("kind", "noted"), [("personal", False), (None, True)])
def test_the_team_note_is_left_out_only_for_a_verified_personal_vault(tmp_path, capsys, kind, noted) -> None:
    service = _KindImportService(kind)
    assert _run_import(service, "--path", str(_plain_key(tmp_path))) == 0
    assert ("reveal and copy" in capsys.readouterr().err) is noted
    assert len(service.imported) == 1


def test_bitwarden_import_into_a_team_vault_warns_before_the_item_is_read(capsys) -> None:
    from servonaut.services.bw_resolver import BwResolver

    service = _KindImportService("team")
    seen: dict[str, str] = {}

    def fake_resolve(_self, item):
        seen["err_at_read"] = capsys.readouterr().err
        return "fixture-key-text", "Fixture key"

    vault.set_vault_service_factory(lambda: service)
    try:
        with patch.object(BwResolver, "resolve_ssh_item", fake_resolve):
            code = vault.handle_vault_command(
                _parser().parse_args(["vault", "import", "bitwarden", "--vault", VAULT_ID, "--item", "bw-item"])
            )
    finally:
        vault.set_vault_service_factory(None)
    assert code == 0
    assert "reveal and copy" in seen["err_at_read"]
    assert service.imported[0]["source"] == "bitwarden"


def test_auto_bind_says_why_the_personal_vault_cannot_be_used(monkeypatch, capsys) -> None:
    class _Unverified(_AutoBindService):
        async def own_personal_vault_id(self, *, vaults):
            raise VaultUserError("the vault listed as personal is not your personal vault")

    monkeypatch.setattr(vault, "_auto_bind_servers", lambda: [{"id": "i-1", "name": "web-1"}])

    assert _run_with(_Unverified(), ["vault", "auto-bind", "--yes"]) != 0
    err = capsys.readouterr().err
    assert "not your personal vault" in err and "no personal vault yet" not in err


_ROTATED = {
    "vault": {"vault_id": VAULT_ID, "kind": "team", "name": "Deploy \x1b[31mkeys"},
    "current_version": 3, "grants_created": 2,
    "skipped_recipients": [{"user_id": 3, "status": "awaiting_approval"}],
}


def test_a_finished_rotation_is_said_in_words_and_only_json_prints_the_record(capsys) -> None:
    service = SimpleNamespace(rotate=AsyncMock(return_value=_ROTATED))

    assert _run_with(service, ["vault", "rotate", "--vault", VAULT_ID, "--yes"]) == 0
    assert capsys.readouterr().out == (
        'The key of "Deploy [31mkeys" was replaced (now version 3). 2 people have access. '
        "1 person is still waiting for it.\n"
    )

    assert _run_with(service, ["vault", "--json", "rotate", "--vault", VAULT_ID, "--yes"]) == 0
    assert json.loads(capsys.readouterr().out)["current_version"] == 3


_TEAM_ROTATED = {"vault": {"kind": "team", "name": "Team"}, "current_version": 2, "grants_created": 1}


@pytest.mark.parametrize(("answer", "said"), [
    ({"vault": {"kind": "personal", "name": "Personal"}, "current_version": 2, "grants_created": 1,
      "skipped_recipients": []},
     'The key of "Personal" was replaced (now version 2).'),
    ({**_TEAM_ROTATED, "skipped_recipients": []},
     'The key of "Team" was replaced (now version 2). 1 person has access.'),
    ({**_TEAM_ROTATED, "skipped_recipients": [{"user_id": 7, "status": "awaiting_identity"}]},
     'The key of "Team" was replaced (now version 2). 1 person has access. '
     "1 person is still waiting for it."),
    # Somebody this client has its own finding about is spoken of once.
    ({**_TEAM_ROTATED, "skipped_recipients": [{"user_id": 7, "status": "a_new_state"}],
      "skipped": [{"user_id": 7, "reason": "unsupported_member_status"}]},
     'The key of "Team" was replaced (now version 2). 1 person has access. 1 member was skipped: '
     "this version of Servonaut cannot handle their member state yet; update Servonaut."),
    ({"vault": {"kind": "team", "name": "Team"}},
     'The key of "Team" was replaced.'),
    ("ok", "The key of the vault was replaced."),
])
def test_the_sentence_about_a_rotation_says_only_what_the_answer_holds(answer, said) -> None:
    from servonaut.services.vault.display import rotation_summary

    assert rotation_summary(answer) == said


def test_items_of_a_closed_vault_prints_the_sentence_alone(capsys) -> None:
    class Service:
        async def list_items(self, **_kwargs):
            raise PersonalVaultUnopenable("start_over", "This vault cannot be opened.")

    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "items", "--vault", VAULT_ID])
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    assert capsys.readouterr().err == "This vault cannot be opened.\n"


_AT_STAKE = ResetImpact((
    VaultAtStake("vault-1", "Ops", "Ops", "web", ("Sam",), True, ("Kim",)),
    VaultAtStake("vault-2", "Store", "Store", "web", (), False),
))


def _run_reset(monkeypatch, impact, *argv, typed="", terminal=True, refuses=None):
    class Service:
        close = MagicMock()
        reset_impact = AsyncMock(return_value=impact)
        asked = []

        async def reset_identity(self, *, recovery_confirmation, **_kwargs):
            recovery_confirmation("SVRK1-ABCDE-FGHIJ")
            self.asked.append(True)
            if refuses is not None:
                raise refuses
            return {"state": "pending_reset"}

        async def poll_reset_identity(self):
            return {"state": "confirmed"}

    stream = io.StringIO(typed)
    stream.isatty = lambda: terminal
    monkeypatch.setattr(vault.sys, "stdin", stream)
    monkeypatch.setattr(vault, "_confirm_recovery_key", lambda _key: True)
    service = Service()
    vault.set_vault_service_factory(lambda: service)
    try:
        args = _parser().parse_args(["vault", "reset-identity", "--reason", "rotate", *argv])
        return vault.handle_vault_command(args), service
    finally:
        vault.set_vault_service_factory(None)


@pytest.mark.parametrize("typed, status", [("Ops\nStore\n", 0), ("Ops\n\n", 5), ("y\n", 5), ("", 5)])
def test_each_team_vault_at_stake_is_typed_out_whatever_yes_says(monkeypatch, capsys, typed, status):
    got, service = _run_reset(monkeypatch, _AT_STAKE, "--yes", typed=typed)
    err = capsys.readouterr().err
    assert got == status and bool(service.asked) is (status == 0)
    for said in ('"Ops" (team web)', 'Waiting for access: "Sam"', 'only "Kim" could still open it',
                 '"Store"', "vault start-over", "lost for the whole team"):
        assert said in err
    # Only the vault nobody else holds is called lost.
    lost = err.split("lost for the whole team")[1].split("last safe way")[0]
    assert '"Store"' in lost and '"Ops"' not in lost


@pytest.mark.parametrize("vault_at_stake", [
    VaultAtStake("vault-1", "Ops", "Ops", "web", (), True),
    VaultAtStake("vault-1", "Ops", "Ops", "web", (), False, (), True),
])
def test_a_vault_that_may_survive_is_not_called_lost_but_still_typed(monkeypatch, capsys, vault_at_stake):
    got, service = _run_reset(monkeypatch, ResetImpact((vault_at_stake,)), "--yes", typed="\n")
    err = capsys.readouterr().err
    assert got == 5 and not service.asked and "lost for the whole team" not in err
    assert ("may not open it" in err) is vault_at_stake.recovery_key_unsure


def test_without_a_terminal_a_team_loss_refuses(monkeypatch, capsys):
    got, service = _run_reset(monkeypatch, _AT_STAKE, "--yes", terminal=False, typed="Ops\nStore\n")
    assert got == 5 and not service.asked and "--yes does not skip that" in capsys.readouterr().err


@pytest.mark.parametrize("impact, says", [
    (ResetImpact(unchecked=("Ops",)), 'Could not check who else can open: "Ops"'),
    (ResetImpact(complete=False), "Could not check all your team vaults"),
])
def test_what_could_not_be_checked_has_to_be_typed_out_whatever_yes_says(monkeypatch, capsys, impact, says):
    got, service = _run_reset(monkeypatch, impact, "--yes", typed="y\n")
    err = capsys.readouterr().err
    assert got == 5 and not service.asked and says in err and "Type RESET" in err and "[y/N]" not in err
    got, service = _run_reset(monkeypatch, impact, "--yes", terminal=False, typed="RESET\n")
    assert got == 5 and not service.asked and "--yes does not skip that" in capsys.readouterr().err
    got, service = _run_reset(monkeypatch, impact, typed="RESET\n")
    assert got == 0 and service.asked


@pytest.mark.parametrize("typed", ["Ops\nstore\n", "Ops\n Store\n", "Ops\nyes\n", "anything\nStore\n"])
def test_a_wrong_word_gives_no_vault_up(monkeypatch, capsys, typed):
    got, service = _run_reset(monkeypatch, _AT_STAKE, "--yes", typed=typed)
    assert got == 5 and not service.asked and "Nothing was reset." in capsys.readouterr().err


def test_the_vault_is_named_where_the_word_to_type_is_not_its_name(monkeypatch, capsys):
    stake = ResetImpact((VaultAtStake("vault-1", "Ops", "RESET", "web", (), False),
                         VaultAtStake("vault-2", "Store", "RESET", "web", (), False)))
    _run_reset(monkeypatch, stake, typed="RESET\nRESET\n")
    err = capsys.readouterr().err
    assert 'Type RESET to give up the team vault "Ops"' in err
    assert 'Type RESET to give up the team vault "Store"' in err


def test_a_refused_reset_says_the_shown_key_is_worthless(monkeypatch, capsys):
    refused = APIError(code="rate_limited", message="", status=429)
    got, _service = _run_reset(monkeypatch, ResetImpact(), "--yes", refuses=refused)
    assert got == 1 and "belongs to nothing" in capsys.readouterr().err


_DUE_VAULT = {
    "vault_id": "v-1", "name": "Ops", "kind": "team", "team": {"slug": "web"},
    "rotation": {"required": True}, "counts": {}, "my_grant": {"version": 1},
}


def _run_read(role, command, due_here=(), **changes):
    service = SimpleNamespace(
        status=AsyncMock(return_value={"fingerprint": "f"}),
        next_step=AsyncMock(return_value={"code": "ready"}),
        list_vaults=AsyncMock(return_value=[{**_DUE_VAULT, "my_role": role, **changes}]),
        key_change_due_ids=lambda: list(due_here),
    )
    vault.set_vault_service_factory(lambda: service)
    try:
        return vault.handle_vault_command(_parser().parse_args(["vault", command]))
    finally:
        vault.set_vault_service_factory(None)


@pytest.mark.parametrize("command", ["status", "list"])
@pytest.mark.parametrize("role, says", [
    ("owner", "run `servonaut vault rotate --vault v-1 --yes`"),
    ("admin", "run `servonaut vault rotate --vault v-1 --yes`"),
    ("member", "ask an owner or admin"),
])
def test_a_due_key_change_is_said_with_what_this_user_can_do(capsys, command, role, says):
    assert _run_read(role, command) == 0

    out = capsys.readouterr().out

    assert 'The key of "Ops" must be changed' in out and says in out


@pytest.mark.parametrize("command", ["status", "list"])
@pytest.mark.parametrize("role, said", [("owner", False), ("admin", False), ("member", True)])
def test_who_cannot_open_the_vault_is_not_told_to_change_its_key(capsys, command, role, said):
    assert _run_read(role, command, my_grant=None) == 0

    out = capsys.readouterr().out

    assert ("must be changed" in out) is said and "vault rotate" not in out


def test_a_key_that_was_taken_back_is_said_after_every_command(capsys):
    assert _run_read("owner", "list", due_here=["v-1"]) == 0

    assert "v-1" in capsys.readouterr().err


@pytest.mark.parametrize("can_open,code", [(True, 0), (False, 1)])
@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_escrow_setup_says_when_the_new_key_cannot_open_the_vault_yet(capsys, can_open, code, as_json) -> None:
    result = {"escrow_id": "key-1", "recovery_key": "SVTR1-EXAMPLE", "can_open_vault": can_open}
    service = SimpleNamespace(
        setup_escrow=AsyncMock(return_value=result), others_can_read=AsyncMock(return_value=True),
        refuse_closed_vault=AsyncMock(return_value=None))
    argv = ["vault", "escrow", "setup", "--vault", VAULT_ID, "--label", "Office safe"]

    assert _run_with(service, [*argv, *(["--json"] if as_json else [])]) == code

    captured = capsys.readouterr()
    assert ("servonaut vault grants process" in captured.err) is not can_open
    if as_json:
        assert json.loads(captured.out)["can_open_vault"] is can_open


@pytest.mark.parametrize("field", ["recovery_keys_failed", "recovery_keys_error"])
def test_vault_grants_process_fails_when_a_recovery_key_is_left_without_access(capsys, field) -> None:
    results = [{"accepted": [], "skipped": [], "pending_confirmation": [], field: 1}]
    service = SimpleNamespace(process_grants=AsyncMock(return_value=results))

    assert _run_with(service, ["vault", "grants", "process", "--yes"]) == 1
    assert "cannot open the vault" in capsys.readouterr().out


@pytest.mark.parametrize("as_json", [False, True], ids=["text", "json"])
def test_a_refused_device_report_exits_with_an_error(capsys, as_json) -> None:
    from servonaut.services.vault.errors import DeviceReportError

    refused = DeviceReportError(
        "device-1", "lost", APIError(code="concurrent_change", message="no", status=409), outcome="refused")
    service = SimpleNamespace(revoke_device=AsyncMock(side_effect=refused))
    argv = ["vault", "devices", "revoke", "device-1", "--reason", "lost", "--yes"]

    assert _run_with(service, [*argv, *(["--json"] if as_json else [])]) == 1

    captured = capsys.readouterr()
    assert "still trusted" in captured.err
    if as_json:
        assert json.loads(captured.out)["device_still_trusted"] is True


@pytest.mark.parametrize("argv", [
    ["approve", "device-1"], ["revoke", "device-1", "--reason", "lost", "--yes"],
], ids=["approve", "revoke"])
def test_an_unknown_device_id_names_the_command_that_lists_devices(capsys, argv) -> None:
    missing = AsyncMock(side_effect=APIError(code="not_found", message="no", status=404))
    service = SimpleNamespace(approve_device=missing, revoke_device=missing)

    assert _run_with(service, ["vault", "devices", *argv]) == 1

    error = capsys.readouterr().err
    assert "no device with this ID" in error and "servonaut vault devices list" in error


@pytest.mark.parametrize("team_vaults_known", [True, False])
def test_reset_advice_after_a_device_report_says_first_when_to_wait(capsys, team_vaults_known) -> None:
    from servonaut.services.vault.reset_impact import ResetImpact

    report = {"report": "stored", "identity_reset_recommended": True}
    service = SimpleNamespace(
        revoke_device=AsyncMock(return_value=report),
        reset_impact=AsyncMock(return_value=ResetImpact(complete=team_vaults_known)))
    argv = ["vault", "devices", "revoke", "device-1", "--reason", "compromised", "--yes"]

    assert _run_with(service, argv) == 0

    err = capsys.readouterr().err
    assert ("Before you reset it" in err) is not team_vaults_known
    assert ("Reset your vault identity next" in err) is team_vaults_known


def test_device_add_that_was_not_confirmed_is_not_a_success(capsys) -> None:
    class Service:
        close = MagicMock()

        def approval_poll_delay(self, _attempt):
            return 0.1

        async def add_device(self, **_kwargs):
            return {"identity": {"identity_id": "identity-1"}, "expires_at": "2030-01-01T00:00:00Z"}

        async def poll_pending_device(self, **_kwargs):
            return {"state": "approved", "approval": {"approval_id": "approved-1"}}

        async def finish_pending_device(self, **_kwargs):
            return {"device_id": "device-1", "confirmed": False, "next_step": "start the app again"}

    vault.set_vault_service_factory(Service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "devices", "add", "--json"])) == 1
    finally:
        vault.set_vault_service_factory(None)

    captured = capsys.readouterr()
    assert json.loads(captured.out)["confirmed"] is False and "start the app again" in captured.err


class _Adding:
    """A facade that stops at the last step of adding a computer."""

    close = MagicMock()
    computer_keys_saved = "owed"
    result: object = None

    def approval_poll_delay(self, _attempt):
        return 0.1

    async def add_device(self, **_kwargs):
        return {"identity": {"identity_id": "identity-1"}, "expires_at": "2030-01-01T00:00:00Z"}

    async def poll_pending_device(self, **_kwargs):
        return {"state": "approved", "approval": {"approval_id": "approved-1"}}

    async def finish_pending_device(self, **_kwargs):
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


def test_an_interrupted_adding_says_that_the_keys_are_saved(capsys) -> None:
    class Service(_Adding):
        result = KeyboardInterrupt()

    vault.set_vault_service_factory(Service)
    try:
        with pytest.raises(KeyboardInterrupt):
            vault.handle_vault_command(_parser().parse_args(["vault", "devices", "add"]))
    finally:
        vault.set_vault_service_factory(None)

    assert "keys are saved" in capsys.readouterr().err


def test_entries_not_taken_over_are_said_in_words(capsys) -> None:
    class Service(_Adding):
        result = {"device_id": "device-1", "confirmed": True, "entries_left_out": 1,
                  "conflicts": ["the state of vault v-1: here 3:aa, handed over 2:bb"]}

    vault.set_vault_service_factory(Service)
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "devices", "add"])) == 0
    finally:
        vault.set_vault_service_factory(None)

    captured = capsys.readouterr()
    assert "1 handed-over entry contradicts" in captured.err and "the state of vault v-1" in captured.err
    assert "entries_left_out" not in captured.out and "conflicts" not in captured.out


@pytest.mark.parametrize("reply, accepted", [("y\n", 1), ("n\n", 0), ("\n", 0)], ids=["yes", "no", "enter"])
def test_a_contradicting_entry_needs_an_explicit_yes(monkeypatch, capsys, reply, accepted) -> None:
    conflicts = [Conflict("identity", "9", "aa", "bb"), Conflict("vault", "v-1", "3:aa", "2:bb", askable=False)]
    monkeypatch.setattr(vault.sys, "stdin", io.StringIO(reply))

    assert vault._ask_about_conflicts(conflicts) == conflicts[:accepted]
    assert "stays as it is here" in capsys.readouterr().err


def test_an_interrupted_question_after_the_confirmation_says_the_computer_was_added(capsys) -> None:
    class Service(_Adding):
        computer_keys_saved = "added"
        result = KeyboardInterrupt()

    vault.set_vault_service_factory(Service)
    try:
        with pytest.raises(KeyboardInterrupt):
            vault.handle_vault_command(_parser().parse_args(["vault", "devices", "add"]))
    finally:
        vault.set_vault_service_factory(None)

    assert "This computer is now a vault device." in capsys.readouterr().err


def _recovery_key_service(**methods: Any) -> None:
    service = SimpleNamespace(close=MagicMock(), **methods)
    vault.set_vault_service_factory(lambda: service)


@pytest.mark.parametrize("keys, lines", [
    ([], ["This vault has no vault recovery key."]),
    ([{"id": "22222222", "label": "safe\x1b[2J", "added": "2026-01-01T00:00:00Z",
       "opens_current_vault_key": False, "state": "removed here, but still listed"}],
     ['22222222  "safe', "added 2026-01-01 00:00 UTC", "cannot open the current vault key", "still listed"]),
], ids=["none", "one"])
def test_escrow_list_says_each_key_and_its_state(capsys, keys, lines) -> None:
    _recovery_key_service(list_recovery_keys=AsyncMock(return_value={"recovery_keys": keys}))
    try:
        assert vault.handle_vault_command(_parser().parse_args(["vault", "escrow", "list", "--vault", VAULT_ID])) == 0
    finally:
        vault.set_vault_service_factory(None)

    output = capsys.readouterr().out
    assert all(line in output for line in lines) and "\x1b" not in output


def _removing(monkeypatch, *flags: str, others: bool = True, rotate: Any = None, terminal: bool = False) -> tuple:
    """Run `vault escrow remove`; the exit code, the calls in order and the question."""
    calls: list = []

    async def remove(*, vault_id, key, confirm):
        calls.append("remove")
        return {"removed": "safe", "id": key, "vault_id": vault_id} if confirm("safe", key, others, False) else None

    async def change(**_kwargs):
        calls.append("rotate")
        if isinstance(rotate, BaseException):
            raise rotate
        return {"rotated": True, "version": 2}

    monkeypatch.setattr(sys.stdin, "isatty", lambda: terminal)
    _recovery_key_service(remove_recovery_key=remove, rotate=change)
    argv = ["vault", "escrow", "remove", "--vault", VAULT_ID, "--key", "22222222", *flags]
    try:
        return vault.handle_vault_command(_parser().parse_args(argv)), calls
    finally:
        vault.set_vault_service_factory(None)


def test_escrow_remove_changes_the_vault_key_in_the_same_run(capsys, monkeypatch) -> None:
    assert _removing(monkeypatch, "--yes") == (0, ["remove", "rotate"])

    shown = capsys.readouterr()
    assert 'Removed the vault recovery key "safe".' in shown.out
    # With the label: without it the command is refused.
    assert f'`servonaut vault escrow setup --vault {VAULT_ID} --label "Recovery key"`' in shown.err


@pytest.mark.parametrize("others", [True, False], ids=["another_stays", "the_last"])
def test_escrow_remove_asks_one_question_for_both(capsys, monkeypatch, others) -> None:
    monkeypatch.setattr(sys.stdin, "readline", lambda: "n\n")

    assert _removing(monkeypatch, terminal=True, others=others) == (5, ["remove"])

    asked = capsys.readouterr().err
    assert "Remove it and change the vault key now? [y/N]" in asked
    assert ("No vault recovery key will open this vault afterwards." in asked) is not others


def test_escrow_remove_without_a_terminal_needs_yes(monkeypatch) -> None:
    assert _removing(monkeypatch) == (5, ["remove"])


@pytest.mark.parametrize("flags", [[], ["--json"]], ids=["text", "json"])
def test_escrow_remove_says_that_the_vault_key_is_still_the_old_one(capsys, monkeypatch, flags) -> None:
    refused = VaultUserError("A member has to be approved first.")

    assert _removing(monkeypatch, "--yes", *flags, rotate=refused) == (1, ["remove", "rotate"])

    shown = capsys.readouterr()
    assert "removed, but the vault key is still the old one: A member has to be approved first." in shown.err
    assert f"`servonaut vault rotate --vault {VAULT_ID}`" in shown.err
    if flags:
        assert json.loads(shown.out)["vault_key_changed"] is False


def test_escrow_remove_stopped_during_the_key_change_says_what_is_left(capsys, monkeypatch) -> None:
    with pytest.raises(KeyboardInterrupt):
        _removing(monkeypatch, "--yes", rotate=KeyboardInterrupt())

    assert "the vault key is still the old one" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [[], ["--json"]], ids=["text", "json"])
@pytest.mark.parametrize("stopped", [
    VaultKeyChangeUnknown("The answer to the change of the vault key was lost."), KeyboardInterrupt(),
], ids=["answer lost", "ctrl-c"])
def test_escrow_remove_does_not_guess_what_became_of_the_key_change(capsys, monkeypatch, stopped, flags) -> None:
    note_key_change(stopped, KeyChange.SENT)

    if isinstance(stopped, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            _removing(monkeypatch, "--yes", *flags, rotate=stopped)
    else:
        assert _removing(monkeypatch, "--yes", *flags, rotate=stopped) == (1, ["remove", "rotate"])

    shown = capsys.readouterr()
    assert "The vault recovery key is removed. " in shown.err and "still the old one" not in shown.err
    assert f"If the vault key was not changed, run `servonaut vault rotate --vault {VAULT_ID}`." in shown.err
    if flags and not isinstance(stopped, KeyboardInterrupt):
        assert json.loads(shown.out)["vault_key_changed"] is None


@pytest.mark.parametrize("flags", [[], ["--json"]], ids=["words", "json"])
def test_escrow_remove_says_when_somebody_else_was_faster_with_the_key_change(capsys, monkeypatch, flags) -> None:
    overtaken = VaultUserError("The key was changed by somebody else meanwhile.")
    note_key_change(overtaken, KeyChange.OVERTAKEN)

    assert _removing(monkeypatch, "--yes", *flags, rotate=overtaken) == (1, ["remove", "rotate"])

    shown = capsys.readouterr()
    assert "The vault recovery key is removed. The key was changed by somebody else meanwhile." in shown.err
    assert "still the old one" not in shown.err and "If the vault key was not changed" not in shown.err
    assert f"Repeat with `servonaut vault rotate --vault {VAULT_ID}`." in shown.err
    if flags:
        assert json.loads(shown.out)["vault_key_changed"] is False


def test_escrow_remove_stopped_after_the_key_change_does_not_ask_for_another(capsys, monkeypatch) -> None:
    stopped = KeyboardInterrupt()
    say_key_changed(stopped, ["The vault key was changed."])

    with pytest.raises(KeyboardInterrupt):
        _removing(monkeypatch, "--yes", rotate=stopped)

    shown = capsys.readouterr().err
    assert "still the old one" not in shown and "vault rotate" not in shown


@pytest.mark.parametrize("terminal, flags, asked", [
    (True, [], True), (False, [], False), (True, ["--json"], False),
], ids=["terminal", "piped", "json"])
def test_rotate_asks_about_a_returned_recovery_key_only_at_a_terminal(monkeypatch, terminal, flags, asked) -> None:
    rotate = AsyncMock(return_value={"rotated": True})
    monkeypatch.setattr(sys.stdin, "isatty", lambda: terminal)
    _recovery_key_service(rotate=rotate)
    try:
        args = _parser().parse_args(["vault", "rotate", "--vault", VAULT_ID, "--yes", *flags])
        vault.handle_vault_command(args)
    finally:
        vault.set_vault_service_factory(None)

    assert ("recovery_key" in rotate.await_args.kwargs) is asked


@pytest.mark.parametrize("how_far", [KeyChange.SENT, KeyChange.NOT_SENT], ids=["answer lost", "refused"])
def test_rotate_says_when_nobody_knows_whether_the_key_was_changed(monkeypatch, capsys, how_far) -> None:
    stopped = APIError(status=500, code="server_error", message="oops")
    note_key_change(stopped, how_far)
    _recovery_key_service(rotate=AsyncMock(side_effect=stopped))
    try:
        code = vault.handle_vault_command(_parser().parse_args(["vault", "rotate", "--vault", VAULT_ID, "--yes"]))
    finally:
        vault.set_vault_service_factory(None)

    shown = capsys.readouterr().err
    said = ("It is not known whether the vault key was changed. If the vault key was not changed, run "
            f"`servonaut vault rotate --vault {VAULT_ID}`.")
    assert code == 1 and "HTTP 500" in shown
    assert (said in shown) is (how_far is KeyChange.SENT)


def test_recovery_of_an_older_answer_is_said_in_words(monkeypatch, capsys) -> None:
    answer = {"recovered": True, "vault_key_changed": False, "reason": "as sent", "next": "as sent too"}

    class Service:
        async def escrow_recovery_refusal(self, **_kwargs):
            return None

        async def recover_escrow(self, **_kwargs):
            return dict(answer)

        async def recovery_notice(self, **_kwargs):  # asked for with the newer format on
            return []

        async def recovery_reminders(self):
            return []

    monkeypatch.setattr(vault, "_read_secret", lambda _prompt: "SVTR1-ABCDE")

    assert _run_vault(Service, ["vault", "escrow", "recover", "--vault", "22222222-2222-4222-8222-222222222222", "--yes"]) == 0

    out = capsys.readouterr().out
    assert out == "You have access to the vault again.\n"


@pytest.mark.parametrize(("typed", "answer"), [
    ("", None), ("  ", None), ("r", False), ("Remove", False), ("SVTR2-AAAA", "SVTR2-AAAA"),
], ids=["enter", "blank", "r", "remove", "a key"])
def test_enter_decides_nothing_where_a_recovery_key_has_to_be_typed(monkeypatch, typed, answer) -> None:
    question = about_recovery_key(RecoveryKeyQuestion("9f3c2a17", None, "owner_unknown"), type_to_keep=True)
    asked: list[str] = []
    monkeypatch.setattr(vault, "_ask_hidden", lambda prompt: asked.append(prompt) or typed)

    assert vault._ask_about_key_change(question) == answer
    assert asked == ["Printed recovery key to keep it, r to remove it, Enter = not now: "]


@pytest.mark.parametrize("opens", [True, False], ids=["one opens", "none opens"])
def test_the_offer_of_a_new_recovery_key_says_whether_one_still_opens(monkeypatch, capsys, opens) -> None:
    monkeypatch.setattr(vault.sys, "stdin", io.StringIO("n\n"))

    assert asyncio.run(vault._offer_recovery_key(None, "v-1", ask=True, opens=opens)) == 0

    said = capsys.readouterr().err
    assert ("No recovery key opens this vault" in said) is not opens
    assert ("Make a new one with" in said) is opens


@pytest.mark.asyncio
async def test_the_reset_result_names_what_only_a_recovery_key_opens(capsys):
    services = SimpleNamespace(status=AsyncMock(return_value={}), next_step=AsyncMock(return_value=None))
    only = (SimpleNamespace(vault_id="v-1", name="Ops"),)

    await vault._print_reset_done(services, {"state": "confirmed"}, True, only)

    assert json.loads(capsys.readouterr().out) == {
        "state": "confirmed", "opens_only_with_recovery_key": [{"vault_id": "v-1", "name": "Ops"}]}


def test_an_empty_answer_to_a_secret_question_is_said_in_a_sentence(monkeypatch, capsys) -> None:
    class Service:
        close = MagicMock()

        async def recover(self, **_kwargs):
            raise AssertionError("nothing may be sent without a key")

    monkeypatch.setattr(vault, "read_hidden", lambda _prompt, stream=None: "")
    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "recover"])
        assert vault.handle_vault_command(args) == 1
    finally:
        vault.set_vault_service_factory(None)

    assert capsys.readouterr().err.splitlines()[-1] == "Nothing was typed, so nothing was changed."


@pytest.mark.parametrize("flags", [[], ["--json"]])
def test_a_lost_answer_to_a_recovery_arrives_whole_and_is_an_error(flags, capsys, monkeypatch) -> None:
    said = ("No answer came to the recovery, so it is not known whether it went through. "
            "Run it again with the same recovery key: it goes on from there.")

    class Service:
        async def escrow_recovery_refusal(self, **_kwargs):
            return None

        async def recovery_notice(self, **_kwargs):
            return []

        async def recover_escrow(self, **_kwargs):
            raise VaultRecoveryUnknown(said)

    monkeypatch.setattr(vault, "_read_secret", lambda _prompt: "printed")
    vault.set_vault_service_factory(Service)
    try:
        args = _parser().parse_args(["vault", "escrow", "recover", "--vault", VAULT_ID, "--yes", *flags])
        assert vault.handle_vault_command(args) != 0
    finally:
        vault.set_vault_service_factory(None)

    shown = capsys.readouterr()
    assert said in shown.err.splitlines() and shown.out == ""
