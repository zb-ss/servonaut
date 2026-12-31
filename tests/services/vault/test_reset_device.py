"""Which device of an identity reset is retired, and when its note goes."""
from __future__ import annotations

import time
from functools import partial
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import vault as cli
from servonaut.cli import vault_words
from servonaut.screens._vault_reset import spent_recovery_key_message
from servonaut.services.vault import reset_device
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.reset_impact import spent_recovery_key_note

_ME = 1
_NEW, _OLD = "identity-new", "identity-old"
_UNUSED, _HERE = "device-unused", "device-here"


def _state(tmp_path, *, account: int = _ME, identity: str = _NEW) -> VaultLocalState:
    state = VaultLocalState(tmp_path / "state.json")
    state.set_reset_device_note(account, identity, _UNUSED)
    return state


def _client(*, listed: str = "active", identity: str = _NEW, waits: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        list_devices=AsyncMock(return_value=[{"device_id": _UNUSED, "status": listed},
                                             {"device_id": "device-other", "status": "active"}]),
        revoke_device=AsyncMock(),
        status=AsyncMock(return_value={"identity": {"identity_id": identity},
                                       "pending_reset": {} if waits else None}))


def _local(identity: str = _NEW, device: str = _HERE, user: int = _ME) -> SimpleNamespace:
    return SimpleNamespace(identity_id=identity, user_id=user, device=SimpleNamespace(device_id=device))


@pytest.mark.asyncio
async def test_the_noted_device_is_retired_once_and_the_note_goes(tmp_path) -> None:
    state, client = _state(tmp_path), _client()

    await reset_device.retire(state, client, _local(), _ME)
    await reset_device.retire(state, client, _local(), _ME)

    client.revoke_device.assert_awaited_once_with(_UNUSED, reason="retired")
    assert state.reset_device_note(_ME) is None and "reset_devices" not in state.load()


@pytest.mark.asyncio
async def test_without_a_note_nothing_is_retired_also_in_an_older_state_file(tmp_path) -> None:
    state, client = VaultLocalState(tmp_path / "state.json"), _client()
    state.pin_identity(_ME, "fingerprint")

    await reset_device.retire(state, client, _local(), _ME)

    client.revoke_device.assert_not_awaited()
    client.list_devices.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("account, identity, user, kept", [
    (2, _NEW, _ME, True), (_ME, _NEW, 2, True), (_ME, "identity-other", _ME, False),
], ids=["another-accounts-note", "keys-of-another-account", "another-identity"])
async def test_a_note_that_is_not_about_this_identity_retires_nothing(tmp_path, account, identity, user, kept):
    state, client = _state(tmp_path, account=account, identity=identity), _client()

    await reset_device.retire(state, client, _local(user=user), _ME)

    client.revoke_device.assert_not_awaited()
    assert (state.reset_device_note(account) is not None) is kept


@pytest.mark.asyncio
@pytest.mark.parametrize("listed, device", [("revoked", _HERE), ("active", _UNUSED)],
                         ids=["no-longer-active", "this-computer"])
async def test_nothing_is_retired_that_is_gone_or_is_this_computer(tmp_path, listed, device) -> None:
    state, client = _state(tmp_path), _client(listed=listed)

    await reset_device.retire(state, client, _local(device=device), _ME)

    client.revoke_device.assert_not_awaited()
    assert state.reset_device_note(_ME) is None


@pytest.mark.asyncio
async def test_a_failed_retirement_keeps_the_note_and_logs_no_ids(tmp_path, caplog) -> None:
    state, client = _state(tmp_path), _client()
    client.revoke_device.side_effect = RuntimeError("no answer")

    await reset_device.retire(state, client, _local(), _ME)

    assert state.reset_device_note(_ME) == {"identity_id": _NEW, "device_id": _UNUSED}
    assert "Could not retire" in caplog.text and _UNUSED not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize("answer, kept", [
    ({"identity": _OLD}, False), ({"identity": _OLD, "waits": True}, True), ({"identity": _NEW}, True),
], ids=["expired-or-cancelled", "still-waits", "confirmed"])
async def test_the_note_goes_only_once_the_reset_is_known_not_to_happen(tmp_path, answer, kept) -> None:
    state = _state(tmp_path)

    await reset_device.forget_if_over(state, _client(**answer), _ME)

    assert (state.reset_device_note(_ME) is not None) is kept


@pytest.mark.asyncio
async def test_where_the_status_cannot_be_read_the_note_stays(tmp_path) -> None:
    state, client = _state(tmp_path), _client()
    client.status.side_effect = RuntimeError("no answer")

    await reset_device.forget_if_over(state, client, _ME)

    assert state.reset_device_note(_ME) is not None


@pytest.mark.asyncio
async def test_a_request_without_an_answer_keeps_its_note_until_it_lapses(tmp_path, monkeypatch) -> None:
    state = VaultLocalState(tmp_path / "state.json")
    state.set_reset_device_note(_ME, _NEW, _UNUSED, unanswered=True)
    client = _client(identity=_OLD)

    await reset_device.forget_if_over(state, client, _ME)
    assert state.reset_device_note(_ME) is not None

    later = time.time() + 25 * 60 * 60 + 60
    monkeypatch.setattr("servonaut.services.vault.local_state.time.time", lambda: later)
    await reset_device.forget_if_over(state, client, _ME)
    assert state.reset_device_note(_ME) is None


@pytest.mark.asyncio
async def test_retiring_says_whether_a_device_was_revoked(tmp_path) -> None:
    assert await reset_device.retire(_state(tmp_path), _client(), _local(), _ME) is True
    assert await reset_device.retire(_state(tmp_path), _client(listed="revoked"), _local(), _ME) is False


@pytest.mark.parametrize("said", [
    spent_recovery_key_note, spent_recovery_key_message, partial(spent_recovery_key_message, newer=True),
], ids=["command", "screen", "screen-newer"])
def test_a_request_without_an_answer_keeps_its_recovery_key(said) -> None:
    sentence = said(ConnectionError())

    assert "Keep the" in sentence and "if a reset e-mail comes and you confirm it" in sentence
    assert "not yours" not in sentence and "Do not confirm" not in sentence


@pytest.mark.asyncio
@pytest.mark.parametrize("noted, here", [(_NEW, True), ("identity-other", False)])
async def test_the_waiting_reset_noted_here_is_said_to_be_this_computers(tmp_path, noted, here) -> None:
    service = VaultCommandService.__new__(VaultCommandService)
    service.auth, service.state = SimpleNamespace(user_id=_ME), _state(tmp_path, identity=noted)
    service.store = SimpleNamespace(identity=None, has_persisted_identity=lambda: False)
    reset = {"identity": {"identity_id": _NEW}, "requested_at": "2026-01-01T10:00:00Z"}
    status = {"remote": {"identity": {"identity_id": _OLD}, "pending_reset": reset, "devices": []}}

    step = await service.next_step(status)

    assert step["code"] == "confirm_reset"
    assert ("requested from this computer" in step["message"]) is here
    assert ("recovery key shown for that request" in step["message"]) is here


def test_the_status_command_names_a_reset_once_and_the_retired_device(capsys) -> None:
    status = {"remote": {"pending_reset": {"expires_at": "2026-01-01T10:00:00Z"}}}
    assert any("A reset of your vault identity" in line for line in vault_words.status(status))
    assert not any("A reset of your vault identity" in line for line in vault_words.status(status, reset_named=True))

    cli._say_retired_device(SimpleNamespace(retired_unused_device=False))
    assert capsys.readouterr().out == ""
    cli._say_retired_device(SimpleNamespace(retired_unused_device=True))
    assert capsys.readouterr().out == "Retired the unused device left by your reset.\n"


@pytest.mark.asyncio
async def test_a_request_that_never_arrived_leaves_the_earlier_note(tmp_path) -> None:
    state = _state(tmp_path)
    state.set_reset_device_note(_ME, "identity-lost", "device-lost", unanswered=True)

    assert [note["identity_id"] for note in state.reset_device_notes(_ME)] == [_NEW, "identity-lost"]
    client = _client()
    await reset_device.retire(state, client, _local(), _ME)

    client.revoke_device.assert_awaited_once_with(_UNUSED, reason="retired")
    assert [note["identity_id"] for note in state.reset_device_notes(_ME)] == ["identity-lost"]


def test_a_refused_request_puts_the_notes_back_as_they_were(tmp_path) -> None:
    service = VaultCommandService.__new__(VaultCommandService)
    service.state = VaultLocalState(tmp_path / "state.json")
    service.state.set_reset_device_note(_ME, _NEW, _UNUSED, unanswered=True)
    before = service.state.reset_device_notes(_ME)
    later = SimpleNamespace(identity_id="identity-later", device=SimpleNamespace(device_id="device-later"))

    service._restore_reset_note(_ME, service._note_reset_device(_ME, later))

    assert "unanswered" in before[0] and service.state.reset_device_notes(_ME) == before


@pytest.mark.parametrize("since, waits", [(60, True), (-3600, False), (26 * 3600, False)],
                         ids=["a-minute-old", "clock-ran-ahead", "lapsed"])
def test_the_age_of_an_unanswered_request(since, waits) -> None:
    assert VaultLocalState.reset_request_unanswered({"unanswered": time.time() - since}) is waits



def test_a_note_another_window_writes_meanwhile_is_kept(tmp_path, monkeypatch) -> None:
    state, other = (VaultLocalState(tmp_path / "state.json") for _ in range(2))
    state.set_reset_device_note(_ME, _OLD, "device-old", unanswered=True)
    load = state.load

    def load_then_the_other_writes():
        monkeypatch.setattr(state, "load", load)
        found = load()
        other.set_reset_device_note(_ME, _NEW, _UNUSED, unanswered=True)
        return found

    monkeypatch.setattr(state, "load", load_then_the_other_writes)
    state.clear_reset_device_note(_ME, _OLD)

    assert [note["identity_id"] for note in state.reset_device_notes(_ME)] == [_NEW]
