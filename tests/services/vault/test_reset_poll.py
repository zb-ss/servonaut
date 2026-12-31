"""Which answers end the wait for an identity reset, and the loop that asks."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.cli import vault
from servonaut.services.api_client import APIError, RateLimitedError
from servonaut.services.vault import reset_wait
from servonaut.services.vault.command_service import PendingIdentityReset, VaultCommandService
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.identity_client import IdentityProtocolError

_NEW, _OLD = "identity-new", "identity-old"


def _at(minutes: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def _waiting(status, *, expires: str | None = None) -> VaultCommandService:
    """A service that waits for a reset and reads *status* (or raises it)."""
    service = VaultCommandService.__new__(VaultCommandService)
    service._pending_identity_reset = PendingIdentityReset(
        SimpleNamespace(identity_id=_NEW, user_id=1), expires or _at(30))
    service._recovering = False
    service.state = MagicMock()
    service.state.reset_device_note.return_value = {"identity_id": _NEW, "device_id": "d"}
    service.identity = MagicMock()
    read = {"side_effect": status} if isinstance(status, Exception) else {"return_value": status}
    service.identity.status = AsyncMock(**read)
    return service


_NOT_AN_ANSWER = [
    APIError(code="timeout", message="timed out", status=0), ConnectionError("no route"),
    APIError(code="server_error", message="unavailable", status=503),
    RateLimitedError(code="rate_limited", message="later", status=429),
    APIError(code="unauthorized", message="sign in again", status=401),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [*_NOT_AN_ANSWER, None, {}, {"pending_reset": None, "identity": None}],
                         ids=["timeout", "no-connection", "5xx", "429", "401", "no-body", "empty", "no-identity"])
async def test_what_is_not_an_answer_keeps_the_keys(status) -> None:
    service = _waiting(status)

    with pytest.raises(Exception):  # noqa: B017, PT011 - whatever it was is passed on
        await service.poll_reset_identity()

    assert service.identity_reset_waiting
    service.identity.discard_reset_replacement.assert_not_called()
    service.state.clear_reset_device_note.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [
    {"pending_reset": None, "identity": {"identity_id": _OLD}},
    {"pending_reset": {"identity": {"identity_id": "identity-other"}, "expires_at": "2999-01-01T00:00:00Z"}},
], ids=["cancelled-or-expired", "another-reset-waits"])
async def test_a_definite_end_drops_the_keys_and_the_note(status) -> None:
    service = _waiting(status)

    assert await service.poll_reset_identity() == {"state": "over"}

    assert not service.identity_reset_waiting
    service.identity.discard_reset_replacement.assert_called_once()
    service.state.clear_reset_device_note.assert_called_once_with(1, _NEW)


@pytest.mark.asyncio
async def test_a_listed_reset_waits_whatever_this_computers_clock_says() -> None:
    service = _waiting({"pending_reset": {"expires_at": "2000-01-01T00:00:00Z"}}, expires=_at(-60))

    assert (await service.poll_reset_identity())["state"] == "pending_reset"

    assert service.identity_reset_waiting
    service.identity.discard_reset_replacement.assert_not_called()


@pytest.mark.asyncio
async def test_after_the_deadline_a_read_that_fails_ends_the_wait_and_keeps_the_note() -> None:
    service = _waiting(ConnectionError("no route"), expires=_at(-1))

    for _unread in range(9):
        with pytest.raises(ConnectionError):
            await service.poll_reset_identity()
        assert service.identity_reset_waiting
    assert await service.poll_reset_identity() == {"state": "expired_unread"}

    assert not service.identity_reset_waiting
    service.state.clear_reset_device_note.assert_not_called()


@pytest.mark.asyncio
async def test_a_confirmation_that_cannot_be_checked_keeps_the_keys() -> None:
    service = _waiting({"pending_reset": None, "identity": {"identity_id": _NEW}})
    service.identity.finish_confirmed_reset.side_effect = IdentityProtocolError("lists no devices")

    with pytest.raises(IdentityProtocolError):
        await service.poll_reset_identity()

    assert service.identity_reset_waiting


@pytest.mark.asyncio
async def test_the_loop_asks_again_waits_as_told_and_names_trouble_once() -> None:
    limited = RateLimitedError(code="rate_limited", message="later", status=429,
                               response_headers={"Retry-After": "90"})
    limited.response_headers = {"retry-after": "90"}
    answers = [limited, ConnectionError(), ConnectionError(), ConnectionError(), {"state": "pending_reset"},
               {"state": "over"}]
    slept: list[float] = []
    heard: list[bool] = []

    async def poll():
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def sleep(seconds: float) -> None:
        slept.append(seconds)

    ended = await reset_wait.wait_for_reset(poll, delay=lambda _attempt: 2.0, trouble=heard.append, sleep=sleep)

    assert ended == {"state": "over"} and slept == [90.0, 2.0, 2.0, 2.0, 2.0]
    assert heard == [True, False]


@pytest.mark.asyncio
async def test_the_loop_ends_once_nothing_is_held_any_more() -> None:
    poll = AsyncMock()

    assert await reset_wait.wait_for_reset(poll, delay=lambda _a: 1.0, waiting=lambda: False) == {"state": "dropped"}

    poll.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("state, said", [
    ("over", "cancelled, expired or replaced"), ("expired_unread", "servonaut vault status"),
    ("device_gone", "servonaut vault recover"),
    ("not_verified", "could not be verified on this computer. Run `servonaut vault recover`"),
    ("not_saved", "could not be saved on this computer: .+ Run `servonaut vault recover` and enter your new"),
])
async def test_the_command_asks_again_and_ends_with_the_reason(state, said, monkeypatch, capsys) -> None:
    monkeypatch.setattr(vault, "_approval_poll_delay", lambda *_args: 0)
    services = SimpleNamespace(poll_reset_identity=AsyncMock(
        side_effect=[ConnectionError(), ConnectionError(), ConnectionError(),
                     {"state": state, "error": OSError("disk is full")}]))

    with pytest.raises(VaultUserError, match=said):
        await vault._finish_reset(services, False)

    assert "Cannot check the reset right now" in capsys.readouterr().err


@pytest.mark.asyncio
@pytest.mark.parametrize("error, state", [
    (IdentityProtocolError("lists no devices"), "not_verified"), (OSError("disk is full"), "not_saved"),
])
async def test_a_confirmation_that_stays_unusable_ends_the_wait_and_keeps_the_note(error, state) -> None:
    confirmed = {"pending_reset": None, "identity": {"identity_id": _NEW}}
    service = _waiting(confirmed)
    service.identity.status.side_effect = [confirmed, ConnectionError(), confirmed, confirmed]
    service.identity.finish_confirmed_reset.side_effect = error

    for _asked in range(3):  # an unreachable service is not one of the three
        with pytest.raises((type(error), ConnectionError)):
            await service.poll_reset_identity()
        assert service.identity_reset_waiting
    answer = await service.poll_reset_identity()

    assert answer["state"] == state and not service.identity_reset_waiting
    service.identity.discard_reset_replacement.assert_called_once()
    service.state.clear_reset_device_note.assert_not_called()


def test_closing_the_service_drops_the_keys() -> None:
    service = _waiting({})
    service._leases, service.store = set(), MagicMock()

    service.close()

    assert not service.identity_reset_waiting
    service.identity.discard_reset_replacement.assert_called_once()


@pytest.mark.asyncio
async def test_a_computer_that_slept_past_the_deadline_still_saves_a_confirmed_reset() -> None:
    confirmed = {"pending_reset": None, "identity": {"identity_id": _NEW}}
    service = _waiting({}, expires=_at(-600))
    service.identity.status.side_effect = [ConnectionError("no network yet"), confirmed]
    service._remember_local_custody = MagicMock()

    with pytest.raises(ConnectionError):
        await service.poll_reset_identity()

    assert (await service.poll_reset_identity())["state"] == "confirmed"
    service.identity.discard_reset_replacement.assert_not_called()


@pytest.mark.asyncio
async def test_a_poll_that_was_read_starts_the_unread_count_again() -> None:
    service = _waiting({}, expires=_at(-600))
    listed = {"pending_reset": {"expires_at": _at(-600)}}
    service.identity.status.side_effect = [*[ConnectionError()] * 9, listed, *[ConnectionError()] * 9]

    for _asked in range(19):
        try:
            await service.poll_reset_identity()
        except ConnectionError:
            pass

    assert service.identity_reset_waiting


@pytest.mark.asyncio
async def test_a_full_disk_is_named_with_the_systems_reason() -> None:
    service = _waiting({"pending_reset": None, "identity": {"identity_id": _NEW}})
    service.identity.finish_confirmed_reset.side_effect = OSError(28, "No space left on device")

    for _asked in range(2):
        with pytest.raises(OSError):
            await service.poll_reset_identity()
    answer = await service.poll_reset_identity()

    assert str(answer["error"]) == "No space left on device"
