"""Small answers of `servonaut vault`: who is not found, the order of two refusals, the number at setup."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import vault
from servonaut.services import format2_switch
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.own_keys import OwnKeysResult, OwnKeysState
from servonaut.services.vault.safety_numbers import Numbers
from tests.test_cli_vault import VAULT_ID, _parser

_FINGERPRINT = "ab" * 32
_NEW = "11111 22222 33333 44444 55555 66666 77777 88888 99999 00000 12345 67890"


@pytest.fixture
def newer(monkeypatch) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)


def _run(service, *command: str) -> int:
    vault.set_vault_service_factory(lambda: service)
    try:
        return vault.handle_vault_command(_parser().parse_args(["vault", *command]))
    finally:
        vault.set_vault_service_factory(None)


def _members(matches: list) -> SimpleNamespace:
    facade = SimpleNamespace(vaults=SimpleNamespace(
        list_vaults=AsyncMock(return_value=[{"vault_id": VAULT_ID}] if matches else []),
        fetch_vault=AsyncMock(return_value={}), verify_vault=lambda _vault: None))
    facade._matches_in_vault = lambda *_args: list(matches)
    facade._merge_member_matches = lambda found: found

    async def verify_member(**kwargs):
        return await VaultCommandService.verify_member(facade, **kwargs)

    return SimpleNamespace(verify_member=verify_member)


@pytest.mark.parametrize(("matches", "said"), [
    ([], "nobody of that name or number is in a vault this computer can read"),
    ([{"user_id": 1}, {"user_id": 2}], "more than one member matches; use the numeric user id"),
], ids=["nobody", "two"])
def test_verify_member_says_why_nobody_is_shown(matches, said, capsys) -> None:
    assert _run(_members(matches), "verify-member", "sam") == 1

    error = capsys.readouterr().err
    assert said in error and "ValueError" not in error


def test_a_personal_vault_hears_of_the_limit_before_the_missing_label(newer, capsys) -> None:
    service = SimpleNamespace(
        refuse_closed_vault=AsyncMock(), others_can_read=AsyncMock(return_value=False),
        waits_for_update=AsyncMock(return_value=False), setup_escrow=AsyncMock())

    assert _run(service, "escrow", "setup", "--vault", VAULT_ID) == 2

    said = capsys.readouterr().err
    assert said.index("personal vault") < said.index("--label is required")
    service.setup_escrow.assert_not_awaited()


@pytest.mark.parametrize("to_publish", [True, False], ids=["keys to publish", "nothing to publish"])
def test_setup_shows_no_number_that_is_about_to_change(newer, to_publish, capsys) -> None:
    service = SimpleNamespace(
        store=SimpleNamespace(identity=SimpleNamespace(fingerprint=_FINGERPRINT)),
        setup=AsyncMock(return_value={"device": {"name": "laptop"}}),
        keys_still_to_publish=AsyncMock(return_value=to_publish),
        status=AsyncMock(return_value={}))

    assert _run(service, "setup") == 0

    said = capsys.readouterr().out
    assert ("Your safety number: " in said) is not to_publish
    assert ("once you have confirmed your identity" in said) is to_publish


@pytest.mark.parametrize(("published", "listed", "keys", "expected"), [
    (True, True, {"publish_keys_enabled": True}, False),
    (False, True, {"publish_keys_enabled": True}, True),
    (False, False, {"publish_keys_enabled": True}, False),
    (False, True, {"publish_keys_enabled": False}, False),
], ids=["published", "due", "newer format off", "service takes no keys"])
@pytest.mark.asyncio
async def test_when_keys_are_still_to_publish(monkeypatch, published, listed, keys, expected) -> None:
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", listed)
    monkeypatch.setattr(format2_switch.Format2Switch, "usable", lambda self: self.ready)
    facade = SimpleNamespace(
        vaults=SimpleNamespace(_switch=format2_switch.release_switch()), store=SimpleNamespace(identity=SimpleNamespace(fingerprint=_FINGERPRINT)),
        state=SimpleNamespace(published_keys=lambda _fp: b"k" if published else None),
        identity=SimpleNamespace(status=AsyncMock(return_value={"settings": {"format2": keys}})))

    assert await VaultCommandService.keys_still_to_publish(facade) is expected


def test_status_publishes_due_keys_before_it_shows_the_number(newer, capsys) -> None:
    done: list[str] = []

    async def check_own_keys(**_kwargs):
        done.append("check")
        return OwnKeysResult(OwnKeysState.PUBLISHED)

    async def own_numbers(*, remote=None):
        done.append("numbers")
        return Numbers(_NEW) if done[0] == "check" and remote is None else Numbers("older")

    service = SimpleNamespace(
        store=SimpleNamespace(identity=SimpleNamespace(fingerprint=_FINGERPRINT)),
        status=AsyncMock(return_value={"local_identity": _FINGERPRINT,
                                       "remote": {"identity": {"fingerprint": _FINGERPRINT}}}),
        check_own_keys=check_own_keys, own_numbers=own_numbers)

    assert _run(service, "status") == 0

    assert _NEW in capsys.readouterr().out
