"""Before a new vault: our own keys are published and checked, or the creation stops."""
from __future__ import annotations

import copy
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from servonaut.config.schema import AppConfig
from servonaut.services.vault import chain
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.own_keys import OwnKeysResult, OwnKeysState
from servonaut.services.vault.team_vault_client import VaultStateError

from test_formats import ALICE, BOB
from test_newer_grants import OFF, Api, client, keyed
from test_newer_items import ITEM, Here, Team, sent

OTHER_ID = "99999999-9999-4999-8999-999999999999"  # leak-guard:allow, an invented id


class Keys:
    """The check of our own keys, with its outcome given."""

    def __init__(self, state: OwnKeysState, alarm: VaultRefused | None = None) -> None:
        self.result, self.asked = OwnKeysResult(state, alarm), 0

    async def check(self) -> OwnKeysResult:
        self.asked += 1
        return self.result


def creator(tmp_path: Path, keys: Keys, api: Api | None = None) -> tuple[Any, Api]:
    api = api or Api()
    api.me = {"settings": {"format2": {"upgrades_enabled": True}}, "identity": keyed(ALICE)}
    making = client(tmp_path, api)
    making.own_keys = keys
    return making, api


def made_format(api: Api) -> int:
    (_method, _path, body), = [row for row in api.sent if row[0] == "POST"]
    return body["version"].get("format", 1)


@pytest.mark.asyncio
async def test_published_keys_make_a_vault_of_the_newer_format(tmp_path: Path) -> None:
    keys = Keys(OwnKeysState.PUBLISHED)
    making, api = creator(tmp_path, keys)

    await making.create_personal("Personal")

    assert keys.asked == 1 and made_format(api) == 2


@pytest.mark.parametrize("state", [OwnKeysState.NOT_PUBLISHED, OwnKeysState.UNAVAILABLE])
@pytest.mark.asyncio
async def test_keys_that_could_not_be_published_leave_the_first_format(
    state: OwnKeysState, tmp_path: Path, caplog: Any,
) -> None:
    caplog.set_level(logging.INFO)
    making, api = creator(tmp_path, Keys(state))

    async def unreachable(_path: str) -> dict:
        raise AssertionError("nothing more is asked")

    api.get = unreachable

    await making.create_personal("Personal")

    assert made_format(api) == 1
    lines = [record for record in caplog.records if "not published" in record.getMessage()]
    assert len(lines) == 1 and ALICE.identity_id not in lines[0].getMessage()


@pytest.mark.parametrize("state, alarm, code", [
    (OwnKeysState.ALARM, VaultRefused("own_keys_differ"), "own_keys_differ"),
    (OwnKeysState.NOT_THIS_IDENTITY, None, "not_this_identity"),
])
@pytest.mark.asyncio
async def test_a_wrong_identity_stops_the_creation(
    state: OwnKeysState, alarm: VaultRefused | None, code: str, tmp_path: Path,
) -> None:
    making, api = creator(tmp_path, Keys(state, alarm))

    with pytest.raises(VaultRefused) as caught:
        await making.create_personal("Personal")

    assert caught.value.code == code and api.sent == []


@pytest.mark.asyncio
async def test_an_exposed_identity_stops_the_creation(tmp_path: Path) -> None:
    making, api = creator(tmp_path, Keys(OwnKeysState.NOT_PUBLISHED))
    making._state.mark_exposed(ALICE.public.fingerprint, signing_key=ALICE.sig_public_key)

    with pytest.raises(VaultRefused) as caught:
        await making.create_team("web", "33333333-3333-4333-8333-333333333333", "Team")

    assert caught.value.code == "identity_exposed" and api.sent == []


@pytest.mark.asyncio
async def test_switched_off_nothing_is_checked(tmp_path: Path) -> None:
    keys = Keys(OwnKeysState.ALARM, VaultRefused("own_keys_differ"))
    making, api = creator(tmp_path, keys, Api(OFF))

    await making.create_personal("Personal")

    assert keys.asked == 0 and made_format(api) == 1


def test_the_command_service_hands_its_check_to_the_vault_client() -> None:
    service = VaultCommandService(MagicMock(), SimpleNamespace(user_id=1), AppConfig())

    assert service.vaults.own_keys is service.own_keys


def misfiled(vault: dict[str, Any], identity_id: str) -> dict[str, Any]:
    """The answer with one entry filed under another id than its own."""
    changed = copy.deepcopy(vault)
    changed["identities"][OTHER_ID] = changed["identities"].pop(identity_id)
    return changed


EARLIER = "88888888-8888-4888-8888-888888888888"  # leak-guard:allow, an invented id


@pytest.mark.parametrize("who", ["own", "current", "earlier"])
@pytest.mark.parametrize("switch", ["on", "off"])
@pytest.mark.asyncio
async def test_an_identity_under_another_id_refuses_the_whole_answer(
    who: str, switch: str, tmp_path: Path,
) -> None:
    team = Team((BOB, "granted", True))
    here = Here(tmp_path, team)
    await here.save()
    before_bob = chain.OwnIdentity(EARLIER, BOB.user_id, b"g" * 32, b"h" * 32)
    team.answer["identities"][EARLIER] = keyed(before_bob)
    assert (await here.read())["value"]  # as listed, it opens
    if switch == "off":
        here.vaults._switch = OFF
    wrong = {"own": ALICE.identity_id, "current": BOB.identity_id, "earlier": EARLIER}[who]
    here.service.answer = misfiled(team.answer, wrong)
    before = (len(sent(here, "PUT")), here.vaults._state.load())

    with pytest.raises(VaultStateError, match="vault identity has an invalid shape"):
        await here.read()
    with pytest.raises(VaultStateError, match="vault identity has an invalid shape"):
        await here.save(revision=1)
    with pytest.raises(VaultStateError, match="vault identity has an invalid shape"):
        here.vaults.pending_identities(here.service.answer)

    assert (len(sent(here, "PUT")), here.vaults._state.load()) == before
    assert ITEM in here.service.items
