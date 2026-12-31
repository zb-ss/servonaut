"""Items of a vault of the newer format: reading, listing, writing and deleting them."""
from __future__ import annotations

import base64
import copy
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import chain, crypto
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.errors import VaultUserError, vault_failure_reason
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.newer_items import VaultItemRefused
from servonaut.services.vault.team_vault_client import VaultChangedMeanwhileError

from test_formats import ALICE, BOB
from test_newer_grants import VAULT, Api, Team, client, entry, keyed

ITEM = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow, an invented id
OTHER = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow, an invented id
VALUE = "hunter2-marker-value"  # leak-guard:allow, an invented value
BASE = f"/api/v1/vaults/{VAULT}"


class Service(Api):
    """The vault and its items as the service would hold them."""

    def __init__(self, team: Team) -> None:
        super().__init__()
        self.answer = team.answer
        self.items: dict[str, dict[str, Any]] = {}

    async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
        self.sent.append((method, path, json))
        route = urlsplit(path)
        tail = route.path.removeprefix(BASE).strip("/").split("/")
        if tail == [""]:
            return copy.deepcopy(self.answer)
        if tail == ["items"]:
            assert parse_qs(route.query)
            return {"data": [copy.deepcopy(row) for row in self.items.values()], "meta": {}}
        if tail == ["items", "usage"]:
            return {"data": []}
        if method == "PUT":
            sealed = base64.b64decode(json["ciphertext"])
            self.items[tail[1]] = {
                **{name: value for name, value in json.items() if name != "expected_revision"},
                "item_id": tail[1], "ciphertext_sha256": base64.b64encode(crypto.sha256(sealed)).decode(),
                "deleted": False}
        if method == "DELETE":
            return {}
        return copy.deepcopy(self.items[tail[1]])


class Here:
    """One computer using the team vault."""

    def __init__(self, path: Path, team: Team, me: chain.OwnIdentity = ALICE, service: Service | None = None) -> None:
        self.service = service or Service(team)
        self.vaults = client(path, self.service, me)
        self.items = VaultItemService(self.service, self.vaults)

    async def save(self, item_id: str = ITEM, value: str = VALUE, revision: int = 0) -> dict[str, Any]:
        await self.items.write_item(
            VAULT, item_id, "secret", {"name": "db", "value": value}, expected_revision=revision,
            retry_stale_once=False)
        return copy.deepcopy(self.service.items[item_id])

    async def read(self, item_id: str = ITEM) -> dict[str, Any]:
        vault = await self.vaults.get_vault(VAULT)
        return self.items.read_item(vault, await self.items.get_item(VAULT, item_id))

    def seen(self) -> dict[str, Any]:
        return self.vaults._state.items_seen(VAULT)

    async def refused(self, code: str, item_id: str = ITEM) -> str:
        with pytest.raises(VaultItemRefused) as caught:
            await self.read(item_id)
        said = vault_failure_reason(caught.value)
        assert caught.value.code == code and item_id in said and VALUE not in said
        return said


def sent(here: Here, method: str) -> list[tuple[str, dict]]:
    return [(path, body) for verb, path, body in here.service.sent if verb == method and "/items" in path]


@pytest.mark.asyncio
async def test_an_item_is_written_read_and_remembered(tmp_path: Path) -> None:
    here = Here(tmp_path, Team())

    row = await here.save()

    wrapped = base64.b64decode(row["wrapped_item_key"])
    assert (wrapped[0], len(wrapped), row["key_version"]) == (2, 73, 1)
    assert here.seen()[ITEM].revision == 1
    assert (await here.read())["value"] == VALUE
    assert here.vaults._state.load().get("item_revisions", {}) == {}
    assert VALUE not in (tmp_path / "vault" / "state.json").read_text()


@pytest.mark.asyncio
async def test_listing_remembers_what_passes_and_shows_every_row(tmp_path: Path) -> None:
    team = Team()
    writer = Here(tmp_path / "one", team)
    await writer.save()
    await writer.save(OTHER)
    writer.service.items[OTHER]["content_signature"] = writer.service.items[ITEM]["content_signature"]
    writer.service.items[OTHER]["wrap_signature"] = writer.service.items[ITEM]["wrap_signature"]
    reader = Here(tmp_path / "two", team, service=writer.service)

    page = await reader.items.list_items(VAULT)

    assert {row["item_id"] for row in page["data"]} == {ITEM, OTHER}
    assert list(reader.seen()) == [ITEM]


@pytest.mark.asyncio
async def test_an_item_of_another_vault_is_not_opened_and_the_others_are(tmp_path: Path) -> None:
    here, elsewhere = Here(tmp_path / "one", Team()), Here(tmp_path / "two", Team())
    await here.save()
    await elsewhere.save()
    await elsewhere.save(OTHER)
    here.service.items[OTHER] = elsewhere.service.items[OTHER]

    await here.refused("unreadable", OTHER)
    assert (await here.read())["value"] == VALUE and OTHER not in here.seen()


@pytest.mark.asyncio
async def test_an_older_copy_or_another_content_of_a_seen_item_is_refused(tmp_path: Path) -> None:
    here = Here(tmp_path, Team())
    first = await here.save()
    second = await here.save(revision=1)
    here.service.items[ITEM] = first
    await here.refused("older_revision")

    here.service.items.pop(ITEM)
    await here.save(value="another", revision=1)
    other = here.service.items[ITEM]
    here.vaults._state.forget_item(VAULT, ITEM)
    here.service.items[ITEM] = second
    await here.read()
    here.service.items[ITEM] = other
    await here.refused("other_content")


async def bobs_item(tmp_path: Path) -> tuple[Team, Here]:
    """An item that BOB, a member, saved; ALICE has read nothing of it yet."""
    team = Team((BOB, "granted", True))
    service = Service(team)
    theirs = Here(tmp_path / "bob", team, BOB, service)
    theirs.vaults._pins.observe(keyed(ALICE))
    grant = service.answer["my_grant"]
    service.answer["my_grant"] = {
        **TWO.seal_grant(team.made.vault_key, team.made.facts, BOB.with_keys, ALICE),
        "version": 1, "granter_identity_id": ALICE.identity_id}
    await theirs.save()
    service.answer["my_grant"] = grant
    here = Here(tmp_path / "alice", team, service=service)
    await here.vaults.get_vault(VAULT)
    return team, here


@pytest.mark.asyncio
async def test_an_item_of_somebody_who_left_is_not_read(tmp_path: Path) -> None:
    team, here = await bobs_item(tmp_path)
    assert (await here.read())["value"] == VALUE

    del team.answer["roster"][1]

    await here.refused("untrusted")


@pytest.mark.asyncio
async def test_an_item_of_somebody_reported_is_not_read(tmp_path: Path) -> None:
    _team, here = await bobs_item(tmp_path)
    here.vaults._state.remember_compromised([BOB.public.fingerprint], signing_keys=[BOB.sig_public_key])

    await here.refused("untrusted")
    assert ITEM not in here.seen()


@pytest.mark.asyncio
async def test_an_item_by_an_earlier_approved_identity_is_read_and_remembered(tmp_path: Path) -> None:
    team, here = await bobs_item(tmp_path)
    renewed = chain.OwnIdentity("88888888-8888-4888-8888-888888888888", BOB.user_id, b"g" * 32, b"h" * 32)  # leak-guard:allow, an invented id
    team.answer["identities"][renewed.identity_id] = keyed(renewed)
    team.answer["roster"][1] = entry(renewed, "awaiting_grant")

    assert (await here.read())["value"] == VALUE
    assert here.seen()[ITEM].author_identity_id == BOB.identity_id


@pytest.mark.asyncio
async def test_a_missing_key_or_a_key_of_the_older_kind_is_refused(tmp_path: Path) -> None:
    here = Here(tmp_path, Team())
    row = await here.save()

    here.service.items[ITEM] = {**row, "wrapped_item_key": None}
    await here.refused("no_key")
    here.service.items[ITEM] = {**row, "wrapped_item_key": base64.b64encode(b"k" * 80).decode()}
    await here.refused("older_format")
    here.service.items[ITEM] = {**row, "key_version": 2}
    with pytest.raises(VaultChangedMeanwhileError):
        await here.read()


@pytest.mark.asyncio
async def test_without_access_nothing_is_written_but_deleting_and_usage_work(tmp_path: Path) -> None:
    team = Team()
    here = Here(tmp_path, team)
    await here.save()
    team.answer["my_grant"] = None

    with pytest.raises(VaultUserError, match="Waiting for access to your team's vault"):
        await here.save(OTHER)
    await here.items.items_usage(VAULT, [ITEM])
    await here.items.delete_item(VAULT, ITEM, 1)

    assert [path for path, _body in sent(here, "PUT")] == [f"{BASE}/items/{ITEM}"]
    assert len(sent(here, "DELETE")) == 1 and ITEM not in here.seen()


@pytest.mark.asyncio
async def test_the_refusal_of_the_service_says_who_can_give_access(tmp_path: Path) -> None:
    here = Here(tmp_path, Team())
    answering = here.service.request_signed

    async def refuse(method: str, path: str, **kwargs: Any) -> dict:
        if method == "PUT":
            raise APIError(code="forbidden", message="no", status=403, details={"reason": "grant_required"})
        return await answering(method, path, **kwargs)

    here.service.request_signed = refuse

    with pytest.raises(VaultUserError, match="vault grants process"):
        await here.save()
    assert here.seen() == {}


@pytest.mark.asyncio
async def test_nothing_is_written_under_a_key_changed_by_somebody_who_may_not(tmp_path: Path) -> None:
    team = Team((BOB, "granted", True))
    here = Here(tmp_path, team)
    await here.save()
    del team.answer["roster"][0]

    with pytest.raises(VaultRefused) as caught:
        await here.save(OTHER)
    assert caught.value.code == "creator_left" and len(sent(here, "PUT")) == 1


@pytest.mark.asyncio
async def test_a_state_that_cannot_be_written_gives_no_content(tmp_path: Path, monkeypatch: Any) -> None:
    team = Team()
    writer = Here(tmp_path / "one", team)
    await writer.save()
    reader = Here(tmp_path / "two", team, service=writer.service)
    state = reader.vaults._state
    update, writes = state.update, []

    def count(change: Any) -> None:
        writes.append(change)
        update(change)

    monkeypatch.setattr(state, "update", count)
    await reader.read()
    needed = len(writes)
    assert needed

    for stop in range(needed):
        again = Here(tmp_path / f"stop{stop}", team, service=writer.service)
        left = [stop]

        def fail(change: Any, real: Any = again.vaults._state.update) -> None:
            if not left[0]:
                raise OSError("disk full")
            left[0] -= 1
            real(change)

        monkeypatch.setattr(again.vaults._state, "update", fail)
        with pytest.raises(OSError):
            await again.read()
        assert again.seen() == {}


@pytest.mark.asyncio
async def test_a_save_stands_when_it_cannot_be_remembered(tmp_path: Path, monkeypatch: Any) -> None:
    here = Here(tmp_path, Team())

    def fail(*_args: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(here.vaults._state, "record_items_seen", fail)

    await here.save()
    assert ITEM in here.service.items


@pytest.mark.asyncio
async def test_no_secret_reaches_a_log_or_an_error(tmp_path: Path, caplog: Any) -> None:
    caplog.set_level(logging.DEBUG)
    here = Here(tmp_path, Team())
    row = await here.save()
    here.service.items[ITEM] = {**row, "ciphertext": base64.b64encode(b"x" * 40).decode()}

    with pytest.raises(VaultItemRefused) as caught:
        await here.read()
    assert caught.value.item_id == ITEM and caught.value.__cause__ is None
    await here.items.list_items(VAULT)

    assert VALUE not in caplog.text
    assert VALUE not in repr(caught.value) + json.dumps([str(arg) for arg in caught.value.args])


@pytest.mark.asyncio
async def test_a_secret_is_found_past_an_item_that_is_not_used(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from servonaut.services.vault.command_service import VaultCommandService

    here = Here(tmp_path, Team())
    await here.save(OTHER)
    await here.save()
    here.service.items[OTHER]["wrapped_item_key"] = None

    async def listed() -> list[dict[str, Any]]:
        return [{"vault_id": VAULT}]

    service = SimpleNamespace(
        _secret_references={}, items=here.items,
        vaults=SimpleNamespace(list_vaults=listed, get_vault=here.vaults.get_vault),
        _cache_verified_secret_item=lambda vault_id, item_id, payload: service._secret_references.update(
            {payload["name"]: {"vault_id": vault_id, "item_id": item_id}}))
    find = VaultCommandService._secret_reference

    assert await find(service, "db") == {"vault_id": VAULT, "item_id": ITEM}
    here.service.items[ITEM]["wrapped_item_key"] = None
    service._secret_references.clear()
    with pytest.raises(VaultItemRefused):
        await find(service, "db")


def rotated(team: Team) -> tuple[dict[str, Any], dict[str, Any]]:
    """The vault before and after its key was changed."""
    before = copy.deepcopy(team.answer)
    second = TWO.new_version(
        vault_id=VAULT, scope=before["scope"], creator=ALICE, previous=team.made.facts,
        previous_key=team.made.vault_key)
    record = {**second.record, "record_hash": base64.b64encode(second.facts.record_hash).decode(),
              "creator_identity_id": ALICE.identity_id}
    grant = TWO.seal_grant(second.vault_key, second.facts, ALICE.with_keys, ALICE)
    after = {
        **copy.deepcopy(before), "current_version": 2, "versions": [*before["versions"], record],
        "my_grant": {**grant, "version": 2, "granter_identity_id": ALICE.identity_id}}
    return before, after


async def write_with(here: Here, vault: dict[str, Any]) -> None:
    await here.items._write_once(
        VAULT, ITEM, "secret", {"name": "db", "value": VALUE}, expected_revision=0, vault=vault)


@pytest.mark.asyncio
async def test_an_older_vault_than_the_last_read_is_not_written_to(tmp_path: Path) -> None:
    team = Team()
    here = Here(tmp_path, team)
    before, after = rotated(team)
    here.vaults.verify_vault(before)
    here.vaults.verify_vault(after)

    with pytest.raises(VaultRefused) as caught:
        await write_with(here, before)

    assert caught.value.code == "rolled_back" and not sent(here, "PUT")


@pytest.mark.asyncio
async def test_a_newer_vault_than_the_last_read_is_written_to_as_it_is(tmp_path: Path) -> None:
    team = Team()
    here = Here(tmp_path, team)
    before, after = rotated(team)
    here.vaults.verify_vault(before)

    await write_with(here, after)

    body = sent(here, "PUT")[0][1]
    assert body["key_version"] == 2
    here.service.answer = after
    assert (await here.read())["value"] == VALUE
