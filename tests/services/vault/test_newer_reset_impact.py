"""What the reset warning says of the recovery keys of a team vault of the newer format."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from servonaut.screens._vault_reset import _vault_lines as dialog_lines, description_lines
from servonaut.cli import vault as cli_vault
from servonaut.services.vault import newer_reset_impact, newer_start_over, reset_impact, upgrade
from servonaut.services.vault.errors import StartOverRefused
from servonaut.services.vault.identity_keys import OwnRecord

from tests.format2_position import only_on
from test_formats import ALICE
from test_newer_grants import VAULT
from test_recovery_setup import Maker

OWNER_SAYS = "Only the owner of the vault can use its recovery key."
PUBLISH_SAYS = "once your keys are published"
UNCONFIRMED_SAYS = "this computer cannot confirm that it does"
AT_RISK_SAYS = "This reset can also remove the recovery keys you made."
LOST_SAYS = "you are the only one who can open it"


def only_me(maker: Maker) -> dict[str, Any]:
    """Nobody else holds the vault key."""
    answer = maker.service.answer
    answer.setdefault("name", "Ops")
    for entry in answer["roster"]:
        if entry["user_id"] != ALICE.user_id:
            entry.update(grant=None, status="awaiting_grant", grant_status="awaiting_grant")
    return answer


def service_of(maker: Maker, *, named: bool = False) -> Any:
    answer = maker.service.answer
    answer.setdefault("name", "Ops")
    maker.client.list_vaults = AsyncMock(return_value=[{**answer, "format": 2}])
    status = {"identity": {"identity_id": ALICE.identity_id},
              "last_holder_vaults": [{"vault_id": VAULT, "name": answer["name"]}] if named else []}
    return SimpleNamespace(
        identity=SimpleNamespace(status=AsyncMock(return_value=status)),
        _user_id=AsyncMock(return_value=ALICE.user_id), vaults=maker.client,
        store=SimpleNamespace(has_persisted_identity=lambda: True))


async def warned(maker: Maker, *, named: bool = False, reason: str | None = None) -> reset_impact.ResetImpact:
    only_me(maker)
    return await reset_impact.assess(service_of(maker, named=named), reason)


def said(impact: reset_impact.ResetImpact) -> str:
    (vault,) = impact.team_vaults
    on_the_line = "\n".join(cli_vault._vault_lines(vault))
    on_the_screen = "\n".join(dialog_lines(vault, lambda text: text))
    for sentence in (OWNER_SAYS, PUBLISH_SAYS, UNCONFIRMED_SAYS, AT_RISK_SAYS):
        assert (sentence in on_the_line) == (sentence in on_the_screen), sentence
    return f"{on_the_line}\n{on_the_screen}"


@pytest.mark.asyncio
async def test_without_a_recovery_key_the_items_are_said_to_be_lost(tmp_path: Path) -> None:
    impact = await warned(Maker(tmp_path))

    assert impact.unchecked == () and LOST_SAYS in said(impact)


@pytest.mark.asyncio
async def test_a_proven_key_of_the_owner_is_a_way_back(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await maker.make()

    impact = await warned(maker)

    assert impact.team_vaults == () and impact.unchecked == ()
    assert [vault.name for vault in impact.recovery_only] == [maker.service.answer["name"]]
    line = "after the reset you can open it only with its recovery key. Have that printed key at hand."
    assert line in "\n".join(cli_vault._reset_warning(impact))
    assert line in "\n".join(description_lines(impact, None, lambda text: text))


@pytest.mark.asyncio
async def test_a_vault_the_service_names_stays_named_whatever_is_listed(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await maker.make()

    impact = await warned(maker, named=True)

    assert UNCONFIRMED_SAYS in said(impact)


@pytest.mark.asyncio
@pytest.mark.parametrize("why", [
    "no proof", "signature", "two records", "removed here", "removal refused", "change owed",
])
async def test_a_key_something_speaks_against_is_in_doubt(tmp_path: Path, why: str) -> None:
    maker = Maker(tmp_path)
    made = (await maker.make())["escrow_id"]
    row = maker.keys()[0]
    if why == "no proof":
        row.update(grant_proof=None, granted_version=None)
    elif why == "signature":
        row["label"] = "renamed by someone"
    elif why == "two records":
        maker.keys().append({**row, "label": "another"})
    elif why == "removed here":
        maker.state.remember_removed_recovery_key(VAULT, made)
    elif why == "removal refused":
        maker.state.mark_removal_refused(VAULT, made, day="2026-01-02")
    else:
        maker.state.owe_removal_rotation(VAULT, made, version=1, user_id=ALICE.user_id)

    impact = await warned(maker)

    assert UNCONFIRMED_SAYS in said(impact) and LOST_SAYS not in said(impact)


@pytest.mark.asyncio
async def test_only_the_owner_can_use_one(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await maker.make()
    for entry in maker.service.answer["roster"]:
        if entry["user_id"] == ALICE.user_id:
            entry["role"] = "admin"
    maker.service.answer["my_role"] = "admin"

    impact = await warned(maker)

    assert OWNER_SAYS in said(impact)


@pytest.mark.asyncio
async def test_unpublished_keys_are_said_with_the_command_that_publishes_them(tmp_path: Path, monkeypatch) -> None:
    maker = Maker(tmp_path)
    await maker.make()
    monkeypatch.setattr(upgrade, "_own_record", AsyncMock(return_value=(OwnRecord.NOT_PUBLISHED, False)))

    impact = await warned(maker)

    assert PUBLISH_SAYS in said(impact)


@pytest.mark.asyncio
@pytest.mark.parametrize("named", [False, True], ids=["found", "named"])
async def test_a_reset_as_compromised_says_the_keys_are_at_risk(tmp_path: Path, named: bool) -> None:
    maker = Maker(tmp_path)
    await maker.make()

    impact = await warned(maker, named=named, reason="compromised")

    assert AT_RISK_SAYS in said(impact) and UNCONFIRMED_SAYS not in said(impact)


@pytest.mark.asyncio
@pytest.mark.parametrize("named", [False, True], ids=["found", "named"])
async def test_a_verified_read_that_refuses_is_not_judged(tmp_path: Path, named: bool) -> None:
    maker = Maker(tmp_path)
    await maker.make()
    maker.client.get_vault = AsyncMock(side_effect=ValueError("does not verify"))

    impact = await warned(maker, named=named, reason="compromised")

    assert impact.unchecked == (maker.service.answer["name"],)
    assert len(impact.team_vaults) == int(named)


@only_on("an app that does not read the newer format says to update")
@pytest.mark.asyncio
@pytest.mark.parametrize("escrow, access, known, kept", [
    ([], None, {}, False),
    ([{"escrow_id": "e", "revoked_at": None}], None, {}, True),
    ([], {"state": "escrow", "escrow_ids": []}, {}, True),
    ([], None, {"e": object()}, True),
], ids=["no key", "listed", "named by the access answer", "known here"])
async def test_the_keep_the_vault_line_needs_a_recovery_key_that_may_exist(escrow, access, known, kept) -> None:
    row = {"vault_id": VAULT, "kind": "personal", "scope": f"user:{ALICE.user_id}", "name": "Mine", "format": 2}
    vaults = SimpleNamespace(
        list_vaults=AsyncMock(return_value=[row]),
        fetch_vault=AsyncMock(return_value={**row, "escrow": escrow, "access_recovery": access}),
        _state=SimpleNamespace(known_recovery_keys=lambda _vault: known))
    service = SimpleNamespace(
        identity=SimpleNamespace(status=AsyncMock(return_value={})),
        _user_id=AsyncMock(return_value=ALICE.user_id), vaults=vaults,
        store=SimpleNamespace(has_persisted_identity=lambda: True))

    impact = await reset_impact.assess(service)

    assert impact.personal_vault_newer is kept and impact.has_personal_vault is True


def test_a_listed_key_without_an_id_stops_the_review() -> None:
    state = SimpleNamespace(removed_recovery_keys=lambda _vault: set(), known_recovery_keys=lambda _vault: {})
    vault = {"vault_id": VAULT, "escrow": [{"label": "sheet", "revoked_at": None}]}

    with pytest.raises(StartOverRefused) as caught:
        newer_start_over.keys_to_ask_about(vault, state, ())

    assert caught.value.code == "unreadable_answer"


@pytest.mark.asyncio
async def test_a_next_step_that_cannot_be_worked_out_is_logged(caplog) -> None:
    services = SimpleNamespace(next_step=AsyncMock(side_effect=AttributeError("no such thing")))

    assert await cli_vault._next_step(services, {}) is None

    assert "Could not work out the next step (AttributeError)" in caplog.text


@pytest.mark.asyncio
async def test_a_reported_holder_does_not_hide_that_the_recovery_key_is_needed(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await maker.make()
    answer = only_me(maker)
    other = dict(answer["roster"][0], user_id=ALICE.user_id + 1, role="member", identity=None, name="Sam")
    answer["roster"].append(other)
    other.update(grant={"version": 1}, status="identity_compromised", grant_status="granted")

    impact = await reset_impact.assess(service_of(maker))

    assert impact.team_vaults == () and len(impact.recovery_only) == 1


@pytest.mark.asyncio
async def test_a_grant_of_an_older_version_than_the_head_is_no_holder(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await maker.rotate()
    answer = only_me(maker)
    other = dict(answer["roster"][0], user_id=ALICE.user_id + 1, role="member", identity=None, name="Sam")
    answer["roster"].append(other)
    other.update(grant={"version": 1}, status="granted", grant_status="granted")

    impact = await reset_impact.assess(service_of(maker))

    (at_stake,) = impact.team_vaults
    assert len(at_stake.waiting) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("readable", [True, False], ids=["read", "not read"])
async def test_each_vault_is_read_once_and_the_own_keys_once(tmp_path: Path, monkeypatch, readable: bool) -> None:
    maker = Maker(tmp_path)
    await maker.make()
    only_me(maker)
    service = service_of(maker)
    rows = await maker.client.list_vaults()
    maker.client.list_vaults = AsyncMock(return_value=[*rows, *rows])
    reads = AsyncMock(wraps=maker.client.fetch_vault)
    monkeypatch.setattr(maker.client, "fetch_vault", reads)
    original = upgrade._own_record
    own = AsyncMock(wraps=original) if readable else AsyncMock(side_effect=ConnectionError("gone"))
    monkeypatch.setattr(upgrade, "_own_record", own)

    impact = await reset_impact.assess(service)

    assert reads.await_count == 2 and own.await_count == 1
    assert impact.unchecked == ()
    if not readable:
        assert [vault.recovery_key_doubt for vault in impact.team_vaults] == ["unconfirmed"] * 2


@pytest.mark.asyncio
async def test_a_key_that_stays_while_another_may_be_removed_is_no_reassurance(tmp_path: Path, monkeypatch) -> None:
    maker = Maker(tmp_path)
    await maker.make()
    monkeypatch.setattr(newer_reset_impact, "judge", AsyncMock(return_value=(newer_reset_impact.WAY_BACK, True, "")))

    impact = await warned(maker, reason="compromised")

    assert impact.recovery_only == () and AT_RISK_SAYS in said(impact) and UNCONFIRMED_SAYS not in said(impact)
