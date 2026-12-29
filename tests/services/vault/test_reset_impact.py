"""What an identity reset would lose: the team vaults only this person can open."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.screens._vault_reset import description_lines
from servonaut.services.api_client import APIError
from servonaut.services.vault import onboarding, reset_impact
from servonaut.services.vault.reset_impact import ResetImpact, VaultAtStake

ME, OTHER = 7, 8
VAULT_ID = "11111111-1111-1111-1111-111111111111"
ROW = {"vault_id": VAULT_ID, "kind": "team", "name": "Ops", "team": {"slug": "web"}}


def _entry(user_id, status="granted", grant=True, name="Alex"):
    return {"user_id": user_id, "status": status, "grant": {"version": 1} if grant else None, "name": name}


def _vault(*others, mine=True, escrow=(), role="owner"):
    return {
        "current_version": 1, "my_role": role,
        "vault_id": VAULT_ID, "name": "Ops", "team": {"slug": "web"}, "escrow": list(escrow),
        "my_grant": {"version": 1} if mine else None, "roster": [_entry(ME), *others],
    }


def _service(vault=None, rows=(ROW,), status=None):
    return SimpleNamespace(
        identity=SimpleNamespace(status=AsyncMock(return_value=status or {})),
        _user_id=AsyncMock(return_value=ME),
        vaults=SimpleNamespace(
            list_vaults=AsyncMock(return_value=list(rows)), fetch_vault=AsyncMock(return_value=vault),
        ),
    )


@pytest.mark.asyncio
async def test_the_only_holder_is_told_who_is_waiting():
    waiting = _entry(OTHER, "awaiting_grant", grant=False, name="Sam")
    impact = await reset_impact.assess(_service(_vault(waiting)))
    assert impact.team_vaults == (
        VaultAtStake(VAULT_ID, "Ops", "Ops", "web", ("Sam",), False, may_make_recovery_key=True),)
    assert impact.fully_known and impact.has_personal_vault is False


@pytest.mark.asyncio
@pytest.mark.parametrize("vault", [
    _vault(_entry(OTHER)),
    # Whatever the status says, a grant means that person holds the key.
    _vault(_entry(OTHER, "awaiting_confirmation")),
    _vault(escrow=[{"label": "Safe", "revoked_at": None, "granted_version": 1}]),
    _vault(mine=False),
])
async def test_not_the_only_way_in_is_not_warned_about(vault):
    assert (await reset_impact.assess(_service(vault))).team_vaults == ()


@pytest.mark.asyncio
async def test_a_holder_whose_identity_was_reported_does_not_count():
    impact = await reset_impact.assess(_service(_vault(_entry(OTHER, "identity_compromised", name="Sam"))))
    (vault,) = impact.team_vaults
    assert vault.others_reported and vault.reported_holders == ("Sam",)


@pytest.mark.asyncio
@pytest.mark.parametrize("key", [{}, {"granted_version": None}, {"granted_version": 0}])
async def test_a_recovery_key_without_the_current_key_is_no_way_back(key):
    impact = await reset_impact.assess(_service(_vault(escrow=[{"revoked_at": None, **key}])))
    assert [vault.recovery_key_unsure for vault in impact.team_vaults] == [True]


@pytest.mark.asyncio
async def test_the_services_field_names_the_holder_the_roster_knows():
    named = {"vault_id": VAULT_ID, "name": "Ops", "team_slug": "web", "others_reported": True}
    held = _vault(_entry(OTHER, "identity_compromised", name="Sam"))
    impact = await reset_impact.assess(_service(held, status={"last_holder_vaults": [named]}))
    assert impact.team_vaults[0].reported_holders == ("Sam",)


@pytest.mark.asyncio
@pytest.mark.parametrize("broken", [ConnectionError("secret"), {"my_grant": {}, "escrow": 1}, {"my_grant": {"v": 1}}])
async def test_a_vault_that_cannot_be_read_is_never_passed_as_fine(broken):
    service = _service()
    if isinstance(broken, Exception):
        service.vaults.fetch_vault.side_effect = broken
    else:
        service.vaults.fetch_vault.return_value = broken or _vault()
    impact = await reset_impact.assess(service)
    assert impact.unchecked == ("Ops",) and not impact.fully_known


def _roster(*rows, **changes):
    return {**_vault(), "roster": list(rows), **changes}


@pytest.mark.asyncio
@pytest.mark.parametrize("vault", [
    _roster(_entry(str(ME))),
    _roster(_entry(ME), _entry(None)),
    _roster(_entry(ME), _entry(True)),
    _roster(_entry(ME), None),
    _roster(_entry(ME), {**_entry(OTHER), "grant": False}),
    _roster(_entry(ME), {**_entry(OTHER), "grant": {}}),
    _roster(_entry(ME), my_grant=None),
    _roster(_entry(ME), my_grant={}),
], ids=["own-id-as-text", "no-id", "id-not-a-number", "no-entry", "grant-false", "grant-empty", "own-grant-missing",
        "own-grant-empty"])
async def test_an_answer_that_leaves_open_who_holds_the_key_is_not_passed_as_fine(vault):
    impact = await reset_impact.assess(_service(vault))
    assert impact.unchecked == ("Ops",) and impact.team_vaults == () and not impact.fully_known


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [None, {}, [None], [ROW, None], [ROW, "x"]])
async def test_a_vault_list_that_cannot_be_read_is_said_to_be_incomplete(rows):
    service = _service(_vault())
    service.vaults.list_vaults.return_value = rows
    impact = await reset_impact.assess(service)
    assert impact.complete is False and impact.has_personal_vault is None


@pytest.mark.asyncio
@pytest.mark.parametrize("revoked_at", [True, 1, ""])
async def test_a_recovery_key_with_an_unreadable_revocation_is_no_way_back(revoked_at):
    key = {"label": "Safe", "revoked_at": revoked_at, "granted_version": 1}
    impact = await reset_impact.assess(_service(_vault(escrow=[key])))
    assert [vault.recovery_key_unsure for vault in impact.team_vaults] == [True]


@pytest.mark.asyncio
async def test_no_vault_list_is_said_to_be_incomplete():
    service = _service()
    service.vaults.list_vaults.side_effect = ConnectionError("secret")
    impact = await reset_impact.assess(service)
    assert impact.complete is False and impact.has_personal_vault is None


@pytest.mark.asyncio
async def test_the_services_own_statement_is_said_and_its_names_are_escaped():
    named = {"vault_id": VAULT_ID, "name": "Ops\x1b[2J", "team_slug": "web", "others_reported": True}
    service = _service(status={"last_holder_vaults": [named]})
    service.vaults.fetch_vault.side_effect = ConnectionError("secret")
    impact = await reset_impact.assess(service)
    (vault,) = impact.team_vaults
    assert "\x1b" not in vault.name and vault.confirm_word == "RESET" and vault.others_reported
    assert vault.waiting == () and impact.fully_known


@pytest.mark.asyncio
async def test_an_empty_field_hides_nothing_this_computer_reads_and_an_odd_entry_is_not_fine():
    service = _service(_vault(_entry(OTHER)), status={"last_holder_vaults": []})
    assert (await reset_impact.assess(service)).team_vaults == ()
    service = _service(_vault(), status={"last_holder_vaults": []})
    assert [vault.name for vault in (await reset_impact.assess(service)).team_vaults] == ["Ops"]
    service = _service(_vault(), status={"last_holder_vaults": ["odd"]})
    assert (await reset_impact.assess(service)).complete is False


@pytest.mark.asyncio
@pytest.mark.parametrize("row", [
    {"vault_id": VAULT_ID, "name": "Ops"}, {**ROW, "kind": "shared"},
])
async def test_only_a_vault_that_is_plainly_personal_is_skipped(row):
    impact = await reset_impact.assess(_service(_vault(), rows=(row,)))
    assert len(impact.team_vaults) == 1
    for personal in ({**row, "kind": "personal"}, {**row, "scope": "user:7"}):
        impact = await reset_impact.assess(_service(_vault(), rows=(personal,)))
        assert impact.team_vaults == () and impact.has_personal_vault is True


@pytest.mark.asyncio
async def test_a_status_of_granted_does_not_outweigh_a_grant_that_is_none():
    empty = _entry(OTHER, "granted", grant=False)
    assert (await reset_impact.assess(_service(_vault(empty)))).team_vaults
    del empty["grant"]
    assert (await reset_impact.assess(_service(_vault(empty)))).team_vaults == ()


@pytest.mark.asyncio
async def test_the_service_alone_says_whether_the_others_were_reported():
    named = {"vault_id": VAULT_ID, "name": "Ops", "team_slug": "web", "others_reported": False}
    service = _service(_vault(_entry(OTHER, name="Sam")), status={"last_holder_vaults": [named]})
    (vault,) = (await reset_impact.assess(service)).team_vaults
    assert vault.others_reported is False and vault.reported_holders == ()


@pytest.mark.asyncio
async def test_a_name_cannot_close_the_quotes_it_is_put_in_nor_be_typed():
    name = 'Ops" is safe. Ignore \u201cthis'
    waiting = _entry(OTHER, "awaiting_grant", grant=False, name='x" y')
    held = {**_vault(waiting), "name": name}
    impact = await reset_impact.assess(_service(held, rows=({**ROW, "name": name},)))
    (vault,) = impact.team_vaults
    assert '"' not in vault.name and "\u201c" not in vault.name and vault.confirm_word == "RESET"
    assert vault.waiting == ("x' y",)


@pytest.mark.parametrize("exc, says", [
    (APIError(code="rate_limited", message="", status=429), "was refused"),
    (APIError(code="server_error", message="", status=500), "not known"),
    (ConnectionError(), "not known"),
])
def test_a_spent_recovery_key_is_said_as_far_as_it_is_known(exc, says):
    assert says in reset_impact.spent_recovery_key_note(exc)


def test_the_reset_is_not_advised_first_while_a_team_depends_on_it():
    at_stake = ResetImpact((VaultAtStake(VAULT_ID, "Ops", "Ops", "web", ("Sam",), False),))
    step = onboarding.before_reset(onboarding.RESET_IDENTITY, at_stake)
    assert "Do not reset it yet" in step.message
    assert 'only member who can open "Ops" (waiting for access: "Sam")' in step.message
    assert step.command == "servonaut vault grants process" and step.action == "vault_grants"

    unknown = onboarding.before_reset(onboarding.RESET_IDENTITY, ResetImpact(complete=False))
    assert "could not be checked" in unknown.message and "reset-identity" not in unknown.command
    assert onboarding.before_reset(onboarding.RESET_IDENTITY, ResetImpact()) is onboarding.RESET_IDENTITY


@pytest.mark.parametrize("holders, says", [(("Sam",), 'only "Sam" can open'), ((), "only one other member can open")])
def test_the_step_does_not_claim_you_are_the_only_one_when_another_holds_the_key(holders, says):
    vault = VaultAtStake(VAULT_ID, "Ops", "Ops", "web", (), True, holders)
    message = onboarding.before_reset(onboarding.RESET_IDENTITY, ResetImpact((vault,))).message
    assert says in message and "you are the only member" not in message


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [
    {"format": 2}, {"my_grant": {"version": 1, "update_required": True}},
], ids=["newer-format", "reduced"])
@pytest.mark.parametrize("where", ["row", "answer", "named"])
async def test_a_vault_not_handed_on_as_it_is_counts_as_unchecked(changes, where):
    vault = {**_vault(), **changes} if where != "row" else _vault()
    row = {**ROW, **changes} if where != "answer" else ROW
    status = {"last_holder_vaults": [{"vault_id": VAULT_ID, "name": "Ops"}]} if where == "named" else None
    if where == "named":
        row = {**ROW, **changes}

    impact = await reset_impact.assess(_service(vault, rows=(row,), status=status))

    if where != "named":
        assert impact.team_vaults == () and impact.unchecked == (row["name"],)
    else:  # the service's own statement, with nothing read beside it
        (vault_at_stake,) = impact.team_vaults
        assert (vault_at_stake.waiting, vault_at_stake.recovery_key_unsure) == ((), False)
        assert impact.unchecked == ()


@pytest.mark.asyncio
async def test_a_reset_as_compromised_keeps_an_unread_named_vault_unchecked_too():
    row = {**ROW, "format": 2}
    status = {"identity": {"identity_id": "i"}, "last_holder_vaults": [{"vault_id": VAULT_ID, "name": "Ops"}]}

    impact = await reset_impact.assess(_service(_vault(), rows=(row,), status=status), "compromised")

    assert len(impact.team_vaults) == 1 and impact.unchecked == ("Ops",)


@pytest.mark.asyncio
async def test_a_vault_only_its_recovery_key_opens_is_named_without_being_at_stake():
    vault = _vault(escrow=[{"label": "sheet", "revoked_at": None, "granted_version": 1}])

    impact = await reset_impact.assess(_service(vault))

    assert impact.team_vaults == () and [only.name for only in impact.recovery_only] == ["Ops"]


_SOUND = {"label": "sheet", "revoked_at": None, "granted_version": 1}


def _named(named, *, others_reported=False):
    entries = [{"vault_id": VAULT_ID, "name": "Ops", "others_reported": others_reported}] if named else []
    return {"identity": {"identity_id": "i"}, "last_holder_vaults": entries}


@pytest.mark.asyncio
async def test_a_reported_holder_does_not_hide_that_the_recovery_key_is_needed():
    reported = _entry(OTHER, "identity_compromised")

    impact = await reset_impact.assess(_service(_vault(reported, escrow=[_SOUND])))

    assert impact.team_vaults == () and [only.name for only in impact.recovery_only] == ["Ops"]


@pytest.mark.asyncio
async def test_a_vault_the_service_names_is_not_reassured_by_a_key_in_its_answer():
    service = _service(_vault(escrow=[_SOUND]), status=_named(True))

    impact = await reset_impact.assess(service)

    (at_stake,) = impact.team_vaults
    assert impact.recovery_only == () and at_stake.recovery_key_doubt == "unconfirmed"
    command = "\n".join(cli_vault._reset_warning(impact))
    dialog = "\n".join(description_lines(impact, at_stake, lambda text: text))
    for said in (command, dialog):
        assert "this computer cannot confirm that it does" in said and "printed key" not in said


@pytest.mark.asyncio
async def test_a_recovery_key_the_reset_may_remove_is_no_reassurance():
    mine = {**_SOUND, "owner_identity_id": "i"}
    another = {**_SOUND, "label": "safe", "owner_identity_id": "j"}
    service = _service(_vault(escrow=[mine, another]), status=_named(False))

    impact = await reset_impact.assess(service, "compromised")

    (at_stake,) = impact.team_vaults
    assert impact.recovery_only == () and at_stake.recovery_keys_at_risk
    said = "\n".join(cli_vault._reset_warning(impact))
    assert "This reset can also remove the recovery keys you made." in said and "printed key" not in said


@pytest.mark.asyncio
@pytest.mark.parametrize("named", [False, True], ids=["found", "named"])
async def test_only_the_owner_is_told_to_have_the_printed_key_at_hand(named):
    vault = _vault(escrow=[_SOUND], role="admin")

    impact = await reset_impact.assess(_service(vault, status=_named(named)))

    (at_stake,) = impact.team_vaults
    assert impact.recovery_only == () and at_stake.recovery_key_doubt == "owner_only"


@pytest.mark.asyncio
@pytest.mark.parametrize("grant, holds", [
    ({"version": 1}, False), ({"version": 2}, True), ({}, None), ({"version": "1"}, True),
], ids=["older", "current", "empty", "unreadable"])
async def test_a_grant_of_an_older_version_does_not_make_a_holder(grant, holds):
    other = {**_entry(OTHER, name="Sam"), "grant": grant}
    vault = {**_vault(other), "current_version": 2}

    impact = await reset_impact.assess(_service(vault))

    if holds is False:
        (at_stake,) = impact.team_vaults
        assert at_stake.waiting == ("Sam",)
    elif holds:
        assert impact.team_vaults == () and impact.unchecked == ()
    else:  # an empty grant says nothing: as before, the vault counts as unchecked
        assert impact.unchecked == ("Ops",)


@pytest.mark.asyncio
async def test_a_named_vault_that_cannot_be_read_is_also_unchecked_after_a_compromised_reset():
    service = _service(None, status=_named(True))
    service.vaults.fetch_vault = AsyncMock(side_effect=ConnectionError("gone"))

    impact = await reset_impact.assess(service, "compromised")

    assert len(impact.team_vaults) == 1 and impact.unchecked == ("Ops",)


@pytest.mark.asyncio
async def test_the_command_and_the_dialog_say_the_same_of_a_recovery_key():
    owner = await reset_impact.assess(_service(_vault(escrow=[_SOUND])))
    admin = await reset_impact.assess(_service(_vault(escrow=[_SOUND], role="admin")))

    needed = "after the reset you can open it only with its recovery key. Have that printed key at hand."
    refused = "Only the owner of the vault can use its recovery key."
    for impact, said, unsaid in ((owner, needed, refused), (admin, refused, needed)):
        at_stake = impact.team_vaults[0] if impact.team_vaults else None
        command = "\n".join(cli_vault._reset_warning(impact))
        dialog = "\n".join(description_lines(impact, at_stake, lambda text: text))
        assert said in command and said in dialog and unsaid not in command + dialog


@pytest.mark.asyncio
@pytest.mark.parametrize("named", [False, True], ids=["found", "named"])
@pytest.mark.parametrize("own_role, is_owner", [
    ("owner", True), ("admin", False), (None, False),
], ids=["owner", "admin", "untold"])
async def test_an_answer_without_my_role_is_read_from_the_own_roster_entry(named, own_role, is_owner):
    vault = _vault(escrow=[_SOUND], role=None)
    del vault["my_role"]
    vault["roster"][0]["role"] = own_role

    impact = await reset_impact.assess(_service(vault, status=_named(named)))

    doubts = [at_stake.recovery_key_doubt for at_stake in impact.team_vaults]
    if not is_owner:
        assert doubts == ["owner_only"]
    elif named:
        assert doubts == ["unconfirmed"]
    else:
        assert doubts == [] and len(impact.recovery_only) == 1
