"""The next vault step follows the identity, then the vaults the user can open."""
from __future__ import annotations

from functools import partial
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault import onboarding
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.command_service import VaultCommandService


def _status(*, identity: dict[str, Any] | None = None, local: str | None = "fp") -> dict[str, Any]:
    return {"remote": {"identity": identity}, "local_identity": local, "fingerprint": local}


_CONFIRMED = {"trust_status": "confirmed", "grantable": True}


@pytest.mark.parametrize(("status", "code"), [
    (_status(identity=None, local=None), "setup"),
    (_status(identity=_CONFIRMED, local=None), "add_device"),
    (_status(identity={"trust_status": "compromised"}), "reset_identity"),
    (_status(identity={"trust_status": "pending_confirmation", "grantable": False}), "confirm_identity"),
    (_status(identity=_CONFIRMED), "ready"),
])
def test_identity_steps_come_first(status: dict[str, Any], code: str) -> None:
    assert onboarding.next_step(status).code == code


def test_identity_step_ignores_vaults_until_the_identity_is_confirmed() -> None:
    pending = _status(identity={"trust_status": "pending_confirmation"})

    assert onboarding.next_step(pending, [], can_create_personal=True).code == "confirm_identity"


def test_a_solo_user_without_a_vault_is_offered_a_personal_one() -> None:
    step = onboarding.next_step(_status(identity=_CONFIRMED), [], can_create_personal=True)

    assert step.code == "create_vault"
    assert step.command == "servonaut vault create --name Personal"
    assert step.action == "vault_create"


def test_no_vault_is_suggested_while_a_reset_waits() -> None:
    status = _status(identity=_CONFIRMED)
    status["remote"]["pending_reset"] = {"requested_at": "2026-12-30T10:00:00Z", "expires_at": "2026-12-31T10:00:00Z"}

    step = onboarding.next_step(status, [], can_create_personal=True)

    assert (step.code, step.command, step.action) == ("reset_waits", None, None)
    assert "finished or cancelled" in step.message
    assert onboarding.next_step(status, [], can_create_personal=False).code == "no_vault"


def test_a_user_whose_plan_has_no_personal_vault_is_told_who_creates_one() -> None:
    step = onboarding.next_step(_status(identity=_CONFIRMED), [], can_create_personal=False)

    assert step.code == "no_vault"
    assert step.command is None


def test_a_member_without_a_grant_is_waiting_for_access() -> None:
    vaults = [{"kind": "team", "my_role": "member", "my_grant": None}]

    assert onboarding.next_step(_status(identity=_CONFIRMED), vaults).code == "awaiting_access"


def test_a_viewer_is_not_waiting_for_a_team_vault_key() -> None:
    vaults = [{"kind": "team", "my_role": "viewer", "my_grant": None}]

    assert onboarding.next_step(_status(identity=_CONFIRMED), vaults).code == "ready"


def test_granted_and_personal_vaults_are_ready() -> None:
    vaults = [{"kind": "team", "my_role": "member", "my_grant": {"version": 1}},
              {"kind": "personal", "my_role": "owner", "my_grant": {"version": 1}}]

    step = onboarding.next_step(_status(identity=_CONFIRMED), vaults)

    assert step.code == "ready"
    assert step.to_dict() == {"code": "ready", "message": "Your vault is ready.", "command": None, "action": None}


def test_a_computer_that_lost_its_key_file_is_sent_to_recover() -> None:
    status = {**_status(identity=_CONFIRMED, local=None), "custody_missing": True}

    step = onboarding.next_step(status)

    assert step.code == "recover_device"
    assert step.command == "servonaut vault recover"
    assert step.action == "vault_recover"
    assert "key file is missing" in step.message


def test_custody_missing_does_not_matter_once_this_computer_is_unlocked() -> None:
    status = {**_status(identity=_CONFIRMED), "custody_missing": True}

    assert onboarding.next_step(status).code == "ready"


def _ready_status(**remote: Any) -> dict[str, Any]:
    status = _status(identity=_CONFIRMED)
    status["remote"].update(remote)
    return status


def _personal(state: str | None, **changes: Any) -> dict[str, Any]:
    recovery = None if state is None else {"state": state}
    return {"kind": "personal", "vault_id": "v-1", "name": "Personal", "my_role": "owner", "my_grant": None,
            "access_recovery": recovery, "capabilities": ["discard_vault"], **changes}


def _team(state: str | None, *, members: list[int] | None = None, **changes: Any) -> dict[str, Any]:
    recovery = None if state is None else {"state": state, "member_user_ids": members or []}
    return {"kind": "team", "vault_id": "v-2", "name": "Platform team", "my_role": "owner", "my_grant": None,
            "access_recovery": recovery,
            "roster": [{"user_id": 1, "display_name": "Dana Example"}, {"user_id": 2, "name": "Lee Example"},
                       {"user_id": 3, "email": "kim@example.com"}],
            **changes}


@pytest.mark.parametrize(("vault", "code"), [
    (_personal("locked_out"), "start_over"),
    (_personal("escrow"), "keep_vault_recovery_key"),
    (_personal(None), "vault_state_unknown"),
    (_personal("held_by_member"), "vault_state_unknown"),
    (_personal("locked_out", capabilities=[]), "vault_cannot_be_removed"),
])
def test_a_personal_vault_without_a_key_is_not_ready(vault: dict[str, Any], code: str) -> None:
    step = onboarding.next_step(_ready_status(), [vault])

    assert step.code == code
    offered = code in {"start_over", "keep_vault_recovery_key"}
    assert (step.command, step.action) == ("servonaut vault start-over" if offered else None, None)
    assert ("start over" in step.message.lower()) is offered


@pytest.mark.parametrize(("state", "code"), [
    ("locked_out", "start_over"),
    ("escrow", "keep_vault_recovery_key"),
    ("sealed_elsewhere", "vault_state_unknown"),
])
def test_a_grant_does_not_open_a_personal_vault_the_service_calls_closed(state: str, code: str) -> None:
    step = onboarding.next_step(_ready_status(), [_personal(state, my_grant={"version": 1})])

    assert step.code == code
    offered = code in {"start_over", "keep_vault_recovery_key"}
    assert (step.command, step.action) == ("servonaut vault start-over" if offered else None, None)


@pytest.mark.parametrize("grant", [{"version": 1}, None])
def test_a_personal_vault_is_only_offered_its_recovery_key_in_words(grant: dict[str, Any] | None) -> None:
    step = onboarding.next_step(_ready_status(), [_personal("escrow", my_grant=grant)])

    assert step.message == (
        "Your personal vault can only be opened with its own recovery key (it starts with SVTR1-). "
        "The key still works, but Servonaut cannot yet open a personal vault with it after an identity "
        "reset. Keep the key and the vault if you want to wait until it can. "
        "If you no longer have the key, you can start over with an empty vault."
    )
    assert step.command == "servonaut vault start-over"


def test_a_personal_vault_with_a_grant_and_nothing_more_stays_open() -> None:
    vault = _personal(None, my_grant={"version": 1})

    assert onboarding.next_step(_ready_status(), [vault]).code == "ready"


def test_a_waiting_reset_is_named_before_anything_about_removing_the_vault() -> None:
    status = _ready_status(pending_reset={"expires_at": "later"})

    assert onboarding.next_step(status, [_personal("locked_out")]).code == "vault_reset_pending"


def test_the_identity_step_still_comes_before_an_unopenable_vault() -> None:
    status = _status(identity={"trust_status": "compromised"})

    assert onboarding.next_step(status, [_personal("locked_out")]).code == "reset_identity"


def test_a_team_owner_is_told_who_can_still_open_the_vault() -> None:
    step = onboarding.next_step(_ready_status(), [_team("held_by_member", members=[1])])

    assert step.code == "held_by_member"
    assert 'the team vault "Platform team"' in step.message
    assert "but Dana Example still can. Make Dana Example an admin of the team." in step.message
    assert "Servonaut may first ask you to approve your own earlier vault identity." in step.message
    assert "Dana Example needs a device that still works, or their own recovery key." in step.message


@pytest.mark.parametrize(("members", "who"), [
    ([1, 2], "Dana Example and Lee Example still can. Make one of them"),
    ([1, 2, 3], "Dana Example, Lee Example and 1 more still can. Make one of them"),
    ([99, 1], "Dana Example still can. Make Dana Example an admin"),
])
def test_several_key_holders(members: list[int], who: str) -> None:
    assert who in onboarding.next_step(_ready_status(), [_team("held_by_member", members=members)]).message


@pytest.mark.parametrize("role", ["owner", "admin"])
@pytest.mark.parametrize(("members", "roster"), [([99], None), ([], None), ([1], []), ([1], "unreadable")])
def test_a_key_holder_who_cannot_be_named_is_not_to_be_made_admin(
    role: str, members: list[int], roster: object
) -> None:
    changes = {} if roster is None else {"roster": roster}
    vault = _team("held_by_member", members=members, my_role=role, **changes)

    step = onboarding.next_step(_ready_status(), [vault])

    assert step.code == "held_by_member"
    assert step.message == (
        'You cannot open the team vault "Platform team" with your new vault identity, but a member still can. '
        "Servonaut could not read who that is. Refresh before you change anything in the team. Nothing is lost."
    )


def test_names_from_the_service_cannot_steer_the_terminal() -> None:
    vault = _team("held_by_member", members=[1], name="Team\x1b[2J",
                  roster=[{"user_id": 1, "display_name": "Dana\x1b[31m"}])

    assert "\x1b" not in onboarding.next_step(_ready_status(), [vault]).message


def test_an_admin_is_told_to_ask_the_owner() -> None:
    vault = _team("held_by_member", members=[1], my_role="admin")

    message = onboarding.next_step(_ready_status(), [vault]).message

    assert "Ask the team's owner to make Dana Example an admin." in message
    assert "Make Dana Example" not in message
    assert "Servonaut may first ask you" not in message
    assert "Dana Example needs a device that still works, or their own recovery key." in message


def _support_roster(*statuses: str) -> list[dict[str, Any]]:
    names = ["Dana Example", "Lee Example"]
    return [{"user_id": number, "display_name": names[number - 1], "status": status}
            for number, status in enumerate(statuses, start=1)]


@pytest.mark.parametrize("role, way", [
    ("owner", "make Dana Example an admin of the team"),
    ("admin", "ask the team's owner to make Dana Example an admin"),
])
def test_a_reported_key_holder_is_the_way_back_and_must_not_reset(role: str, way: str) -> None:
    vault = _team("held_by_member", members=[1], my_role=role, roster=_support_roster("identity_compromised"))

    step = onboarding.next_step(_ready_status(), [vault])

    assert step.code == onboarding.HOLDER_NEEDS_SUPPORT
    assert (step.command, step.action) == (None, None)
    for said in ("Dana Example still can", "reported as compromised", "Nobody there may reset it yet", way,
                 f"vault rotate --vault {vault['vault_id']}", "Nothing is lost so far."):
        assert said in step.message
    assert "support" not in step.message


def test_one_other_key_holder_keeps_the_normal_way() -> None:
    vault = _team("held_by_member", members=[1, 2], roster=_support_roster("identity_compromised", "active"))

    step = onboarding.next_step(_ready_status(), [vault])

    assert step.code == "held_by_member"
    assert "Make Lee Example an admin" in step.message
    assert "Dana" not in step.message


@pytest.mark.asyncio
async def test_one_unreadable_team_vault_does_not_hide_the_others() -> None:
    rows = [_team("held_by_member", members=[1], vault_id="v-unreadable"),
            _team("held_by_member", members=[1], vault_id="v-readable")]
    for row in rows:
        del row["roster"]

    async def fetch_vault(vault_id: str) -> dict[str, Any]:
        if vault_id == "v-unreadable":
            raise OSError("offline")
        return {"roster": _support_roster("identity_compromised")}

    facade = SimpleNamespace(vaults=SimpleNamespace(fetch_vault=fetch_vault))

    read = await VaultCommandService.add_holder_names(facade, rows)

    assert [onboarding.vault_problem(row, _ready_status()) for row in read] == [
        "held_by_member", onboarding.HOLDER_NEEDS_SUPPORT,
    ]
    assert onboarding.next_step(_ready_status(), read).code == onboarding.HOLDER_NEEDS_SUPPORT


def test_an_admin_is_sent_to_the_owner_when_only_their_recovery_key_is_left() -> None:
    step = onboarding.next_step(_ready_status(), [_team("owner_escrow", my_role="admin")])

    assert step.code == "team_owner_escrow"
    assert "The team's owner can recover it" in step.message
    assert step.command is None


def test_another_admin_keeps_the_waiting_message() -> None:
    step = onboarding.next_step(_ready_status(), [_team("another_admin", my_role="admin")])

    assert step is onboarding.AWAITING_ACCESS


def test_a_plain_member_is_only_told_to_wait() -> None:
    vault = _team("held_by_member", members=[1], my_role="member")

    assert onboarding.next_step(_ready_status(), [vault]).code == "awaiting_access"


def test_an_owner_learns_that_nobody_holds_the_key() -> None:
    step = onboarding.next_step(_ready_status(), [_team("locked_out")])

    assert step.code == "team_locked_out"
    assert step.command is None


def test_an_owner_is_given_the_recovery_command_by_vault_id() -> None:
    step = onboarding.next_step(_ready_status(), [_team("escrow", vault_id="v 2;id", name="x; echo no")])

    assert step.code == "team_escrow"
    assert step.command == "servonaut vault escrow recover --vault 'v 2;id'"


def test_an_owner_without_a_stated_reason_is_still_waiting() -> None:
    assert onboarding.next_step(_ready_status(), [_team(None)]).code == "awaiting_access"


def test_the_own_vault_is_explained_before_a_team_vault() -> None:
    vaults = [_team("locked_out"), _personal("locked_out")]

    assert onboarding.next_step(_ready_status(), vaults).code == "start_over"


@pytest.mark.asyncio
async def test_status_reads_the_single_vault_for_the_names_the_list_lacks() -> None:
    row = _team("held_by_member", members=[1])
    roster = row.pop("roster")
    facade = SimpleNamespace(
        list_vaults=AsyncMock(return_value=[row]), can_create_personal_vault=lambda: False,
        vaults=SimpleNamespace(fetch_vault=AsyncMock(return_value={"vault_id": "v-2", "roster": roster})),
    )
    facade.add_holder_names = partial(VaultCommandService.add_holder_names, facade)

    step = await VaultCommandService.next_step(facade, _ready_status())

    assert "Dana Example still can" in step["message"]
    facade.vaults.fetch_vault.assert_awaited_once_with("v-2")


@pytest.mark.asyncio
async def test_a_vault_that_cannot_be_read_leaves_the_member_unnamed() -> None:
    row = _team("held_by_member", members=[1])
    del row["roster"]
    facade = SimpleNamespace(vaults=SimpleNamespace(fetch_vault=AsyncMock(side_effect=OSError("offline"))))

    rows = await VaultCommandService.add_holder_names(facade, [row])

    assert "could not read who that is" in onboarding.problem_step("held_by_member", rows[0]).message


def _own_row(**changes: Any) -> dict[str, Any]:
    return {**_personal("locked_out", my_grant={"version": 1}), "vault_id": "11111111-1111-4111-8111-111111111111",
            **changes}


def _picking_facade(rows: list[dict[str, Any]]) -> SimpleNamespace:
    """A command service whose own personal vault rows are the caller's; no vault may be read."""
    facade = SimpleNamespace(
        list_vaults=AsyncMock(return_value=rows),
        items=SimpleNamespace(is_own_personal_vault=lambda vault: True),
        vaults=SimpleNamespace(get_vault=AsyncMock(side_effect=AssertionError("a closed vault was read"))),
    )
    for name in ("_closed_personal", "_check_personal_row", "vault_choices", "own_personal_vault_id"):
        setattr(facade, name, partial(getattr(VaultCommandService, name), facade))
    return facade


@pytest.mark.asyncio
@pytest.mark.parametrize("grant", [{"version": 1}, None])
async def test_a_closed_personal_vault_is_neither_picked_nor_offered(grant: dict[str, Any] | None) -> None:
    facade = _picking_facade([_own_row(my_grant=grant)])

    for ask in (lambda: facade.own_personal_vault_id([_own_row(my_grant=grant)]), facade.vault_choices):
        with pytest.raises(PersonalVaultUnopenable) as refused:
            await ask()
        assert refused.value.problem == "start_over"
        assert str(refused.value) == onboarding.problem_step("start_over", _own_row()).message
    facade.vaults.get_vault.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_picker_for_one_team_does_not_speak_of_the_personal_vault() -> None:
    assert await _picking_facade([_own_row()]).vault_choices(team="example-team") == []


@pytest.mark.asyncio
async def test_a_secret_is_not_looked_up_in_a_closed_personal_vault() -> None:
    facade = SimpleNamespace(
        _secret_references={},
        vaults=SimpleNamespace(
            list_vaults=AsyncMock(return_value=[_own_row()]),
            get_vault=AsyncMock(side_effect=AssertionError("a closed vault was read")),
        ),
    )

    assert await VaultCommandService._secret_reference(facade, "db_password") is None


@pytest.mark.asyncio
async def test_member_checks_skip_a_closed_personal_vault() -> None:
    facade = SimpleNamespace(vaults=SimpleNamespace(
        list_vaults=AsyncMock(return_value=[_own_row()]),
        fetch_vault=AsyncMock(side_effect=AssertionError("a closed vault was read")),
    ))

    with pytest.raises(VaultUserError, match="nobody of that name or number"):
        await VaultCommandService.verify_member(facade, member="someone@example.com")
