"""What is said around an identity reset and after starting over."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.cli import vault
from servonaut.screens._vault_reset import description_lines
from servonaut.screens.vault import VaultScreen
from servonaut.services.api_client import APIError
from servonaut.services.vault import reset_impact
from servonaut.services.vault.errors import NO_LOCAL_IDENTITY, StartOverRefused, VaultUserError
from servonaut.services.vault.identity_store import IdentityStoreError

from tests._async_bounds import wait_until
from tests.services.vault.test_reset_impact import ME, OTHER, ROW, VAULT_ID, _entry, _vault
from tests.services.vault.test_start_over_removal import World
from tests.test_cli_vault_start_over import Service, marker, removed, review, run  # noqa: F401 - marker is a fixture
from tests.test_vault_screen import _StyledVaultHost, _VaultStatusService
from tests.test_vault_start_over_screen import VaultStartOverScreen

_NAMED = {"vault_id": VAULT_ID, "name": "Ops", "team_slug": "web", "others_reported": False}
_WAITING = "Leave this command running until then."
_MINE, _THEIRS = "identity-of-mine", "identity-of-theirs"


def _no_identity(status: dict[str, Any], *, failure: Exception | None = None, persisted: bool = False) -> Any:
    failure = failure or IdentityStoreError(NO_LOCAL_IDENTITY)
    return SimpleNamespace(
        identity=SimpleNamespace(status=AsyncMock(return_value=status)),
        _user_id=AsyncMock(return_value=ME),
        store=SimpleNamespace(has_persisted_identity=lambda: persisted),
        vaults=SimpleNamespace(
            list_vaults=AsyncMock(side_effect=failure), fetch_vault=AsyncMock(side_effect=failure),
        ),
    )


# -- the reset check on a computer without an identity ------------------------


@pytest.mark.asyncio
async def test_the_services_list_is_the_answer_without_an_identity_here() -> None:
    impact = await reset_impact.assess(_no_identity({"last_holder_vaults": []}), "lost_all_devices")

    assert impact.team_vaults == () and impact.complete and impact.fully_known
    assert impact.has_personal_vault is None


@pytest.mark.asyncio
async def test_a_vault_the_service_names_is_asked_for_by_name() -> None:
    impact = await reset_impact.assess(_no_identity({"last_holder_vaults": [_NAMED]}), "rotate")

    assert [vault.confirm_word for vault in impact.team_vaults] == ["Ops"] and impact.complete


@pytest.mark.asyncio
@pytest.mark.parametrize(("status", "failure", "persisted"), [
    ({}, None, False),
    ({"last_holder_vaults": "odd"}, None, False),
    ({"last_holder_vaults": ["odd"]}, None, False),
    ({"last_holder_vaults": []}, APIError(code="server_error", message="", status=500), False),
    ({"last_holder_vaults": []}, ConnectionError(), False),
    ({"last_holder_vaults": []}, None, True),
], ids=["no-field", "not-a-list", "odd-entry", "error-answer", "network", "identity-stored-here"])
async def test_anything_else_stays_unchecked(status, failure, persisted) -> None:
    impact = await reset_impact.assess(_no_identity(status, failure=failure, persisted=persisted))

    assert impact.complete is False


# -- the reason reaches the check ---------------------------------------------


def _key(owner: str, **changes: Any) -> dict[str, Any]:
    return {"label": "Safe", "revoked_at": None, "granted_version": 1, "owner_identity_id": owner, **changes}


def _with_identity(vault_: dict[str, Any], status: dict[str, Any] | None = None) -> Any:
    return SimpleNamespace(
        identity=SimpleNamespace(status=AsyncMock(return_value={"identity": {"identity_id": _MINE},
                                                                **(status or {})})),
        _user_id=AsyncMock(return_value=ME),
        vaults=SimpleNamespace(
            list_vaults=AsyncMock(return_value=[ROW]), fetch_vault=AsyncMock(return_value=vault_),
        ),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [None, {"last_holder_vaults": [_NAMED]}], ids=["worked-out", "named"])
@pytest.mark.parametrize("key", [_key(_MINE), _key(_MINE, granted_version=0), _key("")])
async def test_own_recovery_keys_are_no_sure_way_back_from_compromised(status, key) -> None:
    impact = await reset_impact.assess(_with_identity(_vault(escrow=[key]), status), "compromised")

    (at_stake,) = impact.team_vaults
    assert at_stake.recovery_keys_at_risk and at_stake.confirm_word == "Ops"


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", [None, "lost_all_devices", "rotate"])
async def test_with_other_reasons_an_own_recovery_key_counts(reason) -> None:
    impact = await reset_impact.assess(_with_identity(_vault(escrow=[_key(_MINE)])), reason)

    assert impact.team_vaults == ()


@pytest.mark.asyncio
async def test_another_persons_recovery_key_still_counts() -> None:
    held = _vault(escrow=[_key(_MINE), _key(_THEIRS)])

    (at_stake,) = (await reset_impact.assess(_with_identity(held), "compromised")).team_vaults

    # It is no lost vault, but the key in hand may be the one the reset removes.
    assert at_stake.recovery_keys_at_risk and not at_stake.recovery_key_unsure


@pytest.mark.asyncio
async def test_another_member_still_counts() -> None:
    held = _vault(_entry(OTHER), escrow=[_key(_MINE)])

    assert (await reset_impact.assess(_with_identity(held), "compromised")).team_vaults == ()


@pytest.mark.asyncio
async def test_without_an_identity_compromised_is_asked_as_carefully_as_before() -> None:
    impact = await reset_impact.assess(_no_identity({"last_holder_vaults": []}), "compromised")

    assert impact.complete is False


@pytest.mark.asyncio
async def test_both_questions_say_that_own_recovery_keys_can_go() -> None:
    impact = await reset_impact.assess(_with_identity(_vault(escrow=[_key(_MINE)])), "compromised")
    (at_stake,) = impact.team_vaults

    on_screen = " ".join(description_lines(impact, at_stake, str))
    at_terminal = " ".join(vault._reset_warning(impact))

    for said in (on_screen, at_terminal):
        assert "This reset can also remove the recovery keys you made." in said
        assert "you are the only one" not in said.lower()


# -- start over on a computer without an identity -----------------------------

_ADVICE = "servonaut vault reset-identity --reason lost_all_devices"


@pytest.mark.parametrize("argv", [("--dry-run",), ()], ids=["dry-run", "removal"])
def test_the_command_names_what_helps_without_an_identity(monkeypatch, capsys, argv) -> None:
    service = Service()
    service.personal_vault_row = AsyncMock(side_effect=IdentityStoreError(NO_LOCAL_IDENTITY))

    status, out, err = run(service, monkeypatch, capsys, *argv)

    said = out + err
    assert status == 1 and _ADVICE in said and "devices add" in said and "vault recover" in said
    assert "try again" not in said and service.confirmations == []


@pytest.mark.asyncio
async def test_the_review_of_a_named_vault_says_the_same(tmp_path) -> None:
    world = World(tmp_path)
    world.service.store.identity = None
    world.service.store.has_persisted_identity = lambda: False

    with pytest.raises(StartOverRefused) as refused:
        await world.flow.review(world.vault["vault_id"], [])

    assert refused.value.code == "no_local_identity" and world.posted == []
    assert "no vault identity yet" in VaultStartOverScreen._refusal_text(None, refused.value, "")


# -- waiting for the e-mail ---------------------------------------------------


def _reset_services(poll: Any) -> Any:
    return SimpleNamespace(
        poll_reset_identity=poll, status=AsyncMock(return_value={"local_identity": "fp"}),
        next_step=AsyncMock(return_value={"code": "start_over", "message": "Start over next.",
                                          "command": "servonaut vault start-over", "action": None}),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("as_json", [False, True])
async def test_what_to_do_is_said_before_the_wait_and_the_next_step_after(monkeypatch, capsys, as_json) -> None:
    monkeypatch.setattr(vault, "_approval_poll_delay", lambda *_args: 0)
    seen: list[str] = []

    async def poll() -> dict[str, Any]:
        seen.append(capsys.readouterr().err)
        return {"state": "confirmed"}

    await vault._finish_reset(_reset_services(poll), as_json)

    assert _WAITING in seen[0] and "servonaut vault recover" in seen[0]
    out = capsys.readouterr().out
    assert "servonaut vault start-over" in out and _WAITING not in out


@pytest.mark.asyncio
async def test_stopping_the_wait_says_again_what_to_do(monkeypatch, capsys) -> None:
    poll = AsyncMock(side_effect=asyncio.CancelledError)

    with pytest.raises(asyncio.CancelledError):
        await vault._finish_reset(_reset_services(poll), False)

    assert capsys.readouterr().err.count("If this command was closed") == 2


# -- lines about a key change and about old public keys -----------------------


@pytest.mark.parametrize("changes", [
    {"my_grant": None, "access_recovery": {"state": "locked_out"}},
    {"my_grant": None, "access_recovery": {"state": "escrow"}},
    {"my_grant": {"version": 1}, "access_recovery": {"state": "locked_out"}},
    {"my_grant": None, "access_recovery": None},
], ids=["locked-out", "recovery-key", "grant-but-closed", "no-grant"])
def test_no_key_change_is_asked_for_a_personal_vault_nobody_opens(capsys, changes) -> None:
    row = {"vault_id": "v-1", "kind": "personal", "name": "Personal", "my_role": "owner",
           "rotation": {"required": True}, "permissions": {"rotate": False}, **changes}

    vault._print_key_changes_required([row], None)

    assert capsys.readouterr().out == ""


def _result_lines(service: Any, monkeypatch, capsys) -> str:
    _status, out, err = run(service, monkeypatch, capsys, typed="Personal\n")
    return out + err


@pytest.mark.parametrize(("servers", "items", "said"), [
    (("web-1",), {"ssh_key": 1}, "On web-1: remove the old public keys"),
    ((), {"ssh_key": 1}, "On your servers: remove the old public keys"),
    (("web-1",), {"secret": 1}, None),
])
def test_the_command_says_it_whenever_the_vault_held_ssh_keys(monkeypatch, capsys, servers, items, said) -> None:
    service = Service(servers=servers, items_by_type=items)
    service.outcome = removed()

    output = _result_lines(service, monkeypatch, capsys)

    if said is None:
        assert "remove the old public keys from authorized_keys" not in output
    else:
        assert said in output


@pytest.mark.parametrize(("servers", "items", "said"), [
    (("web-1",), {"ssh_key": 1}, ["  • On web-1: remove the old public keys from authorized_keys."]),
    ((), {"break_glass": 1}, ["  • On your servers: remove the old public keys from authorized_keys."]),
    (("web-1",), {"secret": 1}, []),
])
def test_the_page_follows_the_same_rule(servers, items, said) -> None:
    page = SimpleNamespace(_review=review(servers=servers, items_by_type=items), _server_name=str)

    assert VaultStartOverScreen._old_key_lines(page) == said


@pytest.mark.parametrize("kind", ["personal", "team"])
def test_the_vault_screen_leaves_the_line_out_too(kind) -> None:
    row = {"vault_id": "v-1", "kind": kind, "my_role": "owner", "my_grant": None, "rotation": {"required": True}}

    assert VaultScreen._required_key_change_line(MagicMock(), row, "Personal") is None


# -- replacing the recovery key -----------------------------------------------

_NEW_KEY = "SVRK1-AAAA-BBBB-CCCC"
_NOT_REPLACED = [
    (APIError(code="invalid_recovery_wrap", message="", status=422), "the old one still works"),
    (APIError(code="server_error", message="", status=502), "Keep the old and the new one"),
    (APIError(code="timeout", message="", status=408), "Keep the old and the new one"),
    (ConnectionError(), "Keep the old and the new one"),
]


class _ReplacesTheKey(_VaultStatusService):
    def __init__(self, failure: Exception | None = None) -> None:
        super().__init__(remote_identity=None)
        self._failure = failure

    async def rotate_recovery_key(self, *, recovery_confirmation: Any) -> dict[str, Any]:
        answer = recovery_confirmation(_NEW_KEY)
        if not (await answer if hasattr(answer, "__await__") else answer):
            raise VaultUserError("recovery key was not confirmed")
        if self._failure is not None:
            raise self._failure
        return {"recovery_key": _NEW_KEY, "recovery_wrap": {"created_at": "2026-05-04T10:00:00+00:00"}}


async def _replace_on_screen(service: Any, *, confirmed: bool = True) -> str:
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "first_user" and not screen._busy_work)
        before = screen._status_raw
        await screen._rotate_recovery_key(AsyncMock(return_value=confirmed))
        said = str(screen.query_one("#vault_status").render())
        assert _NEW_KEY not in said
        return "" if screen._status_raw == before else said


@pytest.mark.asyncio
async def test_the_screen_never_repeats_the_new_recovery_key() -> None:
    # With two kinds of recovery keys the sentence names this one.
    assert await _replace_on_screen(_ReplacesTheKey()) in (
        "Your new recovery key is in use. The old recovery key no longer works.",
        "Your new identity recovery key is in use. The old one no longer works.")


@pytest.mark.asyncio
@pytest.mark.parametrize(("failure", "says"), _NOT_REPLACED)
async def test_the_screen_says_which_recovery_key_to_keep(failure: Exception, says: str) -> None:
    assert says in await _replace_on_screen(_ReplacesTheKey(failure))


@pytest.mark.asyncio
async def test_a_key_that_was_not_confirmed_gets_no_such_sentence() -> None:
    assert await _replace_on_screen(_ReplacesTheKey(), confirmed=False) == ""


@pytest.mark.parametrize(("failure", "says"), _NOT_REPLACED)
def test_the_command_says_which_recovery_key_to_keep(
    failure: Exception, says: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(vault, "_confirm_recovery_key", lambda _key: True)
    with pytest.raises(type(failure)):
        asyncio.run(vault._with_new_recovery_key(
            _ReplacesTheKey(failure), "rotate_recovery_key", reset_impact.replaced_recovery_key_note))
    assert says in capsys.readouterr().err


def test_the_command_says_nothing_about_a_key_that_was_not_confirmed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(vault, "_confirm_recovery_key", lambda _key: False)
    with pytest.raises(VaultUserError):
        asyncio.run(vault._with_new_recovery_key(
            _ReplacesTheKey(), "rotate_recovery_key", reset_impact.replaced_recovery_key_note))
    assert capsys.readouterr().err == ""


@pytest.mark.asyncio
@pytest.mark.parametrize(("resolution", "says"), [
    ("rotated", "Exposure resolved. Rotated: the key has been replaced."),
    ("accepted_risk", "Exposure resolved. Accepted risk: keep using this key."),
    ("not_deployed", "Exposure resolved. Not deployed: the key is not on any server."),
])
async def test_a_resolved_exposure_is_a_sentence_on_the_screen(resolution: str, says: str) -> None:
    service = _VaultStatusService(remote_identity=None)
    service.resolve_exposure = AsyncMock(return_value={"exposure_id": "e1", "resolution": resolution})
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "first_user" and not screen._busy_work)
        screen._selected_vault_id = VAULT_ID
        await screen._resolve_exposure({"exposure_id": "e1"}, {"resolution": resolution, "note": ""})
        assert str(screen.query_one("#vault_status").render()) == says
