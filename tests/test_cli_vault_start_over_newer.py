"""`vault start-over` with a vault of the newer format: each printed key is asked about by itself."""

from __future__ import annotations

import io
from functools import partial
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.services.format2_switch import release_switch
from servonaut.cli import vault
from servonaut.screens._vault_blocked import blocked_sentence
from servonaut.screens._vault_reset import _general_lines
from servonaut.services.vault import onboarding, recovery_key_admin, upgrade
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.crypto import UnknownSignerError
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.reset_impact import ResetImpact
from servonaut.services.vault.start_over import CONFIRM_PHRASE

from tests.format2_position import only_on
from tests.test_cli_vault_start_over import Service, marker, one_object, parse, run  # noqa: F401 - marker is a fixture

FIRST = ("11111111-aaaa-4aaa-8aaa-111111111111", "public-1", "Office safe")  # leak-guard:allow, an invented id
UNNAMED = ("22222222-aaaa-4aaa-8aaa-222222222222", "", "")  # leak-guard:allow, an invented id


def newer(*keys, **changes):
    return Service(
        newer=True, confirm_word=CONFIRM_PHRASE, recovery_keys=keys,
        give_up=("recovery_key",) if keys else (), **changes)


def test_every_key_answered_with_n_goes_on(monkeypatch, capsys):
    service = newer(FIRST, UNNAMED)

    status, out, err = run(service, monkeypatch, capsys, typed=f"n\nno\nn\n{CONFIRM_PHRASE}\n")

    assert status == 0, err
    [confirmation] = service.confirmations
    assert confirmation.lost_keys == (FIRST, UNNAMED) and confirmation.gives_up is True
    assert 'Do you still have the printed key "Office safe"?' in out + err
    assert "printed key with the ID 22222222" in out + err
    assert "as the Servonaut service reports it".lower() in (out + err).lower()
    assert "SVTR2-" in out + err and "escrow recover" not in out + err and "LOST" not in out + err


@pytest.mark.parametrize("typed", ["y\n", "n\nyes\n", "\n", "n\nn\nmaybe\n"], ids=["first", "second", "enter", "other"])
def test_anything_but_n_keeps_the_vault(monkeypatch, capsys, typed):
    service = newer(FIRST, UNNAMED)

    status, out, err = run(service, monkeypatch, capsys, typed=typed)

    assert status == 5
    assert "Keep the printed key and the vault" in out + err
    assert service.confirmations == []


def test_without_a_listed_key_one_question_is_still_asked(monkeypatch, capsys):
    service = newer()

    status, _out, err = run(service, monkeypatch, capsys, typed=f"n\n{CONFIRM_PHRASE}\n")

    assert status == 0, err
    assert "Do you still have a printed recovery key for this vault?" in err
    [confirmation] = service.confirmations
    assert (confirmation.lost_keys, confirmation.gives_up) == ((), False)


@pytest.mark.parametrize("blocker, said", [
    ("identity_exposed", "reset-identity"), ("newer_unavailable", "cannot be made just now"),
])
def test_it_is_said_before_the_removal_that_no_new_vault_can_follow(monkeypatch, capsys, blocker, said):
    service = newer(can_create_new_vault=False, new_vault_blocker=blocker)

    status, out, err = run(service, monkeypatch, capsys, "--dry-run")

    assert status == 0 and said in out + err
    assert "your plan does not include" not in out + err


def test_the_review_as_data_says_it_was_not_checked(monkeypatch, capsys):
    status, out, _err = run(newer(FIRST), monkeypatch, capsys, "--dry-run", "--json")

    data = one_object(out)
    assert status == 0 and data["checked"] is False and "recovery_keys" not in data


@pytest.mark.parametrize("newer_vault", [True, False])
def test_the_reset_warning_says_a_printed_key_is_no_way_back_yet(newer_vault):
    impact = ResetImpact(has_personal_vault=True, personal_vault_newer=newer_vault)

    said = " ".join(vault._reset_warning(impact))
    shown = " ".join(_general_lines(impact, str))

    for text in (said, shown):
        assert "cannot be opened after the reset" in text
        assert ("A later version may be able to" in text) is newer_vault


@only_on("an app that does not read the newer format says to update instead")
@pytest.mark.asyncio
async def test_the_limit_is_said_before_a_recovery_key_of_a_newer_vault_is_made(monkeypatch, capsys):
    row = {"vault_id": "v-1", "kind": "personal", "scope": "user:7", "format": 2}
    client = SimpleNamespace(get_vault=AsyncMock(return_value=row))
    service = SimpleNamespace(vaults=client)
    service.others_can_read = partial(VaultCommandService.others_can_read, service)
    service.waits_for_update = partial(VaultCommandService.waits_for_update, service)
    service.refuse_closed_vault = AsyncMock(return_value=None)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))

    assert await vault._accepts_recovery_key_limit(service, "v-1") is True

    limit = ("can't open your personal vault after an identity reset yet" if release_switch().ready
             else "cannot yet open a personal vault with it after an identity reset")
    assert limit in capsys.readouterr().err


_AFTER_RESET = {
    "vault_id": "v-1", "kind": "personal", "scope": "user:7", "format": 2, "my_grant": None,
    "access_recovery": {"state": "escrow", "escrow_ids": ["55555555-5555-4555-8555-555555555555"]},
}


@only_on("an app that does not read the newer format says to update instead")
def test_the_status_names_the_printed_key_of_a_newer_vault(monkeypatch, capsys):
    status = {"remote": {"identity": {"trust_status": "confirmed"}, "pending_reset": None}, "local_identity": "fp"}
    facade = SimpleNamespace(
        list_vaults=AsyncMock(return_value=[_AFTER_RESET]), can_create_personal_vault=lambda: True,
        add_holder_names=AsyncMock(return_value=[_AFTER_RESET]), vaults=None,
    )
    service = SimpleNamespace(
        status=AsyncMock(return_value=status), next_step=partial(VaultCommandService.next_step, facade))
    vault.set_vault_service_factory(lambda: service)
    try:
        assert vault.handle_vault_command(parse("status")) == 0
    finally:
        vault.set_vault_service_factory(None)

    said = capsys.readouterr().out

    assert "SVTR2-" in said and "SVTR1-" not in said
    assert "cannot open this vault with that recovery key after an identity reset yet" in said


@only_on("an app that does not read the newer format says to update instead")
@pytest.mark.asyncio
async def test_listing_the_recovery_keys_after_a_reset_says_what_is_the_case(monkeypatch):
    unreadable = AsyncMock(side_effect=UnknownSignerError("vault version creator is not pinned"))
    monkeypatch.setattr(recovery_key_admin, "list_keys", unreadable)
    service = SimpleNamespace(
        vaults=None, list_vaults=AsyncMock(return_value=[_AFTER_RESET]),
        _closed_personal=lambda row: PersonalVaultUnopenable("keep_vault_recovery_key", "closed"))
    service._closed_reason = partial(VaultCommandService._closed_reason, service)

    with pytest.raises(VaultUserError) as said:
        await VaultCommandService.list_recovery_keys(service, vault_id="v-1")

    assert "cannot check or use the recovery keys" in str(said.value) and "support" not in str(said.value)
    # Of any other vault the failure stays what it was.
    service.list_vaults = AsyncMock(return_value=[])
    with pytest.raises(UnknownSignerError):
        await VaultCommandService.list_recovery_keys(service, vault_id="v-1")


@pytest.mark.parametrize("changes, prefix", [({}, "SVTR1-"), ({"format": 2}, "SVTR2-")])
def test_a_team_vaults_printed_key_is_named_by_its_start(changes, prefix):
    row = {"vault_id": "v-2", "kind": "team", "name": "Ops", "team": {"slug": "web"}, **changes}

    assert prefix in onboarding.problem_step("team_recover_with_key", row).message
    assert prefix in blocked_sentence("team_recover_with_key", row, str)


_OPEN_ROW = {**_AFTER_RESET, "format": 1}


@pytest.mark.parametrize("command, given", [
    ("setup_escrow", {"label": "safe"}), ("rotate", {}), ("review_upgrade", {}),
    ("upgrade_vault", {"confirm": None}), ("remove_recovery_key", {"key": "abcd1234", "confirm": None}),
], ids=["escrow-setup", "rotate", "upgrade-review", "upgrade", "escrow-remove"])
@pytest.mark.asyncio
async def test_a_command_on_a_closed_personal_vault_says_why(command, given, monkeypatch):
    unreadable = AsyncMock(side_effect=UnknownSignerError("vault version creator is not pinned"))
    service = VaultCommandService.__new__(VaultCommandService)
    service.vaults = SimpleNamespace(get_vault=unreadable, fetch_vault=unreadable, _state=unreadable)
    service.list_vaults = AsyncMock(return_value=[_OPEN_ROW])
    closed = PersonalVaultUnopenable("keep_vault_recovery_key", "closed, in words")
    service._closed_personal = lambda row: closed
    service.rotation = SimpleNamespace(rotate=unreadable, _vaults=service.vaults)
    service.identity = SimpleNamespace(list_devices=unreadable)
    monkeypatch.setattr(upgrade, "review", unreadable)
    monkeypatch.setattr(upgrade, "upgrade", unreadable)

    with pytest.raises(PersonalVaultUnopenable, match="closed, in words"):
        await getattr(service, command)(vault_id="v-1", **given)


@pytest.mark.asyncio
async def test_listing_the_keys_of_an_older_vault_after_a_reset_says_the_same(monkeypatch):
    unreadable = AsyncMock(side_effect=UnknownSignerError("vault version creator is not pinned"))
    monkeypatch.setattr(recovery_key_admin, "list_keys", unreadable)
    service = VaultCommandService.__new__(VaultCommandService)
    service.vaults = None
    service.list_vaults = AsyncMock(return_value=[_OPEN_ROW])
    service._closed_personal = lambda row: PersonalVaultUnopenable("keep_vault_recovery_key", "closed")

    with pytest.raises(VaultUserError, match="cannot check or use the recovery keys"):
        await service.list_recovery_keys(vault_id="v-1")
