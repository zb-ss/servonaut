"""The printed key a recovery used, when the vault key is changed after it."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import rotation_summary
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError

from test_formats import ALICE
from test_newer_grants import VAULT
from test_newer_rotation import b64
from test_recovery_use import Loser, says_yes
from test_sealed_as_asked import grant_run

pytestmark = pytest.mark.skipif(not format2_switch.FORMAT2_READY, reason="needs the newer format")

REMOVED = "is listed with other keys than the ones on your paper. It was removed"
STILL_THERE = "and the service didn't remove it"
DIFFERENTLY = "The service listed it differently than it used it a moment ago."
NO_RESET = "Don't reset your vault identity before the vault key is changed."


async def lost(path: Path) -> Loser:
    owner = Loser(path)
    await owner.lose()
    return owner


def row(owner: Loser) -> dict[str, Any]:
    return next(entry for entry in owner.keys() if entry["escrow_id"] == owner.key)


def list_other_keys(owner: Loser, *, only_the_proof_key: bool = False) -> None:
    other = TWO.new_recovery_key(vault_id=VAULT, label="another", owner=ALICE).body
    names = ("proof_public_key",) if only_the_proof_key else ("kem_public_key", "proof_public_key")
    row(owner).update({name: other[name] for name in names})


def serve(owner: Loser, *, after_recover: Any = None) -> None:
    """*after_recover* runs once the recovery was taken."""
    answer = owner.service.request_signed

    async def request(method: str, path: str, **kwargs: Any) -> dict:
        got = await answer(method, path, **kwargs)
        if path.endswith("/recover") and after_recover is not None:
            after_recover()
        return got

    owner.service.request_signed = request


def changes(owner: Loser) -> list[str]:
    return [
        "remove" if method == "DELETE" else path.rsplit("/", 1)[-1]
        for method, path, _body in owner.service.sent if method != "GET"]


def sealed_to(owner: Loser) -> list[str]:
    return [grant["escrow_id"] for method, path, body in owner.service.sent if path.endswith("/rotate")
            for grant in body["escrow_grants"]]


@pytest.mark.asyncio
async def test_the_typed_key_is_sealed_unasked_when_the_record_read_for_the_change_has_its_keys(
    tmp_path: Path,
) -> None:
    owner = await lost(tmp_path)
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True and sealed_to(owner) == [owner.key], done
    assert not [question for question in asked if question.recovery is not None]


@pytest.mark.asyncio
async def test_a_record_with_other_keys_is_removed_first_and_then_the_key_is_changed(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    serve(owner, after_recover=lambda: list_other_keys(owner))
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert done["vault_key_changed"] is True, done
    assert changes(owner)[-2:] == ["remove", "rotate"] and sealed_to(owner) == []
    assert not [question for question in asked if question.recovery is not None]
    (note,) = [note for note in done["notes"] if REMOVED in note]
    assert f"servonaut vault escrow setup --vault {VAULT} --label …" in note and DIFFERENTLY not in note
    assert done["recovery_keys_removed"] == [owner.key]
    assert REMOVED not in rotation_summary(done["rotation"])


@pytest.mark.asyncio
async def test_another_proof_key_alone_is_said_to_differ_from_what_was_just_used(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    serve(owner, after_recover=lambda: list_other_keys(owner, only_the_proof_key=True))

    done = await owner.recover(ask=says_yes([]))

    (note,) = [note for note in done["notes"] if REMOVED in note]
    assert note.endswith(DIFFERENTLY), note


@pytest.mark.asyncio
async def test_a_later_run_uses_the_noted_digest_in_place_of_the_typed_key(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)
    serve(owner)
    await owner.recover(ask=says_yes([]))
    list_other_keys(owner)
    owner.service.sent.clear()

    done = await owner.rotation.rotate(VAULT, ask=says_yes([]))

    assert changes(owner) == ["remove", "rotate"] and sealed_to(owner) == []
    assert REMOVED in rotation_summary(done)


@pytest.mark.asyncio
async def test_a_refused_removal_leaves_the_change_owed_and_says_so(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    answer = owner.service.request_signed

    async def request(method: str, path: str, **kwargs: Any) -> dict:
        if method == "DELETE":
            owner.service.sent.append((method, path, kwargs.get("json")))
            raise APIError(status=403, code="forbidden", message="no")
        got = await answer(method, path, **kwargs)
        if path.endswith("/recover"):
            list_other_keys(owner)
        return got

    owner.service.request_signed = request

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is False and "next" not in done, done
    assert STILL_THERE in done["reason"] and done["reason"].endswith(NO_RESET)
    assert f"servonaut vault escrow remove --vault {VAULT}" in done["reason"]
    assert "rotate" not in changes(owner)
    assert owner.state.rotation_owed(VAULT, ALICE.user_id) is not None


@pytest.mark.asyncio
async def test_a_change_that_fails_after_the_removal_says_not_to_reset_the_identity(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)
    serve(owner, after_recover=lambda: list_other_keys(owner))

    done = await owner.recover(ask=says_yes([]))

    assert done["vault_key_changed"] is False and done["reason"].endswith(NO_RESET), done
    assert [note for note in done["notes"] if REMOVED in note]
    assert done["recovery_keys_removed"] == [owner.key]


async def said_by_rotate(owner: Loser) -> str:
    """What ``vault rotate`` says when it stops."""
    with pytest.raises(VaultRotationBlockedError) as stopped:
        await VaultCommandService.rotate.__wrapped__(grant_run(owner, None), vault_id=VAULT, ask=says_yes([]))
    return str(stopped.value)


async def said_by_grants_process(owner: Loser) -> str:
    """What ``vault grants process`` reports for the vault whose key change stopped."""
    (run,) = await VaultCommandService.process_grants(grant_run(owner, None), vault_id=VAULT)
    assert run["vault_blocked"] is False
    return run["rotation_blocked"]


@pytest.mark.asyncio
@pytest.mark.parametrize("command", [said_by_rotate, said_by_grants_process], ids=["rotate", "grants process"])
@pytest.mark.parametrize("failure", [
    APIError(status=403, code="forbidden", message="no"), ConnectionError("gone"),
], ids=["refused", "no answer"])
async def test_a_later_run_that_fails_after_the_removal_says_what_was_removed(
    tmp_path: Path, command: Any, failure: Exception, monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner = await lost(tmp_path)
    owner.service.fail[("POST", "rotate")] = (APIError(status=500, code="server_error", message="oops"), False)
    await owner.recover(ask=says_yes([]))
    list_other_keys(owner)
    owner.service.fail[("POST", "rotate")] = (failure, False)
    # A run over one vault by id asks the released switch whether this app opens it.
    monkeypatch.setattr(format2_switch, "FORMAT2_READY", True)

    said = await command(owner)

    assert 'The recovery key "safe" was already removed' in said and said.endswith(NO_RESET), said
    # Without an answer nobody knows which vault key stands.
    unknown = isinstance(failure, ConnectionError)
    assert ("and if the vault key was not changed, change it" in said) is unknown, said
    assert ("and the vault key still has to be changed" in said) is not unknown, said


@pytest.mark.asyncio
@pytest.mark.parametrize("granted_current", [True, False])
async def test_with_another_admin_only_a_key_given_the_current_version_is_taken(
    tmp_path: Path, granted_current: bool,
) -> None:
    owner = await lost(tmp_path)
    owner.service.answer["access_recovery"] = {"state": "another_admin", "escrow_ids": []}
    if not granted_current:
        row(owner)["granted_version"] = 0

    if granted_current:
        done = await owner.recover(ask=says_yes([]))
        assert done["vault_key_changed"] is True, done
    else:
        with pytest.raises(Exception, match="current"):
            await owner.recover(ask=says_yes([]))
        assert owner.asked_for() == []
