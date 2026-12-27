"""A removal the service accepted stays one; a change that was made is not made again."""
from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.format2_state import clearly_refused, removal_refused
from servonaut.services.vault.recovery_key_admin import RemovalRefused, list_keys

from test_newer_rotation import VAULT, Owner, removed

FORBIDDEN = APIError(status=403, code="forbidden", message="no")
TODAY = date.today().isoformat()
QUESTION = "Give this key the new vault key anyway? Only say yes if you know where it is and nobody else had it."


async def listed_again(owner: Owner, key: str) -> None:
    """The service shows the removed key again and refuses to remove it."""
    row = next(dict(entry) for entry in owner.service.answer["escrow"] if entry["escrow_id"] == key)
    await removed(owner, key)
    owner.service.answer["escrow"][:] = [row]
    owner.service.fail[("DELETE", "escrow")] = (FORBIDDEN, False)
    with pytest.raises(RemovalRefused):
        await removed(owner, key)
    owner.service.sent.clear()


@pytest.mark.asyncio
async def test_a_confirmed_removal_is_not_turned_into_keeping_the_key(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()

    await listed_again(owner, key)

    assert key in owner.state.removed_recovery_keys(VAULT)
    assert owner.removal_owed().escrow_ids == {key}  # the accepted removal still owes its change
    said = await owner.refused(f"The service confirmed on {TODAY} that")
    assert "refuses to remove it. That should not happen." in said and "escrow remove" in said
    await owner.refused("That should not happen.", ask=owner.answering(False))
    assert owner.service.requests() == []
    assert owner.asked[0].prompt == QUESTION


@pytest.mark.asyncio
async def test_a_yes_keeps_the_key_and_says_so_from_then_on(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    await listed_again(owner, key)

    await owner.rotate(ask=owner.answering(True))

    assert [row["escrow_id"] for row in owner.body()["escrow_grants"]] == [key]
    assert owner.removal_owed() is None and key not in owner.state.removed_recovery_keys(VAULT)
    shown, = (await list_keys(owner.here.vaults, VAULT))["recovery_keys"]
    assert shown["state"] == f"kept after a removal, on {TODAY}"
    assert owner.state.vaults_with_kept_removals() == [VAULT]
    owner.service.fail.clear()
    await removed(owner, key)
    assert owner.state.vaults_with_kept_removals() == []


@pytest.mark.asyncio
async def test_without_knowing_of_an_answer_no_day_is_claimed(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    owner.service.fail[("DELETE", "escrow")] = (httpx.ReadTimeout("t"), False)
    with pytest.raises(VaultUserError):
        await removed(owner, key)
    owner.service.fail[("DELETE", "escrow")] = (FORBIDDEN, False)
    with pytest.raises(RemovalRefused):
        await removed(owner, key)

    said = await owner.refused("This computer noted the vault recovery key")

    assert "confirmed" not in said and key in owner.state.removed_recovery_keys(VAULT)


def fail_next_read(owner: Owner) -> None:
    read = owner.service.request_signed

    async def lose_the_read(method: str, path: str, **kwargs: Any) -> Any:
        if method == "GET" and any(sent.endswith("/rotate") for _method, sent, _body in owner.service.sent):
            owner.service.request_signed = read
            raise httpx.ReadTimeout("t")
        return await read(method, path, **kwargs)

    owner.service.request_signed = lose_the_read


@pytest.mark.asyncio
async def test_a_lost_read_after_the_change_does_not_ask_for_another_one(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    await removed(owner, key)
    fail_next_read(owner)

    await owner.rotate()

    assert owner.removal_owed() is not None
    await owner.here.vaults.get_vault(VAULT)
    assert owner.removal_owed() is None


@pytest.mark.parametrize("status, code, clear", [
    (403, "forbidden", True), (404, "not_found", True), (408, "timeout", False), (429, "rate_limited", True),
    (500, "server_error", False), (503, "feature_disabled", True), (503, "vault_read_only", True),
    (503, "unavailable", False),
], ids=["forbidden", "not-found", "timeout", "busy", "failing", "off", "read-only", "unavailable"])
def test_one_rule_says_what_a_clear_no_is(status: int, code: str, clear: bool) -> None:
    assert clearly_refused(status, code) is clear
    assert removal_refused(status, code) is (clear and status != 404)


@pytest.mark.parametrize("code", ["feature_disabled", "vault_read_only"])
@pytest.mark.asyncio
async def test_a_switched_off_key_change_is_a_clear_no(tmp_path: Path, code: str) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("POST", "rotate")] = (APIError(status=503, code=code, message="off"), False)

    with pytest.raises(APIError) as caught:
        await owner.rotate()

    assert caught.value.code == code
    assert owner.state.sent_key_change(VAULT, 1) is None


@pytest.mark.asyncio
async def test_a_timed_out_key_change_is_not_confirmed(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    owner.service.fail[("POST", "rotate")] = (APIError(status=408, code="timeout", message="slow"), False)

    with pytest.raises(VaultUserError, match="not known yet whether it went through"):
        await owner.rotate()


@pytest.mark.asyncio
async def test_a_yes_also_ends_that_the_key_had_vanished(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    await listed_again(owner, key)
    row, = owner.service.answer["escrow"]
    for listed in ([], [row]):
        owner.service.answer["escrow"][:] = listed
        owner.state.note_listed_recovery_keys(VAULT, [entry["escrow_id"] for entry in listed], vault_format=2)
    owner.state.accept_gone_recovery_key(VAULT, key)
    owner.state.note_listed_recovery_keys(VAULT, [key], vault_format=2)
    owner.state.note_listed_recovery_keys(VAULT, [], vault_format=2)
    owner.state.note_listed_recovery_keys(VAULT, [key], vault_format=2)
    owner.state.mark_removal_refused(VAULT, key, day=TODAY)
    assert key in owner.state.gone_recovery_keys(VAULT)

    owner.state.keep_removed_recovery_key(VAULT, key, day=TODAY)

    assert key not in owner.state.gone_recovery_keys(VAULT)
    assert key not in owner.state.removed_recovery_keys(VAULT)
    await owner.rotate()
    assert [entry["escrow_id"] for entry in owner.body()["escrow_grants"]] == [key]


@pytest.mark.parametrize("read_in_between", [True, False], ids=["read-while-kept", "vanished-at-once"])
@pytest.mark.asyncio
async def test_a_key_kept_after_removal_that_vanishes_and_returns_is_asked_about_strictly(
    tmp_path: Path, read_in_between: bool,
) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    await listed_again(owner, key)
    await owner.rotate(ask=owner.answering(True))
    if read_in_between:
        await owner.here.vaults.get_vault(VAULT)
    listed = owner.service.answer["escrow"]
    row, = listed
    listed.clear()
    await owner.here.vaults.get_vault(VAULT)
    assert owner.state.vaults_with_kept_removals() == [VAULT]
    listed.append(row)
    shown, = (await list_keys(owner.here.vaults, VAULT))["recovery_keys"]
    assert shown["state"] == f"kept after a removal, on {TODAY}; was no longer listed, and now is again"
    owner.asked.clear()

    said = await owner.refused(f"It was kept by you on {TODAY}, was not listed since", ask=owner.answering(False))

    assert f"The service confirmed on {TODAY} that" in said and owner.asked[0].prompt == QUESTION
    await owner.rotate(ask=owner.answering(True))
    assert [grant["escrow_id"] for grant in owner.body()["escrow_grants"]] == [key]
    assert owner.state.vaults_with_kept_removals() == [VAULT]


@pytest.mark.asyncio
async def test_a_kept_key_whose_new_removal_is_refused_is_not_said_to_have_been_unlisted(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    await listed_again(owner, key)
    await owner.rotate(ask=owner.answering(True))
    owner.service.fail[("DELETE", "escrow")] = (FORBIDDEN, False)
    with pytest.raises(RemovalRefused):
        await removed(owner, key)
    owner.asked.clear()

    said = await owner.refused(f"It was kept by you on {TODAY}, and removing it again was refused since",
                               ask=owner.answering(False))

    assert "not listed" not in said and owner.asked[0].prompt == QUESTION
