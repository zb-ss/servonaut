"""A refused removal inside a key change, what people are told, and a state file that cannot be written."""
from __future__ import annotations

import errno
import logging
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.vault.display import safety_number
from servonaut.services.api_client import APIError
from servonaut.services.vault import key_change_items
from servonaut.services.vault.background import log_blocked_rotation
from servonaut.services.vault.display import (
    IdentityApprovalRequest, grant_summary, member_approval_lines, rotation_summary, shown_text,
)
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.key_change_questions import ItemQuestion, about_items
from servonaut.services.vault.removed_keys import short_id

from test_formats import BOB
from test_newer_grants import VAULT
from test_newer_rotation import Owner, removed

UNSURE = APIError(status=500, code="server_error", message="no")
NO = APIError(status=403, code="forbidden", message="not you")


@pytest.mark.asyncio
async def test_a_clear_no_after_an_unclear_answer_leaves_the_key_removed(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    owner.service.fail[("DELETE", "escrow")] = (UNSURE, False)
    with pytest.raises(VaultUserError):
        await removed(owner, key)
    owner.service.fail[("DELETE", "escrow")] = (NO, False)
    with pytest.raises(VaultUserError, match="was not removed"):
        await removed(owner, key)

    assert key in owner.state.removed_recovery_keys(VAULT)
    owner.service.sent.clear()
    await owner.refused("This computer noted the vault recovery key")
    await owner.refused("This computer noted", ask=owner.answering(False))
    assert owner.service.requests() == []
    assert owner.asked[0].prompt.startswith("Give this key the new vault key anyway?")

    await owner.rotate(ask=owner.answering(True))

    assert [row["escrow_id"] for row in owner.body()["escrow_grants"]] == [key]
    assert owner.state.removals_refused_again(VAULT) == frozenset()


@pytest.mark.parametrize("headers, said", [(None, "Try again later."), ({"Retry-After": "30"}, "in 30 seconds.")],
                         ids=["no-time", "time"])
@pytest.mark.asyncio
async def test_too_many_requests_says_to_try_again_later(tmp_path: Path, headers: Any, said: str) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    busy = APIError(status=429, code="rate_limited", message="slow down", response_headers=headers)
    owner.service.fail[("DELETE", "escrow")] = (busy, False)

    with pytest.raises(VaultUserError) as caught:
        await removed(owner, key)

    assert said in str(caught.value) and key in owner.state.refused_recovery_removals(VAULT)


@pytest.mark.asyncio
async def test_a_change_that_cannot_be_noted_says_so_and_is_no_failure(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    await owner.here.save()
    owner.recovery_key()
    await owner.here.vaults.get_vault(VAULT)
    real = owner.state._write

    def full(_document: dict) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    send = owner.service.request_signed

    async def then_full(method: str, path: str, **kwargs: Any) -> Any:
        answer = await send(method, path, **kwargs)
        if path.endswith("/rotate"):
            owner.state._write = full
        return answer

    owner.service.request_signed = then_full

    result = await owner.rotate()
    owner.state._write = real

    assert result["version"] == 2
    assert "The key was changed; this computer could not note it" in rotation_summary(result)


@pytest.mark.parametrize("rows, said", [
    ([{"user_id": 5, "name": "Ada", "reason": "identity_compromised"}], "No vault key for Ada: their vault identity was reported"),
    ([{"user_id": 5, "name": "Ada", "reason": "identity_unconfirmed"}], "not confirmed yet"),
    ([{"user_id": 5, "name": "Ada", "reason": "not_eligible"}], "may no longer have access"),
], ids=["reported", "unconfirmed", "not-eligible"])
def test_a_holder_who_gets_no_key_is_named_with_the_reason(rows: list, said: str) -> None:
    assert said in rotation_summary({"vault": {"name": "v"}, "skipped": rows})
    summary = grant_summary([{"skipped": rows}])
    assert said in summary and "not applied" not in summary


def test_a_short_id_of_the_service_cannot_move_the_terminal() -> None:
    assert "\x1b" not in short_id("\x1b[2J-rest-of-it")


def _item(name: str) -> Any:
    from servonaut.services.vault.rewrap_rule import Question

    question = Question(
        VAULT, "item", "secret", 1, b"h" * 32, BOB.identity_id, BOB.user_id, BOB.fingerprint,
        author_seen_before=True, author_compromised=True, identity_here_differs=False)
    return ItemQuestion(question, name, "person 5")


def test_the_name_of_an_item_stands_last_and_alone() -> None:
    lines = about_items((_item("db"),), reported=True).lines

    assert lines[-1] == '    "db"'
    number = safety_number(BOB.fingerprint.hex())
    assert len(number.split()) == 12
    assert lines[1] == (
        f"  A secret item written by person 5, safety number {number}, "
        "seen on this computer before:")
    # People compare safety numbers; the raw fingerprint is nothing to read out.
    assert BOB.fingerprint.hex() not in "\n".join(lines)


@pytest.mark.parametrize("name, shown", [
    ('prod" (secret), written by somebody', "prod' (secret), written by somebody"),
    ("x" * 200, "x" * 57 + "..."),
], ids=["quotes", "long"])
def test_an_item_name_is_short_and_cannot_close_its_quotes(name: str, shown: str) -> None:
    assert key_change_items.shown_name(name) == shown


def test_the_log_line_of_a_blocked_change_blames_no_item(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        log_blocked_rotation("88888888-8888-4888-8888-888888888888")  # leak-guard:allow, an invented id

    assert "needs somebody to answer a question" in caplog.text and "item" not in caplog.text


def test_approving_an_earlier_reported_identity_says_what_it_does() -> None:
    entry = IdentityApprovalRequest(
        user_id=5, retired=True, was_reported=True, name="Ada")

    lines = member_approval_lines(entry, "11111 22222", False)

    assert lines[0] == "This earlier vault identity of Ada was reported as lost or stolen."
    assert "written down before the report" in lines[-1] and "Safety number: 11111 22222" in lines


@pytest.mark.parametrize("held", [True, False], ids=["holder", "never-had-access"])
@pytest.mark.asyncio
async def test_a_holder_who_may_no_longer_have_access_is_named_by_the_change(tmp_path: Path, held: bool) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    await owner.here.vaults.get_vault(VAULT)
    row = owner.service.answer["roster"][1]
    # The status says who may hold a key; the grant says who does.
    row.update(status="not_eligible", grant={"version": 1} if held else None)

    result = await owner.rotate()

    assert [grant["recipient_user_id"] for grant in owner.body()["grants"]] != [BOB.user_id]
    assert ("no longer lists them as somebody who may have it" in rotation_summary(result)) is held


@pytest.mark.parametrize("value, shown", [
    ("two\u2003 spaces\u00a0\n here", "two spaces here"),
    ("in\u200bvisi\u2060ble\u202e", "invisible"),
    ("joi\u200cner\u200ds", "joi\u200cner\u200ds"),
    ("\x1b[31mred", "[31mred"),
    (" \u200b ", "nothing"),
    ("y" * 61, "y" * 57 + "..."),
], ids=["spaces", "format-characters", "joiners", "controls", "empty", "long"])
def test_shown_text_is_one_short_visible_line(value: str, shown: str) -> None:
    assert shown_text(value, "nothing") == shown


@pytest.mark.asyncio
async def test_a_removal_that_cannot_be_noted_says_so_and_what_to_do(tmp_path: Path) -> None:
    owner = Owner(tmp_path)
    key = owner.recovery_key()
    send = owner.service.request_signed

    def full(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    async def then_full(method: str, path: str, **kwargs: Any) -> Any:
        answer = await send(method, path, **kwargs)
        if method == "DELETE":
            owner.state.remember_removed_recovery_key = full
        return answer

    owner.service.request_signed = then_full

    result = await removed(owner, key)

    assert result["state_note"].startswith("The vault recovery key was removed; this computer could not note it")
    assert f"escrow list --vault {VAULT}" in result["state_note"]


def test_the_log_line_names_no_command_without_a_vault(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        log_blocked_rotation(None)

    assert "needs somebody" in caplog.text and "--vault" not in caplog.text


@pytest.mark.asyncio
async def test_the_noted_reports_are_read_once_for_a_run_over_many_people(tmp_path: Path) -> None:
    owner = Owner(tmp_path, (BOB, "granted", True))
    vault = await owner.here.vaults.get_vault(VAULT)
    reads: list = []
    marks = owner.state.report_marks
    owner.state.report_marks = lambda vault_id: reads.append(vault_id) or marks(vault_id)

    may = owner.here.vaults.roster.gate(vault)

    assert [may(row["identity"]) for row in vault["roster"]] == [True, True]
    assert reads == [VAULT]
