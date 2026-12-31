"""Wherever a run stops: a recovery key that is gone is named, and none is called removed that is still listed."""
from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import recovery_setup
from servonaut.services.vault.errors import done_before, vault_failure_reason
from servonaut.services.vault.recovery_key_admin import remove_key

from tests.services.vault.fake_state import no_reset
from test_newer_rotation import VAULT
from test_recovery_owner_tag import sent_and_lost
from test_recovery_setup import Maker
from test_recovery_use import Loser

#: No run here sends more requests than this.
MOST = 40
#: Said of a key that is gone for certain.
CERTAIN = re.compile(r"\bw(?:as|ere) (?:already )?removed\b")

Run = tuple[Maker, str, Callable[[], Awaitable[Any]]]


async def _new_key(path: Path) -> Run:
    maker = Maker(path)
    return maker, maker.recovery_key("old sheet", proven=False), lambda: maker.make("spare", ask=_no)


async def _new_key_after_a_lost_grant(path: Path) -> Run:
    maker = Maker(path)
    return maker, await sent_and_lost(maker), lambda: maker.make("spare", ask=_no)


async def _later_run(path: Path) -> Run:
    maker = Maker(path)
    return maker, await sent_and_lost(maker), lambda: recovery_setup.finish_noted(maker.client, VAULT)


async def _key_change(path: Path) -> Run:
    maker = Maker(path)
    return maker, maker.recovery_key("old sheet", proven=False), lambda: maker.rotation.rotate(VAULT, ask=_no)


async def _key_change_after_a_lost_grant(path: Path) -> Run:
    maker = Maker(path)
    return maker, await sent_and_lost(maker), lambda: maker.rotation.rotate(VAULT, ask=_no)


async def _removal(path: Path) -> Run:
    maker = Maker(path)
    key = maker.recovery_key("old sheet")

    def remove() -> Awaitable[Any]:
        return remove_key(maker.client, VAULT, key, confirm=lambda *_shown: True, reset_waits=no_reset)

    return maker, key, remove


async def _recovery(path: Path) -> Run:
    owner = Loser(path)
    await owner.lose()
    _paper, other = owner.other_key("old sheet")
    return owner, other, lambda: owner.recover(ask=_no)


def _no(question: Any) -> bool:
    return question.recovery is None  # yes to everything else


def _said(outcome: Any) -> str:
    """All a run hands to the person, whichever way it ended."""
    if isinstance(outcome, BaseException):
        reason = vault_failure_reason(outcome) if isinstance(outcome, Exception) else str(outcome)
        return " ".join([*done_before(outcome), reason])
    texts: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            for part in value.values():
                collect(part)
        elif isinstance(value, (list, tuple)):
            for part in value:
                collect(part)
        elif isinstance(value, str):
            texts.append(value)

    collect(outcome)
    return " ".join(texts)


@pytest.mark.asyncio
@pytest.mark.parametrize("answer_lost", [False, True], ids=["not sent", "answer lost"])
@pytest.mark.parametrize("failure", [
    KeyboardInterrupt, lambda: APIError(status=500, code="server_error", message="oops"),
], ids=["ctrl-c", "error"])
@pytest.mark.parametrize("prepare", [
    _new_key, _new_key_after_a_lost_grant, _later_run, _key_change, _key_change_after_a_lost_grant, _removal,
    _recovery,
], ids=lambda made: made.__name__.strip("_"))
async def test_a_run_that_stops_anywhere_is_honest_about_removed_keys(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]], failure: Callable[[], BaseException],
    answer_lost: bool,
) -> None:
    wrong: list[str] = []
    for stop_at in range(MOST):
        maker, key, run = await prepare(tmp_path / str(stop_at))
        send, sent = maker.service.request_signed, []

        async def request(method: str, path: str, **kwargs: Any) -> Any:
            sent.append((method, path.rsplit(VAULT, 1)[-1]))
            if len(sent) - 1 != stop_at:
                return await send(method, path, **kwargs)
            if answer_lost:
                await send(method, path, **kwargs)
            raise failure()

        maker.service.request_signed = request
        try:
            outcome = await run()
        except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 - what it says is judged
            outcome = exc
        said, gone = _said(outcome), key not in [row["escrow_id"] for row in maker.keys()]
        reported = isinstance(outcome, dict) and key in outcome.get("recovery_keys_removed", ())
        at = f"{stop_at} {sent[stop_at] if len(sent) > stop_at else 'not stopped'}: {type(outcome).__name__}: {said}"
        # A finished key change did what the person said about this very key.
        as_told = prepare is _key_change and isinstance(outcome, dict)
        if gone and not as_told and key[:8] not in said and '"old sheet"' not in said and not reported:
            wrong.append(f"not named: {at}")
        if not gone and (reported or CERTAIN.search(said)):
            wrong.append(f"still listed: {at}")
        if len(sent) <= stop_at:
            break
    else:
        pytest.fail("the run sends more requests than this test stops at")
    assert not wrong, "\n".join(wrong)


@pytest.mark.asyncio
@pytest.mark.parametrize("prepare", [_new_key, _key_change, _recovery], ids=lambda made: made.__name__.strip("_"))
async def test_a_key_that_has_the_vault_key_by_then_is_not_called_removed(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]],
) -> None:
    wrong: list[str] = []
    for swap_at in range(MOST):
        maker, key, run = await prepare(tmp_path / str(swap_at))
        send, sent = maker.service.request_signed, []

        async def request(method: str, path: str, **kwargs: Any) -> Any:
            sent.append((method, path.rsplit(VAULT, 1)[-1]))
            answer = await send(method, path, **kwargs)
            if len(sent) - 1 == swap_at and key in [row["escrow_id"] for row in maker.keys()]:
                maker.list_another_under(key)
            return answer

        maker.service.request_signed = request
        try:
            outcome = await run()
        except Exception as exc:  # noqa: BLE001 - what it says is judged
            outcome = exc
        said, removed = _said(outcome), ("DELETE", f"/escrow/{key}") in sent
        reported = isinstance(outcome, dict) and key in outcome.get("recovery_keys_removed", ())
        if not removed and (reported or CERTAIN.search(said)):
            wrong.append(f"{swap_at}: {type(outcome).__name__}: {said}")
        if len(sent) <= swap_at:
            break
    else:
        pytest.fail("the run sends more requests than this test looks at")
    assert not wrong, "\n".join(wrong)
