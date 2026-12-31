"""Wherever a run stops: a recovery key that is gone is named, and none is called removed that is still listed."""
from __future__ import annotations

import asyncio
import re
import sys
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import recovery_setup
from servonaut.services.vault.errors import done_before, vault_failure_reason
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.local_state import LocalStateError
from servonaut.services.vault.recovery_key_admin import remove_key
from servonaut.services.vault.recovery_key_v2 import listed_digests
from servonaut.services.vault.recovery_use import Recovered
from servonaut.services.vault.rotation2 import DO_NOT_RESET

from tests.services.vault.fake_state import no_reset
from test_formats import BOB
from test_newer_grants import keyed
from test_newer_rotation import VAULT
from test_recovery_owner_tag import sent_and_lost
from test_recovery_setup import Maker
from test_recovery_typed_key import list_other_keys, serve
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


async def _recovery_with_another_listed(path: Path) -> Run:
    """The key that is typed is listed with other public keys from the recovery on."""
    owner = Loser(path)
    await owner.lose()
    serve(owner, after_recover=lambda: list_other_keys(owner))
    return owner, owner.key, lambda: owner.recover(ask=_no)


def _oops() -> APIError:
    return APIError(status=500, code="server_error", message="oops")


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
@pytest.mark.parametrize("failure, answer_lost", [
    (asyncio.CancelledError, False), (asyncio.CancelledError, True),  # Ctrl-C while a request is out
    (_oops, False), (_oops, True),
    (lambda: APIError(status=409, code="version_conflict", message="changed"), False),
    (lambda: APIError(status=403, code="forbidden", message="no"), False),
], ids=["ctrl-c", "ctrl-c, answer lost", "error", "error, answer lost", "conflict", "refusal"])
@pytest.mark.parametrize("prepare", [
    _new_key, _new_key_after_a_lost_grant, _later_run, _key_change, _key_change_after_a_lost_grant, _removal,
    _recovery, _recovery_with_another_listed,
], ids=lambda made: made.__name__.strip("_"))
async def test_a_run_that_stops_anywhere_is_honest_about_removed_keys(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]], failure: Callable[[], BaseException],
    answer_lost: bool,
) -> None:
    wrong: list[str] = []
    for stop_at in range(MOST):
        maker, key, run = await prepare(tmp_path / str(stop_at))
        name = next(row["label"] for row in maker.keys() if row["escrow_id"] == key)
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
        except (Exception, asyncio.CancelledError) as exc:  # noqa: BLE001 - what it says is judged
            outcome = exc
        said, gone = _said(outcome), key not in [row["escrow_id"] for row in maker.keys()]
        reported = isinstance(outcome, dict) and key in outcome.get("recovery_keys_removed", ())
        at = f"{stop_at} {sent[stop_at] if len(sent) > stop_at else 'not stopped'}: {type(outcome).__name__}: {said}"
        # A finished key change did what the person said about this very key.
        as_told = prepare is _key_change and isinstance(outcome, dict)
        if gone and not as_told and key[:8] not in said and f'"{name}"' not in said and not reported:
            wrong.append(f"not named: {at}")
        if not gone and (reported or CERTAIN.search(said)):
            wrong.append(f"still listed: {at}")
        if any(path.endswith("/recover") for _method, path in sent) and not isinstance(outcome, Recovered) and (
                "vault was recovered" not in said and "not known whether it went through" not in said
                and failure in (asyncio.CancelledError, _oops)):
            wrong.append(f"recovery hidden: {at}")
        if len(sent) <= stop_at:
            assert ("DELETE", f"/escrow/{key}") in sent, "nothing stopped this run, and it removed nothing"
            break
    else:
        pytest.fail("the run sends more requests than this test stops at")
    assert not wrong, "\n".join(wrong)


@pytest.mark.asyncio
@pytest.mark.parametrize("conflict", [False, True], ids=["at once", "after a conflict"])
@pytest.mark.parametrize("other", ["has the vault key", "has no vault key", "of somebody unknown"])
@pytest.mark.parametrize("prepare", [_new_key, _key_change, _recovery], ids=lambda made: made.__name__.strip("_"))
async def test_another_key_under_a_declined_id_is_described_as_it_is(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]], other: str, conflict: bool,
) -> None:
    """The first key is turned down and the other one, listed from any request on, is kept when asked about."""
    wrong: list[str] = []
    asked_again = had_one = 0
    for swap_at in range(MOST):
        maker, key, _run = await prepare(tmp_path / str(swap_at))
        first, asked, paper = listed_digests(maker.keys())[key], [], []
        send, sent, conflicts = maker.service.request_signed, [], [conflict]

        async def request(method: str, path: str, **kwargs: Any) -> Any:
            sent.append((method, path.rsplit(VAULT, 1)[-1]))
            if path.endswith("/rotate") and conflicts and conflicts.pop():
                raise APIError(status=409, code="version_conflict", message="changed")
            answer = await send(method, path, **kwargs)
            if len(sent) - 1 == swap_at and key in [row["escrow_id"] for row in maker.keys()]:
                paper.append(_list_another(maker, key, other))
            return answer

        def ask(question: Any) -> Any:
            if question.recovery is None:
                return True
            asked.append(question.recovery.keys_digest)
            if question.recovery.keys_digest == first:
                return False
            return paper[-1] if question.type_to_keep else True

        maker.service.request_signed = request
        try:
            outcome = await _again(prepare, maker, ask)
        except Exception as exc:  # noqa: BLE001 - what it says is judged
            outcome = exc
        said, removed = _said(outcome), ("DELETE", f"/escrow/{key}") in sent
        reported = isinstance(outcome, dict) and key in outcome.get("recovery_keys_removed", ())
        at = f"{swap_at}: {type(outcome).__name__}: {said}"
        if not removed and (reported or CERTAIN.search(said)):
            wrong.append(f"not removed: {at}")
        had_it = "It already had the vault key" in said
        agreed = bool(set(asked) - {first})
        asked_again += agreed
        had_one += had_it
        if had_it and (other != "has the vault key" or agreed):
            wrong.append(f"did not have it, or was agreed to: {at}")
        if len(sent) <= swap_at:
            break
    else:
        pytest.fail("the run sends more requests than this test looks at")
    assert not wrong, "\n".join(wrong)
    assert had_one if other == "has the vault key" else asked_again, "this never came up"


def _list_another(maker: Maker, key: str, other: str) -> str | None:
    """List another key under the id of *key*; its paper, where that has to be typed."""
    if other != "of somebody unknown":
        maker.list_another_under(key)
        if other == "has no vault key":
            next(row for row in maker.keys() if row["escrow_id"] == key)["grant_proof"] = None
        return None
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(uuid, "uuid4", lambda: uuid.UUID(key))
        made = TWO.new_recovery_key(vault_id=VAULT, label="another paper", owner=BOB)
    maker.service.answer["identities"][BOB.identity_id] = keyed(BOB)
    listed = {**made.body, "owner_identity_id": BOB.identity_id, "revoked_at": None, "grant_proof": None,
              "granted_version": None}
    maker.service.answer["escrow"] = [listed if row["escrow_id"] == key else row for row in maker.keys()]
    return made.display


def _again(prepare: Any, maker: Any, ask: Any) -> Awaitable[Any]:
    """The same run as *prepare* gives, with other answers."""
    if prepare is _new_key:
        return maker.make("spare", ask=ask)
    if prepare is _key_change:
        return maker.rotation.rotate(VAULT, ask=ask)
    return maker.recover(ask=ask)


@pytest.mark.asyncio
@pytest.mark.parametrize("lost", [False, True], ids=["removal confirmed", "removal unanswered"])
@pytest.mark.parametrize("prepare, lasting", [
    (_new_key, False), (_new_key_after_a_lost_grant, False), (_later_run, True), (_key_change, True),
    (_key_change_after_a_lost_grant, False), (_removal, True), (_recovery, False), (_recovery, True),
    (_recovery_with_another_listed, False), (_recovery_with_another_listed, True),
], ids=lambda value: ("once", "from then on")[value] if isinstance(value, bool) else value.__name__.strip("_"))
async def test_notes_that_cannot_be_read_hide_nothing_that_was_done(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]], lasting: bool, lost: bool,
) -> None:
    """The file with this computer's notes fails after the first change at the service, at each place that reads it."""
    wrong: list[str] = []
    to_try = [-1]  # the first run fails nowhere: it finds the places
    for fail_at in to_try:
        maker, key, run = await prepare(tmp_path / str(fail_at + 1))
        name = next(row["label"] for row in maker.keys() if row["escrow_id"] == key)
        done, reads = _failing_notes(maker, fail_at, lasting, lost)
        try:
            outcome = await run()
        except Exception as exc:  # noqa: BLE001 - what it says is judged
            outcome = exc
        if fail_at < 0:
            to_try += [at for at, place in enumerate(reads) if place not in reads[:at]]
            assert key in done or "recover" in done, "nothing was changed, so nothing can be hidden"
        said = _said(outcome)
        at = f"{fail_at} after {done} in {reads[fail_at] if fail_at < len(reads) else None}: " \
             f"{type(outcome).__name__}: {said}"
        if key in done and prepare is not _key_change and key[:8] not in said and f'"{name}"' not in said and not (
                isinstance(outcome, dict) and key in outcome.get("recovery_keys_removed", ())):
            wrong.append(f"removal not named: {at}")
        if key in done and lost and (CERTAIN.search(said) or key in getattr(outcome, "get", dict().get)(
                "recovery_keys_removed", ())):
            wrong.append(f"called removed without an answer: {at}")
        if key in done and prepare is _recovery_with_another_listed and (
                "rotate" not in done and DO_NOT_RESET not in said
                or "other keys than the ones on your paper" not in said):
            wrong.append(f"what the typed key needs is not said: {at}")
        if "grants" in done and not isinstance(outcome, dict):
            wrong.append(f"new key hidden: {at}")
        if "recover" in done and not isinstance(outcome, Recovered):
            wrong.append(f"recovery hidden: {at}")
        if "rotate" in done and isinstance(outcome, Exception) and "vault key was changed" not in said:
            wrong.append(f"key change hidden: {at}")
    assert not wrong, "\n".join(wrong)


def _failing_notes(maker: Maker, fail_at: int, lasting: bool, lost: bool) -> tuple[list[str], list[str]]:
    """The *fail_at*-th read after the first change fails; what was changed, and which code read."""
    send, load, done, reads = maker.service.request_signed, maker.state.load, [], []

    async def request(method: str, path: str, **kwargs: Any) -> Any:
        answer = await send(method, path, **kwargs)
        if method == "DELETE" or path.endswith(("/recover", "/rotate", f"{VAULT}/grants")):
            done.append(path.rsplit("/", 1)[-1])
        if method == "DELETE" and lost:
            raise _oops()
        return answer

    def loading() -> Any:
        if done:
            reads.append(_place())
            if len(reads) - 1 == fail_at or lasting and 0 <= fail_at < len(reads):
                raise LocalStateError("the notes can't be read")
        return load()

    maker.service.request_signed, maker.state.load = request, loading
    return done, reads


def _place() -> str:
    """The nearest caller outside the notes themselves."""
    frame = sys._getframe(2)
    while Path(frame.f_code.co_filename).stem in {"local_state", "format2_state", "held_identities"}:
        frame = frame.f_back
    return f"{Path(frame.f_code.co_filename).stem}:{frame.f_lineno}"
