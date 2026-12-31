"""Wherever a run stops: a recovery key that is gone is named, and none is called removed that is still listed."""
from __future__ import annotations

import asyncio
import re
import sys
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import recovery_setup, recovery_use
from servonaut.services.vault.errors import done_before, vault_failure_reason
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.local_state import LocalStateError
from servonaut.services.vault.recovery_key_admin import remove_key
from servonaut.services.vault.recovery_key_v2 import listed_digests
from servonaut.services.vault.recovery_use import Recovered
from servonaut.services.vault.rotation2 import DO_NOT_RESET

from tests.services.vault.fake_state import no_reset
from test_formats import ALICE, BOB
from test_newer_grants import b64, keyed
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


async def _recovery_with_a_removal_left(path: Path) -> Run:
    """An earlier run asked for the removal of the typed key and stopped; the very same key is listed."""
    owner = Loser(path)
    await owner.lose()
    owner.state.note_removed_as(VAULT, owner.key, listed_digests(owner.keys())[owner.key])
    owner.state.owe_removal_rotation(VAULT, owner.key, version=1, user_id=ALICE.user_id)
    return owner, owner.key, lambda: owner.recover(ask=_no)


async def _recovery_that_opens_no_item(path: Path) -> Run:
    """The key the recovery key gave opens none of the items."""
    owner = Loser(path)
    await owner.lose()

    def closed(*_args: Any) -> bytes:
        raise recovery_use.VaultCryptoError("no")

    async def run() -> Any:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(recovery_use, "newer_items", SimpleNamespace(unwrap=closed))
            return await owner.recover(ask=_no)

    return owner, owner.key, run


def _oops() -> APIError:
    return APIError(status=500, code="server_error", message="oops")


def _not_there() -> APIError:
    return APIError(status=404, code="not_found", message="not found")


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


class Watched:
    """What the service did for a run: every change it made, and whether the run got the answer."""

    def __init__(self, maker: Maker, prepare: Any, key: str) -> None:
        self.maker, self.prepare, self.key = maker, prepare, key
        self.name = next(row["label"] for row in maker.keys() if row["escrow_id"] == key)
        self.send = maker.service.request_signed
        self.sent: list[tuple[str, str]] = []
        self.made: dict[str, bool] = {}
        self.not_found: str | None = None  # a removal answered so is settled by the next read of the list
        maker.service.request_signed = self.request

    async def request(self, method: str, path: str, **kwargs: Any) -> Any:
        number = len(self.sent)
        self.sent.append((method, path.rsplit(VAULT, 1)[-1]))
        self.before(number, method)
        answer = await self.send(method, path, **kwargs)
        change = path.rsplit("/", 1)[-1] if method != "GET" else ""
        if method == "DELETE" or change in ("recover", "rotate", "grants"):
            self.made[change] = False
            try:
                self.after(number, method)
            except APIError as exc:
                self.not_found = change if exc.status == 404 else None
                raise
            self.made[change] = True
        else:
            self.after(number, method)
            if self.not_found:
                self.made[self.not_found], self.not_found = True, None
        return answer

    def before(self, number: int, method: str) -> None:
        """Fail here, and the request never went out."""

    def after(self, number: int, method: str) -> None:
        """Fail here, and only its answer is lost."""

    async def outcome(self, run: Callable[[], Awaitable[Any]]) -> Any:
        try:
            return await run()
        except (Exception, asyncio.CancelledError, KeyboardInterrupt) as exc:  # noqa: BLE001 - what it says is judged
            return exc

    def wrong(self, outcome: Any) -> list[str]:
        """What is hidden, or said and not so."""
        said, made, key = _said(outcome), self.made, self.key
        finished = isinstance(outcome, dict)
        reported = finished and key in outcome.get("recovery_keys_removed", ())
        named = key[:8] in said or f'"{self.name}"' in said or reported
        gone = key not in [row["escrow_id"] for row in self.maker.keys()]
        changed = made.get("rotate") or finished and outcome.get("vault_key_changed")
        other_keys = "other keys than the ones on your paper" in said
        found = []

        def judge(problem: str, is_so: Any) -> None:
            if is_so:
                found.append(f"{problem}: made {made}, sent {len(self.sent)}: {type(outcome).__name__}: {said}")

        # A finished key change did what the person said about this very key.
        judge("removal not named", key in made and not named and not (self.prepare is _key_change and finished))
        judge("still listed", not gone and (reported or CERTAIN.search(said)))
        judge("called removed without an answer", made.get(key) is False and (reported or CERTAIN.search(said)))
        judge("new key hidden", made.get("grants") and self.prepare in _MAKES_A_KEY and not (
            finished or done_before(outcome) or "Keep the printed key" in said))
        judge("recovery hidden", "recover" in made and not isinstance(outcome, Recovered) and (
            "vault was recovered" not in said and (made["recover"] or "not known whether it went through" not in said)))
        judge("key change hidden", made.get("rotate") and not finished and "key was changed" not in said)
        judge("key change hidden", made.get("rotate") and isinstance(outcome, Recovered) and not changed)
        judge("key change asked for again", made.get("rotate") and "vault rotate" in said)
        judge("key change denied", "rotate" in made and _DENIED.search(said))
        judge("key change not left open", "rotate" in made and finished and outcome.get("next"))
        judge("key change suggested that cannot work", NO_ITEM_OPENS.casefold() in said.casefold() and (
            "vault rotate" in said))
        judge("key change made up", "rotate" not in made and re.search(r"key was changed\b", said))
        judge("other keys made up", other_keys and self.prepare is not _recovery_with_another_listed)
        if self.prepare is _recovery_with_another_listed and key in made:
            judge("other keys not said", not other_keys)
        if self.prepare in (_recovery_with_another_listed, _recovery_with_a_removal_left) and key in made:
            judge("reset not advised against", "rotate" not in made and DO_NOT_RESET not in said)
        if self.prepare in (_key_change_after_a_lost_grant, _new_key_after_a_lost_grant, _later_run) and key in made:
            judge("reset not advised against", "rotate" not in made and DO_NOT_RESET not in said)
        return found


#: Not after "if", where the sentence leaves it open.
_DENIED = re.compile(
    r"(?<!if )(the vault key|its key) was not changed|still the old one|has to be changed:|still has to be changed",
    re.I)
_MAKES_A_KEY = (_new_key, _new_key_after_a_lost_grant)
_ALL = (
    _new_key, _new_key_after_a_lost_grant, _later_run, _key_change, _key_change_after_a_lost_grant, _removal,
    _recovery, _recovery_with_another_listed, _recovery_with_a_removal_left, _recovery_that_opens_no_item,
)
_REMOVES_NOTHING = (_recovery_that_opens_no_item,)
NO_ITEM_OPENS = "not one item of the vault opens"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure, answer_lost, removal_lost", [
    (asyncio.CancelledError, False, None), (asyncio.CancelledError, True, None),  # Ctrl-C while a request is out
    (asyncio.CancelledError, False, _oops), (asyncio.CancelledError, False, _not_there),
    (KeyboardInterrupt, False, None), (KeyboardInterrupt, True, None), (KeyboardInterrupt, False, _not_there),
    (_oops, False, None), (_oops, True, None),
    (lambda: APIError(status=409, code="version_conflict", message="changed"), False, None),
    (lambda: APIError(status=403, code="forbidden", message="no"), False, None),
], ids=["ctrl-c", "ctrl-c, answer lost", "ctrl-c after a removal without an answer",
        "ctrl-c after a removal not found", "interrupt", "interrupt, answer lost",
        "interrupt after a removal not found", "error", "error, answer lost", "conflict", "refusal"])
@pytest.mark.parametrize("prepare", _ALL, ids=lambda made: made.__name__.strip("_"))
async def test_a_run_that_stops_anywhere_says_what_was_done_and_no_more(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]], failure: Callable[[], BaseException],
    answer_lost: bool, removal_lost: Callable[[], APIError] | None,
) -> None:
    wrong: list[str] = []
    for stop_at in range(MOST):
        maker, key, run = await prepare(tmp_path / str(stop_at))
        watched = Watched(maker, prepare, key)

        def before(number: int, _method: str) -> None:
            if number == stop_at and not answer_lost:
                raise failure()

        def after(number: int, method: str) -> None:
            if number == stop_at and answer_lost:
                raise failure()
            if method == "DELETE" and removal_lost:
                raise removal_lost()

        watched.before, watched.after = before, after
        outcome = await watched.outcome(run)
        wrong += [f"{stop_at}, {found}" for found in watched.wrong(outcome)]
        if len(watched.sent) <= stop_at:
            assert prepare in _REMOVES_NOTHING or ("DELETE", f"/escrow/{key}") in watched.sent, (
                "nothing stopped this run, and it removed nothing")
            break
    else:
        pytest.fail("the run sends more requests than this test stops at")
    assert not wrong, "\n".join(wrong)


@pytest.mark.asyncio
@pytest.mark.parametrize("prepare", [one for one in _ALL if one not in (_later_run, _removal, *_REMOVES_NOTHING)],
                         ids=lambda made: made.__name__.strip("_"))
async def test_a_key_change_nobody_knows_the_outcome_of_is_left_open(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]],
) -> None:
    """Its answer is lost, and the service answers nothing after it."""
    maker, key, run = await prepare(tmp_path)
    watched = Watched(maker, prepare, key)

    def before(_number: int, _method: str) -> None:
        if "rotate" in watched.made:
            raise _oops()

    def after(_number: int, _method: str) -> None:
        if "rotate" in watched.made:
            raise _oops()

    watched.before, watched.after = before, after
    outcome = await watched.outcome(run)

    assert watched.made["rotate"] is False, "the key change never went out"
    assert not watched.wrong(outcome)
    assert not isinstance(outcome, Recovered) or outcome["vault_key_changed"] is None
    said = _said(outcome)
    assert "not known" in said and re.search(r"[Ii]f (the vault key|it) was not changed", said), said


def _overtake(maker: Maker) -> None:
    """Another computer of the owner changes the vault key."""
    old = maker.team.made
    new = TWO.new_version(
        vault_id=VAULT, scope=old.facts.scope, creator=ALICE, previous=old.facts, previous_key=old.vault_key)
    answer = maker.service.answer
    answer["versions"].append(
        {**new.record, "record_hash": b64(new.facts.record_hash), "creator_identity_id": ALICE.identity_id})
    answer.update(current_version=new.facts.version, my_grant={
        **TWO.seal_grant(new.vault_key, new.facts, ALICE.with_keys, ALICE), "version": new.facts.version,
        "granter_identity_id": ALICE.identity_id})


@pytest.mark.asyncio
@pytest.mark.parametrize("prepare", [one for one in _ALL if one not in (_later_run, _removal, *_REMOVES_NOTHING)],
                         ids=lambda made: made.__name__.strip("_"))
async def test_a_key_change_somebody_else_was_faster_with_is_not_left_open(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]],
) -> None:
    """The answer is lost, and the next read shows that another change was made instead."""
    maker, _key, run = await prepare(tmp_path)
    answer = maker.service.request_signed

    async def request(method: str, path: str, **kwargs: Any) -> Any:
        if path.endswith("/rotate"):
            _overtake(maker)
            raise _oops()
        return await answer(method, path, **kwargs)

    maker.service.request_signed = request
    try:
        outcome = await run()
    except Exception as exc:  # noqa: BLE001 - what it says is judged
        outcome = exc

    said = _said(outcome)
    assert "changed by somebody else meanwhile" in said, said
    assert "If the vault key was not changed" not in said and "if the vault key was not changed" not in said, said
    assert "not known" not in said and "still has to be changed" not in said, said
    assert ("change it again: run `servonaut vault rotate" in said) or "has to be changed: `servonaut" in said, said
    if isinstance(outcome, Recovered):
        assert outcome["vault_key_changed"] is False and "next" not in outcome


@pytest.mark.asyncio
@pytest.mark.parametrize(("ours", "theirs"), [(True, True), (False, True), (True, False)],
                         ids=["ours, then theirs", "only theirs", "only ours, shown without our access"])
async def test_a_newer_key_shown_after_a_lost_answer_is_put_down_to_nobody(
    tmp_path: Path, ours: bool, theirs: bool,
) -> None:
    """The vault can't be read right after the lost answer; what it shows a moment later is not verified."""
    owner = Loser(tmp_path)
    await owner.lose()
    answer, sent = owner.service.request_signed, []

    async def request(method: str, path: str, **kwargs: Any) -> Any:
        sent.append(path)
        if path.endswith("/rotate"):
            if ours:
                await answer(method, path, **kwargs)
            raise _oops()
        if len(sent) > 1 and sent[-2].endswith("/rotate"):
            raise _oops()
        got = await answer(method, path, **kwargs)
        if any(one.endswith("/rotate") for one in sent):
            shown.append(True)
            got = {**got, "current_version": 1 + ours + theirs, "my_grant": None}
        return got

    shown: list[bool] = []
    owner.service.request_signed = request

    done = await owner.recover(ask=_no)

    assert shown, "the vault was not read again"
    assert done["vault_key_changed"] is None and "next" not in done, done
    assert "it is not known yet whether it went through" in done["reason"]
    assert "That can be your own change or somebody else's, so look at the vault again." in done["reason"]
    assert "Only if it still doesn't open, run `servonaut vault escrow recover" in done["reason"]
    assert "was not changed" not in done["reason"] and "somebody else changed" not in done["reason"]


@pytest.mark.asyncio
@pytest.mark.parametrize("another", [False, True], ids=["only the typed key", "another key removed first"])
async def test_a_removal_the_service_refuses_is_not_followed_by_a_key_change_that_cannot_work(
    tmp_path: Path, another: bool,
) -> None:
    owner = Loser(tmp_path)
    await owner.lose()
    if another:
        owner.other_key("old sheet")
    serve(owner, after_recover=lambda: list_other_keys(owner))
    answer = owner.service.request_signed

    async def request(method: str, path: str, **kwargs: Any) -> Any:
        if method == "DELETE" and path.endswith(owner.key):
            raise APIError(status=403, code="forbidden", message="no")
        return await answer(method, path, **kwargs)

    owner.service.request_signed = request

    done = await owner.recover(ask=_no)

    assert done["vault_key_changed"] is False and "next" not in done
    assert "and the service didn't remove it" in done["reason"]
    assert done["reason"].count("vault rotate") == 1  # after the key is removed, not on its own
    assert ("already removed" in done["reason"]) is another


@pytest.mark.asyncio
@pytest.mark.parametrize("prepare", [one for one in _ALL if one not in (_later_run, _removal)],
                         ids=lambda made: made.__name__.strip("_"))
async def test_a_run_that_stops_at_any_question_says_what_was_done_and_no_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prepare: Callable[[Path], Awaitable[Run]],
) -> None:
    wrong: list[str] = []
    answer = _no
    for stop_at in range(MOST):
        maker, key, run = await prepare(tmp_path / str(stop_at))
        watched, asked = Watched(maker, prepare, key), []

        def ask(question: Any) -> bool:
            asked.append(question)
            if len(asked) - 1 == stop_at:
                raise KeyboardInterrupt
            return answer(question)

        monkeypatch.setattr(sys.modules[__name__], "_no", ask)
        outcome = await watched.outcome(run)
        wrong += [f"{stop_at}, {found}" for found in watched.wrong(outcome)]
        if len(asked) <= stop_at:
            break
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
    (_recovery_with_a_removal_left, True), (_recovery_that_opens_no_item, True),
], ids=lambda value: ("once", "from then on")[value] if isinstance(value, bool) else value.__name__.strip("_"))
async def test_notes_that_cannot_be_read_hide_nothing_that_was_done(
    tmp_path: Path, prepare: Callable[[Path], Awaitable[Run]], lasting: bool, lost: bool,
) -> None:
    """The file with this computer's notes fails after the first change at the service, at each place that reads it."""
    wrong: list[str] = []
    to_try = [-1]  # the first run fails nowhere: it finds the places
    for fail_at in to_try:
        maker, key, run = await prepare(tmp_path / str(fail_at + 1))
        watched, load, reads = Watched(maker, prepare, key), maker.state.load, []

        def after(_number: int, method: str) -> None:
            if method == "DELETE" and lost:
                raise _oops()

        def loading() -> Any:
            if watched.made:
                reads.append(_place())
                if len(reads) - 1 == fail_at or lasting and 0 <= fail_at < len(reads):
                    raise LocalStateError("the notes can't be read")
            return load()

        watched.after, maker.state.load = after, loading
        outcome = await watched.outcome(run)
        if fail_at < 0:
            to_try += [at for at, place in enumerate(reads) if place not in reads[:at]]
            assert watched.made, "nothing was changed, so nothing can be hidden"
        place = reads[fail_at] if fail_at < len(reads) else None
        wrong += [f"{fail_at} in {place}, {found}" for found in watched.wrong(outcome)]
    assert not wrong, "\n".join(wrong)


def _place() -> str:
    """The nearest caller outside the notes themselves."""
    frame = sys._getframe(2)
    while Path(frame.f_code.co_filename).stem in {"local_state", "format2_state", "held_identities"}:
        frame = frame.f_back
    return f"{Path(frame.f_code.co_filename).stem}:{frame.f_lineno}"
