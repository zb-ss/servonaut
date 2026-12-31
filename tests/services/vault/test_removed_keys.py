"""A recovery key removed on this computer never gets a vault key again."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import crypto, crypto_v2, recovery_key_admin, recovery_key_v2
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.recovery_keys import grant_recovery_keys, keys_needing_grant
from servonaut.services.vault.rotation import RotationService, _coverage_refusal
from servonaut.services.vault.removed_keys import (
    excluded_ids, note_listed, returned_keys, still_listed,
)
from servonaut.services.vault.team_vault_client import VaultRotationBlockedError, VaultStateError

from tests.services.vault.fake_state import no_reset

VAULT_ID = "11111111-1111-4111-8111-111111111111"
GONE = "22222222-2222-4222-8222-222222222222"
KEPT = "33333333-3333-4333-8333-333333333333"


def vault(*escrows: str, role: str = "owner", scope: str = "team:t1", **row: Any) -> dict[str, Any]:
    return {"vault_id": VAULT_ID, "scope": scope, "my_role": role,
            "escrow": [{"escrow_id": escrow_id, "label": "safe", **row} for escrow_id in escrows]}


@pytest.fixture
def vaults(tmp_path) -> Any:
    state = VaultLocalState(tmp_path / "vault_state.json")
    state.remember_removed_recovery_key(VAULT_ID, GONE)
    return SimpleNamespace(_state=state)


@pytest.mark.parametrize("who, advice", [
    ({}, "--key 22222222`, which changes the vault key too"), ({"role": "admin"}, "Ask the team's owner"),
    ({"role": "", "scope": "user:7"}, "Remove it again with"),
], ids=["owner", "admin", "personal"])
def test_a_removed_key_that_is_listed_stops_the_key_change(vaults: Any, who: dict, advice: str) -> None:
    message = still_listed(vaults, vault(KEPT, GONE, **who))

    assert "(id 33333333)" not in message
    assert 'the vault recovery key "safe" (id 22222222) was removed on this computer' in message and advice in message


@pytest.mark.parametrize("listed", [vault(KEPT), vault()], ids=["other", "none"])
def test_nothing_stops_without_one(vaults: Any, listed: dict) -> None:
    assert still_listed(vaults, listed) is None


@pytest.mark.asyncio
async def test_no_grant_is_built_for_a_removed_key(vaults: Any) -> None:
    # Neither the identity nor the vault key is touched: the client has no way to give either.
    outcome = await grant_recovery_keys(vaults, vault(GONE), [(GONE, b"k" * 32)], None)

    assert outcome.granted == outcome.ready == outcome.failed == []


def listing(*escrows: str, **changes: Any) -> dict[str, Any]:
    return {**vault(*escrows), "my_grant": {"version": 1}, "current_version": 1, **changes}


def gone(vaults: Any) -> frozenset[str]:
    return vaults._state.gone_recovery_keys(VAULT_ID)


def test_a_key_that_vanishes_from_a_complete_list_is_remembered(vaults: Any) -> None:
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    note_listed(vaults._state, listing(), vault_format=1)

    assert gone(vaults) == {KEPT} and KEPT in excluded_ids(vaults, VAULT_ID)

    # Listed again it stays marked until the person says yes.
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    assert gone(vaults) == {KEPT}


@pytest.mark.parametrize("later, vault_format", [
    ({**listing(), "escrow": None}, 1),
    ({key: value for key, value in listing().items() if key != "escrow"}, 1),
    ({**listing(), "my_grant": None}, 1),
    ({**listing(), "escrow": [{"label": "no id"}]}, 1),
    (listing(), 2),
], ids=["null_list", "no_list", "reduced", "unreadable", "upgraded"])
def test_nothing_else_says_that_a_key_is_gone(vaults: Any, later: dict, vault_format: int) -> None:
    note_listed(vaults._state, listing(KEPT), vault_format=1)

    note_listed(vaults._state, later, vault_format=vault_format)

    assert gone(vaults) == frozenset()


def test_an_unchanged_list_writes_nothing(vaults: Any) -> None:
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    vaults._state.update = None

    note_listed(vaults._state, listing(KEPT), vault_format=1)


@pytest.mark.parametrize("answer, stopped", [(True, False), (False, True), ("yes", True), (None, True)],
                         ids=["yes", "no", "text", "nobody"])
@pytest.mark.asyncio
async def test_a_key_that_came_back_needs_a_yes(vaults: Any, answer: Any, stopped: bool) -> None:
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    note_listed(vaults._state, listing(), vault_format=1)
    asked: list = []
    ask = None if answer is None else lambda question: asked.append((question.lines, question.prompt)) or answer

    message = await returned_keys(vaults, listing(KEPT), ask)

    assert (message is not None) is stopped
    assert asked == ([] if answer is None else [(
        ('The vault recovery key "safe" (id 33333333) was no longer listed for this vault, and now it is again.',),
        "Do you still have this key and want to keep it?")])
    assert gone(vaults) == ({KEPT} if stopped else frozenset())


class Client:
    """The vault client as far as listing and removing use it."""

    def __init__(self, state: Any, listed: dict, failure: Exception | None = None) -> None:
        self._state, self.listed, self.failure = state, listed, failure
        self.sent: list = []
        self.unopened: Exception | None = None

    def open_my_grant(self, _vault: dict, *, for_newer: bool = False) -> bytes:
        if self.unopened is not None:
            raise self.unopened
        return b"k" * 32

    def refuse_change(self, _method: str, _path: str) -> None:
        pass

    async def get_vault(self, _vault_id: str) -> dict:
        return self.listed

    async def _signed(self, method: str, path: str) -> dict:
        self.sent.append((method, path.rsplit("/", 1)[1]))
        if self.failure is not None:
            raise self.failure
        return {}


def refusal(status: int) -> APIError:
    return APIError(code="forbidden" if status == 403 else "other", message="no", status=status)


@pytest.mark.parametrize("failure, remembered, raised", [
    (None, True, None), (refusal(404), True, VaultUserError), (refusal(403), False, recovery_key_admin.RemovalRefused),
    (refusal(429), False, recovery_key_admin.RemovalRefused), (refusal(408), True, VaultUserError),
    (refusal(500), True, VaultUserError), (refusal(503), True, VaultUserError),
    (httpx.ReadTimeout("slow"), True, VaultUserError), (ValueError("garbled answer"), True, VaultUserError),
    (asyncio.CancelledError(), True, asyncio.CancelledError),
], ids=["removed", "404_still_listed", "forbidden", "rate_limited", "408", "500", "503", "answer_lost",
        "garbled", "stopped"])
@pytest.mark.asyncio
async def test_a_removal_is_remembered_unless_it_was_refused(
    vaults: Any, failure: BaseException | None, remembered: bool, raised: type | None,
) -> None:
    client = Client(vaults._state, listing(KEPT), failure)
    remove = recovery_key_admin.remove_key(
        client, VAULT_ID, "33333333", confirm=lambda *_shown: True, reset_waits=no_reset)

    if raised is None:
        assert (await remove)["removed"] == "safe"
    else:
        with pytest.raises(raised) as caught:
            await remove
        if raised in (VaultUserError, recovery_key_admin.RemovalRefused):
            assert f"--vault {VAULT_ID} --key 33333333`" in str(caught.value)

    assert client.sent == [("DELETE", KEPT)]
    assert (KEPT in vaults._state.removed_recovery_keys(VAULT_ID)) is remembered


def marked(vaults: Any, mark: str) -> str:
    """The id of a key removed here, or one that vanished."""
    if mark == "removed":
        return GONE
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    note_listed(vaults._state, listing(), vault_format=1)
    return KEPT


@pytest.mark.parametrize("said", [False, "", 0], ids=["false", "empty", "zero"])
@pytest.mark.parametrize("mark", ["removed", "gone"])
@pytest.mark.asyncio
async def test_no_way_of_listing_a_key_gets_around_the_check(vaults: Any, mark: str, said: Any) -> None:
    listed = vault(marked(vaults, mark), revoked_at=said)

    if mark == "removed":
        assert still_listed(vaults, listed) is not None
    else:
        assert await returned_keys(vaults, listed, None) is not None
    # And the sealing itself leaves it out, whoever asks for it.
    service = RotationService(vaults, None)
    assert service._checked_escrows(listed, SimpleNamespace(identity_id="i1")) == []


@pytest.mark.parametrize("mark", ["removed", "gone"])
@pytest.mark.asyncio
async def test_a_key_listed_with_its_removal_date_stops_nothing(vaults: Any, mark: str) -> None:
    listed = vault(marked(vaults, mark), revoked_at="2026-01-01T00:00:00Z")

    assert still_listed(vaults, listed) is None
    assert await returned_keys(vaults, listed, lambda *_shown: pytest.fail("asked")) is None
    service = RotationService(vaults, None)
    assert service._checked_escrows(listed, SimpleNamespace(identity_id="i1")) == []


@pytest.mark.parametrize("said", [False, "", 0], ids=["false", "empty", "zero"])
def test_a_removal_note_that_cannot_be_read_stops_the_sealing(vaults: Any, said: Any) -> None:
    identity = SimpleNamespace(identity_id="i1", signing_seed=b"s" * 32)
    service = RotationService(vaults, None)

    with pytest.raises(VaultRotationBlockedError, match="removal note that cannot be read"):
        service._checked_escrows(vault(KEPT, revoked_at=said), identity)
    with pytest.raises(VaultUserError, match="removal note that cannot be read"):
        keys_needing_grant(vault(KEPT, revoked_at=said, owner_identity_id="i1"), identity)
    with pytest.raises(VaultUserError) as granting:
        keys_needing_grant(vault(KEPT, revoked_at=said, owner_identity_id="i1"), identity)
    assert str(granting.value).startswith('The service lists the vault recovery key "safe"')
    assert "so it did not get the vault key" in str(granting.value) and "not changed" not in str(granting.value)


def test_a_key_listed_with_a_removal_date_is_never_sealed_to(vaults: Any) -> None:
    identity = SimpleNamespace(identity_id="i1", signing_seed=b"s" * 32)
    listed = vault(KEPT, revoked_at="2026-01-01T00:00:00Z", owner_identity_id="i1")

    assert RotationService(vaults, None)._checked_escrows(listed, identity) == []
    assert keys_needing_grant(listed, identity) == []


@pytest.mark.parametrize("answer", [True, False], ids=["yes", "no"])
@pytest.mark.asyncio
async def test_an_admin_keeps_a_key_that_came_back_only_after_asking_the_owner(vaults: Any, answer: bool) -> None:
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    note_listed(vaults._state, listing(), vault_format=1)
    asked: list = []

    message = await returned_keys(
        vaults, listing(KEPT, my_role="admin"), lambda question: asked.append(question) or answer)

    question, = asked
    lines, prompt = question.lines, question.prompt
    assert '"safe" (id 33333333)' in lines[0] and "did not remove it" in lines[1]
    assert prompt == "Did the owner tell you both, and do you want to keep it?"
    assert (message is None) is answer and gone(vaults) == (frozenset() if answer else {KEPT})


@pytest.mark.asyncio
async def test_without_a_terminal_an_admin_hears_both_ways(vaults: Any) -> None:
    note_listed(vaults._state, listing(KEPT), vault_format=1)
    note_listed(vaults._state, listing(), vault_format=1)

    message = await returned_keys(vaults, listing(KEPT, my_role="admin"), None)

    assert "Ask the team's owner to change the vault key" in message and "in a terminal" in message


@pytest.mark.parametrize("failure, listed, remembered", [
    (refusal(404), listing(), True), (refusal(404), listing(escrow=vault(KEPT, revoked_at="2026-01-01T00:00:00Z")["escrow"]), True),
], ids=["not_listed", "removal_date"])
@pytest.mark.asyncio
async def test_not_found_counts_as_removed_only_when_the_list_agrees(
    vaults: Any, failure: APIError, listed: dict, remembered: bool,
) -> None:
    client = Client(vaults._state, listed, failure)

    await recovery_key_admin.send_removal(client, VAULT_ID, KEPT, keys_digest=None)

    assert (KEPT in vaults._state.removed_recovery_keys(VAULT_ID)) is remembered


@pytest.mark.asyncio
async def test_a_vault_that_is_not_found_marks_nothing(vaults: Any) -> None:
    client = Client(vaults._state, listing(KEPT), refusal(404))

    async def missing(_vault_id: str) -> dict:
        raise refusal(404)

    client.get_vault = missing
    with pytest.raises(VaultUserError, match="did not find this vault"):
        await recovery_key_admin.send_removal(client, VAULT_ID, KEPT, keys_digest=None)

    assert KEPT not in vaults._state.removed_recovery_keys(VAULT_ID)
    assert vaults._state.refused_recovery_removals(VAULT_ID) == {}


@pytest.mark.asyncio
async def test_a_refused_removal_is_asked_about_until_it_is_kept_or_gone(vaults: Any) -> None:
    client = Client(vaults._state, listing(KEPT), refusal(403))
    with pytest.raises(recovery_key_admin.RemovalRefused):
        await recovery_key_admin.send_removal(client, VAULT_ID, KEPT, keys_digest=None)
    note_listed(vaults._state, listing(KEPT), vault_format=1)  # a read keeps the mark
    asked: list = []

    stopped = await returned_keys(vaults, listing(KEPT), lambda question: asked.append(question.prompt) and False)
    assert asked == ["Keep it after all?"] and "the service refused that" in stopped
    shown, = (await recovery_key_admin.list_keys(client, VAULT_ID))["recovery_keys"]
    assert shown["state"].startswith("removal was refused on ")

    assert await returned_keys(vaults, listing(KEPT), lambda *_shown: True) is None
    assert gone(vaults) == frozenset() and vaults._state.refused_recovery_removals(VAULT_ID) == {}


@pytest.mark.parametrize("later", ["removed_now", "removed_elsewhere"])
@pytest.mark.asyncio
async def test_a_removal_ends_the_mark(vaults: Any, later: str) -> None:
    client = Client(vaults._state, listing(KEPT), refusal(403))
    with pytest.raises(recovery_key_admin.RemovalRefused):
        await recovery_key_admin.send_removal(client, VAULT_ID, KEPT, keys_digest=None)

    if later == "removed_now":
        client.failure = None
        await recovery_key_admin.send_removal(client, VAULT_ID, KEPT, keys_digest=None)
    else:
        note_listed(vaults._state, listing(), vault_format=1)

    assert vaults._state.refused_recovery_removals(VAULT_ID) == {}


def test_an_id_spelled_another_way_is_no_recovery_key_id() -> None:
    usual = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
    for spelled in (usual.upper(), usual.replace("-", ""), "{" + usual + "}"):
        with pytest.raises(VaultRefused):
            recovery_key_v2.listed_recovery_keys([{"escrow_id": spelled}])
        with pytest.raises(crypto.VaultCryptoError):
            crypto_v2.recovery_public_keys(b"r" * 32, spelled)
    assert recovery_key_v2.listed_recovery_keys([{"escrow_id": usual}]) == {usual}


ALIKE = ("11111111-1111-4111-8111-111111111111", "11111111-1111-1111-1111-111111111111")


@pytest.mark.asyncio
async def test_a_short_id_that_fits_two_keys_asks_for_the_full_one(vaults: Any) -> None:
    client = Client(vaults._state, listing(*ALIKE))

    with pytest.raises(VaultUserError, match="Use the full id"):
        await recovery_key_admin.remove_key(
            client, VAULT_ID, "11111111", confirm=lambda *_shown: True, reset_waits=no_reset)
    assert client.sent == []

    client.listed = listing(ALIKE[0], ALIKE[0])  # the same id listed twice is one key
    await recovery_key_admin.remove_key(client, VAULT_ID, ALIKE[0], confirm=lambda *_shown: True, reset_waits=no_reset)
    assert client.sent == [("DELETE", ALIKE[0])]


@pytest.mark.parametrize("listed, others", [
    (listing(KEPT), False), (listing(KEPT, GONE), False), (listing(KEPT, ALIKE[0]), True),
], ids=["only_one", "the_other_is_removed_here", "another_stays"])
@pytest.mark.asyncio
async def test_the_question_knows_whether_another_key_stays(vaults: Any, listed: dict, others: bool) -> None:
    asked: list = []

    await recovery_key_admin.remove_key(
        Client(vaults._state, listed), VAULT_ID, "33333333", confirm=lambda *shown: asked.append(shown),
        reset_waits=no_reset)

    assert asked == [("safe", "33333333", others, False)]


@pytest.mark.asyncio
async def test_a_vault_of_the_newer_format_keeps_its_recovery_keys_for_now(vaults: Any) -> None:
    client = Client(vaults._state, listing(KEPT, versions=[{"version": 1, "key_commitment": "c"}]))

    with pytest.raises(VaultUserError, match="cannot be removed yet"):
        await recovery_key_admin.remove_key(
            client, VAULT_ID, "33333333", confirm=lambda *_shown: True, reset_waits=no_reset)

    assert client.sent == []


@pytest.mark.parametrize("key, changes, answer, message", [
    ("33333333", {}, False, None),
    ("44444444", {}, True, "no vault recovery key with this id"),
    ("33333333", {"my_role": "admin"}, True, "Only the team's owner"),
], ids=["said_no", "unknown", "not_owner"])
@pytest.mark.asyncio
async def test_nothing_is_sent_without_a_yes_to_a_known_key(
    vaults: Any, key: str, changes: dict, answer: bool, message: str | None,
) -> None:
    client = Client(vaults._state, listing(KEPT, **changes))
    remove = recovery_key_admin.remove_key(client, VAULT_ID, key, confirm=lambda *_shown: answer, reset_waits=no_reset)

    if message is None:
        assert await remove is None
    else:
        with pytest.raises(VaultUserError, match=message):
            await remove

    assert client.sent == []


SECOND = "44444444-4444-4444-8444-444444444444"
MISSING = object()


def closed(kind: str, state: Any, **more: Any) -> dict[str, Any]:
    """A vault this person holds no key for, with what the service says can still open it."""
    answer = listing(KEPT, **{"kind": kind, "my_grant": None, **more})
    if state is not MISSING:
        answer["access_recovery"] = {"state": state, "escrow_ids": []} if isinstance(state, str) else state
    return answer


async def refused_removal(
    client: Any, confirm: Any = lambda *_shown: True, reset_waits: Any = no_reset,
) -> str:
    """The refusal's words; nothing was sent and nothing was noted."""
    with pytest.raises(VaultUserError) as refused:
        await recovery_key_admin.remove_key(client, VAULT_ID, "33333333", confirm=confirm, reset_waits=reset_waits)

    assert not client.sent and "Nothing was changed." in str(refused.value)
    assert client._state.removed_recovery_keys(VAULT_ID) == frozenset({GONE})
    return str(refused.value)


@pytest.mark.parametrize("others", [(), (SECOND,)], ids=["last", "one_of_two"])
@pytest.mark.parametrize("kind, words", [
    ("team", f"First open it with `servonaut vault escrow recover --vault {VAULT_ID}`."),
    ("personal", "Your personal vault can only be opened with its own vault recovery key"),
])
@pytest.mark.asyncio
async def test_no_key_is_removed_while_only_a_recovery_key_opens_the_vault(
    vaults: Any, kind: str, words: str, others: tuple,
) -> None:
    listed = closed(kind, "escrow")
    listed["escrow"] += vault(*others)["escrow"]
    asked: list = []

    said = await refused_removal(Client(vaults._state, listed), lambda *shown: asked.append(shown) or True)

    assert words in said and not asked


@pytest.mark.parametrize("kind", ["team", "personal"])
@pytest.mark.parametrize("state", [
    MISSING, None, "locked_out", "something_new", {"state": 5}, {"state": "another_admin", "escrow_ids": "x"}, "yes",
], ids=["missing", "null", "locked_out", "unknown", "not_a_word", "malformed", "other_word"])
@pytest.mark.asyncio
async def test_no_key_is_removed_while_no_other_way_into_the_vault_is_known(
    vaults: Any, kind: str, state: Any,
) -> None:
    asked: list = []

    said = await refused_removal(
        Client(vaults._state, closed(kind, state)), lambda *shown: asked.append(shown) or True)

    assert "the service doesn't say that somebody else can" in said and not asked


@pytest.mark.parametrize("grant", [{}, {"version": 1}, "yes"], ids=["empty", "of_an_earlier_key", "not_a_grant"])
@pytest.mark.asyncio
async def test_a_grant_that_does_not_open_the_current_key_is_no_way_in(vaults: Any, grant: Any) -> None:
    await refused_removal(Client(vaults._state, listing(KEPT, kind="team", my_grant=grant, current_version=2)))


@pytest.mark.parametrize("when", ["before", "during_the_question"])
@pytest.mark.asyncio
async def test_no_key_is_removed_while_the_listed_vault_key_does_not_open(vaults: Any, when: str) -> None:
    client = Client(vaults._state, listing(KEPT, kind="team"))
    broken = VaultStateError("vault does not contain a usable local grant")
    asked: list = []
    if when == "before":
        client.unopened = broken

    def confirm(*shown: Any) -> bool:
        asked.append(shown)
        client.unopened = broken
        return True

    with pytest.raises(VaultStateError):
        await recovery_key_admin.remove_key(client, VAULT_ID, "33333333", confirm=confirm, reset_waits=no_reset)

    assert not client.sent and len(asked) == (when != "before")
    assert client._state.removed_recovery_keys(VAULT_ID) == frozenset({GONE})


@pytest.mark.parametrize("later", ["escrow", "locked_out", MISSING], ids=["key_only", "nobody", "missing"])
@pytest.mark.parametrize("first", [listing(KEPT, kind="team"), closed("team", "another_admin")],
                         ids=["open_here", "another_admin"])
@pytest.mark.asyncio
async def test_what_changes_while_the_question_is_open_is_seen(vaults: Any, first: dict, later: Any) -> None:
    client = Client(vaults._state, first)

    async def confirm(*_shown: Any) -> bool:
        client.listed = closed("team", later)
        return True

    await refused_removal(client, confirm)


@pytest.mark.parametrize("listed", [
    closed("team", "another_admin"), closed("team", "held_by_member"), listing(KEPT, kind="team"),
    listing(KEPT, kind="personal", scope="user:7", my_role=""),
], ids=["another_admin", "member", "open_here", "personal"])
@pytest.mark.asyncio
async def test_a_key_is_removed_where_another_way_into_the_vault_is_known(vaults: Any, listed: dict) -> None:
    client = Client(vaults._state, listed)

    assert await recovery_key_admin.remove_key(
        client, VAULT_ID, "33333333", confirm=lambda *_shown: True, reset_waits=no_reset)
    assert client.sent == [("DELETE", KEPT)]


@pytest.mark.parametrize("others", [(), (SECOND,)], ids=["last", "one_of_two"])
@pytest.mark.parametrize("state", ["", "another_admin", "held_by_member"], ids=["open_here", "another_admin", "member"])
@pytest.mark.parametrize("answers", [[True], [False, True]], ids=["before", "during_the_question"])
@pytest.mark.asyncio
async def test_a_key_stays_while_a_reset_of_the_identity_waits(
    vaults: Any, answers: list, state: str, others: tuple,
) -> None:
    left = list(answers)
    listed = closed("team", state) if state else listing(KEPT, kind="team")
    listed["escrow"] += vault(*others)["escrow"]

    async def reset_waits() -> bool:
        return left.pop(0)

    said = await refused_removal(Client(vaults._state, listed), reset_waits=reset_waits)

    assert "A reset of your vault identity is waiting" in said and not left


@pytest.mark.parametrize("change", [
    {"label": "another"}, {"enc_public_key": "bmV3"}, {"owner_identity_id": "another"}, {"signature": "bmV3"},
], ids=["label", "key", "owner", "signature"])
@pytest.mark.asyncio
async def test_a_yes_is_not_for_another_key_listed_under_the_same_id(vaults: Any, change: dict) -> None:
    client = Client(vaults._state, listing(KEPT, SECOND, kind="team"))

    def confirm(*_shown: Any) -> bool:
        client.listed = listing(KEPT, SECOND, kind="team")
        client.listed["escrow"][0].update(change)
        return True

    assert "differently than when you were asked" in await refused_removal(client, confirm)


@pytest.mark.parametrize("when, words", [
    ("before", "two recovery keys under one ID (33333333)"),
    ("during the question", "differently than when you were asked"),
])
@pytest.mark.asyncio
async def test_no_key_is_removed_while_two_are_listed_under_its_id(vaults: Any, when: str, words: str) -> None:
    client = Client(vaults._state, listing(KEPT, SECOND, kind="team"))
    twice = listing(KEPT, KEPT, SECOND, kind="team")
    twice["escrow"][1]["label"] = "another"
    if when == "before":
        client.listed = twice

    def confirm(*_shown: Any) -> bool:
        client.listed = twice
        return True

    assert words in await refused_removal(client, confirm)


@pytest.mark.parametrize("change, words", [
    ({"versions": [{"key_commitment": "x"}]}, "cannot be removed yet"), ({"my_role": "admin"}, "Only the team's owner"),
], ids=["upgraded", "no longer the owner"])
@pytest.mark.asyncio
async def test_what_stops_a_removal_is_looked_at_again_after_the_answer(vaults: Any, change: dict, words: str) -> None:
    client = Client(vaults._state, listing(KEPT, SECOND, kind="team"))

    def confirm(*_shown: Any) -> bool:
        client.listed = listing(KEPT, SECOND, kind="team", **change)
        return True

    with pytest.raises(VaultUserError, match=words):
        await recovery_key_admin.remove_key(client, VAULT_ID, "33333333", confirm=confirm, reset_waits=no_reset)

    assert not client.sent


@pytest.mark.parametrize("later", ["given the vault key", "not listed any more"])
@pytest.mark.asyncio
async def test_a_yes_still_counts_for_the_same_key(vaults: Any, later: str) -> None:
    client = Client(vaults._state, listing(KEPT, SECOND, kind="team"))

    def confirm(*_shown: Any) -> bool:
        client.listed = listing(KEPT, SECOND, kind="team") if later == "given the vault key" else listing(SECOND)
        client.listed["escrow"][0].update(granted_version=7)
        return True

    removed = await recovery_key_admin.remove_key(
        client, VAULT_ID, "33333333", confirm=confirm, reset_waits=no_reset)

    assert removed["id"] == "33333333" and client.sent == [("DELETE", KEPT)]


@pytest.mark.parametrize("second_answer", [True, False], ids=["yes", "no"])
@pytest.mark.parametrize("gone", ["not_listed", "removed"])
@pytest.mark.asyncio
async def test_it_is_asked_again_when_the_other_recovery_key_goes_meanwhile(
    vaults: Any, gone: str, second_answer: bool,
) -> None:
    first, later = listing(KEPT, kind="team"), listing(KEPT, kind="team")
    first["escrow"] += vault(SECOND)["escrow"]
    if gone == "removed":
        later["escrow"] += [{**row, "revoked_at": "2026-12-30T10:00:00+00:00"} for row in vault(SECOND)["escrow"]]
    client = Client(vaults._state, first)
    asked: list = []

    def confirm(_label: str, _short: str, others: bool, _asked_before: bool) -> bool:
        asked.append(others)
        client.listed = later
        return True if others else second_answer

    removed = await recovery_key_admin.remove_key(
        client, VAULT_ID, "33333333", confirm=confirm, reset_waits=no_reset)

    assert asked == [True, False]
    assert (removed is not None) is second_answer and bool(client.sent) is second_answer


@pytest.mark.asyncio
async def test_one_answer_is_enough_while_another_recovery_key_stays(vaults: Any) -> None:
    listed = listing(KEPT, kind="team")
    listed["escrow"] += vault(SECOND)["escrow"]
    client = Client(vaults._state, listed)
    asked: list = []

    assert await recovery_key_admin.remove_key(
        client, VAULT_ID, "33333333", confirm=lambda *shown: asked.append(shown[2]) or True, reset_waits=no_reset)
    assert asked == [True]


@pytest.mark.parametrize("status, waits", [
    ({"pending_reset": None}, False), ({"pending_reset": {"requested_at": "x"}}, True), ({}, None), ("no", None),
], ids=["none", "waits", "not_said", "unreadable"])
@pytest.mark.asyncio
async def test_a_waiting_reset_is_read_from_the_identity_status(status: Any, waits: bool | None) -> None:
    async def read() -> Any:
        return status

    service = SimpleNamespace(identity=SimpleNamespace(status=read))
    if waits is None:
        with pytest.raises(VaultStateError):
            await VaultCommandService._a_reset_waits(service)
        return
    assert await VaultCommandService._a_reset_waits(service) is waits


@pytest.mark.asyncio
async def test_the_list_says_the_state_of_each_key(vaults: Any) -> None:
    third = "55555555-5555-4555-8555-555555555555"
    note_listed(vaults._state, listing(third), vault_format=1)
    note_listed(vaults._state, listing(), vault_format=1)
    listed = listing(GONE, KEPT, third)
    listed["escrow"][1]["granted_version"] = 0

    answer = await recovery_key_admin.list_keys(Client(vaults._state, listed), VAULT_ID)

    assert [(key["id"], key["state"], key["opens_current_vault_key"]) for key in answer["recovery_keys"]] == [
        ("22222222", "removed here, but still listed", None),
        ("33333333", "listed", False),
        ("55555555", "was no longer listed, and now is again", None),
    ]


@pytest.mark.parametrize("details, words", [
    ({"reason": "approval_required"}, "`servonaut vault grants process`, then change the vault key again"),
    ({"reason": "identity_keys_missing"}, "Ask them to update Servonaut"),
    ({"reason": "identity_compromised"}, "They have to reset it first"),
    ({"reason": "identity_unconfirmed"}, "Ask them to confirm it"),
    ({"reason": "identity_mismatch"}, "changed meanwhile. Try again."),
    ({"reason": "not_eligible"}, "may no longer receive the vault key"),
    ({"reason": ["unheard", "of"]}, "did not accept who receives the new key"),
    ({"missing_self": True}, "`servonaut vault status`"),
    ({"missing_escrow_ids": [GONE]}, "does not show as usable"),
], ids=["approval", "keys", "compromised", "unconfirmed", "mismatch", "eligible", "unknown", "self", "unlisted_key"])
def test_a_refused_key_change_says_what_to_do_next(details: dict, words: str) -> None:
    refused = APIError(code="grant_coverage", message="\x1b[2Jno", status=422, details=details)

    said = _coverage_refusal(vault(KEPT), refused)

    assert said.startswith("The vault key was not changed: ") and words in said and "\x1b" not in said


def test_a_key_listed_as_removed_is_not_answered_with_a_command_that_cannot_reach_it() -> None:
    refused = APIError(code="grant_coverage", message="no", status=422, details={"missing_escrow_ids": [KEPT]})

    said = _coverage_refusal(vault(KEPT, revoked_at="2026-01-01T00:00:00Z"), refused)

    assert "escrow remove" not in said and "contact support" in said


def test_a_new_key_is_not_touched_by_the_removal_of_another(vaults: Any) -> None:
    listed = vault(KEPT)

    assert still_listed(vaults, listed) is None and KEPT not in excluded_ids(vaults, VAULT_ID)
