"""The owner tag of a recovery key: sent, read back, and what it lets through without a question."""
from __future__ import annotations

import base64
import copy
from pathlib import Path
from typing import Any

import pytest

from e2e.harness.fake_cloud import vault_wire
from servonaut.services import format2_switch
from servonaut.services.api_client import APIError
from servonaut.services.vault import (
    chain, crypto, crypto_v2, owner_tags, recovery_read, recovery_setup, recovery_trust, recovery_use,
)
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import done_before, note_key_change
from servonaut.services.vault.formats import ONE, TWO
from servonaut.services.vault.recovery_key_v2 import typed_key
from servonaut.services.vault.rewrap_rule import Signers
from servonaut.services.vault.team_vault_client import (
    VaultIdentityApprovalNeeded, VaultKeyReportedError, VaultRecoveryUnknown,
    VaultRotationBlockedError, VaultUserError,
)

from test_formats import ALICE, BOB
from test_newer_grants import CAROL, SCOPE, VAULT
from test_newer_rotation import b64
from test_recovery_key_v2 import VAULT_ID, chain_of, make
from test_recovery_giver import EARLIER, granted_by, listed, lost, pinned_earlier, recovery_record
from test_recovery_read import changed_by, giver_questions, stored
from test_recovery_read import lost as lost_without_items
from test_recovery_setup import Maker
from test_recovery_typed_key import list_other_keys, serve
from test_recovery_use import Loser, says_yes
from test_sealed_as_asked import grant_run, swap_on

pytestmark = pytest.mark.skipif(not format2_switch.FORMAT2_READY, reason="needs the newer format")

#: A second identity id over the keys of the earlier one.
TWIN = chain.OwnIdentity(
    "88888888-8888-4888-8888-888888888888", ALICE.user_id, b"g" * 32, b"h" * 32)  # leak-guard:allow

_INCOMPLETE = "The service showed an incomplete record of this recovery key"
_WRONG = "The service showed a wrong record of this recovery key"
_RECOGNISED = "An earlier vault identity of yours was recognised by this recovery key"
_NOT_KEPT = "The service didn't store the proof that links your vault identity to this recovery key"
_TAKEN_BACK = "didn't store the proof of which identity made it"


def expected_tag(paper: str, escrow_id: str, who: chain.OwnIdentity, scope: str = SCOPE) -> str:
    """The tag as the fake service's own reading of the encoding computes it."""
    keys = who.with_keys.keys_fingerprint
    tag = vault_wire.recovery_owner_tag(
        typed_key(paper, vault_format=2), VAULT, scope, escrow_id, who.user_id, who.identity_id,
        who.fingerprint, keys)
    return b64(tag)


def record(owner: Loser) -> dict[str, Any]:
    return next(row for row in owner.keys() if row["escrow_id"] == owner.key)


def tag_of(owner: Loser, who: chain.OwnIdentity, *, listed_as: chain.OwnIdentity | None = None) -> dict[str, str]:
    return {"identity_id": (listed_as or who).identity_id, "owner_tag": expected_tag(owner.paper, owner.key, who)}


def add_tags(owner: Loser, *entries: dict[str, str]) -> None:
    record(owner).setdefault("owner_tags", []).extend(entries)


def wrong_tag(who: chain.OwnIdentity) -> dict[str, str]:
    return {"identity_id": who.identity_id, "owner_tag": b64(bytes(32))}


def registered_by(owner: Loser, who: chain.OwnIdentity) -> None:
    """The typed key's record, as *who* registered it; no tag."""
    facts = recovery_record(owner)
    message = crypto_v2.escrow_message(
        VAULT, owner.key, facts.label, facts.public_key, facts.proof_public_key, who.identity_id)
    record(owner).update(owner_identity_id=who.identity_id, signature=who.sign(message), owner_tags=[])


def earlier_listed(owner: Loser, who: chain.OwnIdentity = EARLIER, **changes: Any) -> None:
    listed(owner, who, **{"trust_status": "retired", **changes})


def question_text(asked: list[Any]) -> str:
    (question,) = giver_questions(asked)
    return "\n".join(question.lines)


async def recovered(owner: Loser) -> tuple[dict[str, Any], list[Any]]:
    asked: list[Any] = []
    done = await owner.recover(ask=says_yes(asked))
    assert done["vault_key_changed"] is True, done
    return done, asked


def notes(done: dict[str, Any]) -> str:
    return "\n".join(done.get("notes", ()))


# --- registering and recovering ----------------------------------------------


@pytest.mark.asyncio
async def test_a_new_recovery_key_is_registered_with_the_tag_of_the_identity_that_made_it(tmp_path: Path) -> None:
    maker = Maker(tmp_path)

    result = await maker.make()

    (body,) = [sent for method, path, sent in maker.service.sent if path.endswith("/escrow")]
    assert body["owner_tag"] == expected_tag(maker.shown[0], result["escrow_id"], ALICE)
    assert result["can_open_vault"] is True


def test_a_personal_vaults_key_is_tagged_under_its_user_scope() -> None:
    scope = f"user:{BOB.user_id}"
    born = TWO.new_version(vault_id=VAULT_ID, scope=scope, creator=BOB)
    personal = chain_of([born.record], vault_id=VAULT_ID, scope=scope, creator=BOB)

    signers = Signers(
        me=BOB.with_keys, compromised_fingerprints=frozenset(), compromised_signing_keys=frozenset())

    made = make(personal, vault_key=born.vault_key, signers=signers)

    tag = vault_wire.recovery_owner_tag(
        typed_key(made.printed, vault_format=2), VAULT_ID, scope, made.facts.escrow_id, BOB.user_id,
        BOB.identity_id, BOB.fingerprint, BOB.with_keys.keys_fingerprint)
    assert made.registration["owner_tag"] == b64(tag)


def test_a_format_1_key_gets_no_tag() -> None:
    assert "owner_tag" not in ONE.new_recovery_key(vault_id=VAULT, label="safe", owner=ALICE).body


def _spoil(maker: Maker, change: Any) -> None:
    """The service lists what it registered with *change* made to it."""
    original = maker.service.request_signed

    async def spoilt(method: str, path: str, **kwargs: Any) -> dict:
        answer = await original(method, path, **kwargs)
        if method == "POST" and path.endswith("/escrow"):
            change(maker.keys()[-1])
        return answer

    maker.service.request_signed = spoilt


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    lambda row: row.pop("owner_tags"),
    lambda row: row.update(owner_tags=[]),
    lambda row: row.update(owner_tags=[wrong_tag(ALICE)]),
    lambda row: row.update(owner_tags=row["owner_tags"] * 2),
    lambda row: row.update(owner_tags=row["owner_tags"] + [wrong_tag(BOB)] * owner_tags.MAX_LISTED),
], ids=["no list", "no entry", "another tag", "two entries", "a list too long"])
async def test_a_registration_the_service_kept_without_its_tag_is_taken_back(tmp_path: Path, change: Any) -> None:
    maker = Maker(tmp_path)
    _spoil(maker, change)

    with pytest.raises(VaultUserError, match=_TAKEN_BACK) as error:
        await maker.make()

    assert "may still be listed" not in str(error.value)
    sent = maker.service.requests()
    escrow_id = sent[-1][1].rsplit("/", 1)[-1]
    assert sent == [("POST", "/escrow"), ("DELETE", f"/escrow/{escrow_id}")]
    assert maker.noted() == [] and escrow_id in maker.state.thrown_away_recovery_keys(VAULT)
    assert maker.state.removal_rotation_owed(VAULT, ALICE.user_id) is None  # it never had the vault key


@pytest.mark.asyncio
async def test_a_key_that_cannot_be_taken_back_is_named_and_never_given_the_vault_key(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    _spoil(maker, lambda row: row.pop("owner_tags"))
    original = maker.service.request_signed

    async def no_removal(method: str, path: str, **kwargs: Any) -> dict:
        if method == "DELETE":
            raise ConnectionError("gone")
        return await original(method, path, **kwargs)

    maker.service.request_signed = no_removal

    with pytest.raises(VaultUserError, match="It may still be listed: remove it with"):
        await maker.make()
    await recovery_setup.finish_noted(maker.client, VAULT)

    assert [row["granted_version"] for row in maker.keys()] == [None]
    assert maker.keys()[0]["escrow_id"] in maker.state.removed_recovery_keys(VAULT)


@pytest.mark.asyncio
async def test_recover_carries_the_tag_of_the_identity_that_recovers(tmp_path: Path) -> None:
    owner = await lost(tmp_path)

    done, _asked = await recovered(owner)

    (body,) = [sent for method, path, sent in owner.service.sent if path.endswith("/recover")]
    assert body["owner_tag"] == expected_tag(owner.paper, owner.key, ALICE)
    assert _NOT_KEPT not in notes(done)


@pytest.mark.asyncio
async def test_a_tag_the_service_did_not_keep_does_not_stop_the_key_change(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    original = owner.service.request_signed

    async def forgetful(method: str, path: str, **kwargs: Any) -> dict:
        answer = await original(method, path, **kwargs)
        if path.endswith("/recover"):
            record(owner)["owner_tags"] = []
        return answer

    owner.service.request_signed = forgetful

    done, _asked = await recovered(owner)

    assert _NOT_KEPT in notes(done)


@pytest.mark.asyncio
async def test_a_key_that_already_has_the_vault_key_is_not_taken_back_as_unused(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    original = maker.service.request_signed

    async def forgetful(method: str, path: str, **kwargs: Any) -> dict:
        answer = await original(method, path, **kwargs)
        if method == "POST" and path.endswith("/grants"):
            maker.keys()[-1]["owner_tags"] = []
        return answer

    maker.service.request_signed = forgetful

    result = await maker.make()

    assert result["can_open_vault"] is True
    assert not any(method == "DELETE" for method, _path in maker.service.requests())


# --- a key kept from a run that could not finish it ----------------------------


async def kept_unread(maker: Maker) -> str:
    """Registered, and then the vault could not be read, so nothing was sealed."""
    original = maker.service.request_signed
    registered: list[bool] = []

    async def unreadable(method: str, path: str, **kwargs: Any) -> dict:
        if registered and method == "GET":
            raise APIError(status=500, code="server_error", message="oops")
        answer = await original(method, path, **kwargs)
        if method == "POST" and path.endswith("/escrow"):
            registered.append(True)
        return answer

    maker.service.request_signed = unreadable
    result = await maker.make()
    maker.service.request_signed = original
    assert result["can_open_vault"] is False and maker.noted() == [result["escrow_id"]]
    return result["escrow_id"]


def granted_keys(maker: Maker) -> list[str]:
    return [grant["escrow_id"] for method, path, body in maker.service.sent
            if method == "POST" and path.endswith("/grants") for grant in body.get("escrow_grants", [])]


def change_note(maker: Maker, kept: str, change: Any) -> None:
    maker.state.update(lambda state: change(state["registered_recovery_keys"][VAULT][kept]))


@pytest.mark.asyncio
async def test_the_tag_is_noted_beside_the_kept_key(tmp_path: Path) -> None:
    maker = Maker(tmp_path)

    kept = await kept_unread(maker)

    tag = maker.state.registered_owner_tags(VAULT)[kept]
    assert b64(tag) == expected_tag(maker.shown[0], kept, ALICE)


@pytest.mark.asyncio
async def test_a_later_run_gives_a_kept_key_the_vault_key_when_it_lists_the_noted_tag(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    assert said["recovery_keys_granted"] == 1 and granted_keys(maker) == [kept] and maker.noted() == []


_SPOILT = {
    "no tag": lambda row: row.update(owner_tags=[]),
    "another tag": lambda row: row.update(owner_tags=[wrong_tag(ALICE)]),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("spoilt", list(_SPOILT))
async def test_a_later_run_takes_back_a_kept_key_listed_without_its_tag(tmp_path: Path, spoilt: str) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    _SPOILT[spoilt](maker.keys()[0])

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    (note,) = said["recovery_key_notes"]
    assert f'The recovery key "safe" ({kept[:8]}) was not kept' in note and _TAKEN_BACK in note
    assert said["recovery_keys_failed"] == 1 and "recovery_keys_granted" not in said
    assert granted_keys(maker) == [] and maker.service.requests()[-1] == ("DELETE", f"/escrow/{kept}")
    assert maker.noted() == [] and kept in maker.state.thrown_away_recovery_keys(VAULT)


@pytest.mark.asyncio
@pytest.mark.parametrize("spoilt", list(_SPOILT))
async def test_the_next_setup_takes_it_back_and_still_makes_the_new_key(tmp_path: Path, spoilt: str) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    _SPOILT[spoilt](maker.keys()[0])

    result = await maker.make("spare")

    assert result["can_open_vault"] is True and granted_keys(maker) == [result["escrow_id"]]
    (note,) = [note for note in result["notes"] if _TAKEN_BACK in note]
    assert f'"safe" ({kept[:8]})' in note and ("DELETE", f"/escrow/{kept}") in maker.service.requests()


@pytest.mark.asyncio
async def test_the_next_setup_finishes_a_kept_key_that_lists_its_tag(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)

    result = await maker.make("spare")

    assert granted_keys(maker) == [kept, result["escrow_id"]]


@pytest.mark.asyncio
async def test_a_note_from_before_tags_were_noted_is_finished_as_before(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    change_note(maker, kept, lambda entry: entry.pop("owner_tag"))
    maker.keys()[0]["owner_tags"] = []

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    assert said["recovery_keys_granted"] == 1 and granted_keys(maker) == [kept]


@pytest.mark.asyncio
@pytest.mark.parametrize("damage", [None, "", "zz" * 32, "00" * 31, 7])
async def test_a_damaged_noted_tag_is_damaged_local_state(tmp_path: Path, damage: Any) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    change_note(maker, kept, lambda entry: entry.update(owner_tag=damage))

    with pytest.raises(VaultRefused) as refused:
        await recovery_setup.finish_noted(maker.client, VAULT)

    assert refused.value.code == "local_state" and granted_keys(maker) == []


@pytest.mark.asyncio
async def test_a_kept_key_signed_by_another_identity_is_held_and_not_taken_back(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    row = maker.keys()[0]
    keys = base64.b64decode(row["kem_public_key"]), base64.b64decode(row["proof_public_key"])
    message = crypto_v2.escrow_message(VAULT, kept, row["label"], *keys, EARLIER.identity_id)
    earlier_listed(maker)
    row.update(owner_identity_id=EARLIER.identity_id, signature=EARLIER.sign(message), owner_tags=[])

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    assert not any(_TAKEN_BACK in note for note in said["recovery_key_notes"])
    assert said["recovery_keys_failed"] == 1 and granted_keys(maker) == []
    assert maker.noted() == [kept] and kept not in maker.state.thrown_away_recovery_keys(VAULT)


# --- a key change and a kept key -----------------------------------------------


def on_request(maker: Any, ending: str, hook: Any) -> None:
    """Run *hook* with the service's own answer to a POST whose path ends in *ending*."""
    original = maker.service.request_signed

    async def hooked(method: str, path: str, **kwargs: Any) -> dict:
        if method == "POST" and path.endswith(ending):
            return await hook(lambda: original(method, path, **kwargs), kwargs.get("json"))
        return await original(method, path, **kwargs)

    maker.service.request_signed = hooked


def in_new_version(maker: Maker) -> list[str]:
    return [grant["escrow_id"] for method, path, body in maker.service.sent
            if path.endswith("/rotate") for grant in body.get("escrow_grants", [])]


def owed_removal(maker: Maker) -> Any:
    return maker.state.removal_rotation_owed(VAULT, ALICE.user_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("spoilt", list(_SPOILT))
async def test_a_key_change_takes_back_a_kept_key_that_lacks_its_tag(tmp_path: Path, spoilt: str) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    _SPOILT[spoilt](maker.keys()[0])

    done = await maker.rotation.rotate(VAULT)

    assert in_new_version(maker) == [] and ("DELETE", f"/escrow/{kept}") in maker.service.requests()
    (said,) = [note for note in done["recovery_key_change_notes"] if _TAKEN_BACK in note]
    assert f'"safe" ({kept[:8]})' in said
    assert kept in maker.state.thrown_away_recovery_keys(VAULT) and maker.noted() == []


@pytest.mark.asyncio
async def test_a_key_change_gives_a_kept_key_that_lists_its_tag_the_new_key(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)

    await maker.rotation.rotate(VAULT)

    assert in_new_version(maker) == [kept] and maker.noted() == []


def after_read(maker: Maker, count: int, change: Any) -> None:
    """Run *change* once the vault was read *count* times."""
    read, seen = maker.client.get_vault, []

    async def counted(vault_id: str) -> Any:
        answer = copy.deepcopy(await read(vault_id))
        seen.append(vault_id)
        if len(seen) == count:
            change()
        return answer

    maker.client.get_vault = counted


@pytest.mark.asyncio
async def test_a_key_change_does_not_take_back_a_key_that_lists_its_tag_by_then(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    tags, before = maker.keys()[0]["owner_tags"], len(maker.service.requests())
    maker.keys()[0]["owner_tags"] = []
    after_read(maker, 1, lambda: maker.keys()[0].update(owner_tags=tags))

    done = await maker.rotation.rotate(VAULT)

    assert maker.service.requests()[before:] == [("POST", "/rotate")] and in_new_version(maker) == [kept]
    assert not any(_TAKEN_BACK in note for note in done.get("recovery_key_change_notes", []))
    assert kept not in maker.state.thrown_away_recovery_keys(VAULT)


@pytest.mark.asyncio
async def test_a_key_change_takes_nothing_back_when_the_access_ends_before(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    before = len(maker.service.requests())
    maker.keys()[0]["owner_tags"] = []
    after_read(maker, 1, lambda: maker.service.answer.update(my_grant=None))

    with pytest.raises(VaultUserError, match="can't open this vault any more"):
        await maker.rotation.rotate(VAULT)

    assert maker.service.requests()[before:] == [] and [row["escrow_id"] for row in maker.keys()] == [kept]


@pytest.mark.asyncio
async def test_a_key_change_stops_while_such_a_key_cannot_be_removed(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    maker.keys()[0]["owner_tags"] = []
    original = maker.service.request_signed

    async def no_removal(method: str, path: str, **kwargs: Any) -> dict:
        if method == "DELETE":
            raise APIError(status=500, code="server_error", message="oops")
        return await original(method, path, **kwargs)

    maker.service.request_signed = no_removal

    with pytest.raises(VaultUserError, match="did not confirm the removal"):
        await maker.rotation.rotate(VAULT)

    assert in_new_version(maker) == [] and kept in owed_removal(maker).escrow_ids


@pytest.mark.asyncio
@pytest.mark.parametrize("ending", ["/grants", "/rotate"])
async def test_a_kept_key_is_marked_before_the_vault_key_is_sent_to_it(tmp_path: Path, ending: str) -> None:
    maker = Maker(tmp_path)
    if ending == "/rotate":
        await kept_unread(maker)
    marked: list[frozenset[str]] = []

    async def look(send: Any, body: Any) -> dict:
        marked.append(maker.state.sent_kept_keys(VAULT))
        raise APIError(status=500, code="server_error", message="oops")

    on_request(maker, ending, look)

    if ending == "/grants":
        await maker.make()
    else:
        with pytest.raises(VaultUserError, match="answer to the change of the vault key was lost"):
            await maker.rotation.rotate(VAULT)

    assert marked == [frozenset(maker.noted())] and marked[0]


@pytest.mark.asyncio
async def test_a_key_the_vault_key_was_sent_to_is_never_removed_as_unused(tmp_path: Path) -> None:
    maker = Maker(tmp_path)

    async def shown_as_never_granted(send: Any, body: Any) -> dict:
        answer = await send()
        maker.keys()[-1].update(owner_tags=[], granted_version=None, grant_proof=None)
        return answer

    on_request(maker, "/grants", shown_as_never_granted)

    with pytest.raises(VaultUserError, match=_TAKEN_BACK) as error:
        await maker.make()

    assert f"has to be changed: `servonaut vault rotate --vault {VAULT}`" in str(error.value)
    assert owed_removal(maker) is not None


async def sent_and_lost(maker: Maker) -> str:
    """The grant went out and the service shows neither it nor a tag."""
    async def lost_on_the_way(send: Any, body: Any) -> dict:
        raise APIError(status=500, code="server_error", message="oops")

    original = maker.service.request_signed
    on_request(maker, "/grants", lost_on_the_way)
    kept = (await maker.make())["escrow_id"]
    maker.service.request_signed = original
    maker.keys()[0]["owner_tags"] = []
    return kept


@pytest.mark.asyncio
async def test_a_later_run_says_that_a_key_which_was_sent_the_vault_key_owes_a_change(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await sent_and_lost(maker)

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    (note,) = said["recovery_key_notes"]
    assert f'"safe" ({kept[:8]})' in note and "has to be changed" in note
    assert kept in owed_removal(maker).escrow_ids


@pytest.mark.asyncio
async def test_the_next_setup_changes_the_vault_key_after_removing_such_a_key(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await sent_and_lost(maker)

    result = await maker.make("spare")

    (note,) = [note for note in result["notes"] if _TAKEN_BACK in note]
    assert note.endswith("so the vault key was changed.") and maker.changed == 1
    assert kept not in in_new_version(maker) and result["can_open_vault"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("then", ["no access", "its tag", "another key"])
async def test_a_key_that_was_sent_the_vault_key_is_looked_at_again_before_it_is_removed(
    tmp_path: Path, then: str,
) -> None:
    maker = Maker(tmp_path)
    kept = await sent_and_lost(maker)
    if then == "no access":
        maker.service.answer["my_grant"] = None
    elif then == "another key":
        maker.list_another_under(kept)
    else:
        tag = base64.b64encode(maker.state.registered_owner_tags(VAULT)[kept]).decode()
        maker.keys()[0]["owner_tags"] = [{"identity_id": ALICE.identity_id, "owner_tag": tag}]
    before = len(maker.service.requests())

    taken = await recovery_setup._take_back(maker.client, VAULT, kept, "Not kept.")

    assert maker.service.requests()[before:] == [] and [row["escrow_id"] for row in maker.keys()] == [kept]
    if then == "no access":
        said, sent = taken
        assert sent and "It may still be listed: remove it with" in said
        assert kept in maker.state.thrown_away_recovery_keys(VAULT)
    else:
        assert taken is None and kept not in maker.state.thrown_away_recovery_keys(VAULT)


@pytest.mark.asyncio
@pytest.mark.parametrize("sent", [False, True], ids=["never sent the vault key", "sent the vault key"])
@pytest.mark.parametrize("trouble", ["no answer", "not verified", "two under one id"])
async def test_no_key_is_taken_back_while_the_vault_cannot_be_checked(
    tmp_path: Path, trouble: str, sent: bool,
) -> None:
    maker = Maker(tmp_path)
    kept = await (sent_and_lost if sent else kept_unread)(maker)
    maker.keys()[0]["owner_tags"] = []
    before, answer = len(maker.service.requests()), copy.deepcopy(maker.service.answer)
    if trouble == "no answer":
        maker.service.fail[("GET", "")] = (APIError(status=500, code="server_error", message="oops"), False)
    elif trouble == "not verified":
        maker.service.answer["versions"][-1]["signature"] = b64(b"x" * 64)
    else:
        maker.keys().append({**maker.keys()[0], "label": "another"})

    said, had_vault_key = await recovery_setup._take_back(maker.client, VAULT, kept, "Not kept.")

    maker.service.answer = answer
    assert maker.service.requests()[before:] == [] and [row["escrow_id"] for row in maker.keys()] == [kept]
    assert had_vault_key is sent and "It may still be listed: remove it with" in said
    # It never gets the vault key, and the next change of the vault key removes it first.
    assert kept in maker.state.removed_recovery_keys(VAULT)
    assert (owed_removal(maker) is not None) is sent
    if sent:  # nothing is written with a vault key that the key may have
        with pytest.raises(VaultRefused, match="rotate the vault key before anything else is written"):
            await maker.here.save()
    await maker.rotation.rotate(VAULT, ask=maker.answering())
    assert maker.service.requests()[before:] == [("DELETE", f"/escrow/{kept}"), ("POST", "/rotate")]
    assert in_new_version(maker) == [] and maker.keys() == []


@pytest.mark.parametrize("sent", [False, True], ids=["never sent the vault key", "sent the vault key"])
@pytest.mark.asyncio
async def test_another_key_left_under_the_id_of_one_to_remove_is_asked_about(tmp_path: Path, sent: bool) -> None:
    maker = Maker(tmp_path)
    kept = await (sent_and_lost if sent else kept_unread)(maker)
    maker.keys()[0]["owner_tags"] = []
    made = maker.keys()[0]
    maker.list_another_under(kept)
    another = maker.keys()[0]
    maker.service.answer["escrow"] = [made, another]
    await recovery_setup._take_back(maker.client, VAULT, kept, "Not kept.")
    maker.service.answer["escrow"] = [another]
    before = len(maker.service.requests())

    with pytest.raises(VaultRotationBlockedError, match="Nothing was decided about it"):
        await maker.rotation.rotate(VAULT, ask=maker.answering(True))

    assert maker.service.requests()[before:] == [] and maker.keys() == [another]
    await maker.rotation.rotate(VAULT, ask=maker.answering(False))
    assert maker.service.requests()[before:] == [("DELETE", f"/escrow/{kept}"), ("POST", "/rotate")]
    assert in_new_version(maker) == []


@pytest.mark.asyncio
async def test_a_setup_whose_key_change_then_fails_still_says_to_throw_the_paper_away(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await sent_and_lost(maker)

    async def failing() -> None:
        raise RuntimeError("no key change today")

    with pytest.raises(VaultUserError) as error:
        await maker.make("spare", key_change=failing)

    assert f'"safe" ({kept[:8]})' in str(error.value) and "has to be changed" in str(error.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("stopped", [VaultUserError("The answer was lost."), KeyboardInterrupt()],
                         ids=["answer lost", "ctrl-c"])
async def test_a_setup_does_not_guess_what_became_of_a_key_change_that_was_sent(tmp_path: Path, stopped) -> None:
    maker = Maker(tmp_path)
    kept = await sent_and_lost(maker)

    async def sent() -> None:
        note_key_change(stopped, KeyChange.SENT)
        raise stopped

    with pytest.raises(type(stopped)) as caught:
        await maker.make("spare", key_change=sent)

    said = " ".join([*done_before(caught.value), str(caught.value)])
    assert f'"safe" ({kept[:8]})' in said and "If it was not changed just now, run `servonaut vault rotate" in said


@pytest.mark.asyncio
async def test_a_setup_stopped_in_its_key_change_still_says_to_throw_the_paper_away(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await sent_and_lost(maker)

    async def stopped() -> None:
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt) as caught:
        await maker.make("spare", key_change=stopped)

    (note,) = done_before(caught.value)
    assert f'"safe" ({kept[:8]})' in note and "Throw the paper" in note and "has to be changed" in note


# --- a run nobody is shown -----------------------------------------------------


async def run_grants(maker: Maker, **asked: Any) -> list[dict[str, Any]]:
    return await VaultCommandService.process_grants(grant_run(maker, None), **asked)


def said_of_keys(results: list[dict[str, Any]]) -> str:
    return "\n".join(note for run in results for note in run.get("recovery_key_notes", ()))


@pytest.mark.asyncio
async def test_the_apps_own_run_takes_nothing_back_and_the_next_one_says_it_once(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    maker.keys()[0]["owner_tags"] = []
    before = maker.state.load()["registered_recovery_keys"]

    unattended = await run_grants(maker, vault_id=VAULT, interactive=False)

    assert _TAKEN_BACK not in said_of_keys(unattended) and granted_keys(maker) == []
    assert not any(method == "DELETE" for method, _path in maker.service.requests())
    assert maker.noted() == [kept] and maker.state.load()["registered_recovery_keys"] == before
    (reminder,) = [line for line in await maker.reminders() if kept[:8] in line]
    assert "is not shown to open it yet" in reminder

    attended = await run_grants(maker, vault_id=VAULT, interactive=True)
    again = await run_grants(maker, vault_id=VAULT, interactive=True)

    assert said_of_keys(attended).count(_TAKEN_BACK) == 1 and _TAKEN_BACK not in said_of_keys(again)
    assert ("DELETE", f"/escrow/{kept}") in maker.service.requests()


@pytest.mark.asyncio
async def test_process_grants_on_the_screen_counts_as_started_by_a_person(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await kept_unread(maker)
    maker.keys()[0]["owner_tags"] = []

    done = await run_grants(maker, vault_id=VAULT, approval=lambda *_asked: False)

    assert _TAKEN_BACK in said_of_keys(done)


@pytest.mark.asyncio
async def test_a_key_change_of_the_apps_own_run_waits_for_a_person(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    maker.keys()[0]["owner_tags"] = []

    with pytest.raises(VaultRotationBlockedError, match="has to be removed first"):
        await maker.rotation.rotate(VAULT, unattended=True)

    assert in_new_version(maker) == [] and maker.noted() == [kept]
    assert not any(method == "DELETE" for method, _path in maker.service.requests())


@pytest.mark.asyncio
async def test_a_key_change_that_is_due_in_the_apps_own_run_waits_too(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    maker.keys()[0]["owner_tags"] = []
    maker.service.answer["rotation"] = {"required": True}

    (run,) = await run_grants(maker, vault_id=VAULT, interactive=False)

    assert "has to be removed first" in run["rotation_blocked"]
    assert in_new_version(maker) == [] and maker.noted() == [kept]
    assert not any(method == "DELETE" for method, _path in maker.service.requests())


def rotation_fails(maker: Maker) -> None:
    async def failing(send: Any, body: Any) -> dict:
        raise APIError(status=500, code="server_error", message="oops")

    on_request(maker, "/rotate", failing)


@pytest.mark.asyncio
async def test_a_change_that_fails_after_a_key_was_taken_back_says_why_it_was(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    maker.keys()[0]["owner_tags"] = []
    rotation_fails(maker)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await maker.rotation.rotate(VAULT)

    assert str(stopped.value).count(_TAKEN_BACK) == 1 and f'"safe" ({kept[:8]})' in str(stopped.value)


@pytest.mark.asyncio
async def test_a_removal_that_is_not_confirmed_says_why_the_key_was_to_go(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    await kept_unread(maker)
    maker.keys()[0]["owner_tags"] = []
    original = maker.service.request_signed

    async def no_removal(method: str, path: str, **kwargs: Any) -> dict:
        if method == "DELETE":
            raise APIError(status=500, code="server_error", message="oops")
        return await original(method, path, **kwargs)

    maker.service.request_signed = no_removal

    with pytest.raises(VaultUserError) as stopped:
        await maker.rotation.rotate(VAULT)

    assert _TAKEN_BACK in str(stopped.value) and "did not confirm the removal" in str(stopped.value)


@pytest.mark.asyncio
async def test_a_kept_key_that_has_the_vault_key_is_not_removed_by_a_key_change(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    original = maker.service.request_signed
    granted: list[bool] = []

    async def unread_after_the_grant(method: str, path: str, **kwargs: Any) -> dict:
        if method == "GET" and granted:
            raise APIError(status=500, code="server_error", message="oops")
        answer = await original(method, path, **kwargs)
        if method == "POST" and path.endswith("/grants"):
            granted.append(True)
        return answer

    maker.service.request_signed = unread_after_the_grant
    kept = (await maker.make())["escrow_id"]
    maker.service.request_signed = original
    maker.keys()[0]["owner_tags"] = []
    assert maker.noted() == [kept]

    await maker.rotation.rotate(VAULT)

    assert ("DELETE", f"/escrow/{kept}") not in maker.service.requests() and in_new_version(maker) == [kept]


@pytest.mark.asyncio
async def test_a_record_listed_with_other_keys_at_the_grant_is_not_taken_back(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    swap_on(maker, "POST /api/v1/vaults/" + VAULT + "/escrow")

    result = await maker.make()

    assert not any(method == "DELETE" for method, _path in maker.service.requests())
    assert _TAKEN_BACK not in str(result)


# --- what is still said when a run does not get to the end ---------------------


def answer_lost_once(owner: Loser) -> None:
    original = owner.service.request_signed
    lost_once: list[bool] = []

    async def unanswered(method: str, path: str, **kwargs: Any) -> dict:
        answer = await original(method, path, **kwargs)
        if path.endswith("/recover") and not lost_once:
            lost_once.append(True)
            raise ConnectionError("gone")
        return answer

    owner.service.request_signed = unanswered


async def silent_by_tag(tmp_path: Path, versions: bool) -> Loser:
    """An owner whose earlier identity gave the key, and made a version if *versions*."""
    if versions:
        owner = await lost_without_items(tmp_path, EARLIER)
        changed_by(owner, EARLIER)
    else:
        owner = await lost(tmp_path)
        earlier_listed(owner)
        granted_by(owner, EARLIER)
    add_tags(owner, tag_of(owner, EARLIER))
    return owner


@pytest.mark.asyncio
@pytest.mark.parametrize("versions", [False, True], ids=["gave it", "made a version"])
async def test_a_lost_answer_does_not_lose_what_was_recognised(tmp_path: Path, versions: bool) -> None:
    owner = await silent_by_tag(tmp_path, versions)
    answer_lost_once(owner)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))

    done, _asked = await recovered(owner)

    assert notes(done).count(_RECOGNISED) == 1
    assert stored(owner) is None or stored(owner).say == ()


@pytest.mark.asyncio
async def test_a_run_that_only_changes_the_key_says_what_was_recognised_once(tmp_path: Path) -> None:
    owner = await silent_by_tag(tmp_path, False)
    answer_lost_once(owner)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))

    done = await owner.rotation.rotate(VAULT, ask=says_yes([]))

    assert [note for note in done["recovery_key_change_notes"] if _RECOGNISED in note]
    assert recovery_use.take_recognised(owner.client, VAULT) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [ConnectionError("gone"), APIError(status=500, code="server_error", message="oops")],
                         ids=["connection", "server error"])
async def test_a_second_try_takes_the_tags_again(tmp_path: Path, error: Exception) -> None:
    owner = await silent_by_tag(tmp_path, True)
    owner.service.fail[("POST", "recover")] = (error, False)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))

    done, asked = await recovered(owner)

    assert giver_questions(asked) == [] and _RECOGNISED in notes(done)


@pytest.mark.asyncio
async def test_a_note_that_was_never_a_yes_does_not_stand_for_one(tmp_path: Path) -> None:
    owner = await silent_by_tag(tmp_path, False)
    owner.service.fail[("POST", "recover")] = (APIError(status=403, code="mfa_required", message="no"), False)
    with pytest.raises(APIError):
        await owner.recover(ask=says_yes([]))
    assert stored(owner).by == "tag" and stored(owner).second_factor_only
    record(owner)["owner_tags"] = []

    _done, asked = await recovered(owner)

    assert len(giver_questions(asked)) == 1


@pytest.mark.asyncio
async def test_two_makers_no_tag_holds_for_stop_before_the_challenge(tmp_path: Path) -> None:
    owner = await lost_without_items(tmp_path, EARLIER, BOB)
    changed_by(owner, EARLIER)
    changed_by(owner, BOB)
    add_tags(owner, wrong_tag(EARLIER))

    with pytest.raises(VaultIdentityApprovalNeeded):
        await owner.recover(ask=says_yes([]))

    assert owner.asked_for() == []


@pytest.mark.asyncio
async def test_a_key_the_run_removes_gets_no_sentence_about_its_tag(tmp_path: Path) -> None:
    owner = await lost(tmp_path)

    def other_keys_and_no_tag() -> None:
        list_other_keys(owner)
        record(owner)["owner_tags"] = []

    serve(owner, after_recover=other_keys_and_no_tag)

    done, _asked = await recovered(owner)

    assert done["recovery_keys_removed"] == [owner.key] and _NOT_KEPT not in notes(done)


@pytest.mark.asyncio
async def test_a_key_that_is_not_listed_afterwards_gets_no_sentence_about_its_tag(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    serve(owner, after_recover=lambda: owner.keys().remove(record(owner)))

    done, _asked = await recovered(owner)

    assert _NOT_KEPT not in notes(done)


@pytest.mark.asyncio
@pytest.mark.parametrize("unattended", [True, False], ids=["the apps own change", "a change somebody started"])
async def test_the_apps_own_key_change_does_not_use_up_what_was_recognised(
    tmp_path: Path, unattended: bool,
) -> None:
    owner = await silent_by_tag(tmp_path, False)
    answer_lost_once(owner)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))

    done = await owner.rotation.rotate(VAULT, unattended=unattended)

    said = [note for note in done.get("recovery_key_change_notes", ()) if _RECOGNISED in note]
    later = recovery_use.take_recognised(owner.client, VAULT)
    assert (said, len(later)) == ([], 1) if unattended else (len(said), later) == (1, [])


@pytest.mark.asyncio
async def test_the_next_grant_run_somebody_started_says_it(tmp_path: Path) -> None:
    owner = await silent_by_tag(tmp_path, False)
    answer_lost_once(owner)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))
    await owner.rotation.rotate(VAULT, unattended=True)

    unattended = await run_grants(owner, vault_id=VAULT, interactive=False)
    attended = await run_grants(owner, vault_id=VAULT, interactive=True)
    again = await run_grants(owner, vault_id=VAULT, interactive=True)

    said = [sum(_RECOGNISED in note for run in done for note in run.get("recovery_key_change_notes", ()))
            for done in (unattended, attended, again)]
    assert said == [0, 1, 0]


@pytest.mark.asyncio
async def test_what_an_earlier_try_recognised_is_said_although_the_tag_is_gone_by_then(tmp_path: Path) -> None:
    owner = await silent_by_tag(tmp_path, False)
    owner.service.fail[("POST", "recover")] = (ConnectionError("gone"), False)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))
    record(owner)["owner_tags"] = []

    done, asked = await recovered(owner)

    assert len(giver_questions(asked)) == 1 and notes(done).count(_RECOGNISED) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("named", [5, {"a": 1}, "text"], ids=["a number", "a table", "a text"])
async def test_usable_keys_that_are_no_list_name_no_key(tmp_path: Path, named: Any) -> None:
    owner = await lost(tmp_path)
    owner.service.answer["access_recovery"] = {
        **(owner.service.answer.get("access_recovery") or {}), "escrow_ids": named}

    with pytest.raises(VaultUserError) as refused:
        await owner.recover(ask=says_yes([]))

    assert "object" not in str(refused.value) and owner.asked_for() == []


@pytest.mark.asyncio
async def test_a_note_dropped_while_it_is_taken_is_not_written_back(tmp_path: Path) -> None:
    owner = await silent_by_tag(tmp_path, False)
    answer_lost_once(owner)
    with pytest.raises(VaultRecoveryUnknown):
        await owner.recover(ask=says_yes([]))
    original = owner.state.update

    def dropped_first(change: Any) -> Any:
        owner.state.update = original
        owner.state.drop_recovery_accepted(VAULT, ALICE.user_id)
        return original(change)

    owner.state.update = dropped_first

    assert recovery_use.take_recognised(owner.client, VAULT) == []
    assert stored(owner) is None


# --- reading the list ----------------------------------------------------------


@pytest.mark.parametrize(("entries", "expected"), [
    (None, "missing"),
    ("not a list", "missing"),
    ([], "missing"),
    (["junk", {"identity_id": 3}], "missing"),
    ([{"identity_id": ALICE.identity_id, "owner_tag": "not base64"}], "wrong"),
    ([{"identity_id": ALICE.identity_id}], "wrong"),
    ([wrong_tag(ALICE)], "wrong"),
    ([wrong_tag(BOB)], "missing"),
    ([None] * owner_tags.MAX_LISTED + [wrong_tag(ALICE)], "missing"),
    ([None] * (owner_tags.MAX_LISTED - 1) + [wrong_tag(ALICE)], "wrong"),
], ids=["no field", "not a list", "empty", "unreadable entries", "unreadable tag", "no tag", "another tag",
        "of somebody else", "too long", "just short enough"])
def test_what_a_listed_tag_counts_as(entries: Any, expected: str) -> None:
    row = {} if entries is None else {"owner_tags": entries}
    escrow_id = "22222222-2222-4222-8222-222222222222"

    state = owner_tags.tag_state(
        row, bytes(32), vault_id=VAULT, scope=SCOPE, escrow_id=escrow_id, user_id=ALICE.user_id,
        identity_id=ALICE.identity_id, fingerprint=ALICE.fingerprint,
        keys_fingerprint=ALICE.with_keys.keys_fingerprint)

    assert state == expected


def test_two_entries_for_one_identity_are_wrong_even_if_both_are_right() -> None:
    escrow_id = "22222222-2222-4222-8222-222222222222"
    tag = owner_tags.own_tag(bytes(32), vault_id=VAULT, scope=SCOPE, escrow_id=escrow_id, me=ALICE)
    entry = {"identity_id": ALICE.identity_id, "owner_tag": b64(tag)}

    assert owner_tags.listed_tags({"owner_tags": [entry]}) == {ALICE.identity_id: tag}
    assert owner_tags.listed_tags({"owner_tags": [entry, entry]}) == {ALICE.identity_id: None}


# --- the giver -----------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("approved", [False, True], ids=["never seen", "approved here"])
async def test_a_tagged_earlier_identity_gives_without_a_question(tmp_path: Path, approved: bool) -> None:
    owner = await lost(tmp_path)
    if approved:
        pinned_earlier(owner, EARLIER)
    else:
        earlier_listed(owner)
    granted_by(owner, EARLIER)
    add_tags(owner, tag_of(owner, EARLIER))

    done, asked = await recovered(owner)

    assert giver_questions(asked) == []
    number = crypto_v2.safety_number(EARLIER.fingerprint, EARLIER.with_keys.keys_fingerprint)
    assert (f"{_RECOGNISED} ({number})." in notes(done)) is not approved


@pytest.mark.asyncio
async def test_a_tagged_identity_that_was_reported_is_still_asked_about(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    earlier_listed(owner, trust_status="compromised")
    granted_by(owner, EARLIER)
    add_tags(owner, tag_of(owner, EARLIER))

    done, asked = await recovered(owner)

    said = question_text(asked)
    assert "was reported as lost or stolen" in said
    assert "This recovery key confirms that the identity was yours." in said
    assert _RECOGNISED not in notes(done)


@pytest.mark.asyncio
@pytest.mark.parametrize(("registered", "tagged", "sentence"), [
    (True, False, _INCOMPLETE),
    (True, True, _WRONG),
    (False, False, None),
    (False, True, _WRONG),
], ids=["registered it, no tag", "registered it, another tag", "a later one, no tag", "a later one, another tag"])
async def test_an_earlier_identity_without_a_good_tag_is_asked_about(
    tmp_path: Path, registered: bool, tagged: bool, sentence: str | None,
) -> None:
    owner = await lost(tmp_path)
    earlier_listed(owner)
    granted_by(owner, EARLIER)
    record(owner)["owner_tags"] = []
    if registered:
        registered_by(owner, EARLIER)
    if tagged:
        add_tags(owner, wrong_tag(EARLIER))

    done, asked = await recovered(owner)

    said = question_text(asked)
    assert [line for line in (_INCOMPLETE, _WRONG) if line in said] == ([sentence] if sentence else [])
    assert _RECOGNISED not in notes(done)


@pytest.mark.asyncio
@pytest.mark.parametrize(("listed_as", "sentence"), [(TWIN, _WRONG), (None, None)], ids=["moved", "not listed"])
async def test_a_tag_counts_for_the_identity_id_it_was_made_for(
    tmp_path: Path, listed_as: chain.OwnIdentity | None, sentence: str | None,
) -> None:
    owner = await lost(tmp_path)
    earlier_listed(owner)
    earlier_listed(owner, TWIN)
    granted_by(owner, TWIN)
    record(owner)["owner_tags"] = []
    add_tags(owner, tag_of(owner, EARLIER, listed_as=listed_as))

    _done, asked = await recovered(owner)

    said = question_text(asked)
    assert [line for line in (_INCOMPLETE, _WRONG) if line in said] == ([sentence] if sentence else [])


@pytest.mark.asyncio
async def test_other_keys_listed_under_a_tagged_identity_id_are_not_covered_by_it(tmp_path: Path) -> None:
    other = chain.OwnIdentity(EARLIER.identity_id, ALICE.user_id, b"i" * 32, b"j" * 32)
    owner = await lost(tmp_path)
    earlier_listed(owner, other)
    granted_by(owner, other)
    record(owner)["owner_tags"] = []
    add_tags(owner, tag_of(owner, EARLIER))

    done, asked = await recovered(owner)

    assert _WRONG in question_text(asked) and _RECOGNISED not in notes(done)


@pytest.mark.asyncio
@pytest.mark.parametrize("good", [True, False], ids=["a tag that holds", "another tag"])
async def test_a_tag_listed_for_somebody_else_counts_for_nothing(tmp_path: Path, good: bool) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB, "admin")
    granted_by(owner, BOB)
    add_tags(owner, tag_of(owner, BOB) if good else wrong_tag(BOB))

    done, asked = await recovered(owner)

    said = question_text(asked)
    assert _WRONG not in said and _INCOMPLETE not in said and _RECOGNISED not in notes(done)


# --- versions another identity of one's own made ------------------------------


@pytest.mark.asyncio
async def test_versions_made_by_a_tagged_identity_are_accepted_without_a_question(tmp_path: Path) -> None:
    owner = await lost_without_items(tmp_path, EARLIER)
    changed_by(owner, EARLIER)
    add_tags(owner, tag_of(owner, EARLIER))
    original = owner.service.request_signed

    async def no_change(method: str, path: str, **kwargs: Any) -> dict:
        if path.endswith("/rotate"):
            raise ConnectionError("gone")
        return await original(method, path, **kwargs)

    owner.service.request_signed = no_change
    asked: list[Any] = []

    done = await owner.recover(ask=says_yes(asked))

    assert giver_questions(asked) == [] and _RECOGNISED in notes(done)
    note = stored(owner)
    assert note.by == "tag" and [one.identity_id for one in note.records] == [EARLIER.identity_id]
    assert owner.state.accepted_records("77777777-7777-4777-8777-777777777777", ALICE.user_id) == ()  # leak-guard:allow


@pytest.mark.asyncio
async def test_a_tagged_maker_beside_the_giver_is_covered_once_the_key_is_typed(tmp_path: Path) -> None:
    owner = await lost_without_items(tmp_path, EARLIER, BOB)
    changed_by(owner, EARLIER)
    changed_by(owner, BOB)
    add_tags(owner, tag_of(owner, EARLIER))

    await recovery_use.notice(owner.client, VAULT)  # before the key is typed
    done, asked = await recovered(owner)

    (question,) = giver_questions(asked)
    assert question.giver.identity_id == BOB.identity_id
    assert _RECOGNISED in notes(done)


@pytest.mark.asyncio
@pytest.mark.parametrize("listing", ["none", "of a key that cannot open the vault", "of somebody else"])
async def test_without_a_tag_to_try_two_makers_stop_before_the_key_is_typed(tmp_path: Path, listing: str) -> None:
    second = CAROL if listing == "of somebody else" else EARLIER
    owner = await lost_without_items(tmp_path, second, BOB)
    changed_by(owner, second)
    changed_by(owner, BOB)
    if listing == "of somebody else":
        add_tags(owner, tag_of(owner, CAROL))
    elif listing != "none":
        other = owner.other_key()[1]
        next(row for row in owner.keys() if row["escrow_id"] == other)["owner_tags"] = [tag_of(owner, EARLIER)]

    with pytest.raises(VaultIdentityApprovalNeeded):
        await recovery_use.notice(owner.client, VAULT)

    assert owner.asked_for() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("reported", [False, True], ids=["another tag", "reported"])
async def test_a_maker_no_tag_covers_stops_after_the_key_is_typed(tmp_path: Path, reported: bool) -> None:
    owner = await lost_without_items(tmp_path, EARLIER, BOB)
    if reported:
        earlier_listed(owner, trust_status="compromised")
    changed_by(owner, EARLIER)
    changed_by(owner, BOB)
    add_tags(owner, tag_of(owner, EARLIER) if reported else wrong_tag(EARLIER))
    asked: list[Any] = []

    with pytest.raises((VaultIdentityApprovalNeeded, VaultKeyReportedError)):
        await owner.recover(ask=says_yes(asked))

    assert asked == [] and "recover" not in owner.asked_for() and stored(owner) is None


# --- the record of the typed key ----------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("tagged", [True, False], ids=["tagged", "not tagged"])
async def test_the_tag_vouches_for_the_signature_on_the_typed_keys_record(tmp_path: Path, tagged: bool) -> None:
    owner = await lost(tmp_path)
    earlier_listed(owner)
    registered_by(owner, EARLIER)
    if tagged:
        add_tags(owner, tag_of(owner, EARLIER))

    done, _asked = await recovered(owner)

    assert ("registered by an identity this computer does not know" in notes(done)) is not tagged


@pytest.mark.asyncio
async def test_the_tag_vouches_for_no_other_record_of_that_identity(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    earlier_listed(owner)
    registered_by(owner, EARLIER)
    add_tags(owner, tag_of(owner, EARLIER))
    _paper, other = owner.other_key()
    row = next(row for row in owner.keys() if row["escrow_id"] == other)
    kem, proof = base64.b64decode(row["kem_public_key"]), base64.b64decode(row["proof_public_key"])
    message = crypto_v2.escrow_message(VAULT, other, row["label"], kem, proof, EARLIER.identity_id)
    row.update(owner_identity_id=EARLIER.identity_id, signature=EARLIER.sign(message))
    asked: list[Any] = []

    await owner.recover(ask=says_yes(asked, False))

    assert [question.recovery.escrow_id for question in asked if question.type_to_keep] == [other]


@pytest.mark.asyncio
async def test_a_reported_identity_vouches_for_no_record(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    earlier_listed(owner)
    registered_by(owner, EARLIER)
    add_tags(owner, tag_of(owner, EARLIER))
    secret = typed_key(owner.paper, vault_format=2)

    async def owners() -> list[str]:
        read = await recovery_read.read(owner.client, VAULT)
        return [one.identity_id for one in recovery_trust.tagged_owners(owner.client, read, secret)]

    assert await owners() == [EARLIER.identity_id]
    earlier_listed(owner, trust_status="compromised")
    assert await owners() == []


@pytest.mark.asyncio
async def test_a_tag_vouches_for_no_record_of_another_account(tmp_path: Path) -> None:
    owner = await lost(tmp_path)
    listed(owner, BOB)
    registered_by(owner, BOB)
    # Right over the other account's keys, under this account's user id.
    claimed = chain.OwnIdentity(BOB.identity_id, ALICE.user_id, BOB.signing_seed, BOB.encryption_secret_key)
    add_tags(owner, tag_of(owner, claimed))
    read = await recovery_read.read(owner.client, VAULT)

    assert recovery_trust.tagged_owners(owner.client, read, typed_key(owner.paper, vault_format=2)) == []


# --- the fake service ----------------------------------------------------------


@pytest.mark.parametrize(("vault_format", "value", "refused"), [
    (2, b64(bytes(32)), False),
    (2, None, True),
    (2, b64(bytes(31)), True),
    (2, 7, True),
    (1, b64(bytes(32)), True),
])
def test_the_fake_service_takes_a_tag_of_32_bytes_and_only_in_format_2(
    vault_format: int, value: Any, refused: bool,
) -> None:
    pytest.importorskip("aiohttp")  # the refusal is an answer of the fake's web server
    from e2e.harness.fake_cloud import routes_vault_format2

    body = {"owner_tag": value}
    if vault_format == 2:
        body["proof_signature"] = b64(bytes(64))

    response = routes_vault_format2.recover_body_refusal(vault_format, body)

    assert (response is not None) is refused
    if response is not None:
        assert response.status == 422 and '"owner_tag"' in response.text


def prove(maker: Maker, row: dict[str, Any]) -> None:
    """The key has the vault key now, given to it on another computer of the owner."""
    facts = TWO.verify_recovery_key(row, vault_id=VAULT, owner=ALICE.with_keys)
    grant = TWO.seal_recovery_grant(maker.team.made.vault_key, maker.team.made.facts, facts, ALICE)
    row.update(granted_version=1, grant_proof={
        "version": 1, "granter_identity_id": ALICE.identity_id, "signature": grant["signature"],
        "sealed_key_sha256": b64(crypto.sha256(base64.b64decode(grant["sealed_private_key"])))})


@pytest.mark.asyncio
@pytest.mark.parametrize("by_then", ["it has the vault key", "its tag is listed, and another id twice"])
async def test_a_key_that_can_stay_is_not_taken_back(tmp_path: Path, by_then: str) -> None:
    maker = Maker(tmp_path)
    kept = await kept_unread(maker)
    if by_then == "it has the vault key":
        maker.keys()[0]["owner_tags"] = []
        prove(maker, maker.keys()[0])
    else:
        maker.recovery_key("elsewhere")
        maker.keys().append({**maker.keys()[-1], "label": "again"})
    before = len(maker.service.requests())

    assert await recovery_setup._take_back(maker.client, VAULT, kept, "Not kept.") is None

    assert maker.service.requests()[before:] == []
    assert kept not in maker.state.thrown_away_recovery_keys(VAULT)
    assert kept not in maker.state.removed_recovery_keys(VAULT)


@pytest.mark.asyncio
async def test_a_new_key_given_the_vault_key_elsewhere_is_said_to_open_the_vault(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    answer, reads = maker.service.request_signed, []

    async def without_its_tag(method: str, path: str, **kwargs: Any) -> Any:
        if method == "GET" and maker.keys():
            reads.append(path)
            if len(reads) == 3:  # after the reads that would give it the vault key and look at the result
                prove(maker, maker.keys()[0])
        given = await answer(method, path, **kwargs)
        if method == "POST" and path.endswith("/escrow"):
            maker.keys()[0]["owner_tags"] = []
        return given

    maker.service.request_signed = without_its_tag
    result = await maker.make()

    assert len(reads) > 3 and result["can_open_vault"] is True and "notes" not in result
    assert "DELETE" not in [method for method, _ in maker.service.requests()]
