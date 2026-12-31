"""Making a recovery key of the newer format, finishing a half-made one, and what is said about them."""
from __future__ import annotations

import base64
import inspect
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.vault import (
    crypto,
    key_change_items,
    recovery_key_admin,
    recovery_line,
    recovery_reminder,
    recovery_setup,
    rotation2,
)
from servonaut.services.vault.errors import done_before
from servonaut.services.vault.formats import TWO
from servonaut.services.vault.recovery_key_v2 import RotationStep, listed_digests, recovery_keys_at_rotation
from servonaut.services.vault.removed_keys import another_stays
from servonaut.services.vault.team_vault_client import VaultUserError

from tests.services.vault.fake_state import no_reset
from test_formats import ALICE, BOB
from test_newer_grants import VAULT, keyed
from test_newer_items import BASE
from test_newer_rotation import Keeper, Owner, b64


class Registrar(Keeper):
    """A service that also registers recovery keys and gives them the vault key."""

    async def request_signed(self, method: str, path: str, *, json: dict, device: Any) -> dict:
        tail = path.partition("?")[0].removeprefix(BASE).strip("/")
        if method != "POST" or tail not in ("escrow", "grants") or "escrow_grants" not in (json or {}) \
                and tail == "grants":
            return await super().request_signed(method, path, json=json, device=device)
        planned = self.fail.pop((method, tail), None)
        self.sent.append((method, path, json))
        if planned is not None and not planned[1]:
            raise planned[0]
        if tail == "escrow":
            registered = dict(json)
            tags = [{"identity_id": ALICE.identity_id, "owner_tag": registered.pop("owner_tag")}]
            self.answer["escrow"].append({
                **registered, "owner_identity_id": ALICE.identity_id, "revoked_at": None, "grant_proof": None,
                "granted_version": None, "owner_tags": tags})
        else:
            assert json["format"] == 2
            for grant in json["escrow_grants"]:
                row = next(row for row in self.answer["escrow"] if row["escrow_id"] == grant["escrow_id"])
                row["granted_version"] = json["version"]
                row["grant_proof"] = {
                    "version": json["version"], "granter_identity_id": ALICE.identity_id,
                    "sealed_key_sha256": b64(crypto.sha256(base64.b64decode(grant["sealed_private_key"]))),
                    "signature": grant["signature"]}
        if planned is not None:
            raise planned[0]
        return {}


class Maker(Owner):
    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.service.__class__ = Registrar
        self.service.me = {"identity": keyed(ALICE)}
        self.client = self.here.vaults
        self.shown: list[str] = []
        self.changed = 0

    def keep(self, printed: str) -> bool:
        self.shown.append(printed)
        return True

    async def key_change(self) -> None:
        self.changed += 1
        await self.rotation.rotate(VAULT)

    async def make(self, label: str = "safe", **changes: Any) -> dict[str, Any]:
        args = {"confirm": self.keep, "ask": None, "terminal": True, "key_change": self.key_change, **changes}
        return await recovery_setup.make(self.client, VAULT, label, **args)

    def keys(self) -> list[dict[str, Any]]:
        return self.service.answer["escrow"]

    def noted(self) -> list[str]:
        return sorted(self.state.registered_recovery_keys(VAULT))

    def state_text(self) -> str:
        return Path(self.state._path).read_text(encoding="utf-8")

    async def reminders(self) -> list[str]:
        return await recovery_reminder.lines(self.client)


@pytest.mark.asyncio
async def test_a_key_is_shown_noted_registered_and_given_the_vault_key(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    at_request: list[list[str]] = []
    original = maker.service.request_signed

    async def watched(method: str, path: str, **kwargs: Any) -> dict:
        if path.endswith("/escrow"):
            at_request.append(maker.noted())
        return await original(method, path, **kwargs)

    maker.service.request_signed = watched

    result = await maker.make()

    assert result["can_open_vault"] is True and "recovery_key" not in result
    assert result["recovery_keys_line"] == 'Recovery keys that open this vault now: "safe".'
    assert at_request == [[result["escrow_id"]]] and maker.noted() == []
    assert maker.service.requests() == [("POST", "/escrow"), ("POST", "/grants")]
    printed = maker.shown[0]
    assert printed.startswith("SVTR2-")
    assert printed not in maker.state_text() and printed not in str(result) and printed not in str(maker.service.sent)


@pytest.mark.asyncio
@pytest.mark.parametrize("changes", [{"terminal": False}, {"confirm": None}], ids=["no terminal", "nobody"])
async def test_without_a_terminal_nothing_is_made(tmp_path: Path, changes: dict) -> None:
    maker = Maker(tmp_path)

    with pytest.raises(Exception, match="Nothing was made"):
        await maker.make(**changes)

    assert maker.shown == [] and maker.service.requests() == []


@pytest.mark.asyncio
async def test_a_key_the_person_did_not_keep_is_not_registered(tmp_path: Path) -> None:
    maker = Maker(tmp_path)

    with pytest.raises(Exception, match="not confirmed"):
        await maker.make(confirm=lambda _printed: False)

    assert maker.service.requests() == [] and maker.noted() == []


@pytest.mark.asyncio
async def test_a_refused_registration_leaves_no_note(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.service.fail[("POST", "escrow")] = (APIError(status=403, code="forbidden", message="no"), False)

    with pytest.raises(Exception, match="opens nothing: throw it away"):
        await maker.make()

    assert maker.noted() == [] and maker.keys() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("applied", [True, False], ids=["registered", "never arrived"])
async def test_a_lost_answer_of_the_registration_is_settled_at_the_next_run(tmp_path: Path, applied: bool) -> None:
    maker = Maker(tmp_path)
    maker.service.fail[("POST", "escrow")] = (ConnectionError("gone"), applied)
    with pytest.raises(Exception, match=r"`servonaut vault grants process --vault "):
        await maker.make()

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    if applied:
        assert maker.noted() == []
        assert said == {"recovery_keys_granted": 1} and maker.keys()[0]["granted_version"] == 1
    else:
        # One read without the key does not take its note, and it is said once.
        assert len(maker.noted()) == 1
        assert await recovery_setup.finish_noted(maker.client, VAULT) == {}
        assert said["recovery_key_notes"][0].startswith("The service does not list the vault recovery key")


@pytest.mark.asyncio
@pytest.mark.parametrize("applied", [True, False], ids=["granted", "not granted"])
@pytest.mark.parametrize("stop", [ConnectionError("gone"), KeyboardInterrupt()], ids=["lost", "stopped"])
async def test_a_stop_at_the_grant_keeps_the_key(tmp_path: Path, applied: bool, stop: BaseException) -> None:
    maker = Maker(tmp_path)
    maker.service.fail[("POST", "grants")] = (stop, applied)
    try:
        await maker.make()
    except KeyboardInterrupt:
        pass

    await recovery_setup.finish_noted(maker.client, VAULT)

    assert [row["granted_version"] for row in maker.keys()] == [1] and maker.noted() == []
    assert ("DELETE", f"/escrow/{maker.keys()[0]['escrow_id']}") not in maker.service.requests()


@pytest.mark.asyncio
async def test_a_stop_at_every_write_of_the_state_loses_no_kept_key(tmp_path: Path) -> None:
    def run_with_stop(at: int | None) -> Any:
        maker = Maker(tmp_path / str(at))
        writes = [0]
        update = maker.state.update

        def stopping(change: Any) -> Any:
            if writes[0] == at:
                writes[0] += 1
                raise KeyboardInterrupt
            writes[0] += 1
            return update(change)

        maker.state.update = stopping
        return maker, writes, update

    maker, writes, _ = run_with_stop(None)
    await maker.make()
    total = writes[0]
    assert total > 2
    for at in range(total):
        maker, _, update = run_with_stop(at)
        try:
            await maker.make()
        except KeyboardInterrupt:
            pass
        maker.state.update = update

        await recovery_setup.finish_noted(maker.client, VAULT)

        # Registered keys are all finished; before the registration there is nothing to keep.
        assert [row["granted_version"] for row in maker.keys()] in ([], [1]), at
        assert not set(maker.noted()) & {row["escrow_id"] for row in maker.keys()}, at


@pytest.mark.asyncio
async def test_a_key_change_gives_a_kept_key_the_new_key_unasked(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.service.fail[("POST", "grants")] = (ConnectionError("gone"), False)
    kept = (await maker.make())["escrow_id"]
    assert maker.noted() == [kept]

    await maker.rotate()

    assert [row["escrow_id"] for row in maker.body()["escrow_grants"]] == [kept]
    assert maker.asked == [] and maker.noted() == []


@pytest.mark.asyncio
async def test_a_half_made_key_without_a_note_is_asked_about_and_removed_before_a_new_one(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    half = maker.recovery_key("old sheet", proven=False)

    result = await maker.make(ask=maker.answering(False))

    assert maker.changed == 1
    assert maker.asked[0].prompt == "Keep it and let it open the vault, or remove it?"
    assert [row["escrow_id"] for row in maker.keys()] == [result["escrow_id"]] != [half]
    assert maker.service.requests()[:2] == [("DELETE", f"/escrow/{half}"), ("POST", "/rotate")]


@pytest.mark.asyncio
async def test_the_key_change_before_a_new_key_passes_on_who_is_listed_no_more(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.recovery_key("old sheet", proven=False)
    gone = [{"user_id": 3, "display_name": "Milo", "email": "milo@example.com"}]

    async def key_change() -> dict[str, Any]:
        await maker.key_change()
        return {"no_longer_listed": gone}

    result = await maker.make(ask=maker.answering(False), key_change=key_change)

    assert result["no_longer_listed"] == gone
    assert any("is no longer listed and gets no new key: Milo <milo@example.com>." in note for note in result["notes"])


@pytest.mark.asyncio
@pytest.mark.parametrize("lost", ["before", "during_the_question"])
async def test_a_half_made_key_stays_where_the_vault_does_not_open(tmp_path: Path, lost: str) -> None:
    maker = Maker(tmp_path)
    half = maker.recovery_key("old sheet", proven=False)
    answer = maker.answering(False)
    if lost == "before":
        maker.service.answer["my_grant"] = None

    async def asked(question: Any) -> bool:
        said = answer(question)
        maker.service.answer["my_grant"] = None
        return await said if inspect.isawaitable(said) else said

    with pytest.raises(Exception, match="can't open this vault any more"):
        await maker.make(ask=asked)

    assert len(maker.asked) == 1 and [row["escrow_id"] for row in maker.keys()] == [half]
    assert maker.service.requests() == [] and maker.shown == [] and maker.changed == 0


@pytest.mark.asyncio
async def test_a_second_half_made_key_stays_when_the_access_ends_after_the_first_removal(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    keys = [maker.recovery_key(label, proven=False) for label in ("one", "two")]
    maker.lose_access_after("DELETE")

    with pytest.raises(VaultUserError, match="can't open this vault any more") as stopped:
        await maker.make(ask=maker.answering(False, False))

    ((method, path),) = maker.service.requests()
    gone = path.removeprefix("/escrow/")
    assert method == "DELETE" and gone in keys and maker.shown == [] and maker.changed == 0
    assert [row["escrow_id"] for row in maker.keys()] == [key for key in keys if key != gone]
    assert f"(id {gone[:8]}) was already removed, and the vault key still has to be changed" in str(stopped.value)


@pytest.mark.asyncio
async def test_a_no_to_a_half_made_key_is_not_for_another_one_under_the_same_id(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    half = maker.recovery_key("old sheet", proven=False)
    asked = []

    def ask(question: Any) -> bool:
        asked.append(question)
        maker.list_another_under(half)
        return False

    result = await maker.make(ask=ask)

    assert len(asked) == 1 and maker.changed == 0
    assert maker.service.requests() == [("POST", "/escrow"), ("POST", "/grants")]
    assert [row["escrow_id"] for row in maker.keys()] == [half, result["escrow_id"]]


@pytest.mark.asyncio
async def test_a_no_to_a_half_made_key_stands_when_it_is_given_the_vault_key_meanwhile(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    half = maker.recovery_key("old sheet", proven=False)
    asked = []

    def ask(question: Any) -> bool:
        asked.append(question)
        maker.give_vault_key(half)
        return False

    result = await maker.make(ask=ask)

    assert len(asked) == 1 and maker.changed == 1
    assert maker.service.requests()[:2] == [("DELETE", f"/escrow/{half}"), ("POST", "/rotate")]
    assert [row["escrow_id"] for row in maker.keys()] == [result["escrow_id"]]


@pytest.mark.asyncio
async def test_no_half_made_key_is_removed_when_two_are_listed_under_its_id_by_then(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    half = maker.recovery_key("old sheet", proven=False)

    def ask(_question: Any) -> bool:
        asked_about = maker.keys()
        maker.list_another_under(half)
        maker.service.answer["escrow"] = [*asked_about, *maker.keys()]
        return False

    await maker.make(ask=ask)

    assert "DELETE" not in [method for method, _path in maker.service.requests()] and maker.changed == 0
    assert [row["escrow_id"] for row in maker.keys()].count(half) == 2


@pytest.mark.parametrize("_time", range(6))
@pytest.mark.asyncio
async def test_a_removal_is_noted_for_the_key_the_last_no_was_about(tmp_path: Path, _time: int) -> None:
    maker = Maker(tmp_path)
    half = maker.recovery_key("old sheet", proven=False)
    shown: list[bytes] = []

    def ask(_question: Any) -> bool:
        shown.append(listed_digests(maker.keys())[half])
        if len(shown) == 1:
            maker.list_another_under(half)
            maker.keys()[0]["grant_proof"] = None
        else:
            maker.service.answer["escrow"] = []
        return False

    await maker.make(ask=ask)

    assert len(set(shown)) == 2 and maker.state.removed_as(VAULT) == {half: shown[-1]}


@pytest.mark.asyncio
async def test_two_half_made_keys_are_removed_with_one_change_of_the_vault_key(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    keys = [maker.recovery_key(label, proven=False) for label in ("one", "two")]

    result = await maker.make(ask=maker.answering(False, False))

    sent = maker.service.requests()
    assert {path for method, path in sent[:2] if method == "DELETE"} == {f"/escrow/{key}" for key in keys}
    assert sent[2] == ("POST", "/rotate") and maker.changed == 1 and len(maker.asked) == 2
    assert [row["escrow_id"] for row in maker.keys()] == [result["escrow_id"]]


@pytest.mark.asyncio
async def test_without_an_answer_about_a_half_made_key_nothing_is_made(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.recovery_key("old sheet", proven=False)

    with pytest.raises(Exception, match="Nothing was made"):
        await maker.make()

    assert maker.shown == [] and maker.service.requests() == []


@pytest.mark.asyncio
async def test_an_owed_key_is_said_until_one_is_made(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.state.record_had_recovery_key(VAULT, True)

    (line,) = await maker.reminders()

    assert f'`servonaut vault escrow setup --vault {VAULT} --label "Recovery key"`' in line
    assert f"`servonaut vault escrow setup --vault {VAULT} --not-wanted`" in line
    assert maker.service.requests() == []

    await maker.make("Recovery key")

    assert await maker.reminders() == []
    assert maker.state.had_recovery_key(VAULT) is False


@pytest.mark.asyncio
async def test_a_half_made_key_is_said_and_the_named_command_finishes_it(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.service.fail[("POST", "grants")] = (ConnectionError("gone"), False)
    await maker.make()
    sent = len(maker.service.requests())

    (line,) = await maker.reminders()

    assert f"`servonaut vault grants process --vault {VAULT}`" in line
    assert len(maker.service.requests()) == sent  # saying it changes nothing
    await recovery_setup.finish_noted(maker.client, VAULT)
    assert await maker.reminders() == []


@pytest.mark.asyncio
async def test_a_key_listed_after_not_wanted_is_a_warning_with_the_command_that_removes_it(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.state.record_had_recovery_key(VAULT, False)
    maker.state.mark_recovery_key_unwanted(VAULT, True)
    assert await maker.reminders() == []
    key = maker.recovery_key("not mine")

    (line,) = await maker.reminders()

    assert line.startswith("Warning:")
    assert f"`servonaut vault escrow remove --vault {VAULT} --key {key[:8]}`" in line
    assert "the service lists one" in line
    # Once per key: hidden and listed again says nothing, another key is warned about.
    assert await maker.reminders() == []
    hidden = maker.keys().pop()
    assert await maker.reminders() == []
    maker.keys().append(hidden)
    assert await maker.reminders() == []
    other = maker.recovery_key("another")
    (second,) = await maker.reminders()
    assert other[:8] in second and maker.state.recovery_key_unwanted(VAULT) is True
    maker.keys().pop()
    removed = await recovery_key_admin.remove_key(
        maker.client, VAULT, key[:8], confirm=lambda *_: True, reset_waits=no_reset)
    assert removed["id"] == key[:8] and await maker.reminders() == []


@pytest.mark.asyncio
async def test_making_one_ends_not_wanted(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.state.mark_recovery_key_unwanted(VAULT, True)

    await maker.make()

    assert maker.state.recovery_key_unwanted(VAULT) is False and await maker.reminders() == []


@pytest.mark.parametrize("named, unchecked, said", [
    (0, 0, "No recovery key opens this vault."),
    (0, 1, "The service says one recovery key opens this vault; this computer cannot check that."),
    (1, 1, 'Recovery keys that open this vault now: "a", and, the service says, one more that this computer '
           "cannot check."),
    (2, 0, 'Recovery keys that open this vault now: "a" and "b".'),
], ids=["none", "unchecked", "both", "two"])
def test_the_line_about_which_keys_open_the_vault(named: int, unchecked: int, said: str) -> None:
    keys = [type("Key", (), {"owner_verified": True, "label": label})() for label in ("a", "b")[:named]]

    assert recovery_line.line_for(keys, unchecked) == said


@pytest.mark.asyncio
async def test_a_kept_key_whose_record_changed_names_the_command_that_asks(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.service.fail[("POST", "grants")] = (ConnectionError("gone"), False)
    kept = (await maker.make())["escrow_id"]
    maker.keys()[0]["label"] = "renamed by someone"

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    (note,) = said["recovery_key_notes"]
    assert said["recovery_keys_failed"] == 1 and maker.noted() == [kept]
    assert f"`servonaut vault rotate --vault {VAULT}`" in note
    await maker.rotate(ask=maker.answering(False))
    assert maker.keys() == [] and maker.noted() == []


async def kept_without_the_vault_key(maker: Maker) -> str:
    maker.service.fail[("POST", "grants")] = (ConnectionError("gone"), False)
    return (await maker.make())["escrow_id"]


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["note", "other kem key", "other proof key", "removal refused", "vanished"])
async def test_a_kept_key_is_asked_about_when_a_condition_is_missing(tmp_path: Path, missing: str) -> None:
    maker = Maker(tmp_path)
    kept = await kept_without_the_vault_key(maker)
    row = maker.keys()[0]
    other = TWO.new_recovery_key(vault_id=VAULT, label="safe", owner=ALICE).body
    if missing == "note":
        maker.state.forget_registered_recovery_key(VAULT, kept)
    elif missing == "other kem key":
        row["kem_public_key"] = other["kem_public_key"]
    elif missing == "other proof key":
        row["proof_public_key"] = other["proof_public_key"]
    elif missing == "removal refused":
        maker.state.mark_removal_refused(VAULT, kept, day="2026-01-02")
    else:
        maker.state.note_listed_recovery_keys(VAULT, [kept], vault_format=2)
        maker.state.note_listed_recovery_keys(VAULT, [], vault_format=2)

    with pytest.raises(Exception):
        await maker.rotate()

    assert ("POST", "/rotate") not in maker.service.requests()


@pytest.mark.asyncio
@pytest.mark.parametrize("why", ["reported", "another identity"])
async def test_only_the_own_unreported_identity_opens_the_unasked_way(
    tmp_path: Path, monkeypatch, why: str,
) -> None:
    maker = Maker(tmp_path)
    await kept_without_the_vault_key(maker)
    me = SimpleNamespace(identity_id=ALICE.identity_id, user_id=ALICE.user_id)
    vault = await maker.client.get_vault(VAULT)
    assert rotation2.kept_unasked(maker.client, vault, me)
    if why == "reported":
        monkeypatch.setattr(maker.client.roster, "gone", lambda *_: {ALICE.identity_id: "retired"})
        assert rotation2.kept_unasked(maker.client, vault, me) == {}
        return
    # Signed by somebody else than the identity of this computer.
    plan = recovery_keys_at_rotation(
        maker.client.newer_chain(VAULT), records=vault["escrow"], owners=[ALICE.with_keys],
        signers=key_change_items.signers_for_change(maker.client, vault), may_remove=True, removed_ids=(),
        known={}, note=None, registered_here=rotation2.kept_unasked(maker.client, vault, me),
        own_identity_id=BOB.identity_id)
    assert plan.step is RotationStep.ASK and not plan.seal


@pytest.mark.asyncio
async def test_a_removed_key_leaves_what_its_paper_is_recognised_by(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    made = await maker.make()
    digest = maker.state.known_recovery_keys(VAULT)[made["escrow_id"]].keys_digest

    await recovery_key_admin.remove_key(
        maker.client, VAULT, made["escrow_id"], confirm=lambda *_: True, reset_waits=no_reset)

    label, kept, day = maker.state.replaced_recovery_keys(VAULT)[made["escrow_id"]]
    assert (label, kept) == ("safe", digest) and day


@pytest.mark.asyncio
async def test_an_unfinished_key_without_a_note_is_named_with_the_command_that_asks(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.state.record_had_recovery_key(VAULT, True)
    half = maker.recovery_key("old sheet", proven=False)
    maker.keys()[0]["granted_version"] = None

    said = await maker.reminders()

    assert any(half[:8] in line and "`servonaut vault escrow setup --vault " in line for line in said)
    assert maker.service.requests() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("other", ["unfinished without a note", "another kept one changed"])
async def test_a_kept_key_is_finished_whatever_else_is_listed(tmp_path: Path, other: str) -> None:
    maker = Maker(tmp_path)
    kept = await kept_without_the_vault_key(maker)
    if other == "unfinished without a note":
        maker.recovery_key("old sheet", proven=False)
    else:
        changed = maker.recovery_key("second", proven=False)
        maker.state.update(lambda data: data["registered_recovery_keys"][VAULT].update(
            {changed: {"keys_digest": "00" * 32}}))

    said = await recovery_setup.finish_noted(maker.client, VAULT)

    assert said["recovery_keys_granted"] == 1
    assert next(row for row in maker.keys() if row["escrow_id"] == kept)["granted_version"] == 1
    notes = " ".join(said.get("recovery_key_notes", []))
    assert kept[:8] not in notes and (other == "unfinished without a note") == (notes == "")


@pytest.mark.asyncio
async def test_what_is_never_sent_is_said_before_a_key_is_shown(tmp_path: Path, monkeypatch) -> None:
    maker = Maker(tmp_path)

    def refuse(method: str, path: str) -> None:
        if path.endswith("/escrow"):
            raise VaultUserError("nothing is sent from here")

    monkeypatch.setattr(maker.client, "refuse_change", refuse)

    with pytest.raises(VaultUserError, match="nothing is sent from here"):
        await maker.make()

    assert maker.shown == [] and maker.noted() == [] and maker.service.requests() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("went_through", [True, False], ids=["an earlier try", "somebody else's id"])
async def test_an_id_that_exists_already_keeps_the_paper(tmp_path: Path, went_through: bool) -> None:
    maker = Maker(tmp_path)
    taken = APIError(status=409, code="id_conflict", message="taken")
    maker.service.fail[("POST", "escrow")] = (taken, went_through)

    if went_through:
        assert (await maker.make())["can_open_vault"] is True
    else:
        with pytest.raises(VaultUserError, match="Keep the printed key"):
            await maker.make()
        assert len(maker.noted()) == 1


@pytest.mark.asyncio
async def test_not_wanted_is_noted_only_for_a_vault_without_a_recovery_key(tmp_path: Path) -> None:
    maker = Maker(tmp_path)

    await recovery_setup.keep_without(maker.client, VAULT)

    assert maker.state.recovery_key_unwanted(VAULT) and maker.state.had_recovery_key(VAULT) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("which", ["listed", "kept here and half-made", "not the owner"])
async def test_not_wanted_names_what_stands_in_the_way(tmp_path: Path, which: str) -> None:
    maker = Maker(tmp_path)
    if which == "listed":
        key = maker.recovery_key("there")
        said = f"`servonaut vault escrow remove --vault {VAULT} --key {key[:8]}`"
    elif which == "not the owner":
        maker.service.answer["my_role"] = "admin"
        maker.service.answer["roster"][0]["role"] = "admin"
        said = "Only the owner"
    else:
        await kept_without_the_vault_key(maker)
        said = f"`servonaut vault grants process --vault {VAULT}`"

    with pytest.raises(VaultUserError) as refused:
        await recovery_setup.keep_without(maker.client, VAULT)

    assert said in str(refused.value)
    assert maker.state.recovery_key_unwanted(VAULT) is False and maker.state.had_recovery_key(VAULT) is None


@pytest.mark.asyncio
async def test_a_reported_identity_is_refused_before_a_half_made_key_is_touched(tmp_path: Path, monkeypatch) -> None:
    maker = Maker(tmp_path)
    maker.recovery_key("old sheet", proven=False)

    def reported(*_: Any) -> None:
        raise VaultUserError("this identity is reported")

    monkeypatch.setattr(maker.client, "require_own_not_reported", reported)

    with pytest.raises(VaultUserError, match="reported"):
        await maker.make(ask=maker.answering(False))

    assert maker.asked == [] and maker.service.requests() == []


@pytest.mark.asyncio
async def test_a_removal_before_a_new_key_is_said_also_when_that_is_not_kept(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    maker.recovery_key("old paper", proven=False)

    with pytest.raises(VaultUserError, match="was not confirmed") as caught:
        await maker.make("new paper", ask=lambda _question: False, confirm=lambda _shown: False)

    assert maker.keys() == [] or all(row["revoked_at"] for row in maker.keys())
    (note,) = done_before(caught.value)
    assert note.startswith('The vault recovery key "old paper" (id ')
    assert "was removed, and the vault key was changed." in note


@pytest.mark.asyncio
async def test_nothing_is_said_to_be_done_before_when_nothing_was(tmp_path: Path) -> None:
    with pytest.raises(VaultUserError) as caught:
        await Maker(tmp_path).make(confirm=lambda _shown: False)

    assert done_before(caught.value) == ()


@pytest.mark.asyncio
@pytest.mark.parametrize("stop", ["at the new key", "at the read after the change", "in the change"])
async def test_a_removal_before_a_new_key_is_said_however_the_run_stops(tmp_path: Path, stop: str) -> None:
    maker = Maker(tmp_path)
    maker.recovery_key("old paper", proven=False)
    change, stopped = maker.key_change, []

    def confirm(_shown: Any) -> bool:
        raise KeyboardInterrupt

    async def key_change() -> Any:
        if stop == "in the change":
            raise KeyboardInterrupt
        result = await change()
        if stop == "at the read after the change":
            stopped.append(APIError(status=500, code="server_error", message="oops"))
            maker.service.fail[("GET", "")] = (stopped[0], False)
        return result

    with pytest.raises(BaseException) as caught:
        await maker.make("new paper", ask=lambda _question: False, confirm=confirm, key_change=key_change)

    assert isinstance(caught.value, type(stopped[0]) if stopped else KeyboardInterrupt), caught.value
    (note,) = done_before(caught.value)
    assert note.startswith('The vault recovery key "old paper" (id ')
    if stop == "in the change":
        assert "was already removed, and if the vault key was not changed, change it: run" in note
    else:
        assert "was removed, and the vault key was changed." in note


@pytest.mark.asyncio
async def test_a_no_is_not_said_to_have_removed_a_key_that_stays(tmp_path: Path) -> None:
    maker = Maker(tmp_path)
    key = maker.recovery_key("old paper", proven=False)

    def ask(_question: Any) -> bool:
        maker.list_another_under(key)  # one that has the vault key already
        return False

    result = await maker.make("new paper", ask=ask)

    assert "DELETE" not in [method for method, _ in maker.service.requests()]
    assert another_stays(key) in result["notes"] and not any("removed," in note for note in result["notes"])
