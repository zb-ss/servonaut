"""A recovery key registered with an identity that was reported as lost or stolen, at a key change."""
from __future__ import annotations

import base64
import copy
from types import SimpleNamespace

import pytest

from servonaut.services.api_client import APIError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import crypto, rotation
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.command_service import _after_key_change
from servonaut.services.vault.display import (
    grant_summary,
    member_approval_lines,
    reported_recovery_keys_sentence,
    rotation_summary,
    vault_key_rotated_first,
)
from servonaut.services.vault.errors import VaultUserError, key_change_of
from servonaut.services.vault.local_state import LocalStateError, VaultLocalState
from servonaut.services.vault.recovery_key_admin import remove_key
from servonaut.services.vault.removed_keys import remove_command
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.rotation import _OWN_FINDINGS, RotationService
from servonaut.services.vault.team_vault_client import (
    TeamVaultClient, VaultChangedMeanwhileError, VaultKeyChangeSuperseded, VaultRotationBlockedError,
)
from servonaut.services.vault.items import VaultItemService

from tests.services.vault.fake_state import no_reset
from test_rotation_items import _OWNER_BEFORE, OWNER, VAULT_ID, _escrow, _item, _Service
from test_rotation_items import _Person as _Identity


#: Held the vault before the owner took it back; no longer on the team.
_HELD_IT = _Identity(4, "g", "88888888-8888-4888-8888-888888888888")  # leak-guard:allow


#: An identity of the owner from before that one.
_OWNER_FIRST = _Identity(1, "h", "99999999-9999-4999-8999-999999999999")  # leak-guard:allow, an invented id


class _Vault(_Service):
    """Removes recovery keys, and wants every live one covered by a key change."""

    covers_all = True

    async def request_signed(self, method, path, **kwargs):
        route = path.split("?")[0]
        if method == "DELETE" and "/escrow/" in route:
            escrow_id = route.rsplit("/", 1)[1]
            self.deletes.append(escrow_id)
            self.vault["escrow"] = [row for row in self.vault["escrow"] if row["escrow_id"] != escrow_id]
            return {"escrow_id": escrow_id}
        if route.endswith("/rotate") and self.covers_all:
            sealed = {grant["escrow_id"] for grant in kwargs["json"]["escrow_grants"]}
            missing = [row["escrow_id"] for row in self.vault["escrow"] if row["escrow_id"] not in sealed]
            if missing:
                raise APIError(code="grant_coverage", message="no", status=422,
                               details={"missing_escrow_ids": missing})
        return await super().request_signed(method, path, **kwargs)


def _wired(service: _Service, tmp_path, *, on: bool) -> _Service:
    service.format2 = Format2Switch(on, usable=lambda: True)
    state = VaultLocalState(tmp_path / "state.json")

    def update_pins(change) -> None:
        state.update(lambda held: change(held.setdefault("identity_pins", {})))

    async def get(_path: str) -> dict:
        return {}

    service.get = get
    store = SimpleNamespace(identity=OWNER, signer=lambda: "device")
    pins = RosterPins(lambda: state.load().get("identity_pins", {}), update=update_pins)
    service.client = TeamVaultClient(service, store, pins, state)
    service.item_service = VaultItemService(service, service.client)
    service.rotation = RotationService(service.client, service.item_service)
    return service


def _vault(tmp_path, *keys: dict, on: bool = True, approved: bool = True, kind: str = "team") -> _Vault:
    """The owner's earlier identity is listed as reported; *keys* are the vault's recovery keys."""
    service = _wired(_Vault([_item(OWNER)], kind=kind), tmp_path, on=on)
    before = {**_OWNER_BEFORE.wire, "trust_status": "compromised"}
    service.vault["identities"] = {**service.vault["identities"], _OWNER_BEFORE.identity_id: before}
    service.vault["escrow"] = list(keys)
    if approved:
        service.client._pins.approve_retired(_OWNER_BEFORE.wire)
    return service


class _Person:
    def __init__(self, *answers) -> None:
        self.answers, self.asked = list(answers), []

    def __call__(self, question):
        self.asked.append(question)
        return self.answers.pop(0)


def _sealed(service: _Vault) -> list[str]:
    return [grant["escrow_id"] for grant in service.rotations[0]["escrow_grants"]]


@pytest.mark.asyncio
async def test_a_kept_key_of_a_reported_identity_gets_the_new_key_and_it_is_said(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"))
    ask = _Person(True)

    result = await service.rotation.rotate(VAULT_ID, ask=ask)

    assert _sealed(service) == ["before", "now"] and service.deletes == []
    (question,) = ask.asked
    assert question.prompt == "Keep it and give it the new vault key, or remove it?"
    assert "reported as lost or stolen" in " ".join(question.lines)
    assert [key["escrow_id"] for key in result["reported_recovery_keys"]] == ["before"]
    said = rotation_summary(result)
    assert 'The recovery key "recovery" opens the vault with the new vault key too.' in said
    assert f"`servonaut vault escrow remove --vault {VAULT_ID} --key before`" in said


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [True, None], ids=["yes", "nothing"])
async def test_a_key_of_an_identity_never_approved_cannot_be_kept(tmp_path, answer) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"), approved=False)
    ask = _Person(answer)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID, ask=ask)

    (question,) = ask.asked
    assert question.prompt == "Remove it?" and not question.may_keep and question.may_remove
    assert "this computer never approved that identity" in question.lines[1]
    said = str(stopped.value)
    assert "vault grants process" in said and f"escrow remove --vault {VAULT_ID} --key before`" in said
    assert service.posts == [] and service.deletes == []
    assert not service.client._pins.is_pinned(_OWNER_BEFORE.wire)


@pytest.mark.asyncio
async def test_who_may_not_remove_is_not_asked_about_a_key_never_approved(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), approved=False)
    service.vault["my_role"] = "admin"
    ask = _Person()

    with pytest.raises(VaultRotationBlockedError, match="never approved.*ask the team's owner"):
        await service.rotation.rotate(VAULT_ID, ask=ask)

    assert ask.asked == [] and service.posts == [] and service.deletes == []


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False], ids=["on", "off"])
@pytest.mark.parametrize("other_first", [True, False], ids=["other-first", "other-second"])
async def test_two_keys_under_one_id_stop_before_any_question(tmp_path, on, other_first) -> None:
    keys = [_escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "before")]
    service = _vault(tmp_path, *(reversed(keys) if other_first else keys), on=on)
    ask = _Person()

    with pytest.raises(VaultRotationBlockedError, match="two recovery keys under one ID"):
        await service.rotation.rotate(VAULT_ID, ask=ask)

    assert ask.asked == [] and service.posts == [] and service.deletes == []


_FAILURES = {
    "lost": (ConnectionError("gone"), "if the vault key was not changed, change it"),
    "server": (APIError(code="server_error", message="no", status=500), "if the vault key was not changed, change it"),
    "refused": (APIError(code="validation_failed", message="no", status=422), "the vault key still has to be changed"),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", list(_FAILURES))
async def test_a_stop_after_the_removal_says_that_the_key_is_gone(tmp_path, failure) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"))
    error, then = _FAILURES[failure]
    answer = service.request_signed

    async def stop(method, path, **kwargs):
        if path.split("?")[0].endswith("/rotate"):
            raise error
        return await answer(method, path, **kwargs)

    service.request_signed = stop

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID, ask=_Person(False))

    said = str(stopped.value)
    assert service.deletes == ["before"]
    # The reason in this app's own words, not the text the service or the connection gave.
    assert not said.lower().startswith(("no.", "gone")) and said[:1].isupper()
    assert 'The vault recovery key "recovery" (id before) was already removed' in said
    assert then in said and f"`servonaut vault rotate --vault {VAULT_ID}`" in said


@pytest.mark.asyncio
async def test_a_change_somebody_else_was_faster_with_asks_for_another_one(tmp_path, monkeypatch) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"))
    answer = service.request_signed

    async def lost(method, path, **kwargs):
        if path.endswith("/rotate"):
            raise ConnectionError("gone")
        return await answer(method, path, **kwargs)

    async def overtaken(*_args):
        raise VaultKeyChangeSuperseded("The key was changed by somebody else meanwhile.")

    monkeypatch.setattr(service, "request_signed", lost)
    monkeypatch.setattr(service.client, "_after_lost_answer", overtaken)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID, ask=_Person(False))

    assert key_change_of(stopped.value) is KeyChange.OVERTAKEN
    assert str(stopped.value) == (
        'The key was changed by somebody else meanwhile. The vault recovery key "recovery" (id before) was already '
        "removed, and that change may still have given it the vault key, so change it again: run "
        f"`servonaut vault rotate --vault {VAULT_ID}`.")


@pytest.mark.asyncio
async def test_a_label_cannot_close_the_quotation_marks_of_the_question(tmp_path) -> None:
    row = _escrow(_OWNER_BEFORE, "before")
    row["label"] = 'a" was checked "b' + "x" * 300
    row["signature"] = _signed(row)
    service = _vault(tmp_path, row)
    ask = _Person(None)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID, ask=ask)

    line = ask.asked[0].lines[0]
    assert line.count('"') == 2 and len(line) < 120
    assert line in str(stopped.value)


def test_an_id_that_is_no_plain_word_is_quoted_in_a_command() -> None:
    assert remove_command({"vault_id": VAULT_ID}, ";rm *").endswith("--key ';rm *'`")
    assert remove_command({"vault_id": VAULT_ID}, "$(id)").endswith("--key '$(id)'`")
    assert remove_command({"vault_id": VAULT_ID}, "before").endswith(f"--vault {VAULT_ID} --key before`")


def test_a_confirmation_leaves_another_accounts_mark_alone(tmp_path) -> None:
    state = VaultLocalState(tmp_path / "state.json")
    mark = {"user_id": 7, "confirmed": ["aa"]}
    state.update(lambda held: held.setdefault("ask_before_access", {}).update({VAULT_ID: dict(mark)}))

    state.confirm_access(VAULT_ID, 8, "bb")

    assert state.ask_before_access(VAULT_ID) == mark


@pytest.mark.asyncio
@pytest.mark.parametrize("approved", [True, False], ids=["approved", "never-approved"])
async def test_a_key_of_a_reported_identity_that_is_not_kept_is_removed_first(tmp_path, approved) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"), approved=approved)

    result = await service.rotation.rotate(VAULT_ID, ask=_Person(False))

    assert service.deletes == ["before"] and _sealed(service) == ["now"]
    assert "reported_recovery_keys" not in result


@pytest.mark.asyncio
async def test_no_key_is_removed_when_the_access_ends_during_the_question(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"))

    def ask(_question) -> bool:
        service.vault["my_grant"] = None
        return False

    with pytest.raises(VaultUserError, match="can't open this vault any more"):
        await service.rotation.rotate(VAULT_ID, ask=ask)

    assert service.deletes == [] and service.posts == []


@pytest.mark.asyncio
async def test_a_second_key_stays_when_the_access_ends_after_the_first_removal(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(_OWNER_BEFORE, "older"), _escrow(OWNER, "now"))
    answer = service.request_signed

    async def then_gone(method, path, **kwargs):
        given = await answer(method, path, **kwargs)
        if method == "DELETE":
            service.vault["my_grant"] = None
        return given

    service.request_signed = then_gone

    with pytest.raises(VaultRotationBlockedError, match="can't open this vault any more") as stopped:
        await service.rotation.rotate(VAULT_ID, ask=_Person(False, False))

    assert service.deletes == ["before"] and service.posts == []
    assert "(id before) was already removed, and the vault key still has to be changed" in str(stopped.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("public_key", ["another", "the same"])
async def test_a_no_is_for_the_public_key_that_was_asked_about(tmp_path, monkeypatch, public_key) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"))
    now = service.vault["escrow"][1]
    if public_key == "another":
        monkeypatch.setattr("test_rotation_items._ESCROW_SECRET", b"\x09" * 32)
    asked = []

    def ask(question) -> bool:
        asked.append(question)
        service.vault["escrow"] = [_escrow(OWNER, "before"), now]
        return False

    await service.rotation.rotate(VAULT_ID, ask=ask)

    assert len(asked) == 1
    if public_key == "another":
        assert service.deletes == [] and _sealed(service) == ["before", "now"]
    else:
        assert service.deletes == ["before"] and _sealed(service) == ["now"]


@pytest.mark.asyncio
async def test_a_no_stands_when_the_change_is_tried_again(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"))
    read, asked = service.client.get_vault, []

    async def changed_once(vault_id):
        service.client.get_vault = read
        # Listed under the owner's present identity by then: nothing would be asked about it.
        service.vault["escrow"][0] = _escrow(OWNER, "before")
        raise VaultChangedMeanwhileError()

    def ask(question) -> bool:
        asked.append(question)
        service.client.get_vault = changed_once
        return False

    await service.rotation.rotate(VAULT_ID, ask=ask)

    assert len(asked) == 1 and service.deletes == ["before"] and _sealed(service) == ["now"]


@pytest.mark.asyncio
async def test_without_an_answer_nothing_is_sent_and_the_person_is_asked_again(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"))
    ask = _Person(None, True)

    with pytest.raises(VaultRotationBlockedError, match="The vault key was not changed.*Nothing was decided"):
        await service.rotation.rotate(VAULT_ID, ask=ask)
    assert service.posts == [] and service.deletes == []

    await service.rotation.rotate(VAULT_ID, ask=ask)
    assert _sealed(service) == ["before"] and len(ask.asked) == 2


@pytest.mark.asyncio
async def test_a_team_member_who_is_not_the_owner_can_only_keep(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"))
    service.vault["my_role"] = "admin"

    with pytest.raises(VaultRotationBlockedError, match="Ask the team's owner to remove it"):
        await service.rotation.rotate(VAULT_ID, ask=_Person(False))

    assert service.posts == [] and service.deletes == []


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False], ids=["on", "off"])
async def test_without_anybody_to_ask_the_change_goes_through_and_says_it(tmp_path, on) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), on=on)

    result = await service.rotation.rotate(VAULT_ID)

    assert _sealed(service) == ["before"]
    assert [key["label"] for key in result["reported_recovery_keys"]] == ["recovery"]


@pytest.mark.asyncio
async def test_switched_off_nobody_is_asked(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), on=False)
    ask = _Person()

    await service.rotation.rotate(VAULT_ID, ask=ask)

    assert ask.asked == [] and _sealed(service) == ["before"]


@pytest.mark.asyncio
@pytest.mark.parametrize("on", [True, False], ids=["on", "off"])
async def test_never_approved_and_nobody_to_ask_stops_and_names_the_report(tmp_path, on) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), on=on, approved=False)

    with pytest.raises(VaultRotationBlockedError, match="earlier identity of the vault owner that was reported") as said:
        await service.rotation.rotate(VAULT_ID)

    assert service.posts == []
    assert f"escrow remove --vault {VAULT_ID} --key before`" in str(said.value)


@pytest.mark.asyncio
async def test_a_yes_does_not_hold_for_another_record_under_the_same_id(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"))
    ask = _Person(True, None)
    relabelled = _escrow(_OWNER_BEFORE, "before")
    relabelled["label"] = "other"
    relabelled["signature"] = _signed(relabelled)
    answer = service.request_signed

    async def changed_meanwhile(method, path, **kwargs):
        if path.split("?")[0].endswith("/rotate"):
            service.vault["escrow"] = [relabelled]
            raise APIError(code="version_conflict", message="no", status=409)
        return await answer(method, path, **kwargs)

    service.request_signed = changed_meanwhile

    with pytest.raises(VaultRotationBlockedError, match="Nothing was decided"):
        await service.rotation.rotate(VAULT_ID, ask=ask)

    assert len(ask.asked) == 2 and service.rotations == []


def _signed(row: dict) -> str:
    message = crypto.escrow_message(
        VAULT_ID, row["escrow_id"], base64.b64decode(row["enc_public_key"]), row["label"], row["owner_identity_id"])
    return base64.b64encode(crypto.sign(_OWNER_BEFORE.signing_seed, message)).decode()


@pytest.mark.asyncio
async def test_a_record_the_reported_identity_did_not_sign_is_not_asked_about(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before", signer=OWNER), approved=False)
    ask = _Person()

    with pytest.raises(Exception, match=r"escrow signature is invalid: the vault recovery key \"recovery\" \(id before\)"):
        await service.rotation.rotate(VAULT_ID, ask=ask)

    assert ask.asked == [] and service.posts == []


@pytest.mark.asyncio
async def test_a_sole_owner_with_a_new_identity_removes_the_refused_key_and_then_changes(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"), kind="personal")
    service.vault.update(roster=[], identities={
        _OWNER_BEFORE.identity_id: {**_OWNER_BEFORE.wire, "trust_status": "compromised"}})

    with pytest.raises(VaultRotationBlockedError) as refused:
        await service.rotation.rotate(VAULT_ID)
    assert f"escrow remove --vault {VAULT_ID} --key before`" in str(refused.value)
    assert service.rotations == []

    await _remove(service, "before")
    await service.rotation.rotate(VAULT_ID)

    assert _sealed(service) == ["now"]


@pytest.mark.asyncio
async def test_an_owner_taking_the_vault_back_removes_the_refused_key_and_then_changes(tmp_path) -> None:
    held_it = _HELD_IT
    service = _vault(tmp_path, _escrow(held_it, "theirs"), _escrow(OWNER, "now"))
    service.vault["identities"][held_it.identity_id] = {**held_it.wire, "trust_status": "compromised"}

    with pytest.raises(VaultRotationBlockedError) as refused:
        await service.rotation.rotate(VAULT_ID, ask=_Person())
    assert f"escrow remove --vault {VAULT_ID} --key theirs`" in str(refused.value)

    await _remove(service, "theirs")
    await service.rotation.rotate(VAULT_ID)

    assert _sealed(service) == ["now"]


async def _remove(service: _Vault, key: str) -> None:
    assert await remove_key(
        service.client, VAULT_ID, key, confirm=lambda *_: True, reset_waits=no_reset)


@pytest.mark.asyncio
async def test_several_refused_keys_are_named_with_a_command_each(tmp_path) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "first"), _escrow(_OWNER_BEFORE, "second"), kind="personal")
    service.vault.update(roster=[], identities={
        _OWNER_BEFORE.identity_id: {**_OWNER_BEFORE.wire, "trust_status": "compromised"}})

    with pytest.raises(VaultRotationBlockedError) as refused:
        await service.rotation.rotate(VAULT_ID)

    said = str(refused.value)
    assert f"--vault {VAULT_ID} --key first`" in said and f"--vault {VAULT_ID} --key second`" in said


def _rows(*labels: str) -> list[dict]:
    return [{"label": label, "remove_command": f"`remove {index}`"} for index, label in enumerate(labels)]


def test_the_sentence_counts_several_keys_and_names_three() -> None:
    said = reported_recovery_keys_sentence(_rows("a", "b", "c", "d"))

    assert said.startswith('4 recovery keys (among them "a", "b", "c") open the vault')
    assert said.endswith("Remove them with `remove 0`, `remove 1`, `remove 2`, `remove 3`.")
    assert reported_recovery_keys_sentence([]) == reported_recovery_keys_sentence(None) == ""


def test_a_label_cannot_close_its_quotation_marks() -> None:
    said = reported_recovery_keys_sentence([{"label": 'x" opens nothing\u202e', "remove_command": ""}])

    assert said.count('"') == 2 and "\u202e" not in said
    assert said.endswith("Ask the team's owner to remove it.")


def test_every_summary_of_a_key_change_says_it() -> None:
    keys = _rows("Safe")
    run = {"vault": {"name": 'prod" x', "kind": "team"}, "reported_recovery_keys": keys}

    assert 'The recovery key "Safe" opens the vault with' in grant_summary([run])
    assert 'opens the vault "prod\' x" with' in grant_summary([run, {"vault": {}}])
    assert '"Safe"' in vault_key_rotated_first({"vault_key_rotated": True, "reported_recovery_keys": keys})


def test_a_failure_after_the_vault_key_changed_says_so() -> None:
    with pytest.raises(VaultUserError) as failed:
        with _after_key_change({"skipped": [], "reported_recovery_keys": _rows("Safe")}):
            raise VaultUserError("The host did not answer.")

    said = str(failed.value)
    assert said.startswith("The host did not answer. The vault key was rotated first") and '"Safe"' in said
    with pytest.raises(KeyError):
        with _after_key_change(None):
            raise KeyError("untouched")


def test_a_key_that_is_not_listed_any_more_is_not_to_be_removed() -> None:
    gone = {"escrow_id": "k", "remove_command": "", "change_command": "`servonaut vault rotate --vault v`"}

    one = reported_recovery_keys_sentence([{**gone, "label": 'Safe" x'}, *_rows("Bank")])
    many = reported_recovery_keys_sentence([{**gone, "label": label} for label in "abcd"], 'the vault "Ops"')

    assert one.count("The recovery key ") == 2 and one.index('"Bank" opens the vault') < one.index("Safe' x")
    assert one.endswith("it can open the vault until the vault key is changed again. "
                        "Run `servonaut vault rotate --vault v`.")
    assert many.startswith('4 recovery keys (among them "a", "b", "c") got the new vault key too and are not listed')
    assert many.count("`servonaut") == 1 and 'they can open the vault "Ops" until' in many


def test_keys_nobody_could_look_up_are_looked_at_before_a_removal() -> None:
    unknown = {"escrow_id": "k", "remove_command": "", "check_command": "`servonaut vault escrow list --vault v`"}

    one = reported_recovery_keys_sentence([{**unknown, "label": "Safe"}])
    many = reported_recovery_keys_sentence([{**unknown, "label": label} for label in "ab"])

    assert "so look whether it is still listed before you remove anything" in one
    assert many.startswith('2 recovery keys ("a", "b") open the vault') and "whether they are still listed" in many
    assert one.endswith("Run `servonaut vault escrow list --vault v`.") and many.count("`servonaut") == 1


def test_an_approval_prompt_says_that_the_identity_is_listed_as_reported() -> None:
    entry = {"user_id": 3, "status": "awaiting_grant", "identity": {"compromised_at": "2026-01-01T00:00:00Z"}}

    lines = member_approval_lines(entry, "1234", False)

    assert "The Servonaut service lists this vault identity as reported lost or stolen." in lines
    assert not any("reported" in line for line in member_approval_lines({"user_id": 3}, "1234", False))


@pytest.mark.asyncio
@pytest.mark.parametrize("arrives", ["while a key is removed", "with the change"])
@pytest.mark.parametrize("listed", ["still", "with a field it does not use", "no more", "another"])
async def test_a_report_that_arrives_during_the_key_change_is_said(tmp_path, monkeypatch, arrives, listed) -> None:
    """The other key was sealed to before anybody knew of the report."""
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), _escrow(_OWNER_FIRST, "first"))
    service.vault["identities"][_OWNER_FIRST.identity_id] = _OWNER_FIRST.wire
    service.client._pins.approve_retired(_OWNER_FIRST.wire)
    send = service.request_signed

    async def request(method, path, **kwargs):
        answer = await send(method, path, **kwargs)
        if method == "DELETE" if arrives == "while a key is removed" else path.endswith("/rotate"):
            service.vault["identities"][_OWNER_FIRST.identity_id] = {
                **_OWNER_FIRST.wire, "trust_status": "compromised"}
        if path.endswith("/rotate") and "field" in listed:
            service.vault["escrow"] = [{**row, "kem_public_key": "AA=="} for row in service.vault["escrow"]]
        elif path.endswith("/rotate") and listed != "still":
            service.vault["escrow"] = [] if listed == "no more" else [
                {**_escrow(OWNER, "first", secret=b"\x05" * 32), "label": "another paper"}]
        return answer

    monkeypatch.setattr(service, "request_signed", request)

    result = await service.rotation.rotate(VAULT_ID, ask=_Person(False, *[True] * 9))

    assert service.deletes == ["before"] and _sealed(service) == ["first"]
    assert [(key["escrow_id"], key["label"]) for key in result["reported_recovery_keys"]] == [("first", "recovery")]
    said = rotation_summary(result)
    # The ID stands for this very key, or a command naming it would reach another one.
    same = listed in ("still", "with a field it does not use")
    assert (f"`servonaut vault escrow remove --vault {VAULT_ID} --key first`" in said) is same
    assert (f"Run `servonaut vault rotate --vault {VAULT_ID}`." in said) is not same


_BOTH = pytest.mark.parametrize("on", [False, True], ids=["switch off", "switch on"])


@_BOTH
@pytest.mark.asyncio
@pytest.mark.parametrize("answer_after", ["none", "from before the change"])
async def test_no_removal_is_advised_where_no_list_from_after_the_change_was_read(
    tmp_path, monkeypatch, answer_after, on,
) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), on=on)
    send, changed, before = service.request_signed, [], copy.deepcopy(service.vault)

    async def request(method, path, **kwargs):
        if changed and answer_after == "none":
            raise ConnectionError("no route")
        if changed and method == "GET" and path.endswith(VAULT_ID):
            changed.append(path)
            return copy.deepcopy(before)
        answer = await send(method, path, **kwargs)
        changed.extend([path] if path.endswith("/rotate") else [])
        return answer

    monkeypatch.setattr(service, "request_signed", request)

    result = await service.rotation.rotate(VAULT_ID, ask=_Person(*[True] * 9))

    assert [key["label"] for key in result["reported_recovery_keys"]] == ["recovery"]
    said = rotation_summary(result)
    assert len(changed) == (1 if answer_after == "none" else 2)  # the old list was read
    assert "escrow remove" not in said
    assert f"before you remove anything. Run `servonaut vault escrow list --vault {VAULT_ID}`." in said


@_BOTH
@pytest.mark.asyncio
@pytest.mark.parametrize("listed", ["still", "with a field it does not use", "no more", "another"])
async def test_a_report_that_arrives_with_the_change_is_said_without_a_question(
    tmp_path, monkeypatch, listed, on,
) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_FIRST, "first"), on=on)
    service.vault["identities"][_OWNER_FIRST.identity_id] = _OWNER_FIRST.wire
    service.client._pins.approve_retired(_OWNER_FIRST.wire)
    send = service.request_signed

    async def request(method, path, **kwargs):
        answer = await send(method, path, **kwargs)
        if path.endswith("/rotate"):
            service.vault["identities"][_OWNER_FIRST.identity_id] = {
                **_OWNER_FIRST.wire, "trust_status": "compromised"}
            (row,) = service.vault["escrow"]
            service.vault["escrow"] = {
                "still": [row], "no more": [], "with a field it does not use": [{**row, "proof_public_key": "AA=="}],
                "another": [_escrow(OWNER, "first", secret=b"\x05" * 32)]}[listed]
        return answer

    monkeypatch.setattr(service, "request_signed", request)

    result = await service.rotation.rotate(VAULT_ID)

    (key,) = result["reported_recovery_keys"]
    assert (key["label"], bool(key["remove_command"]), "change_command" in key) == (
        "recovery", listed not in ("no more", "another"), listed in ("no more", "another"))


@_BOTH
@pytest.mark.asyncio
@pytest.mark.parametrize("value", [
    True, 5, "x", {"a": 1}, [None, 5, [], "x"], [{"user_id": []}, {}],
    [{"user_id": {}, "reason": [], "name": {}, "status": [], "identity": 3}],
    [{"user_id": 3, "reason": "unsupported_status", "name": 7}] * 2,
], ids=repr)
async def test_an_answer_of_another_shape_hides_nothing(tmp_path, monkeypatch, value, on) -> None:
    service = _vault(tmp_path, _escrow(_OWNER_BEFORE, "before"), on=on)
    send = service.request_signed

    async def request(method, path, **kwargs):
        answer = await send(method, path, **kwargs)
        return answer if not path.endswith("/rotate") else dict.fromkeys((
            "current_version", "retired_version", "items_rewrapped", "grants_created", "skipped_recipients",
            "skipped", "rotation"), value)

    monkeypatch.setattr(service, "request_signed", request)

    result = await service.rotation.rotate(VAULT_ID, ask=_Person(*[True] * 9))

    ssh = {**result, "vault_key_rotated": True, "members_skipped": result.get("skipped")}
    for said in (rotation_summary(result), vault_key_rotated_first(ssh), grant_summary([{**result, "accepted": []}])):
        assert 'The recovery key "recovery" opens the vault' in said


@pytest.mark.parametrize("value", [
    True, 5, "x", {"a": 1}, [None, 5, [], "x"], [{"user_id": [], "reason": {}, "name": []}]], ids=repr)
def test_rows_of_another_shape_stop_no_summary_of_a_run(value) -> None:
    run = {"vault": {"name": "Ops"}, "reported_recovery_keys": _rows("Safe"),
           **dict.fromkeys(("accepted", "skipped", "pending_confirmation"), value)}

    assert '"Safe" opens the vault' in grant_summary([run])


@_BOTH
@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["the service says this", True, [1], {"a": "b"}])
async def test_nothing_this_app_says_itself_is_taken_from_the_answer(tmp_path, monkeypatch, value, on) -> None:
    service = _vault(tmp_path, on=on)
    send = service.request_signed

    async def request(method, path, **kwargs):
        answer = await send(method, path, **kwargs)
        if not path.endswith("/rotate"):
            return answer
        return {**(answer or {}), "current_version": 2, **dict.fromkeys(_OWN_FINDINGS, value),
                **({} if isinstance(value, list) else {"skipped": value, "skipped_recipients": value})}

    monkeypatch.setattr(service, "request_signed", request)

    result = await service.rotation.rotate(VAULT_ID, ask=_Person(*[True] * 9))

    assert result["current_version"] == 2
    assert not [name for name in _OWN_FINDINGS if result.get(name) == value]
    # What stands under "skipped_recipients" is only ever counted.
    assert result.get("skipped") != value and "the service says this" not in rotation_summary(result)
    assert "the service says this" not in vault_key_rotated_first({**result, "vault_key_rotated": True})


def test_what_one_read_found_reported_stands_when_the_next_one_fails(tmp_path) -> None:
    service = _vault(tmp_path)
    answers = iter([{"noted"}, PermissionError(13, "Permission denied"), {"later"}])

    def reported(_vault, _identities):
        if isinstance(answer := next(answers), Exception):
            raise answer
        return answer

    service.client.roster = SimpleNamespace(reported=reported)
    listed = {"identities": {"listed": {"identity_id": "listed", "trust_status": "compromised"}}}

    found, unread = service.rotation._reported_by_now({"before"}, {}, listed, None, {})

    assert found == {"before", "noted", "listed", "later"} and unread


@pytest.mark.asyncio
@pytest.mark.parametrize("lasting", [False, True], ids=["once", "from then on"])
@pytest.mark.parametrize("on", [False, True], ids=["switch off", "switch on"])
async def test_a_key_change_is_reported_wherever_the_notes_fail_after_it(tmp_path, on, lasting) -> None:
    """Another recovery key stays, so that there is something to say about it afterwards."""
    for fail_at in range(200):
        service = _vault(tmp_path / str(fail_at), _escrow(OWNER, "stays"), on=on)
        load, reads = service.client._state.load, []

        def loading() -> dict:
            if service.rotations:
                reads.append(1)
                if len(reads) - 1 == fail_at or lasting and len(reads) > fail_at:
                    raise LocalStateError("the notes can't be read")
            return load()

        service.client._state.load = loading
        done = await service.rotation.rotate(VAULT_ID, ask=_Person(*[True] * 9) if on else None)

        assert done["current_version"] == 2 and "(now version 2)" in rotation_summary(done), fail_at
        if len(reads) <= fail_at:
            break
    else:
        pytest.fail("the notes are read more often than this test looks at")


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [ValueError("a sentence that could not be put together"),
                                     APIError(status=409, code="version_conflict", message="changed")],
                         ids=["error", "conflict"])
async def test_whatever_fails_after_a_key_change_neither_hides_nor_repeats_it(tmp_path, monkeypatch, failure) -> None:
    service = _vault(tmp_path, _escrow(OWNER, "stays"))

    def failing(*_args, **_kwargs) -> None:
        raise failure

    monkeypatch.setattr(rotation, "_add_left_out", failing)

    done = await service.rotation.rotate(VAULT_ID, ask=_Person(*[True] * 9))

    assert done["current_version"] == 2 and "The key was changed" in done["state_note"]
    assert len(service.rotations) == 1
