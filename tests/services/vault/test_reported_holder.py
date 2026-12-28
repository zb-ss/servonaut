"""A grant from a reported identity is opened only under the one narrow exception."""
from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from tests.services.vault.fake_state import FakeState, pins_of
from tests.format2_position import only_off, only_on
from servonaut.services.vault.reported_holder import reported_grant
from servonaut.services.vault import crypto
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.rotation import RotationService
from servonaut.services.vault.team_vault_client import (
    TeamVaultClient, VaultHolderReportedError, VaultKeyChangeDue, VaultKeyReportedError,
    VaultReportedHolderApprovalNeeded,
    VaultStateError,
)

VAULT_ID = "22222222-2222-4222-8222-222222222222"
SCOPE = "team:33333333-3333-4333-8333-333333333333"
OWNER_ID = "11111111-1111-4111-8111-111111111111"
FORMER_ID = "66666666-6666-4666-8666-666666666666"  # leak-guard:allow — neutral placeholder id
SAM_ID = "55555555-5555-4555-8555-555555555555"
ITEM_ID = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow — neutral placeholder id
SECRET = b"v" * 32
OWNER_SEED, OWNER_ENC = b"a" * 32, b"b" * 32
FORMER_SEED, SAM_SEED = b"c" * 32, b"e" * 32


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode()


def _identity(seed, enc, identity_id, user_id, *, grantable=True):
    sig, enc_public = crypto.public_from_seed(seed), crypto.x25519_public(enc)
    return {
        "identity_id": identity_id, "user_id": user_id, "grantable": grantable,
        "sig_public_key": _b64(sig), "enc_public_key": _b64(enc_public),
        "fingerprint": crypto.identity_fingerprint(sig, enc_public).hex(),
        "self_signature": _b64(crypto.self_signature(seed, identity_id, user_id, sig, enc_public)),
    }


OWNER = _identity(OWNER_SEED, OWNER_ENC, OWNER_ID, 1)
FORMER = _identity(FORMER_SEED, b"d" * 32, FORMER_ID, 1)
SAM = _identity(SAM_SEED, b"f" * 32, SAM_ID, 2, grantable=False)


def _version(number, previous, creator_id, seed, secret):
    public = crypto.x25519_public(secret)
    message = crypto.version_message(VAULT_ID, SCOPE, number, public, previous, creator_id)
    signature = crypto.sign(seed, message)
    return {
        "version": number, "public_key": _b64(public), "prev_hash": _b64(previous),
        "record_hash": _b64(crypto.record_hash(message, signature)),
        "creator_identity_id": creator_id, "signature": _b64(signature),
    }


def _grant(version=1, secret=SECRET, granter_id=SAM_ID, seed=SAM_SEED):
    sealed = crypto.seal(secret, crypto.x25519_public(OWNER_ENC))
    message = crypto.grant_message(
        VAULT_ID, SCOPE, version, crypto.x25519_public(secret), 1, OWNER_ID,
        bytes.fromhex(OWNER["fingerprint"]), sealed, granter_id,
    )
    return {
        "version": version, "sealed_private_key": _b64(sealed), "granter_identity_id": granter_id,
        "signature": _b64(crypto.sign(seed, message)),
    }


def _entry(user_id, role, identity, status, *, holds=False, **extra):
    return {
        "user_id": user_id, "role": role, "status": status, "identity": identity,
        "grant": {"version": 1} if holds else None, **extra,
    }


def _vault():
    return {
        "vault_id": VAULT_ID, "kind": "team", "scope": SCOPE, "name": "Ops", "current_version": 1,
        "versions": [_version(1, crypto.ZERO_HASH, FORMER_ID, FORMER_SEED, SECRET)],
        "identities": {OWNER_ID: OWNER, FORMER_ID: FORMER, SAM_ID: SAM},
        "roster": [
            _entry(1, "owner", OWNER, "awaiting_grant"),
            _entry(2, "admin", SAM, "identity_compromised", holds=True, display_name="Sam"),
        ],
        "my_grant": _grant(), "my_role": "owner",
    }


class _Computer:
    """One computer: its state file survives, the client does not."""

    def __init__(self, tmp_path, *, pinned=(FORMER,)) -> None:
        self.state_path = tmp_path / "vault" / "state.json"
        seen = pins_of(self.state_path)
        for identity in pinned:
            if identity is FORMER:
                seen.approve_retired(identity)
            else:
                seen.observe({**identity, "grantable": True})
        self.local = SimpleNamespace(
            identity_id=OWNER_ID, user_id=1, signing_seed=OWNER_SEED, encryption_secret_key=OWNER_ENC,
            fingerprint=OWNER["fingerprint"],
        )
        self.client = self.restart()

    def restart(self):
        self.client = TeamVaultClient(
            None, SimpleNamespace(identity=self.local), pins_of(self.state_path),
            VaultLocalState(self.state_path),
        )
        return self.client

    @property
    def pins(self) -> dict[str, str]:
        return dict(VaultLocalState(self.state_path).load()["identity_pins"])

    def note(self):
        return VaultLocalState(self.state_path).reported_grant_note(VAULT_ID)


def _approve(computer, vault):
    (pending,) = computer.client.access_blockers(vault)
    computer.client.approve_identity(vault, pending)
    return pending


def test_the_grant_opens_only_after_that_identity_was_approved(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    with pytest.raises(VaultReportedHolderApprovalNeeded):
        computer.client.open_my_grant(vault)
    pins = dict(computer.pins)

    pending = _approve(computer, vault)

    assert pending.reported and pending.fingerprint == SAM["fingerprint"]
    assert computer.client.open_my_grant(vault) == SECRET
    # Nothing is pinned: the note is the whole approval.
    assert computer.pins == pins
    assert computer.note()["fingerprint"] == SAM["fingerprint"]


@only_off("with format 2 on that pin opens the vault, for reading and for a key change")
def test_with_format_2_off_a_pin_from_before_is_not_enough(tmp_path):
    computer = _Computer(tmp_path, pinned=(FORMER, SAM))
    with pytest.raises(VaultReportedHolderApprovalNeeded):
        computer.client.open_my_grant(_vault())


@only_on("a pin from before the report opens the vault and allows nothing to be written")
def test_with_format_2_on_a_pin_from_before_opens_and_writes_nothing(tmp_path):
    computer, vault = _Computer(tmp_path, pinned=(FORMER, SAM)), _vault()

    assert computer.client.open_my_grant(vault) == SECRET

    with pytest.raises(VaultRefused, match="rotate it first"):
        computer.client.require_may_write(vault)


def _as_admin(vault):
    vault["roster"][0]["role"] = "admin"


def _another_holds(vault, role="admin"):
    other = _identity(b"g" * 32, b"h" * 32, "88888888-8888-4888-8888-888888888888", 3)  # leak-guard:allow
    vault["identities"][other["identity_id"]] = other
    vault["roster"].append(_entry(3, role, other, "granted", holds=True))


def _a_member_holds(vault):
    _another_holds(vault, "member")


def _granter_is_a_member(vault):
    vault["roster"][1]["role"] = "member"


def _granter_listed_twice(vault):
    vault["roster"].append(dict(vault["roster"][1]))


def _other_key_in_the_roster(vault):
    vault["roster"][1]["identity"] = {**SAM, "fingerprint": "0" * 64}


def _an_older_key(vault):
    vault["current_version"] = 2
    vault["versions"].append(_version(
        2, base64.b64decode(vault["versions"][0]["record_hash"]), FORMER_ID, FORMER_SEED, b"w" * 32,
    ))


@pytest.mark.parametrize("break_it, why", [
    (_as_admin, "only the team's owner"),
    (_another_holds, "somebody else still holds"),
    (_a_member_holds, "somebody else still holds"),
    (_granter_is_a_member, "can no longer give access"),
    (_granter_listed_twice, "can no longer give access"),
    (_other_key_in_the_roster, "can no longer give access"),
    (_an_older_key, "earlier vault key"),
])
def test_each_condition_alone_refuses_and_says_why(tmp_path, break_it, why):
    computer, vault = _Computer(tmp_path), _vault()
    break_it(vault)
    with pytest.raises(VaultHolderReportedError, match=why):
        computer.client.open_my_grant(vault)
    assert computer.client.access_blockers(vault) == []
    assert computer.note() is None


def test_an_approval_does_not_survive_a_change_that_ends_the_exception(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _approve(computer, vault)
    _another_holds(vault)
    with pytest.raises(VaultHolderReportedError):
        computer.client.open_my_grant(vault)


def test_two_reported_holders_are_handled_like_one(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _another_holds(vault)
    vault["roster"][-1]["status"] = "identity_compromised"
    _approve(computer, vault)
    assert computer.client.open_my_grant(vault) == SECRET


def test_a_member_who_was_not_reported_is_unaffected(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    vault["roster"][1]["status"] = "granted"
    vault["identities"][SAM_ID] = vault["roster"][1]["identity"] = {**SAM, "grantable": True}
    assert computer.client.open_my_grant(vault) == SECRET
    assert computer.note() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [False, None, "yes"])
async def test_only_a_plain_yes_to_the_shown_number_writes_the_note(tmp_path, answer):
    computer, vault, asked = _Computer(tmp_path), _vault(), []

    def approval(entry, safety_number, changed):
        asked.append((entry.reported_grant, entry["display_name"], safety_number))
        return answer

    await IdentityReview(computer.client).review(vault, computer.client.access_blockers(vault), approval)

    assert asked == [(True, "Sam", crypto.safety_number(bytes.fromhex(SAM["fingerprint"])))]
    assert computer.note() is None


def test_an_answer_about_another_number_is_not_accepted(tmp_path):
    from dataclasses import replace

    computer, vault = _Computer(tmp_path), _vault()
    (pending,) = computer.client.access_blockers(vault)
    with pytest.raises(VaultStateError):
        computer.client.approve_identity(vault, replace(pending, fingerprint="0" * 64))
    assert computer.note() is None


@pytest.mark.asyncio
async def test_the_vault_is_read_again_after_the_answer(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    changed = _vault()
    _another_holds(changed)
    computer.client.fetch_vault = AsyncMock(return_value=changed)

    with pytest.raises(VaultStateError, match="run it again|changed"):
        await IdentityReview(computer.client).review(
            vault, computer.client.access_blockers(vault), lambda *_args: True,
        )

    assert computer.note() is None


def _item(author, seed, item_id=ITEM_ID):
    item_key, payload = b"k" * 32, {"name": "token", "notes": "", "value": "opaque"}
    nonce, ciphertext = crypto.encrypt_item(
        item_key, json.dumps(payload).encode(), crypto.item_aad(VAULT_ID, item_id, "secret", 1),
    )
    wrapped = crypto.seal(item_key, crypto.x25519_public(SECRET))
    author_id = author["identity_id"]
    return {
        "item_id": item_id, "type": "secret", "revision": 1, "key_version": 1,
        "nonce": _b64(nonce), "ciphertext": _b64(ciphertext), "ciphertext_sha256": _b64(crypto.sha256(ciphertext)),
        "public_fingerprint": None, "author_identity_id": author_id,
        "content_signature": _b64(crypto.sign(seed, crypto.item_content_message(
            VAULT_ID, item_id, "secret", 1, nonce, ciphertext, None, author_id))),
        "wrapped_item_key": _b64(wrapped), "wrapper_identity_id": author_id,
        "wrap_signature": _b64(crypto.sign(seed, crypto.item_wrap_message(
            VAULT_ID, item_id, 1, 1, wrapped, ciphertext, author_id))),
    }


def _wrapped_by(item, identity, seed):
    """*item* with its item key wrapped and signed again by *identity*."""
    again = _item(identity, seed)
    wrapped = base64.b64decode(again["wrapped_item_key"])
    ciphertext = base64.b64decode(item["ciphertext"])
    item = {**item, "wrapped_item_key": again["wrapped_item_key"], "wrapper_identity_id": identity["identity_id"]}
    item["wrap_signature"] = _b64(crypto.sign(seed, crypto.item_wrap_message(
        VAULT_ID, ITEM_ID, 1, 1, wrapped, ciphertext, identity["identity_id"])))
    return item


def test_items_saved_under_that_identity_are_read_as_before(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _approve(computer, vault)
    items = VaultItemService(None, computer.client)

    assert items.read_item(vault, _item(FORMER, FORMER_SEED))["value"] == "opaque"
    second = _item(SAM, SAM_SEED, item_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc")  # leak-guard:allow
    assert items.read_item(vault, second)["value"] == "opaque"


def test_a_re_wrap_signed_with_it_makes_no_item_trusted(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _approve(computer, vault)
    # Written by somebody whom nothing here vouches for.
    stranger = _identity(b"s" * 32, b"t" * 32, "99999999-9999-4999-8999-999999999999", 9)  # leak-guard:allow
    orphan = _wrapped_by(_item(stranger, b"s" * 32), SAM, SAM_SEED)

    with pytest.raises(VaultStateError):
        VaultItemService(None, computer.client).read_item(vault, orphan)


def test_a_version_signed_with_it_is_refused(tmp_path):
    computer, newer = _Computer(tmp_path), _vault()
    newer["current_version"] = 2
    newer["versions"].append(_version(
        2, base64.b64decode(newer["versions"][0]["record_hash"]), SAM_ID, SAM_SEED, b"w" * 32,
    ))
    newer["my_grant"] = _grant(2, b"w" * 32)

    newer["team"] = {"slug": "web"}

    with pytest.raises(VaultKeyReportedError) as refused:
        computer.client.open_my_grant(newer)

    # Not a dead end: it says what is left to do.
    for said in ("Ask another owner or admin who still has access", "contact support at https://",
                 "keep the vault until then"):
        assert said in str(refused.value)
    # A team has one vault and it cannot be removed, so no command makes another.
    assert "vault create" not in str(refused.value)
    assert computer.note() is None


def test_its_grant_to_anybody_but_the_owner_is_refused(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _as_admin(vault)
    with pytest.raises(VaultHolderReportedError, match="only the team's owner"):
        computer.client.open_my_grant(vault)


def test_a_recovery_key_registered_with_it_gets_no_vault_key(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _approve(computer, vault)
    enc_key = crypto.x25519_public(b"r" * 32)
    escrow_id = "99999999-9999-4999-8999-999999999999"  # leak-guard:allow — neutral placeholder id
    vault["escrow"] = [{
        "escrow_id": escrow_id, "label": "Theirs", "enc_public_key": _b64(enc_key), "owner_identity_id": SAM_ID,
        "signature": _b64(crypto.sign(SAM_SEED, crypto.escrow_message(VAULT_ID, escrow_id, enc_key, "Theirs", SAM_ID))),
    }]

    assert RotationService(computer.client, None)._checked_escrows(vault, computer.local) == []


@pytest.mark.asyncio
async def test_after_a_restart_the_vault_opens_and_takes_no_writes(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _approve(computer, vault)
    client = computer.restart()
    client._signed = AsyncMock(side_effect=AssertionError("nothing may be sent"))
    client.get_vault = AsyncMock(return_value=vault)

    assert client.open_my_grant(vault) == SECRET
    items = VaultItemService(None, client)
    with pytest.raises(VaultKeyChangeDue, match=f"vault rotate --vault {VAULT_ID}"):
        await items.write_item(VAULT_ID, ITEM_ID, "secret", {"name": "n", "notes": "", "value": "v"},
                               expected_revision=0)
    with pytest.raises(VaultKeyChangeDue):
        await items.delete_item(VAULT_ID, ITEM_ID, 1)
    run = await GrantProcessor(client).process_auto_grants(vault, approval=lambda *_args: True)
    assert run["accepted"] == []


def _changed(vault, creator_secret=b"w" * 32):
    """The same vault one key change later, made with the owner's identity."""
    previous = base64.b64decode(vault["versions"][-1]["record_hash"])
    newer = {**vault, "current_version": 2, "versions": [
        *vault["versions"], _version(2, previous, OWNER_ID, OWNER_SEED, creator_secret),
    ]}
    newer["my_grant"] = _grant(2, creator_secret, OWNER_ID, OWNER_SEED)
    return newer


def test_the_note_goes_once_a_newer_key_of_this_person_was_verified(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _approve(computer, vault)

    # Changed by this person, on this computer or another one of theirs.
    computer.restart().verify_vault(_changed(vault))

    assert computer.note() is None
    assert computer.client.confirmed_access(VAULT_ID) == set()
    computer.client.require_no_key_change_due(VAULT_ID)


def test_a_newer_version_made_by_somebody_else_does_not_settle_the_note(tmp_path):
    computer, vault = _Computer(tmp_path), _vault()
    _approve(computer, vault)
    previous = base64.b64decode(vault["versions"][-1]["record_hash"])
    newer = {**vault, "current_version": 2, "versions": [
        *vault["versions"], _version(2, previous, FORMER_ID, FORMER_SEED, b"w" * 32),
    ]}

    computer.client.verify_vault(newer)

    assert computer.note() is not None and computer.client.confirmed_access(VAULT_ID) is None
    with pytest.raises(VaultKeyChangeDue):
        computer.client.require_no_key_change_due(VAULT_ID)


def test_without_a_terminal_nothing_is_accepted(monkeypatch):
    from servonaut.cli import vault as cli_vault
    from servonaut.services.vault.display import IdentityApprovalRequest

    monkeypatch.setattr(cli_vault.sys, "stdin", SimpleNamespace(isatty=lambda: False, readline=lambda: "y\n"))
    request = IdentityApprovalRequest(user_id=2, reported_grant=True)

    assert cli_vault._confirm_member_sas(request, "1234", True) is False


def test_the_items_of_that_identity_are_counted_and_at_most_five_named():
    from servonaut.services.vault.reported_holder import saved_under, saved_under_sentence

    rows = [{"item_id": f"id-{number}", "type": "secret", "author_identity_id": SAM_ID} for number in range(7)]
    rows.append({"item_id": "gone", "type": "secret", "author_identity_id": SAM_ID, "deleted": True})
    rows.append({"item_id": "mine", "type": "secret", "author_identity_id": OWNER_ID})

    sentence = saved_under_sentence(saved_under(rows, SAM_ID, {"id-0": "Deploy key"}))

    assert sentence.startswith("7 items were last saved") and "Deploy key, secret id-1" in sentence
    assert "secret id-4 and 2 more" in sentence and "mine" not in sentence and "gone" not in sentence
    assert saved_under_sentence([]) is None


def test_the_warning_says_the_items_cannot_be_vouched_for():
    from servonaut.services.vault.display import IdentityApprovalRequest, member_approval_lines

    request = IdentityApprovalRequest(user_id=2, reported_grant=True, display_name="Sam")
    lines = " ".join(member_approval_lines(request, "1234", True))

    assert "this computer can't tell whether Sam saved them. Check them before you use them." in lines


def _verdict(vault, user_id=1):
    return reported_grant(
        vault, user_id=user_id, note=None,
        fingerprint_of=lambda identity: bytes.fromhex(identity["fingerprint"]),
    )


def test_a_key_that_identity_made_is_refused_by_the_judgement_itself():
    vault = _vault()
    vault["versions"][0]["creator_identity_id"] = SAM_ID

    refusal = _verdict(vault).refusal

    assert "changed with that identity" in refusal and "contact support at https://" in refusal


@pytest.mark.parametrize("change, says", [
    (lambda vault: vault["roster"][1].update(role="member"), "can no longer give access"),
    (lambda vault: vault["my_grant"].update(version=0), "earlier vault key"),
    (lambda vault: vault.update(kind="personal"), "only the team's owner"),
])
def test_every_refusal_says_what_to_do_next(change, says):
    vault = _vault()
    change(vault)

    refusal = _verdict(vault).refusal

    assert says in refusal and "ask " in refusal.lower()
