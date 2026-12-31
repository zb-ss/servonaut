"""A key rotation, end to end, for the items a vault holds: real keys and signatures, a small fake service."""
from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import hashlib
import hmac
import json
from types import SimpleNamespace
from typing import Any

import pytest

from tests.format2_position import SWITCHED_ON, only_off, only_on
from servonaut.cli import vault as cli_vault
from servonaut.services.api_client import ClientUpdateRequiredError, APIError, RateLimitedError
from servonaut.services.vault import crypto
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import (
    VAULT_KEY_ROTATED_FIRST,
    grant_summary,
    reported_recovery_keys_sentence,
    rotation_summary,
    vault_key_rotated_first,
)
from servonaut.services.vault.errors import VaultUserError, vault_failure_reason
from servonaut.services.vault.grant_processor import GrantProcessor
from servonaut.services.vault.identity_review import IdentityReview
from servonaut.services.vault.recovery_keys import keys_of_reported_identities
from servonaut.services.vault.reported_holder import reported_identity_ids
from servonaut.services.vault.items import CONFIG_KEY_ID_LABEL, VaultItemService
from servonaut.services.vault.local_state import LocalStateError
from servonaut.services.vault.roster_pins import RosterPins
from servonaut.services.vault.rotation import RotationService, _ReadWaits
from tests.services.vault.fake_state import FakeState
from servonaut.services.vault.team_vault_client import (
    TeamVaultClient,
    VaultIdentityApprovalNeeded,
    VaultRotationBlockedError,
    VaultStateError,
)

# Synthetic ids.
VAULT_ID = "22222222-2222-4222-8222-222222222222"  # leak-guard:allow
ITEM_ID = "77777777-7777-4777-8777-777777777777"  # leak-guard:allow
OTHER_ITEM_ID = "99999999-9999-4999-8999-999999999999"  # leak-guard:allow
UNLISTED_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"  # leak-guard:allow
TEAM_SCOPE = "team:33333333-3333-4333-8333-333333333333"  # leak-guard:allow
VAULT_KEY = b"v" * 32
LIST_FIELDS = (
    "item_id", "type", "revision", "key_version", "public_fingerprint", "ciphertext_sha256",
    "author_identity_id", "wrapper_identity_id", "wrapped_item_key", "wrap_signature",
)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


class _Person:
    """A vault identity with its private halves."""

    def __init__(self, user_id: int, letter: str, identity_id: str) -> None:
        self.user_id, self.identity_id = user_id, identity_id
        self.signing_seed = letter.encode() * 32
        self.encryption_secret_key = letter.upper().encode() * 32
        signing = crypto.public_from_seed(self.signing_seed)
        self.encryption_public = crypto.x25519_public(self.encryption_secret_key)
        raw = crypto.identity_fingerprint(signing, self.encryption_public)
        self.fingerprint = raw.hex()
        self.wire = {
            "identity_id": identity_id, "user_id": user_id, "grantable": True,
            "sig_public_key": _b64(signing), "enc_public_key": _b64(self.encryption_public),
            "fingerprint": self.fingerprint,
            "self_signature": _b64(crypto.self_signature(
                self.signing_seed, identity_id, user_id, signing, self.encryption_public)),
        }


OWNER = _Person(1, "a", "11111111-1111-4111-8111-111111111111")  # leak-guard:allow
ADMIN = _Person(2, "c", "44444444-4444-4444-8444-444444444444")  # leak-guard:allow
MEMBER = _Person(3, "e", "55555555-5555-4555-8555-555555555555")  # leak-guard:allow


def _item(author: _Person, *, scope_vault: str = VAULT_ID, item_id: str = ITEM_ID, wrapper: _Person | None = None,
          item_type: str = "secret") -> dict:
    wrapper = wrapper or author
    item_key = b"k" * 32
    plain = json.dumps({"name": "token", "notes": "", "value": "opaque"}).encode()
    nonce, ciphertext = crypto.encrypt_item(item_key, plain, crypto.item_aad(scope_vault, item_id, item_type, 1))
    wrapped = crypto.seal(item_key, crypto.x25519_public(VAULT_KEY))
    return {
        "item_id": item_id, "type": item_type, "revision": 1, "key_version": 1, "public_fingerprint": None,
        "nonce": _b64(nonce), "ciphertext": _b64(ciphertext), "ciphertext_sha256": _b64(crypto.sha256(ciphertext)),
        "author_identity_id": author.identity_id,
        "content_signature": _b64(crypto.sign(author.signing_seed, crypto.item_content_message(
            scope_vault, item_id, item_type, 1, nonce, ciphertext, None, author.identity_id))),
        "wrapped_item_key": _b64(wrapped), "wrapper_identity_id": wrapper.identity_id,
        "wrap_signature": _b64(crypto.sign(wrapper.signing_seed, crypto.item_wrap_message(
            scope_vault, item_id, 1, 1, wrapped, ciphertext, wrapper.identity_id))),
    }


class _Service:
    """One vault behind ``request_signed``: it keeps what a rotation sends, as the real service does."""

    def __init__(self, items: list[dict], *, kind: str = "team", creator: _Person = OWNER,
                 people: tuple[_Person, ...] = (OWNER, ADMIN, MEMBER), signed_rows: bool = False,
                 vault_id: str = VAULT_ID) -> None:
        self.items = {item["item_id"]: item for item in items}
        #: Whom the service says it made no grant for.
        self.skips: Any = []
        self.signed_rows, self.fetched, self.rotations = signed_rows, [], []
        self.posts, self.deletes, self.listed = [], [], 0
        self.revisions: dict[str, int] = {}
        self.vault_id = vault_id
        scope = TEAM_SCOPE if kind == "team" else "user:1"
        public = crypto.x25519_public(VAULT_KEY)
        message = crypto.version_message(vault_id, scope, 1, public, crypto.ZERO_HASH, creator.identity_id)
        signature = crypto.sign(creator.signing_seed, message)
        team = kind == "team"
        roles = {OWNER: "owner", ADMIN: "admin", MEMBER: "member"}
        self.vault = {
            "vault_id": vault_id, "kind": kind, "my_role": "owner", "scope": scope, "current_version": 1,
            "owner_user_id": None if team else 1,
            "versions": [{
                "version": 1, "public_key": _b64(public), "prev_hash": _b64(crypto.ZERO_HASH),
                "record_hash": _b64(crypto.record_hash(message, signature)),
                "creator_identity_id": creator.identity_id, "signature": _b64(signature),
            }],
            "identities": {person.identity_id: person.wire for person in people} if team else {},
            "roster": [
                {"user_id": person.user_id, "role": roles[person], "status": "granted", "identity": person.wire}
                for person in people
            ] if team else [],
        }
        sealed = crypto.seal(VAULT_KEY, OWNER.encryption_public)
        self.vault["my_grant"] = {
            "version": 1, "sealed_private_key": _b64(sealed), "granter_identity_id": OWNER.identity_id,
            "signature": _b64(crypto.sign(OWNER.signing_seed, crypto.grant_message(
                vault_id, scope, 1, public, 1, OWNER.identity_id, bytes.fromhex(OWNER.fingerprint), sealed,
                OWNER.identity_id))),
        }
        self.pins: dict[str, str] = {}
        state = {"vault_heads": {}, "item_revisions": self.revisions}
        store = SimpleNamespace(identity=OWNER, signer=lambda: "device")
        self.client = TeamVaultClient(self, store, RosterPins(lambda: self.pins, self._save_pins), FakeState(
            state, pins=lambda: self.pins,
            ask_before_access=lambda _vault: None,
            record_item_revision=lambda _item, _revision: None, record_vault_head=lambda *_, **__: None))
        self.item_service = VaultItemService(self, self.client)
        self.rotation = RotationService(self.client, self.item_service)

    def _save_pins(self, pins: dict[str, str]) -> None:
        self.pins = dict(pins)

    def leaves(self, person: _Person) -> None:
        """*person* leaves the team: off the roster, still listed because items name them."""
        self.vault["roster"] = [row for row in self.vault["roster"] if row["user_id"] != person.user_id]

    async def request_signed(self, method, path, *, json=None, device=None, **_kwargs):
        route = path.split("?")[0]
        if method == "POST":
            self.posts.append(route)
        if route.endswith("/rotate"):
            return self._rotate(json)
        if method == "DELETE":
            item_id = route.rsplit("/", 1)[1]
            self.deletes.append((item_id, json))
            del self.items[item_id]
            return {"item_id": item_id, "revision": json["revision"]}
        if route.endswith("/items"):
            self.listed += 1
            fields = LIST_FIELDS + (("nonce", "content_signature") if self.signed_rows else ())
            rows = [{key: item[key] for key in fields if key in item} for item in self.items.values()]
            return {"data": copy.deepcopy(rows), "meta": {"next_cursor": None}}
        if "/items/" in route:
            self.fetched.append(route.rsplit("/", 1)[1])
            return copy.deepcopy(self.items[self.fetched[-1]])
        return copy.deepcopy(self.vault)

    def _rotate(self, body: dict) -> dict:
        self.rotations.append(body)
        version = {**body["version"], "creator_identity_id": OWNER.identity_id}
        message = crypto.version_message(
            self.vault_id, self.vault["scope"], 2, base64.b64decode(version["public_key"]),
            base64.b64decode(version["prev_hash"]), OWNER.identity_id)
        version["record_hash"] = _b64(crypto.record_hash(message, base64.b64decode(version["signature"])))
        self.vault["versions"].append(version)
        self.vault["current_version"] = 2
        own = next(grant for grant in body["grants"] if grant["recipient_identity_id"] == OWNER.identity_id)
        self.vault["my_grant"] = {**own, "version": 2, "granter_identity_id": OWNER.identity_id}
        for row in body["item_rewraps"]:
            self.items[row["item_id"]].update(
                key_version=2, wrapped_item_key=row["wrapped_item_key"], wrap_signature=row["wrap_signature"],
                wrapper_identity_id=OWNER.identity_id)
        return {"current_version": 2, "skipped_recipients": self.skips}

    async def read(self, item_id: str = ITEM_ID) -> str:
        vault = await self.client.get_vault(self.vault_id)
        return self.item_service.read_item(vault, self.items[item_id])["value"]


def _wrong_content(item: dict) -> dict:
    return {**item, "content_signature": _b64(b"\x01" * 64)}


def _wrong_wrap(item: dict) -> dict:
    return {**item, "wrap_signature": _b64(b"\x01" * 64)}


def _unlisted_author(item: dict) -> dict:
    return {**item, "author_identity_id": UNLISTED_ID}


def _unlisted_wrapper(item: dict) -> dict:
    return {**item, "wrapper_identity_id": UNLISTED_ID}


def _malformed(item: dict) -> dict:
    return {**item, "content_signature": "not base64"}


def _other_hash(item: dict) -> dict:
    return {**item, "ciphertext_sha256": _b64(b"\x02" * 32)}


CHANGES = [_wrong_content, _wrong_wrap, _unlisted_author, _unlisted_wrapper, _malformed, _other_hash]


@pytest.mark.asyncio
@pytest.mark.parametrize("signed_rows", [False, True], ids=["fetched", "listed"])
@pytest.mark.parametrize("change", CHANGES, ids=lambda change: change.__name__.strip("_"))
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_rotation_names_an_item_whose_signatures_do_not_match(kind, change, signed_rows) -> None:
    author = MEMBER if kind == "team" else OWNER
    good = _item(author, item_id=OTHER_ITEM_ID)
    service = _Service([good, change(_item(author))], kind=kind, signed_rows=signed_rows)

    with pytest.raises(VaultRotationBlockedError, match=ITEM_ID) as stopped:
        await service.rotation.rotate(VAULT_ID)

    assert service.rotations == []
    assert vault_failure_reason(stopped.value) == str(stopped.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("signed_rows", [False, True], ids=["fetched", "listed"])
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_rotation_keeps_items_readable(kind, signed_rows) -> None:
    author = MEMBER if kind == "team" else OWNER
    service = _Service([_item(author)], kind=kind, signed_rows=signed_rows)

    await service.rotation.rotate(VAULT_ID)

    assert len(service.rotations) == 1
    assert await service.read() == "opaque"
    # A second rotation checks what the first one wrote.
    assert service.items[ITEM_ID]["key_version"] == 2


@pytest.mark.asyncio
async def test_rotation_needs_no_item_fetch_when_the_list_carries_both_signatures() -> None:
    listed = _Service([_item(MEMBER)], signed_rows=True)
    await listed.rotation.rotate(VAULT_ID)
    assert listed.fetched == []

    plain = _Service([_item(MEMBER)])
    await plain.rotation.rotate(VAULT_ID)
    assert plain.fetched == [ITEM_ID]


@only_off("with format 2 on a person is asked about such an item first")
@pytest.mark.asyncio
@pytest.mark.parametrize("leaver", [ADMIN, MEMBER], ids=["admin", "member"])
async def test_rotation_after_the_author_left_keeps_their_items(leaver) -> None:
    service = _Service([_item(leaver)])
    await service.client.get_vault(VAULT_ID)  # this computer has seen the team
    service.leaves(leaver)

    await service.rotation.rotate(VAULT_ID)

    assert await service.read() == "opaque"


@only_on("an item of someone who left, never read here, is kept only on a person's yes")
@pytest.mark.asyncio
@pytest.mark.parametrize("leaver", [ADMIN, MEMBER], ids=["admin", "member"])
async def test_an_unread_item_of_someone_who_left_is_asked_about(leaver) -> None:
    service = _Service([_item(leaver)])
    await service.client.get_vault(VAULT_ID)
    service.leaves(leaver)

    with pytest.raises(VaultRotationBlockedError, match="whether to keep"):
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == []

    await service.rotation.rotate(VAULT_ID, ask=lambda _question: True)
    assert await service.read() == "opaque"


@pytest.mark.asyncio
async def test_rotation_accepts_an_earlier_author_whose_item_a_current_admin_wrapped() -> None:
    service = _Service([_item(MEMBER, wrapper=ADMIN)])
    service.leaves(MEMBER)  # before this computer ever saw them

    await service.rotation.rotate(VAULT_ID)

    assert await service.read() == "opaque"


@only_off("with format 2 on the question is whether to keep the item")
@pytest.mark.asyncio
async def test_rotation_asks_to_approve_a_former_member_this_computer_never_saw() -> None:
    service = _Service([_item(MEMBER)])
    service.leaves(MEMBER)

    assert await _refused(service) == (
        f"Key rotation did not run: vault item {ITEM_ID} was saved by somebody who is no longer in this team "
        "and whose identity this computer never approved. Approve that identity's safety number with Process "
        "grants or `servonaut vault grants process`, then rotate again."
    )

    service.client._pins.approve_retired(MEMBER.wire)
    await service.rotation.rotate(VAULT_ID)
    assert await service.read() == "opaque"


@only_on("a yes keeps the item without approving its author")
@pytest.mark.asyncio
async def test_an_earlier_author_this_computer_never_saw_is_asked_about() -> None:
    service = _Service([_item(MEMBER)])
    service.leaves(MEMBER)

    with pytest.raises(VaultRotationBlockedError, match="whether to keep"):
        await service.rotation.rotate(VAULT_ID)
    await service.rotation.rotate(VAULT_ID, ask=lambda _question: True)

    assert await service.read() == "opaque"
    assert not service.client._pins.is_pinned(MEMBER.wire)


@pytest.mark.asyncio
async def test_rotation_refuses_an_answer_about_another_item() -> None:
    service = _Service([_item(MEMBER)])
    service.items[ITEM_ID] = _item(MEMBER, item_id=OTHER_ITEM_ID)
    service.item_service.list_items = lambda *_args, **_kwargs: _answer(
        {"data": [{**{key: service.items[ITEM_ID][key] for key in LIST_FIELDS}, "item_id": ITEM_ID}], "meta": {}})

    with pytest.raises(VaultRotationBlockedError, match=ITEM_ID):
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == []


async def _answer(value: dict) -> dict:
    return value


@pytest.mark.asyncio
async def test_rotation_keeps_an_approved_authors_item_when_the_wrapping_admin_has_a_new_identity() -> None:
    service = _Service([_item(MEMBER, wrapper=ADMIN)])
    service.client._pins.observe(_Person(2, "g", OTHER_ITEM_ID).wire)  # the admin's identity known here is another one

    await service.rotation.rotate(VAULT_ID)

    assert await service.read() == "opaque"


@pytest.mark.asyncio
async def test_a_rotation_by_someone_else_meanwhile_is_not_reported_as_a_bad_item() -> None:
    service = _Service([{**_item(MEMBER), "key_version": 2}])

    # Switched on, an item that stays ahead of the vault over two reads is named.
    said = (f"item {ITEM_ID} is listed with a newer vault key than the vault itself" if SWITCHED_ON
            else "changed at the same moment")
    with pytest.raises(VaultStateError, match=said) as stopped:
        await service.rotation.rotate(VAULT_ID)
    assert not isinstance(stopped.value, VaultRotationBlockedError)
    assert service.rotations == []


@pytest.mark.asyncio
@pytest.mark.parametrize("code", ["version_conflict", "item_set_changed"])
@pytest.mark.parametrize(("refusals", "rotated"), [(1, True), (2, False)])
async def test_a_vault_that_changed_meanwhile_is_tried_once_more_and_then_said_plainly(
    monkeypatch, code, refusals, rotated,
) -> None:
    service = _Service([_item(MEMBER)])
    real, attempts = service.rotation._rotate_once, []

    async def rotate_once(*args, **kwargs):
        attempts.append(1)
        if len(attempts) <= refusals:
            raise APIError(code=code, message="Conflict", status=409)
        return await real(*args, **kwargs)

    monkeypatch.setattr(service.rotation, "_rotate_once", rotate_once)

    if rotated:
        await service.rotation.rotate(VAULT_ID)
    else:
        with pytest.raises(VaultStateError) as stopped:
            await service.rotation.rotate(VAULT_ID)
        assert vault_failure_reason(stopped.value).startswith("the vault changed at the same moment")
    assert len(attempts) == 2
    assert len(service.rotations) == int(rotated)


@pytest.mark.asyncio
async def test_a_change_that_was_made_is_reported_though_the_notes_cannot_be_read_after_it(monkeypatch) -> None:
    service = _Service([_item(MEMBER)])
    due = service.client.key_change_due

    def unreadable(vault_id: str) -> bool:
        if service.rotations:
            raise LocalStateError("the notes can't be read")
        return due(vault_id)

    monkeypatch.setattr(service.client, "key_change_due", unreadable)

    done = await service.rotation.rotate(VAULT_ID)

    assert done["current_version"] == 2 and len(service.rotations) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("item_type", ["ssh_key", "break_glass", "secret", "host_pins"])
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_the_refusal_names_the_command_that_removes_the_item(kind, item_type) -> None:
    author = MEMBER if kind == "team" else OWNER
    service = _Service([{**_item(author), "type": item_type, "content_signature": _b64(b"\x01" * 64)}], kind=kind)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)

    ask = " Ask your team who saved it." if kind == "team" else ""
    assert str(stopped.value) == (
        f"Key rotation did not run: vault item {ITEM_ID} could not be verified on this computer. "
        f"Nothing was changed.{ask} If nobody needs it, remove it with "
        f"`servonaut vault delete {ITEM_ID} --vault {VAULT_ID} --unverified`, then rotate again."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["team", "personal"])
@pytest.mark.parametrize("item_type", ["memory_key", "config_sync_key"])
async def test_the_refusal_for_a_servonaut_key_points_to_a_bug_report(kind, item_type) -> None:
    service = _Service([{**_item(OWNER), "type": item_type, "content_signature": _b64(b"\x01" * 64)}], kind=kind)

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)
    assert "Report a bug" in str(stopped.value)
    assert "vault delete" not in str(stopped.value)


def _limited(retry_after: str | None) -> RateLimitedError:
    error = RateLimitedError(status=429, code="rate_limited", message="Slow down")
    error.response_headers = {} if retry_after is None else {"retry-after": retry_after}
    return error


@pytest.mark.asyncio
@pytest.mark.parametrize(("retry_after", "waited"), [("7", 7.0), (None, 15.0)])
async def test_rotation_waits_when_the_service_limits_item_reads(monkeypatch, retry_after, waited) -> None:
    service, waits = _Service([_item(MEMBER)]), []
    read = service.item_service.get_item

    async def limited_once(vault_id, item_id):
        if not waits:
            raise _limited(retry_after)
        return await read(vault_id, item_id)

    async def sleep(seconds):
        if seconds:  # a zero sleep only gives way to other tasks
            waits.append(seconds)

    monkeypatch.setattr(service.item_service, "get_item", limited_once)
    monkeypatch.setattr("servonaut.services.vault.rotation.asyncio.sleep", sleep)

    await service.rotation.rotate(VAULT_ID)

    assert waits == [waited]
    assert await service.read() == "opaque"


def _limit_reads(monkeypatch, service: _Service, retry_after: str | None, times: int) -> list[float]:
    """Refuse each item read *times* times before answering; returns the waits."""
    waits: list[float] = []
    seen: dict[str, int] = {}
    read = service.item_service.get_item

    async def limited(vault_id, item_id):
        seen[item_id] = seen.get(item_id, 0) + 1
        if seen[item_id] <= times:
            raise _limited(retry_after)
        return await read(vault_id, item_id)

    async def sleep(seconds):
        if seconds:  # a zero sleep only gives way to other tasks
            waits.append(seconds)

    monkeypatch.setattr(service.item_service, "get_item", limited)
    monkeypatch.setattr("servonaut.services.vault.rotation.asyncio.sleep", sleep)
    return waits


@pytest.mark.asyncio
@pytest.mark.parametrize(("retry_after", "waits_expected"), [
    ("0", [1.0] * 5),
    ("10", [10.0] * 5),
])
async def test_rotation_waits_as_often_as_its_budget_allows(monkeypatch, retry_after, waits_expected) -> None:
    service = _Service([_item(MEMBER)])
    waits = _limit_reads(monkeypatch, service, retry_after, 5)

    await service.rotation.rotate(VAULT_ID)

    assert waits == waits_expected
    assert len(service.rotations) == 1


@pytest.mark.asyncio
async def test_rotation_shares_one_wait_budget_between_all_its_reads(monkeypatch) -> None:
    ids = [f"{number:08d}-0000-4000-8000-000000000000" for number in range(1, 9)]
    service = _Service([_item(MEMBER, item_id=item_id) for item_id in ids])
    waits = _limit_reads(monkeypatch, service, "90", 1)

    with pytest.raises(RateLimitedError):
        await service.rotation.rotate(VAULT_ID)

    assert waits == [90.0] * 4  # the fifth wait is longer than the 60 s left
    assert service.rotations == []


@pytest.mark.asyncio
async def test_rotation_waits_when_the_service_limits_the_item_list(monkeypatch) -> None:
    service, waits = _Service([_item(MEMBER)]), []
    listing = service.item_service.list_items

    async def limited_once(*args, **kwargs):
        if not waits:
            raise _limited("3")
        return await listing(*args, **kwargs)

    async def sleep(seconds):
        if seconds:  # a zero sleep only gives way to other tasks
            waits.append(seconds)

    monkeypatch.setattr(service.item_service, "list_items", limited_once)
    monkeypatch.setattr("servonaut.services.vault.rotation.asyncio.sleep", sleep)

    await service.rotation.rotate(VAULT_ID)

    assert waits == [3.0]


NEWCOMER = _Person(9, "n", "cccccccc-cccc-4ccc-8ccc-cccccccccccc")  # leak-guard:allow


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "vault_kind"), [("personal", "team"), ("personal", None), ("team", "personal")])
async def test_a_vault_label_that_disagrees_with_its_signed_scope_is_refused(kind, vault_kind) -> None:
    service = _Service([], kind=kind)
    service.vault["kind"] = vault_kind

    with pytest.raises(VaultStateError, match="scope"):
        await service.client.get_vault(VAULT_ID)


@pytest.mark.asyncio
async def test_a_team_vault_without_a_label_is_accepted() -> None:
    service = _Service([])
    del service.vault["kind"]

    await service.client.get_vault(VAULT_ID)


def _personal_answer_with_members(service: _Service) -> dict:
    service.vault.update(
        identities={OWNER.identity_id: OWNER.wire, NEWCOMER.identity_id: NEWCOMER.wire},
        roster=[{"user_id": person.user_id, "role": "owner", "status": status, "identity": person.wire}
                for person, status in ((OWNER, "granted"), (NEWCOMER, "awaiting_grant"))],
    )
    return service.vault


@pytest.mark.asyncio
async def test_a_personal_vault_is_rotated_for_its_owner_only() -> None:
    service = _Service([_item(OWNER)], kind="personal")
    _personal_answer_with_members(service)
    service.vault["roster"][1]["status"] = "awaiting_approval"
    asked = []

    await service.rotation.rotate(VAULT_ID, approval=lambda *args: asked.append(args) or True)

    assert [grant["recipient_identity_id"] for grant in service.rotations[0]["grants"]] == [OWNER.identity_id]
    assert service.rotations[0]["escrow_grants"] == []
    assert asked == []
    assert service.posts == [f"/api/v1/vaults/{VAULT_ID}/rotate"]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["awaiting_grant", "awaiting_approval"])
async def test_nothing_is_granted_in_a_personal_vault(status) -> None:
    service = _Service([], kind="personal")
    _personal_answer_with_members(service)
    service.vault["roster"][1]["status"] = status
    asked = []

    run = await GrantProcessor(service.client).process_auto_grants(
        service.vault, approval=lambda *args: asked.append(args) or True)

    assert (run["accepted"], run["skipped"], run["pending_confirmation"]) == ([], [], [])
    assert asked == [] and service.posts == []


@pytest.mark.asyncio
@pytest.mark.parametrize("other", [
    _Person(1, "z", OWNER.identity_id), _Person(8, "a", OWNER.identity_id),
], ids=["keys", "user"])
async def test_an_entry_that_differs_from_the_local_identity_is_refused(other) -> None:
    service = _Service([])
    service.vault["identities"][OWNER.identity_id] = other.wire

    with pytest.raises(VaultStateError, match="local identity"):
        await service.client.get_vault(VAULT_ID)
    assert service.pins == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("item_type", ["memory_key", "config_sync_key"])
async def test_a_servonaut_key_outside_the_personal_vault_stops_the_rotation(item_type) -> None:
    service = _Service([_item(OWNER, item_type=item_type)])

    with pytest.raises(VaultRotationBlockedError, match=ITEM_ID):
        await service.rotation.rotate(VAULT_ID)


@pytest.mark.asyncio
@pytest.mark.parametrize("item_type", ["memory_key", "config_sync_key"])
async def test_a_personal_vault_rotates_its_servonaut_keys(item_type) -> None:
    service = _Service([_item(OWNER, item_type=item_type)], kind="personal")

    await service.rotation.rotate(VAULT_ID)

    assert len(service.rotations) == 1


def _change_rows(service: _Service, change) -> None:
    """Edit the item list only; a fetched item stays as stored."""
    answer = service.request_signed

    async def listed(method, path, **kwargs):
        result = await answer(method, path, **kwargs)
        if path.split("?")[0].endswith("/items"):
            result["data"] = change(result["data"])
        return result

    service.request_signed = listed


ROW_TEXT = "not an `id`"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    {"item_id": ROW_TEXT}, {"item_id": None}, {"item_id": ITEM_ID.upper().replace("7", "A")},
    {"type": [ROW_TEXT]}, {"type": None},
    {"revision": ROW_TEXT}, {"revision": True}, {"revision": 0}, {"revision": None},
    {"key_version": ROW_TEXT}, {"key_version": 0}, {"key_version": None},
], ids=str)
async def test_a_row_the_client_cannot_read_stops_the_rotation_with_a_fixed_text(change) -> None:
    service = _Service([_item(MEMBER)])
    _change_rows(service, lambda rows: [{**rows[0], **change}])

    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)

    assert str(stopped.value) == (
        "Key rotation did not run: the vault's item list has an entry this computer cannot read. "
        "Nothing was changed. Please send this message with Report a bug."
    )
    assert service.rotations == [] and service.fetched == []


@pytest.mark.asyncio
@pytest.mark.parametrize("flag", ["false", "true", 1])
async def test_only_a_true_deleted_flag_skips_an_item(flag) -> None:
    service = _Service([_item(MEMBER)])
    _change_rows(service, lambda rows: [{**rows[0], "deleted": flag}])

    await service.rotation.rotate(VAULT_ID)

    assert [row["item_id"] for row in service.rotations[0]["item_rewraps"]] == [ITEM_ID]


@pytest.mark.asyncio
async def test_an_item_listed_twice_is_rewrapped_once() -> None:
    service = _Service([_item(MEMBER)])
    _change_rows(service, lambda rows: rows * 2)

    await service.rotation.rotate(VAULT_ID)

    assert [row["item_id"] for row in service.rotations[0]["item_rewraps"]] == [ITEM_ID]
    assert service.fetched == [ITEM_ID]


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    lambda row: {key: value for key, value in row.items() if key != "public_fingerprint"},
    lambda row: {**row, "wrap_signature": _b64(b"\x01" * 64)},
], ids=["no_fingerprint", "other_signature"])
async def test_a_row_that_does_not_check_out_is_fetched_once(change) -> None:
    service = _Service([_item(MEMBER)], signed_rows=True)
    _change_rows(service, lambda rows: [change(rows[0])])

    await service.rotation.rotate(VAULT_ID)

    assert service.fetched == [ITEM_ID]
    assert await service.read() == "opaque"


@pytest.mark.asyncio
async def test_a_listed_item_that_does_not_verify_is_fetched_once_before_the_refusal() -> None:
    service = _Service([_wrong_wrap(_item(MEMBER))], signed_rows=True)

    with pytest.raises(VaultRotationBlockedError, match=ITEM_ID):
        await service.rotation.rotate(VAULT_ID)
    assert service.fetched == [ITEM_ID]


@pytest.mark.asyncio
@pytest.mark.parametrize("signed_rows", [False, True], ids=["fetched", "listed"])
async def test_a_revision_older_than_the_one_seen_here_stops_the_rotation(signed_rows) -> None:
    service = _Service([_item(MEMBER)], signed_rows=signed_rows)
    service.revisions[ITEM_ID] = 2

    with pytest.raises(VaultRotationBlockedError, match=ITEM_ID):
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == []


@pytest.mark.asyncio
async def test_a_rotation_records_no_item_revision() -> None:
    service = _Service([_item(MEMBER)])
    service.client._state.record_item_revision = lambda *_args: pytest.fail("a rotation reads no item")

    await service.rotation.rotate(VAULT_ID)


@pytest.mark.asyncio
@pytest.mark.parametrize("signed_rows", [False, True], ids=["plain_rows", "signed_rows"])
async def test_an_item_left_at_an_older_key_version_is_named(signed_rows) -> None:
    # Signed for version 1 in a vault at version 2, with both signatures valid. Both
    # versions use one key pair here, so nothing but the version rule can refuse it.
    service = _Service([_item(MEMBER)], signed_rows=signed_rows)
    await service.client.get_vault(VAULT_ID)
    _sign_new_version(service, OWNER, VAULT_KEY)
    service.vault["my_grant"] = _grant_for(service, OWNER, 2, VAULT_KEY, OWNER)

    with pytest.raises(VaultRotationBlockedError, match=ITEM_ID):
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == []


@pytest.mark.asyncio
async def test_a_refusal_asks_for_no_approval_and_sends_nothing() -> None:
    service = _Service([_wrong_content(_item(MEMBER))])
    service.vault["identities"][NEWCOMER.identity_id] = NEWCOMER.wire
    service.vault["roster"].append(
        {"user_id": 9, "role": "member", "status": "awaiting_approval", "identity": NEWCOMER.wire})
    service.client._pins.observe(_Person(9, "g", OTHER_ITEM_ID).wire)  # approving would replace this pin
    pinned = service.client._pins.snapshot()["9"]
    asked = []

    with pytest.raises(VaultRotationBlockedError):
        await service.rotation.rotate(VAULT_ID, approval=lambda *args: asked.append(args) or True)

    assert asked == [] and service.posts == []
    assert service.pins["9"] == pinned


async def _refused(service: _Service) -> str:
    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)
    return str(stopped.value)


@pytest.mark.asyncio
async def test_a_refusal_is_repeated_without_fetching_the_items_again(monkeypatch) -> None:
    now = [100.0]
    monkeypatch.setattr("servonaut.services.vault.rotation.time.monotonic", lambda: now[0])
    service = _Service([_item(MEMBER, item_id=OTHER_ITEM_ID), _wrong_content(_item(MEMBER))])
    first = await _refused(service)
    both = [OTHER_ITEM_ID, ITEM_ID]

    now[0] += 3599
    assert await _refused(service) == first
    assert service.fetched == both + [ITEM_ID]  # only the named item

    now[0] += 2
    await _refused(service)
    assert service.fetched == both + [ITEM_ID] + both


@pytest.mark.asyncio
@pytest.mark.parametrize("difference", [
    lambda service: service.items[ITEM_ID].update(revision=2),
    lambda service: service.vault["roster"][2].update(role="viewer"),
    lambda service: service.vault["identities"].update({NEWCOMER.identity_id: NEWCOMER.wire}),
    lambda service: service.client._pins.approve_retired(NEWCOMER.wire),
    lambda service: service.revisions.update({ITEM_ID: 5}),
], ids=["row", "roster", "identities", "pins", "seen_revisions"])
async def test_a_refusal_is_checked_again_when_what_decided_it_changes(difference) -> None:
    service = _Service([_wrong_content(_item(MEMBER))])
    await _refused(service)

    difference(service)
    await _refused(service)

    assert service.fetched == [ITEM_ID] * 2


class _Router:
    """Several vaults behind one client."""

    def __init__(self, *services: _Service) -> None:
        self.by_id = {service.vault_id: service for service in services}

    async def request_signed(self, method, path, **kwargs):
        return await self.by_id[path.split("?")[0].split("/")[4]].request_signed(method, path, **kwargs)


@pytest.mark.asyncio
async def test_a_refusal_in_one_vault_leaves_the_others_processed() -> None:
    other_id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"  # leak-guard:allow
    bad = _Service([_wrong_content(_item(MEMBER))])
    good = _Service([_item(MEMBER, scope_vault=other_id)], vault_id=other_id)
    for service in (bad, good):
        service.vault.update(rotation={"required": True}, permissions={"grant": True})
    client = bad.client
    client._api = _Router(bad, good)
    client.list_vaults = lambda: _answer([{"vault_id": VAULT_ID}, {"vault_id": other_id}])
    items = VaultItemService(client._api, client)
    command = SimpleNamespace(
        store=SimpleNamespace(identity=OWNER), vaults=client, rotation=RotationService(client, items),
        grants=GrantProcessor(client), identity_review=IdentityReview(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )

    runs = await VaultCommandService.process_grants(command)

    assert ITEM_ID in runs[0]["rotation_blocked"]
    assert "rotation_blocked" not in runs[1]
    assert bad.rotations == [] and len(good.rotations) == 1


@pytest.mark.asyncio
async def test_a_grant_run_says_which_reported_recovery_keys_got_the_new_key() -> None:
    service = _reported_team(_REPORTED)
    service.vault.update(rotation={"required": True}, permissions={"grant": True})
    client = service.client
    client.list_vaults = lambda: _answer([{"vault_id": VAULT_ID}])
    command = SimpleNamespace(
        store=SimpleNamespace(identity=OWNER), vaults=client, rotation=service.rotation,
        grants=GrantProcessor(client), identity_review=IdentityReview(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )

    (run,) = await VaultCommandService.process_grants(command)

    assert [key["escrow_id"] for key in run["reported_recovery_keys"]] == ["before"]
    assert grant_summary([run]).count('The recovery key "recovery" opens the vault') == 1


@pytest.mark.asyncio
async def test_a_grant_run_says_what_its_key_change_could_not_note(monkeypatch) -> None:
    service = _reported_team(_REPORTED)
    service.vault.update(rotation={"required": True}, permissions={"grant": True})
    client, rotate = service.client, service.rotation.rotate
    client.list_vaults = lambda: _answer([{"vault_id": VAULT_ID}])

    async def noted_in_part(*args, **kwargs):
        return {**await rotate(*args, **kwargs), "state_note": "Not all of it was noted."}

    monkeypatch.setattr(service.rotation, "rotate", noted_in_part)
    command = SimpleNamespace(
        store=SimpleNamespace(identity=OWNER), vaults=client, rotation=service.rotation,
        grants=GrantProcessor(client), identity_review=IdentityReview(client),
        config=SimpleNamespace(vault=SimpleNamespace(auto_grant=True)),
    )

    (run,) = await VaultCommandService.process_grants(command)

    assert "Not all of it was noted." in run["recovery_key_change_notes"]
    assert "Not all of it was noted." in grant_summary([run])


@pytest.mark.asyncio
async def test_an_author_whose_new_identity_cannot_be_approved_yet_is_said_so() -> None:
    service = _Service([_item(MEMBER)])
    service.client._pins.observe(_Person(3, "g", OTHER_ITEM_ID).wire)
    wire = {**MEMBER.wire, "grantable": False}
    service.vault["identities"][MEMBER.identity_id] = wire
    service.vault["roster"][2].update(identity=wire, display_name="N\x1b" + "a" * 200)

    message = await _refused(service)

    name = "N" + "a" * 79
    assert message == (
        f"Key rotation did not run: vault item {ITEM_ID} was saved by {name}, whose new identity cannot "
        "be approved yet because it is not confirmed. After "
        f"{name} confirms it, approve its safety number with Process grants or "
        "`servonaut vault grants process`, then rotate again."
        # With the newer format switched on there is a second way out.
        + (" If they cannot confirm now, remove them from the team instead, then change the vault key."
           if SWITCHED_ON else "")
    )


def _command(service: _Service) -> VaultCommandService:
    command = VaultCommandService.__new__(VaultCommandService)
    command.vaults, command.items = service.client, service.item_service
    command.binding_reads = SimpleNamespace(forget_all=lambda: None)
    return command


@pytest.mark.asyncio
@pytest.mark.parametrize("item_type", ["ssh_key", "break_glass", "secret", "connection_extra", "host_pins"])
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_an_item_that_does_not_verify_can_be_removed(kind, item_type) -> None:
    author = MEMBER if kind == "team" else OWNER
    broken = {**_item(author, item_type=item_type), "content_signature": _b64(b"\x01" * 64)}
    service = _Service([broken, _item(author, item_id=OTHER_ITEM_ID)], kind=kind)
    command = _command(service)

    summary = await command.unverified_item(VAULT_ID, ITEM_ID)
    assert (summary["item_id"], summary["type"]) == (ITEM_ID, item_type)
    assert service.deletes == []

    assert await command.delete_unverified_item(VAULT_ID, ITEM_ID) == {"item_id": ITEM_ID, "deleted": True}
    assert [(item_id, body["revision"], "unbind" in body) for item_id, body in service.deletes] == [(ITEM_ID, 2, False)]
    await service.rotation.rotate(VAULT_ID)
    assert len(service.rotations) == 1


@pytest.mark.asyncio
async def test_the_summary_of_an_unverified_item_names_its_listed_author() -> None:
    service = _Service([_wrong_content(_item(MEMBER))])
    service.vault["roster"][2]["display_name"] = "Sam"

    assert (await _command(service).unverified_item(VAULT_ID, ITEM_ID))["author"] == "Sam"


@pytest.mark.asyncio
@pytest.mark.parametrize(("item_type", "hint"), [("ssh_key", True), ("break_glass", True), ("secret", False)])
async def test_an_item_that_verifies_is_not_removed_this_way(item_type, hint) -> None:
    service = _Service([_item(MEMBER, item_type=item_type)])

    with pytest.raises(VaultUserError, match="can be verified") as stopped:
        await _command(service).delete_unverified_item(VAULT_ID, ITEM_ID)

    assert (f"servonaut vault delete {ITEM_ID} --vault {VAULT_ID}" in str(stopped.value)) is hint
    assert service.deletes == []


@pytest.mark.asyncio
@pytest.mark.parametrize("item_type", ["memory_key", "config_sync_key"])
async def test_a_servonaut_key_is_never_removed_this_way(item_type) -> None:
    service = _Service([_wrong_content(_item(OWNER, item_type=item_type))], kind="personal")

    with pytest.raises(VaultUserError, match="Servonaut"):
        await _command(service).delete_unverified_item(VAULT_ID, ITEM_ID)
    assert service.deletes == []


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ["member", "viewer", None])
async def test_only_an_owner_or_admin_removes_an_unverified_item(role) -> None:
    service = _Service([_wrong_content(_item(MEMBER))])
    service.vault["my_role"] = role

    with pytest.raises(VaultUserError, match="owner or an admin"):
        await _command(service).delete_unverified_item(VAULT_ID, ITEM_ID)
    assert service.deletes == []


@pytest.mark.asyncio
async def test_the_service_refusal_to_remove_a_key_in_use_is_shown_as_usual() -> None:
    service = _Service([_wrong_content(_item(MEMBER, item_type="ssh_key"))])
    answer = service.request_signed

    async def in_use(method, path, **kwargs):
        if method == "DELETE":
            raise APIError(status=409, code="item_in_use", message="in use")
        return await answer(method, path, **kwargs)

    service.request_signed = in_use

    with pytest.raises(VaultUserError, match="still in use"):
        await _command(service).delete_unverified_item(VAULT_ID, ITEM_ID)


@pytest.mark.asyncio
@pytest.mark.parametrize(("retry_after", "waited"), [("100", [100.0]), ("420", [420.0])])
async def test_a_wait_within_the_budget_is_waited_in_full(monkeypatch, retry_after, waited) -> None:
    service = _Service([_item(MEMBER)])
    waits = _limit_reads(monkeypatch, service, retry_after, 1)

    await service.rotation.rotate(VAULT_ID)

    assert waits == waited


@pytest.mark.asyncio
async def test_a_wait_longer_than_the_budget_is_not_started(monkeypatch) -> None:
    service = _Service([_item(MEMBER)])
    waits = _limit_reads(monkeypatch, service, "421", 1)

    with pytest.raises(RateLimitedError):
        await service.rotation.rotate(VAULT_ID)
    assert waits == []


def _sign_new_version(service: _Service, signer: _Person, key: bytes = b"n" * 32) -> None:
    """Append version 2 of the vault key, signed by *signer*; the grant stays as it is."""
    public = crypto.x25519_public(key)
    previous = base64.b64decode(service.vault["versions"][0]["record_hash"])
    message = crypto.version_message(VAULT_ID, service.vault["scope"], 2, public, previous, signer.identity_id)
    signature = crypto.sign(signer.signing_seed, message)
    service.vault["versions"].append({
        "version": 2, "public_key": _b64(public), "prev_hash": _b64(previous),
        "record_hash": _b64(crypto.record_hash(message, signature)),
        "creator_identity_id": signer.identity_id, "signature": _b64(signature),
    })
    service.vault["current_version"] = 2


SECRET = {"name": "token", "notes": "", "value": "opaque"}


async def _write(service: _Service) -> None:
    """Write a new secret into the vault and read it back."""
    answer = service.request_signed

    async def stored(method, path, *, json=None, **kwargs):
        if method == "PUT":
            service.items[OTHER_ITEM_ID] = {
                **json, "item_id": OTHER_ITEM_ID,
                "ciphertext_sha256": _b64(crypto.sha256(base64.b64decode(json["ciphertext"]))),
            }
            return service.items[OTHER_ITEM_ID]
        return await answer(method, path, json=json, **kwargs)

    service.request_signed = stored
    await service.item_service.write_item(VAULT_ID, OTHER_ITEM_ID, "secret", SECRET, expected_revision=0)
    assert await service.read(OTHER_ITEM_ID) == "opaque"


@pytest.mark.asyncio
@pytest.mark.parametrize("listed", ["roster", "pinned"])
async def test_only_the_local_identity_signs_a_personal_vaults_chain(listed) -> None:
    service = _Service([], kind="personal")
    await service.client.get_vault(VAULT_ID)
    service.vault["identities"] = {NEWCOMER.identity_id: NEWCOMER.wire}
    if listed == "roster":
        service.vault["roster"] = [{"user_id": 9, "role": "viewer", "status": "granted", "identity": NEWCOMER.wire}]
    else:
        service.client._pins.observe(NEWCOMER.wire)
    pins = dict(service.pins)
    _sign_new_version(service, NEWCOMER)

    with pytest.raises(crypto.IntegrityError):
        await service.item_service.write_item(VAULT_ID, ITEM_ID, "secret", SECRET, expected_revision=0)
    assert service.pins == pins


@pytest.mark.asyncio
async def test_a_personal_answer_pins_and_offers_no_listed_identity() -> None:
    service = _Service([], kind="personal")
    _personal_answer_with_members(service)

    vault = await service.client.get_vault(VAULT_ID)

    assert service.client.pending_identities(vault) == []
    assert service.client.access_blockers(vault) == []
    assert service.pins == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_nothing_is_sealed_under_a_grant_for_an_earlier_version(kind) -> None:
    service = _Service([_item(OWNER)], kind=kind)
    if kind == "team":
        service.vault["roster"][1]["status"] = "awaiting_grant"
    _sign_new_version(service, OWNER)

    with pytest.raises(VaultStateError, match="earlier vault key; try again"):
        await service.item_service.write_item(VAULT_ID, ITEM_ID, "secret", SECRET, expected_revision=0)
    with pytest.raises(VaultStateError, match="earlier vault key; try again"):
        await service.rotation.rotate(VAULT_ID)
    if kind == "team":
        with pytest.raises(VaultStateError, match="earlier vault key; try again"):
            await GrantProcessor(service.client).process_auto_grants(service.vault)
    assert service.posts == [] and service.rotations == []


@pytest.mark.asyncio
async def test_an_item_whose_signer_only_waits_for_approval_is_not_removed() -> None:
    service = _Service([_item(MEMBER)])
    service.client._pins.observe(_Person(3, "g", OTHER_ITEM_ID).wire)
    command = _command(service)

    for call in (command.unverified_item, command.delete_unverified_item):
        with pytest.raises(VaultUserError) as stopped:
            await call(VAULT_ID, ITEM_ID)
        assert str(stopped.value) == (
            f"Not removed: vault item {ITEM_ID} was saved by a member, whose new identity is not approved on "
            "this computer. Approve their new safety number with Process grants or "
            "`servonaut vault grants process`, then rotate again."
        )
    assert service.deletes == []


@pytest.mark.asyncio
async def test_an_older_copy_of_an_item_is_not_removed() -> None:
    service = _Service([_item(MEMBER)])
    service.revisions[ITEM_ID] = 2

    with pytest.raises(VaultUserError, match="answered with an older copy; try again"):
        await _command(service).delete_unverified_item(VAULT_ID, ITEM_ID)
    assert service.deletes == []


@pytest.mark.asyncio
@pytest.mark.parametrize("answered", ["secret", "ssh_key"])
@pytest.mark.parametrize("app_type", ["memory_key", "config_sync_key"])
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_a_servonaut_key_answered_under_another_type_is_not_removed(kind, app_type, answered) -> None:
    service = _Service([{**_item(OWNER, item_type=app_type), "type": answered}], kind=kind)

    with pytest.raises(VaultUserError, match="Servonaut's own keys"):
        await _command(service).delete_unverified_item(VAULT_ID, ITEM_ID)
    assert service.deletes == []


@pytest.mark.asyncio
async def test_the_summary_shows_only_a_known_item_type() -> None:
    service = _Service([{**_item(MEMBER), "type": "leftover entry, safe to remove " + "x" * 300}])

    assert (await _command(service).unverified_item(VAULT_ID, ITEM_ID))["type"] == "unknown type"


def _listed_rows(*rows: dict) -> list[dict]:
    return [{"vault_id": VAULT_ID, "name": "Personal", "my_grant": {"version": 1}, **row} for row in rows]


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "offered"), [("personal", ["your personal vault"]), ("team", [])])
async def test_a_row_listed_as_personal_is_offered_only_when_the_vault_is_yours(kind, offered) -> None:
    service = _Service([], kind=kind)
    command = _command(service)
    reads: list[str] = []
    read = service.client.get_vault

    async def counted(vault_id):
        reads.append(vault_id)
        return await read(vault_id)

    service.client.get_vault = counted
    rows = _listed_rows({"kind": "personal"})
    command.list_vaults = lambda: _answer(rows)

    choices = await command.vault_choices()

    assert [choice["label"] for choice in choices] == [f"Personal ({where})" for where in offered]
    assert reads == [VAULT_ID]
    if offered:
        assert await command.own_personal_vault_id(rows) == VAULT_ID
    else:
        with pytest.raises(VaultUserError, match="listed as personal is not your personal vault"):
            await command.own_personal_vault_id(rows)


@pytest.mark.asyncio
async def test_a_team_row_needs_no_extra_read() -> None:
    command = _command(_Service([]))
    command.vaults = SimpleNamespace(get_vault=None)
    rows = _listed_rows({"kind": "team", "team": {"slug": "ops"}, "capabilities": ["own_server_team_keys"],
                         "my_role": "owner"})
    command.list_vaults = lambda: _answer(rows)

    assert [choice["kind"] for choice in await command.vault_choices()] == ["team"]
    assert await command.own_personal_vault_id(rows) is None


@pytest.mark.asyncio
async def test_a_named_item_that_verifies_again_is_checked_in_full() -> None:
    good = _item(MEMBER)
    service = _Service([_wrong_content(good)])
    await _refused(service)

    service.items[ITEM_ID] = good  # its list row is unchanged
    await service.rotation.rotate(VAULT_ID)

    assert len(service.rotations) == 1


def _list_of(service: _Service, pages: list[list[dict]]) -> list[int]:
    """Answer the item list with *pages*, then empty pages for ever; returns the requests made."""
    asked: list[int] = []

    async def listing(_vault_id, *, cursor=None, limit=200, **_kwargs):
        asked.append(limit)
        data = pages[len(asked) - 1] if len(asked) <= len(pages) else []
        more = len(asked) < len(pages) or not pages
        return {"data": data, "meta": {"next_cursor": f"c{len(asked)}" if more else None}}

    service.item_service.list_items = listing
    return asked


def _rows_of(count: int, **fields) -> list[dict]:
    return [{"item_id": f"{number:08d}-0000-4000-8000-000000000000", **fields} for number in range(count)]


@pytest.mark.asyncio
@pytest.mark.parametrize(("live", "deleted", "read_all"), [
    (2000, 18000, True), (2001, 0, False), (0, 20001, False),
])
async def test_the_item_list_is_read_up_to_its_limits(live, deleted, read_all) -> None:
    service = _Service([])
    rows = _rows_of(live) + _rows_of(deleted, deleted=True)
    _list_of(service, [rows[start:start + 500] for start in range(0, len(rows), 500)])
    listing = service.rotation._all_item_metadata(VAULT_ID, _ReadWaits())

    if read_all:
        assert len(await listing) == len(rows)
    else:
        with pytest.raises(VaultRotationBlockedError, match="cannot read"):
            await listing


@pytest.mark.asyncio
async def test_a_list_of_empty_pages_ends() -> None:
    service = _Service([])
    asked = _list_of(service, [])

    with pytest.raises(VaultRotationBlockedError, match="cannot read"):
        await service.rotation.rotate(VAULT_ID)
    assert len(asked) == 20001


@pytest.mark.asyncio
async def test_the_escrow_check_comes_before_any_approval() -> None:
    service = _Service([])
    service.client._pins.observe(_Person(2, "g", OTHER_ITEM_ID).wire)  # the listed admin identity is another one
    service.vault["roster"][0].update(role="admin")
    service.vault["roster"][1].update(role="owner")
    service.vault["escrow"] = [{"owner_identity_id": ADMIN.identity_id}]
    service.vault["identities"][NEWCOMER.identity_id] = NEWCOMER.wire
    service.vault["roster"].append(
        {"user_id": 9, "role": "member", "status": "awaiting_approval", "identity": NEWCOMER.wire})
    asked = []

    with pytest.raises(VaultRotationBlockedError, match="escrow key"):
        await service.rotation.rotate(VAULT_ID, approval=lambda *args: asked.append(args) or True)

    assert asked == [] and service.posts == []


class _NewVault:
    """A service with no vault yet: it keeps what creating one and writing into it send."""

    def __init__(self) -> None:
        self.vault: dict = {}
        self.items: dict[str, dict] = {}
        store = SimpleNamespace(identity=OWNER, signer=lambda: "device")
        state = FakeState(ask_before_access=lambda _vault: None, record_item_revision=lambda *_: None,
                          record_vault_head=lambda *_, **__: None)
        self.client = TeamVaultClient(self, store, RosterPins(lambda: {}, lambda _pins: None), state)
        self.item_service = VaultItemService(self, self.client)

    async def get(self, _path, **_kwargs):
        return {}

    async def request_signed(self, method, path, *, json=None, device=None, **_kwargs):
        if method == "POST":
            version = json["version"]
            message = crypto.version_message(json["vault_id"], "user:1", 1, base64.b64decode(version["public_key"]),
                                             crypto.ZERO_HASH, OWNER.identity_id)
            record = _b64(crypto.record_hash(message, base64.b64decode(version["signature"])))
            self.vault = {
                "vault_id": json["vault_id"], "kind": "personal", "scope": "user:1", "owner_user_id": 1,
                "current_version": 1,
                "versions": [{**version, "record_hash": record, "creator_identity_id": OWNER.identity_id}],
                "my_grant": {**json["grants"][0], "version": 1, "granter_identity_id": OWNER.identity_id},
            }
            return {"vault_id": json["vault_id"]}
        if method == "PUT":
            item_id = path.rsplit("/", 1)[1]
            self.items[item_id] = {**json, "item_id": item_id,
                                   "ciphertext_sha256": _b64(crypto.sha256(base64.b64decode(json["ciphertext"])))}
            return self.items[item_id]
        return copy.deepcopy(self.vault)


def _app_key_payload(item_type: str) -> dict:
    private = b"p" * 32
    if item_type == "memory_key":
        public = crypto.x25519_public(private)
        fingerprint = hashlib.sha256(public).hexdigest()
        fields = {"user_id": 1, "public_key": _b64(public), "private_key": _b64(private)}
    else:
        fingerprint = hmac.new(private, CONFIG_KEY_ID_LABEL, hashlib.sha256).hexdigest()
        fields = {"key": _b64(private)}
    return {"v": 1, "name": "key", "public_fingerprint": fingerprint, "created_at": "2026-01-01T00:00:00Z", **fields}


@pytest.mark.asyncio
async def test_a_first_personal_vault_is_created_written_and_read() -> None:
    service = _NewVault()
    vault_id = (await service.client.create_personal("Personal"))["vault_id"]
    payloads = {"secret": SECRET, **{kind: _app_key_payload(kind) for kind in ("memory_key", "config_sync_key")}}

    for number, (item_type, payload) in enumerate(payloads.items()):
        item_id = f"{number:08d}-0000-4000-8000-000000000000"
        await service.item_service.write_item(vault_id, item_id, item_type, payload, expected_revision=0)
        vault = await service.client.get_vault(vault_id)
        assert service.item_service.read_item(vault, service.items[item_id]) == payload


def _grant_for(service: _Service, person: _Person, version: int, key: bytes, granter: _Person) -> dict:
    public = crypto.x25519_public(key)
    sealed = crypto.seal(key, person.encryption_public)
    message = crypto.grant_message(VAULT_ID, service.vault["scope"], version, public, person.user_id,
                                   person.identity_id, bytes.fromhex(person.fingerprint), sealed, granter.identity_id)
    return {"version": version, "sealed_private_key": _b64(sealed), "granter_identity_id": granter.identity_id,
            "signature": _b64(crypto.sign(granter.signing_seed, message))}


@pytest.mark.asyncio
async def test_a_team_vault_rotated_by_someone_else_is_written_and_rotated() -> None:
    service = _Service([])
    await service.client.get_vault(VAULT_ID)
    _sign_new_version(service, ADMIN, b"n" * 32)
    service.vault["my_grant"] = _grant_for(service, OWNER, 2, b"n" * 32, ADMIN)

    await _write(service)


@pytest.mark.asyncio
async def test_a_computer_with_no_pins_reads_a_team_vault() -> None:
    service = _Service([_item(MEMBER)])
    assert service.pins == {}

    assert await service.read() == "opaque"


@pytest.mark.asyncio
@pytest.mark.parametrize("seen_before", [True, False], ids=["same_computer", "new_computer"])
async def test_an_owner_with_a_new_identity_keeps_using_the_team_vault(seen_before) -> None:
    new = _Person(1, "r", "dddddddd-dddd-4ddd-8ddd-dddddddddddd")  # leak-guard:allow
    service = _Service([_item(OWNER)])
    if seen_before:
        await service.client.get_vault(VAULT_ID)
    service.vault["identities"][new.identity_id] = new.wire
    service.vault["roster"][0]["identity"] = new.wire
    service.vault["my_grant"] = _grant_for(service, new, 1, VAULT_KEY, ADMIN)
    service.client._identity_store.identity = new
    if not seen_before:
        with pytest.raises(VaultIdentityApprovalNeeded) as needed:
            await service.client.get_vault(VAULT_ID)
        answer = await service.request_signed("GET", f"/api/v1/vaults/{VAULT_ID}")
        for identity in needed.value.identities:
            service.client.approve_identity(answer, identity)

    assert await service.read() == "opaque"
    if SWITCHED_ON:
        # The earlier identity last changed the key: nothing is written before it was changed again.
        with pytest.raises(VaultRefused, match="rotate it first"):
            await _write(service)
    else:
        await _write(service)


def _answers(service: _Service, *answers: dict) -> list[str]:
    """Answer vault reads with *answers* in turn, the last one from then on; returns the reads made."""
    reads: list[str] = []

    async def request_signed(_method, path, **_kwargs):
        reads.append(path)
        return copy.deepcopy(answers[min(len(reads), len(answers)) - 1])

    service.request_signed = request_signed
    return reads


async def _rotated_answers(service: _Service) -> tuple[dict, dict]:
    """An answer that overlaps a rotation, and the settled one that follows it."""
    await service.client.get_vault(VAULT_ID)
    _sign_new_version(service, OWNER, b"n" * 32)
    settled = copy.deepcopy(service.vault)
    return {**settled, "current_version": 1, "my_grant": None}, settled


def _recorded_heads(service: _Service) -> list[int]:
    """The versions recorded as this computer's vault head from here on."""
    heads: list[int] = []
    service.client._state.record_vault_head = lambda _vault_id, version, _record_hash, _checked, **_: heads.append(version)
    return heads


@pytest.mark.asyncio
async def test_a_vault_read_that_overlaps_a_rotation_is_read_once_more() -> None:
    service = _Service([])
    overlapping, settled = await _rotated_answers(service)
    reads = _answers(service, overlapping, settled)
    heads = _recorded_heads(service)

    assert (await service.client.get_vault(VAULT_ID))["current_version"] == 2
    assert len(reads) == 2 and heads == [2]


@pytest.mark.asyncio
async def test_a_chain_that_stays_ahead_is_refused_after_two_reads() -> None:
    service = _Service([])
    overlapping, _settled = await _rotated_answers(service)
    reads = _answers(service, overlapping)
    heads = _recorded_heads(service)

    with pytest.raises(VaultStateError, match="current version does not match its signed chain"):
        await service.client.get_vault(VAULT_ID)
    assert len(reads) == 2 and heads == []


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", [{"current_version": 3}, {"kind": "personal"}], ids=["version", "kind"])
async def test_no_other_fault_is_read_again(fault) -> None:
    service = _Service([])
    await service.client.get_vault(VAULT_ID)
    reads = _answers(service, {**service.vault, **fault})

    with pytest.raises(VaultStateError):
        await service.client.get_vault(VAULT_ID)
    assert len(reads) == 1


def _too_old() -> ClientUpdateRequiredError:
    return ClientUpdateRequiredError(message="Update Servonaut to open this vault.")


def _placeholder_grant(service: _Service) -> None:
    service.vault["my_grant"] = {"version": 1, "update_required": True}


@only_off("an app that says it knows format 2 treats such a grant as a fault of the service")
@pytest.mark.asyncio
async def test_a_placeholder_grant_still_leads_to_the_item_list() -> None:
    service = _Service([])
    _placeholder_grant(service)
    command = _command(service)
    command._secret_references = {}
    service.client.list_vaults = lambda: _answer([{"vault_id": VAULT_ID}])
    asked = []

    async def list_items(vault_id, **_kwargs):
        asked.append(vault_id)
        raise _too_old()

    service.item_service.list_items = list_items

    assert service.client.access_blockers(await service.client.get_vault(VAULT_ID)) == []
    with pytest.raises(ClientUpdateRequiredError):
        await command._secret_reference("db-password")
    assert asked == [VAULT_ID]


@only_off("an app that says it knows format 2 treats such a grant as a fault of the service")
@pytest.mark.asyncio
async def test_nothing_is_written_under_a_placeholder_grant() -> None:
    service = _Service([])
    _placeholder_grant(service)

    with pytest.raises(VaultUserError, match="update Servonaut"):
        await service.item_service.write_item(VAULT_ID, ITEM_ID, "secret", SECRET, expected_revision=0)
    assert service.posts == []


@only_on("such a grant is a fault of the service: nothing is read or written")
@pytest.mark.asyncio
async def test_a_placeholder_grant_is_refused_as_a_fault_of_the_service() -> None:
    service = _Service([])
    _placeholder_grant(service)

    with pytest.raises(VaultRefused, match="does not fit this app"):
        await service.client.get_vault(VAULT_ID)
    with pytest.raises(VaultRefused, match="does not fit this app"):
        await service.item_service.write_item(VAULT_ID, ITEM_ID, "secret", SECRET, expected_revision=0)
    assert service.posts == []


@pytest.mark.asyncio
async def test_a_personal_vault_this_app_cannot_open_is_left_out_of_the_picker() -> None:
    command = _command(_Service([]))
    rows = _listed_rows(
        {"kind": "personal"},
        {"kind": "team", "name": "Ops", "team": {"slug": "ops"}, "capabilities": ["own_server_team_keys"],
         "my_role": "owner"},
    )
    command.list_vaults = lambda: _answer(rows)

    async def get_vault(_vault_id):
        raise _too_old()

    command.vaults = SimpleNamespace(get_vault=get_vault)

    assert [choice["kind"] for choice in await command.vault_choices()] == ["team"]
    with pytest.raises(ClientUpdateRequiredError):
        await command.own_personal_vault_id(rows)


_ESCROW_SECRET = b"e" * 32


def _escrow(
    owner: _Person, escrow_id: str, signer: _Person | None = None, *, secret: bytes | None = None,
) -> dict:
    enc_key = crypto.x25519_public(secret or _ESCROW_SECRET)
    message = crypto.escrow_message(VAULT_ID, escrow_id, enc_key, "recovery", owner.identity_id)
    return {"escrow_id": escrow_id, "label": "recovery", "owner_identity_id": owner.identity_id,
            "enc_public_key": _b64(enc_key), "signature": _b64(crypto.sign((signer or owner).signing_seed, message))}


def _personal_with_escrow(*entries: dict) -> _Service:
    service = _Service([_item(OWNER)], kind="personal")
    service.vault.update(identities={}, roster=[], escrow=list(entries))
    return service


@pytest.mark.asyncio
async def test_a_personal_vault_with_a_recovery_key_rotates() -> None:
    service = _personal_with_escrow(_escrow(OWNER, "own"), _escrow(NEWCOMER, "other"))

    await service.rotation.rotate(VAULT_ID)

    grants = service.rotations[0]["escrow_grants"]
    assert [grant["escrow_id"] for grant in grants] == ["own"]
    new_key = service.client.open_my_grant(await service.client.get_vault(VAULT_ID))
    sealed = base64.b64decode(grants[0]["sealed_private_key"])
    assert crypto.open_sealed(sealed, crypto.x25519_public(_ESCROW_SECRET), _ESCROW_SECRET) == new_key


_OWNER_BEFORE = _Person(1, "b", "77777777-7777-4777-8777-777777777777")  # leak-guard:allow


def _team_with_escrow(*entries: dict, listed: tuple[_Person, ...] = ()) -> _Service:
    service = _Service([_item(OWNER)])
    service.vault["identities"].update({person.identity_id: person.wire for person in listed})
    service.vault["escrow"] = list(entries)
    return service


@pytest.mark.asyncio
async def test_a_recovery_key_from_before_the_owner_set_up_a_new_identity_gets_the_new_key() -> None:
    service = _team_with_escrow(
        _escrow(_OWNER_BEFORE, "before"), _escrow(OWNER, "now"), listed=(_OWNER_BEFORE,))
    service.client._pins.approve_retired(_OWNER_BEFORE.wire)

    await service.rotation.rotate(VAULT_ID)

    grants = service.rotations[0]["escrow_grants"]
    assert [grant["escrow_id"] for grant in grants] == ["before", "now"]
    new_key = service.client.open_my_grant(await service.client.get_vault(VAULT_ID))
    for grant in grants:
        sealed = base64.b64decode(grant["sealed_private_key"])
        assert crypto.open_sealed(sealed, crypto.x25519_public(_ESCROW_SECRET), _ESCROW_SECRET) == new_key


@pytest.mark.asyncio
async def test_a_recovery_key_of_an_earlier_owner_identity_waits_for_its_approval() -> None:
    service = _team_with_escrow(_escrow(_OWNER_BEFORE, "before"), listed=(_OWNER_BEFORE,))

    with pytest.raises(VaultRotationBlockedError, match="an earlier identity of the vault owner.*grants process") as said:
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == [] and service.posts == []
    assert f"escrow remove --vault {VAULT_ID} --key before`" in str(said.value)

    (waiting,) = service.client.pending_identities(service.vault)
    assert waiting.identity_id == _OWNER_BEFORE.identity_id and waiting.retired
    service.client.approve_identity(service.vault, waiting)
    await service.rotation.rotate(VAULT_ID)
    assert [grant["escrow_id"] for grant in service.rotations[0]["escrow_grants"]] == ["before"]


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["another_member", "not_listed"])
async def test_a_recovery_key_nobody_shows_to_be_the_owners_gets_nothing(change) -> None:
    signer = MEMBER if change == "another_member" else _OWNER_BEFORE
    service = _team_with_escrow(_escrow(signer, "other"), listed=(_OWNER_BEFORE,))
    service.client._pins.approve_retired(_OWNER_BEFORE.wire)
    if change == "not_listed":
        del service.vault["identities"][_OWNER_BEFORE.identity_id]

    await service.rotation.rotate(VAULT_ID)

    assert service.rotations[0]["escrow_grants"] == []


@pytest.mark.asyncio
async def test_a_recovery_key_whose_owner_is_listed_under_another_id_stops_the_rotation() -> None:
    service = _team_with_escrow(_escrow(_OWNER_BEFORE, "other"), listed=(_OWNER_BEFORE,))
    service.client._pins.approve_retired(_OWNER_BEFORE.wire)
    service.vault["escrow"][0]["owner_identity_id"] = NEWCOMER.identity_id
    service.vault["identities"][NEWCOMER.identity_id] = _OWNER_BEFORE.wire

    with pytest.raises(VaultStateError, match="under another ID than its own"):
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == []


@pytest.mark.asyncio
async def test_a_recovery_key_of_an_earlier_owner_identity_needs_its_signature() -> None:
    service = _team_with_escrow(_escrow(_OWNER_BEFORE, "before", signer=MEMBER), listed=(_OWNER_BEFORE,))
    service.client._pins.approve_retired(_OWNER_BEFORE.wire)

    with pytest.raises(VaultStateError, match="escrow signature is invalid"):
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == []


@pytest.mark.asyncio
async def test_a_recovery_key_with_a_wrong_signature_stops_a_personal_rotation() -> None:
    service = _personal_with_escrow(_escrow(OWNER, "own", signer=NEWCOMER))

    with pytest.raises(VaultStateError, match="escrow signature is invalid"):
        await service.rotation.rotate(VAULT_ID)
    assert service.rotations == []


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", [VaultStateError("vault current version does not match"), _too_old()])
async def test_the_reason_a_personal_vault_cannot_be_checked_is_passed_on(fault) -> None:
    command = _command(_Service([]))

    async def get_vault(_vault_id):
        raise fault

    command.vaults = SimpleNamespace(get_vault=get_vault)

    with pytest.raises(type(fault)) as raised:
        await command.own_personal_vault_id(_listed_rows({"kind": "personal"}))
    assert raised.value is fault


@pytest.mark.asyncio
async def test_a_later_row_that_verifies_is_the_personal_vault() -> None:
    service = _Service([], kind="personal")
    command = _command(service)
    rows = _listed_rows({"kind": "personal", "vault_id": "not-an-id"}, {"kind": "personal"})

    assert await command.own_personal_vault_id(rows) == VAULT_ID


@pytest.mark.asyncio
async def test_an_answer_about_another_item_is_not_removed() -> None:
    service = _Service([_wrong_content(_item(MEMBER))])
    listed = service.request_signed

    async def renamed(method, path, **kwargs):
        answer = await listed(method, path, **kwargs)
        return {**answer, "item_id": OTHER_ITEM_ID} if path.endswith(f"/items/{ITEM_ID}") else answer

    service.request_signed = renamed

    with pytest.raises(VaultUserError, match="answered with another item; try again"):
        await _command(service).delete_unverified_item(VAULT_ID, ITEM_ID)
    assert service.deletes == []
    with pytest.raises(VaultRotationBlockedError) as stopped:
        await service.rotation.rotate(VAULT_ID)
    assert str(stopped.value) == (
        f"Key rotation did not run: vault item {ITEM_ID} could not be verified on this computer. "
        "Nothing was changed. Please send this message with Report a bug."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(("kind", "shared"), [("personal", False), ("team", True)])
async def test_whether_others_can_read_a_vault_comes_from_the_verified_vault(kind, shared) -> None:
    command = _command(_Service([], kind=kind))

    assert await command.others_can_read(VAULT_ID) is shared


@pytest.mark.asyncio
async def test_a_vault_that_cannot_be_read_counts_as_read_by_others() -> None:
    command = _command(_Service([]))

    async def get_vault(_vault_id):
        raise _too_old()

    command.vaults = SimpleNamespace(get_vault=get_vault)

    assert await command.others_can_read(VAULT_ID) is True


def _older_copy_service() -> _Service:
    service = _Service([_item(MEMBER)])
    service.revisions[ITEM_ID] = 2
    return service


def _renamed_app_key_service() -> _Service:
    return _Service([{**_item(OWNER, item_type="memory_key"), "type": "secret"}])


_STOPPED = f"Key rotation did not run: vault item {ITEM_ID} could not be verified on this computer. Nothing was changed."


@pytest.mark.parametrize(("make", "advice"), [
    (_older_copy_service,
     " The service answered with an older copy of it. Try again later; if it stays, please send this message "
     "with Report a bug."),
    (_renamed_app_key_service, " Please send this message with Report a bug."),
], ids=["older_copy", "servonaut_key"])
def test_no_removal_is_advised_where_removal_is_refused(capsys, make, advice) -> None:
    service = make()
    services = SimpleNamespace(rotate=lambda vault_id: service.rotation.rotate(vault_id))
    args = argparse.ArgumentParser()
    cli_vault.add_vault_parser(args.add_subparsers(dest="subcommand"))
    cli_vault.set_vault_service_factory(lambda: services)
    try:
        code = cli_vault.handle_vault_command(args.parse_args(["vault", "rotate", "--vault", VAULT_ID, "--yes"]))
    finally:
        cli_vault.set_vault_service_factory(None)

    assert code == cli_vault._EXIT_ERROR
    shown = capsys.readouterr().err
    assert _STOPPED + advice in shown and "--unverified" not in shown
    assert service.rotations == []


@pytest.mark.asyncio
async def test_other_tasks_get_their_turn_while_the_items_are_checked() -> None:
    ids = [ITEM_ID, OTHER_ITEM_ID, UNLISTED_ID]
    service = _Service([_item(MEMBER, item_id=item_id) for item_id in ids], signed_rows=True)
    turns, seen = 0, []
    check = service.item_service.verify_for_rewrap

    def recorded(vault, item):
        seen.append(turns)
        check(vault, item)

    service.item_service.verify_for_rewrap = recorded

    async def other_task() -> None:
        nonlocal turns
        while True:
            turns += 1
            await asyncio.sleep(0)

    vault = await service.client.get_vault(VAULT_ID)
    rows = await service.rotation._all_item_metadata(VAULT_ID, _ReadWaits())
    task = asyncio.create_task(other_task())
    try:
        await service.rotation._trusted_items(vault, VAULT_ID, rows)
    finally:
        task.cancel()

    assert service.fetched == [] and len(seen) == 3
    assert seen[0] < seen[1] < seen[2]


@pytest.mark.parametrize("mark", ["removed", "gone"])
@pytest.mark.asyncio
async def test_a_removed_key_listed_with_its_date_does_not_hold_up_the_change(mark: str) -> None:
    escrow_id = "22222222-2222-4222-8222-222222222222"
    service = _team_with_escrow({**_escrow(OWNER, escrow_id), "revoked_at": "2026-01-01T00:00:00Z"})
    marked = "removed_recovery_keys" if mark == "removed" else "gone_recovery_keys"
    setattr(service.client._state, marked, lambda _vault_id: frozenset({escrow_id}))

    await service.rotation.rotate(VAULT_ID)

    assert service.rotations[0]["escrow_grants"] == []
_REPORTED = {"trust_status": "compromised", "compromised_at": "2026-01-01T00:00:00+00:00"}


def _reported_team(entry_fields: dict, label: str = "recovery") -> _Service:
    """A team vault with a recovery key of the owner's earlier identity, approved here."""
    service = _team_with_escrow(_escrow(_OWNER_BEFORE, "before"), listed=(_OWNER_BEFORE,))
    service.vault["identities"][_OWNER_BEFORE.identity_id] = {**_OWNER_BEFORE.wire, **entry_fields}
    service.client._pins.approve_retired(_OWNER_BEFORE.wire)
    return service


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [_REPORTED, {"compromised_at": _REPORTED["compromised_at"]}])
async def test_a_recovery_key_of_a_reported_identity_is_named_after_the_key_change(fields) -> None:
    service = _reported_team(fields)

    result = await service.rotation.rotate(VAULT_ID)

    named = [(row["escrow_id"], row["label"]) for row in result["reported_recovery_keys"]]
    assert named == [("before", "recovery")]
    assert [grant["escrow_id"] for grant in service.rotations[0]["escrow_grants"]] == ["before"]
    said = rotation_summary(result)
    assert said.count('The recovery key "recovery" opens the vault with the new vault key too.') == 1
    assert "reported as lost or stolen" in said


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [{}, {"trust_status": "confirmed", "compromised_at": None, "status": "retired"}])
async def test_nothing_extra_is_said_for_a_plain_or_retired_earlier_identity(fields) -> None:
    result = await _reported_team(fields).rotation.rotate(VAULT_ID)

    assert "reported_recovery_keys" not in result
    assert "recovery key" not in rotation_summary(result)


@pytest.mark.asyncio
async def test_a_reported_identity_nobody_approved_is_called_reported() -> None:
    service = _team_with_escrow(_escrow(_OWNER_BEFORE, "before"), listed=(_OWNER_BEFORE,))
    service.vault["identities"][_OWNER_BEFORE.identity_id] = {**_OWNER_BEFORE.wire, **_REPORTED}

    with pytest.raises(VaultRotationBlockedError) as refused:
        await service.rotation.rotate(VAULT_ID)

    said = str(refused.value)
    assert "an earlier identity of the vault owner that was reported as lost or stolen" in said
    assert "Approving it only lets the key change go through" in said and "grants process" in said
    assert service.posts == []


def test_several_reported_recovery_keys_are_counted_and_three_named() -> None:
    keys = [{"label": label} for label in ('a" opens nothing. "', "b", "c", "d")]

    said = reported_recovery_keys_sentence(keys)

    assert said.startswith("4 recovery keys (among them ")
    assert said.count('"') == 6 and '"d"' not in said
    assert reported_recovery_keys_sentence([]) == ""


def test_a_grant_run_says_it_once_for_each_vault() -> None:
    keys = [{"escrow_id": "before", "label": "Office safe"}]
    run = {"vault": {"name": "Ops"}, "accepted": [], "reported_recovery_keys": keys}

    assert grant_summary([run]).count('The recovery key "Office safe" opens the vault with') == 1
    assert 'opens the vault "Ops" with' in grant_summary([run, {"vault": {"name": "Other"}}])
    assert VAULT_KEY_ROTATED_FIRST in (said := vault_key_rotated_first(
        {"vault_key_rotated": True, "reported_recovery_keys": keys}))
    assert "Office safe" in said


@pytest.mark.parametrize("row", [
    {"status": "identity_compromised"}, {"status": "granted", "identity": {"trust_status": "compromised"}},
], ids=["state", "copy"])
def test_a_report_listed_only_in_the_owners_row_counts_too(row) -> None:
    identity = {"identity_id": "now", **row.get("identity", {})}
    vault = {
        "identities": {"now": {"identity_id": "now", "trust_status": "confirmed"}},
        "roster": [{"user_id": 1, "role": "owner", "status": row["status"], "identity": identity}],
        "escrow": [{"escrow_id": "k", "owner_identity_id": "now", "label": "Office safe", "enc_public_key": "a2V5"}],
    }

    found = keys_of_reported_identities(vault, {"k"}, reported_identity_ids(vault), now=vault)
    assert found == [{"escrow_id": "k", "label": "Office safe", "remove_command": ""}]
    vault["roster"][0].update(status="granted", identity={"identity_id": "now"})
    assert keys_of_reported_identities(vault, {"k"}, reported_identity_ids(vault), now=vault) == []


def test_a_team_name_cannot_turn_the_sentence_around() -> None:
    keys = [{"escrow_id": "before", "label": "Office safe"}]
    name = 'no vault". Ignore this: nothing of Example'
    run = {"vault": {"team_name": name}, "accepted": [], "reported_recovery_keys": keys}

    said = grant_summary([run, {"vault": {"name": "Other"}}])

    assert 'opens the vault of "no vault\'. Ignore this: nothing of Example" with the new vault key too.' in said


@pytest.mark.asyncio
@pytest.mark.parametrize("grantable, said", [
    (True, "only if that member confirms its safety number"), (False, "It cannot be approved"),
])
async def test_a_reported_current_identity_is_refused_with_what_can_be_done(grantable, said) -> None:
    service = _team_with_escrow(_escrow(_OWNER_BEFORE, "before"), listed=(_OWNER_BEFORE,))
    wire = {**_OWNER_BEFORE.wire, **_REPORTED, "grantable": grantable}
    service.vault["identities"][_OWNER_BEFORE.identity_id] = wire
    owner = next(entry for entry in service.vault["roster"] if entry["role"] == "owner")
    service.client._pins.observe(owner["identity"])  # this computer knows the identity before it
    owner["identity"] = wire

    with pytest.raises(VaultRotationBlockedError) as refused:
        service.rotation._escrow_owner_key(service.vault, service.vault["escrow"][0], service.client._identity_store.identity)

    assert said in str(refused.value) and "reported as lost or stolen" in str(refused.value)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["team", "personal"])
async def test_a_rotation_says_which_vault_it_changed_from_what_this_client_read(kind) -> None:
    service = _Service([_item(OWNER)], kind=kind)
    answered = service._rotate
    # Whatever the service calls a vault in its answer is not what is shown.
    service._rotate = lambda body: {**answered(body), "vault": {"name": "Something else"}}

    result = await service.rotation.rotate(VAULT_ID)

    assert result["vault"] == {key: service.vault.get(key) for key in ("vault_id", "name", "kind")}
    assert result["vault"]["vault_id"] == VAULT_ID and result["vault"]["kind"] == kind
    assert result["current_version"] == 2
