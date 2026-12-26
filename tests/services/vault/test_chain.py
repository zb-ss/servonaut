"""The version chain: which format a vault is in, and what a record must prove."""
from __future__ import annotations

import base64
import copy
import random
import uuid
from typing import Any

import pytest

from servonaut.services.vault import chain, crypto, crypto_v2
from servonaut.services.vault.chain import KnownHead, OwnIdentity, VaultRefused, verify_chain
from servonaut.services.vault.errors import vault_failure_reason

VAULT_ID = "11111111-1111-4111-8111-111111111111"
TEAM = "team:11111111-1111-4111-8111-111111111111"
ME = OwnIdentity("0b6b1f3e-2c4d-4e5f-8a9b-0c1d2e3f4a5b", 42, b"\x11" * 32, b"\x12" * 32)
OTHER = OwnIdentity("1c7c2f4f-3d5e-4f60-9bac-1d2e3f4a5b6c", 43, b"\x21" * 32, b"\x22" * 32)
STRANGER = OwnIdentity("2d8d3050-4e6f-4071-8cbd-2e3f40516a7c", 44, b"\x31" * 32, b"\x32" * 32)  # leak-guard:allow, an invented id
KEYS = {ME.identity_id: ME.sig_public_key, OTHER.identity_id: OTHER.sig_public_key}


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def record(number: int, layout: int, previous: bytes, creator: OwnIdentity, *, scope: str = TEAM,
           key: bytes | None = None, label: bool | None = None) -> dict[str, Any]:
    """A correctly signed wire record of one format."""
    key = key or bytes([number]) * 32
    if layout == 1:
        public = crypto.x25519_public(key)
        message = crypto.version_message(VAULT_ID, scope, number, public, previous, creator.identity_id)
        fields = {"public_key": b64(public), "key_commitment": None}
    else:
        commitment = crypto_v2.key_commitment(key, VAULT_ID, scope, number)
        message = crypto_v2.version_message(VAULT_ID, scope, number, commitment, previous, creator.identity_id)
        fields = {"public_key": None, "key_commitment": b64(commitment)}
    signature = crypto.sign(creator.signing_seed, message)
    wire = {
        "version": number, **fields, "prev_hash": b64(previous), "signature": b64(signature),
        "record_hash": b64(crypto.record_hash(message, signature)), "creator_identity_id": creator.identity_id,
    }
    if label is not False:
        wire["format"] = layout
    return wire


def vault(layouts: tuple[int, ...] = (1, 2), *, scope: str = TEAM, creator: OwnIdentity = OTHER,
          creators: list[OwnIdentity] | None = None) -> dict[str, Any]:
    previous = crypto.ZERO_HASH
    records = []
    for number, layout in enumerate(layouts, start=1):
        signer = creators[number - 1] if creators else creator
        records.append(record(number, layout, previous, signer, scope=scope))
        previous = base64.b64decode(records[-1]["record_hash"])
    return {
        "vault_id": VAULT_ID, "scope": scope, "kind": "personal" if scope.startswith("user:") else "team",
        "format": layouts[-1], "current_version": len(layouts), "versions": records,
    }


def check(value: Any, **kwargs: Any) -> chain.VerifiedChain:
    kwargs.setdefault("creator_keys", KEYS)
    kwargs.setdefault("vault_id", VAULT_ID)
    return verify_chain(value, **kwargs)


def refused(code: str, value: Any, **kwargs: Any) -> VaultRefused:
    with pytest.raises(VaultRefused) as caught:
        check(value, **kwargs)
    assert caught.value.code == code
    return caught.value


@pytest.mark.parametrize("layouts", [(1,), (2,), (1, 1, 1), (2, 2), (1, 1, 2, 2)])
def test_a_signed_chain_gives_the_facts_of_every_version(layouts: tuple[int, ...]) -> None:
    value = vault(layouts)
    result = check(value)
    assert [version.format for version in result.versions] == list(layouts)
    assert result.format == layouts[-1] and result.head.version == len(layouts)
    for version, wire in zip(result.versions, value["versions"]):
        assert version.record_hash == base64.b64decode(wire["record_hash"])
        assert (version.public_key is None) == (version.format == 2)
        assert (version.key_commitment is None) == (version.format == 1)
        assert result.version(version.version) is version
    assert result.known_head == KnownHead(len(layouts), result.head.record_hash, layouts[-1])


@pytest.mark.parametrize("number", [0, 3, True, None, "1"])
def test_only_a_version_of_the_chain_can_be_asked_for(number: Any) -> None:
    with pytest.raises(VaultRefused):
        check(vault((1, 2))).version(number)


def test_labels_are_optional_but_never_wrong() -> None:
    value = vault((1, 2))
    del value["format"], value["kind"]
    for wire in value["versions"]:
        del wire["format"]
    assert check(value).format == 2


@pytest.mark.parametrize("field, other", [("key_commitment", b64(b"k" * 32)), ("public_key", b64(b"p" * 32))])
def test_a_record_with_both_or_no_key_field_is_refused(field: str, other: str) -> None:
    layouts = (1,) if field == "key_commitment" else (2,)
    both = vault(layouts)
    both["versions"][0][field] = other
    refused("key_fields", both)
    neither = vault(layouts)
    neither["versions"][0]["public_key"] = neither["versions"][0]["key_commitment"] = None
    refused("key_fields", neither)


@pytest.mark.parametrize("layout, claimed", [(1, 2), (2, 1)])
def test_the_label_of_a_record_never_decides_the_format(layout: int, claimed: int) -> None:
    value = vault((layout,))
    value["versions"][0]["format"] = claimed
    refused("format_label", value)


@pytest.mark.parametrize("layout, claimed", [(1, 2), (2, 1)])
def test_a_signature_of_one_layout_does_not_verify_under_the_other(layout: int, claimed: int) -> None:
    value = vault((layout,))
    wire = value["versions"][0]
    fields = ("public_key", "key_commitment") if layout == 1 else ("key_commitment", "public_key")
    wire[fields[1]], wire[fields[0]] = wire[fields[0]], None
    wire["format"] = value["format"] = claimed
    refused("signature", value)


def test_the_label_of_the_vault_must_agree_with_the_head() -> None:
    value = vault((1, 2))
    value["format"] = 1
    refused("format_label", value)
    value["format"] = True
    refused("format_label", value)


def test_no_first_format_after_the_second() -> None:
    refused("format_step_back", vault((1, 2, 1)))


def test_numbering_links_and_hashes_are_checked() -> None:
    value = vault((1, 1))
    value["versions"] = value["versions"][1:]
    refused("numbering", value)
    value = vault((1, 1))
    value["versions"][1] = record(2, 1, b"\x05" * 32, OTHER)
    refused("prev_hash", value)
    value = vault((2, 2))
    value["versions"][1]["record_hash"] = value["versions"][0]["record_hash"]
    refused("record_hash", value)
    value = vault((2, 2))
    value["versions"][1]["signature"] = value["versions"][0]["signature"]
    refused("signature", value)


@pytest.mark.parametrize("current", [1, 3])
def test_the_current_version_is_the_end_of_the_chain(current: int) -> None:
    value = vault((1, 2))
    value["current_version"] = current
    refused("current_version", value)


def test_an_unknown_creator_is_named_to_the_caller_only() -> None:
    error = refused("creator_not_pinned", vault((1,), creator=STRANGER))
    assert error.identity_id == STRANGER.identity_id
    assert STRANGER.identity_id not in str(error) == vault_failure_reason(error)


def test_another_vault_is_refused() -> None:
    refused("vault_mismatch", vault(), vault_id=VAULT_ID[:-1] + "2")


def test_the_known_head_cannot_be_taken_back() -> None:
    value = vault((1, 1, 2))
    head = check(value).known_head
    assert check(value, known=head).known_head == head
    longer = vault((1, 1, 2, 2))
    assert check(longer, known=head).head.version == 4
    refused("rolled_back", vault((1, 1)), known=head)
    fork = vault((1, 1, 2), creator=ME)
    refused("rolled_back", fork, known=head)
    refused("rolled_back", value, known=KnownHead(3, head.record_hash, 1))
    refused("rolled_back", value, known=KnownHead(2, head.record_hash, 1))
    refused("malformed", value, known=KnownHead(0, head.record_hash, 2))
    refused("unverified", value, known=(3, head.record_hash, 2))


def test_an_upgraded_vault_is_not_accepted_in_its_older_state() -> None:
    upgraded = check(vault((1, 1, 2))).known_head
    refused("rolled_back", vault((1, 1)), known=upgraded)


def personal(layouts: tuple[int, ...] = (1, 2), **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("creator", ME)
    return vault(layouts, scope=f"user:{ME.user_id}", **kwargs)


def test_a_personal_vault_trusts_only_my_own_identity() -> None:
    assert check(personal(), me=ME, creator_keys={}).head.personal
    refused("personal_owner", personal())
    refused("personal_owner", personal(), me=OTHER)
    # A creator the caller would trust elsewhere signs nothing here.
    refused("creator_not_pinned", personal(creators=[ME, OTHER]), me=ME)


def test_a_personal_vault_ignores_keys_given_under_my_identity_id() -> None:
    forged = OwnIdentity(ME.identity_id, ME.user_id, b"\x77" * 32, b"\x78" * 32)
    refused("signature", personal(creator=forged), me=ME, creator_keys={ME.identity_id: forged.sig_public_key})


@pytest.mark.parametrize("scope, kind", [(TEAM, "personal"), ("user:42", "team"), (TEAM, None), ("user:42", "x")])
def test_the_kind_label_must_agree_with_the_signed_scope(scope: str, kind: Any) -> None:
    value = vault((1,), scope=scope, creator=ME)
    value["kind"] = kind
    refused("kind_scope", value, me=ME)


def test_a_request_to_update_is_a_fault_of_the_service() -> None:
    value = vault()
    value["my_grant"] = {"version": 2, "update_required": True}
    refused("server_fault", value)
    value["my_grant"] = {"version": 2}
    assert check(value)
    value["my_grant"] = None
    assert check(value)


WRONG = [None, True, 0, -1, 1.5, "", "x", "!!", [], {}, [1], 1 << 70, "\udc80"]


@pytest.mark.parametrize("layouts", [(1, 1), (2, 2), (1, 2)])
def test_a_null_or_wrong_type_anywhere_is_a_refusal(layouts: tuple[int, ...]) -> None:
    good = vault(layouts)
    head = check(good).known_head
    paths = [(name,) for name in good] + [
        ("versions", index, name) for index, wire in enumerate(good["versions"]) for name in wire
    ] + [("versions", index) for index in range(len(good["versions"]))]
    for path in paths:
        for wrong in WRONG:
            damaged = copy.deepcopy(good)
            target = damaged
            for step in path[:-1]:
                target = target[step]
            if wrong is None and target[path[-1]] is None:
                continue
            target[path[-1]] = wrong
            try:
                check(damaged, known=head)
            except VaultRefused:
                continue
            pytest.fail(f"accepted {wrong!r} at {path}")


@pytest.mark.parametrize("value", [None, 1, "vault", [], {}])
def test_something_that_is_no_vault_is_a_refusal(value: Any) -> None:
    refused("malformed" if not isinstance(value, dict) else "vault_mismatch", value)


@pytest.mark.parametrize("keys", [None, {OTHER.identity_id: None}, {OTHER.identity_id: 5}])
def test_unusable_creator_keys_are_a_refusal(keys: Any) -> None:
    with pytest.raises(VaultRefused):
        check(vault(), creator_keys=keys)


# --- The same answers as the first format's own chain check ------------------


def old_check(value: dict[str, Any], keys: dict[str, bytes], highest: tuple[int, bytes] | None) -> Any:
    """What the app does today: decode the wire records, then verify_version_chain."""
    def decode(text: Any) -> bytes:
        assert isinstance(text, str)
        return base64.b64decode(text, validate=True)

    def positive(number: Any) -> int:
        assert isinstance(number, int) and not isinstance(number, bool) and number >= 1
        return number

    vault_id, scope = str(value.get("vault_id", "")), str(value.get("scope", ""))
    assert vault_id == VAULT_ID and scope and isinstance(value.get("versions"), list)
    records = [
        {
            "vault_id": vault_id, "scope": scope, "version": positive(wire["version"]),
            "public_key": decode(wire["public_key"]), "prev_hash": decode(wire["prev_hash"]),
            "record_hash": decode(wire["record_hash"]), "creator_identity_id": str(wire["creator_identity_id"]),
            "signature": decode(wire["signature"]),
        }
        for wire in value["versions"]
    ]
    head = crypto.verify_version_chain(records, keys, highest)
    assert positive(value.get("current_version")) == head[0]
    return head


RECORD_FIELDS = ("version", "public_key", "prev_hash", "record_hash", "signature", "creator_identity_id")


def damage(rng: random.Random, value: dict[str, Any]) -> None:
    records = value["versions"]
    if not isinstance(records, list):
        return
    choice = rng.randrange(9)
    index = rng.randrange(len(records)) if records else 0
    wire = records[index] if records and isinstance(records[index], dict) else None
    if choice == 0 and wire is not None:
        name = rng.choice(RECORD_FIELDS)
        wrong = rng.choice(WRONG + ["drop"])
        if wrong == "drop":
            wire.pop(name, None)
        else:
            wire[name] = wrong
    elif choice == 1 and wire is not None:
        name = rng.choice(("public_key", "prev_hash", "record_hash", "signature"))
        raw = bytearray(base64.b64decode(wire.get(name) or "" if isinstance(wire.get(name), str) else "",
                                         validate=False)) or bytearray(32)
        how = rng.randrange(3)
        if how == 0:
            raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
        elif how == 1:
            raw = raw[:-1]
        else:
            raw += b"\0"
        wire[name] = b64(bytes(raw))
    elif choice == 2 and records:
        rng.choice((
            lambda: records.pop(index),
            lambda: records.insert(index, copy.deepcopy(records[index])),
            lambda: records.reverse(),
            lambda: records.append(rng.choice([None, 1, "x", []])),
            lambda: records.clear(),
        ))()
    elif choice == 3 and wire is not None:
        other = records[rng.randrange(len(records))]
        name = rng.choice(RECORD_FIELDS)
        if isinstance(other, dict) and name in other:
            wire[name] = other[name]
    elif choice == 4:
        value["current_version"] = rng.choice([0, 1, 2, 3, 4, 5, 6, None, "2", True, 2.0])
    elif choice == 5:
        value[rng.choice(("vault_id", "scope"))] = rng.choice(["", "team:other", None, 7, VAULT_ID.upper()])
    elif choice == 6:
        value["versions"] = rng.choice([None, {}, "x", 0])
    elif choice == 7 and records:
        # Signed anew from one point on: still a valid chain, or one that forks.
        kept = records[:index]
        previous = base64.b64decode(kept[-1]["record_hash"]) if kept and _hash_of(kept[-1]) else crypto.ZERO_HASH
        creator = rng.choice((ME, OTHER, STRANGER))
        for number in range(index + 1, len(records) + 1):
            kept.append(record(number, 1, previous, creator, scope=TEAM, key=bytes([number + 100]) * 32,
                               label=False))
            previous = base64.b64decode(kept[-1]["record_hash"])
        value["versions"] = kept


def _hash_of(wire: Any) -> bool:
    try:
        return len(base64.b64decode(wire["record_hash"], validate=True)) == 32
    except (TypeError, KeyError, ValueError):
        return False


def test_first_format_chains_get_the_same_answer_as_before() -> None:
    rng = random.Random(20260)
    accepted = refused_count = 0
    for _ in range(4000):
        value = vault((1,) * rng.randrange(1, 6), creators=None, creator=rng.choice((ME, OTHER)))
        del value["format"], value["kind"]
        for wire in value["versions"]:
            del wire["format"], wire["key_commitment"]
        seen = check(value).known_head
        known = rng.choice((None, seen, KnownHead(rng.randrange(1, seen.version + 1), b"\0" * 32, 1),
                            KnownHead(seen.version + 1, seen.record_hash, 1),
                            KnownHead(1, base64.b64decode(value["versions"][0]["record_hash"]), 1)))
        for _ in range(rng.choice((0, 1, 1, 1, 2, 3))):
            damage(rng, value)
        try:
            before: Any = old_check(value, KEYS, None if known is None else (known.version, known.record_hash))
        except Exception:  # noqa: BLE001 - any failure of the old path is a refusal
            before = None
        try:
            result = check(value, known=known)
            after: Any = (result.head.version, result.head.record_hash)
        except VaultRefused:
            after = None
        assert after == before, (value, known)
        accepted += after is not None
        refused_count += after is None
    assert accepted > 500 and refused_count > 2000
