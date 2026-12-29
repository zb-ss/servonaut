"""The trusted keys and vault states handed to a new computer."""
from __future__ import annotations

import hashlib
import random
from dataclasses import replace

import pytest

from servonaut.services.vault import crypto, crypto_v2, pins_blob
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.pins_blob import (
    LocalAnchors,
    build_pins,
    export_pins,
    merge_pins,
    read_pins,
)

VAULT = "3f0c8d2a-9b1e-4c6f-8d7a-5e4b3c2a1f00"
OTHER_VAULT = "11111111-1111-4111-8111-111111111111"
SUITE = crypto_v2.SUITE
BUNDLE = hashlib.sha256(b"the identity handed over").digest()
MARK = BUNDLE.hex()


def build(anchors: LocalAnchors) -> pins_blob.BuiltPins:
    return build_pins(anchors, bundle_fingerprint=BUNDLE)


def merge(here: LocalAnchors, pins: crypto_v2.Pins, **kwargs) -> pins_blob.Merged:
    return merge_pins(here, pins, bundle_fingerprint=BUNDLE, **kwargs)


def h(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def head(version: int, name: str, fmt: int | None = None) -> dict:
    entry = {"version": version, "record_hash": h(name)}
    return entry if fmt is None else {**entry, "format": fmt}


def ca(user: str = "ca1", host: str = "host", generation: int | None = 1, **extra) -> dict:
    entry = {"user_ca_fingerprint": user, "host_ca_fingerprint": host, **extra}
    if generation is not None:
        entry["user_ca_generation"] = generation
    return entry


def pins_of(*users: tuple[int, str, tuple[str, ...]]) -> dict[str, str]:
    """Identity pins as stored: user, current name (or ""), trusted names."""
    stored: dict[str, str] = {}
    for user_id, current, known in users:
        for name in known:
            stored[f"{user_id}:{h(name)}"] = h(name)
        if current:
            stored[str(user_id)] = h(current)
    return stored


FULL = LocalAnchors(
    identity_pins=pins_of((42, "a2", ("a1", "a2")), (7, "b", ("b",)), (9, "", ("c",))),
    keys_pins={f"42:{h('a2')}": {SUITE: h("k2")}},
    vault_heads={VAULT: head(2, "r2"), OTHER_VAULT: head(5, "o5")},
    vault_heads_v2={VAULT: head(3, "r3", 2), OTHER_VAULT: head(5, "o5", 1)},
    ca_teams={"b-team": ca(), "a-team": ca(user_ca_next_fingerprint="ca2",
                                             retired_user_ca_fingerprints=["z", "y"])},
    exposed=MARK,
)


def refuses(call, code: str = "pins_invalid") -> None:
    with pytest.raises(VaultRefused) as caught:
        call()
    assert caught.value.code == code


def test_the_order_is_fixed() -> None:
    pins = export_pins(FULL)
    assert [pin.user_id for pin in pins.identities] == [7, 9, 42, 42]
    assert [pin.fingerprint for pin in pins.identities[2:]] == sorted(
        bytes.fromhex(h(name)) for name in ("a1", "a2"))
    assert [pin.current for pin in pins.identities] == [True, False] + [
        pin.fingerprint.hex() == h("a2") for pin in pins.identities[2:]]
    assert [v.vault_id for v in pins.vault_heads] == sorted([VAULT, OTHER_VAULT])
    assert [c.team_slug for c in pins.ca_pins] == ["a-team", "b-team"]
    assert pins.ca_pins[0].retired_user_ca_fingerprints == ("y", "z")
    shuffled = replace(FULL, identity_pins=dict(reversed(list(FULL.identity_pins.items()))),
                       ca_teams=dict(reversed(list(FULL.ca_teams.items()))))
    assert build(shuffled) == build(FULL)


def test_keys_are_listed_by_suite_name_and_unknown_suites_ignored() -> None:
    anchors = replace(FULL, keys_pins={f"42:{h('a2')}": {"zz-next": h("n"), SUITE: h("k2")}})
    built = build(FULL)
    assert [key.suite for pin in read_pins(build(anchors).plain).identities for key in pin.keys] == [SUITE]
    (keys,) = [pin.keys for pin in export_pins(anchors).identities if pin.keys]
    assert [key.suite for key in keys] == sorted([SUITE, "zz-next"])
    plain = crypto_v2.encode_pins(export_pins(anchors, bundle_fingerprint=BUNDLE))
    assert read_pins(plain) == read_pins(built.plain)


def test_the_newer_head_of_a_vault_is_handed_over() -> None:
    heads = {v.vault_id: (v.version, v.format) for v in export_pins(FULL).vault_heads}
    assert heads == {VAULT: (3, 2), OTHER_VAULT: (5, 1)}
    moved_on = replace(FULL, vault_heads={VAULT: head(4, "r4")},
                       vault_heads_v2={VAULT: head(3, "r3", 1)})
    assert export_pins(moved_on).vault_heads[0].version == 4


def test_a_new_computer_gets_what_was_stored() -> None:
    built = build(FULL)
    assert built.left_out == 0
    merged = merge(LocalAnchors(), read_pins(built.plain))
    assert merged.conflicts == ()
    # All but the announced next user CA, which each computer learns by itself.
    wanted = export_pins(FULL)
    wanted = replace(wanted, ca_pins=tuple(replace(pin, next_user_ca_fingerprint=None) for pin in wanted.ca_pins))
    assert export_pins(merged.anchors) == wanted
    assert merged.anchors.identity_pins == FULL.identity_pins and merged.anchors.exposed
    # A format 2 head never gets an entry that older versions read.
    assert set(merged.anchors.vault_heads) == {OTHER_VAULT}


@pytest.mark.parametrize("broken", [
    {"identity_pins": {"42": "ab"}}, {"identity_pins": {"042": h("a")}},
    {"identity_pins": {"42:": h("a")}}, {"identity_pins": {f"42:{h('a')}": h("b")}, "keys_pins": {}},
    {"identity_pins": {"42": h("a").upper()}}, {"identity_pins": {42: h("a")}},
    {"keys_pins": {f"42:{h('never')}": {SUITE: h("k")}}},
    {"keys_pins": {f"42:{h('a2')}": {SUITE: "no"}}},
    {"vault_heads": {VAULT: head(0, "r")}}, {"vault_heads": {VAULT: {"version": True}}},
    {"vault_heads": {"no-uuid": head(1, "r")}, "vault_heads_v2": {}},
    {"vault_heads": {VAULT: head(3, "other")}},
    {"vault_heads": {VAULT: head(4, "r4")}},
    {"vault_heads_v2": {VAULT: head(3, "r3")}},
    {"ca_teams": {"t": ca(user="")}}, {"ca_teams": {"t": ca(generation=-1)}},
    {"ca_teams": {"t": ca(retired_user_ca_fingerprints="abc")}}, {"ca_teams": {"t": None}},
    {"exposed": 1}, {"exposed": True},
])
def test_nothing_is_built_from_a_damaged_or_contradicting_store(broken: dict) -> None:
    refuses(lambda: build(replace(FULL, **broken)), "local_state")
    refuses(lambda: merge(replace(FULL, **broken), read_pins(build(FULL).plain)), "local_state")


def big(current: int, earlier: int) -> LocalAnchors:
    users = [(i + 1, f"now{i}", (f"now{i}",)) for i in range(current)]
    users += [(10_000 + i, "", (f"old{i}",)) for i in range(earlier)]
    return LocalAnchors(identity_pins=pins_of(*users))


def test_over_the_limit_earlier_identities_go_first(monkeypatch: pytest.MonkeyPatch) -> None:
    anchors = big(3, 4)
    full = len(build(anchors).plain)
    one = (full - len(build(big(3, 0)).plain)) // 4
    for spare, left_out in ((0, 0), (1, 1), (one, 1), (one + 1, 2), (4 * one, 4)):
        monkeypatch.setattr(crypto_v2, "MAX_PINS_PLAIN_BYTES", full - spare)
        built = build(anchors)
        pins = read_pins(built.plain)
        assert built.left_out == left_out and len(pins.identities) == 7 - left_out
        assert sum(pin.current for pin in pins.identities) == 3
        assert list(pins.identities) == sorted(pins.identities, key=lambda p: (p.user_id, p.fingerprint))
    monkeypatch.setattr(crypto_v2, "MAX_PINS_PLAIN_BYTES", full - 4 * one - 1)
    refuses(lambda: build(anchors), "pins_too_large")


ONE = crypto_v2.IdentityPin(42, b"f" * 32, True, (crypto_v2.KeysPin(SUITE, b"k" * 32),))
HEAD = crypto_v2.VaultHeadPin(VAULT, 3, b"r" * 32, 2)
CA = crypto_v2.CaPin("team", "u", "h", 1, None, ("old",))


@pytest.mark.parametrize("pins", [
    crypto_v2.Pins(False, (ONE, ONE)),
    crypto_v2.Pins(False, (ONE, replace(ONE, current=False))),
    crypto_v2.Pins(False, (ONE, replace(ONE, fingerprint=b"g" * 32))),
    crypto_v2.Pins(False, (replace(ONE, user_id=0),)),
    crypto_v2.Pins(False, (replace(ONE, keys=ONE.keys * 2),)),
    crypto_v2.Pins(False, (replace(ONE, keys=(crypto_v2.KeysPin("zz", b"k" * 32),) * 2),)),
    crypto_v2.Pins(False, (), (HEAD, replace(HEAD, version=4))),
    crypto_v2.Pins(False, (), (replace(HEAD, version=0),)),
    crypto_v2.Pins(False, (), (), (CA, CA)),
    crypto_v2.Pins(False, (), (), (replace(CA, retired_user_ca_fingerprints=("a", "a")),)),
], ids=lambda pins: "")
def test_the_reader_refuses_repeated_and_impossible_entries(pins: crypto_v2.Pins) -> None:
    refuses(lambda: read_pins(crypto_v2.encode_pins(pins)))


def test_a_newer_vault_format_is_kept_as_it_is() -> None:
    pins = read_pins(crypto_v2.encode_pins(crypto_v2.Pins(False, (), (replace(HEAD, format=3),))))
    merged = merge(LocalAnchors(), pins).anchors
    assert merged.vault_heads_v2[VAULT]["format"] == 3 and merged.vault_heads == {}
    assert export_pins(merged).vault_heads[0].format == 3


def test_format_zero_is_refused() -> None:
    plain = crypto_v2.encode_pins(crypto_v2.Pins(False, (), (replace(HEAD, format=1),)))
    assert plain.count((1).to_bytes(8, "big")) == 1
    refuses(lambda: read_pins(plain.replace((1).to_bytes(8, "big"), bytes(8))))


def test_every_damaged_byte_truncation_and_addition_is_refused_or_read_whole() -> None:
    plain = build(FULL).plain
    for length in range(len(plain)):
        refuses(lambda: read_pins(plain[:length]))
    refuses(lambda: read_pins(plain + b"\0"))
    rng = random.Random(199)
    for offset in range(len(plain)):
        damaged = bytearray(plain)
        damaged[offset] ^= rng.choice((1, 0x20, 0x80, 0xFF))
        try:
            pins = read_pins(bytes(damaged))
        except VaultRefused:
            continue
        # What still reads is a different, complete value that merges without error.
        merge(LocalAnchors(), pins)


def test_the_writer_refuses_what_the_reader_would(monkeypatch: pytest.MonkeyPatch) -> None:
    twice = crypto_v2.Pins(False, (ONE, ONE))
    monkeypatch.setattr(pins_blob, "_fit", lambda pins: (twice, 0))
    refuses(lambda: build(FULL), "local_state")


def test_a_current_pin_without_history_stays_trusted() -> None:
    here = LocalAnchors(identity_pins={"42": h("a1")})
    merged = merge(here, handed(FULL)).anchors.identity_pins
    assert merged["42"] == h("a2") and merged[f"42:{h('a1')}"] == h("a1")
    unknown = LocalAnchors(identity_pins={"42": h("mine")})
    (conflict,) = merge(unknown, handed(FULL)).conflicts
    answered = merge(unknown, handed(FULL), accepted=[conflict]).anchors.identity_pins
    assert answered["42"] == h("a2") and answered[f"42:{h('mine')}"] == h("mine")


def handed(anchors: LocalAnchors) -> crypto_v2.Pins:
    return read_pins(build(anchors).plain)


def test_the_approvers_current_identity_wins_when_it_knows_ours() -> None:
    here = LocalAnchors(identity_pins=pins_of((42, "a1", ("a1", "x"))))
    merged = merge(here, handed(FULL))
    assert merged.conflicts == ()
    assert merged.anchors.identity_pins["42"] == h("a2")
    # Nothing that was trusted here is forgotten.
    assert all(f"42:{h(name)}" in merged.anchors.identity_pins for name in ("a1", "a2", "x"))


def test_an_identity_the_approver_never_saw_is_asked_about() -> None:
    here = LocalAnchors(identity_pins=pins_of((42, "mine", ("mine",))))
    merged = merge(here, handed(FULL))
    (conflict,) = merged.conflicts
    assert (conflict.kind, conflict.name, conflict.here, conflict.handed_over) == (
        "identity", "42", h("mine"), h("a2"))
    assert merged.anchors.identity_pins["42"] == h("mine")
    assert f"42:{h('a2')}" not in merged.anchors.identity_pins and merged.anchors.keys_pins == {}
    assert merged.anchors.identity_pins["7"] == h("b")  # the rest is taken
    answered = merge(here, handed(FULL), accepted=[conflict])
    assert answered.conflicts == () and answered.anchors.identity_pins["42"] == h("a2")
    stale = merge(here, handed(FULL), accepted=[replace(conflict, handed_over=h("a1"))])
    assert stale.anchors.identity_pins["42"] == h("mine")


def test_a_pinned_keys_record_is_never_replaced() -> None:
    here = LocalAnchors(identity_pins=pins_of((42, "a2", ("a2",))),
                        keys_pins={f"42:{h('a2')}": {SUITE: h("mine")}})
    merged = merge(here, handed(FULL))
    (conflict,) = merged.conflicts
    assert (conflict.kind, conflict.askable) == ("keys", False)
    again = merge(here, handed(FULL), accepted=[conflict])
    assert again.anchors.keys_pins == here.keys_pins and again.conflicts == (conflict,)


def vault_merge(here: LocalAnchors, version: int, name: str, fmt: int, **kwargs):
    there = LocalAnchors(vault_heads_v2={VAULT: head(version, name, fmt)})
    return merge(here, handed(there), **kwargs)


@pytest.mark.parametrize("fmt", [1, 2])
def test_the_higher_vault_version_wins(fmt: int) -> None:
    here = LocalAnchors(vault_heads_v2={VAULT: head(3, "r3", fmt)})
    higher = vault_merge(here, 4, "r4", fmt)
    lower = vault_merge(here, 2, "r2", fmt)
    assert higher.anchors.vault_heads_v2[VAULT]["version"] == 4
    assert (VAULT in higher.anchors.vault_heads) == (fmt == 1)
    assert lower.anchors.vault_heads_v2 == here.vault_heads_v2 and not lower.conflicts


def test_another_hash_for_the_same_version_is_asked_about() -> None:
    here = LocalAnchors(vault_heads={VAULT: head(3, "r3")}, vault_heads_v2={VAULT: head(3, "r3", 1)})
    merged = vault_merge(here, 3, "other", 1)
    (conflict,) = merged.conflicts
    assert conflict.askable and merged.anchors == here
    accepted = vault_merge(here, 3, "other", 1, accepted=[conflict]).anchors
    assert accepted.vault_heads[VAULT] == head(3, "other")
    (upgraded,) = vault_merge(here, 3, "other", 2).conflicts
    replaced = vault_merge(here, 3, "other", 2, accepted=[upgraded]).anchors
    assert VAULT not in replaced.vault_heads and export_pins(replaced).vault_heads[0].format == 2


@pytest.mark.parametrize("version", [2, 3, 4])
def test_a_vault_never_goes_back_to_an_older_format(version: int) -> None:
    here = LocalAnchors(vault_heads_v2={VAULT: head(3, "r3", 2 if version > 2 else 1)})
    fmt = 1 if version > 2 else 2
    merged = vault_merge(here, version, "x", fmt)
    (conflict,) = merged.conflicts
    assert not conflict.askable
    assert vault_merge(here, version, "x", fmt, accepted=[conflict]).anchors == here


def ca_merge(here: dict, there: dict, **kwargs):
    merged = merge(
        LocalAnchors(ca_teams={"team": here}), handed(LocalAnchors(ca_teams={"team": there})), **kwargs)
    return merged.anchors.ca_teams["team"], merged.conflicts


def test_an_unchanged_ca_keeps_everything() -> None:
    here = ca(retired_user_ca_fingerprints=["p"], note="kept")
    entry, conflicts = ca_merge(here, ca(retired_user_ca_fingerprints=["q"], user_ca_next_fingerprint="n"))
    assert conflicts == () and entry["note"] == "kept" and "user_ca_next_fingerprint" not in entry
    assert entry["retired_user_ca_fingerprints"] == ["q", "p"]
    assert ca_merge(ca(generation=None), ca(generation=4))[0]["user_ca_generation"] == 4


def test_a_rolled_over_ca_is_followed_forwards_only() -> None:
    newer = ca("ca2", generation=2, retired_user_ca_fingerprints=["ca1"])
    entry, conflicts = ca_merge(ca(), newer)
    assert conflicts == () and entry["user_ca_fingerprint"] == "ca2"
    assert entry["retired_user_ca_fingerprints"] == ["ca1"]
    behind, conflicts = ca_merge(entry, ca())
    assert conflicts == () and behind == entry


@pytest.mark.parametrize("there", [
    ca(host="other"), ca("ca2", generation=2), ca(generation=2),
    ca("ca2", generation=1, retired_user_ca_fingerprints=["ca1"]),
], ids=["host", "unrelated", "same-key-other-generation", "generation-not-higher"])
def test_any_other_ca_change_is_a_conflict(there: dict) -> None:
    entry, conflicts = ca_merge(ca(), there)
    kind = "ca_host" if there["host_ca_fingerprint"] == "other" else "ca"
    assert entry == ca() and [conflict.kind for conflict in conflicts] == [kind]


def test_an_accepted_ca_retires_the_one_it_replaces() -> None:
    _, (conflict,) = ca_merge(ca(), ca("ca2", generation=2))
    entry, conflicts = ca_merge(ca(), ca("ca2", generation=2), accepted=[conflict])
    assert conflicts == () and entry["retired_user_ca_fingerprints"] == ["ca1"]


def test_stored_retired_ca_keys_are_the_ones_kept_when_the_list_is_full() -> None:
    mine = [f"mine{i}" for i in range(pins_blob._RETIRED_KEPT)]
    entry, _ = ca_merge(ca(retired_user_ca_fingerprints=mine), ca(retired_user_ca_fingerprints=["theirs"]))
    assert entry["retired_user_ca_fingerprints"] == mine


def test_the_exposed_mark_belongs_to_the_identity_handed_over() -> None:
    marked, clear = LocalAnchors(exposed=MARK), LocalAnchors()
    other = LocalAnchors(exposed="ab" * 32)
    assert merge(marked, handed(clear)).anchors.exposed == MARK
    assert merge(clear, handed(marked)).anchors.exposed == MARK
    assert merge(other, handed(marked)).anchors.exposed == MARK
    # A mark for an identity that was reset ends here.
    assert merge(other, handed(clear)).anchors.exposed is None
    assert merge(clear, handed(clear)).anchors.exposed is None
    assert handed(marked).exposed and not handed(other).exposed and not handed(clear).exposed


def test_an_approver_that_is_behind_moves_nothing_back() -> None:
    here = LocalAnchors(identity_pins=pins_of((42, "a2", ("a1", "a2"))))
    there = LocalAnchors(identity_pins=pins_of((42, "a1", ("a1",))))
    merged = merge(here, handed(there))
    assert merged.conflicts == () and merged.anchors.identity_pins == here.identity_pins


def test_no_question_when_a_yes_changes_nothing() -> None:
    here = LocalAnchors(identity_pins=pins_of((42, "mine", ("mine",))))
    there = LocalAnchors(identity_pins=pins_of((42, "", ("old",))))
    merged = merge(here, handed(there))
    assert merged.conflicts == () and merged.anchors.identity_pins["42"] == h("mine")
    assert f"42:{h('old')}" in merged.anchors.identity_pins


def test_a_host_ca_behind_stays_out_of_the_answer() -> None:
    mine = ca("ca2", generation=3, retired_user_ca_fingerprints=["ca1"])
    entry, (conflict,) = ca_merge(mine, ca("ca1", host="other", generation=1))
    assert (conflict.kind, conflict.askable) == ("ca_host", False)
    assert ca_merge(mine, ca("ca1", host="other", generation=1), accepted=[conflict])[0] == mine


def test_another_user_ca_and_host_ca_are_one_question() -> None:
    mine = ca("ca2", generation=3)
    both = ca("ca9", host="other", generation=4)
    entry, (conflict,) = ca_merge(mine, both)
    assert entry == mine and (conflict.kind, conflict.askable) == ("ca", True)
    assert (conflict.here, conflict.handed_over) == ("ca2", "ca9")
    assert (conflict.host_here, conflict.host_handed_over) == (mine["host_ca_fingerprint"], "other")
    # An answer about another host CA is not an answer about this one.
    assert ca_merge(mine, both, accepted=[replace(conflict, host_handed_over="third")])[0] == mine
    accepted, conflicts = ca_merge(mine, both, accepted=[conflict])
    assert conflicts == ()
    assert (accepted["user_ca_fingerprint"], accepted["host_ca_fingerprint"]) == ("ca9", "other")


@pytest.mark.parametrize("generation", [2, 9])
def test_a_ca_generation_never_goes_back(generation: int) -> None:
    _, (conflict,) = ca_merge(ca(generation=9), ca("other", generation=generation))
    assert not conflict.askable


def test_the_stored_generation_is_kept_when_none_is_handed_over() -> None:
    there = ca("ca2", generation=None, retired_user_ca_fingerprints=["ca1"])
    entry, conflicts = ca_merge(ca(generation=3), there)
    assert conflicts == () and (entry["user_ca_fingerprint"], entry["user_ca_generation"]) == ("ca2", 3)


def test_an_empty_retired_key_is_refused() -> None:
    pins = crypto_v2.Pins(False, (), (), (replace(CA, retired_user_ca_fingerprints=("",)),))
    refuses(lambda: read_pins(crypto_v2.encode_pins(pins)))


def test_a_mark_does_not_travel_with_another_identity() -> None:
    other = hashlib.sha256(b"after the reset").digest()
    pins = read_pins(build_pins(LocalAnchors(exposed=MARK), bundle_fingerprint=other).plain)
    assert not pins.exposed
    assert merge_pins(LocalAnchors(exposed=MARK), pins, bundle_fingerprint=other).anchors.exposed is None


@pytest.mark.parametrize("fmt", [True, 0, -1, "1"])
def test_a_vault_format_is_a_positive_number(fmt) -> None:
    pins = crypto_v2.Pins(False, (), (replace(HEAD, format=fmt),))
    with pytest.raises(crypto.VaultCryptoError):
        crypto_v2.encode_pins(pins)
    with pytest.raises(crypto.VaultCryptoError, match="vault format"):
        crypto_v2._vault_format(fmt)


def test_a_host_ca_beside_the_same_user_ca_can_be_taken_by_a_yes() -> None:
    mine = ca(generation=3)
    theirs = ca(host="other", generation=3)
    entry, (conflict,) = ca_merge(mine, theirs)
    assert (conflict.kind, conflict.askable, entry) == ("ca_host", True, mine)
    assert ca_merge(mine, theirs, accepted=[conflict])[0]["host_ca_fingerprint"] == "other"


@pytest.mark.parametrize("theirs", [
    ca(host="other", generation=5), ca(host="other", generation=2), ca("ca9", host="other", generation=3),
], ids=["a newer generation of the same key", "an older one", "another key that is not newer"])
def test_no_host_question_is_put_beside_a_user_ca_that_cannot_change(theirs: dict) -> None:
    mine = ca(generation=3)
    entry, (conflict,) = ca_merge(mine, theirs)
    assert (conflict.kind, conflict.askable, entry) == ("ca", False, mine)


def test_the_host_ca_of_a_computer_that_is_behind_is_not_asked_about() -> None:
    mine = ca("ca2", generation=3, retired_user_ca_fingerprints=["ca1"])
    entry, (conflict,) = ca_merge(mine, ca("ca1", host="other", generation=2))
    assert (conflict.kind, conflict.askable, entry) == ("ca_host", False, mine)


def test_the_same_key_without_a_generation_keeps_the_stored_one() -> None:
    entry, conflicts = ca_merge(ca(generation=3), ca(generation=None))
    assert conflicts == () and entry["user_ca_generation"] == 3


@pytest.mark.parametrize("field", ["user_ca_fingerprint", "host_ca_fingerprint", "team_slug"])
def test_the_reader_refuses_an_empty_ca_name_or_fingerprint(field: str) -> None:
    pins = crypto_v2.Pins(False, (), (), (replace(CA, **{field: ""}),))
    refuses(lambda: read_pins(crypto_v2.encode_pins(pins)))


@pytest.mark.parametrize("exposed", ["true", MARK.upper(), MARK[:-1]])
def test_a_stored_mark_that_is_no_fingerprint_is_local_damage(exposed: str) -> None:
    here = LocalAnchors(exposed=exposed)
    refuses(lambda: export_pins(here), "local_state")
    refuses(lambda: export_pins(here, bundle_fingerprint=BUNDLE), "local_state")
    refuses(lambda: merge(here, crypto_v2.Pins(False)), "local_state")


def test_a_mark_that_cannot_be_read_stops_the_merge() -> None:
    pins = handed(LocalAnchors())
    refuses(lambda: merge_pins(LocalAnchors(exposed="true"), pins, bundle_fingerprint=bytes(32)), "local_state")


def test_the_announced_next_user_ca_is_never_handed_over() -> None:
    offered = ca("ca2", generation=2, retired_user_ca_fingerprints=["ca1"], user_ca_next_fingerprint="evil")
    entry, conflicts = ca_merge(ca(user_ca_next_fingerprint="ca2"), offered)
    # The one announced for the user CA that goes is dropped with it.
    assert conflicts == () and entry["user_ca_fingerprint"] == "ca2" and "user_ca_next_fingerprint" not in entry
    kept, _ = ca_merge(ca(user_ca_next_fingerprint="mine"), ca(user_ca_next_fingerprint="evil"))
    assert kept["user_ca_next_fingerprint"] == "mine"
    first = merge(LocalAnchors(), read_pins(build(replace(FULL, ca_teams={"t": ca(user_ca_next_fingerprint="evil")})).plain))
    assert "user_ca_next_fingerprint" not in first.anchors.ca_teams["t"]


def test_an_identity_question_counts_the_earlier_ones_that_would_come_along() -> None:
    (conflict,) = merge(LocalAnchors(identity_pins=pins_of((42, "mine", ("mine",)))), handed(FULL)).conflicts
    assert conflict.earlier == 1  # one earlier identity besides the shown one

    known = LocalAnchors(identity_pins=pins_of((42, "mine", ("mine", "a1"))))
    (conflict,) = merge(known, handed(FULL)).conflicts
    assert conflict.earlier == 0


def test_too_much_to_hand_over_names_the_recovery_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto_v2, "MAX_PINS_PLAIN_BYTES", 10)

    with pytest.raises(VaultRefused, match="use the recovery key on the new computer"):
        build(FULL)


def test_a_difference_between_identities_names_the_newer_keys_of_each() -> None:
    here = LocalAnchors(identity_pins=pins_of((42, "mine", ("mine",))),
                        keys_pins={f"42:{h('mine')}": {SUITE: h("my keys")}})

    (conflict,) = merge(here, handed(FULL)).conflicts

    assert (conflict.keys_here, conflict.keys_handed_over) == (h("my keys"), h("k2"))


def test_a_difference_between_keys_names_the_identity_they_belong_to() -> None:
    here = LocalAnchors(identity_pins=pins_of((42, "a2", ("a2",))),
                        keys_pins={f"42:{h('a2')}": {SUITE: h("mine")}})

    (conflict,) = merge(here, handed(FULL)).conflicts

    assert (conflict.kind, conflict.fingerprint) == ("keys", h("a2"))
