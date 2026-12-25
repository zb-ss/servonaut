"""The reader of the signed connector index.

``data/index_vectors.json`` is the format's shared test file, kept byte for
byte: every reader of the index has to give its results. Its keys are for
tests only. The other cases here are what that file can't show.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import subprocess
import sys
import time
import tracemalloc
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from servonaut.connectors import rules
from servonaut.connectors.market import trust_root
from servonaut.connectors.market.model import (
    Dropped,
    HeldKeys,
    InstalledVersion,
    ReaderSettings,
    Refused,
    State,
)
from servonaut.connectors.market.reader import (
    INDEX_MAX_BYTES,
    KEYS_MAX_BYTES,
    browse,
    read_index,
    read_keys,
    recheck,
    refresh,
    stored_blocks,
    stored_keys,
)

_FILE = Path(__file__).parents[1] / "data" / "index_vectors.json"
_SHA256 = "530bdb68fd06c1acbc4fd3b95608d2db3794f4a07d51137f2ac3c45203163c22"
_VECTORS = json.loads(_FILE.read_bytes())


def _when(text: str) -> int:
    moment = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    return int(moment.replace(tzinfo=timezone.utc).timestamp())


def _un64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _keys_from(entries) -> dict:
    return {entry["key_id"]: _un64(entry["public_key"]) for entry in entries}


def _settings_of(case: dict) -> ReaderSettings:
    config = {**_VECTORS["config"], **case.get("config", {})}
    return ReaderSettings(
        config["origin"], _keys_from(config["recovery_keys"]),
        frozenset(config["reserved_families"]), config["min_keys_version"],
    )


def _state_of(value: dict) -> State:
    held = value["keys"]
    keys = held and HeldKeys(
        held["version"], held["payload_sha256"], held["expires_at"],
        _keys_from(held["trusted"]),
    )
    return State(keys, value["sequence"], value["index_sha256"])


def _plain(state: State) -> dict:
    held = state.keys
    keys = held and {
        "version": held.version, "payload_sha256": held.payload_sha256,
        "expires_at": held.expires_at,
        "trusted": [{"key_id": k, "public_key": _b64(v)} for k, v in held.trusted.items()],
    }
    return {"keys": keys, "sequence": state.sequence, "index_sha256": state.index_sha256}


def _bytes(value) -> bytes:
    if isinstance(value, str):
        return base64.b64decode(value)
    return b"".join(
        base64.b64decode(part) if isinstance(part, str)
        else base64.b64decode(part["repeat"]) * part["times"]
        for part in value["concat"]
    )


def _view(view) -> dict:
    return {
        "connectors": [
            {"id": item.id,
             "versions": [{"version": v.version, "form": v.form} for v in item.versions]}
            for item in view.connectors
        ],
        "blocked": [
            {"id": b.id, "versions": list(b.versions), "action": b.action}
            for b in view.blocked
        ],
        "dropped": sorted((asdict(item) for item in view.dropped), key=json.dumps),
        "listed": sorted(
            [row.id, row.version, row.wheel_sha256, row.lock_sha256] for row in view.listed
        ),
    }


def _result(result) -> dict:
    return {key: value for key, value in asdict(result).items() if value is not None}


def _sorted_view(expect: dict) -> dict:
    view = expect.get("view")
    if not view:
        return expect
    return {**expect, "view": {
        **view, "dropped": sorted(view["dropped"], key=json.dumps),
        "listed": sorted(view["listed"]),
    }}


def _run(case: dict):
    """What the reader says, in the shape of the case's ``expect``."""
    settings, state, now = _settings_of(case), _state_of(case["state"]), _when(case["now"])
    given = case["input"]
    if case["op"] == "refresh":
        done = refresh(
            _bytes(given["keys_json"]), _bytes(given["index_json"]), now, state, settings,
        )
        return {"keys": _result(done.keys), "index": _result(done.index),
                "state_after": _plain(done.state)}
    try:
        if case["op"] == "keys":
            after = read_keys(_bytes(given["keys_json"]), now, state, settings)
            return {"result": "accepted", "state_after": _plain(after)}
        after, view = read_index(_bytes(given["index_json"]), now, state, settings)
    except Refused as refused:
        return {"result": "refused", "error": refused.error}
    if case["op"] == "recheck":
        return asdict(recheck(view, InstalledVersion(**given["installed"])))
    return {"result": "accepted", "state_after": _plain(after), "view": _view(view)}


def test_the_shared_file_is_the_published_one():
    assert hashlib.sha256(_FILE.read_bytes()).hexdigest() == _SHA256
    assert (_VECTORS["revision"], len(_VECTORS["cases"])) == (4, 444)
    assert set(_VECTORS["config"]["reserved_families"]) == rules.RESERVED_FAMILIES


@pytest.mark.parametrize("case", _VECTORS["cases"], ids=lambda case: case["name"])
def test_shared_case(case):
    assert _run(case) == _sorted_view(case["expect"]), case["proves"]


def test_this_release_trusts_no_key_yet():
    assert dict(trust_root.RECOVERY_KEYS) == {}
    assert trust_root.MIN_KEYS_VERSION == 0
    assert not trust_root.CANONICAL_ORIGIN.endswith("/")


# -- files made here ---------------------------------------------------------

_NOW = _when("2027-01-21T12:00:00Z")
_ORIGIN = "https://connectors.example.test"
_HASHES = {"wheel_sha256": "a" * 64, "lock_sha256": "b" * 64}


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class _Signer:
    def __init__(self, seed: int) -> None:
        self._private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        self.public = self._private.public_key().public_bytes_raw()
        self.key_id = hashlib.sha256(self.public).hexdigest()[:16]
        self.entry = {"key_id": self.key_id, "public_key": _b64(self.public)}

    def file(self, payload: bytes) -> bytes:
        signature = {"key_id": self.key_id, "signature": _b64(self._private.sign(payload))}
        return _canonical({"payload": _b64(payload), "signatures": [signature]})


_RECOVERY, _SIGNING = _Signer(1), _Signer(2)
_SETTINGS = ReaderSettings(
    _ORIGIN, {_RECOVERY.key_id: _RECOVERY.public}, rules.RESERVED_FAMILIES, 0,
)
_DATES = {"issued_at": "2027-01-20T09:00:00Z", "expires_at": "2027-02-03T09:00:00Z"}
_STATE = State(HeldKeys(
    1, "0" * 64, "2028-01-01T00:00:00Z", {_SIGNING.key_id: _SIGNING.public},
))


def _connector(name: str, *versions, **changes) -> dict:
    return {
        "id": f"community/{name}", "family": name, "title": "Made Up", "summary": "s",
        "publisher": {"name": "Example Author", "url": "https://git.example.test/x",
                      "verified_domain": None},
        "label": "reviewed", "source": "https://git.example.test/x/y", "license": "MIT",
        "successor": None,
        "versions": list(versions) or [{"version": "1.0.0", **_HASHES}],
        **changes,
    }


def _payload(*connectors, **changes) -> dict:
    return {
        "type": "servonaut.connectors.index", "schema": 1, "sequence": 1, **_DATES,
        "connectors": list(connectors), "blocked": [], **changes,
    }


def _index_file(*connectors, **changes) -> bytes:
    return _SIGNING.file(_canonical(_payload(*connectors, **changes)))


def _view_of(*connectors, **changes):
    return read_index(_index_file(*connectors, **changes), _NOW, _STATE, _SETTINGS)[1]


def _keys_payload(**changes) -> dict:
    return {
        "type": "servonaut.connectors.keys", "schema": 1, "version": 1, **_DATES,
        "keys": [_SIGNING.entry], "restart": None, **changes,
    }


def _refusal(function, *args) -> str:
    with pytest.raises(Refused) as caught:
        function(*args)
    return caught.value.error


def test_a_twin_counts_even_when_it_is_dropped_for_a_field():
    view = _view_of(_connector("twin"), _connector("twin", title=""))

    assert view.connectors == ()
    assert set(view.dropped) == {
        Dropped("connectors[0]", "connector_duplicate", "id"),
        Dropped("connectors[1]", "connector_invalid", "title"),
    }


def test_a_prefix_is_judged_by_the_id_and_not_by_the_family_field():
    view = _view_of(
        _connector("other", family="base"),  # id family "other", wrong field
        _connector("base-extra"),
        _connector("other-extra"),
    )

    assert [item.family for item in view.connectors] == ["base-extra"]
    assert Dropped("connectors[2]", "family_prefix", "family") in view.dropped


def test_a_version_listed_twice_counts_although_one_hash_is_unreadable():
    view = _view_of(_connector(
        "twin",
        {"version": "1.0.0", **_HASHES},
        {"version": "1.0.0", "wheel_sha256": "?", "lock_sha256": "b" * 64},
        {"version": "1.1.0", **_HASHES},
    ))

    assert [v.version for v in view.connectors[0].versions] == ["1.1.0"]
    assert set(view.dropped) == {
        Dropped(f"connectors[0].versions[{n}]", "version_duplicate", "version")
        for n in (0, 1)
    }
    # The readable entry still vouches for what is installed.
    assert recheck(view, InstalledVersion("community/twin", "1.0.0", **_HASHES)).listed


def test_a_view_names_the_key_that_signed_it():
    assert _view_of().key_id == _SIGNING.key_id


def test_a_stored_copy_gives_its_keys_and_blocks_whatever_the_time_says():
    block = {
        "id": "community/bad", "family": "bad", "title": "Bad", "versions": ["*"],
        "action": "quarantine", "reason": "Made up.", "since": "2027-01-20T09:00:00Z",
    }
    keys = _RECOVERY.file(_canonical(_keys_payload(
        issued_at="2020-01-01T00:00:00Z", expires_at="2020-02-01T00:00:00Z",
    )))
    held = stored_keys(keys, _SETTINGS)
    copy = _index_file(blocked=[block], sequence=1)

    (kept,) = stored_blocks(copy, held)

    assert (kept.id, kept.action, kept.versions) == ("community/bad", "disable", ("*",))
    assert _refusal(stored_blocks, _Signer(3).file(b"{}"), held) == "unknown_key"
    assert _refusal(stored_keys, copy, _SETTINGS) == "unknown_key"  # not a key list
    assert _refusal(read_keys, keys, _NOW, State(), _SETTINGS) == "expired"


@pytest.mark.parametrize("keys, index, results", [
    (None, b"", ("not_fetched", "not_read")),
    (b"{}", b"", ("refused", "not_read")),
    ("good", None, ("accepted", "not_fetched")),
    ("good", b"{}", ("accepted", "refused")),
])
def test_a_refresh_stops_where_it_has_to(keys, index, results):
    if keys == "good":
        keys = _RECOVERY.file(_canonical(_keys_payload()))

    done = refresh(keys, index, _NOW, State(), _SETTINGS)

    assert (done.keys.result, done.index.result) == results
    assert (done.state.keys is not None) == (results[0] == "accepted")
    assert done.view is None


def _held(expires: str) -> State:
    return State(HeldKeys(1, "0" * 64, expires, {_SIGNING.key_id: _SIGNING.public}))


# A copy to browse. The index is number 1, issued 2027-01-20, expiring
# 2027-02-03. Each row: the time asked, when the held key list expires, the
# number and hash remembered, who signed, what reading says, and what showing
# says ("shown", or the error).
_LATER, _SOONER = "2027-03-01T00:00:00Z", "2027-01-21T12:00:00Z"
_FAR, _RAN_OUT = "2028-01-01T00:00:00Z", "2027-01-21T00:00:00Z"
_OTHER = "f" * 64
_OLD_COPIES = {
    "index_expired": (_LATER, _FAR, 1, None, _SIGNING, "expired", "shown"),
    "key_list_expired": (_SOONER, _RAN_OUT, 1, None, _SIGNING, "key_list_expired", "shown"),
    "both_expired": (_LATER, "2027-02-01T00:00:00Z", 1, None, _SIGNING,
                     "key_list_expired", "shown"),
    "expired_and_replayed": (_LATER, _FAR, 2, None, _SIGNING, "expired", "replayed"),
    "expired_and_conflicting": (_LATER, _FAR, 1, _OTHER, _SIGNING, "expired", "conflicting"),
    "key_list_expired_and_replayed": (_SOONER, _RAN_OUT, 2, None, _SIGNING,
                                      "key_list_expired", "replayed"),
    "key_list_expired_and_key_gone": (_SOONER, _RAN_OUT, 1, None, _Signer(3),
                                      "key_list_expired", "unknown_key"),
    "issued_after_the_key_list_ran_out": (_SOONER, "2027-01-20T09:00:00Z", 1, None, _SIGNING,
                                          "key_list_expired", "key_list_expired"),
}


@pytest.mark.parametrize("row", _OLD_COPIES.values(), ids=_OLD_COPIES)
def test_only_a_copy_that_is_merely_old_is_shown(row):
    now, keys_expire, sequence, digest, signer, reading, showing = row
    data = signer.file(_canonical(_payload(_connector("made"))))
    state = State(_held(keys_expire).keys, sequence, digest)

    assert _refusal(read_index, data, _when(now), state, _SETTINGS) == reading

    if showing != "shown":
        assert _refusal(browse, data, _when(now), state, _SETTINGS) == showing
        return
    view = browse(data, _when(now), state, _SETTINGS)
    assert view.out_of_date and [item.family for item in view.connectors] == ["made"]


def test_a_current_copy_is_not_marked():
    assert not _view_of().out_of_date
    assert not browse(_index_file(), _NOW, _STATE, _SETTINGS).out_of_date


@pytest.mark.parametrize("data, now, state, error", [
    (_index_file(), "2027-01-18T00:00:00Z", _STATE, "not_yet_valid"),
    (_index_file(), "2027-03-01T00:00:00Z", State(), "no_key_list"),
    (_Signer(3).file(b"{}"), "2027-03-01T00:00:00Z", _STATE, "unknown_key"),
    (_index_file(sequence=0), "2027-03-01T00:00:00Z", _STATE, "payload_invalid"),
])
def test_nothing_else_is_forgiven_when_showing(data, now, state, error):
    assert _refusal(browse, data, _when(now), state, _SETTINGS) == error


# -- hostile input -----------------------------------------------------------


def _bounded(data: bytes, function=read_index) -> str:
    """The refusal of *data*, reached within a time and memory bound."""
    tracemalloc.start()
    started = time.perf_counter()
    try:
        error = _refusal(function, data, _NOW, _STATE, _SETTINGS)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert time.perf_counter() - started < 20  # generous: traced, on a busy machine
    assert peak < 300 * 1024 * 1024
    return error


def _filled(start: bytes, part: bytes, end: bytes) -> bytes:
    return start + part * ((INDEX_MAX_BYTES - len(start) - len(end)) // len(part)) + end


@pytest.mark.parametrize("data", [
    b"[" * INDEX_MAX_BYTES,
    b'{"a":' * (INDEX_MAX_BYTES // 5),
    _filled(b"[", b"[],", b"0]"),
    _filled(b"[", b"0,", b"0]"),
    _filled(b'{"a":1', b',"a":1', b"}"),
    b'{"a":' + b"9" * (INDEX_MAX_BYTES - 6) + b"}",
    b'"' + b"\\" * (INDEX_MAX_BYTES - 2) + b'"',
    _filled(b'{"payload":"', b"A", b'"}'),
], ids=["open", "deep", "arrays", "numbers", "twice", "digits", "escapes", "payload"])
def test_a_file_of_the_full_size_is_refused_in_bounds(data):
    assert len(data) <= INDEX_MAX_BYTES
    assert _bounded(data) in ("envelope_unreadable", "envelope_invalid")


@pytest.mark.parametrize("function, limit", [
    (read_index, INDEX_MAX_BYTES), (read_keys, KEYS_MAX_BYTES),
])
def test_one_byte_too_many_is_not_looked_at(function, limit):
    assert _bounded(b"[" * (limit + 1), function) == "too_large"


@pytest.mark.parametrize("entry", [
    {}, {"id": "a/b"}, {"id": "a/b-c-d-e-f-g-h-i-j-k-l-m-n-o-p"},
])
def test_as_many_entries_as_fit_are_dropped_in_bounds(entry):
    # base64 and the envelope leave about 1.5 MiB for the payload.
    count = 1_500_000 // (len(_canonical(entry)) + 1)
    data = _index_file(*([entry] * count))
    assert len(data) <= INDEX_MAX_BYTES
    started = time.perf_counter()

    view = read_index(data, _NOW, _STATE, _SETTINGS)[1]

    assert len(view.dropped) == count and time.perf_counter() - started < 15


# -- mutations -----------------------------------------------------------------


def _accepted_files():
    """Every accepted file of the shared cases that is small enough to damage."""
    for case in _VECTORS["cases"]:
        if case["op"] not in ("keys", "index") or case["expect"].get("result") != "accepted":
            continue
        data = _bytes(case["input"][f"{case['op']}_json"])
        if len(data) < 20_000:
            yield (case["op"], data, _settings_of(case), _state_of(case["state"]),
                   _when(case["now"]))


def _spots(value):
    """Every place in *value* that can be changed: ``(holder, key)``."""
    items = value.items() if isinstance(value, dict) else enumerate(value)
    for key, child in list(items):
        yield value, key
        if isinstance(child, (dict, list)):
            yield from _spots(child)


_SCRAPS = (
    None, True, False, 0, -1, 1, 2**53, "", " ", "*", "1.0.0", "a/b", "a-b/c-d", "é\u202e",
    "\x00", "https://git.example.test/x", [], [None], ["*"], ["list"], {}, {"sha256": "a" * 64},
    "9999-99-99T99:99:99Z", "2027-02-30T00:00:00Z", "x" * 2000,
)


def _replaced(rng: random.Random, value, drop: bool):
    value = json.loads(json.dumps(value))
    spots = list(_spots(value))
    if not spots:
        return value
    holder, key = rng.choice(spots)
    if drop:
        del holder[key]
    else:
        holder[key] = rng.choice(_SCRAPS)
    return value


def _mutated(rng: random.Random, data: bytes) -> bytes:
    """One byte changed, one member dropped or one value replaced."""
    kind = rng.randrange(5)
    if kind == 0:
        at = rng.randrange(len(data))
        return data[:at] + bytes([(data[at] + rng.randrange(1, 256)) % 256]) + data[at + 1:]
    envelope = json.loads(data)
    if kind in (1, 2):  # in the envelope
        return _canonical(_replaced(rng, envelope, drop=kind == 1))
    payload = _replaced(rng, json.loads(_un64(envelope["payload"])), drop=kind == 3)
    return _canonical({**envelope, "payload": _b64(_canonical(payload))})


def test_no_mutation_raises_or_passes_with_another_payload():
    rng = random.Random(20270121)
    files = list(_accepted_files())
    assert {op for op, *_ in files} == {"keys", "index"}
    accepted = 0
    for number in range(20_000):
        op, data, settings, state, now = files[number % len(files)]
        changed = _mutated(rng, data)
        read = read_keys if op == "keys" else read_index
        try:
            read(changed, now, state, settings)
        except Refused:
            continue
        accepted += 1
        assert _un64(json.loads(changed)["payload"]) == _un64(json.loads(data)["payload"])
    assert accepted  # some changes are outside what is signed


_FULL = {
    "version": "1.0.0", "contract": 1, "min_app_version": "2.0.0", "source_commit": "c" * 40,
    "capabilities": ["list", "tools"], "hosts": ["{url}"],
    "settings": [{"key": "url", "label": "Address", "kind": "url", "required": True}],
    "tools": [{"name": "look", "effect": "read"}], "notes": "n",
    "reviewed_at": "2027-01-19T15:00:00Z", "published_at": "2027-01-20T09:00:00Z",
    "wheel": {"url": f"{_ORIGIN}/packages/community/made/1.0.0/m-1.0.0-py3-none-any.whl",
              "sha256": "a" * 64, "size": 1},
    "lock": {"url": f"{_ORIGIN}/packages/community/made/1.0.0/requirements.lock",
             "sha256": "b" * 64, "size": 1},
}


def test_signed_content_of_any_shape_only_ever_refuses():
    """Damage that is signed again, so that it reaches the checks of the fields."""
    rng = random.Random(20270120)
    block = {"id": "community/bad", "family": "bad", "title": "Bad", "versions": ["1.0.0"],
             "action": "warn", "reason": "r", "since": "2027-01-20T09:00:00Z"}
    index = _payload(_connector("made", _FULL), blocked=[block])
    keys = _keys_payload(restart={"since_version": 1, "sequence": 1})
    assert read_index(_SIGNING.file(_canonical(index)), _NOW, _STATE, _SETTINGS)[1].dropped == ()
    outcomes = set()
    for round_ in range(3000):
        signer, payload, read = (
            (_SIGNING, index, read_index) if round_ % 2 else (_RECOVERY, keys, read_keys)
        )
        for _ in range(rng.randint(1, 3)):
            payload = _replaced(rng, payload, drop=rng.random() < 0.15)
        try:
            read(signer.file(_canonical(payload)), _NOW, _STATE, _SETTINGS)
            outcomes.add("accepted")
        except Refused as refused:
            outcomes.add(refused.error)
    assert {"accepted", "payload_invalid", "wrong_type", "unsupported_schema"} <= outcomes


def test_nothing_of_the_reader_is_loaded_without_connectors():
    code = (
        "import sys\n"
        "import servonaut.app, servonaut.mcp.server, servonaut.connectors.registration\n"
        "print([m for m in sys.modules if 'connectors.market' in m])\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=True,
    )
    assert result.stdout.strip() == "[]"
