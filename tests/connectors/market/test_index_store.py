"""What is kept of the signed files, and what can be done with it."""

from __future__ import annotations

import copy
import json
import os
import stat
from dataclasses import replace

import pytest

from servonaut.connectors.market import index_store, reader
from servonaut.connectors.market.index_store import (
    NO_LIST,
    STATE_DAMAGED,
    STATE_NEWER,
    STATE_UNREADABLE,
    BlocksUnknown,
    IndexStore,
    NewerState,
)
from servonaut.connectors.market.model import FileResult, InstalledVersion
from servonaut.utils.file_lock import FileLockTimeout

from .test_reader import (
    _NOW,
    _RECOVERY,
    _SETTINGS,
    _SIGNING,
    _VECTORS,
    _Signer,
    _bytes,
    _canonical,
    _connector,
    _keys_payload,
    _payload,
    _plain,
    _result,
    _settings_of,
    _state_of,
    _when,
)

_DAY = 86_400
_BLOCK = {
    "id": "community/made", "family": "made", "title": "Made Up", "versions": ["1.0.0"],
    "action": "disable", "reason": "Made-up reason.", "since": "2027-01-20T09:00:00Z",
}


def _keys(version: int = 1, signers=(_SIGNING,), **changes) -> bytes:
    payload = _keys_payload(version=version, keys=[s.entry for s in signers], **changes)
    return _RECOVERY.file(_canonical(payload))


def _index(sequence: int = 1, signer=_SIGNING, **changes) -> bytes:
    payload = _payload(_connector("made"), sequence=sequence, **changes)
    return signer.file(_canonical(payload))


def _link(path, target) -> None:
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
    except OSError:
        pytest.skip("this system does not let the test make a link")


@pytest.fixture
def store(tmp_path) -> IndexStore:
    return IndexStore(tmp_path / "connectors", _SETTINGS)


def _fill(store, sequence: int = 1, **changes) -> None:
    with store.writing(1) as writer:
        assert writer.accept_keys(_keys(), _NOW).result == "accepted"
        assert writer.accept_index(_index(sequence, **changes), _NOW)[0].result == "accepted"


def _names(store) -> set:
    return {path.name for path in (store._folder).iterdir()} - {"refresh.lock"}


def _document(store) -> dict:
    return json.loads((store._folder / "state.json").read_text())


def _edit(store, **changes) -> None:
    (store._folder / "state.json").write_text(json.dumps({**_document(store), **changes}))


def test_reading_an_empty_store_makes_nothing(store):
    assert store.usable(_NOW).error == NO_LIST
    assert store.browse(_NOW) is None and _unknown(store) == NO_LIST
    assert store.index_bytes() is None and store.attempts().last_attempt_at == ""
    assert not store._root.exists()


def test_the_files_are_kept_as_served_and_named_by_the_state(store):
    with store.writing(1) as writer:
        writer.accept_keys(_keys(), _NOW)
        result, view = writer.accept_index(_index(7), _NOW)
        writer.note_attempt(_NOW)

    assert result == FileResult("accepted") and view.sequence == 7
    document = _document(store)
    assert _names(store) == {
        "state.json", document["index_file"], document["keys"]["file"],
    }
    assert document["index_file"].startswith("index-7-")
    assert document["blocks"] == [] and "etag" not in document
    assert "trusted" not in json.dumps(document) and _SIGNING.entry["public_key"] not in (
        json.dumps(document)
    )
    assert store.index_bytes() == _index(7)
    assert store.usable(_NOW).view.sequence == 7
    assert store.attempts().accepted_at == "2027-01-21T12:00:00Z"
    assert store.attempts().last_attempt_at == "2027-01-21T12:00:00Z"


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_only_the_user_can_read_it(store):
    _fill(store)

    assert stat.S_IMODE(store._root.stat().st_mode) == 0o700
    assert stat.S_IMODE(store._folder.stat().st_mode) == 0o700
    for path in store._folder.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path.name


def test_an_older_file_is_refused_and_the_stored_one_stays(store):
    _fill(store, 5)
    before = (_document(store), _names(store))

    with store.writing(1) as writer:
        assert writer.accept_index(_index(4), _NOW)[0] == FileResult("refused", "replayed")
        assert writer.accept_keys(b"{}", _NOW).result == "refused"

    assert (_document(store), _names(store)) == before
    assert store.usable(_NOW).view.sequence == 5


def test_a_newer_index_removes_the_one_before(store):
    _fill(store, 1)
    with store.writing(1) as writer:
        writer.accept_index(_index(2), _NOW)

    assert [name for name in _names(store) if name.startswith("index-")] == [
        _document(store)["index_file"]
    ]


def test_what_a_dead_writer_left_is_swept(store):
    _fill(store)
    for name in (".x.tmp", f"index-9-{'a' * 16}.json", f"keys-9-{'a' * 16}.json", "other"):
        (store._folder / name).write_text("x")

    with store.writing(1) as writer:
        writer.sweep()

    assert {".x.tmp", f"index-9-{'a' * 16}.json"} & _names(store) == set()
    assert "other" in _names(store) and len(_names(store)) == 4
    assert store.usable(_NOW).view


@pytest.mark.parametrize("call", [1, 2, 3, 4])
def test_a_write_that_fails_leaves_the_old_or_the_new(store, monkeypatch, call):
    _fill(store, 1)
    real, made = index_store.write_file, []

    def _failing(path, data):
        made.append(path.name)
        if len(made) == call:
            raise OSError(28, "No space left on device")
        real(path, data)

    monkeypatch.setattr(index_store, "write_file", _failing)
    with pytest.raises(OSError), store.writing(1) as writer:
        writer.accept_keys(_keys(2), _NOW)
        writer.accept_index(_index(2), _NOW)
    monkeypatch.undo()

    version = store.state().keys.version
    assert (version, store.usable(_NOW).view.sequence) == ((1, 1) if call < 3 else (2, 1))
    with store.writing(1) as writer:
        writer.sweep()
    assert len(_names(store)) == 3


def test_editing_the_state_adds_no_key(store):
    _fill(store)
    intruder = _Signer(9)
    document = _document(store)
    _edit(store, keys={**document["keys"], "trusted": {intruder.key_id: "x"}})

    assert list(store.state().keys.trusted) == [_SIGNING.key_id]
    with store.writing(1) as writer:
        refused = writer.accept_index(_index(2, intruder), _NOW)[0]
    assert refused == FileResult("refused", "unknown_key")


@pytest.mark.parametrize("damage", ["gone", "changed", "link"])
def test_a_key_list_file_that_is_no_longer_it_gives_no_key(store, damage, tmp_path):
    with store.writing(1) as writer:
        writer.accept_keys(_keys(3), _NOW)
        writer.accept_index(_index(), _NOW)
    path = store._folder / _document(store)["keys"]["file"]
    if damage == "changed":
        path.write_bytes(_keys(2))  # genuine, but not the one accepted
    else:
        data = path.read_bytes()
        path.unlink()
        if damage == "link":
            (tmp_path / "elsewhere").write_bytes(data)
            _link(path, tmp_path / "elsewhere")

    assert store.state().keys.trusted == {}
    assert store.usable(_NOW).error == "unknown_key"
    with store.writing(1) as writer:  # the version still can't go back
        assert writer.accept_keys(_keys(2), _NOW).error == "replayed"
        assert writer.accept_keys(_keys(3), _NOW).result == "accepted"
    assert store.usable(_NOW).view


@pytest.mark.parametrize("content", [
    b"", b"not json", b"[]", b"\xff", pytest.param(b"[" * 60_000, id="deep"),
    pytest.param(b" " * (9 * 1024 * 1024), id="too-large"),
    json.dumps({"format": 1, "keys": None, "sequence": True}).encode(),
    json.dumps({
        "format": 1, "keys": None, "sequence": 0, "index_sha256": None,
        "index_file": "../../secret", "blocks": [],
    }).encode(),
])
def test_an_unreadable_state_counts_as_nothing_stored(store, content, caplog):
    _fill(store)
    (store._folder / "state.json").write_bytes(content)

    assert store.usable(_NOW).error == STATE_DAMAGED
    with pytest.raises(BlocksUnknown):
        store.blocks()
    assert STATE_DAMAGED in caplog.text
    with store.writing(1) as writer:
        writer.sweep()
    assert len(_names(store)) == 3  # nothing is removed on a guess
    _fill(store, 2)
    assert store.usable(_NOW).view.sequence == 2 and len(_names(store)) == 3


def test_a_folder_that_is_a_link_is_not_used(store, tmp_path):
    _fill(store)
    moved = tmp_path / "moved"
    store._folder.rename(moved)
    _link(store._folder, moved)

    assert store.index_bytes() is None
    with pytest.raises(OSError), store.writing(1):
        pass


def _unknown(store) -> str:
    with pytest.raises(BlocksUnknown) as caught:
        store.blocks()
    return caught.value.code


@pytest.mark.parametrize("lose", ["no index yet", "the state file"])
def test_without_an_accepted_index_nothing_is_known(store, lose):
    with store.writing(1) as writer:
        writer.accept_keys(_keys(), _NOW)
    if lose == "the state file":
        with store.writing(1) as writer:
            writer.accept_index(_index(1), _NOW)
        (store._folder / "state.json").unlink()

    assert _unknown(store) == NO_LIST


@pytest.mark.parametrize("name", ["keys file", "index_file"])
def test_a_name_in_the_state_can_not_leave_the_folder(store, name):
    _fill(store)
    if name == "index_file":
        _edit(store, index_file="../../secret")
    else:
        _edit(store, keys={**_document(store)["keys"], "file": "../../secret"})

    assert store.usable(_NOW).error == STATE_DAMAGED


def test_a_file_replaced_between_the_two_reads_is_read_again(store, monkeypatch):
    _fill(store)
    real, lost = store._read, []

    def _once(name, max_bytes):
        if name and name.startswith("index-") and not lost:
            lost.append(name)
            return None
        return real(name, max_bytes)

    monkeypatch.setattr(store, "_read", _once)

    assert store.usable(_NOW).view.sequence == 1 and lost


def _ids(store) -> list:
    return [block.id for block in store.blocks()]


def test_blocks_outlive_the_index_its_files_and_every_key(store):
    _fill(store, 1, blocked=[_BLOCK])
    assert store.blocks()[0].versions == ("1.0.0",)
    later = _NOW + 60 * _DAY
    assert store.usable(later).error == "key_list_expired"
    assert _ids(store) == ["community/made"]

    with store.writing(1) as writer:  # the signing key is taken out
        writer.accept_keys(_keys(2, (_Signer(9),)), _NOW)
        writer.sweep()
    assert store.usable(_NOW).error == "unknown_key" and _ids(store) == ["community/made"]

    other = _Signer(77)  # a release with another recovery key
    replaced = replace(_SETTINGS, recovery_keys={other.key_id: other.public})
    assert _ids(IndexStore(store._root, replaced)) == ["community/made"]

    for path in store._folder.glob("*-*.json"):
        path.unlink()
    assert _ids(store) == ["community/made"]


def test_the_next_index_replaces_the_blocks(store):
    _fill(store, 1, blocked=[_BLOCK])
    with store.writing(1) as writer:
        writer.accept_index(_index(2), _NOW)

    assert store.blocks() == ()


def test_blocks_that_can_not_be_read_are_not_none_blocked(store, monkeypatch):
    _fill(store, 1, blocked=[_BLOCK])

    def _no_descriptor(path, max_bytes):
        return None  # what a failed open gives

    monkeypatch.setattr(index_store, "read_plain_file", _no_descriptor)
    with pytest.raises(BlocksUnknown) as caught:
        store.blocks()
    assert caught.value.code == STATE_UNREADABLE
    assert store.usable(_NOW).error == STATE_UNREADABLE
    with pytest.raises(OSError), store.writing(1):
        pass  # nothing is written over what could not be read
    monkeypatch.undo()

    assert _ids(store) == ["community/made"]


@pytest.mark.parametrize("kept, known", [
    ([{**_BLOCK, "a later key": 1}], ["community/made"]), ("another shape", None),
])
def test_a_state_of_a_newer_version_is_left_alone(store, kept, known):
    _fill(store, 5)
    _edit(store, format=2, blocks=kept, something="new")
    before = (store._folder / "state.json").read_bytes()

    assert store.usable(_NOW).error == STATE_NEWER
    if known is None:
        with pytest.raises(BlocksUnknown) as caught:
            store.blocks()
        assert caught.value.code == STATE_NEWER
    else:
        assert _ids(store) == known
    with pytest.raises(NewerState), store.writing(1):
        pass
    assert (store._folder / "state.json").read_bytes() == before


def test_after_damage_nothing_is_known_until_an_index_is_accepted(store):
    _fill(store, 1, blocked=[_BLOCK])
    (store._folder / "state.json").write_text("not json")

    with store.writing(1) as writer:
        writer.accept_keys(_keys(), _NOW)
        writer.note_attempt(_NOW, "unreachable")
    assert _unknown(store) == NO_LIST
    with store.writing(1) as writer:
        writer.accept_index(_index(2), _NOW)

    assert store.blocks() == ()


def test_an_old_copy_is_shown_and_a_wrong_one_is_not(store):
    _fill(store)
    later = _NOW + 60 * _DAY

    assert store.browse(_NOW).out_of_date is False
    assert store.browse(later).out_of_date is True
    assert store.usable(later).view is None
    (store._folder / _document(store)["index_file"]).write_bytes(_index(1, _Signer(9)))
    assert store.browse(later) is None


def test_one_process_changes_at_a_time(store):
    with store.writing(1):
        with pytest.raises(FileLockTimeout):
            with IndexStore(store._root, _SETTINGS).writing(0.1):
                pass


# -- the shared cases, through the store ---------------------------------------


def _prepared(tmp_path, case, index: bytes | None = None) -> IndexStore:
    """A store that remembers the state of *case*."""
    store = IndexStore(tmp_path / "connectors", _settings_of(case))
    state = _state_of(case["state"])
    held = state.keys
    with store.writing(1) as writer:
        writer._commit({
            "format": 1, "sequence": state.sequence, "index_sha256": state.index_sha256,
            "keys": held and {
                "version": held.version, "payload_sha256": held.payload_sha256,
                "expires_at": held.expires_at, "file": f"keys-1-{'0' * 16}.json",
            },
            "index_file": None if index is None else f"index-1-{'0' * 16}.json",
            "blocks": [],
        })
    if index is not None:
        (store._folder / f"index-1-{'0' * 16}.json").write_bytes(index)
    return store


def _cases(op: str) -> list:
    return [case for case in _VECTORS["cases"] if case["op"] == op]


@pytest.mark.parametrize("case", _cases("refresh"), ids=lambda case: case["name"])
def test_shared_refresh_case(tmp_path, case):
    store = _prepared(tmp_path, case)
    now, given, expect = _when(case["now"]), case["input"], case["expect"]

    with store.writing(1) as writer:
        keys = writer.accept_keys(_bytes(given["keys_json"]), now)
        index = FileResult("not_read")
        if keys.result == "accepted":
            index = writer.accept_index(_bytes(given["index_json"]), now)[0]

    after, wanted = _plain(store.state()), copy.deepcopy(expect["state_after"])
    if keys.result != "accepted":  # no key list file to read the keys from
        for state in (after, wanted):
            state["keys"] and state["keys"].pop("trusted")
    assert (_result(keys), _result(index), after) == (expect["keys"], expect["index"], wanted)


@pytest.mark.parametrize("case", _cases("recheck"), ids=lambda case: case["name"])
def test_shared_recheck_case(tmp_path, monkeypatch, case):
    store = _prepared(tmp_path, case, _bytes(case["input"]["index_json"]))
    held = _state_of(case["state"]).keys
    monkeypatch.setattr(store, "_keys_in", lambda name: held)

    stored = store.usable(_when(case["now"]))

    if stored.view is None:
        got = {"result": "refused", "error": stored.error}
    else:
        answer = reader.recheck(stored.view, InstalledVersion(**case["input"]["installed"]))
        got = {"listed": answer.listed, "blocked": answer.blocked}
    assert got == case["expect"]


def test_a_store_folder_that_is_a_link_is_not_read(store):
    _fill(store, 1, blocked=[_BLOCK])
    moved = store._folder.with_name("moved")
    store._folder.rename(moved)
    try:
        store._folder.symlink_to(moved, target_is_directory=True)
    except OSError:
        pytest.skip("this system does not let the test make a link")

    assert _unknown(store) == STATE_UNREADABLE
    assert store.index_bytes() is None


def test_a_new_key_list_drops_the_file_of_the_old_one(tmp_path):
    store = IndexStore(tmp_path / "connectors", _SETTINGS)
    with store.writing(5) as writer:
        writer.accept_keys(_keys(1), _NOW)
        writer.accept_keys(_keys(2), _NOW)

    assert len(list((tmp_path / "connectors" / "index").glob("keys-*.json"))) == 1
