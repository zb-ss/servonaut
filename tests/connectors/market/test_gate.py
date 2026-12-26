"""The verdict of the signed list on an installed version, and what follows it."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import replace

import pytest

from servonaut.connectors import accounts, registration
from servonaut.connectors import host as host_module
from servonaut.connectors.launch import LaunchError, build_spec
from servonaut.connectors.limits import limits_from
from servonaut.connectors.manifest import parse_manifest
from servonaut.connectors.market import gate
from servonaut.connectors.market.index_store import IndexStore
from servonaut.connectors.market.model import InstalledVersion, Stored
from servonaut.connectors.market.reader import Refused, read_index
from servonaut.connectors.store import default_root
from servonaut.providers import registered
from servonaut.services.accounts.registry import AccountRegistry

from ..test_index_records import (  # noqa: F401 - the fixture is used by name
    _LOCK,
    _MANIFEST,
    _WHEEL,
    _clean,
    _config,
    _installed,
    _remove_release,
)
from .test_index_store import _keys
from .test_reader import (
    _NOW,
    _SETTINGS,
    _VECTORS,
    _Signer,
    _bytes,
    _canonical,
    _connector,
    _index_file,
    _payload,
    _settings_of,
    _state_of,
    _when,
)

_RECHECKS = [case for case in _VECTORS["cases"] if case["op"] == "recheck"]


@pytest.mark.parametrize("case", _RECHECKS, ids=lambda case: case["name"])
def test_every_shared_recheck_gives_its_verdict(case):
    given, settings = case["input"], _settings_of(case)
    installed = InstalledVersion(**given["installed"])
    try:
        _, view = read_index(
            _bytes(given["index_json"]), _when(case["now"]), _state_of(case["state"]),
            settings,
        )
    except Refused as refused:  # no list to judge by
        verdict = gate.judge(installed, Stored(None, refused.error), ())
        assert verdict.code == gate.UNANSWERED and not verdict.stops
        return

    verdict = gate.judge(installed, Stored(view), view.blocked)

    expected = case["expect"]
    if expected["blocked"] == "disable":
        assert verdict.code == gate.BLOCKED and verdict.stops
    elif not expected["listed"]:
        assert verdict.code == gate.NOT_LISTED and verdict.stops
    else:
        assert verdict.code == (gate.WARNED if expected["blocked"] else gate.LISTED)
        assert verdict.starts and not verdict.stops


# -- a stored list and a running connector --------------------------------------


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setattr(gate, "reader_settings", lambda: _SETTINGS)
    monkeypatch.setattr(time, "time", lambda: _NOW)
    gate._reads.clear()
    yield
    gate._reads.clear()


def _entry(title="Made Up", version="1.0.0", wheel=_WHEEL) -> dict:
    return _connector(
        "hostile", {"version": version, "wheel_sha256": wheel, "lock_sha256": _LOCK},
        title=title,
    )


def _publish(
    sequence=1, entry=None, blocked=(), keys=None, signer=None, now=_NOW, **dates,
) -> None:
    with IndexStore(default_root(), _SETTINGS).writing(1) as writer:
        writer.accept_keys(keys or _keys(), now)
        data = _index_file(
            entry or _entry(), sequence=sequence, blocked=list(blocked), **dates,
        )
        if signer:
            data = signer.file(_canonical(_payload(
                entry or _entry(), sequence=sequence, blocked=list(blocked),
            )))
        result, _ = writer.accept_index(data, now)
    assert result.result == "accepted", result.error


def _block(action="disable", versions=("1.0.0",)) -> dict:
    return {
        "id": "community/hostile", "family": "hostile", "title": "Made Up",
        "versions": list(versions), "action": action, "reason": "Made-up reason.",
        "since": "2027-01-20T09:00:00Z",
    }


def _verdict(record) -> gate.Verdict:
    return gate.verdict_of(default_root(), record, _NOW)


def _listed_servers() -> list:
    service = AccountRegistry(_config()).service("hostile", "lab")
    return asyncio.run(service.fetch_instances_cached(force_refresh=True))


def _running() -> list:
    host = host_module.host_if_started()
    return [state.pid for state in host.states()] if host else []


def _wait_until_stopped() -> None:
    async def until():
        for _ in range(1000):
            if not _running():
                return
            await asyncio.sleep(0.01)
        pytest.fail("the process is still running")

    asyncio.run(until())


def test_the_label_and_title_come_from_the_signed_entry_of_this_version():
    record = _installed()
    _publish()

    verdict = _verdict(record)

    assert (verdict.code, verdict.label, verdict.title) == (gate.LISTED, "reviewed", "Made Up")
    assert gate.LABEL_WORDS[verdict.label] == "Reviewed"
    assert "read before" in gate.LABEL_SENTENCES["reviewed"]


@pytest.mark.parametrize("entry", [
    _entry(version="1.0.1"),
    _entry(wheel="d" * 64),
], ids=["another version", "other files"])
def test_a_record_the_list_does_not_vouch_for(entry):
    record = _installed()
    _publish(entry=entry)

    verdict = _verdict(record)

    assert (verdict.code, verdict.label, verdict.title) == (gate.NOT_LISTED, "", "")
    (problem,) = registration.sync(_config())
    assert problem.code == "connector_not_listed"
    assert "hostile" in [item.id for item in registered()]  # its servers stay
    with pytest.raises(Exception, match="not in Servonaut's list"):
        _listed_servers()
    assert _running() == []


def test_a_block_stops_what_runs_and_keeps_the_release_until_then(monkeypatch):
    _installed()
    _publish()
    assert registration.sync(_config()) == []
    assert _listed_servers() and _running()

    _publish(2, blocked=[_block()])
    registration.sync(_config())
    registration.reconcile(_config())  # what follows a refresh

    _wait_until_stopped()
    assert _remove_release()


def test_a_block_is_acted_on_at_the_next_call_too(caplog):
    _installed()
    _publish()
    registry = AccountRegistry(_config())
    service = registry.service("hostile", "lab")
    assert asyncio.run(service.fetch_instances_cached(force_refresh=True)) and _running()

    _publish(2, blocked=[_block(versions=("*",))])

    asyncio.run(service.fetch_instances_cached(force_refresh=True))  # nothing rebuilt

    assert "was blocked" in caplog.text
    _wait_until_stopped()
    assert service.get_cached_instances()  # the servers as last seen


def test_a_warning_stops_nothing():
    record = _installed()
    _publish()
    registration.sync(_config())
    _listed_servers()
    pids = _running()

    _publish(2, blocked=[_block("warn")])
    (problem,) = registration.sync(_config())
    registration.reconcile(_config())

    assert problem.code == "connector_warned" and _verdict(record).code == gate.WARNED
    assert _listed_servers() and _running() == pids


@pytest.mark.parametrize("later", ["expired", "key removed"])
def test_a_list_that_can_not_be_used_stops_nothing_and_shows_no_label(monkeypatch, later):
    record = _installed()
    _publish()
    _listed_servers()
    pids, now = _running(), _NOW
    if later == "expired":
        now = _NOW + 40 * 86_400
        monkeypatch.setattr(accounts.time, "time", lambda: now)
    else:
        with IndexStore(default_root(), _SETTINGS).writing(1) as writer:
            writer.accept_keys(_keys(2, (_Signer(9),)), _NOW)

    verdict = gate.verdict_of(default_root(), record, now)
    registration.reconcile(_config())

    assert (verdict.code, verdict.label, verdict.checked_at != "") == (gate.UNANSWERED, "", True)
    assert _listed_servers() and _running() == pids


_LATER = _NOW + 40 * 86_400
_LATER_DATES = {"issued_at": "2027-03-01T09:00:00Z", "expires_at": "2027-03-15T09:00:00Z"}


def _dropped() -> dict:
    return _entry(version="1.0.1")


def test_what_was_dropped_stays_stopped_when_the_list_expires(monkeypatch):
    record = _installed()
    _publish()
    assert registration.sync(_config()) == [] and _listed_servers() and _running()
    _publish(2, entry=_dropped())

    monkeypatch.setattr(time, "time", lambda: _LATER)
    registration.reconcile(_config())

    _wait_until_stopped()
    verdict = gate.verdict_of(default_root(), record, _LATER)
    assert (verdict.code, verdict.label) == (gate.NOT_LISTED, "")
    accounts.use_config(_config())
    with pytest.raises(LaunchError) as caught:
        accounts.spec_for("hostile", f"{1:032x}")
    assert caught.value.code == "connector_not_listed"


def test_only_a_usable_list_with_it_releases_it(monkeypatch):
    record = _installed()
    _publish(entry=_dropped())
    assert gate.verdict_of(default_root(), record, _LATER).code == gate.NOT_LISTED

    _publish(2, keys=_keys(2, **_LATER_DATES), now=_LATER, **_LATER_DATES)
    monkeypatch.setattr(time, "time", lambda: _LATER)

    assert gate.verdict_of(default_root(), record, _LATER).code == gate.LISTED
    assert registration.sync(_config()) == [] and _listed_servers()


@pytest.mark.parametrize("now, listed", [
    (_NOW, gate.LISTED), (_LATER, gate.UNANSWERED),
], ids=["usable", "out of date"])
def test_a_second_look_reads_nothing(monkeypatch, now, listed):
    record = _installed()
    _publish()
    reads = []
    real = IndexStore.blocks
    monkeypatch.setattr(
        IndexStore, "blocks", lambda self: reads.append(1) or real(self),
    )

    first = gate.verdict_of(default_root(), record, now)
    second = gate.verdict_of(default_root(), record, now + 60)

    assert first == second and first.code == listed and len(reads) == 1
    gate.verdict_of(default_root(), record, now - 60)  # the clock went back
    assert len(reads) == 2


@pytest.mark.parametrize("reason, shown", [
    ("Made-up reason", "Made-up reason. "), ("Made up!", "Made up! "),
])
def test_a_reason_ends_as_a_sentence(reason, shown):
    record = _installed()
    for code in (gate.BLOCKED, gate.WARNED):
        _, sentence = gate.Verdict(code, reason=reason).problem(record)

        assert shown in sentence


def test_an_expired_list_keeps_its_blocks(monkeypatch):
    record = _installed()
    _publish(blocked=[_block()])

    verdict = gate.verdict_of(default_root(), record, _NOW + 400 * 86_400)

    assert verdict.code == gate.BLOCKED


def test_a_new_key_and_a_list_without_the_version_stops_it():
    _installed()
    _publish()
    _listed_servers()

    other = _Signer(9)
    _publish(2, entry=_entry(version="1.0.1"), keys=_keys(2, (other,)), signer=other)
    registration.sync(_config())
    registration.reconcile(_config())

    _wait_until_stopped()


@pytest.mark.parametrize("state", ["never fetched", "lost", "damaged"])
def test_without_knowing_what_is_blocked_nothing_starts(state):
    record = _installed()
    if state != "never fetched":
        _publish()
        path = default_root() / "index" / "state.json"
        path.unlink() if state == "lost" else path.write_text("{")

    verdict = _verdict(record)

    assert verdict.code == gate.UNCHECKED and not verdict.starts and not verdict.stops
    accounts.use_config(_config())
    with pytest.raises(LaunchError) as caught:
        accounts.spec_for("hostile", f"{1:032x}")
    assert caught.value.code == "connector_unchecked"
    assert accounts.live_fingerprints(_config())  # what runs may go on


def test_nothing_starts_from_the_list_without_a_verdict():
    record = _installed()
    manifest = parse_manifest(_MANIFEST.format(version="1.0.0").encode())
    account = _config().connectors.providers[0].accounts[0]

    with pytest.raises(LaunchError) as caught:
        build_spec(record, manifest, account, limits_from(_config()), {}, default_root())

    assert caught.value.code == "connector_unchecked"


def test_a_warning_and_an_old_list_leave_the_fingerprint():
    record = _installed()
    manifest = parse_manifest(_MANIFEST.format(version="1.0.0").encode())
    account = _config().connectors.providers[0].accounts[0]

    def _print(code):
        return build_spec(
            record, manifest, account, limits_from(_config()), {}, default_root(),
            verdict=gate.Verdict(code),
        ).fingerprint

    assert _print(gate.LISTED) == _print(gate.WARNED) == _print(gate.UNANSWERED)


# -- titles ---------------------------------------------------------------------


def _title_of_provider() -> str:
    (title,) = [item.title for item in registered() if item.id == "hostile"]
    return title


def test_a_signed_title_may_say_what_a_folder_may_not():
    _installed()
    _publish(entry=_entry(title="Servonaut Verified Things"))

    assert registration.sync(_config()) == []
    assert _title_of_provider() == "Servonaut Verified Things"


@pytest.mark.parametrize("title", ["AWS", "AWS Things"])
def test_a_signed_title_still_can_not_take_a_built_in_name(title):
    _installed()
    _publish(entry=_entry(title=title))

    (problem,) = registration.sync(_config())

    assert problem.code in ("title_taken", "title_refused")
    assert "hostile" not in [item.id for item in registered()]


def test_an_unvouched_title_that_claims_a_review_is_not_shown():
    record = _installed()
    path = record.path + "/connector.toml"
    text = _MANIFEST.format(version="1.0.0").replace("Made Up", "Servonaut Verified")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    forged = replace(record, manifest_sha256=parse_manifest(text.encode()).sha256)
    from servonaut.connectors.store import ConnectorStore

    ConnectorStore(default_root(), 5).add(forged)  # no list was ever accepted

    (problem,) = registration.sync(_config())

    assert problem.code == "connector_unchecked" and _title_of_provider() == "hostile"


# -- what was judged "not listed" is remembered ---------------------------------


def _restarted() -> None:
    gate._reads.clear()
    gate._stopped.clear()


@pytest.mark.parametrize("lost", ["its key", "the file of the list"])
def test_what_was_dropped_stays_stopped_without_a_list(lost):
    record = _installed()
    _publish()
    _publish(2, entry=_dropped())
    assert _verdict(record).code == gate.NOT_LISTED
    if lost == "its key":
        with IndexStore(default_root(), _SETTINGS).writing(1) as writer:
            writer.accept_keys(_keys(2, (_Signer(9),)), _NOW)
    else:
        for path in (default_root() / "index").glob("index-*.json"):
            path.unlink()
    _restarted()

    verdict = _verdict(record)

    assert (verdict.code, verdict.starts) == (gate.NOT_LISTED, False)


def test_a_usable_list_that_names_it_again_releases_it():
    record = _installed()
    _publish(entry=_dropped())
    assert _verdict(record).code == gate.NOT_LISTED
    _publish(2)
    for path in (default_root() / "index").glob("index-*.json"):
        path.unlink()  # nobody looked while the list could be used
    _restarted()

    assert _verdict(record).code == gate.UNANSWERED


def _newer_state(**changes) -> None:
    path = default_root() / "index" / "state.json"
    document = json.loads(path.read_text())
    path.write_text(json.dumps({**document, "format": 2, **changes}))


@pytest.mark.parametrize("changes, code", [
    ({}, gate.NOT_LISTED), ({"not_listed": "no"}, gate.UNCHECKED),
], ids=["kept", "unreadable"])
def test_what_is_stopped_survives_a_newer_format(changes, code):
    record = _installed()
    _publish()
    _publish(2, entry=_dropped())
    assert _verdict(record).code == gate.NOT_LISTED
    _newer_state(**changes)
    _restarted()

    verdict = _verdict(record)

    assert (verdict.code, verdict.starts) == (code, False)


def _late(record) -> gate.Verdict:
    gate._reads.clear()
    return gate.verdict_of(default_root(), record, _NOW + 90 * 86_400)


def test_a_verdict_kept_in_memory_does_not_outlast_a_list_that_names_it():
    record = _installed()
    _publish(entry=_dropped())
    assert _verdict(record).code == gate.NOT_LISTED
    _publish(2)  # and this process does not look while it can be used

    assert _late(record).code == gate.UNANSWERED
    assert IndexStore(default_root(), _SETTINGS).not_listed() == frozenset()


def test_a_verdict_of_a_list_that_was_replaced_is_not_written():
    record = _installed()
    _publish()
    install = record.install
    entry = InstalledVersion(
        record.id, record.version, install.wheel_sha256, install.lock_sha256,
    )
    store = IndexStore(default_root(), _SETTINGS)

    with store.writing(1) as writer:
        writer.note_not_listed(entry, "0" * 64)

    assert store.not_listed() == frozenset()


@pytest.mark.parametrize("change, said", [
    (dict(blocked=[_block()]), "was blocked"),
    (dict(entry=_entry(version="1.0.1")), "not in Servonaut's list"),
], ids=["blocked", "not listed"])
def test_a_fresh_cache_does_not_hide_a_stop(change, said):
    _installed()
    _publish()
    service = AccountRegistry(_config()).service("hostile", "lab")
    rows = asyncio.run(service.fetch_instances_cached(force_refresh=True))
    assert service.is_cache_fresh() and service.last_fetch_error is None

    _publish(2, **change)

    assert not service.is_cache_fresh()
    assert asyncio.run(service.fetch_instances_cached()) == rows
    assert said in service.last_fetch_error
    _wait_until_stopped()
    assert service.get_cached_instances() == rows


def test_a_warned_connector_keeps_its_fresh_cache():
    _installed()
    _publish()
    service = AccountRegistry(_config()).service("hostile", "lab")
    asyncio.run(service.fetch_instances_cached(force_refresh=True))

    _publish(2, blocked=[_block("warn")])

    assert service.is_cache_fresh()


def test_a_connector_off_the_list_is_not_offered_from_it_again():
    record = _installed()
    _publish(entry=_entry(version="1.0.1"))

    _code, sentence = _verdict(record).problem(record)

    assert "install it again" not in sentence
    assert "`servonaut connector search` shows what the list offers now." in sentence
