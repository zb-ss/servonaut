"""The pretend marketplace is what the app's own reader and checks accept.

The journeys rest on it: a registry that signed something the app refuses, or a
fault switch that changed nothing, would let a journey pass for the wrong reason.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

from e2e.harness import market_hook
from e2e.harness.fake_package_index import WHEELS, lock_file
from e2e.harness.fake_registry import ORIGIN, connector
from e2e.harness.marketplace import STAND_IN, Marketplace
from servonaut.connectors import rules
from servonaut.connectors import trust_root
from servonaut.connectors.market import reader
from servonaut.connectors.market.lockfile import parse_lock, write_requirements
from servonaut.connectors.market.model import ReaderSettings, Refused, State
from servonaut.connectors.market.wheel import check_wheel

pytestmark = pytest.mark.e2e_pr


@pytest.fixture
def market(journey):
    sandbox = journey.new_sandbox()
    place = Marketplace(sandbox.base / "market").start()
    place.arm(journey.child_env(sandbox))
    place.sandbox = sandbox
    yield place
    place.stop()


def _settings(place) -> ReaderSettings:
    keys = {key: bytes.fromhex(value) for key, value in place.registry.recovery_keys.items()}
    return ReaderSettings(ORIGIN, keys, rules.RESERVED_FAMILIES, 0)


def _get(place, path: str) -> bytes:
    with urllib.request.urlopen(f"{place.registry.url}{path}", timeout=10) as response:
        return response.read()


def _read(place, state: State = State()):
    now, settings = int(time.time()), _settings(place)
    state = reader.read_keys(_get(place, "/keys.json"), now, state, settings)
    return reader.read_index(_get(place, "/index.json"), now, state, settings)


def _entry(view):
    return next(item for item in view.connectors if item.id == connector.CONNECTOR_ID)


@pytest.mark.parametrize("number", [connector.OLD, connector.NEW])
def test_each_version_is_accepted_and_its_package_passes_the_apps_check(market, number):
    market.registry.switch("new-version")
    _state, view = _read(market)

    assert view.dropped == ()
    found = _entry(view)
    version = next(item for item in found.versions if item.version == number)
    assert version.release is not None
    path = version.release.wheel_url.removeprefix(ORIGIN)
    checked = check_wheel(
        _get(market, path), found, version, python=sys.version_info[:2],
        max_files=100, max_unpacked_bytes=1_000_000,
    )
    assert checked.manifest_bytes == connector.manifest_of(number).encode()
    assert parse_lock(lock_file(), max_pins=10)


def test_the_key_list_stays_byte_for_byte_until_its_version_changes(market):
    first = _get(market, "/keys.json")
    time.sleep(1.1)  # the times in it have a resolution of one second
    market.registry.switch("new-version")
    assert _get(market, "/keys.json") == first


def test_block_warn_and_revoke_change_what_the_list_says(market):
    state, view = _read(market)
    for switch, action in (("block", "disable"), ("warn", "warn")):
        market.registry.switch(switch)
        state, view = _read(market, state)
        assert [(b.id, b.action) for b in view.blocked] == [(connector.CONNECTOR_ID, action)]

    market.registry.switch("revoke-key")
    state, view = _read(market, state)
    assert state.keys.version == 2
    assert connector.CONNECTOR_ID not in [item.id for item in view.connectors]


@pytest.mark.parametrize(
    "switch, error", [("expired", "expired"), ("wrong-signature", "bad_signature")],
)
def test_a_faulty_list_is_refused_and_a_healthy_one_follows(market, switch, error):
    state, _view = _read(market)
    market.registry.switch(switch)
    with pytest.raises(Refused) as refused:
        _read(market, state)
    assert refused.value.error == error

    market.registry.switch("healthy")
    _read(market, state)


def test_offline_answers_nothing_and_a_changed_package_has_the_signed_size(market):
    _state, view = _read(market)
    release = _entry(view).versions[0].release
    path = release.wheel_url.removeprefix(ORIGIN)
    genuine = _get(market, path)

    market.registry.switch("changed-package")
    changed = _get(market, path)
    assert len(changed) == len(genuine) and changed != genuine

    market.registry.switch("offline")
    with pytest.raises((urllib.error.URLError, OSError)):
        _get(market, "/keys.json")


def test_a_switch_that_does_not_exist_is_refused(market):
    request = urllib.request.Request(f"{market.registry.url}/_switch/nonsense", method="POST")
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(request, timeout=10)


def _stand_in(market, *arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(STAND_IN), str(market.control), *arguments],
        env={"PATH": "/usr/bin", "HOME": str(market.sandbox.home)},
        capture_output=True, text=True, timeout=60,
    )


def _build(market, lock: bytes):
    folder = market.sandbox.tmp
    wheel = folder / f"{connector.MODULE}-1.0.0-py3-none-any.whl"
    wheel.write_bytes(connector.wheel_of(connector.OLD))
    import hashlib

    requirements = folder / "requirements.txt"
    requirements.write_text(write_requirements(
        parse_lock(lock, max_pins=10), wheel, hashlib.sha256(wheel.read_bytes()).hexdigest(),
    ))
    venv = folder / "venv"
    made = _stand_in(market, "venv", "--python", "3", str(venv))
    assert made.returncode == 0, made.stderr
    return venv, _stand_in(
        market, "pip", "install", "--python", str(venv / "bin" / "python"),
        "--require-hashes", "--only-binary", ":all:", "--link-mode", "copy",
        "--default-index", market.index_url, "-r", str(requirements),
    )


def test_the_stand_in_installs_the_pins_from_the_index_and_the_connector(market):
    venv, done = _build(market, lock_file())

    assert done.returncode == 0, done.stderr
    imported = subprocess.run(
        [str(venv / "bin" / "python"), "-I", "-c",
         f"import {connector.MODULE}, acme_units; print(acme_units.VERSION)"],
        env={"PATH": "/usr/bin", "HOME": str(market.sandbox.home)},
        capture_output=True, text=True, timeout=60,
    )
    assert imported.stdout.strip() == "2.1.0", imported.stderr
    assert market.index.paths.count("/simple/acme-units/") == 1


def test_the_stand_in_refuses_a_hash_that_does_not_match(market):
    other = lock_file().replace(WHEELS[0].sha256.encode(), b"0" * 64)

    venv, done = _build(market, other)

    assert done.returncode == 2 and "Hash mismatch for acme-helper" in done.stderr


def test_the_child_hook_replaces_the_keys_only_where_the_harness_asks(monkeypatch):
    monkeypatch.delenv(market_hook.ENV, raising=False)
    assert market_hook.hooks() == {}
    assert dict(trust_root.RECOVERY_KEYS) == {}

    monkeypatch.setenv(market_hook.ENV, json.dumps({
        "recovery_keys": {"ab": "01" * 32}, "control": "c", "stand_in": "s",
    }))
    module = type(sys)("trust_root")
    market_hook.hooks()[market_hook.TRUST_MODULE](module)
    assert dict(module.RECOVERY_KEYS) == {"ab": b"\x01" * 32}
