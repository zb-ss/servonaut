"""Installed connectors as providers, through the account registry."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

import servonaut
from servonaut.config.schema import (
    AppConfig,
    ConnectorAccount,
    ConnectorProviderConfig,
    OVHAccount,
)
from servonaut.connectors import accounts, registration
from servonaut.connectors import host as host_module
from servonaut.connectors.store import ConnectorStore, Record, default_root
from servonaut.providers import (
    ProviderDescriptor,
    register_provider,
    registered,
    unregister_provider,
)
from servonaut.providers.contract import ProviderError
from servonaut.services.accounts.registry import AccountRegistry

from .session_setup import HOSTILE

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")

_MANIFEST = """
contract = 1
id = "acme/{family}"
family = "{family}"
title = "{title}"
version = "1.0.0"
summary = "Misbehaves."
license = "MIT"
source = "https://example.test/x"
capabilities = ["list", "state", "power.start", "power.stop", "power.reboot"]
hosts = ["example.test"]
[runtime]
python = ">=3.10"
module = "hostile"
[[settings]]
key = "token"
label = "Token"
kind = "secret"
env = "HOSTILE_TOKEN"
"""


@pytest.fixture(autouse=True)
def _clean():
    """No host and no registered connector before or after a test."""
    _forget()
    yield
    _forget()


def _forget():
    host_module.shutdown_host()
    off = AppConfig()
    off.connectors.enabled = False
    shutil.rmtree(default_root(), ignore_errors=True)
    registration.sync(off)
    for cache in (Path.home() / ".servonaut").glob("*_cache*"):
        if cache.name.startswith(("hostile", "sound", "first", "second")):
            cache.unlink()


def _install(tmp_path, family="hostile", title="Hostile", *, manifest=None, **changes):
    """A record whose interpreter is a script that runs the hostile connector."""
    folder = tmp_path / family
    folder.mkdir()
    (folder / "connector.toml").write_text(
        _MANIFEST.format(family=family, title=title) if manifest is None else manifest,
    )
    python = folder / "python"
    run = shlex.join((sys.executable, str(HOSTILE), "good"))
    python.write_text(f"#!/bin/sh\nHOSTILE_STARTS=1 exec {run}\n")
    python.chmod(0o700)
    record = Record(
        family=family, id=f"acme/{family}", title=title, version="1.0.0", origin="folder",
        path=str(folder), python=str(python), module="hostile",
        manifest_sha256=_digest(folder), added_at="2026-01-01T00:00:00Z",
    )
    ConnectorStore(default_root(), 5).add(replace(record, **changes))
    return folder


def _digest(folder: Path) -> str:
    return hashlib.sha256((folder / "connector.toml").read_bytes()).hexdigest()


def _account(label="lab", number=1, token="made-up-token"):
    return ConnectorAccount(uid=f"{number:032x}", label=label, secrets={"token": token})


def _config(*entries, family="hostile") -> AppConfig:
    config = AppConfig()
    config.connectors.providers = [
        ConnectorProviderConfig(family=family, accounts=list(entries or [_account()])),
    ]
    return config


def _families():
    return [descriptor.id for descriptor in registered()]


def _labels(registry, family="hostile"):
    return [ref.label for ref in registry.accounts(family)]


def _listed(registry, label=None):
    service = registry.service("hostile", label)
    rows = asyncio.run(service.fetch_instances_cached(force_refresh=True))
    return [row["name"] for row in rows]


def _pids():
    host = host_module.host_if_started()
    return {state.account: state.pid for state in host.states()} if host else {}


def _wait(condition):
    async def until():
        for _ in range(2000):
            if condition():
                return
            await asyncio.sleep(0.01)
        raise AssertionError("condition not reached")

    asyncio.run(until())


def test_an_installed_connector_lists_its_servers(tmp_path):
    _install(tmp_path)
    registry = AccountRegistry(_config())
    assert _families().count("hostile") == 1 and _labels(registry) == ["lab"]
    assert registry.problems == [] and host_module.host_if_started() is None
    assert _listed(registry)
    assert list(_pids()) == ["lab"]


def test_building_again_keeps_the_processes(tmp_path):
    _install(tmp_path)
    config = _config(_account(), _account("other", 2))
    registry = AccountRegistry(config)
    assert _listed(registry, "lab") and _listed(registry, "other")
    before = _pids()
    for _ in range(100):
        registry.rebuild(config)
    assert _listed(registry, "lab") and _pids() == before


@pytest.mark.parametrize("change", ["removed", "secret", "version", "replaced"])
def test_a_changed_account_loses_its_process_and_others_keep_theirs(tmp_path, change):
    folder = _install(tmp_path)
    config = _config(_account(), _account("other", 2))
    registry = AccountRegistry(config)
    assert _listed(registry, "lab") and _listed(registry, "other")
    before = _pids()
    section = config.connectors.providers[0]
    if change == "removed":
        del section.accounts[1]
    elif change == "secret":
        section.accounts[1].secrets["token"] = "another-made-up-token"
    elif change == "replaced":  # another account under the same label
        section.accounts[1] = replace(section.accounts[1], uid="f" * 32)
    else:
        text = (folder / "connector.toml").read_text().replace("1.0.0", "1.0.1")
        (folder / "connector.toml").write_text(text)
    registry.rebuild(config)
    expected = {} if change == "version" else {"lab": before["lab"]}
    _wait(lambda: _pids() == expected)


def test_a_call_uses_the_settings_as_they_are_now(tmp_path):
    _install(tmp_path)
    config = _config()
    registry = AccountRegistry(config)
    service = registry.service("hostile")
    del config.connectors.providers[0].accounts[0]
    accounts.use_config(config)
    with pytest.raises(ProviderError, match="removed or switched off"):
        asyncio.run(service.fetch_instances_cached(force_refresh=True))
    assert host_module.host_if_started() is None


def test_switching_connectors_off_takes_them_away(tmp_path):
    _install(tmp_path)
    config = _config()
    registry = AccountRegistry(config)
    assert _listed(registry)
    config.connectors.enabled = False
    registry.rebuild(config)
    assert "hostile" not in _families()
    _wait(lambda: not _pids())


# -- what can't be used ---------------------------------------------------------------


def _codes(config=None):
    return {item.family: item.code for item in registration.sync(config or _config())}


@pytest.mark.parametrize("manifest, code", [
    ("contract = ", "manifest_unreadable"),
    ("contract = 2", "manifest_invalid"),
])
def test_an_unreadable_manifest_is_reported(tmp_path, manifest, code):
    _install(tmp_path, manifest=manifest)
    _install(tmp_path, "sound", "Sound")
    registry = AccountRegistry(_config())
    assert _codes() == {"hostile": code}
    assert "sound" in _families() and "hostile" not in _families()
    assert registry.accounts("hostile") == []


def test_a_manifest_that_became_another_connectors_is_not_used(tmp_path):
    _install(tmp_path, manifest=_MANIFEST.format(family="other", title="Other"))
    assert _codes() == {"hostile": "record_outdated"}
    assert "other" not in _families()


@pytest.mark.parametrize("title", ["Hostile", "Azure"])
def test_a_taken_family_is_reported_and_the_holder_stays(tmp_path, title):
    holder = ProviderDescriptor("hostile", "Holder", frozenset(("list",)))
    register_provider(holder, accounts=lambda config: [])
    try:
        _install(tmp_path, title=title)
        AccountRegistry(_config())
        assert _codes() == {"hostile": "family_taken"}
        assert [item.title for item in registered() if item.id == "hostile"] == ["Holder"]
    finally:
        unregister_provider("hostile")


def test_a_reserved_family_and_a_broken_entry_are_reported(tmp_path):
    _install(tmp_path, "sound", "Sound")
    path = default_root() / "installed.json"
    data = json.loads(path.read_text())
    data["connectors"].append({**data["connectors"][0], "family": "azure", "id": "a/azure"})
    data["connectors"].append({"family": "[red]\x1b"})
    path.write_text(json.dumps(data))
    problems = registration.sync(_config())
    assert [item.code for item in problems] == ["family_reserved", "record_invalid"]
    assert "\x1b" not in problems[1].message + problems[1].family
    assert "sound" in _families() and "azure" not in _families()


def test_a_broken_list_is_reported_and_stops_nothing(tmp_path):
    _install(tmp_path)
    AccountRegistry(_config())
    (default_root() / "installed.json").write_text("{")
    AccountRegistry(_config())
    assert _codes() == {"": "list_unreadable"}
    assert "hostile" not in _families()


def test_missing_python_is_reported_and_the_account_says_so(tmp_path):
    _install(tmp_path, python=str(tmp_path / "gone"))
    registry = AccountRegistry(_config())
    assert _codes() == {"hostile": "interpreter_missing"}
    with pytest.raises(ProviderError, match="Add the connector again"):
        _listed(registry)


def test_an_unexpected_failure_stops_nothing(tmp_path, monkeypatch):
    _install(tmp_path)
    monkeypatch.setattr(accounts, "load_record_manifest", lambda record: 1 / 0)
    registry = AccountRegistry(_config())
    assert registry.accounts("hostile") == []


def test_nothing_is_read_again_while_nothing_changed(tmp_path, monkeypatch):
    folder = _install(tmp_path)
    config = _config()
    registration.sync(config)
    real, reads = accounts.load_record_manifest, []
    monkeypatch.setattr(
        accounts, "load_record_manifest", lambda record: reads.append(1) or real(record),
    )
    for _ in range(5):
        registration.sync(config)
    assert reads == []
    text = (folder / "connector.toml").read_text().replace("1.0.0", "1.0.10")
    (folder / "connector.toml").write_text(text)
    registration.sync(config)
    assert reads == [1]


@pytest.mark.parametrize("what", ["a connector is added", "a manifest is edited"])
def test_a_change_made_while_reading_is_read_next_time(tmp_path, monkeypatch, what):
    folder = _install(tmp_path)
    real = registration._usable

    def changed_meanwhile(*args):
        found = real(*args)
        if what == "a connector is added":
            _install(tmp_path, "sound", "Sound")
        else:
            text = _MANIFEST.format(family="hostile", title="Renamed")
            (folder / "connector.toml").write_text(text)
        monkeypatch.setattr(registration, "_usable", real)
        return found

    monkeypatch.setattr(registration, "_usable", changed_meanwhile)
    registration.sync(_config())
    registration.sync(_config())
    titles = {item.id: item.title for item in registered()}
    if what == "a connector is added":
        assert titles["sound"] == "Sound (unreviewed)"
    else:
        assert "hostile" not in titles  # read again, and no longer what was added
        assert _codes(_config()) == {"hostile": "record_outdated"}


@pytest.mark.parametrize("title", ["Google Cloud", "Azure"])
def test_a_connector_with_another_providers_name_is_not_used(tmp_path, title):
    _install(tmp_path, title=title)
    (problem,) = registration.sync(_config())
    assert problem.code == "title_taken" and title in problem.message
    assert "hostile" not in _families()


def test_two_connectors_of_one_title_leave_the_first(tmp_path):
    _install(tmp_path, "first", "Same")
    _install(tmp_path, "second", "Same")
    assert _codes() == {"second": "family_taken"}
    config = _config()
    config.connectors.enabled = True
    os.utime(tmp_path / "first" / "connector.toml", ns=(1, 1))  # read again
    assert _codes(config) == {"second": "family_taken"}
    assert "first" in _families()


def test_a_long_title_keeps_the_mark(tmp_path):
    _install(tmp_path, title="x" * 64)
    assert registration.sync(_config()) == []
    (title,) = [item.title for item in registered() if item.id == "hostile"]
    assert title == "x" * 51 + " (unreviewed)" and len(title) == 64


def test_a_connector_of_a_newer_contract_is_not_registered(tmp_path):
    text = _MANIFEST.format(family="hostile", title="Hostile")
    _install(tmp_path, manifest=text.replace("contract = 1", "contract = 2"))
    (problem,) = registration.sync(_config())
    assert problem.code == "contract_unsupported"
    assert problem.message == "Hostile needs a newer version of Servonaut."
    assert "hostile" not in _families()


# -- labels ---------------------------------------------------------------------------


def test_labels_others_hold_are_refused_and_said(tmp_path):
    _install(tmp_path)
    config = _config(_account("ovh", 1), _account("lab", 2), _account("Lab", 3))
    registry = AccountRegistry(config)
    assert _labels(registry) == ["lab"]
    assert "'ovh' is already used" in registry.unavailable["hostile:ovh"]
    assert sum("'Lab' is already used" in said for said in registry.problems) == 1


def test_a_reserved_label_is_said_once(tmp_path):
    _install(tmp_path)
    registry = AccountRegistry(_config(_account("azure")))
    assert registry.accounts("hostile") == []
    (said,) = registry.problems
    assert "'azure' is already used" in said


def test_one_label_for_two_connectors_leaves_one_usable(tmp_path):
    _install(tmp_path, "first", "First")
    _install(tmp_path, "second", "Second")
    config = _config(family="second")
    config.connectors.providers += _config(family="first").connectors.providers
    registry = AccountRegistry(config)
    assert _labels(registry, "first") + _labels(registry, "second") == ["lab"]


def test_a_broken_section_of_another_provider_stops_nothing(tmp_path):
    config = _config()
    config.ovh.enabled = False
    config.ovh.accounts = [OVHAccount(label="other", cloud_project_ids=None)]
    registry = AccountRegistry(config)
    assert registry.accounts("hostile") == []


def test_an_account_without_an_id_of_its_own_is_unavailable(tmp_path):
    _install(tmp_path)
    registry = AccountRegistry(_config(_account(), _account("twin")))
    assert _labels(registry) == ["lab"]
    assert "no ID of its own" in " ".join(registry.problems)


# -- removed accounts -------------------------------------------------------------------


def test_what_is_kept_for_an_account_goes_with_it(tmp_path):
    _install(tmp_path)
    config = _config(_account(), _account("other", 2))
    registry = AccountRegistry(config)
    assert _listed(registry, "lab") and _listed(registry, "other")
    host_module.shutdown_host()
    cache_root = Path.home() / ".servonaut"
    caches = sorted(cache_root.glob("hostile_cache*"))
    homes = default_root() / "homes" / "hostile"
    assert len(caches) >= 2 and len(list(homes.iterdir())) == 2
    before = accounts.account_snapshot(config)
    del config.connectors.providers[0].accounts[1]
    config.connectors.providers[0].accounts[0].label = "renamed"
    accounts.forget_unlisted(before, accounts.account_snapshot(config))
    assert sorted(cache_root.glob("hostile_cache*")) == []
    assert [path.name for path in homes.iterdir()] == [f"{1:032x}"]


# -- without a connector ----------------------------------------------------------------


_PLAIN = """
import sys, threading
from servonaut.config.schema import AppConfig
from servonaut.services.accounts.registry import AccountRegistry
registry = AccountRegistry(AppConfig())
registry.rebuild(AppConfig())
loaded = [name for name in sys.modules if name == "mcp" or name.startswith("mcp.")
          or name in ("servonaut.connectors.host", "servonaut.connectors.accounts",
                      "servonaut.connectors.session")
          or name.startswith("servonaut.connectors.transport_")]
assert loaded == [], loaded
assert [thread.name for thread in threading.enumerate()] == ["MainThread"]
"""


def test_without_a_connector_nothing_is_loaded_or_written(tmp_path):
    source = Path(servonaut.__file__).resolve().parents[1]
    done = subprocess.run(
        [sys.executable, "-c", _PLAIN], capture_output=True, text=True, timeout=60,
        env={"PATH": os.defpath, "HOME": str(tmp_path), "PYTHONPATH": str(source)},
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    assert not list(tmp_path.rglob("connectors"))


@pytest.mark.parametrize("title", [
    "Hostile Official", "VERIFIED cloud", "Re viewed", "Certified.Hosting",
    "Servonaut Cloud", "Ｏfficial", "Offícial", "Hetzner Cloud", "AWS EC2",
    "Amazon Web Services", "a w s Lab", "Hetzner-Robot plus", "Google Cloud beta",
])
def test_a_title_that_claims_too_much_is_not_used(tmp_path, title):
    _install(tmp_path, title=title)
    assert _codes() == {"hostile": "title_refused"}
    assert "hostile" not in _families()


@pytest.mark.parametrize("title", ["Hetznerian", "Awstats", "My AWS helper", "Office Cloud"])
def test_a_title_that_only_resembles_is_used(tmp_path, title):
    _install(tmp_path, title=title)
    assert _codes() == {} and "hostile" in _families()


def test_a_manifest_edited_after_it_was_added_is_not_used(tmp_path):
    folder = _install(tmp_path)
    assert _codes(_config()) == {}
    manifest = folder / "connector.toml"
    manifest.write_text(manifest.read_text().replace('"Hostile"', '"Hostile Two"'))
    (problem,) = registration.sync(_config())
    assert problem.code == "record_outdated"
    assert f"servonaut connector run {folder} --keep" in problem.message
    assert "hostile" not in _families()
