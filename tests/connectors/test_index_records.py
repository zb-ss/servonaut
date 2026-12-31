"""Records of connectors installed from the signed list, and their releases."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from dataclasses import fields, replace
from pathlib import Path

import pytest

import servonaut

from servonaut.config.schema import AppConfig, ConnectorAccount, ConnectorProviderConfig
from servonaut.connectors import accounts, registration
from servonaut.connectors import host as host_module
from servonaut.connectors.install import releases
from servonaut.connectors.launch import LaunchError, build_spec
from servonaut.connectors.limits import limits_from
from servonaut.connectors.manifest import parse_manifest
from servonaut.connectors.market import gate
from servonaut.connectors.rules import ORIGIN_FOLDER
from servonaut.connectors.store import (
    ConnectorStore,
    IndexInstall,
    Record,
    StoreError,
    default_root,
    index_record,
    outdated_message,
    release_of,
    release_problem,
)
from servonaut.connectors.tools import ConnectorTool
from servonaut.providers import registered
from servonaut.services.accounts.registry import AccountRegistry

from .session_setup import child_environment, hostile_environment

_WHEEL, _LOCK, _TREE = "a" * 64, "b" * 64, "c" * 64
_RELEASE = f"1.0.0-{_WHEEL[:8]}{_LOCK[:8]}"
_PYTHON = "{}.{}.{}".format(*sys.version_info[:3])
_MANIFEST = """
contract = 1
id = "community/hostile"
family = "hostile"
title = "Made Up"
version = "{version}"
summary = "Misbehaves."
license = "MIT"
source = "https://example.test/x"
capabilities = ["list", "state"]
hosts = ["example.test"]
[runtime]
python = ">=3.10"
module = "hostile"
"""


@pytest.fixture(autouse=True)
def _clean():
    def _forget():
        host_module.shutdown_host()
        off = AppConfig()
        off.connectors.enabled = False
        shutil.rmtree(default_root(), ignore_errors=True)
        registration.sync(off)
        for cache in (Path.home() / ".servonaut").glob("hostile*_cache*"):
            cache.unlink()

    _forget()
    yield
    _forget()


@pytest.fixture(autouse=True)
def _listed_by_the_list(monkeypatch):
    """As if a usable list vouched for every install: the list is not the subject here."""
    monkeypatch.setattr(
        gate, "verdict_of",
        lambda root, record, now: gate.Verdict(gate.LISTED, "reviewed", "Made Up"),
    )


def _install_info(**changes) -> IndexInstall:
    values = {
        "release": _RELEASE, "wheel_sha256": _WHEEL, "lock_sha256": _LOCK,
        "key_id": "0" * 16, "index_sequence": 57, "keys_version": 2,
        "python": _PYTHON, "uv": "0.12.16", "tree_sha256": _TREE,
    }
    return IndexInstall(**{**values, **changes})


def _record(manifest: str, install: IndexInstall = None) -> Record:
    parsed = parse_manifest(manifest.encode())
    return index_record(
        default_root(), install or _install_info(), family="hostile",
        id="community/hostile", title="Made Up", version="1.0.0", module="hostile",
        manifest_sha256=parsed.sha256, added_at="2027-01-21T10:02:11Z",
    )


def _release(record: Record, manifest: str, case: str = "good", **said) -> Path:
    """The files an install leaves, with the hostile connector in them.

    The environment's module ``hostile`` is what runs, as *case*; the folder of
    that name holds the manifest only.
    """
    folder = releases.release_path(default_root(), "hostile", record.install.release)
    folder.parent.mkdir(parents=True, exist_ok=True)
    for level in (default_root().parent, default_root(), folder.parents[1], folder.parent):
        level.chmod(0o700)
    hostile_environment(folder / "venv", case)
    module = Path(record.path)
    module.mkdir(parents=True)
    # As bytes: the record holds their checksum, and text gets other line ends on Windows.
    (module / "connector.toml").write_bytes(manifest.encode())
    releases.write_record(folder, {
        "id": record.id, "version": record.version, "python": record.install.python,
        "wheel_sha256": record.install.wheel_sha256,
        "lock_sha256": record.install.lock_sha256, **said,
    })
    return folder


def _installed(**said) -> Record:
    manifest = _MANIFEST.format(version="1.0.0")
    record = _record(manifest)
    store = ConnectorStore(default_root(), 5)
    store.add(record)
    _release(record, manifest, **said)
    return record


def _stored() -> dict:
    (entry,) = json.loads((default_root() / "installed.json").read_text())["connectors"]
    return entry


def _rewrite(**changes) -> None:
    entry = {**_stored(), **changes}
    (default_root() / "installed.json").write_text(
        json.dumps({"version": 1, "connectors": [entry]}),
    )


def _scan() -> tuple:
    return ConnectorStore(default_root(), 5).scan()


def _config() -> AppConfig:
    config = AppConfig()
    config.connectors.providers = [ConnectorProviderConfig(
        family="hostile", accounts=[ConnectorAccount(uid=f"{1:032x}", label="lab")],
    )]
    return config


# -- the record ----------------------------------------------------------------


def test_a_record_is_read_as_it_was_saved():
    record = _record(_MANIFEST.format(version="1.0.0"))

    ConnectorStore(default_root(), 5).add(record)

    assert _scan() == ([record], [])
    release = default_root() / "releases" / "hostile" / _RELEASE
    assert Path(record.path).is_relative_to(release / "venv")
    assert Path(record.python).is_relative_to(release / "venv")
    assert release_of(record) == releases.ReleaseRef(default_root(), "hostile", _RELEASE)


def test_no_path_is_stored_so_an_older_version_refuses_the_entry():
    ConnectorStore(default_root(), 5).add(_record(_MANIFEST.format(version="1.0.0")))

    entry = _stored()

    # An older version needs both, and knows only the origin "folder".
    assert "path" not in entry and "python" not in entry
    assert entry["origin"] == "index" and entry["install"]["release"] == _RELEASE


def test_a_folder_record_is_stored_as_before(tmp_path):
    record = Record(
        family="hostile", id="acme/hostile", title="H", version="1.0.0",
        origin=ORIGIN_FOLDER, path=str(tmp_path), python=sys.executable, module="hostile",
        manifest_sha256="0" * 64, added_at="2027-01-01T00:00:00Z",
    )
    ConnectorStore(default_root(), 5).add(record)

    assert "install" not in _stored() and release_of(record) is None


def test_a_path_in_an_entry_is_not_read(tmp_path):
    record = _record(_MANIFEST.format(version="1.0.0"))
    ConnectorStore(default_root(), 5).add(record)

    _rewrite(path=str(tmp_path), python="/bin/sh")

    assert _scan() == ([record], [])


@pytest.mark.parametrize("changes", [
    {"release": "1.0.0-" + "0" * 16}, {"release": f"2.0.0-{_WHEEL[:8]}{_LOCK[:8]}"},
    {"release": "../" + _RELEASE}, {"release": 1},
    {"wheel_sha256": "a" * 63}, {"lock_sha256": None}, {"tree_sha256": "x" * 64},
    {"key_id": "0"}, {"index_sequence": "57"}, {"keys_version": True},
    {"keys_version": -1}, {"python": "3.12"}, {"python": "3.12.1/.."}, {"uv": ""},
])
def test_a_record_that_does_not_read_is_refused(changes):
    ConnectorStore(default_root(), 5).add(_record(_MANIFEST.format(version="1.0.0")))

    _rewrite(install={**_stored()["install"], **changes})

    assert _scan() == ([], ["hostile"])


@pytest.mark.parametrize("changes", [
    {"install": None}, {"install": {}}, {"family": "../x"}, {"module": "../x"},
    {"module": 3}, {"version": "1.0.1"}, {"title": None},
])
def test_an_entry_that_does_not_read_is_refused(changes):
    ConnectorStore(default_root(), 5).add(_record(_MANIFEST.format(version="1.0.0")))

    _rewrite(**changes)

    records, unusable = _scan()
    assert records == [] and len(unusable) == 1


def test_a_release_with_more_in_its_name_is_accepted():
    name = f"1.0.0-beef-{_WHEEL[:8]}{_LOCK[:8]}"
    record = _record(_MANIFEST.format(version="1.0.0"), _install_info(release=name))

    ConnectorStore(default_root(), 5).add(record)

    assert _scan() == ([record], [])


def test_only_the_computed_paths_are_saved(tmp_path):
    record = _record(_MANIFEST.format(version="1.0.0"))

    with pytest.raises(StoreError):
        ConnectorStore(default_root(), 5).add(replace(record, path=str(tmp_path)))


# -- the release ---------------------------------------------------------------


def test_a_good_release_starts():
    record = _installed()

    assert release_problem(record) is None
    spec = build_spec(
        record, parse_manifest(_MANIFEST.format(version="1.0.0").encode()),
        ConnectorAccount(uid=f"{1:032x}", label="lab"), limits_from(AppConfig()), {},
        default_root(), verdict=gate.Verdict(gate.LISTED),
    )
    assert spec.argv[0] == record.python and spec.release == release_of(record)


@pytest.mark.parametrize("said", [
    {"id": "other/hostile"}, {"version": "1.0.1"}, {"wheel_sha256": "d" * 64},
    {"lock_sha256": "d" * 64}, {"python": "3.0.0"},
])
def test_a_release_that_says_something_else(said):
    record = _installed(**said)

    assert "not those of its record" in release_problem(record)


@pytest.mark.parametrize("gone", ["release", "record"])
def test_a_release_that_is_missing(gone):
    record = _installed()
    folder = releases.release_path(default_root(), "hostile", _RELEASE)
    if gone == "release":
        shutil.rmtree(folder)
        assert "are missing" in release_problem(record)
    else:
        (folder / releases.RECORD_FILE).unlink()
        assert "not those of its record" in release_problem(record)


@pytest.mark.parametrize("level", ["release", "family", "module"])
def test_a_link_on_the_way_is_refused(level):
    record = _installed()
    folder = releases.release_path(default_root(), "hostile", _RELEASE)
    linked = {"release": folder, "family": folder.parent, "module": Path(record.path)}[level]
    moved = linked.with_name(linked.name + "-moved")
    linked.rename(moved)
    try:
        linked.symlink_to(moved, target_is_directory=True)
    except OSError:
        pytest.skip("this system does not let the test make a link")

    assert "link" in release_problem(record)


def test_a_manifest_of_another_version_is_not_the_installed_one():
    manifest = _MANIFEST.format(version="2.0.0")
    record = _record(manifest)  # recorded as 1.0.0, with this file's hash

    assert "install it again" in outdated_message(record, parse_manifest(manifest.encode()))


def test_a_broken_release_is_reported_and_starts_nothing():
    record = _installed()
    releases.write_record(
        releases.release_path(default_root(), "hostile", _RELEASE), {"id": record.id},
    )

    (problem,) = registration.sync(_config())

    assert problem.code == "record_outdated" and "connector remove hostile" in problem.message
    accounts.use_config(_config())
    with pytest.raises(LaunchError) as caught:
        accounts.spec_for("hostile", f"{1:032x}")
    assert caught.value.code == "record_outdated"


def test_a_change_of_the_release_record_is_seen_at_the_next_call():
    _installed()
    assert registration.sync(_config()) == []

    releases.write_record(releases.release_path(default_root(), "hostile", _RELEASE), {})

    assert [item.code for item in registration.sync(_config())] == ["record_outdated"]


# -- in use --------------------------------------------------------------------


def _remove_release() -> bool:
    return releases.remove_release(default_root(), "hostile", _RELEASE)


def test_a_running_connector_holds_its_release():
    _installed()
    registration.sync(_config())
    (descriptor,) = [item for item in registered() if item.id == "hostile"]
    assert descriptor.title == "Made Up"  # reviewed: no mark
    service = AccountRegistry(_config()).service("hostile", "lab")

    assert asyncio.run(service.fetch_instances_cached(force_refresh=True))
    assert not _remove_release()

    host_module.shutdown_host()
    assert _remove_release()


def test_a_test_of_an_account_holds_the_release(monkeypatch):
    _installed()
    accounts.use_config(_config())
    spec = accounts.spec_for("hostile", f"{1:032x}")
    held: list = []
    host = host_module.get_host(limits_from(_config()))
    listing = host._listing

    async def _while_open(*args):
        held.append(not _remove_release())
        return await listing(*args)

    monkeypatch.setattr(host, "_listing", _while_open)

    report = asyncio.run(host.probe(spec))

    assert report.error is None and held == [True] and _remove_release()


def test_a_release_that_is_gone_can_not_start():
    _installed()
    accounts.use_config(_config())
    spec = accounts.spec_for("hostile", f"{1:032x}")
    assert _remove_release()

    report = asyncio.run(host_module.get_host(limits_from(_config())).probe(spec))

    assert "can't be used" in report.error.message


# -- the mark ------------------------------------------------------------------


@pytest.mark.parametrize("origin, marked", [("folder", True), ("index", False)])
def test_unreviewed_is_said_of_a_folder_only(origin, marked):
    tool = ConnectorTool("hostile_x", "hostile", "x", "1.0.0", origin)

    assert ("unreviewed" in tool.description()) is marked
    assert ("community" in tool.named()) is marked


# -- without an install from the list ------------------------------------------


def test_a_folder_connector_loads_no_marketplace_module(tmp_path):
    script = """
import sys
from pathlib import Path
from servonaut.config.schema import AppConfig
from servonaut.connectors import registration
from servonaut.connectors.store import ConnectorStore, Record, default_root

ConnectorStore(default_root(), 5).add(Record(
    family="hostile", id="acme/hostile", title="H", version="1.0.0", origin="folder",
    path=sys.argv[1], python=sys.executable, module="hostile",
    manifest_sha256="0" * 64, added_at="2027-01-01T00:00:00Z",
))
registration.sync(AppConfig())
registration.reconcile(AppConfig())
loaded = [n for n in sys.modules if ".connectors.market" in n or ".connectors.install" in n]
assert not loaded, loaded
assert not (default_root() / "index").exists()
"""
    done = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)], capture_output=True, text=True,
        env=child_environment(tmp_path, Path(servonaut.__file__).parents[1]), timeout=60,
    )

    assert done.returncode == 0, done.stderr


def test_a_stored_record_equals_the_one_written():
    """An install counts as recorded only when what is read back is equal to it."""
    parsed = parse_manifest(_MANIFEST.format(version="1.0.0").encode())
    record = index_record(
        default_root(), _install_info(index_sequence=2**40, keys_version=7),
        family="hostile", id="community/hostile", title="Made Üp – “Cloud”",
        version="1.0.0", module="hostile", manifest_sha256=parsed.sha256,
        added_at="2027-01-21T10:02:11Z",
    )
    for made in (record, record.install):
        assert all(getattr(made, item.name) not in (None, "", 0) for item in fields(made))

    ConnectorStore(default_root(), 5).add(record)

    assert ConnectorStore(default_root(), 5).record("hostile") == record
