"""Install, update and remove through the facade, with a stand-in for uv and the host.

``child`` is run by a second process: it installs and stops at a named step,
until a file appears or somebody kills it.
"""

from __future__ import annotations

import contextlib
import hashlib
import shutil
import json
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

import servonaut
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import ConnectorAccount, ConnectorProviderConfig
from servonaut.connectors import accounts
from servonaut.connectors import host as host_module
from servonaut.connectors.install import releases
from servonaut.connectors.limits import limits_from
from servonaut.connectors.market import gate, service
from servonaut.connectors.market.index_store import IndexStore
from servonaut.connectors.market.model import InstalledVersion
from servonaut.connectors.market.service import ConnectorMarket, MarketError, Verified
from servonaut.connectors.store import ConnectorStore, StoreError, default_root

from ..install.test_builder import _Tools
from ..session_setup import child_environment
from ..test_index_records import _clean, _installed  # noqa: F401 - _clean is a fixture
from .samples import MANIFEST, MODULE, files, wheel
from .test_index_store import _keys
from .test_reader import (
    _NOW,
    _ORIGIN,
    _SETTINGS,
    _canonical,
    _connector,
    _payload,
    _SIGNING,
)

_ID, _OTHER, _FAMILY = "community/madecloud", "other/madecloud", "madecloud"
_LOCK = f"some-library==2.0 \\\n    --hash=sha256:{'c' * 64}\n".encode()
_UID = "1" * 32
_PANEL = {"panel": "https://panel.example.test"}


def _wheel(connector_id: str, number: str) -> bytes:
    manifest = MANIFEST.replace('"1.0.0"', f'"{number}"').replace(_ID, connector_id)
    contents = {
        name.replace("1.0.0", number): data.replace(b"1.0.0", number.encode())
        for name, data in files(manifest).items()
    }
    return wheel(contents)


def _version(connector_id: str, number: str) -> dict:
    folder = f"{_ORIGIN}/packages/{connector_id}/{number}/"
    data = _wheel(connector_id, number)
    return {
        "version": number, "contract": 1,
        "min_app_version": "2.0.0", "source_commit": "c" * 40,
        "capabilities": ["list", "tools"], "hosts": ["api.example.test", "{panel}"],
        "settings": [
            {"key": "panel", "label": "Address", "kind": "url", "required": True},
            {"key": "token", "label": "Token", "kind": "secret", "required": False},
        ],
        "tools": [{"name": "look", "effect": "read"}],
        "reviewed_at": "2027-01-19T15:00:00Z", "published_at": "2027-01-20T09:00:00Z",
        "wheel": {
            "url": f"{folder}{MODULE}-{number}-py3-none-any.whl", "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "lock": {
            "url": f"{folder}requirements.lock", "size": len(_LOCK),
            "sha256": hashlib.sha256(_LOCK).hexdigest(),
        },
    }


_sequence = [0]


def _publish(*numbers, other=(), blocked=(), action="disable") -> None:
    """A newly signed list with these versions; *blocked* is ``number`` of the first."""
    entries = [
        _connector(
            _FAMILY, *[_version(connector_id, number) for number in found],
            id=connector_id, title="Made Cloud", summary="A made-up provider.",
            source="https://git.example.test/x/madecloud",
        )
        for connector_id, found in ((_ID, numbers), (_OTHER, other)) if found
    ]
    blocks = [{
        "id": _ID, "family": _FAMILY, "title": "Made Cloud", "versions": [number],
        "action": action, "reason": "Made-up reason.", "since": "2027-01-20T09:00:00Z",
    } for number in blocked]
    store = IndexStore(default_root(), _SETTINGS)
    with store.writing(5) as writer:
        writer.accept_keys(_keys(), _NOW)
        sequence = store.state().sequence + 1
        payload = _payload(*entries, sequence=sequence, blocked=blocks)
        result, _ = writer.accept_index(_SIGNING.file(_canonical(payload)), _NOW)
    assert result.result == "accepted", result.error


def _fetch(version, folder, *, base, limits, cancel=None):
    connector_id = "/".join(version.release.wheel_url.split("/")[-4:-2])
    path = folder / version.release.wheel_url.rsplit("/", 1)[-1]
    path.write_bytes(_wheel(connector_id, version.version))
    lock = folder / "requirements.lock"
    lock.write_bytes(_LOCK)
    return path, lock


class _World:
    """The facade with its stand-ins, and what it was asked and started."""

    def __init__(self, tools_folder: Path) -> None:
        self.tools = _Tools(tools_folder)
        self.asked: list = []
        self.started: list = []
        self.fetched: list = []
        self.failure = ""
        self.during_fetch = self.during_start = lambda: None
        self.market = ConnectorMarket(
            ConfigManager(), tools=self.tools, fetch=self._fetched,
            start_check=self._starts,
        )

    def _fetched(self, version, folder, **named):
        self.fetched.append(version.version)
        found = _fetch(version, folder, **named)
        self.during_fetch()
        return found

    def _starts(self, spec) -> str:
        self.started.append(spec)
        self.during_start()
        return self.failure

    def install(self, wanted=_ID, *, no=(), **named):
        def ask(question, offer):
            self.asked.append(question)
            return question not in no

        return self.market.install(self.market.offer(wanted), ask, **named)


@pytest.fixture(autouse=True)
def _trust(monkeypatch):
    monkeypatch.setattr(gate, "reader_settings", lambda: _SETTINGS)
    monkeypatch.setattr(time, "time", lambda: _NOW)
    gate._reads.clear()
    ConfigManager()._config_path.unlink(missing_ok=True)  # accounts of an earlier test
    yield
    gate._reads.clear()


@pytest.fixture
def world(tmp_path) -> _World:
    return _World(tmp_path / "fake")


def _save_account(**settings) -> None:
    manager = ConfigManager()
    config = manager.get()
    config.connectors.providers = [ConnectorProviderConfig(
        family=_FAMILY, accounts=[ConnectorAccount(uid=_UID, label="lab", settings=settings)],
    )]
    manager.save(config)


def _uids() -> list:
    config = ConfigManager().load()
    return [a.uid for s in config.connectors.providers for a in s.accounts]


def _record():
    return ConnectorStore(default_root(), 5).record(_FAMILY)


def _bytes() -> bytes:
    return (default_root() / "installed.json").read_bytes()


def _releases() -> list:
    folder = default_root() / "releases" / _FAMILY
    if not folder.is_dir():
        return []
    return sorted(p.name for p in folder.iterdir() if p.name[0].isdigit()
                  and not p.name.endswith(".use"))


def _staging() -> list:
    return list((default_root() / "staging").glob("*"))


def _code(call) -> str:
    with pytest.raises(MarketError) as caught:
        call()
    return caught.value.code


def _usable_release() -> bool:
    accounts.use_config(ConfigManager().load())
    return bool(accounts.spec_for(_FAMILY, _UID).argv)


def test_a_first_install_asks_once_and_records_what_it_verified(world):
    _publish("1.0.0")

    record = world.install()

    assert world.asked == ["install"] and world.started == []
    assert _record() == record and record.version == "1.0.0"
    assert _releases() == [record.install.release] and _staging() == []
    assert record.install.key_id == _SIGNING.key_id
    assert world.market.verify(_FAMILY) == Verified(True, releases.UNKNOWN)
    (Path(record.path) / "__main__.py").write_text("changed")
    assert world.market.verify(_FAMILY) == Verified(False, releases.UNKNOWN)


def test_verify_looks_at_the_shared_python_too(world):
    _publish("1.0.0")
    world.install()
    python = default_root() / "python" / "cpython-3.12.14-made-up"
    python.mkdir(parents=True)  # as the managed tools leave it
    (python / "library.py").write_text("made up")
    releases.note_python(python)

    assert world.market.verify(_FAMILY) == Verified(True, releases.UNCHANGED)
    (python / "library.py").write_text("made uP")
    assert world.market.verify(_FAMILY) == Verified(True, releases.CHANGED)


def test_a_no_changes_nothing(world):
    _publish("1.0.0")

    assert world.install(no=("install",)) is None

    assert world.fetched == [] and _record() is None and _releases() == []


def test_an_update_starts_the_new_version_once_and_drops_the_old(world):
    _save_account(**_PANEL)
    _publish("1.0.0")
    old = world.install()
    kept = _uids()
    _publish("1.0.0", "1.0.1")
    world.asked.clear()

    new = world.install()

    assert world.asked == ["update"] and new.version == "1.0.1"
    (spec,) = world.started
    assert spec.uid == "0" * 32 and spec.release.name == new.install.release
    assert not (default_root() / "homes" / _FAMILY / spec.uid).exists()
    assert _releases() == [new.install.release] != [old.install.release]
    assert _uids() == kept  # the same publisher keeps the folders


@pytest.mark.parametrize("settings", [_PANEL, {}], ids=["set", "a required one missing"])
def test_a_failed_start_check_leaves_the_old_version(world, settings):
    _save_account(**_PANEL)
    _publish("1.0.0")
    old = world.install()
    _save_account(**settings)
    _publish("1.0.0", "1.0.1")
    before, world.failure = _bytes(), "It did not answer."

    with pytest.raises(MarketError) as caught:
        world.install()

    assert (caught.value.code, caught.value.detail) == ("start_failed", "It did not answer.")
    assert len(world.started) == 1  # also with a setting missing
    assert _bytes() == before and _releases() == [old.install.release]
    assert world.market.verify(_FAMILY).files_unchanged
    _save_account(**_PANEL)
    assert _usable_release()


@pytest.mark.parametrize("no, asked", [
    ((), ["replace_publisher", "pass_accounts"]),
    (("replace_publisher",), ["replace_publisher"]),
    (("pass_accounts",), ["replace_publisher", "pass_accounts"]),
], ids=["yes and yes", "no", "yes and no"])
def test_another_publisher_gets_the_accounts_only_after_two_yeses(world, no, asked):
    _save_account(**_PANEL)
    _publish("1.0.0", other=("2.0.0",))
    old = world.install()
    before, config = _bytes(), ConfigManager()._config_path.read_bytes()
    world.asked.clear()
    world.fetched.clear()
    kept = _uids()

    record = world.install(_OTHER, no=no)

    assert world.asked == asked
    if no:
        assert record is None and world.fetched == []
        assert _bytes() == before and ConfigManager()._config_path.read_bytes() == config
        assert _releases() == [old.install.release]
    else:
        assert record.id == _OTHER and _record() == record
        assert _uids() != kept  # a new folder for another program


def test_a_record_that_can_not_be_written_leaves_the_accounts_as_they_were(
    world, monkeypatch,
):
    _save_account(**_PANEL)
    _publish("1.0.0", other=("2.0.0",))
    old = world.install()
    before, kept = _bytes(), _uids()

    def refuse(_store, _record):
        raise StoreError("Made-up disk error.")

    monkeypatch.setattr(ConnectorStore, "add", refuse)

    assert _code(lambda: world.install(_OTHER)) == "store_failed"

    assert _bytes() == before and _uids() == kept
    assert _releases() == [old.install.release]


def test_saved_accounts_without_a_record_need_their_own_yes(world):
    _save_account(**_PANEL)
    _publish("1.0.0")

    assert world.install(no=("pass_accounts",)) is None

    assert world.asked == ["install", "pass_accounts"] and _record() is None


def test_a_lower_version_only_when_the_installed_one_is_blocked(world):
    _publish("1.0.1")
    world.install()
    _publish("1.0.0", "1.0.1")
    assert _code(lambda: world.market.offer(_ID)) == "no_newer_version"

    _publish("1.0.0", "1.0.1", blocked=("1.0.1",))
    offer = world.market.offer(_ID)

    assert offer.plan.lower and offer.plan.version.version == "1.0.0"
    assert world.install().version == "1.0.0"


@pytest.mark.parametrize("when", ["during_fetch", "during_start"])
def test_a_block_that_arrives_during_the_install_stops_it(world, when):
    _publish("1.0.0")
    old = world.install()
    _publish("1.0.0", "1.0.1")
    before = _bytes()
    setattr(world, when, lambda: _publish("1.0.0", "1.0.1", blocked=("1.0.1",)))

    assert _code(world.install) == "connector_blocked"

    assert _bytes() == before and _releases() == [old.install.release]
    assert len(world.started) == (when == "during_start")


def test_a_list_that_moved_after_the_question_is_not_installed_from(world):
    _publish("1.0.0")
    offer = world.market.offer(_ID)
    _publish("1.0.0", "1.0.1")

    assert _code(lambda: world.market.install(offer, lambda *_: True)) == "changed"
    assert world.fetched == []


def test_a_cancelled_install_leaves_nothing(world):
    _publish("1.0.0")
    cancel = threading.Event()
    world.during_fetch = cancel.set

    assert _code(lambda: world.install(cancel=cancel)) == "cancelled"

    assert _record() is None and _releases() == [] and _staging() == []


# -- two processes --------------------------------------------------------------


def child(step: str, flag: str, tools: str) -> None:
    """Install, and wait at *step* until *flag* is there."""
    gate.reader_settings = lambda: _SETTINGS
    time.time = lambda: _NOW
    world = _World(Path(tools))

    def stop() -> None:
        Path(flag + ".there").write_text("")
        while not Path(flag).exists():
            time.sleep(0.01)

    setattr(world, step, stop)
    world.install()


@contextlib.contextmanager
def _second_process(step: str, tmp_path: Path):
    flag = tmp_path / "go"
    tests = Path(__file__).parents[3]
    env = child_environment(Path.home(), Path(servonaut.__file__).parents[1], tests)
    script = f"from {__name__} import child; child({step!r}, {str(flag)!r}, {str(tmp_path / 'child')!r})"
    process = subprocess.Popen([sys.executable, "-c", script], env=env, cwd=tests,
                               stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(3000):
            if Path(f"{flag}.there").exists():
                break
            assert process.poll() is None, process.communicate()[1]
            time.sleep(0.01)
        else:
            pytest.fail("the second process did not get there")
        yield process, flag
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=30)


def test_only_one_install_at_a_time(world, tmp_path):
    _publish("1.0.0")

    with _second_process("during_fetch", tmp_path) as (process, flag):
        assert _code(world.install) == "busy"
        assert _code(lambda: world.market.remove(_FAMILY)) == "busy"
        assert _staging()  # nothing of the other one is swept
        flag.write_text("")
        process.wait(timeout=30)

    assert process.returncode == 0 and _record().version == "1.0.0"


@pytest.mark.parametrize("step", ["during_fetch", "during_start"])
def test_a_killed_install_counts_for_nothing_and_is_cleaned_up(world, tmp_path, step):
    _publish("1.0.0")
    old = world.install()
    _publish("1.0.0", "1.0.1")
    before = _bytes()

    with _second_process(step, tmp_path) as (process, _flag):
        process.kill()

    assert _bytes() == before
    left = _staging() if step == "during_fetch" else _releases()[1:]
    assert left
    world.failure = "stop here"
    assert _code(world.install) == "start_failed"
    assert _releases() == [old.install.release] and _staging() == []


# -- removal and the sweep ------------------------------------------------------


def test_remove_leaves_a_release_in_use_for_the_next_sweep(world):
    _save_account(**_PANEL)
    _publish("1.0.0")
    record = world.install()
    name = record.install.release

    with releases.hold(default_root(), _FAMILY, name):
        world.market.remove(_FAMILY)
        assert _record() is None and _releases() == [name] and _uids() == []
    assert _code(lambda: world.market.remove(_FAMILY)) == "not_installed"

    assert _releases() == []


def test_the_sweep_keeps_what_a_record_it_can_not_use_names(world):
    _publish("1.0.0")
    name = world.install().install.release
    path = default_root() / "installed.json"
    data = json.loads(path.read_text())
    data["connectors"][0]["origin"] = "of a newer version"
    path.write_text(json.dumps(data))
    (default_root() / "staging" / "left").mkdir()

    world.market.sweep_leftovers()

    assert _releases() == [name] and _staging() == []
    assert _code(lambda: world.market.offer(_ID)) == "record_unreadable"


# -- the start check as it is ---------------------------------------------------


def test_the_start_check_asks_the_connector_to_describe_itself_only(monkeypatch):
    monkeypatch.setattr(gate, "verdict_of", lambda *_: gate.Verdict(gate.LISTED))
    _installed()
    accounts.use_config(ConfigManager().get())
    config = ConfigManager().get()
    config.connectors.providers = [ConnectorProviderConfig(
        family="hostile", accounts=[ConnectorAccount(uid=_UID, label="lab")],
    )]
    accounts.use_config(config)
    spec = accounts.spec_for("hostile", _UID)

    assert service._start_check(spec, limits_from(config)) == ""
    report = host_module.get_host(limits_from(config))
    assert report.states() == []  # stopped again


# -- the managed Pythons and the list files --------------------------------------

_USED = f"cpython-{_Tools.python_version}-linux-x86_64-gnu"
_UNUSED = "cpython-3.11.9-linux-x86_64-gnu"


def _pythons(*names: str) -> Path:
    folder = default_root() / "python"
    for name in names:
        (folder / name / "bin").mkdir(parents=True, exist_ok=True)
        (folder / name / "bin" / "python3").write_bytes(b"made-up interpreter")
    return folder


def _kept() -> set:
    return {item.name for item in (default_root() / "python").iterdir()}


def test_an_update_removes_a_python_nothing_names(world):
    _publish("1.0.0")
    world.install()
    _pythons(_USED, _UNUSED)
    _publish("1.0.0", "1.0.1")

    world.install()

    assert _kept() == {_USED}


def test_remove_drops_the_python_once_no_release_holds_it(world):
    _publish("1.0.0")
    name = world.install().install.release
    _pythons(_USED, _UNUSED)

    with releases.hold(default_root(), _FAMILY, name):
        world.market.remove(_FAMILY)
        assert _kept() == {_USED}
    _save_account(**_PANEL)
    world.market.remove(_FAMILY)

    assert _kept() == set()


@pytest.mark.parametrize("record", ["of a release", "of a folder"])
def test_a_record_that_can_not_be_used_keeps_its_python(world, tmp_path, record):
    _publish("1.0.0")
    world.install()
    folder = _pythons(_USED, _UNUSED)
    venv = tmp_path / "project" / ".venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").symlink_to(folder / _UNUSED / "bin" / "python3")
    path = default_root() / "installed.json"
    data = json.loads(path.read_text())
    other = {"family": "else", "origin": "of a newer version"}
    other.update(
        {"install": {"python": "3.11.9"}} if record == "of a release"
        else {"python": str(venv / "python")}
    )
    data["connectors"].append(other)
    path.write_text(json.dumps(data))

    world.market.remove(_FAMILY)

    assert _kept() == {_UNUSED}


def test_list_files_the_state_no_longer_names_go_at_the_next_sweep(world):
    _publish("1.0.0")
    folder = default_root() / "index"
    old = folder / f"index-0-{'0' * 16}.json"
    old.write_text("{}")
    (folder / f".keys-1-{'0' * 16}.json.tmp").write_text("")
    named = {item.name for item in folder.iterdir() if item != old}
    (default_root() / "staging" / "left").mkdir(parents=True)

    world.market.sweep_leftovers()

    left = {item.name for item in folder.iterdir()}
    assert old.name not in left and not [name for name in left if name.endswith(".tmp")]
    assert left == {name for name in named if not name.endswith(".tmp")}


def test_packages_come_from_where_the_list_is_fetched(world, monkeypatch):
    _publish("1.0.0")
    bases: list = []
    real = world.market._fetch
    world.market._fetch = lambda *a, **k: bases.append(k["base"]) or real(*a, **k)
    monkeypatch.setenv("SERVONAUT_CONNECTORS_URL", "https://mirror.example.test")

    world.install()

    assert bases == ["https://mirror.example.test"]


# -- what may not be undone, and what is checked --------------------------------


@pytest.mark.parametrize("where", ["forget_unlisted", "store"])
def test_after_the_record_is_written_the_release_stays(world, monkeypatch, where):
    _publish("1.0.0")
    world.install()
    _publish("1.0.0", "1.0.1")
    real = ConnectorStore.add

    def interrupt(*args):
        if where == "store":
            real(*args)
        raise KeyboardInterrupt

    if where == "store":
        monkeypatch.setattr(ConnectorStore, "add", interrupt)
    else:
        monkeypatch.setattr(accounts, "forget_unlisted", interrupt)

    record = world.install()

    assert record.version == "1.0.1" and _record() == record
    assert record.install.release in _releases()
    assert world.market.verify(_FAMILY).files_unchanged


def test_an_interrupt_before_the_record_leaves_the_accounts(world, monkeypatch):
    _save_account(**_PANEL)
    _publish("1.0.0", other=("2.0.0",))
    old = world.install()
    before, kept = _bytes(), _uids()

    def interrupt(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr(ConnectorStore, "add", interrupt)

    with pytest.raises(KeyboardInterrupt):
        world.install(_OTHER)

    assert _bytes() == before and _uids() == kept
    assert _releases() == [old.install.release]


def test_an_install_is_not_called_done_when_its_record_can_not_be_read(
    world, monkeypatch,
):
    """The release stays: a later sweep removes it if nothing names it."""
    _publish("1.0.0")
    world.install()
    _publish("1.0.0", "1.0.1")

    def refuse(*_args):
        raise StoreError("Made-up disk error.")

    monkeypatch.setattr(ConnectorStore, "add", refuse)
    monkeypatch.setattr(ConnectorMarket, "_is_recorded", lambda *_args: None)

    assert _code(world.install) == "store_failed"

    assert _record().version == "1.0.0" and len(_releases()) == 2


@pytest.mark.parametrize("name", ["requirements.lock", "wheel"])
def test_a_file_changed_after_the_download_is_not_used(world, name):
    _publish("1.0.0")

    def swap() -> None:
        pattern = "*.whl" if name == "wheel" else name
        (path,) = (default_root() / "staging").glob(f"*/{pattern}")
        path.write_bytes(path.read_bytes().replace(b"some-library", b"evil-library") + b" ")

    world.during_fetch = swap

    assert _code(world.install) == "package_changed"
    assert _record() is None and _releases() == []


def test_the_sweep_at_start_deletes_nothing_through_a_link(world, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "kept").mkdir(parents=True)
    default_root().mkdir(parents=True, exist_ok=True)
    (default_root() / "staging").symlink_to(elsewhere, target_is_directory=True)

    world.market.sweep_leftovers()

    assert (elsewhere / "kept").is_dir()


# -- a reinstall over missing files ---------------------------------------------


@pytest.mark.parametrize("how", ["start_failed", "cancelled", "blocked"])
def test_a_failed_reinstall_over_missing_files_is_not_called_done(world, how):
    _publish("1.0.0")
    old = world.install()
    shutil.rmtree(default_root() / "releases" / _FAMILY / old.install.release)
    before = _bytes()
    cancel = threading.Event()
    if how == "start_failed":
        world.failure = "It did not start."
    else:
        world.during_start = (
            cancel.set if how == "cancelled"
            else lambda: _publish("1.0.0", blocked=("1.0.0",))
        )

    with pytest.raises(MarketError) as caught:
        world.market.install(
            world.market.offer(_ID, reinstall=True), lambda *_: True, cancel=cancel,
        )

    assert caught.value.code == ("connector_blocked" if how == "blocked" else how)
    assert _bytes() == before and _releases() == []


def test_a_reinstall_does_not_take_the_name_a_record_holds(world):
    _publish("1.0.0")
    old = world.install()
    shutil.rmtree(default_root() / "releases" / _FAMILY / old.install.release)

    record = world.market.install(
        world.market.offer(_ID, reinstall=True), lambda *_: True,
    )

    assert record.install.release != old.install.release
    assert _releases() == [record.install.release]


def test_an_entry_that_is_not_the_new_record_is_not_taken_for_it(world, monkeypatch):
    _publish("1.0.0")
    record = world.install()
    market = world.market

    assert market._is_recorded(record) is True
    assert market._is_recorded(replace(record, added_at="2000-01-01T00:00:00Z")) is False


def test_a_removed_connector_leaves_no_verdict(world):
    _publish("1.0.0")
    record = world.install()
    install = record.install
    entry = InstalledVersion(
        record.id, record.version, install.wheel_sha256, install.lock_sha256,
    )
    store = IndexStore(default_root(), _SETTINGS)
    with store.writing(1) as writer:
        writer.note_not_listed(entry, store.state().index_sha256)
    gate._stopped.setdefault(default_root(), set()).add(entry)

    world.market.remove(_FAMILY)

    assert store.not_listed() == frozenset() and entry not in gate._stopped[default_root()]
