"""Local project identity survives settings changes without selecting a credential."""

import errno
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest

from servonaut.config import manager as config_module
from servonaut.config.accounts import hetzner_accounts
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, CONFIG_VERSION, HetznerAccount
from servonaut.services import hetzner_service
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.config_sync_service import ConfigSyncService


def _project_ids(config: AppConfig) -> list[str]:
    return [settings.recovery_scope_id for _, settings in hetzner_accounts(config)]


@pytest.fixture(autouse=True)
def ambient_token_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Let each test opt in to its own synthetic ambient credential."""
    token_path = tmp_path / "fixture-token"
    monkeypatch.delenv("HCLOUD_TOKEN", raising=False)
    monkeypatch.setattr(config_module, "HCLOUD_DEFAULT_TOKEN_PATH", str(token_path))
    monkeypatch.setattr(hetzner_service, "_HCLOUD_DEFAULT_TOKEN_FILE", token_path)
    return token_path


@pytest.mark.parametrize(('wait', 'poll', 'seconds'), [
    ('3.5', '0.2', (3.5, 0.2)),
    ('0', '0.01', (0, 0.01)),
    ('30', '1', (30, 1)),
    ('31', '0', (1, 0.05)),
    ('-1', '4', (1, 0.05)),
    ('NaN', 'inf', (1, 0.05)),
    ('invalid', '', (1, 0.05)),
])
def test_config_lock_environment_uses_bounded_seconds(monkeypatch, wait, poll, seconds):
    monkeypatch.setenv('SERVONAUT_CONFIG_LOCK_WAIT_SECONDS', wait)
    monkeypatch.setenv('SERVONAUT_CONFIG_LOCK_POLL_SECONDS', poll)
    assert config_module._config_lock_seconds() == seconds


def test_existing_config_persists_distinct_ids_under_concurrent_startup(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "version": CONFIG_VERSION,
        "future_config_field": "preserve",
        "hetzner": {"enabled": True, "accounts": [{"label": "one"}, {"label": "two"}]},
    }))
    barrier = Barrier(2)

    def load() -> list[str]:
        manager = ConfigManager(config_path=path)
        barrier.wait(timeout=5)
        return _project_ids(manager.load())

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(load)
        second = executor.submit(load)
        ids = first.result()
        assert second.result() == ids

    assert len(set(ids)) == 3
    assert all(UUID(value).version == 4 for value in ids)
    raw = json.loads(path.read_text())
    assert raw["future_config_field"] == "preserve"
    assert raw["hetzner"]["recovery_project_id"] == ids[0]
    assert [account["recovery_project_id"] for account in raw["hetzner"]["accounts"]] == ids[1:]


def test_ambient_then_saved_primary_keeps_its_identity_after_rotation(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setenv("HCLOUD_TOKEN", "ambient-test-token")
    ambient = ConfigManager(config_path=path).get()
    identity = ambient.hetzner.recovery_scope_id
    assert UUID(identity).version == 4
    assert not path.exists()
    assert ConfigManager(config_path=path).get().hetzner.recovery_scope_id == identity

    manager = ConfigManager(config_path=path)
    configured = AppConfig()
    configured.hetzner.enabled = True
    configured.hetzner.api_token = "$REPLACEMENT_TOKEN"
    manager.save(configured)
    assert configured.hetzner.recovery_scope_id == identity
    assert ConfigManager(config_path=path).get().hetzner.recovery_scope_id == identity

    moved = tmp_path / "moved-config.json"
    path.rename(moved)
    assert ConfigManager(config_path=moved).get().hetzner.recovery_scope_id == identity


@pytest.mark.parametrize("source", ["ambient-env", "ambient-file", "saved-reference", "missing-reference"])
def test_cli_credential_origin_is_independent_of_the_primary_anchor(
    tmp_path, monkeypatch, ambient_token_path, source,
):
    from servonaut.cli.hetzner import _build_service

    path = tmp_path / "config.json"
    monkeypatch.setattr(config_module, "CONFIG_PATH", path)
    synthetic_token = "fixture-hetzner-token"
    if source == "ambient-file":
        ambient_token_path.write_text(synthetic_token)
    else:
        monkeypatch.setenv("HCLOUD_TOKEN", synthetic_token)
    if source in {"saved-reference", "missing-reference"}:
        monkeypatch.delenv("HETZNER_FIXTURE_REFERENCE", raising=False)
        if source == "saved-reference":
            monkeypatch.setenv("HETZNER_FIXTURE_REFERENCE", "fixture-configured-token")
        manager = ConfigManager(config_path=path)
        config = manager.get()
        config.hetzner.enabled = True
        config.hetzner.api_token = "$HETZNER_FIXTURE_REFERENCE"
        manager.save(config)

    service = _build_service()
    identity = ConfigManager(config_path=path).get().hetzner.recovery_scope_id
    assert UUID(identity).version == 4
    assert service._config.recovery_scope_id == identity
    token, is_ambient = service._resolve_token_with_source()
    assert is_ambient == (source != "saved-reference")
    assert token == (synthetic_token if is_ambient else "fixture-configured-token")


def test_ordinary_settings_do_not_allocate_hetzner_identity(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    assert manager.get().hetzner.recovery_project_id == ""
    assert list(tmp_path.iterdir()) == []
    manager.update(theme="light")
    previous = path.read_bytes()
    assert "recovery_project_id" not in json.loads(previous)["hetzner"]
    assert not path.with_name(".config.json.hetzner-project").exists()
    assert ConfigManager(config_path=path).load().theme == "light"
    assert path.read_bytes() == previous


@pytest.mark.parametrize("ambient", ["env", "token-file"])
def test_ambient_identity_does_not_rewrite_disabled_settings(
    tmp_path, monkeypatch, ambient_token_path, ambient,
):
    path = tmp_path / "config.json"
    original = b'{"version": %d, "ssh": {"team_options_checked": true}}' % CONFIG_VERSION
    path.write_bytes(original)
    if ambient == "env":
        monkeypatch.setenv("HCLOUD_TOKEN", "ambient-test-token")
    else:
        ambient_token_path.write_text("ambient-test-token")

    manager = ConfigManager(config_path=path)
    config = manager.get()

    assert not config.hetzner.enabled
    assert UUID(config.hetzner.recovery_scope_id).version == 4
    assert path.read_bytes() == original
    assert manager.list_backups() == []
    anchor = manager._primary_recovery_path().read_bytes()

    manager.update(theme="light")
    manager.save(manager.get())
    saved = json.loads(path.read_bytes())
    assert "recovery_project_id" not in saved["hetzner"]
    assert "recovery_retired_projects" not in saved["hetzner"]
    assert manager._primary_recovery_path().read_bytes() == anchor


def test_startup_backs_up_config_before_initializing_project_ids(tmp_path):
    path = tmp_path / "config.json"
    original = json.dumps({
        "version": CONFIG_VERSION,
        "hetzner": {"enabled": True, "accounts": [{"label": "staging"}]},
    }).encode()
    path.write_bytes(original)

    manager = ConfigManager(config_path=path)
    assert all(_project_ids(manager.get()))
    assert path.read_bytes() != original
    (backup,) = manager.list_backups()
    assert backup["path"].read_bytes() == original

    assert all(_project_ids(manager.load()))
    assert len(manager.list_backups()) == 1


def test_startup_retries_identity_migration_when_the_first_backup_fails(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    original = json.dumps({
        "version": CONFIG_VERSION,
        "hetzner": {"enabled": True, "accounts": [{"label": "staging"}]},
        "ssh": {"team_options_checked": True},
    }).encode()
    path.write_bytes(original)
    manager = ConfigManager(config_path=path)
    with monkeypatch.context() as patch:
        patch.setattr(ConfigManager, "_create_backup", lambda self: None)
        assert _project_ids(manager.get()) == ["", ""]

    assert path.read_bytes() == original
    assert not manager._primary_recovery_path().exists()
    recovered_ids = _project_ids(ConfigManager(config_path=path).get())
    assert all(UUID(identity).version == 4 for identity in recovered_ids)
    assert _project_ids(ConfigManager(config_path=path).get()) == recovered_ids


@pytest.mark.parametrize("failed_write", ["config", "anchor", "history"])
def test_startup_resumes_interrupted_identity_migration(tmp_path, monkeypatch, failed_write):
    path = tmp_path / "config.json"
    original = json.dumps({
        "version": CONFIG_VERSION,
        "hetzner": {"enabled": True, "accounts": [{"label": "staging"}]},
        "ssh": {"team_options_checked": True},
    }).encode()
    path.write_bytes(original)
    manager = ConfigManager(config_path=path)
    anchor = manager._primary_recovery_path()
    failed_path = {
        "config": path,
        "anchor": anchor,
        "history": manager._identity_history_path(),
    }[failed_write]
    write = config_module._write_bytes_secure

    def interrupt(target, payload):
        if target == failed_path:
            raise OSError("fixture write interrupted")
        write(target, payload)

    with monkeypatch.context() as patch:
        patch.setattr(config_module, "_write_bytes_secure", interrupt)
        assert _project_ids(manager.get()) == ["", ""]

    assert anchor.exists() == (failed_write == "history")
    saved = json.loads(path.read_bytes())["hetzner"]
    if failed_write == "config":
        assert path.read_bytes() == original
    else:
        # Holding the config lock makes the second loader read-only. It
        # cannot finish the setup or use the provisional IDs for recovery.
        monkeypatch.setenv("SERVONAUT_CONFIG_LOCK_WAIT_SECONDS", "0")
        with manager._config_lock().hold(0, 0.01):
            assert _project_ids(ConfigManager(config_path=path).get()) == ["", ""]
    recovered_ids = _project_ids(ConfigManager(config_path=path).get())
    assert all(UUID(identity).version == 4 for identity in recovered_ids)
    if failed_write != "config":
        assert recovered_ids == [saved["recovery_project_id"], saved["accounts"][0]["recovery_project_id"]]
    assert anchor.read_text() == recovered_ids[0]
    assert _project_ids(ConfigManager(config_path=path).get()) == recovered_ids


def test_legacy_write_cannot_allocate_a_fresh_identity_for_an_existing_extra(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="staging", api_token="$STAGING")]
    manager.save(config)
    primary, staging = _project_ids(config)
    assert primary and staging
    legacy = json.loads(path.read_bytes())
    legacy["hetzner"].pop("recovery_project_id")
    legacy["hetzner"]["accounts"][0].pop("recovery_project_id")
    path.write_text(json.dumps(legacy))

    current = ConfigManager(config_path=path)
    assert _project_ids(current.get()) == [primary, ""]
    assert current.get().hetzner.accounts[0].recovery_project_id is None
    current.update(theme="light")
    assert _project_ids(ConfigManager(config_path=path).get()) == [primary, ""]


def test_removing_unverified_slot_keeps_history_and_backup_can_restore_it(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="staging", api_token="$STAGING")]
    manager.save(config)
    primary, staging = _project_ids(config)
    original = manager._write_backup("config-", path.read_bytes())
    legacy = json.loads(path.read_bytes())
    legacy["hetzner"].pop("recovery_project_id")
    legacy["hetzner"]["accounts"][0].pop("recovery_project_id")
    path.write_text(json.dumps(legacy))

    manager = ConfigManager(config_path=path)
    config = manager.get()
    assert _project_ids(config) == [primary, ""]
    config.hetzner.accounts.clear()
    manager.save(config)
    assert config.hetzner.recovery_retired_projects == {"staging": staging}

    config.hetzner.accounts = [HetznerAccount(label="staging", api_token="$REPLACEMENT")]
    manager.save(config)
    assert _project_ids(config) == [primary, ""]
    assert _project_ids(manager.restore_backup(original)) == [primary, staging]


def test_legacy_write_cannot_erase_the_history_of_an_extra_it_removes(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="removed", api_token="$ORIGINAL")]
    manager.save(config)
    primary, removed = _project_ids(config)
    history = path.with_name(".config.json.hetzner-project-history")
    assert json.loads(history.read_bytes()) == {
        "recovery_project_id": primary, "recovery_retired_projects": {"removed": removed},
    }
    legacy = json.loads(path.read_bytes())
    legacy["hetzner"].pop("recovery_project_id")
    legacy["hetzner"]["accounts"] = []
    path.write_text(json.dumps(legacy))

    current = ConfigManager(config_path=path)
    config = current.get()
    assert config.hetzner.recovery_retired_projects == {"removed": removed}
    config.hetzner.accounts = [
        HetznerAccount(label="REMOVED", api_token="$REPLACEMENT"),
        HetznerAccount(label="separate", api_token="$SEPARATE"),
    ]
    current.save(config)
    assert _project_ids(config)[:2] == [primary, ""]
    assert UUID(_project_ids(config)[2]).version == 4


def test_config_saves_on_a_mount_without_flock(tmp_path, monkeypatch):
    fcntl = pytest.importorskip("fcntl")

    def unavailable(*_args):
        raise OSError(errno.ENOLCK, "flock unavailable")

    monkeypatch.setattr(fcntl, "flock", unavailable)
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    manager.update(theme="light")
    assert ConfigManager(config_path=path).get().theme == "light"


def _disable_record_locks(monkeypatch) -> None:
    fcntl = pytest.importorskip("fcntl")

    def unavailable(*_args):
        raise OSError(errno.ENOLCK, "record locks unavailable")

    monkeypatch.setattr(fcntl, "lockf", unavailable)


@pytest.mark.parametrize("mode", ["plain", "ambient-env", "ambient-file", "saved"])
def test_ordinary_settings_save_when_record_locks_are_unavailable(
    tmp_path, monkeypatch, caplog, ambient_token_path, mode,
):
    if mode == "ambient-env":
        monkeypatch.setenv("HCLOUD_TOKEN", "ambient-test-token")
    if mode == "ambient-file":
        ambient_token_path.write_text("ambient-test-token")

    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    active = manager.get()
    if mode == "saved":
        active.hetzner.accounts = [
            HetznerAccount(label="retired", api_token="$RETIRED"),
            HetznerAccount(label="staging", api_token="$STAGING"),
        ]
        manager.save(active)
        active.hetzner.accounts.pop(0)
    manager.save(active)
    previous = json.loads(path.read_bytes())["hetzner"]
    initial_ids = _project_ids(active)
    history = manager._identity_history_path()
    prior_history = history.read_bytes() if history.exists() else None

    _disable_record_locks(monkeypatch)
    manager.save(active)
    manager.update(theme="light")

    assert manager.get() is active
    fresh = ConfigManager(config_path=path).get()
    assert fresh.theme == "light"
    assert _project_ids(fresh) == initial_ids
    assert json.loads(path.read_bytes())["hetzner"] == previous
    if prior_history is not None:
        assert history.read_bytes() == prior_history
    assert caplog.text.count("cross-process locking is unavailable") == 1


def test_unlocked_update_preserves_recent_settings_from_another_writer(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    manager.update(default_username="started")
    newer = ConfigManager(config_path=path)
    newer.update(
        default_username="changed elsewhere",
        hetzner=replace(newer.get().hetzner, accounts=[HetznerAccount(label="staging")]),
    )
    identities = _project_ids(newer.get())

    _disable_record_locks(monkeypatch)
    manager.update(theme="light")

    fresh = ConfigManager(config_path=path).get()
    assert fresh.default_username == "changed elsewhere"
    assert fresh.theme == "light"
    assert _project_ids(fresh) == identities == _project_ids(manager.get())


def test_unlocked_update_keeps_existing_legacy_project_without_minting_identity(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    legacy = {"enabled": True, "accounts": [{"label": "staging", "api_token": "$STAGING"}]}
    path.write_text(json.dumps({"version": CONFIG_VERSION, "hetzner": legacy}))
    _disable_record_locks(monkeypatch)

    manager = ConfigManager(config_path=path)
    updated = manager.update(theme="light")

    assert updated.theme == "light"
    assert _project_ids(updated) == ["", ""]
    assert json.loads(path.read_bytes())["hetzner"] == legacy
    assert not manager._primary_recovery_path().exists()


def test_unlocked_update_migrates_old_settings_before_applying_changes(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.default_username = "fixture-user"
    config.hetzner.accounts = [HetznerAccount(label="staging", api_token="$STAGING")]
    manager.save(config)
    project_ids = _project_ids(config)
    history = manager._identity_history_path().read_bytes()
    previous = json.loads(path.read_bytes())
    previous["version"] = 7
    previous["relay"]["ai_tool_auto_approve"] = "standard"
    previous["other_config_field"] = "keep"
    original = json.dumps(previous).encode()
    path.write_bytes(original)
    _disable_record_locks(monkeypatch)

    manager = ConfigManager(config_path=path)
    assert manager.get().relay.ai_tool_auto_approve == "readonly"
    relay = replace(manager.get().relay, ai_tool_auto_approve="standard")
    updated = manager.update(relay=relay)

    assert updated.relay.ai_tool_auto_approve == "standard"
    fresh = ConfigManager(config_path=path).get()
    assert fresh.relay.ai_tool_auto_approve == "standard"
    assert fresh.default_username == "fixture-user"
    assert _project_ids(fresh) == project_ids
    current = json.loads(path.read_bytes())
    assert current["version"] == CONFIG_VERSION
    assert current["hetzner"] == previous["hetzner"]
    assert current["other_config_field"] == "keep"
    assert manager._identity_history_path().read_bytes() == history
    (backup,) = manager.list_backups()
    assert backup["from_version"] == 7
    assert backup["path"].read_bytes() == original


def test_unlocked_update_refuses_a_config_changed_during_the_write(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    active = manager.update(theme="light")
    newer = b'{"default_username": "newer writer"}'

    def write_during_backup(*, prune=True):
        path.write_bytes(newer)

    _disable_record_locks(monkeypatch)
    monkeypatch.setattr(manager, "_create_backup", write_during_backup)
    with pytest.raises(OSError, match="settings changed"):
        manager.update(theme="dark")

    assert active.theme == "light"
    assert path.read_bytes() == newer


@pytest.mark.parametrize("managed", [False, True], ids=["ambient", "configured"])
def test_restore_matching_project_settings_without_record_locks(tmp_path, monkeypatch, managed):
    path = tmp_path / "config.json"
    if not managed:
        monkeypatch.setenv("HCLOUD_TOKEN", "ambient-test-token")
    manager = ConfigManager(config_path=path)
    config = manager.get()
    if managed:
        config.hetzner.accounts = [HetznerAccount(label="staging", api_token="$STAGING")]
    manager.save(config)
    original = path.read_bytes()
    original_ids = _project_ids(config)
    manager.update(default_username="selected after backup")
    backup = next(entry["path"] for entry in manager.list_backups() if entry["path"].read_bytes() == original)

    _disable_record_locks(monkeypatch)
    restored = manager.restore_backup(backup)

    assert restored.default_username == AppConfig().default_username
    assert _project_ids(restored) == original_ids
    assert path.read_bytes() == original
    assert any(
        json.loads(entry["path"].read_bytes())["default_username"] == "selected after backup"
        for entry in manager.list_backups()
    )


def test_unlocked_restore_and_save_refuse_to_change_existing_project_bindings(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="staging", api_token="$ORIGINAL")]
    manager.save(config)
    original = path.read_bytes()
    backup = manager._write_backup("config-", original)
    account = config.hetzner.accounts[0]
    changed = replace(config.hetzner, accounts=[replace(account, api_token="$REPLACEMENT")])

    with monkeypatch.context() as patch:
        _disable_record_locks(patch)
        with pytest.raises(OSError, match="Hetzner recovery settings require cross-process locking"):
            manager.update(hetzner=changed)
    assert path.read_bytes() == original

    manager.update(hetzner=changed)
    current = path.read_bytes()
    _disable_record_locks(monkeypatch)
    with pytest.raises(OSError, match="Hetzner recovery settings require cross-process locking"):
        manager.restore_backup(backup)
    assert path.read_bytes() == current


def test_project_identity_changes_require_cross_process_lock(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    manager.update(theme="light")
    previous = path.read_bytes()

    _disable_record_locks(monkeypatch)
    hetzner = replace(manager.get().hetzner, enabled=True)
    with pytest.raises(OSError, match="Hetzner recovery settings require cross-process locking"):
        manager.update(hetzner=hetzner)

    assert not manager.get().hetzner.enabled
    assert not path.with_name(".config.json.hetzner-project").exists()
    assert path.read_bytes() == previous


@pytest.mark.parametrize("lock_error", [errno.EACCES, errno.EAGAIN, errno.EIO])
def test_other_lock_errors_do_not_allow_settings_writes(tmp_path, monkeypatch, lock_error):
    fcntl = pytest.importorskip("fcntl")
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    manager.update(theme="light")
    previous = path.read_bytes()

    def unavailable(*_args):
        raise OSError(lock_error, "fixture lock error")

    monkeypatch.setattr(fcntl, "lockf", unavailable)
    monkeypatch.setenv("SERVONAUT_CONFIG_LOCK_WAIT_SECONDS", "0")
    with pytest.raises(OSError):
        manager.update(theme="dark")

    assert manager.get().theme == "light"
    assert path.read_bytes() == previous


def test_concurrent_updates_do_not_replace_each_others_fields(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    manager.get()
    saving, contender = Event(), Event()
    acquire, save = manager._config_lock, manager._save_locked

    def track_lock():
        if saving.is_set():
            contender.set()
        return acquire()

    def hold_first_write(config):
        if not saving.is_set():
            saving.set()
            assert contender.wait(5)
        save(config)

    monkeypatch.setattr(manager, "_config_lock", track_lock)
    monkeypatch.setattr(manager, "_save_locked", hold_first_write)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(manager.update, theme="light")
        assert saving.wait(5)
        second = executor.submit(manager.update, default_username="operators")
        first.result()
        second.result()

    saved = ConfigManager(config_path=path).get()
    assert saved.theme == "light"
    assert saved.default_username == "operators"


@pytest.mark.skipif(os.name != "posix", reason="directory sync uses a POSIX descriptor")
def test_unsupported_directory_sync_preserves_saved_regular_settings(tmp_path, monkeypatch):
    fsync = os.fsync

    def sync_file_only(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "directory sync unsupported")
        fsync(fd)

    monkeypatch.setattr(os, "fsync", sync_file_only)
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.enabled = True
    manager.save(config)
    saved = manager.update(theme="light")
    assert saved.theme == ConfigManager(config_path=path).get().theme == "light"
    assert saved.hetzner.recovery_scope_id == ""


def test_settings_rename_reorder_and_rotation_keep_the_same_ids(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [
        HetznerAccount(label="first", api_token="$FIRST"),
        HetznerAccount(label="second", api_token="$SECOND"),
    ]
    manager.save(config)
    primary, first, second = _project_ids(config)

    accounts = config.hetzner.accounts
    config.hetzner = replace(
        config.hetzner,
        label="new-primary",
        api_token="$PRIMARY_REPLACEMENT",
        accounts=[accounts[1], replace(accounts[0], label="renamed", api_token="$REPLACEMENT")],
    )
    manager.save(config)

    assert _project_ids(ConfigManager(config_path=path).get()) == [primary, second, first]


def test_restore_legacy_backup_preserves_matching_rotated_account_id(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="staging", api_token="$ROTATED")]
    manager.save(config)
    ids = _project_ids(config)
    original = json.dumps({
        "version": CONFIG_VERSION - 1,
        "default_username": "restored",
        "hetzner": {"accounts": [{"label": "staging", "api_token": "$ORIGINAL"}]},
    }).encode()
    backup = manager._write_backup("config-", original)

    restored = manager.restore_backup(backup)

    assert _project_ids(restored) == ids
    assert restored.default_username == "restored"
    assert restored.hetzner.accounts[0].api_token == "$ORIGINAL"
    assert backup.read_bytes() == original


def test_restore_conflicting_legacy_label_and_token_blocks_only_that_extra(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [
        HetznerAccount(label="one", api_token="$ONE"),
        HetznerAccount(label="two", api_token="$TWO"),
    ]
    manager.save(config)
    primary = config.hetzner.recovery_scope_id
    original = json.dumps({
        "version": CONFIG_VERSION,
        "hetzner": {"accounts": [{"label": "one", "api_token": "$TWO"}]},
    }).encode()
    backup = manager._write_backup("config-", original)

    assert _project_ids(manager.restore_backup(backup)) == [primary, ""]
    assert _project_ids(ConfigManager(config_path=path).get()) == [primary, ""]


def test_read_only_startup_loads_prior_settings_without_inventing_ids(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    original = json.dumps({
        "version": CONFIG_VERSION,
        "hetzner": {"enabled": True, "accounts": [{"label": "extra"}]},
    })
    path.write_text(original)

    def readonly(*_args):
        raise PermissionError()

    monkeypatch.setattr(config_module, "_write_json_secure", readonly)
    config = ConfigManager(config_path=path, allow_read_only=True).get()

    assert config.hetzner.enabled
    assert _project_ids(config) == ["", ""]
    assert path.read_text() == original


def test_duplicate_config_ids_suppress_only_ambiguous_projects(tmp_path):
    path = tmp_path / "config.json"
    repeated = uuid4().hex
    path.write_text(json.dumps({
        "version": CONFIG_VERSION,
        "hetzner": {"accounts": [
            {"label": "one", "recovery_project_id": repeated},
            {"label": "two", "recovery_project_id": repeated},
            {"label": "other"},
        ]},
    }))
    primary, one, two, other = _project_ids(ConfigManager(config_path=path).get())

    assert primary and other and primary != other
    assert one == two == ""


def test_changing_existing_primary_id_conflicts_with_its_anchor(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="extra")]
    manager.save(config)
    extra = config.hetzner.accounts[0].recovery_scope_id
    changed = json.loads(path.read_text())
    changed["hetzner"]["recovery_project_id"] = uuid4().hex
    path.write_text(json.dumps(changed))

    assert _project_ids(ConfigManager(config_path=path).get()) == ["", extra]


@pytest.mark.skipif(os.name == "nt", reason="creating symlinks requires privileges on Windows")
def test_loading_older_symlinked_config_retains_its_target(tmp_path):
    target = tmp_path / "settings.json"
    path = tmp_path / "config.json"
    original = json.dumps({"version": CONFIG_VERSION, "hetzner": {"enabled": True}})
    target.write_text(original)
    path.symlink_to(target)

    config = ConfigManager(config_path=path).get()

    assert config.hetzner.enabled and not config.hetzner.recovery_scope_id
    assert path.is_symlink()
    assert target.read_text() == original


def test_registry_provides_unused_same_credential_aliases_before_any_write(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.enabled = True
    config.hetzner.api_token = "$SHARED_FIXTURE_TOKEN"
    config.hetzner.accounts = [
        HetznerAccount(label="unused", api_token="$SHARED_FIXTURE_TOKEN"),
        HetznerAccount(label="other", api_token="$OTHER_FIXTURE_TOKEN"),
    ]
    monkeypatch.setenv("SHARED_FIXTURE_TOKEN", "shared-fixture")
    monkeypatch.setenv("OTHER_FIXTURE_TOKEN", "other-fixture")
    manager.save(config)
    primary, unused, _ = _project_ids(config)

    registry = AccountRegistry(config)

    assert registry.service("hetzner")._config.recovery_alias_project_ids == (unused,)
    assert registry.service("hetzner", "unused")._config.recovery_alias_project_ids == (primary,)
    assert registry.service("hetzner", "other")._config.recovery_alias_project_ids == ()

    original = registry.service("hetzner")
    assert original._config.recovery_aliases_match_credential(original.resolve_token())
    monkeypatch.setenv("SHARED_FIXTURE_TOKEN", "rotated-fixture")
    assert not original._config.recovery_aliases_match_credential(original.resolve_token())

    rebuilt = AccountRegistry(config).service("hetzner")
    assert rebuilt._config.recovery_alias_project_ids == (unused,)
    assert rebuilt._config.recovery_aliases_match_credential(rebuilt.resolve_token())


def test_sync_keeps_local_ids_and_discards_ids_from_another_profile(tmp_path):
    manager = ConfigManager(config_path=tmp_path / "config.json")
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="staging")]
    manager.save(config)
    ids = _project_ids(config)
    sync = ConfigSyncService(Mock(), manager)
    local = asdict(config)

    uploaded = sync._strip_sensitive(local)["hetzner"]
    assert "recovery_project_id" not in uploaded
    assert "recovery_project_id" not in uploaded["accounts"][0]

    local["hetzner"]["recovery_project_id"] = uuid4().hex
    local["hetzner"]["accounts"][0]["recovery_project_id"] = uuid4().hex
    local["hetzner"]["accounts"][0]["label"] = "STAGING"
    sync.apply_remote_config(local)

    assert _project_ids(manager.get()) == ids


@pytest.mark.parametrize("separate_removal", [False, True], ids=["one-pull", "two-pulls"])
def test_sync_replacement_remains_unverified_across_rotation_and_reload(tmp_path, separate_removal):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [
        HetznerAccount(label="original", api_token="$ORIGINAL"),
        HetznerAccount(label="unaffected", api_token="$UNAFFECTED"),
    ]
    manager.save(config)
    primary, original, unaffected = _project_ids(config)
    sync = ConfigSyncService(Mock(), manager)

    if separate_removal:
        sync.apply_remote_config({"hetzner": {"accounts": [{"label": "unaffected"}]}})
        manager = ConfigManager(config_path=path)
        sync = ConfigSyncService(Mock(), manager)
    sync.apply_remote_config({"hetzner": {"accounts": [
        {"label": "renamed", "recovery_project_id": original}, {"label": "unaffected"},
    ]}})

    current = ConfigManager(config_path=path).get()
    assert _project_ids(current) == [primary, "", unaffected]
    assert current.hetzner.accounts[0].api_token == ""
    current.hetzner.accounts[0].api_token = "$ROTATED"
    manager.save(current)
    sync.apply_remote_config(sync._strip_sensitive(asdict(current)))
    assert _project_ids(ConfigManager(config_path=path).get()) == [primary, "", unaffected]

    sync.apply_remote_config({"hetzner": {"accounts": [{"label": "unaffected"}]}})
    current = ConfigManager(config_path=path).get()
    current.hetzner.accounts.append(HetznerAccount(label="RENAMED", api_token="$ROTATED_AGAIN"))
    manager.save(current)
    assert _project_ids(ConfigManager(config_path=path).get()) == [primary, unaffected, ""]


def test_local_add_after_removal_is_distinct_from_reentering_a_removed_slot(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="retired"), HetznerAccount(label="same")]
    manager.save(config)
    primary, retired, same = _project_ids(config)
    config.hetzner.accounts.pop(0)
    manager.save(config)

    config = ConfigManager(config_path=path).get()
    config.hetzner.accounts += [HetznerAccount(label="new"), HetznerAccount(label="RETIRED")]
    manager.save(config)

    ids = _project_ids(ConfigManager(config_path=path).get())
    assert ids[:2] == [primary, same]
    assert UUID(ids[2]).version == 4 and ids[2] != retired
    assert ids[3] == ""


def test_stale_sync_cannot_restore_a_retired_id_from_its_cached_accounts(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="original"), HetznerAccount(label="same")]
    manager.save(config)
    primary, _, same = _project_ids(config)
    stale = ConfigManager(config_path=path)
    stale.get()

    ConfigSyncService(Mock(), manager).apply_remote_config({"hetzner": {"accounts": [{"label": "same"}]}})
    ConfigSyncService(Mock(), stale).apply_remote_config({"hetzner": {"accounts": []}})

    assert _project_ids(ConfigManager(config_path=path).get()) == [primary, "", same]


def test_backup_without_retirement_history_cannot_clear_it(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [HetznerAccount(label="original"), HetznerAccount(label="same")]
    manager.save(config)
    primary, original, same = _project_ids(config)
    original_backup = manager._write_backup("config-", path.read_bytes())
    sync = ConfigSyncService(Mock(), manager)
    sync.apply_remote_config({"hetzner": {"accounts": [{"label": "same"}]}})
    legacy = json.loads(path.read_text())
    legacy["hetzner"].pop("recovery_retired_projects")
    legacy_backup = manager._write_backup("config-", json.dumps(legacy).encode())
    manager.restore_backup(legacy_backup)

    sync.apply_remote_config({"hetzner": {
        "accounts": [{"label": "same"}, {"label": "replacement"}],
        "recovery_retired_projects": {"foreign": uuid4().hex},
    }})
    config = ConfigManager(config_path=path).get()
    assert _project_ids(config) == [primary, same, ""]
    assert config.hetzner.recovery_retired_projects == {"original": original}
    export = sync._strip_sensitive(asdict(config))
    assert "recovery_retired_projects" not in export["hetzner"]
    assert original not in json.dumps(export)

    restored = manager.restore_backup(original_backup)
    assert _project_ids(restored) == [primary, original, same]
    assert "original" not in restored.hetzner.recovery_retired_projects


def test_future_version_sync_preserves_retired_identity_history(tmp_path):
    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    config = manager.get()
    config.hetzner.accounts = [
        HetznerAccount(label="original"), HetznerAccount(label="same"),
    ]
    manager.save(config)
    primary, _, same = _project_ids(config)
    ConfigSyncService(Mock(), manager).apply_remote_config({
        "version": CONFIG_VERSION + 1, "hetzner": {"accounts": [{"label": "same"}]},
    })

    fresh = ConfigManager(config_path=path)
    ConfigSyncService(Mock(), fresh).apply_remote_config({
        "version": CONFIG_VERSION,
        "hetzner": {"accounts": [{"label": "same"}, {"label": "renamed"}]},
    })
    assert _project_ids(ConfigManager(config_path=path).get()) == [primary, same, ""]
