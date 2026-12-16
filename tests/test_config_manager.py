"""Tests for configuration manager."""

import json
import os
import stat

import pytest

import dataclasses

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import (
    AppConfig,
    ConnectionProfile,
    ConnectionRule,
    IPBanConfig,
    CONFIG_VERSION,
)


class TestConfigManager:
    @pytest.mark.parametrize("version", [1, CONFIG_VERSION])
    def test_read_only_startup_keeps_loaded_settings(self, tmp_path, monkeypatch, version):
        from servonaut.config import manager as config_module

        path = tmp_path / "config.json"
        payload = json.dumps({"version": version, "default_username": "local-user",
                              "ai_chunk_size": 4000})
        path.write_text(payload)

        def unwritable(*_args):
            raise PermissionError("fixture storage is read-only")

        monkeypatch.setattr(config_module, "_ensure_config_dir", unwritable)
        monkeypatch.setattr(config_module, "_write_json_secure", unwritable)
        manager = ConfigManager(config_path=path, allow_read_only=True)
        config = manager.get()
        assert config.default_username == "local-user"
        assert config.ai_chunk_size == AppConfig().ai_chunk_size
        assert path.read_text() == payload
        with pytest.raises(PermissionError):
            manager.save(config)

    def test_read_only_startup_can_read_unmoved_legacy_config(self, tmp_path, monkeypatch):
        from servonaut.config import manager as config_module

        config_dir = tmp_path / "config"
        legacy_dir = tmp_path / "previous"
        legacy_dir.mkdir()
        legacy_config = legacy_dir / "config.json"
        payload = json.dumps({"version": CONFIG_VERSION, "default_username": "legacy-user"})
        legacy_config.write_text(payload)

        def unwritable(*_args):
            raise PermissionError("fixture storage is read-only")

        monkeypatch.setattr(config_module, "CONFIG_DIR", config_dir)
        monkeypatch.setattr(config_module, "CONFIG_PATH", config_dir / "config.json")
        monkeypatch.setattr(config_module, "_LEGACY_EC2SSH_DIR", legacy_dir)
        monkeypatch.setattr(config_module, "_ensure_config_dir", unwritable)
        monkeypatch.setattr(config_module, "_write_json_secure", unwritable)
        assert ConfigManager(allow_read_only=True).get().default_username == "legacy-user"
        assert legacy_config.read_text() == payload
        assert not config_dir.exists()


    def test_live_monitoring_settings_round_trip(self, tmp_path):
        manager = ConfigManager(config_path=tmp_path / "config.json")
        config = AppConfig()
        config.ssh.live_stats_interval_seconds = 8.5
        config.ssh.live_stats_timeout_seconds = 40.0
        manager.save(config)
        loaded = ConfigManager(config_path=tmp_path / "config.json").load()
        assert loaded.ssh.live_stats_interval_seconds == 8.5
        assert loaded.ssh.live_stats_timeout_seconds == 40.0

    @pytest.fixture
    def config_manager(self, tmp_path):
        """Config manager with temp path."""
        manager = ConfigManager()
        manager._config_path = tmp_path / 'config.json'
        return manager

    def test_load_default_when_no_file(self, config_manager):
        config = config_manager.load()
        assert isinstance(config, AppConfig)
        assert config.version == CONFIG_VERSION
        assert config.default_username == 'ec2-user'

    def test_save_and_load(self, config_manager):
        config = AppConfig(default_username='ubuntu', cache_ttl_seconds=600)
        config_manager.save(config)
        config_manager._config = None
        loaded = config_manager.load()
        assert loaded.default_username == 'ubuntu'
        assert loaded.cache_ttl_seconds == 600

    def test_get_caches_config(self, config_manager):
        config1 = config_manager.get()
        config2 = config_manager.get()
        assert config1 is config2

    def test_update(self, config_manager):
        active = config_manager.get()
        updated = config_manager.update(cache_ttl_seconds=1200, theme='light')
        assert updated is active
        assert updated.cache_ttl_seconds == 1200
        assert updated.theme == 'light'

    def test_vault_setting_reaches_existing_config_holder(self, config_manager):
        active = config_manager.get()
        assert active.vault.auto_grant

        config_manager.update(vault=dataclasses.replace(active.vault, auto_grant=False))

        assert not active.vault.auto_grant
        assert not ConfigManager(config_path=config_manager._config_path).get().vault.auto_grant

    def test_failed_update_leaves_existing_config_holder_intact(self, config_manager, monkeypatch):
        config_manager.update(theme="dark")
        active = config_manager.get()
        previous = config_manager._config_path.read_bytes()

        def unwritable(*_args):
            raise PermissionError("fixture storage is read-only")

        monkeypatch.setattr("servonaut.config.manager._write_json_secure", unwritable)
        with pytest.raises(PermissionError):
            config_manager.update(vault=dataclasses.replace(active.vault, auto_grant=False))

        assert config_manager.get() is active
        assert active.vault.auto_grant
        assert config_manager._config_path.read_bytes() == previous

    def test_files_sort_round_trips(self, config_manager):
        config_manager.update(files_sort={"remote": "modified descending"})
        config_manager._config = None
        assert config_manager.load().files_sort == {"remote": "modified descending"}

    @pytest.mark.parametrize("garbage", [["name ascending"], 7, "name", None, {"remote": 3}])
    def test_files_sort_garbage_loads_as_empty(self, config_manager, garbage):
        config_manager._config_path.write_text(
            json.dumps({"version": CONFIG_VERSION, "files_sort": garbage})
        )
        assert config_manager.load().files_sort == {}

    def test_files_sort_keeps_only_text_entries(self, config_manager):
        config_manager._config_path.write_text(json.dumps({
            "version": CONFIG_VERSION,
            "files_sort": {"local": "size descending", "remote": ["x"]},
        }))
        assert config_manager.load().files_sort == {"local": "size descending"}

    def test_update_ignores_unknown_fields(self, config_manager):
        config_manager.get()
        updated = config_manager.update(nonexistent_field='value')
        assert not hasattr(updated, 'nonexistent_field')

    def test_save_and_load_with_profiles(self, config_manager):
        config = AppConfig(
            connection_profiles=[
                ConnectionProfile(
                    name='bastion',
                    bastion_host='bastion.example.com',
                    bastion_user='ec2-user',
                    ssh_port=22,
                )
            ],
            connection_rules=[
                ConnectionRule(
                    name='prod',
                    match_conditions={'region': 'us-east-1'},
                    profile_name='bastion',
                )
            ],
        )
        config_manager.save(config)
        config_manager._config = None
        loaded = config_manager.load()
        assert len(loaded.connection_profiles) == 1
        assert loaded.connection_profiles[0].name == 'bastion'
        assert loaded.connection_profiles[0].bastion_host == 'bastion.example.com'
        assert len(loaded.connection_rules) == 1
        assert loaded.connection_rules[0].profile_name == 'bastion'

    def test_load_corrupted_json(self, config_manager):
        config_manager._config_path.write_text('not valid json{{{')
        config = config_manager.load()
        assert isinstance(config, AppConfig)
        assert config.version == CONFIG_VERSION

    def test_validate_negative_ttl(self, config_manager):
        config = AppConfig(cache_ttl_seconds=-1)
        warnings = config_manager._validate(config)
        assert any('negative' in w for w in warnings)

    @pytest.mark.parametrize("name", ["account_check_timeout_seconds", "account_retry_seconds"])
    def test_validate_lookup_seconds(self, config_manager, name):
        assert config_manager._validate(AppConfig(**{name: 5})) == []
        assert config_manager._validate(AppConfig(**{name: -1})) == [
            f"{name} is negative, should be >= 0"
        ]
        assert config_manager._validate(AppConfig(**{name: "ten"})) == [
            f"{name} is not a number ('ten'); its default is used"
        ]

    def test_validate_invalid_ssh_port(self, config_manager):
        config = AppConfig(
            connection_profiles=[
                ConnectionProfile(name='bad', ssh_port=99999)
            ]
        )
        warnings = config_manager._validate(config)
        assert any('port' in w.lower() for w in warnings)

    # [CRITICAL-2] config.json written with mode 0o600 ---

    def test_save_creates_file_with_0o600_permissions(self, config_manager, tmp_path):
        """config.json must be readable only by the owner (mode 0o600)."""
        config_manager.save(AppConfig(default_username="alice"))
        file_stat = config_manager._config_path.stat()
        mode = stat.S_IMODE(file_stat.st_mode)
        assert mode == 0o600, (
            f"Expected config.json mode 0o600 but got 0o{mode:o}"
        )

    def test_save_tightens_permissions_on_pre_existing_loose_file(self, config_manager, tmp_path):
        """If config.json already exists with 0o644, save must tighten it to 0o600."""
        # Write a file with loose permissions first.
        config_manager._config_path.parent.mkdir(parents=True, exist_ok=True)
        config_manager._config_path.write_text('{}')
        os.chmod(str(config_manager._config_path), 0o644)

        config_manager.save(AppConfig(default_username="bob"))

        file_stat = config_manager._config_path.stat()
        mode = stat.S_IMODE(file_stat.st_mode)
        assert mode == 0o600, (
            f"Expected mode 0o600 after save but got 0o{mode:o}"
        )

    def test_validate_missing_profile_reference(self, config_manager):
        config = AppConfig(
            connection_rules=[
                ConnectionRule(
                    name='rule',
                    match_conditions={},
                    profile_name='nonexistent',
                )
            ]
        )
        warnings = config_manager._validate(config)
        assert any('nonexistent' in w for w in warnings)

    def test_v1_migration(self, config_manager):
        v1_data = {
            'instance_keys': {'i-abc123': '/path/to/key.pem'},
            'default_key': '/path/to/default.pem',
        }
        config_manager._config_path.write_text(json.dumps(v1_data))
        config = config_manager.load()
        assert config.version == CONFIG_VERSION
        assert config.instance_keys == {'i-abc123': '/path/to/key.pem'}
        assert config.default_key == '/path/to/default.pem'
        assert config.default_username == 'ec2-user'

    def test_update_persists_to_disk(self, config_manager):
        config_manager.get()
        config_manager.update(default_username='admin')
        config_manager._config = None
        reloaded = config_manager.load()
        assert reloaded.default_username == 'admin'

    def test_ipban_config_round_trip(self, config_manager):
        """Test that IPBanConfig serializes and deserializes correctly."""
        ip_ban = IPBanConfig(
            name="test-waf",
            method="waf",
            region="us-east-1",
            ip_set_id="abc123",
            ip_set_name="blocklist",
            waf_scope="REGIONAL",
        )
        config = AppConfig(ip_ban_configs=[ip_ban])
        config_manager.save(config)
        config_manager._config = None
        loaded = config_manager.load()

        assert len(loaded.ip_ban_configs) == 1
        loaded_ban = loaded.ip_ban_configs[0]
        assert loaded_ban.name == "test-waf"
        assert loaded_ban.method == "waf"
        assert loaded_ban.region == "us-east-1"
        assert loaded_ban.ip_set_id == "abc123"
        assert loaded_ban.ip_set_name == "blocklist"
        assert loaded_ban.waf_scope == "REGIONAL"
        assert loaded_ban.security_group_id == ""
        assert loaded_ban.nacl_id == ""
        assert loaded_ban.rule_number_start == 100

    def test_ipban_config_round_trip_security_group(self, config_manager):
        """Test that security_group IPBanConfig round-trips correctly."""
        ip_ban = IPBanConfig(
            name="prod-sg-ban",
            method="security_group",
            region="eu-west-1",
            security_group_id="sg-deadbeef",
        )
        config = AppConfig(ip_ban_configs=[ip_ban])
        config_manager.save(config)
        config_manager._config = None
        loaded = config_manager.load()

        assert len(loaded.ip_ban_configs) == 1
        loaded_ban = loaded.ip_ban_configs[0]
        assert loaded_ban.name == "prod-sg-ban"
        assert loaded_ban.method == "security_group"
        assert loaded_ban.security_group_id == "sg-deadbeef"
        assert loaded_ban.ip_set_id == ""

    def test_ipban_config_round_trip_nacl(self, config_manager):
        """Test that NACL IPBanConfig round-trips correctly."""
        ip_ban = IPBanConfig(
            name="nacl-ban",
            method="nacl",
            region="ap-southeast-2",
            nacl_id="acl-cafebabe",
            rule_number_start=200,
        )
        config = AppConfig(ip_ban_configs=[ip_ban])
        config_manager.save(config)
        config_manager._config = None
        loaded = config_manager.load()

        assert len(loaded.ip_ban_configs) == 1
        loaded_ban = loaded.ip_ban_configs[0]
        assert loaded_ban.name == "nacl-ban"
        assert loaded_ban.method == "nacl"
        assert loaded_ban.nacl_id == "acl-cafebabe"
        assert loaded_ban.rule_number_start == 200

    def test_ipban_config_multiple_entries(self, config_manager):
        """Test that multiple IPBanConfig entries round-trip correctly."""
        bans = [
            IPBanConfig(name="waf-config", method="waf", ip_set_id="set-1"),
            IPBanConfig(name="sg-config", method="security_group", security_group_id="sg-1"),
            IPBanConfig(name="nacl-config", method="nacl", nacl_id="acl-1"),
        ]
        config = AppConfig(ip_ban_configs=bans)
        config_manager.save(config)
        config_manager._config = None
        loaded = config_manager.load()

        assert len(loaded.ip_ban_configs) == 3
        names = [c.name for c in loaded.ip_ban_configs]
        assert "waf-config" in names
        assert "sg-config" in names
        assert "nacl-config" in names

    def test_ipban_config_serializes_via_asdict(self):
        """Test that IPBanConfig serializes correctly via dataclasses.asdict."""
        ip_ban = IPBanConfig(
            name="test-waf",
            method="waf",
            region="us-east-1",
            ip_set_id="abc123",
            ip_set_name="blocklist",
            waf_scope="REGIONAL",
        )
        d = dataclasses.asdict(ip_ban)
        assert d["name"] == "test-waf"
        assert d["method"] == "waf"
        assert d["region"] == "us-east-1"
        assert d["ip_set_id"] == "abc123"
        assert d["ip_set_name"] == "blocklist"
        assert d["waf_scope"] == "REGIONAL"
        assert d["security_group_id"] == ""
        assert d["nacl_id"] == ""
        assert d["rule_number_start"] == 100

        reconstructed = IPBanConfig(**d)
        assert reconstructed.name == ip_ban.name
        assert reconstructed.method == ip_ban.method
        assert reconstructed.ip_set_id == ip_ban.ip_set_id


class TestConsoleColoursSetting:
    @pytest.fixture
    def config_manager(self, tmp_path):
        manager = ConfigManager()
        manager._config_path = tmp_path / 'config.json'
        return manager

    def _reload(self, config_manager):
        config_manager._config = None
        return config_manager.load()

    def test_round_trips_off(self, config_manager):
        config_manager.update(console_colours=False)
        assert self._reload(config_manager).console_colours is False

    def test_missing_key_reads_true(self, config_manager):
        config_manager.update(console_colours=False)
        data = json.loads(config_manager._config_path.read_text())
        data.pop("console_colours")
        config_manager._config_path.write_text(json.dumps(data))
        assert self._reload(config_manager).console_colours is True

    @pytest.mark.parametrize("garbage", ["no", 0, None, ["x"]])
    def test_non_boolean_reads_true(self, config_manager, garbage):
        config_manager.update(console_colours=False)
        data = json.loads(config_manager._config_path.read_text())
        data["console_colours"] = garbage
        config_manager._config_path.write_text(json.dumps(data))
        assert self._reload(config_manager).console_colours is True
