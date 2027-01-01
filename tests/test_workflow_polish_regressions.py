"""Regression tests for workflow polish, gating, and narrow layouts."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.app import App, ComposeResult
from textual.screen import Screen
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, ConnectionProfile, ConnectionRule, CustomServer
from servonaut.screens.custom_servers import CustomServersScreen
from servonaut.screens.instance_list import AddServerModal, InstanceListScreen
from servonaut.screens.key_management import KeyManagementScreen
from servonaut.screens.secrets import SecretsScreen
from servonaut.screens.server_actions import ServerActionsScreen, VaultBindingModal
from servonaut.screens.settings.panels.backups import BackupsPanel
from servonaut.screens.settings.panels.bw_ssh import BwSshPanel
from servonaut.screens.settings.registry import PANELS
from servonaut.screens.team_management import TeamManagementScreen, _TeamBindPromptModal
from servonaut.services.secrets_status import SecretsStatusSummary
from servonaut.services.ssh_host_keys import home_relative
from servonaut.styles import CSS_FILES
from servonaut.widgets.sidebar import Sidebar
from tests._async_bounds import wait_until

pytestmark = pytest.mark.usefixtures("navigation_open")


class _PanelHost(App):
    CSS_PATH = CSS_FILES

    def __init__(self, widget, *, authenticated: bool = False, features: set[str] | None = None, with_auth: bool = True) -> None:
        super().__init__()
        self._widget = widget
        feats = features or set()
        if with_auth:
            self.auth_service = SimpleNamespace(
                is_authenticated=authenticated,
                has_feature=lambda f: f in feats,
            )
        else:
            self.auth_service = None
        self.config_manager = MagicMock()
        self.config_manager.get.return_value = AppConfig()
        self.bw_ssh_config_service = None
        self.bw_session_service = None
        self.config_sync_service = None
        self.backup_service = None
        self.vault_available = False

    def on_mount(self) -> None:
        widget = self._widget

        class _S(Screen):
            def compose(self) -> ComposeResult:
                yield widget

        self.push_screen(_S())


@pytest.mark.asyncio
async def test_bw_ssh_panel_gates_open_vault_button_by_feature_and_press() -> None:
    panel = BwSshPanel()
    app = _PanelHost(panel, authenticated=False, features=set())
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        btn = panel.query_one("#btn_bw_open_vault", Button)
        assert btn.display is False
        with patch.object(app, "push_screen") as push_mock:
            panel.on_button_pressed(Button.Pressed(btn))
        push_mock.assert_not_called()

    panel_ok = BwSshPanel()
    app_ok = _PanelHost(panel_ok, authenticated=True, features={"secrets_management"})
    async with app_ok.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert panel_ok.query_one("#btn_bw_open_vault", Button).display is True


@pytest.mark.asyncio
async def test_secrets_screen_gates_bw_vault_action_and_binding() -> None:
    summary = SecretsStatusSummary(
        authenticated=True,
        plan="team",
        entitled_secrets_management=True,
        entitlement_reason="OK",
        entitled_secrets_team_shared=True,
        active_provider_name="bitwarden",
        config_source="user",
        bitwarden_project_id="11111111-1111-4111-8111-111111111111",
        bitwarden_token_env_var="BWS_ACCESS_TOKEN",
        bws_path="/usr/bin/bws",
        bws_token_set=True,
        local_secrets_path=None,
        cache_present=True,
        cache_fresh=True,
        cache_updated_at="2026-01-01T00:00:00+00:00",
        cache_fetched_at=1700000000.0,
        has_health_warning=False,
    )

    class _SecretsHost(App):
        CSS_PATH = CSS_FILES
        demo_mode = False
        redaction_service = None
        vault_available = False
        vault_update_required = False

        def __init__(self, features: set[str]) -> None:
            super().__init__()
            self.auth_service = SimpleNamespace(is_authenticated=True, has_feature=lambda f: f in features)
            self.entitlement_guard = object()

        def on_mount(self) -> None:
            self.push_screen(SecretsScreen())

    with patch("servonaut.screens.secrets.compute_secrets_status", return_value=summary):
        app_no = _SecretsHost(set())
        async with app_no.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.pause()
            screen = app_no.screen
            assert screen.check_action("bw_vault", ()) is False
            assert not screen.query("#secrets_action_b")

        app_yes = _SecretsHost({"secrets_management"})
        async with app_yes.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await pilot.pause()
            screen = app_yes.screen
            assert screen.check_action("bw_vault", ()) is True
            assert screen.query("#secrets_action_b")


@pytest.mark.asyncio
async def test_backups_panel_has_no_snapshots_launcher_only_local_restore() -> None:
    panel_out = BackupsPanel()
    app_out = _PanelHost(panel_out, authenticated=False, features=set(), with_auth=True)
    async with app_out.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert not panel_out.query("#backups_open_snapshots")
        assert panel_out.query_one("#backups_open_restore", Button).display is True

    panel_ok = BackupsPanel()
    app_ok = _PanelHost(panel_ok, authenticated=True, features={"config_sync"}, with_auth=True)
    app_ok.config_sync_service = object()
    async with app_ok.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert not panel_ok.query("#backups_open_snapshots")
        assert panel_ok.query_one("#backups_open_restore", Button).display is True


@pytest.mark.asyncio
async def test_add_server_modal_hides_unconfigured_providers_and_routes_to_settings(tmp_path) -> None:
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())

    class _ModalHost(App):
        CSS_PATH = CSS_FILES

        def __init__(self, *, hetzner: bool = False) -> None:
            super().__init__()
            self.config_manager = cm
            self.provider_available = lambda p: p == "hetzner" and hetzner
            self.results: list[object] = []

        def on_mount(self) -> None:
            self.push_screen(AddServerModal(), callback=self.results.append)

    with patch("servonaut.widgets.sidebar._aws_switched_on", return_value=False):
        app_none = _ModalHost(hetzner=False)
        async with app_none.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            modal = app_none.screen
            assert modal.query("#add_server_custom")
            assert not modal.query("#add_server_aws")
            assert not modal.query("#add_server_hetzner")
            assert not modal.query("#add_server_ovh")
            connect_btn = modal.query_one("#add_srv_connect_provider", Button)
            assert connect_btn.compact is True
            await pilot.click("#add_srv_connect_provider")
            await pilot.pause()
        assert app_none.results == ["connect_provider"]

        app_hetzner = _ModalHost(hetzner=True)
        async with app_hetzner.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            modal = app_hetzner.screen
            assert modal.query("#add_server_hetzner")
            assert modal.query("#add_srv_connect_provider")


@pytest.mark.asyncio
async def test_instance_list_gates_use_vault_key_when_unavailable_or_busy(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(get_instances=lambda: [], is_fresh=lambda: True, get_age=lambda: None)
        app.aws_service = None
        app.ovh_service = None
        app.hetzner_service = None
        app.auth_service = None
        app.team_service = None
        app.vault_command_service = None
        app.vault_available = False
        app.config_sync_service = None
        app.memory_sync_service = None
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: []  # type: ignore[method-assign]

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, InstanceListScreen)
        screen._vault_binding = False
        assert screen.check_action("use_vault_key", ()) is False
        app.vault_available = True
        assert screen.check_action("use_vault_key", ()) is False
        app.vault_command_service = SimpleNamespace(close=MagicMock())
        assert screen.check_action("use_vault_key", ()) is True
        screen._vault_binding = True
        assert screen.check_action("use_vault_key", ()) is False


@pytest.mark.asyncio
async def test_servonaut_app_auth_lifecycle_refreshes_gates_and_caches(tmp_path) -> None:
    from textual.widgets import TabbedContent
    from servonaut.app import ServonautApp
    from servonaut.screens._team_share import cached_teams_for, set_cached_teams
    from servonaut.screens.fleet_memory import FleetMemoryScreen
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    team_svc = SimpleNamespace(list_teams=AsyncMock(return_value=[]))

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(get_instances=lambda: [], is_fresh=lambda: True, get_age=lambda: None)
        app.aws_service = None
        app.ovh_service = None
        app.hetzner_service = None
        app.auth_service = SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda feat: feat in {"memory_drift", "memory_compliance_export"},
            fetch_entitlements=AsyncMock(return_value={}),
        )
        app.team_service = team_svc
        app.vault_command_service = None
        app.config_sync_service = None
        app.memory_sync_service = SimpleNamespace(
            is_configured=True,
            is_unlocked=False,
            is_enrolled_locally=lambda: False,
            get_key_material=lambda: None,
            clear_local_keypair_cache=MagicMock(),
            lock=MagicMock(),
        )
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: []  # type: ignore[method-assign]

    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, InstanceListScreen))
        app.vault_available = True
        app.vault_update_required = True
        app._personal_vault_bound_ids = {"i-1"}
        set_cached_teams(app, team_svc, [{"slug": "ops"}])
        assert cached_teams_for(app, team_svc) == [{"slug": "ops"}]

        mem_screen = FleetMemoryScreen(initial_tab="drift")
        mem_screen._drift_client_ready = False
        await app.switch_screen(mem_screen)
        tabs = mem_screen.query_one("#memory_tabs", TabbedContent)
        await wait_until(lambda: tabs.active == "mem_tab_drift")

        # Ending sign-in resets caches, clears _team_list_cache, switches active gated tab to fleet, and hides Drift/Export.
        app.auth_service = SimpleNamespace(
            is_authenticated=False,
            has_feature=lambda _feat: False,
            fetch_entitlements=AsyncMock(return_value={}),
        )
        app._on_sign_in_ended()
        await wait_until(
            lambda: tabs.active == "mem_tab_fleet"
            and tabs.get_tab("mem_tab_drift").display is False
            and tabs.get_tab("mem_tab_export").display is False
        )
        assert app.vault_available is False
        assert app.vault_update_required is False
        assert app._personal_vault_bound_ids == set()
        assert cached_teams_for(app, team_svc) is None

        # _refresh_entitlements_on_start also triggers _refresh_navigation_and_tab_gates.
        with patch.object(app, "_refresh_navigation_and_tab_gates") as refresh_mock:
            await app._refresh_entitlements_on_start()
        refresh_mock.assert_called_once()


@pytest.mark.asyncio
async def test_sidebar_keeps_fleet_expanded_on_settings_screen() -> None:
    class _SettingsScreen(Screen):
        pass

    _SettingsScreen.__name__ = "SettingsScreen"

    class _NavHost(App):
        CSS_PATH = CSS_FILES
        vault_available = True
        vault_update_required = False
        auth_service = SimpleNamespace(is_authenticated=True, has_feature=lambda _f: True)

        def on_mount(self) -> None:
            s = _SettingsScreen()
            s.compose = lambda: [Sidebar()]  # type: ignore[method-assign]
            self.push_screen(s)

    app = _NavHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        sidebar = app.screen.query_one(Sidebar)
        sidebar._update_active()
        assert sidebar.query_one("#section_fleet").collapsed is False


@pytest.mark.asyncio
async def test_server_actions_mnemonic_bindings_and_mounted_no_key_jump(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.screens.server_actions import _WIDE_FOOTER_KEYS
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService

    by_key = {b.key: b.action for b in ServerActionsScreen.BINDINGS}
    assert by_key["s"] == "action_3"
    assert by_key["c"] == "action_2"
    assert by_key["b"] == "action_1"
    assert by_key["t"] == "action_1"
    assert by_key["l"] == "action_6"
    assert by_key["w"] == "toggle_live"
    assert _WIDE_FOOTER_KEYS == ("l", "8")

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(get_instances=lambda: [], is_fresh=lambda: True, get_age=lambda: None)
        app.aws_service = None
        app.ovh_service = None
        app.hetzner_service = None
        app.auth_service = None
        app.team_service = None
        app.vault_command_service = None
        app.vault_available = True
        app.config_sync_service = None
        app.memory_sync_service = None
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: []  # type: ignore[method-assign]
    instance = {"id": "i-1", "name": "web-1", "public_ip": "1.1.1.1"}
    resolver = SimpleNamespace(resolve=AsyncMock(return_value=None))

    with patch.object(ServerActionsScreen, "_fetch_rdns", AsyncMock()):
        async with app.run_test(size=(160, 50)) as pilot:
            screen = ServerActionsScreen(instance)
            await app.push_screen(screen)
            await pilot.pause()
            with (
                patch.object(screen, "_ssh_ref_resolver", AsyncMock(return_value=resolver)),
                patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(instance, None))),
                patch.object(screen, "action_use_vault_key") as use_vault_mock,
            ):
                await screen._resolve_and_launch_ssh(MagicMock())
            use_vault_mock.assert_called_once()

            app.vault_available = False
            with (
                patch.object(screen, "_ssh_ref_resolver", AsyncMock(return_value=resolver)),
                patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(instance, None))),
            ):
                await screen._resolve_and_launch_ssh(MagicMock())
            await pilot.pause()
            assert isinstance(app.screen, KeyManagementScreen)


@pytest.mark.asyncio
async def test_vault_bind_modal_race_guard_personal_create_scope_and_scrub() -> None:
    gate_first = asyncio.Event()
    calls = 0

    class _RaceService:
        async def vault_choices(self, *, team=None):
            return [
                {"vault_id": "v1", "label": "Ops-Secret-Vault", "kind": "personal"},
                {"vault_id": "v2", "label": "Second", "kind": "personal"},
            ]

        async def list_vaults(self):
            return []

        async def creatable_vaults(self, vaults):
            return [
                {"team": None, "label": "Personal vault"},
                {"team": "ops", "label": "Team vault"},
            ]

        async def ssh_key_choices(self, *, vault_id: str):
            nonlocal calls
            calls += 1
            if vault_id == "v1":
                await gate_first.wait()
                return [{"item_id": "old-key", "label": "stale"}]
            return [{"item_id": "new-key", "label": "fresh"}]

        def records_new_host_keys(self) -> bool:
            return False

    svc = _RaceService()
    instance = {"id": "i-1", "name": "web-1", "public_ip": "1.1.1.1", "username": "ubuntu"}

    class _BindHost(App):
        demo_mode = True
        redaction_service = SimpleNamespace(
            redact_key_name=lambda v: "redacted-vault",
            redact_name=lambda v: "redacted-name",
            scrub_stream=lambda v: str(v).replace("Ops-Secret-Vault", "redacted-vault"),
        )
        bw_session_service = None

        def on_mount(self) -> None:
            self.push_screen(VaultBindingModal(svc, instance))

    app = _BindHost()
    async with app.run_test(size=(160, 50)) as pilot:
        modal = app.screen
        for _ in range(30):
            await pilot.pause()
            if modal._creatable_vaults:
                break
        # Personal scope filters out team creatable vaults.
        assert all(opt.get("team") is None for opt in modal._creatable_vaults)

        # Out-of-order response from an earlier key load is discarded.
        first_task = asyncio.create_task(modal._load_keys("v1"))
        await asyncio.sleep(0)
        await modal._load_keys("v2")
        gate_first.set()
        await first_task
        assert modal.query_one("#vault_bind_item", Select).value == "new-key"

        # VaultImportModal gets the real name; it shows the stand-in itself.
        captured = {}

        def _fake_import_modal(*_args, **kwargs):
            captured.update(kwargs)
            return MagicMock()

        modal._vault_choices = [{"vault_id": "v2", "label": "Ops-Secret-Vault"}]
        modal.query_one("#vault_bind_vault", Select).value = "v2"
        with (
            patch.object(modal, "_can_import_keys", return_value=True),
            patch("servonaut.screens.vault_import_modal.VaultImportModal", side_effect=_fake_import_modal),
            patch.object(app, "push_screen_wait", AsyncMock(return_value=None)),
        ):
            await modal._import_key_inline()
        assert captured["vault_name"] == "Ops-Secret-Vault"
        assert captured["team_vault"] is False

        # The kind the vault list carries decides the team-vault note.
        modal._vault_choices = [{"vault_id": "v2", "label": "Ops", "kind": "team"}]
        with (
            patch.object(modal, "_can_import_keys", return_value=True),
            patch("servonaut.screens.vault_import_modal.VaultImportModal", side_effect=_fake_import_modal),
            patch.object(app, "push_screen_wait", AsyncMock(return_value=None)),
        ):
            await modal._import_key_inline()
        assert captured["team_vault"] is True


@pytest.mark.asyncio
async def test_vault_screen_refresh_after_ssh_import_sets_next_action(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.screens.vault import VaultScreen
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    vault_svc = SimpleNamespace(
        is_unlocked=True,
        list_vaults=AsyncMock(return_value=[{"vault_id": "v1", "label": "Personal"}]),
        list_items=AsyncMock(return_value=[]),
        list_devices=AsyncMock(return_value=[]),
        identity_state=AsyncMock(return_value=SimpleNamespace(state="ready", reason="")),
        close=MagicMock(),
    )

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(get_instances=lambda: [], is_fresh=lambda: True, get_age=lambda: None)
        app.aws_service = None
        app.ovh_service = None
        app.hetzner_service = None
        app.auth_service = SimpleNamespace(is_authenticated=True, has_feature=lambda _f: True)
        app.team_service = None
        app.vault_command_service = vault_svc
        app.vault_available = True
        app.config_sync_service = None
        app.memory_sync_service = None
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: []  # type: ignore[method-assign]

    async with app.run_test(size=(160, 50)) as pilot:
        screen = VaultScreen()
        await app.switch_screen(screen)
        await pilot.pause()
        await pilot.pause()
        screen._table_mode = "vaults"
        screen._next_action = ""
        with patch.object(screen, "_render_vaults"):
            await screen._refresh_imported_vault_metadata(
                "v1", 1, 0, [{"source": "ssh", "vault_item_id": "k1"}], 0
            )
        assert screen._next_action == "vault_bind_key"

        # Narrowed try scope: rendering failure is NOT swallowed as a vault-list fetch warning.
        with (
            patch.object(app, "notify") as notify_mock,
            patch.object(screen, "_render_vaults", side_effect=RuntimeError("render boom")),
        ):
            with pytest.raises(RuntimeError, match="render boom"):
                await screen._refresh_imported_vault_metadata(
                    "v1", 1, 0, [{"source": "ssh", "vault_item_id": "k1"}], 0
                )
        assert not any("Failed to refresh vault list" in str(c.args[0]) for c in notify_mock.call_args_list)


@pytest.mark.asyncio
async def test_key_management_filters_custom_and_shared_and_warns_open_perms(tmp_path) -> None:
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    open_key = tmp_path / "open_id_ed25519"
    open_key.write_text("PRIVATE KEY\n", encoding="utf-8")
    open_key.chmod(0o644)

    class _KeyHost(App):
        CSS_PATH = CSS_FILES
        demo_mode = False
        redaction_service = None
        vault_available = False

        def __init__(self) -> None:
            super().__init__()
            self.config_manager = cm
            self.ssh_service = SimpleNamespace(
                list_available_keys=lambda: [str(open_key)],
                check_key_permissions=lambda _p: False,
                get_agent_status=lambda: {"running": False, "keys": []},
                check_ssh_agent=lambda: False,
            )
            self.instances = [
                {"id": "i-cloud", "name": "web [bold]1[/bold]", "provider": "aws"},
                {"id": "custom-1", "name": "local-box", "is_custom": True},
                {"id": "team-1", "name": "shared-box", "is_shared": True},
            ]

        def on_mount(self) -> None:
            self.push_screen(KeyManagementScreen())

    app = _KeyHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await pilot.pause()
        screen = app.screen
        server_select = screen.query_one("#select_mapping_server", Select)
        values = [opt[1] for opt in server_select._options if isinstance(opt[1], str)]
        assert values == ["i-cloud"]
        avail = screen.query_one("#available_keys_table", DataTable)
        assert "(insecure permissions: expected 0600)" in str(avail.get_row_at(0)[0])
        with patch.object(app, "notify") as notify_mock:
            avail.move_cursor(row=0)
            screen.on_data_table_row_selected(
                DataTable.RowSelected(avail, 0, next(iter(avail.rows.keys())))
            )
        assert any(
            home_relative(str(open_key)) in str(call.args[0]) and call.kwargs.get("severity") == "warning"
            for call in notify_mock.call_args_list
        )


@pytest.mark.asyncio
async def test_custom_servers_key_dropdown_warnings_and_narrow_edit_scroll(tmp_path) -> None:
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    stored = [CustomServer(name=f"host-{i}", host=f"10.0.1.{i}", username="ubuntu", ssh_key="", port=22) for i in range(1, 8)]
    open_key_path = Path.home() / ".ssh" / "test_open_key"
    open_key_path.parent.mkdir(parents=True, exist_ok=True)
    open_key_path.write_text("PRIVATE KEY\n", encoding="utf-8")
    open_key_path.chmod(0o644)
    open_key = str(open_key_path)

    class _CustomHost(App):
        CSS_PATH = CSS_FILES
        demo_mode = False
        redaction_service = None
        vault_available = False
        vault_command_service = None
        auth_service = None
        instances: list = []

        def __init__(self) -> None:
            super().__init__()
            self.config_manager = cm
            self.ssh_service = SimpleNamespace(
                list_available_keys=lambda: [open_key],
                check_key_permissions=lambda _p: False,
            )
            self.custom_server_service = SimpleNamespace(
                list_servers=lambda: list(stored),
                get_server=lambda name: next((s for s in stored if s.name == name), None),
                add_server=lambda srv: stored.append(srv),
                update_server=lambda name, srv: True,
                list_as_instances=lambda: [],
            )

        def on_mount(self) -> None:
            self.push_screen(CustomServersScreen())

    app = _CustomHost()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        await pilot.pause()
        screen = app.screen
        screen._show_form(stored[0])
        await pilot.pause()
        await pilot.pause()
        select = screen.query_one("#select_custom_ssh_key", Select)
        assert any("~/.ssh/test_open_key" in str(opt[0]) and "insecure permissions" in str(opt[0]) for opt in select._options)
        name_inp = screen.query_one("#input_name", Input)
        assert app.focused is name_inp
        assert 0 <= name_inp.region.y and name_inp.region.bottom <= 30

        screen._hide_form()
        screen._show_post_save_row("host-1")
        await pilot.pause()
        await pilot.pause()
        btn = screen.query_one("#btn_custom_open_server", Button)
        assert app.focused is btn
        assert 0 <= btn.region.y and btn.region.bottom <= 30


@pytest.mark.asyncio
async def test_team_management_bind_guard_matching_own_row_and_share_all_prompt(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.screens._team_share import cached_teams_for, set_cached_teams
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService

    shared_row = {"id": "s1", "name": "app-1", "hostname": "198.51.100.9"}
    own_row = {"id": "i-99", "name": "app-1", "public_ip": "198.51.100.9", "private_ip": "10.0.1.9"}
    shared_on_fleet = {
        "id": "team:ops:s1",
        "is_shared": True,
        "team_slug": "ops",
        "name": "app-1",
        "hostname": "198.51.100.9",
    }
    team_svc = SimpleNamespace(
        list_teams=AsyncMock(return_value=[{"slug": "ops", "name": "Ops", "role": "owner"}]),
        get_team=AsyncMock(return_value={"slug": "ops", "name": "Ops", "role": "owner", "members": [], "servers": [shared_row]}),
        list_shared_servers=AsyncMock(return_value=[shared_row]),
        list_team_configs=AsyncMock(return_value=[]),
        get_team_agent_rules=AsyncMock(return_value={}),
        remove_member=AsyncMock(return_value=None),
        update_role=AsyncMock(return_value=None),
    )

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(get_instances=lambda: [own_row], is_fresh=lambda: True, get_age=lambda: None)
        app.aws_service = None
        app.ovh_service = None
        app.hetzner_service = None
        app.auth_service = SimpleNamespace(is_authenticated=True, has_feature=lambda f: f == "team_workspaces")
        app.team_service = team_svc
        app.vault_command_service = SimpleNamespace(close=MagicMock())
        app.vault_available = True
        app.config_sync_service = None
        app.memory_sync_service = None
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: [own_row]  # type: ignore[method-assign]

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        app.instances = [own_row, shared_on_fleet]
        app._instances_pristine = [own_row, shared_on_fleet]
        screen = TeamManagementScreen()
        await app.switch_screen(screen)
        await pilot.pause()
        await pilot.pause()
        screen._current_team_slug = "ops"
        screen._shared_servers = [shared_row]

        # Demo unresolved guard stops shared-row bind worker.
        app.demo_mode = True
        with (
            patch("servonaut.screens.team_management.refuse_unresolved", return_value=True) as refuse_mock,
            patch.object(screen, "run_worker") as run_worker_mock,
        ):
            screen._start_bind_row(shared_row)
        refuse_mock.assert_called_once()
        run_worker_mock.assert_not_called()

        # own_twin matches public_ip or id, NEVER private_ip alone or name alone.
        app.demo_mode = False
        assert screen._matching_own_row({"hostname": "198.51.100.9"})["id"] == "i-99"
        assert screen._matching_own_row({"hostname": "10.0.1.9"}) is None
        assert screen._matching_own_row({"hostname": "192.0.2.9", "name": "app-1"}) is None

        # _start_server_operation is refused while _binding_shared_key is True.
        screen._binding_shared_key = True
        op = AsyncMock()
        screen._start_server_operation(op, "Working...")
        op.assert_not_called()
        screen._binding_shared_key = False

        # Role change and member removal clear _team_list_cache.
        set_cached_teams(app, team_svc, [{"slug": "ops", "role": "owner"}])
        await screen._do_remove_member("ops", "m-1", "a@example.com")
        assert cached_teams_for(app, team_svc) is None
        set_cached_teams(app, team_svc, [{"slug": "ops", "role": "owner"}])
        await screen._do_update_role("ops", "m-2", "b@example.com", "admin")
        assert cached_teams_for(app, team_svc) is None

        # _offer_post_share_bind triggers _TeamBindPromptModal for newly shared unbound server.
        app.instances = [own_row, {**shared_on_fleet, "id": "s1"}]
        app._instances_pristine = list(app.instances)
        screen._offer_post_share_bind("ops", "198.51.100.9", "app-1")
        await pilot.pause()
        assert isinstance(app.screen, _TeamBindPromptModal)


@pytest.mark.asyncio
async def test_inspector_key_badges_and_vault_settings_keywords(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService

    shared_ca = {"id": "s1", "is_shared": True, "ssh_ca": {"enrolled": True}}
    shared_vault = {"id": "s2", "is_shared": True, "credential_binding": {"source": "servonaut_vault"}}
    shared_local = {"id": "s3", "is_shared": True}
    own_ca = {"id": "i-1", "ssh_ca": {"enrolled": True}}
    own_vault = {"id": "i-2"}
    own_twin_ca = {"id": "i-3", "name": "web-3", "public_ip": "198.51.100.3"}
    own_twin_vault = {"id": "i-4", "name": "web-4", "public_ip": "198.51.100.4"}
    own_twin_local = {"id": "i-5", "name": "web-5", "public_ip": "198.51.100.5"}
    own_private_collision = {"id": "i-6", "name": "web-priv", "public_ip": "198.51.100.6", "private_ip": "10.0.1.99"}

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    rows = [
        {"id": "t3", "is_shared": True, "instance_id": "i-3", "ssh_ca": {"enrolled": True}},
        {"id": "t4", "is_shared": True, "instance_id": "i-4", "credential_binding": {"source": "servonaut_vault"}},
        {"id": "t5", "is_shared": True, "instance_id": "i-5"},
        {"id": "t6", "is_shared": True, "name": "web-priv", "hostname": "10.0.1.99", "credential_binding": {"source": "servonaut_vault"}},
    ]

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(get_instances=lambda: rows, is_fresh=lambda: True, get_age=lambda: None)
        app.aws_service = None
        app.ovh_service = None
        app.hetzner_service = None
        app.auth_service = None
        app.team_service = None
        app.vault_command_service = SimpleNamespace(is_unlocked=True, close=lambda: None)
        app.config_sync_service = None
        app.memory_sync_service = None
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: list(rows)  # type: ignore[method-assign]

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await pilot.pause()
        app.instances = list(rows)
        app._instances_pristine = list(rows)
        screen = app.screen
        assert isinstance(screen, InstanceListScreen)
        app._personal_vault_bound_ids = {"i-2"}
        assert screen._inspector_key_badge(shared_ca).plain == "● SSH CA ready"
        assert screen._inspector_key_badge(shared_vault).plain == "● team key ready"
        assert screen._inspector_key_badge(shared_local).plain == "○ Shared · local key"
        assert screen._inspector_key_badge(own_ca).plain == "● SSH CA ready"
        assert screen._inspector_key_badge(own_vault).plain == "● vault key ready"
        assert screen._inspector_key_badge(own_twin_ca).plain == "● SSH CA (via team)"
        assert screen._inspector_key_badge(own_twin_vault).plain == "● team key ready"
        assert screen._inspector_key_badge(own_twin_local).plain == "○ Shared · local key"
        # Without an unlocked Vault identity on this computer none of them is ready to use.
        app.vault_command_service = SimpleNamespace(is_unlocked=False, close=lambda: None)
        assert screen._inspector_key_badge(shared_ca).plain == "○ SSH CA · needs Vault setup"
        assert screen._inspector_key_badge(shared_vault).plain == "○ team key · needs Vault setup"
        assert screen._inspector_key_badge(shared_local).plain == "○ Shared · local key"
        assert screen._inspector_key_badge(own_ca).plain == "○ SSH CA · needs Vault setup"
        assert screen._inspector_key_badge(own_vault).plain == "○ vault key · needs Vault setup"
        assert screen._inspector_key_badge(own_twin_ca).plain == "○ SSH CA (via team) · needs Vault setup"
        assert screen._inspector_key_badge(own_twin_vault).plain == "○ team key · needs Vault setup"
        assert screen._inspector_key_badge(own_twin_local).plain == "○ Shared · local key"
        app.vault_command_service = None
        assert screen._inspector_key_badge(shared_vault).plain == "○ team key · needs Vault setup"
        app.vault_command_service = SimpleNamespace(is_unlocked=True, close=lambda: None)
        # Private IP or name collision without matching id/public_ip is never treated as a twin.
        assert screen._matching_team_row(own_private_collision) is None
        assert screen._has_team_twin(own_private_collision) is False

    vault_spec = next((spec for spec in PANELS if spec.id == "vault"), None)
    assert vault_spec is not None
    assert "team" in vault_spec.keywords
    assert "team vault" in vault_spec.keywords


@pytest.mark.asyncio
async def test_memory_sync_setup_caps_manual_drain_at_max_drain_batches(tmp_path, monkeypatch) -> None:
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

    drain_mock = AsyncMock(return_value=SimpleNamespace(accepted=["env-1"], rejected=[]))
    app = _make_offline_app(
        tmp_path,
        auth_service=SimpleNamespace(is_authenticated=True, has_feature=lambda _f: True),
        memory_sync_service=SimpleNamespace(
            is_configured=True,
            is_enrolled_locally=lambda: True,
            get_key_material=lambda: b"key",
            status=SimpleNamespace(pending_envelopes=0, last_error=None, halted_reason=None),
            backfill_from_local_store=lambda: 0,
            drain_now=drain_mock,
        ),
    )
    monkeypatch.setattr(MemorySyncSetupScreen, "_MAX_DRAIN_BATCHES", 3)

    async with app.run_test(size=(160, 50)) as pilot:
        app.memory_service = SimpleNamespace(list_all=lambda: [])
        screen = MemorySyncSetupScreen()
        await app.switch_screen(screen)
        await wait_until(lambda: bool(screen.query("#msync_btn_sync_now")))
        with patch.object(app, "notify") as notify_mock:
            await screen._do_sync_now()
        assert drain_mock.await_count == 3
        assert any("Synced 3 envelope(s)." in str(c.args[0]) for c in notify_mock.call_args_list)


@pytest.mark.asyncio
async def test_custom_servers_post_save_disables_hidden_form_buttons_and_focuses_open(tmp_path) -> None:
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    stored: list[CustomServer] = []

    class _CustomSaveHost(App):
        CSS_PATH = CSS_FILES
        demo_mode = False
        redaction_service = None
        vault_available = False
        vault_command_service = None
        auth_service = None
        instances: list = []

        def __init__(self) -> None:
            super().__init__()
            self.config_manager = cm
            self.ssh_service = SimpleNamespace(
                list_available_keys=lambda: [],
                check_key_permissions=lambda _p: True,
            )
            self.custom_server_service = SimpleNamespace(
                list_servers=lambda: list(stored),
                get_server=lambda name: next((s for s in stored if s.name == name), None),
                add_server=lambda srv: stored.append(srv),
                update_server=lambda name, srv: True,
                list_as_instances=lambda: [
                    {
                        "id": f"custom-{s.name}",
                        "name": s.name,
                        "public_ip": s.host,
                        "private_ip": s.host,
                        "is_custom": True,
                    }
                    for s in stored
                ],
            )

        def on_mount(self) -> None:
            self.push_screen(CustomServersScreen(open_add_form=True))

    app = _CustomSaveHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await pilot.pause()
        screen = app.screen
        screen.query_one("#input_name", Input).value = "web-1"
        screen.query_one("#input_host", Input).value = "10.0.1.99"
        await pilot.click("#btn_save_server")
        await pilot.pause()
        await pilot.pause()
        assert screen.query_one("#btn_save_server").disabled is True
        assert screen.query_one("#btn_cancel_form").disabled is True
        assert app.focused is screen.query_one("#btn_custom_open_server", Button)

        screen.action_add_server()
        await pilot.pause()
        assert screen.query_one("#btn_save_server").disabled is False
        assert screen.query_one("#btn_cancel_form").disabled is False


def _make_offline_app(
    tmp_path: Path,
    *,
    instances: list[dict] | None = None,
    auth_service: object | None = None,
    team_service: object | None = None,
    vault_command_service: object | None = None,
    vault_available: bool = False,
    memory_sync_service: object | None = None,
    drift_service: object | None = None,
    aws_service: object | None = None,
    ovh_service: object | None = None,
    hetzner_service: object | None = None,
):
    from servonaut.app import ServonautApp
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    app.config_manager = cm
    rows = list(instances or [])

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(get_instances=lambda: list(rows), is_fresh=lambda: True, get_age=lambda: None)
        app.aws_service = aws_service
        app.ovh_service = ovh_service
        app.hetzner_service = hetzner_service
        app.auth_service = auth_service
        app.team_service = team_service
        app.vault_command_service = vault_command_service
        app.vault_available = vault_available
        app.config_sync_service = None
        app.memory_sync_service = memory_sync_service
        app.drift_service = drift_service
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: list(rows)  # type: ignore[method-assign]
    return app


@pytest.mark.asyncio
async def test_team_cache_ttl_and_share_flow_preserves_other_teams(tmp_path, monkeypatch) -> None:
    from servonaut.screens import _team_share
    from servonaut.screens.server_actions import TeamTargetModal
    from servonaut.services.team_service import ShareResult, SHARED

    now = [100.0]
    monkeypatch.setattr(_team_share, "time", SimpleNamespace(monotonic=lambda: now[0]))

    team_a = {"id": "t-a", "slug": "ops", "name": "Ops", "role": "owner"}
    team_b = {"id": "t-b", "slug": "sec", "name": "Sec", "role": "member"}
    team_b_row = {
        "id": "sh-b",
        "name": "sec-web-1",
        "is_shared": True,
        "team_slug": "sec",
        "team_name": "Sec",
        "hostname": "198.51.100.20",
    }
    team_a_row = {
        "id": "sh-a",
        "name": "ops-web-1",
        "is_shared": True,
        "team_slug": "ops",
        "team_name": "Ops",
        "hostname": "198.51.100.10",
    }
    shared_pushed = [False]

    async def _list_shared(slug: str):
        if slug == "ops":
            return [team_a_row] if shared_pushed[0] else []
        return [team_b_row]

    async def _push_servers(_slug: str, srv_rows):
        shared_pushed[0] = True
        return [ShareResult(payload=srv_rows[0], status=SHARED)]

    team_svc = SimpleNamespace(
        list_teams=AsyncMock(return_value=[team_a, team_b]),
        list_shared_servers=AsyncMock(side_effect=_list_shared),
        push_servers=AsyncMock(side_effect=_push_servers),
    )
    app = _make_offline_app(
        tmp_path,
        instances=[{"id": "i-1", "name": "ops-web-1", "public_ip": "198.51.100.10", "region": "us-east-1"}],
        team_service=team_svc,
    )

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        # Cache hit within TTL avoids extra list_teams RPC, then expires after _TEAM_CACHE_TTL_SECONDS.
        manageable_1, teams_1 = await _team_share.resolve_manageable_teams(app, team_svc)
        manageable_2, _ = await _team_share.resolve_manageable_teams(app, team_svc)
        assert len(manageable_1) == 1 and len(manageable_2) == 1 and len(teams_1) == 2
        assert team_svc.list_teams.await_count == 1

        now[0] += _team_share._TEAM_CACHE_TTL_SECONDS + 1.0
        await _team_share.resolve_manageable_teams(app, team_svc)
        assert team_svc.list_teams.await_count == 2

        # share_server_with_team_flow reloads shared servers across ALL teams, preserving Team B's row.
        with patch.object(
            app,
            "push_screen_wait",
            AsyncMock(side_effect=lambda modal: getattr(modal, "_servers", [])),
        ):
            await _team_share.share_server_with_team_flow(
                app.screen, app.instances[0], team_svc
            )
        assert team_svc.push_servers.await_count == 1
        shared_ids = {r["id"] for r in app.instances if r.get("is_shared")}
        assert shared_ids == {"sh-a", "sh-b"}


@pytest.mark.asyncio
async def test_instance_list_quick_ssh_team_key_bastion_hop_and_bitwarden(tmp_path, monkeypatch) -> None:
    from servonaut.config.schema import ConnectionProfile
    from servonaut.screens import instance_list as il_mod
    from servonaut.services.ssh_credentials import VaultCredentialError
    from servonaut.services.ssh_ref_resolver import ResolvedSshRef

    instance = {
        "id": "i-app",
        "name": "app-1",
        "key_name": "ops-keypair",
        "public_ip": "198.51.100.50",
        "private_ip": "10.0.1.50",
        "username": "deploy",
        "port": 2222,
    }
    team_twin_row = {
        "id": "sh-app",
        "name": "app-1",
        "is_shared": True,
        "team_slug": "ops",
        "team_name": "Ops",
        "instance_id": "i-app",
        "hostname": "198.51.100.50",
        "credential_binding": {"source": "servonaut_vault"},
    }
    bastion_row = {"id": "i-jump", "name": "jump-1", "public_ip": "198.51.100.1"}
    profile = ConnectionProfile(name="via-jump", bastion_host="198.51.100.1", bastion_user="jump")

    app = _make_offline_app(tmp_path, instances=[instance, team_twin_row, bastion_row])
    base_conn = {
        "host": "10.0.1.50",
        "username": "rule-user",
        "key_path": "/keys/orig",
        "proxy_args": ["-J", "jump@198.51.100.1"],
        "port": 2222,
        "extra_options": ["-o", "ServerAliveInterval=30"],
        "profile": profile,
    }

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await pilot.pause()
        app.instances = [instance, team_twin_row, bastion_row]
        app._instances_pristine = [instance, team_twin_row, bastion_row]
        screen = app.screen
        assert isinstance(screen, InstanceListScreen)
        app.terminal_service = SimpleNamespace(launch_ssh_in_terminal=MagicMock(return_value=True), last_error=None)
        app.ssh_service = SimpleNamespace(build_ssh_command=MagicMock(return_value=["ssh", "target"]))

        # 1. Lost team key uses scrub_for_display (no NameError) cleanly.
        app.vault_command_service = SimpleNamespace(is_unlocked=True, take_lost_team_key=lambda _row: True, close=MagicMock())
        inst = dict(instance)
        with (
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(inst, None))),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(return_value=None)),
            patch("servonaut.services.ssh_credentials.bastion_hop_hint", return_value=None),
            patch.object(app, "notify") as notify_mock,
        ):
            await screen._launch_ssh(inst, inst, dict(base_conn))
        assert notify_mock.call_count >= 1
        assert any("team vault" in str(c.args[0]).lower() for c in notify_mock.call_args_list)

        # 2. Resolved None + locked vault triggers team_key_hint via scrub_for_display safely.
        app.vault_command_service = SimpleNamespace(is_unlocked=False, take_lost_team_key=lambda _row: False, close=MagicMock())
        resolver_none = SimpleNamespace(resolve=AsyncMock(return_value=None))
        inst = dict(instance)
        with (
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver", return_value=resolver_none),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(inst, None))),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(return_value=None)),
            patch("servonaut.services.ssh_credentials.bastion_hop_hint", return_value=None),
            patch.object(app, "notify") as notify_mock,
        ):
            await screen._launch_ssh(inst, inst, dict(base_conn))
        assert any("Servonaut Vault identity" in str(c.args[0]) for c in notify_mock.call_args_list)

        # 3. Local-key path runs bastion_lease (allow_bastion=True) & catches VaultCredentialError cleanly.
        app.terminal_service.launch_ssh_in_terminal.reset_mock()
        app.vault_command_service = SimpleNamespace(is_unlocked=True, take_lost_team_key=lambda _row: False, close=MagicMock())
        resolver_local = SimpleNamespace(resolve=AsyncMock(return_value=ResolvedSshRef(source="local", local_key_path="/keys/local")))
        inst = dict(instance)
        with (
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver", return_value=resolver_local),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(inst, ResolvedSshRef(source="local", local_key_path="/keys/local")))),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(side_effect=VaultCredentialError("untrusted jump key"))),
            patch.object(app, "notify") as notify_mock,
        ):
            await screen._launch_ssh(inst, inst, dict(base_conn))
        assert any("untrusted jump key" in str(c.args[0]) for c in notify_mock.call_args_list)
        app.terminal_service.launch_ssh_in_terminal.assert_not_called()

        # 4a. Local-key path with healthy bastion lease passes hop into connection proxy args.
        hop_sock = tmp_path / "hop.sock"
        hop_sock.touch()
        fake_hop = SimpleNamespace(
            source="vault",
            identity_agent=str(hop_sock),
            identity_file=str(tmp_path / "hop.pub"),
            certificate_path=None,
            known_hosts_path=str(tmp_path / "hop_kh"),
            login_user="jump",
            target_host="198.51.100.1",
            target_port=22,
            close=MagicMock(),
        )
        inst = dict(instance)
        with (
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver", return_value=resolver_local),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(inst, ResolvedSshRef(source="local", local_key_path="/keys/local")))),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(return_value=fake_hop)) as bastion_mock,
            patch.object(app.connection_service, "get_proxy_args", wraps=app.connection_service.get_proxy_args) as proxy_spy,
            patch.object(screen, "_maybe_show_memory_prompt"),
            patch.object(screen, "_maybe_pull_annotations"),
        ):
            app.ssh_service.build_ssh_command.reset_mock()
            await screen._launch_ssh(inst, inst, dict(base_conn))
        bastion_mock.assert_awaited_once()
        assert proxy_spy.call_args.kwargs["hop"] is fake_hop
        assert any("ProxyCommand=" in a for a in app.ssh_service.build_ssh_command.call_args.kwargs["proxy_args"])

        # 4b. When bastion_lease returns None, bastion_hop_hint notifies cleanly via scrub_for_display.
        inst = dict(instance)
        with (
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver", return_value=resolver_local),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(inst, ResolvedSshRef(source="local", local_key_path="/keys/local")))),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(return_value=None)),
            patch("servonaut.services.ssh_credentials.bastion_hop_hint", return_value="Unlock vault for jump host"),
            patch.object(screen, "_maybe_show_memory_prompt"),
            patch.object(screen, "_maybe_pull_annotations"),
            patch.object(app, "notify") as notify_mock,
        ):
            await screen._launch_ssh(inst, inst, dict(base_conn))
        assert any("Unlock vault for jump host" in str(c.args[0]) for c in notify_mock.call_args_list)

        # 5. Bitwarden path preserves proxy_args, extra_options, profile, and rule username while swapping key_path.
        bw_ref = ResolvedSshRef(source="personal", item_id="bw-item-1")
        inst = dict(instance)
        with (
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver", return_value=SimpleNamespace(resolve=AsyncMock(return_value=bw_ref))),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(inst, bw_ref))),
            patch("servonaut.screens._vault_bind.resolve_bw_ssh_key_path", AsyncMock(return_value="/tmp/bw_key")),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(return_value=None)),
            patch("servonaut.services.ssh_credentials.bastion_hop_hint", return_value=None),
            patch.object(screen, "_maybe_show_memory_prompt"),
            patch.object(screen, "_maybe_pull_annotations"),
        ):
            app.ssh_service.build_ssh_command.reset_mock()
            await screen._launch_ssh(inst, inst, dict(base_conn))
        bw_call = app.ssh_service.build_ssh_command.call_args
        assert bw_call.kwargs["key_path"] == "/tmp/bw_key"
        assert bw_call.kwargs["username"] == "rule-user"
        assert bw_call.kwargs["proxy_args"] == ["-J", "jump@198.51.100.1"]
        assert bw_call.kwargs["extra_options"] == ["-o", "ServerAliveInterval=30"]


@pytest.mark.asyncio
async def test_quick_ssh_team_twin_fallback_does_not_inherit_own_bastion_or_username(tmp_path) -> None:
    from servonaut.services.ssh_ref_resolver import ResolvedSshRef

    cfg = AppConfig(
        default_username="fallback-user",
        connection_profiles=[
            ConnectionProfile(name="bastion-prof", bastion_host="198.51.100.1", username="ops-jump")
        ],
        connection_rules=[
            ConnectionRule(
                name="own-rule",
                match_conditions={"id": "i-own-bastion"},
                profile_name="bastion-prof",
            )
        ],
    )
    own_row = {
        "id": "i-own-bastion",
        "name": "web-1",
        "provider": "aws",
        "public_ip": "198.51.100.50",
        "private_ip": "10.0.0.50",
        "state": "running",
    }
    team_twin = {
        "id": "i-team-only",
        "name": "web-1",
        "is_shared": True,
        "team_slug": "ops",
        "team_name": "Ops",
        "public_ip": "198.51.100.50",
        "port": 2222,
    }
    team_twin_no_user = dict(team_twin)

    app = _make_offline_app(tmp_path, instances=[own_row])
    app.config_manager.save(cfg)
    app.config_manager.load()
    app.team_service = SimpleNamespace(
        list_teams=AsyncMock(return_value=[{"slug": "ops", "name": "Ops"}]),
        list_shared_servers=AsyncMock(return_value=[]),
    )
    app.vault_command_service = SimpleNamespace(
        is_unlocked=True,
        take_lost_team_key=lambda _row: False,
        close=MagicMock(),
    )

    async with app.run_test(size=(160, 50)):
        screen = app.screen
        assert isinstance(screen, InstanceListScreen)
        app.terminal_service = SimpleNamespace(launch_ssh_in_terminal=MagicMock(return_value=True))
        app.ssh_service = SimpleNamespace(build_ssh_command=MagicMock(return_value=["ssh", "target"]))
        app._team_instances_cache = [team_twin_no_user]
        own_profile = app.connection_service.resolve_profile(own_row)
        assert own_profile is not None
        assert app.connection_service.resolve_profile(team_twin_no_user) is None

        base_conn = {
            "host": "10.0.0.50",
            "username": "ops-jump",
            "key_path": None,
            "proxy_args": ["-J", "jump@198.51.100.1"],
            "port": 22,
            "extra_options": ["-o", "ServerAliveInterval=30"],
            "profile": own_profile,
        }
        ref = ResolvedSshRef(source="local", local_key_path="/keys/team-key")
        with (
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver", return_value=SimpleNamespace(resolve=AsyncMock(return_value=ref))),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(team_twin_no_user, ref))),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(return_value=None)),
            patch("servonaut.services.ssh_credentials.bastion_hop_hint", return_value=None),
            patch.object(screen, "_maybe_show_memory_prompt"),
            patch.object(screen, "_maybe_pull_annotations"),
        ):
            await screen._launch_ssh(own_row, own_row, dict(base_conn))
        call_no_user = app.ssh_service.build_ssh_command.call_args.kwargs
        assert call_no_user["proxy_args"] == []
        assert call_no_user["username"] == "fallback-user"
        assert call_no_user["port"] == 2222

        team_twin_with_user = {**team_twin, "username": "team-deploy"}
        app._team_instances_cache = [team_twin_with_user]
        with (
            patch("servonaut.services.ssh_ref_resolver.SshRefResolver", return_value=SimpleNamespace(resolve=AsyncMock(return_value=ref))),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(team_twin_with_user, ref))),
            patch("servonaut.services.ssh_credentials.bastion_lease", AsyncMock(return_value=None)),
            patch("servonaut.services.ssh_credentials.bastion_hop_hint", return_value=None),
            patch.object(screen, "_maybe_show_memory_prompt"),
            patch.object(screen, "_maybe_pull_annotations"),
        ):
            app.ssh_service.build_ssh_command.reset_mock()
            await screen._launch_ssh(own_row, own_row, dict(base_conn))
        call_with_user = app.ssh_service.build_ssh_command.call_args.kwargs
        assert call_with_user["proxy_args"] == []
        assert call_with_user["username"] == "team-deploy"
        assert call_with_user["port"] == 2222


@pytest.mark.asyncio
async def test_windows_platform_skips_ssh_key_permission_checks(tmp_path, monkeypatch) -> None:
    from servonaut.screens import custom_servers as cs_mod
    from servonaut.screens import key_management as km_mod

    key_file = tmp_path / "id_ed25519"
    key_file.write_text("PRIVATE KEY\n", encoding="utf-8")
    perm_mock = MagicMock(return_value=False)

    app = _make_offline_app(tmp_path)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, InstanceListScreen))
        app.ssh_service = SimpleNamespace(
            list_available_keys=lambda: [str(key_file)],
            check_key_permissions=perm_mock,
            check_ssh_agent=lambda: False,
            set_key_path=lambda *_a, **_kw: None,
            get_key_path=lambda *_a, **_kw: None,
        )
        # Swap os binding only on the two screen modules so stdlib Path stays PosixPath on Linux.
        monkeypatch.setattr(km_mod, "os", SimpleNamespace(name="nt"))
        monkeypatch.setattr(cs_mod, "os", SimpleNamespace(name="nt"))
        km = KeyManagementScreen()
        await app.switch_screen(km)
        avail = km.query_one("#available_keys_table", DataTable)
        await wait_until(lambda: avail.row_count == 1)
        assert "insecure" not in str(avail.get_row_at(0)[0]).lower()

        cs = CustomServersScreen(open_add_form=True)
        await app.switch_screen(cs)
        select = cs.query_one("#select_custom_ssh_key", Select)
        await wait_until(lambda: len(select._options) > 1)
        assert not any("insecure" in str(opt[0]).lower() for opt in select._options)
        assert perm_mock.call_count == 0

        # Under posix with a real existing key path, both screens run check_key_permissions and flag it.
        monkeypatch.setattr(km_mod, "os", SimpleNamespace(name="posix"))
        monkeypatch.setattr(cs_mod, "os", SimpleNamespace(name="posix"))
        km_posix = KeyManagementScreen()
        await app.switch_screen(km_posix)
        avail_posix = km_posix.query_one("#available_keys_table", DataTable)
        await wait_until(lambda: avail_posix.row_count == 1 and "insecure permissions" in str(avail_posix.get_row_at(0)[0]))

        cs_posix = CustomServersScreen(open_add_form=True)
        await app.switch_screen(cs_posix)
        select_posix = cs_posix.query_one("#select_custom_ssh_key", Select)
        await wait_until(lambda: any("insecure permissions" in str(opt[0]) for opt in select_posix._options))
        assert perm_mock.call_count == 3  # 1x KeyManagement + 2x CustomServers (_show_form refreshes select)


@pytest.mark.asyncio
async def test_add_server_modal_connect_provider_picks_first_unconfigured_panel(tmp_path) -> None:
    aws_only = _make_offline_app(tmp_path, aws_service=object())

    async with aws_only.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await pilot.pause()
        screen = aws_only.screen
        assert isinstance(screen, InstanceListScreen)
        with (
            patch("servonaut.widgets.sidebar.provider_ready", side_effect=lambda _app, p: p == "aws"),
            patch.object(aws_only, "open_settings_screen") as open_settings,
        ):
            screen.action_add_server()
            await pilot.pause()
            assert isinstance(aws_only.screen, AddServerModal)
            await pilot.click("#add_srv_connect_provider")
            await pilot.pause()
        open_settings.assert_called_once_with("hetzner")

        with (
            patch("servonaut.widgets.sidebar.provider_ready", side_effect=lambda _app, p: p in {"aws", "hetzner"}),
            patch.object(aws_only, "open_settings_screen") as open_settings,
        ):
            screen.action_add_server()
            await pilot.pause()
            assert isinstance(aws_only.screen, AddServerModal)
            await pilot.click("#add_srv_connect_provider")
            await pilot.pause()
        open_settings.assert_called_once_with("ovh")


@pytest.mark.asyncio
async def test_artifact_selftest_run_tui_passes_with_fleet_section_open(tmp_path) -> None:
    from dataclasses import replace
    from servonaut._artifact_selftest import _create_fixtures, _run_tui
    from servonaut.runtime import detect_runtime

    data_root = tmp_path / ".servonaut"
    config_path, _, _ = _create_fixtures(data_root)
    runtime = replace(detect_runtime(), data_root=data_root)
    result = await _run_tui(runtime, config_path)
    assert result == {"main": True, "sidebar": True, "adjacent": True, "exited": True}


@pytest.mark.asyncio
async def test_fleet_memory_tab_activation_drift_gate_resume_and_reload(tmp_path) -> None:
    from textual.widgets import TabbedContent
    from textual.widgets._tabbed_content import ContentTabs
    from servonaut.screens.fleet_memory import FleetMemoryScreen
    from servonaut.widgets.memory_panes import MemoryDriftPane

    async def _slow_drift() -> list:
        await asyncio.sleep(0)
        return []

    drift_svc = SimpleNamespace(list_drift=AsyncMock(side_effect=_slow_drift))
    app = _make_offline_app(
        tmp_path,
        instances=[{"id": "i-1", "name": "web-1", "provider": "aws", "public_ip": "198.51.100.1"}],
        auth_service=SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda f: f in {"memory_sync", "memory_drift", "memory_compliance_export"},
        ),
        memory_sync_service=SimpleNamespace(
            is_configured=True,
            is_enrolled_locally=lambda: True,
            get_key_material=lambda: b"key",
        ),
        drift_service=drift_svc,
    )

    async with app.run_test(size=(160, 50)) as pilot:
        # Opening directly on the Drift tab loads list_drift() once even with overlapping mount/TabActivated events.
        drift_first = FleetMemoryScreen(initial_tab="drift")
        await app.switch_screen(drift_first)
        first_drift_pane = drift_first.query_one("#memory_drift_pane", MemoryDriftPane)
        await wait_until(lambda: first_drift_pane._loaded_once is True)
        assert drift_svc.list_drift.await_count == 1

        screen = FleetMemoryScreen()
        await app.switch_screen(screen)
        fleet_table = screen.query_one("#fleet-memory-table", DataTable)
        tabs = screen.query_one("#memory_tabs", TabbedContent)
        await wait_until(lambda: fleet_table.row_count == 1 and screen.focused is fleet_table)

        # Marking rows survives switching between Fleet and Export tabs.
        fleet_table.move_cursor(row=0)
        screen.action_toggle_mark()
        marked_before = set(screen._marked)
        assert marked_before
        screen.activate_tab("export")
        await wait_until(lambda: screen._active_tab_key == "export" and tabs.active == "mem_tab_export")
        screen.activate_tab("fleet")
        await wait_until(lambda: screen._active_tab_key == "fleet" and tabs.active == "mem_tab_fleet")
        assert set(screen._marked) == marked_before

        # Theme restyle (_render_table) does NOT mark Drift loaded before activation.
        drift_pane = screen.query_one("#memory_drift_pane", MemoryDriftPane)
        drift_pane._render_table()
        assert drift_pane._loaded_once is False

        # Switching to Drift loads list_drift() once on this screen (count 1 -> 2).
        drift_table = screen.query_one("#drift-table", DataTable)
        screen.activate_tab("drift")
        await wait_until(
            lambda: drift_pane._loaded_once is True
            and screen._active_tab_key == "drift"
            and tabs.active == "mem_tab_drift"
            and screen.focused is drift_table
        )
        assert drift_svc.list_drift.await_count == 2

        # Navigation focus blocks drift_ack, drift_unack, refresh_view.
        sidebar = screen.query_one("Sidebar")
        sidebar.enter_navigation_mode()
        await wait_until(lambda: screen.navigation_focused is True)
        assert screen.check_action("drift_ack", ()) is None
        assert screen.check_action("drift_unack", ()) is None
        assert screen.check_action("refresh_view", ()) is None
        with patch.object(drift_pane, "action_ack_selected") as ack_mock:
            await pilot.press("a")
            await pilot.pause()
        ack_mock.assert_not_called()
        sidebar.exit_navigation_mode()
        await wait_until(
            lambda: screen.navigation_focused is False and screen.focused is drift_table
        )

        # Arrowing along ContentTabs keeps focus on the tab strip rather than jumping into content.
        strip = tabs.get_child_by_type(ContentTabs)
        strip.focus()
        await wait_until(lambda: screen.focused is strip)
        await pilot.press("left")
        await wait_until(lambda: screen._active_tab_key == "fleet" and tabs.active == "mem_tab_fleet")
        focused = screen.focused
        assert focused is strip or (focused is not None and strip in focused.ancestors)

        # Clicking the Drift tab with the mouse focuses #drift-table (does not get stuck on strip).
        await pilot.click("#--content-tab-mem_tab_drift")
        await wait_until(lambda: screen.focused is screen.query_one("#drift-table"))

        # on_screen_resume refreshes tab gates.
        with patch.object(screen, "refresh_tab_gates") as gates_mock:
            screen.on_screen_resume()
        gates_mock.assert_called_once()

        # Returning from Export tab to Fleet tab via nav_memory re-populates fleet rows.
        screen.activate_tab("export")
        await wait_until(lambda: screen._active_tab_key == "export" and tabs.active == "mem_tab_export")
        app.instances.append({"id": "i-2", "name": "edge-1", "provider": "aws", "public_ip": "198.51.100.2"})
        with patch.object(screen, "_launch_populate", wraps=screen._launch_populate) as pop_mock:
            app.on_sidebar_navigation_requested(Sidebar.NavigationRequested("nav_memory"))
            await wait_until(lambda: fleet_table.row_count == 2)
        assert pop_mock.call_count >= 1
        names = [str(fleet_table.get_row_at(r)[0]) for r in range(fleet_table.row_count)]
        assert "edge-1" in names


@pytest.mark.asyncio
async def test_memory_sync_setup_preserves_busy_state_across_modal_resume(tmp_path) -> None:
    from textual.screen import ModalScreen
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

    modal_shown = asyncio.Event()
    finish_bootstrap = asyncio.Event()

    class _StubPromptModal(ModalScreen[None]):
        def compose(self) -> ComposeResult:
            yield Button("Continue", id="btn-continue")

        def on_mount(self) -> None:
            modal_shown.set()

        def on_button_pressed(self, event: Button.Pressed) -> None:
            if event.button.id == "btn-continue":
                self.dismiss(None)

    sync = SimpleNamespace(
        is_configured=False,
        is_enrolled_locally=lambda: False,
        get_key_material=lambda: None,
        status=None,
    )
    app = _make_offline_app(
        tmp_path,
        auth_service=SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda f: f == "memory_sync",
        ),
        memory_sync_service=sync,
    )

    async def _bootstrap() -> None:
        await app.push_screen_wait(_StubPromptModal())
        await finish_bootstrap.wait()
        sync.is_configured = True

    async with app.run_test(size=(160, 50)) as pilot:
        app.bootstrap_memory_cloud = _bootstrap  # type: ignore[method-assign]
        screen = MemorySyncSetupScreen()
        await app.switch_screen(screen)
        await wait_until(
            lambda: bool(
                (btns := screen.query("#msync_btn_setup"))
                and btns[0].region.height > 0
            )
        )

        await pilot.click("#msync_btn_setup")
        await wait_until(
            lambda: modal_shown.is_set()
            and isinstance(app.screen, _StubPromptModal)
            and bool(
                (cbtns := app.screen.query("#btn-continue"))
                and cbtns[0].region.height > 0
            )
        )

        with patch.object(screen, "refresh_state", wraps=screen.refresh_state) as refresh_spy:
            await pilot.click("#btn-continue")
            await wait_until(lambda: app.screen is screen and refresh_spy.call_count >= 1)
        await pilot.pause()

        # Enrolment is still awaiting finish_bootstrap after on_screen_resume fired.
        status_text = str(screen.query_one("#msync_status", Static).render())
        assert "Setting up Memory Sync" in status_text
        assert screen.query_one("#msync_btn_setup", Button).disabled is True

        finish_bootstrap.set()
        await wait_until(lambda: bool(screen.query("#msync_btn_sync_now")))
        assert "Active" in str(screen.query_one("#msync_status", Static).render())


def _sync_now_enabled(screen) -> bool:
    """Whether the setup screen shows an enabled Sync now button.

    Each re-render replaces the status card, so for a moment the old button
    may be gone before the new one has mounted: look, never ``query_one``.
    """
    return any(
        not button.disabled
        for button in screen.query("#msync_btn_sync_now").results(Button)
    )


@pytest.mark.asyncio
async def test_memory_sync_setup_manual_sync_finishing_under_pushed_screen_recovers_on_resume(
    tmp_path,
) -> None:
    from servonaut.screens.memory import MemoryScreen
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

    drain_started = asyncio.Event()
    release_drain = asyncio.Event()
    drain_calls = 0
    sync_status = SimpleNamespace(
        state="idle",
        last_sync_at=None,
        last_error=None,
        pending_envelopes=1,
        quota=SimpleNamespace(envelopes_used=1, envelopes_soft_cap=100),
        halted_reason=None,
    )

    async def _drain_now() -> SimpleNamespace:
        nonlocal drain_calls
        drain_calls += 1
        if drain_calls == 1:
            drain_started.set()
            await release_drain.wait()
            sync_status.pending_envelopes = 0
            sync_status.last_sync_at = "2026-11-29T00:00:00+00:00"
            return SimpleNamespace(accepted=["env-1"], rejected=[])
        return SimpleNamespace(accepted=[], rejected=[])

    sync = SimpleNamespace(
        is_configured=True,
        key_source="vault",
        status=sync_status,
        is_enrolled_locally=lambda: True,
        get_key_material=lambda: None,
        backfill_from_local_store=lambda: 1,
        drain_now=_drain_now,
    )
    inst = {"id": "i-1", "name": "web-1", "provider": "aws", "public_ip": "198.51.100.1"}
    app = _make_offline_app(
        tmp_path,
        instances=[inst],
        auth_service=SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda f: f == "memory_sync",
        ),
        memory_sync_service=sync,
    )

    with patch("servonaut.services.memory.passphrase_store.keyring_available", return_value=False):
        async with app.run_test(size=(160, 50)) as pilot:
            app.memory_service = SimpleNamespace(
                list_all=lambda: [],
                get_all_modules=lambda *_a, **_kw: {},
                is_opted_out=lambda *_a, **_kw: False,
            )
            screen = MemorySyncSetupScreen()
            await app.switch_screen(screen)
            await wait_until(
                lambda: bool(
                    (btns := screen.query("#msync_btn_sync_now"))
                    and btns[0].region.height > 0
                )
            )

            await pilot.click("#msync_btn_sync_now")
            await wait_until(
                lambda: drain_started.is_set()
                and screen.query_one("#msync_btn_sync_now", Button).disabled is True
            )

            # Push MemoryScreen over MemorySyncSetupScreen before the manual sync finishes.
            await app.push_screen(MemoryScreen(inst))
            await wait_until(lambda: isinstance(app.screen, MemoryScreen))

            # Complete the manual sync while MemoryScreen is on top of the stack.
            release_drain.set()
            await wait_until(
                lambda: not getattr(app, "_memory_manual_sync_in_progress", False)
            )
            await pilot.pause()

            with patch.object(screen, "refresh_state", wraps=screen.refresh_state) as refresh_spy:
                await pilot.press("escape")
                await wait_until(lambda: app.screen is screen and refresh_spy.call_count >= 1)

            await wait_until(
                lambda: "Active" in str(screen.query_one("#msync_status", Static).render())
                and _sync_now_enabled(screen)
            )

            # Opening a fresh MemorySyncSetupScreen during an in-progress sync still renders progress.
            app._memory_manual_sync_in_progress = True
            app._memory_manual_sync_message = "Uploading 1 envelope(s)…"
            fresh = MemorySyncSetupScreen()
            await app.switch_screen(fresh)
            await wait_until(lambda: app.screen is fresh and bool(fresh.query("#msync_btn_sync_now")))
            assert fresh.query_one("#msync_btn_sync_now", Button).disabled is True
            app._memory_manual_sync_in_progress = False
            app._memory_manual_sync_message = ""
            fresh.refresh_memory_sync_progress(None)
            await wait_until(
                lambda: _sync_now_enabled(fresh)
                and "Active" in str(fresh.query_one("#msync_status", Static).render())
            )


@pytest.mark.asyncio
async def test_memory_sync_setup_is_busy_ignores_resolve_and_other_node_workers(tmp_path) -> None:
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
    from servonaut.services.memory.key_custody import ResolutionKind

    resolve_started = asyncio.Event()
    release_resolve = asyncio.Event()

    async def _resolve(*, quiet: bool = False) -> SimpleNamespace:
        resolve_started.set()
        await release_resolve.wait()
        return SimpleNamespace(kind=ResolutionKind.VAULT_KEY)

    sync = SimpleNamespace(
        is_configured=False,
        key_source=None,
        is_enrolled_locally=lambda: False,
        get_key_material=lambda: None,
        status=None,
    )
    custody = SimpleNamespace(
        marker_says_vault=lambda _uid: False,
        resolve=_resolve,
    )
    app = _make_offline_app(
        tmp_path,
        auth_service=SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda f: f == "memory_sync",
        ),
        vault_command_service=SimpleNamespace(is_unlocked=True, close=lambda: None),
        memory_sync_service=sync,
    )

    with patch("servonaut.services.memory.passphrase_store.keyring_available", return_value=False):
        async with app.run_test(size=(160, 50)) as pilot:
            app.memory_key_custody = custody
            screen = MemorySyncSetupScreen()
            await app.switch_screen(screen)

            await wait_until(lambda: resolve_started.is_set() and bool(screen.query("#msync_loading")))
            assert screen._is_busy() is False

            # A worker with matching group on another node (e.g. a sibling widget) does not mark screen busy.
            gate = asyncio.Event()
            screen.query_one("#msync_body").run_worker(
                gate.wait(), group="memory_sync", name="other_node_worker", exclusive=False
            )
            await pilot.pause()
            assert screen._is_busy() is False
            gate.set()

            # Mount-time unlock finishes before msync_resolve returns: refresh_state must apply cleanly.
            sync.is_configured = True
            sync.key_source = "vault"
            screen.refresh_state()
            await wait_until(lambda: bool(screen.query("#msync_key_value")))
            assert screen.query_one("#msync_key_value", Static).render().plain == "kept in your vault"

            # Releasing stale resolve must not overwrite Active with STATE_VAULT_RETRY.
            release_resolve.set()
            await pilot.pause()
            assert bool(screen.query("#msync_key_value"))
            assert not screen.query("#msync_btn_unlock_vault")


@pytest.mark.asyncio
async def test_memory_drift_pane_forced_refresh_keeps_inflight_guard(tmp_path) -> None:
    from servonaut.screens.fleet_memory import FleetMemoryScreen
    from servonaut.widgets.memory_panes import MemoryDriftPane

    first_started = asyncio.Event()
    second_started = asyncio.Event()
    release_second = asyncio.Event()
    calls = 0

    async def _list_drift() -> list:
        nonlocal calls
        calls += 1
        if calls == 1:
            first_started.set()
            await asyncio.Event().wait()
            return []
        second_started.set()
        await release_second.wait()
        return []

    drift_svc = SimpleNamespace(list_drift=AsyncMock(side_effect=_list_drift))
    app = _make_offline_app(
        tmp_path,
        auth_service=SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda f: f in {"memory_sync", "memory_drift"},
        ),
        memory_sync_service=SimpleNamespace(
            is_configured=True,
            is_enrolled_locally=lambda: True,
            get_key_material=lambda: b"key",
        ),
        drift_service=drift_svc,
    )

    async with app.run_test(size=(160, 50)) as pilot:
        screen = FleetMemoryScreen()
        await app.switch_screen(screen)
        drift_pane = screen.query_one("#memory_drift_pane", MemoryDriftPane)
        drift_pane.activate()
        await wait_until(first_started.is_set)

        # Forced refresh replaces the first exclusive worker; its cancellation finally must not clear the guard.
        drift_pane.activate(force_refresh=True)
        await wait_until(second_started.is_set)
        await pilot.pause()
        assert drift_pane._is_loading_drift() is True

        # Subsequent non-forced activate while replacement is running skips launching a third load.
        drift_pane.activate()
        await pilot.pause()
        assert calls == 2

        release_second.set()
        await wait_until(lambda: drift_pane._loaded_once is True and not drift_pane._is_loading_drift())


@pytest.mark.asyncio
async def test_memory_sync_setup_unlock_reloads_fleet_rows_on_navigation(tmp_path) -> None:
    from servonaut.screens.fleet_memory import FleetMemoryScreen
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

    sync = SimpleNamespace(
        is_configured=False,
        is_enrolled_locally=lambda: False,
        get_key_material=lambda: None,
        status=None,
    )

    async def _merged_fleet(hidden_ids=None) -> list[dict]:
        rows = [
            {
                "id": "i-1",
                "name": "web-1",
                "provider": "aws",
                "source": "local",
                "modules": 1,
                "drift_7d": 0,
            }
        ]
        if sync.is_configured:
            rows.append(
                {
                    "id": "i-remote",
                    "name": "remote-1",
                    "provider": "aws",
                    "source": "cloud",
                    "modules": 2,
                    "drift_7d": 0,
                }
            )
        return rows

    app = _make_offline_app(
        tmp_path,
        instances=[{"id": "i-1", "name": "web-1", "provider": "aws", "public_ip": "198.51.100.1"}],
        auth_service=SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda f: f in {"memory_sync", "memory_drift"},
        ),
        memory_sync_service=sync,
    )

    async def _bootstrap() -> None:
        sync.is_configured = True

    async with app.run_test(size=(160, 50)) as pilot:
        app.fleet_service = SimpleNamespace(get_merged_fleet=AsyncMock(side_effect=_merged_fleet))
        app.bootstrap_memory_cloud = _bootstrap  # type: ignore[method-assign]
        screen = MemorySyncSetupScreen()
        await app.switch_screen(screen)
        await wait_until(
            lambda: bool(
                (btns := screen.query("#msync_btn_setup"))
                and btns[0].region.height > 0
            )
        )
        await pilot.click("#msync_btn_setup")
        await wait_until(lambda: bool(screen.query("#msync_btn_sync_now")))

        app.on_sidebar_navigation_requested(Sidebar.NavigationRequested("nav_memory"))
        await wait_until(
            lambda: isinstance(app.screen, FleetMemoryScreen)
            and bool(app.screen.query("#fleet-memory-table"))
        )
        fleet_table = app.screen.query_one("#fleet-memory-table", DataTable)
        await wait_until(lambda: fleet_table.row_count == 2)
        names = [str(fleet_table.get_row_at(r)[0]) for r in range(fleet_table.row_count)]
        assert "remote-1" in names


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["switch_screen", "app_shutdown", "app_exit"])
@pytest.mark.parametrize("fail_fetch", [False, True])
async def test_fleet_memory_populate_worker_survives_screen_switch_and_app_shutdown(
    tmp_path, caplog, mode: str, fail_fetch: bool
) -> None:
    import logging
    from textual import events
    from servonaut.screens.fleet_memory import FleetMemoryScreen

    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    started = asyncio.Event()
    gate = asyncio.Event()

    async def _get_merged_fleet(**_kwargs) -> list[dict]:
        started.set()
        # Long enough for a slow machine: an early end is not what is tested here.
        await asyncio.wait_for(gate.wait(), timeout=50.0)
        if fail_fetch:
            raise RuntimeError("boom")
        return [
            {
                "id": "i-1",
                "name": "web-1",
                "provider": "aws",
                "source": "local",
                "modules": 1,
                "drift_7d": 0,
            }
        ]

    class _PopulateTeardownHost(App):
        CSS_PATH = CSS_FILES
        demo_mode = False
        redaction_service = None
        instances = [{"id": "i-1", "name": "web-1", "provider": "aws"}]
        memory_service = None
        shared_memory_reader = None
        fleet_scan_service = None
        auth_service = None

        def __init__(self) -> None:
            super().__init__()
            self.config_manager = cm
            self.fleet_service = SimpleNamespace(get_merged_fleet=_get_merged_fleet)

        def on_mount(self) -> None:
            self.push_screen(FleetMemoryScreen())

    def _release_on_table_unmount(msg) -> None:
        if (
            isinstance(msg, events.Unmount)
            and getattr(msg._sender, "id", None) == "fleet-memory-table"
        ):
            gate.set()

    app = _PopulateTeardownHost()
    with caplog.at_level(logging.ERROR):
        try:
            async with app.run_test(
                size=(120, 40),
                message_hook=_release_on_table_unmount,
            ) as pilot:
                await asyncio.wait_for(started.wait(), timeout=5.0)
                assert any(
                    w.name == "fleet_memory_populate" and w.is_running
                    for w in app.workers
                )
                if mode == "switch_screen":
                    await app.switch_screen(Screen())
                    await pilot.pause()
                elif mode == "app_exit":
                    app.exit()
                    gate.set()
                    await pilot.pause()
                # mode == "app_shutdown": exit run_test while worker still waits;
                # _shutdown() prunes #fleet-memory-table and triggers gate.set().
        finally:
            gate.set()

    assert app.return_code in (None, 0)
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


@pytest.mark.asyncio
async def test_the_opening_note_does_not_stay_behind_the_vault_key_dialog(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.keyword_store import KeywordStore
    from servonaut.services.ssh_service import SSHService
    from servonaut.widgets.status_bar import StatusBar

    instance = {
        "id": "i-1", "name": "web-1", "type": "t3.micro", "state": "running",
        "public_ip": "1.1.1.1", "private_ip": "10.0.0.1", "region": "eu-west-1",
        "key_name": "", "provider": "aws",
    }

    class _Vault:
        close = MagicMock()

        async def vault_choices(self, *, team=None):
            return []

        async def list_vaults(self):
            return []

        async def creatable_vaults(self, vaults):
            return []

        async def ssh_key_choices(self, *, vault_id: str):
            return []

        def records_new_host_keys(self) -> bool:
            return False

    app = ServonautApp()
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())

    def _init_services() -> None:
        app.config_manager = cm
        app.custom_server_service = CustomServerService(cm)
        app.connection_service = ConnectionService(cm)
        app.ssh_service = SSHService(cm)
        app.keyword_store = KeywordStore(str(tmp_path / "kw.json"))
        app.cache_service = SimpleNamespace(
            get_instances=lambda: [instance], is_fresh=lambda: True, get_age=lambda: None,
        )
        app.aws_service = None
        app.ovh_service = None
        app.hetzner_service = None
        app.auth_service = None
        app.team_service = None
        app.vault_command_service = _Vault()
        app.vault_available = True
        app.config_sync_service = None
        app.memory_sync_service = None
        app.bw_ssh_config_service = None
        app.relay_manager = None
        app._apt_monitor = None

    app._init_services = _init_services  # type: ignore[method-assign]
    app._cached_fleet = lambda: [instance]  # type: ignore[method-assign]

    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, InstanceListScreen))
        screen = app.screen
        table = screen.query_one("InstanceTable")
        await wait_until(lambda: table.row_count == 1)
        table.move_cursor(row=0)
        await pilot.pause()
        screen.action_use_vault_key()
        await wait_until(lambda: isinstance(app.screen, VaultBindingModal))
        bar = screen.query_one(StatusBar)
        modal = app.screen
        await wait_until(lambda: "Opening vault key binding" not in bar._note)
        # Let the dialog finish mounting before the app shuts down.
        await wait_until(lambda: modal.is_mounted and len(modal.query("SelectOverlay")) == 2)


def _custom_servers_host(tmp_path):
    cm = ConfigManager(config_path=str(tmp_path / "config.json"))
    cm.save(AppConfig())
    stored = [CustomServer(name=f"host-{i}", host=f"10.0.1.{i}", username="ubuntu", ssh_key="", port=22)
              for i in range(1, 4)]
    rows = [
        {"id": f"custom-{s.name}", "name": s.name, "public_ip": s.host, "private_ip": s.host,
         "is_custom": True, "state": "running", "type": "custom", "region": "custom", "key_name": ""}
        for s in stored
    ]

    class _CustomHost(App):
        CSS_PATH = CSS_FILES
        demo_mode = False
        redaction_service = None
        vault_available = False
        vault_command_service = None
        auth_service = None

        def __init__(self) -> None:
            super().__init__()
            self.instances = rows
            self.pushed: list = []
            self.config_manager = cm
            self.ssh_service = SimpleNamespace(
                list_available_keys=lambda: [], check_key_permissions=lambda _p: True,
            )
            self.custom_server_service = SimpleNamespace(
                list_servers=lambda: list(stored),
                get_server=lambda name: next((s for s in stored if s.name == name), None),
                add_server=lambda srv: stored.append(srv),
                update_server=lambda name, srv: True,
                list_as_instances=lambda: list(rows),
            )

        def on_mount(self) -> None:
            self.push_screen(CustomServersScreen())

    return _CustomHost()


@pytest.mark.asyncio
async def test_custom_servers_enter_on_a_row_opens_that_server_not_the_form(tmp_path) -> None:
    app = _custom_servers_host(tmp_path)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, CustomServersScreen))
        screen = app.screen
        table = screen.query_one("#custom_servers_table", DataTable)
        await wait_until(lambda: table.row_count == 3)
        # Record the opened screen instead of mounting the real server page.
        app.push_screen = lambda target, *args, **kwargs: app.pushed.append(target)  # type: ignore[method-assign]
        table.focus()
        await wait_until(lambda: app.focused is table)
        table.move_cursor(row=0)
        await pilot.pause()
        await pilot.press("enter")
        await wait_until(lambda: bool(app.pushed) or screen.query_one("#add_form").display)
        assert not screen.query_one("#add_form").display
        assert len(app.pushed) == 1 and isinstance(app.pushed[0], ServerActionsScreen)
        assert app.pushed[0]._instance["name"] == "host-1"


@pytest.mark.asyncio
async def test_custom_servers_e_still_opens_the_edit_form(tmp_path) -> None:
    app = _custom_servers_host(tmp_path)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, CustomServersScreen))
        screen = app.screen
        table = screen.query_one("#custom_servers_table", DataTable)
        await wait_until(lambda: table.row_count == 3)
        table.focus()
        await wait_until(lambda: app.focused is table)
        await pilot.press("e")
        await wait_until(lambda: screen.query_one("#add_form").display)
