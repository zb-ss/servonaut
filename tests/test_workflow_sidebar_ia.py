"""Targeted regression tests for the workflow-first sidebar IA and cross-screen bridges."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.app import App, ComposeResult
from textual.screen import Screen
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.config.schema import CustomServer
from servonaut.screens._fleet_filter import FleetFilter, facets
from servonaut.screens.custom_servers import CustomServersScreen
from servonaut.screens.instance_list import InstanceListScreen
from servonaut.screens.server_actions import VaultBindingModal
from servonaut.screens.team_management import TeamManagementScreen
from servonaut.styles import CSS_FILES
from servonaut.widgets.fleet_values import instance_values
from servonaut.widgets.sidebar import Sidebar
from tests._async_bounds import wait_until

pytestmark = pytest.mark.usefixtures("navigation_open")


class _SidebarBottomHost(App):
    vault_available = False
    vault_update_required = False

    def __init__(self, *, team_workspaces: bool = True, ssh_ca: bool = False) -> None:
        super().__init__()
        self.auth_service = SimpleNamespace(
            is_authenticated=True,
            has_feature=lambda f: (
                f == "personal_vault"
                or (f == "team_workspaces" and team_workspaces)
                or (f == "ssh_ca" and ssh_ca)
            ),
        )

    def on_mount(self) -> None:
        class _S(Screen):
            def compose(self) -> ComposeResult:
                yield Sidebar()

        self.push_screen(_S())


@pytest.mark.asyncio
async def test_sidebar_pins_settings_in_bottom_and_gates_ca_on_feature() -> None:
    app = _SidebarBottomHost(team_workspaces=True, ssh_ca=False)
    app.vault_available = True
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: bool(app.screen.query("#nav_settings")))
        sidebar = app.screen.query_one(Sidebar)
        bottom = sidebar.query_one("#sidebar-bottom")
        nav_settings = sidebar.query_one("#nav_settings", Button)
        assert bottom in nav_settings.ancestors
        assert nav_settings.display is True
        assert sidebar.query_one("#nav_vault", Button).display is True
        assert sidebar.query_one("#nav_ca", Button).display is False
        assert sidebar.query_one("#section_team").display is True


def test_app_on_user_logout_resets_vault_available_and_refreshes_sidebar() -> None:
    from servonaut.app import ServonautApp

    app = ServonautApp()
    app.vault_available = True
    app.vault_update_required = True
    sidebar = MagicMock(spec=Sidebar)
    screen = MagicMock()
    screen.query.return_value = [sidebar]
    with (
        patch.object(type(app), "screen", new=property(lambda self: screen)),
        patch.object(type(app), "screen_stack", new=property(lambda self: [screen])),
        patch.object(app, "notify"),
    ):
        app.on_user_logout()
    assert app.vault_available is False
    assert app.vault_update_required is False
    sidebar.refresh_auth_gates.assert_called_once_with()


def test_fleet_filter_includes_folded_shared_rows_under_team_chip() -> None:
    own_shared = {"id": "i-1", "provider": "aws", "state": "running"}
    cloud_only = {"id": "i-2", "is_hetzner": True, "provider": "hetzner", "state": "running"}
    team_only = {"id": "s-3", "is_shared": True, "provider": "Team", "state": "unknown"}
    shared_ids = frozenset({id(own_shared)})
    rows = [own_shared, cloud_only, team_only]

    filt = FleetFilter().with_provider("shared")
    assert filt.matches(own_shared, shared_ids=shared_ids) is True
    assert filt.matches(cloud_only, shared_ids=shared_ids) is False
    assert filt.matches(team_only, shared_ids=shared_ids) is True

    counts = facets(rows, FleetFilter(), shared_ids=shared_ids)
    assert counts.providers["aws"] == 1
    assert counts.providers["hetzner"] == 1
    assert counts.providers["shared"] == 2


def test_fleet_values_shows_team_name_only_on_shared_rows() -> None:
    own_vals = instance_values({"id": "i-1", "name": "web-1", "team_name": "Ops"})
    assert "team_name" not in own_vals
    shared_vals = instance_values({"id": "s-1", "name": "web-1", "is_shared": True, "team_name": "Ops"})
    assert shared_vals["team_name"] == "Ops"


@pytest.mark.asyncio
async def test_fleet_memory_tabs_gate_drift_and_export_and_preserve_marks(tmp_path) -> None:
    from textual.widgets import TabbedContent

    from servonaut.app import ServonautApp
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import AppConfig
    from servonaut.screens.fleet_memory import FleetMemoryScreen
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
    from servonaut.services.custom_server_service import CustomServerService
    from tests._native_actions import click_action

    class _MemoryTabsHost(App):
        CSS_PATH = CSS_FILES
        vault_available = False
        vault_update_required = False

        def __init__(self, features: set[str], configured: bool) -> None:
            super().__init__()
            cm = ConfigManager(config_path=str(tmp_path / "config.json"))
            cm.save(AppConfig())
            self.config_manager = cm
            self.custom_server_service = CustomServerService(cm)
            self.instances = [{"id": "i-1", "name": "web-1", "provider": "aws", "state": "running"}]
            self.demo_mode = False
            self.redaction_service = None
            self.memory_service = None
            self.fleet_service = None
            self.fleet_scan_service = None
            self.shared_memory_reader = None
            self.drift_service = None
            self.export_service = None
            self.auth_service = SimpleNamespace(
                is_authenticated=True,
                has_feature=lambda feature: feature in features,
            )
            self.memory_sync_service = SimpleNamespace(
                is_configured=configured,
                is_enrolled_locally=lambda: False,
            )
            self._memory_scan_controller = None

    # Unentitled user hides Drift & Export tabs.
    free_app = _MemoryTabsHost(set(), False)
    async with free_app.run_test(size=(160, 50)):
        free_screen = FleetMemoryScreen()
        await free_app.push_screen(free_screen)
        await wait_until(lambda: bool(free_screen.query("#memory_tabs")))
        free_tabs = free_screen.query_one("#memory_tabs", TabbedContent)
        assert free_tabs.get_tab("mem_tab_fleet").display is True
        assert free_tabs.get_tab("mem_tab_drift").display is False
        assert free_tabs.get_tab("mem_tab_export").display is False

    # Entitled user sees Drift & Export even before sync is configured, with CTA inside each tab.
    app = _MemoryTabsHost({"memory_sync", "memory_drift", "memory_compliance_export"}, False)
    async with app.run_test(size=(160, 50)) as pilot:
        base_screen = Screen()
        await app.push_screen(base_screen)
        screen = FleetMemoryScreen()
        await app.push_screen(screen)
        await wait_until(lambda: bool(screen.query("#memory_tabs")))

        tabs = screen.query_one("#memory_tabs", TabbedContent)
        assert tabs.get_tab("mem_tab_fleet").display is True
        assert not tabs.query("#mem_tab_sync")
        assert tabs.get_tab("mem_tab_drift").display is True
        assert tabs.get_tab("mem_tab_export").display is True

        screen._marked = frozenset({"row-1"})
        app.memory_sync_service.is_configured = True
        screen.refresh_tab_gates()

        screen.activate_tab("export")
        await wait_until(lambda: tabs.active == "mem_tab_export")

        screen.activate_tab("fleet")
        await wait_until(lambda: tabs.active == "mem_tab_fleet")
        assert screen._marked == frozenset({"row-1"})

        # Esc pops back to the caller screen rather than cycling sibling tabs.
        await pilot.press("escape")
        await wait_until(lambda: app.screen is base_screen)

        # Unconfigured Drift/Export open inside FleetMemoryScreen with an interactive Open Memory Sync CTA (push).
        app.memory_sync_service.is_configured = False
        app.open_memory_sync = MagicMock(spec=lambda *, push=False: None)
        fresh = FleetMemoryScreen()
        await app.push_screen(fresh)
        await wait_until(lambda: app.screen is fresh and bool(fresh.query("#memory_tabs")))
        fresh.activate_tab("drift")
        fresh_tabs = fresh.query_one("#memory_tabs", TabbedContent)
        await wait_until(lambda: fresh_tabs.active == "mem_tab_drift")
        assert "Memory Sync is not set up" in str(fresh.query_one("#drift-empty-state", Static).content)
        sync_btn = fresh.query_one("#btn-drift-open-sync")
        assert sync_btn.display is True
        await click_action(pilot, "#btn-drift-open-sync")
        app.open_memory_sync.assert_called_once_with(push=True)
        assert app.screen is fresh

        # Without a custom app override, the CTA pushes MemorySyncSetupScreen and Esc returns.
        delattr(app, "open_memory_sync")
        await wait_until(lambda: not sync_btn.has_class("-active"))
        await click_action(pilot, "#btn-drift-open-sync")
        await wait_until(lambda: isinstance(app.screen, MemorySyncSetupScreen))
        await pilot.press("escape")
        await wait_until(lambda: app.screen is fresh)

        # initial_tab="sync" falls back cleanly to Fleet instead of failing or bouncing.
        fallback = FleetMemoryScreen(initial_tab="sync")
        await app.push_screen(fallback)
        await wait_until(lambda: app.screen is fallback and bool(fallback.query("#memory_tabs")))
        assert fallback.query_one("#memory_tabs", TabbedContent).active == "mem_tab_fleet"


@pytest.mark.asyncio
async def test_custom_servers_open_add_form_and_rename_without_duplicate() -> None:
    stored: list[CustomServer] = [
        CustomServer(name="web-old", host="10.0.1.5", username="ubuntu", ssh_key="", port=22),
    ]

    class _CustomHost(App):
        demo_mode = False
        redaction_service = None
        vault_available = False
        vault_command_service = None
        auth_service = None
        instances: list = []

        def __init__(self, open_add: bool) -> None:
            super().__init__()
            self._open_add = open_add
            self.ssh_service = SimpleNamespace(list_available_keys=lambda: [])
            self.custom_server_service = SimpleNamespace(
                list_servers=lambda: list(stored),
                get_server=lambda name: next((s for s in stored if s.name == name), None),
                add_server=lambda srv: stored.append(srv),
                remove_server=lambda name: [
                    stored.remove(s) for s in list(stored) if s.name == name
                ]
                and True,
                update_server=lambda name, srv: False,
                list_as_instances=lambda: [],
            )

        def on_mount(self) -> None:
            self.push_screen(CustomServersScreen(open_add_form=self._open_add))

    app = _CustomHost(open_add=True)
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app.screen, CustomServersScreen) and bool(app.screen.query("#add_form")))
        screen = app.screen
        assert screen.query_one("#add_form").display is True
        # Cancel, select row, edit and rename
        await pilot.click("#btn_cancel_form")
        await wait_until(lambda: screen.query_one("#add_form").display is False)
        screen.query_one("#custom_servers_table", DataTable).move_cursor(row=0)
        await pilot.press("e")
        await wait_until(lambda: screen._editing_name == "web-old")
        screen.query_one("#input_name", Input).value = "web-new"
        screen._save_server()
        await wait_until(lambda: [s.name for s in stored] == ["web-new"])
        assert screen.query_one("#custom_post_save_row").display is True


@pytest.mark.asyncio
async def test_team_management_fourth_vault_column_and_onboarding_strip() -> None:
    team_svc = SimpleNamespace(
        list_teams=AsyncMock(return_value=[{"slug": "ops", "name": "Ops", "role": "owner", "member_count": 1}]),
        get_team=AsyncMock(return_value={"slug": "ops", "name": "Ops", "role": "owner", "max_seats": 5, "members": []}),
        list_shared_servers=AsyncMock(return_value=[
            {"id": "s1", "name": "app-1", "hostname": "10.0.1.1", "region": "us-east-1"},
            {
                "id": "s2",
                "name": "app-2",
                "hostname": "10.0.1.2",
                "region": "us-east-1",
                "credential_binding": {"source": "servonaut_vault"},
            },
            {
                "id": "s3",
                "name": "app-3",
                "hostname": "10.0.1.3",
                "region": "eu-west-1",
                "credential_binding": {"source": "servonaut_vault", "key_name": "deploy"},
            },
        ]),
        list_team_configs=AsyncMock(return_value=[]),
        get_team_agent_rules=AsyncMock(return_value={}),
    )

    class _TeamHost(App):
        CSS_PATH = CSS_FILES
        demo_mode = False
        redaction_service = None
        vault_available = True
        vault_command_service = None
        instances: list = []

        def __init__(self) -> None:
            super().__init__()
            self.auth_service = SimpleNamespace(is_authenticated=True, has_feature=lambda _f: True)
            self.team_service = team_svc

        def on_mount(self) -> None:
            self.push_screen(TeamManagementScreen())

    app = _TeamHost()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#teams_table", DataTable).row_count > 0)
        btn = screen.query_one("#btn_view_team", Button)
        btn.scroll_visible(animate=False, immediate=True)
        await pilot.click("#btn_view_team")
        tbl = screen.query_one("#servers_table", DataTable)
        await wait_until(lambda: screen._has_team_detail and tbl.row_count == 3)
        assert [str(c.label.plain) for c in tbl.columns.values()] == ["Name", "Hostname", "Region", "Vault key"]
        assert str(tbl.get_row_at(0)[3]) == "Not bound"
        assert str(tbl.get_row_at(1)[3]) == "Bound"
        assert str(tbl.get_row_at(2)[3]) == "Bound: deploy"
        assert screen.query_one("#btn_bind_shared_key", Button).display is True
        assert screen.query_one("#team_onboarding_strip").display is True

        # Narrow resize keeps onboarding prose legible and avoids sideways scroll.
        from tests._native_actions import click_action

        await pilot.resize_terminal(100, 30)
        await wait_until(lambda: screen.size.width == 100 and screen.query_one("#team_onboarding_text", Static).region.width >= 35)
        assert tbl.max_scroll_x == 0

        await click_action(pilot, "#btn_team_onboarding_dismiss")
        await wait_until(lambda: screen.query_one("#team_onboarding_strip").display is False)


@pytest.mark.asyncio
async def test_vault_bind_modal_inline_create_and_import_and_default_selection() -> None:
    vault_id = "11111111-1111-4111-8111-111111111111"
    key_id = "22222222-2222-4222-8222-222222222222"

    class _InlineService:
        def __init__(self) -> None:
            self.vaults: list[dict] = []
            self.keys: dict[str, list[dict]] = {}

        async def vault_choices(self, *, team=None):
            return list(self.vaults)

        async def list_vaults(self):
            return list(self.vaults)

        async def creatable_vaults(self, vaults):
            return [] if vaults else [{"team": None, "label": "Personal vault"}]

        async def create_vault(self, *, team, name, grant_policy):
            self.vaults = [{"vault_id": vault_id, "label": "Personal", "kind": "personal"}]
            self.keys[vault_id] = [{"item_id": key_id, "label": "deploy"}]
            return {"vault_id": vault_id}

        async def ssh_key_choices(self, *, vault_id: str):
            return self.keys.get(vault_id, [])

        async def import_keys(self, **_kwargs):
            return {}

        def records_new_host_keys(self) -> bool:
            return False

    svc = _InlineService()
    instance = {"id": "i-1", "name": "web-1", "public_ip": "1.1.1.1", "username": "ubuntu", "port": 22}

    class _BindHost(App):
        def on_mount(self) -> None:
            self.push_screen(VaultBindingModal(svc, instance))

    app = _BindHost()
    async with app.run_test(size=(160, 50)):
        await wait_until(lambda: not app.screen.query_one("#vault_bind_vault_actions").has_class("-hidden"))
        create_btn = app.screen.query_one("#vault_bind_create_vault", Button)
        assert create_btn.variant == "primary"
        with patch.object(app, "push_screen_wait", AsyncMock(return_value={"team": None, "label": "Personal vault"})):
            await app.screen._create_vault_inline()
        await wait_until(lambda: not app.screen.query_one("#vault_bind_item", Select).disabled)
        assert app.screen.query_one("#vault_bind_vault", Select).value == vault_id
        assert app.screen.query_one("#vault_bind_item", Select).value == key_id


@pytest.mark.asyncio
async def test_instance_list_quick_ssh_follows_resolution_chain() -> None:
    from servonaut.config.schema import AppConfig, ConnectionProfile
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.ssh_ref_resolver import ResolvedSshRef

    def _build_app(instance: dict, *, authenticated: bool = True, team_rows_list: list | None = None):
        screen = object.__new__(InstanceListScreen)
        ssh_service = MagicMock()
        ssh_service.get_key_path.return_value = None
        ssh_service.discover_key.return_value = None
        ssh_service.build_ssh_command.side_effect = lambda **kw: ["ssh", kw.get("host", "1.1.1.1")]
        terminal_service = MagicMock()
        terminal_service.launch_ssh_in_terminal.return_value = True
        team_svc = MagicMock()
        team_svc.list_teams = AsyncMock(return_value=[{"slug": "ops", "name": "Ops"}])
        cfg_mgr = MagicMock()
        cfg_mgr.get.return_value = AppConfig(default_username="ubuntu")
        conn_svc = ConnectionService(cfg_mgr)
        mock_app = SimpleNamespace(
            auth_service=SimpleNamespace(is_authenticated=authenticated),
            bw_ssh_config_service=object() if authenticated else None,
            team_service=team_svc if authenticated else None,
            vault_command_service=None,
            vault_available=False,
            vault_lease_cache=None,
            connection_service=conn_svc,
            config_manager=cfg_mgr,
            ssh_service=ssh_service,
            terminal_service=terminal_service,
            instances=[instance, *(team_rows_list or [])],
            demo_mode=False,
            notify=MagicMock(),
            _team_cache=None,
        )
        return screen, mock_app, ssh_service, terminal_service, team_svc

    base_instance = {"id": "i-1", "name": "web-1", "provider": "aws", "state": "running", "public_ip": "1.1.1.1"}
    conn = {"host": "1.1.1.1", "username": "ubuntu", "key_path": None, "proxy_args": [], "port": None, "extra_options": [], "profile": None}

    # 1. CA tier forwards cert + private agent + known_hosts; no list_teams without team twin.
    screen, mock_app, ssh_service, terminal_service, team_svc = _build_app(base_instance)
    ca_res = SimpleNamespace(
        source="ca",
        identity_agent="/tmp/agent.sock",
        identity_file="/tmp/ca.pub",
        certificate_path="/tmp/ca-cert.pub",
        known_hosts_path="/tmp/kh",
        login_user="deploy",
        lease=None,
    )
    with (
        patch.object(InstanceListScreen, "app", new=property(lambda self: mock_app)),
        patch.object(screen, "_set_action_busy_note"),
        patch.object(screen, "_maybe_show_memory_prompt"),
        patch.object(screen, "_maybe_pull_annotations"),
        patch.object(screen, "_sync_memory_note"),
        patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(base_instance, ca_res))),
    ):
        await screen._launch_ssh(base_instance, base_instance, conn)
    team_svc.list_teams.assert_not_awaited()
    assert ssh_service.build_ssh_command.call_args.kwargs["certificate_file"] == "/tmp/ca-cert.pub"
    assert ssh_service.build_ssh_command.call_args.kwargs["identity_agent"] == "/tmp/agent.sock"
    terminal_service.launch_ssh_in_terminal.assert_called_once()

    # 2. Vault tier forwards native agent + identity_file + known_hosts.
    screen, mock_app, ssh_service, terminal_service, _ = _build_app(base_instance)
    vault_res = SimpleNamespace(
        source="vault",
        identity_agent="/tmp/v.sock",
        identity_file="/tmp/v.pub",
        certificate_path=None,
        known_hosts_path="/tmp/vkh",
        login_user="ops",
        lease=None,
    )
    with (
        patch.object(InstanceListScreen, "app", new=property(lambda self: mock_app)),
        patch.object(screen, "_set_action_busy_note"),
        patch.object(screen, "_maybe_show_memory_prompt"),
        patch.object(screen, "_maybe_pull_annotations"),
        patch.object(screen, "_sync_memory_note"),
        patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(base_instance, vault_res))),
    ):
        await screen._launch_ssh(base_instance, base_instance, conn)
    assert ssh_service.build_ssh_command.call_args.kwargs["identity_agent"] == "/tmp/v.sock"
    assert ssh_service.build_ssh_command.call_args.kwargs["username"] == "ops"

    # 3. Personal & team Bitwarden tiers use resolve_bw_ssh_key_path; shared twin supplies teams.
    for tier, extra in (("personal", []), ("team", [{"id": "s-1", "is_shared": True, "instance_id": "i-1", "team_slug": "ops", "team_name": "Ops"}])):
        screen, mock_app, ssh_service, terminal_service, team_svc = _build_app(base_instance, team_rows_list=extra)
        bw_res = ResolvedSshRef(source=tier, item_id=f"bw-{tier}")
        with (
            patch.object(InstanceListScreen, "app", new=property(lambda self: mock_app)),
            patch.object(screen, "_set_action_busy_note"),
            patch.object(screen, "_maybe_show_memory_prompt"),
            patch.object(screen, "_maybe_pull_annotations"),
            patch.object(screen, "_sync_memory_note"),
            patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(extra[0] if extra else base_instance, bw_res))),
            patch("servonaut.screens._vault_bind.resolve_bw_ssh_key_path", AsyncMock(return_value=f"/tmp/{tier}.pem")),
        ):
            await screen._launch_ssh(base_instance, base_instance, conn)
        assert ssh_service.build_ssh_command.call_args.kwargs["key_path"] == f"/tmp/{tier}.pem"
        if tier == "team":
            team_svc.list_teams.assert_awaited_once()

    # 4. Local fallback tier fills key_path when conn lacks one.
    screen, mock_app, ssh_service, _, _ = _build_app(base_instance)
    local_res = ResolvedSshRef(source="local", local_key_path="/home/user/.ssh/id_ed25519")
    with (
        patch.object(InstanceListScreen, "app", new=property(lambda self: mock_app)),
        patch.object(screen, "_set_action_busy_note"),
        patch.object(screen, "_maybe_show_memory_prompt"),
        patch.object(screen, "_maybe_pull_annotations"),
        patch.object(screen, "_sync_memory_note"),
        patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(return_value=(base_instance, local_res))),
    ):
        await screen._launch_ssh(base_instance, base_instance, conn)
    assert ssh_service.build_ssh_command.call_args.kwargs["key_path"] == "/home/user/.ssh/id_ed25519"

    # 5. Resolver failure notifies error and aborts terminal launch.
    screen, mock_app, _, terminal_service, _ = _build_app(base_instance)
    with (
        patch.object(InstanceListScreen, "app", new=property(lambda self: mock_app)),
        patch.object(screen, "_set_action_busy_note"),
        patch.object(screen, "_sync_memory_note"),
        patch("servonaut.services.ssh_ref_resolver.resolve_target", AsyncMock(side_effect=RuntimeError("vault locked"))),
    ):
        await screen._launch_ssh(base_instance, base_instance, conn)
    terminal_service.launch_ssh_in_terminal.assert_not_called()
    assert mock_app.notify.call_args.kwargs["severity"] == "error"

    # 6. Signed-out action_ssh_connect takes sync fast path and notifies error on refused SSH options.
    screen, mock_app, _, terminal_service, _ = _build_app(base_instance, authenticated=False)
    mock_app.connection_service = MagicMock()
    mock_app.connection_service.resolve_profile.return_value = ConnectionProfile(name="p", extra_ssh_options=["ProxyCommand=/bin/bad"])
    mock_app.connection_service.get_target_host.return_value = "1.1.1.1"
    mock_app.connection_service.get_proxy_args.return_value = []
    from servonaut.utils.ssh_option_policy import SSHOptionRefused
    mock_app.connection_service.get_extra_options.side_effect = SSHOptionRefused("Refused: ProxyCommand")
    table = MagicMock()
    table.get_selected_instance.return_value = base_instance
    mock_app.run_worker = MagicMock()
    with (
        patch.object(InstanceListScreen, "app", new=property(lambda self: mock_app)),
        patch.object(screen, "query_one", return_value=table),
    ):
        screen.action_ssh_connect()
    mock_app.run_worker.assert_not_called()
    assert mock_app.notify.call_args.kwargs["severity"] == "error"

    # Clean signed-out sync connect launches synchronously without queuing a worker.
    screen, mock_app, _, terminal_service, _ = _build_app(base_instance, authenticated=False)
    table = MagicMock()
    table.get_selected_instance.return_value = base_instance
    mock_app.run_worker = MagicMock()
    with (
        patch.object(InstanceListScreen, "app", new=property(lambda self: mock_app)),
        patch.object(screen, "query_one", return_value=table),
        patch.object(screen, "_maybe_show_memory_prompt"),
        patch.object(screen, "_maybe_pull_annotations"),
    ):
        screen.action_ssh_connect()
    mock_app.run_worker.assert_not_called()
    terminal_service.launch_ssh_in_terminal.assert_called_once()


@pytest.mark.asyncio
async def test_sidebar_section_structure_and_grouping() -> None:
    from servonaut.widgets.sidebar_section import SidebarSection

    app = _SidebarBottomHost(team_workspaces=True, ssh_ca=True)
    app.auth_service = SimpleNamespace(
        is_authenticated=True,
        has_feature=lambda _f: True,
    )
    app.vault_available = True
    async with app.run_test(size=(160, 50)):
        await wait_until(lambda: bool(app.screen.query("#section_monitor")))
        sidebar = app.screen.query_one(Sidebar)
        sections = [s.id for s in sidebar.query(SidebarSection)]
        assert sections.index("section_fleet") < sections.index("section_vault_sync")
        assert sections.index("section_vault_sync") < sections.index("section_access")
        assert sections.index("section_access") < sections.index("section_monitor")

        def _button_ids(section_id: str) -> list[str]:
            section = sidebar.query_one(f"#{section_id}", SidebarSection)
            return [b.id for b in section.query(".nav-button") if b.id is not None]

        assert _button_ids("section_vault_sync") == ["nav_vault", "nav_memory_sync", "nav_sync_config"]
        assert _button_ids("section_access") == ["nav_keys", "nav_ca", "nav_secrets"]
        assert _button_ids("section_monitor") == ["nav_findings", "nav_memory", "nav_agent_activity"]


def test_no_legacy_sync_tab_or_backups_config_sync_references() -> None:
    """Fail if any product file, doc, or README still points at removed Sync tab or Backups routes."""
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parent.parent
    targets = [
        *sorted((root / "src").rglob("*.py")),
        *sorted((root / "docs").rglob("*.md")),
        root / "README.md",
    ]
    forbidden = [
        re.compile(r"Fleet memory\s*(?:→|›|->)\s*Sync"),
        re.compile(r"\bSync tab\b"),
        re.compile(r'activate_tab\(\s*["\']sync["\']\s*\)'),
        re.compile(r'initial_tab\s*=\s*["\']sync["\']'),
        re.compile(r"Settings\s*(?:→|›|->)\s*Backups\s*(?:→|›|->)\s*Config sync"),
        re.compile(r"Go to Sync config"),
        re.compile(r"Access & secrets"),
    ]
    hits: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            for pat in forbidden:
                if pat.search(line):
                    hits.append(f"{path.relative_to(root)}:{lineno}: {line.strip()}")
    assert not hits, "Found stale UI route references:\n" + "\n".join(hits)


def test_palette_navigation_visibility_matches_plan_tiers() -> None:
    from servonaut.app import ServonautApp
    from servonaut.services.vault.command_service import VaultCommandService

    screen = Screen()

    def _palette_titles(app: ServonautApp) -> set[str]:
        return {cmd.title for cmd in app.get_system_commands(screen)}

    def _build_app(
        *, authenticated: bool, features: set[str], teams: list[dict],
        vault_available: bool = True, existing_identity: bool = False,
    ) -> ServonautApp:
        app = ServonautApp()
        app.vault_available = vault_available
        app.vault_command_service = SimpleNamespace(has_existing_identity=existing_identity)
        app.auth_service = SimpleNamespace(
            is_authenticated=authenticated,
            has_feature=lambda slug: authenticated and slug in features,
            teams=list(teams),
        )
        return app

    # Signed out & fresh Free hide all account-gated vault/sync/CA entries.
    for state in (
        _build_app(authenticated=False, features=set(), teams=[]),
        _build_app(authenticated=True, features=set(), teams=[]),
    ):
        titles = _palette_titles(state)
        assert {"Go to Vault", "Go to Memory Sync", "Go to Config sync", "Go to SSH certificates"}.isdisjoint(titles)

    # Free user on a team OR downgraded user with existing vault gets Vault only.
    for state in (
        _build_app(authenticated=True, features=set(), teams=[{"slug": "ops"}]),
        _build_app(authenticated=True, features=set(), teams=[], existing_identity=True),
    ):
        titles = _palette_titles(state)
        assert "Go to Vault" in titles
        assert {"Go to Memory Sync", "Go to Config sync", "Go to SSH certificates"}.isdisjoint(titles)

    # Solo gets Vault, Memory Sync, and Config sync (no SSH certificates).
    solo_titles = _palette_titles(
        _build_app(authenticated=True, features={"personal_vault", "memory_sync", "config_sync"}, teams=[])
    )
    assert {"Go to Vault", "Go to Memory Sync", "Go to Config sync"} <= solo_titles
    assert "Go to SSH certificates" not in solo_titles

    # Teams gets all four including SSH certificates.
    teams_titles = _palette_titles(
        _build_app(authenticated=True, features={"personal_vault", "team_vault", "memory_sync", "config_sync", "ssh_ca"}, teams=[])
    )
    assert {"Go to Vault", "Go to Memory Sync", "Go to Config sync", "Go to SSH certificates"} <= teams_titles
    assert isinstance(VaultCommandService, type)


@pytest.mark.asyncio
async def test_login_return_to_memory_sync_opens_setup_screen(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.screens.login import LoginScreen

    class _LoginHost(ServonautApp):
        CSS_PATH = CSS_FILES

        def __init__(self) -> None:
            super().__init__(config_path=tmp_path / "cfg.json")
            self.auth_service = SimpleNamespace(
                is_authenticated=True,
                has_feature=lambda _f: True,
                validate_token=AsyncMock(return_value=True),
                email="dev@example.com",
                plan="solo",
                get_plan_features=lambda: {"memory_sync": True},
            )
            self.open_memory_sync = MagicMock(spec=lambda *, push=False: None)

        def on_mount(self, event) -> None:
            event.prevent_default()
            self.push_screen(LoginScreen(return_to="memory_sync"))

        async def on_unmount(self, event) -> None:
            event.prevent_default()

    app = _LoginHost()
    async with app.run_test(size=(120, 40)):
        await wait_until(lambda: app.open_memory_sync.call_count == 1)
        app.open_memory_sync.assert_called_once_with()


@pytest.mark.asyncio
async def test_settings_memory_manage_auto_unlock_pushes_and_returns_on_escape(tmp_path) -> None:
    from servonaut.app import ServonautApp
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import AppConfig
    from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen
    from servonaut.screens.settings import SettingsScreen
    from tests._native_actions import click_action

    class _SettingsHost(ServonautApp):
        CSS_PATH = CSS_FILES

        def __init__(self) -> None:
            cfg = tmp_path / "cfg.json"
            super().__init__(config_path=cfg)
            cm = ConfigManager(config_path=cfg)
            cm.save(AppConfig())
            self.config_manager = cm
            self.auth_service = SimpleNamespace(is_authenticated=True, has_feature=lambda _f: True)

        def on_mount(self, event) -> None:
            event.prevent_default()
            self.push_screen(SettingsScreen(initial_panel="memory"))

        async def on_unmount(self, event) -> None:
            event.prevent_default()

    app = _SettingsHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app.screen, SettingsScreen)
            and bool(app.screen.query("#memory_manage_device_auto_unlock"))
        )
        settings_screen = app.screen
        await click_action(pilot, "#memory_manage_device_auto_unlock")
        await wait_until(lambda: isinstance(app.screen, MemorySyncSetupScreen))
        assert settings_screen in app.screen_stack
        await pilot.press("escape")
        await wait_until(lambda: app.screen is settings_screen)
