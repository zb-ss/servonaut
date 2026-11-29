"""Targeted tests for workflow bridges added in Wave 1 (Slices 1–3)."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.app import App
from textual.widgets import Button, Input, Select, Static

from servonaut.config.schema import AppConfig, DBProfile
from servonaut.screens.ca import (
    _EVERY_ENROLLED_SERVER,
    CaEnrollmentConfirmModal,
    CaRevokeModal,
    CaScreen,
)
from servonaut.screens.db_coverage_view import ConfirmDbRemoveModal, DbCoverageScreen
from servonaut.screens.findings import FindingDetailScreen, FindingsScreen
from servonaut.screens.secrets_setup import SecretsSetupScreen
from servonaut.services.api_client import APIError
from servonaut.services.vault.errors import NO_LOCAL_IDENTITY, VaultUserError
from servonaut.styles import CSS_FILES
from servonaut.widgets.action_button import ActionButton, ActionRow
from tests._async_bounds import wait_until
from tests._native_actions import click_action


def _static_text(widget: Static) -> str:
    return str(widget.render())


class _SecretsHost(App):
    CSS_PATH = CSS_FILES

    def __init__(self, *, auth, guard, api, runtime_layout=None) -> None:
        super().__init__()
        self.demo_mode = False
        self.redaction_service = None
        self.auth_service = auth
        self.entitlement_guard = guard
        self.api_client = api
        self.ssh_service = MagicMock()
        self.runtime_layout = runtime_layout
        self.switched: list[object] = []
        self.popped = False

    def on_mount(self) -> None:
        self.push_screen(SecretsSetupScreen())

    def switch_screen(self, screen, *args, **kwargs):
        self.switched.append(screen)
        return None

    def pop_screen(self):
        self.popped = True
        return None


def _guard(allow: bool = True) -> MagicMock:
    g = MagicMock()
    g.check = MagicMock(return_value=(allow, "OK" if allow else "upgrade"))
    return g


@pytest.mark.asyncio
async def test_secrets_setup_install_bws_button_installs_and_hides() -> None:
    installed_state = {"value": False}
    proc = MagicMock()
    proc.returncode = 0
    proc.communicate = AsyncMock(return_value=(b"ok\n", b""))

    layout = MagicMock()
    layout.current_app_argv = MagicMock(return_value=["/usr/bin/python3", "-m", "servonaut.main", "secrets", "install", "bws", "--yes"])

    auth = MagicMock()
    auth.is_authenticated = False
    app = _SecretsHost(auth=auth, guard=_guard(True), api=MagicMock(), runtime_layout=layout)

    with (
        patch("servonaut.services.bws_onboarding.bws_installed", side_effect=lambda: installed_state["value"]),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
        patch("servonaut.runtime.validate_launch_argv", side_effect=lambda argv, **_kw: list(argv)),
        patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as exec_mock,
    ):
        async def _install(*_args, **_kwargs):
            installed_state["value"] = True
            return proc

        exec_mock.side_effect = _install
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            install_btn = app.screen.query_one("#setup_install_bws", Button)
            login_btn = app.screen.query_one("#setup_open_login", Button)
            assert install_btn.display is True
            assert login_btn.display is True

            await click_action(pilot, "#setup_install_bws")
            await wait_until(lambda: exec_mock.await_count == 1)
            await wait_until(lambda: app.screen.query_one("#setup_install_bws", Button).display is False)

    layout.current_app_argv.assert_called_once_with("secrets", "install", "bws", "--yes")


@pytest.mark.asyncio
async def test_secrets_setup_open_login_and_back_buttons() -> None:
    auth = MagicMock()
    auth.is_authenticated = False
    app = _SecretsHost(auth=auth, guard=_guard(True), api=MagicMock())
    with (
        patch("servonaut.services.bws_onboarding.bws_installed", return_value=True),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
    ):
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            assert app.screen.query_one("#setup_install_bws", Button).display is False
            assert app.screen.query_one("#setup_open_login", Button).display is True

            await click_action(pilot, "#setup_open_login")
            await pilot.pause()
            assert len(app.switched) == 1
            assert type(app.switched[0]).__name__ == "LoginScreen"

            await click_action(pilot, "#setup_back")
            await pilot.pause()
            assert app.popped is True


class _DbCovHost(App):
    CSS_PATH = CSS_FILES

    def __init__(self, *, config_manager, instances, tools=None) -> None:
        super().__init__()
        self.demo_mode = False
        self.redaction_service = None
        self.auth_service = MagicMock()
        self.entitlement_guard = MagicMock()
        self.config_manager = config_manager
        self.instances = instances
        self.servonaut_tools = tools
        self.notes: list[tuple[str, dict]] = []
        self.pushed: list[object] = []

    def on_mount(self) -> None:
        self.push_screen(DbCoverageScreen())

    def notify(self, message: str, **kwargs) -> None:
        self.notes.append((message, kwargs))


@pytest.mark.asyncio
async def test_db_coverage_scan_selected_and_fleet_bridges_and_resume() -> None:
    cfg = AppConfig()
    cfg.db_profiles = [DBProfile(instance="web-1", password_secret="db/web-1")]
    cm = MagicMock()
    cm.get.return_value = cfg
    provider = MagicMock()
    provider.provider_name = "local"
    provider.list_secrets = AsyncMock(return_value=["db/web-1"])
    instances = [{"id": "web-1", "name": "web-1"}, {"id": "web-2", "name": "web-2"}]
    app = _DbCovHost(config_manager=cm, instances=instances, tools=MagicMock())

    with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider):
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            await wait_until(lambda: provider.list_secrets.await_count == 1)

            pushed_args: list[object] = []
            orig_push = app.push_screen

            def _capture_push(screen, *args, **kwargs):
                pushed_args.append(screen)
                if type(screen).__name__ in ("DbCredentialScanScreen", "DbFleetScanScreen"):
                    return None
                return orig_push(screen, *args, **kwargs)

            app.push_screen = _capture_push  # type: ignore[method-assign]

            await click_action(pilot, "#db_cov_scan_one")
            await pilot.pause()
            assert len(pushed_args) == 1
            assert type(pushed_args[0]).__name__ == "DbCredentialScanScreen"
            assert pushed_args[0]._instance == instances[0]
            assert app.screen._refresh_on_resume is True

            # Simulating return from pushed scan triggers refresh once.
            app.screen.on_screen_resume()
            await wait_until(lambda: provider.list_secrets.await_count == 2)
            assert app.screen._refresh_on_resume is False

            await click_action(pilot, "#db_cov_scan_fleet")
            await pilot.pause()
            assert len(pushed_args) == 2
            assert type(pushed_args[1]).__name__ == "DbFleetScanScreen"
            assert pushed_args[1]._instances == instances
            app.screen._refresh_on_resume = False

            # Confirm modal dismiss does NOT trigger extra list_secrets refresh.
            app.push_screen = orig_push  # type: ignore[method-assign]
            app.screen.action_remove()
            await wait_until(lambda: isinstance(app.screen, ConfirmDbRemoveModal))
            await pilot.press("escape")
            await wait_until(lambda: isinstance(app.screen, DbCoverageScreen))
            await pilot.pause(0.05)
            assert provider.list_secrets.await_count == 2


class _FindingsHost(App):
    CSS_PATH = CSS_FILES

    def __init__(self, screen, *, auth=None, findings_service=None, ip_ban_service=None, relay_manager=None) -> None:
        super().__init__()
        self._start = screen
        self.demo_mode = False
        self.redaction_service = None
        self.auth_service = auth
        self.findings_service = findings_service
        self.ip_ban_service = ip_ban_service
        self.relay_manager = relay_manager
        self.instances = [{"id": "web-1", "name": "web-1", "provider": "aws"}]
        self.settings_opened: list[str] = []
        self.notes: list[tuple[str, dict]] = []
        self.switched: list[object] = []

    def on_mount(self) -> None:
        self.push_screen(self._start)

    def open_settings_screen(self, panel: str) -> None:
        self.settings_opened.append(panel)

    def switch_screen(self, screen, *args, **kwargs):
        self.switched.append(screen)
        return None

    def notify(self, message: str, **kwargs) -> None:
        self.notes.append((message, kwargs))


def _auth_ok(authenticated: bool = True, entitled: bool = True) -> MagicMock:
    auth = MagicMock()
    auth.is_authenticated = authenticated
    auth.has_feature = MagicMock(return_value=entitled)
    return auth


@pytest.mark.asyncio
async def test_findings_gate_cards_render_clickable_action_buttons() -> None:
    app = _FindingsHost(FindingsScreen(), auth=_auth_ok(authenticated=False))
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: len(list(app.screen.query("#btn_findings_login"))) == 1)
        assert isinstance(app.screen.query_one("#btn_findings_login"), ActionButton)
        assert isinstance(app.screen.query_one("#btn_findings_docs"), ActionButton)
        await click_action(pilot, "#btn_findings_login")
        await pilot.pause()
        assert len(app.switched) == 1
        assert type(app.switched[0]).__name__ == "LoginScreen"


@pytest.mark.asyncio
async def test_findings_cli_not_connected_reveals_relay_bridge() -> None:
    svc = MagicMock()
    svc.list_findings = AsyncMock(return_value={"findings": [], "total": 0})

    async def _stream_fail(*_args, **_kwargs):
        raise APIError(code="cli_not_connected", message="Relay offline", status=503)
        yield  # pragma: no cover

    svc.stream_scan = _stream_fail
    relay_mgr = MagicMock()
    relay_mgr.restart = AsyncMock(return_value=SimpleNamespace(state="connected", message=""))
    app = _FindingsHost(
        FindingsScreen(),
        auth=_auth_ok(),
        findings_service=svc,
        relay_manager=relay_mgr,
    )
    with patch("servonaut.widgets.relay_indicator._restart_relay", AsyncMock()) as restart_mock:
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: svc.list_findings.await_count == 1)
            bridge = app.screen.query_one("#findings_relay_bridge", ActionRow)
            assert bridge.has_class("hidden")

            app.screen.action_scan_now()
            await wait_until(lambda: not app.screen.query_one("#findings_relay_bridge", ActionRow).has_class("hidden"))
            assert any("Relay offline" in msg for msg, _ in app.notes)

            await click_action(pilot, "#btn_findings_relay_settings")
            await pilot.pause()
            assert app.settings_opened == ["relay"]

            await click_action(pilot, "#btn_findings_reconnect_relay")
            await wait_until(lambda: restart_mock.await_count == 1)
            assert app.screen.query_one("#findings_relay_bridge", ActionRow).has_class("hidden")


@pytest.mark.asyncio
async def test_finding_detail_missing_ip_ban_reveals_bridge_without_preview() -> None:
    finding = {
        "id": "f-1",
        "instance_id": "web-1",
        "severity": "high",
        "status": "detected",
        "detector": "auth_log",
        "title": "Brute force SSH attempts",
        "detected_at": "2026-07-01T12:00:00Z",
        "remediations": [
            {
                "label": "Block source IP",
                "description": "Block IP on firewall",
                "action": "block_ip",
                "risk_tier": "medium",
                "reversible": True,
                "automatable": True,
            }
        ],
    }
    svc = MagicMock()
    svc.remediate_preview = AsyncMock()
    ip_ban = MagicMock()
    ip_ban.get_configs = MagicMock(return_value=[])
    app = _FindingsHost(
        FindingDetailScreen(finding),
        auth=_auth_ok(),
        findings_service=svc,
        ip_ban_service=ip_ban,
    )
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: len(app.screen._remediation_buttons) == 1)
        assert app.screen.query_one("#finding_remediation_bridge", ActionRow).has_class("hidden")

        btn_id = next(iter(app.screen._remediation_buttons))
        await click_action(pilot, f"#{btn_id}")
        await wait_until(lambda: not app.screen.query_one("#finding_remediation_bridge", ActionRow).has_class("hidden"))
        svc.remediate_preview.assert_not_awaited()
        assert any(kw.get("severity") == "warning" for _, kw in app.notes)

        bridge_btn = app.screen.query_one("#btn_finding_open_ip_ban", Button)
        bridge_btn.scroll_visible(animate=False, immediate=True)
        await pilot.pause()
        await click_action(pilot, "#btn_finding_open_ip_ban")
        await pilot.pause()
        assert app.settings_opened == ["ip_ban"]


@pytest.mark.asyncio
async def test_ca_confirm_modal_escape_enter_and_kind_label() -> None:
    results: list[str] = []

    class _ModalHost(App):
        CSS_PATH = CSS_FILES

        def __init__(self, kind: str) -> None:
            super().__init__()
            self._kind = kind

        def on_mount(self) -> None:
            summary = {
                "kind": self._kind,
                "params": {"server": {"hostname": "web-1.example.com"}},
            }
            self.push_screen(CaEnrollmentConfirmModal(summary), callback=results.append)

    app_enter = _ModalHost("refresh")
    async with app_enter.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app_enter.screen, CaEnrollmentConfirmModal))
        assert str(app_enter.screen.query_one("#ca_confirm", Button).label) == "Refresh host"
        inp = app_enter.screen.query_one("#ca_confirm_host", Input)
        inp.value = "  web-1.example.com  "
        await pilot.press("enter")
        await wait_until(lambda: bool(results))
    assert results == ["web-1.example.com"]

    results.clear()
    app_esc = _ModalHost("unenroll")
    async with app_esc.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app_esc.screen, CaEnrollmentConfirmModal))
        assert str(app_esc.screen.query_one("#ca_confirm", Button).label) == "Unenroll"
        await pilot.press("escape")
        await wait_until(lambda: bool(results))
    assert results == [""]


@pytest.mark.asyncio
async def test_ca_revoke_modal_validation_and_submit() -> None:
    dismissed: list[object] = []

    class _RevokeHost(App):
        CSS_PATH = CSS_FILES

        def __init__(self) -> None:
            super().__init__()
            self.notes: list[tuple[str, dict]] = []

        def notify(self, message: str, **kwargs) -> None:
            self.notes.append((message, kwargs))

        def on_mount(self) -> None:
            self.push_screen(CaRevokeModal(), callback=dismissed.append)

    app = _RevokeHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app.screen, CaRevokeModal))
        app.screen.query_one("#ca_revoke_serial", Input).value = "abc"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: bool(app.notes))
        assert isinstance(app.screen, CaRevokeModal)

        await wait_until(lambda: not app.screen.query_one("#ca_revoke_confirm", Button).has_class("-active"))
        app.screen.query_one("#ca_revoke_serial", Input).value = "42"
        app.screen.query_one("#ca_revoke_note", Input).value = "Compromised laptop"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: bool(dismissed))
    assert dismissed == [(42, "Compromised laptop")]


class _CaFullService:
    def __init__(self, *, teams=None, servers=None, fail_identity: bool = False) -> None:
        self.teams = teams if teams is not None else [{"slug": "ops", "label": "Ops (ops)"}]
        self.servers = servers if servers is not None else [{"server_id": "srv-web", "label": "web-1"}]
        self.fail_identity = fail_identity
        self.calls: list[tuple[str, dict]] = []

    async def team_choices(self):
        return self.teams

    async def shared_server_choices(self, *, team: str):
        return self.servers

    async def vault_choices(self, *, team: str | None = None):
        return []

    async def list_items(self, *, vault_id: str, include_deleted: bool = False):
        return {"data": []}

    async def ca_status(self, *, team: str):
        self.calls.append(("ca_status", {"team": team}))
        if self.fail_identity:
            raise VaultUserError(NO_LOCAL_IDENTITY)
        return {"enabled": True, "user_ca_fingerprint": "SHA256:ops-ca", "krl_version": 3}

    async def ca_hosts(self, *, team: str):
        self.calls.append(("ca_hosts", {"team": team}))
        return {
            "krl_version": 3,
            "hosts": [{
                "server_id": "srv-web",
                "status": "enrolled",
                "needs_refresh": True,
                "krl_drift": True,
            }],
        }

    async def ca_refresh(self, *, team: str, server: str, confirmation):
        self.calls.append(("ca_refresh", {"team": team, "server": server}))
        return {"result": {"status": "succeeded", "steps": [{"name": "precheck", "status": "ok"}]}}

    async def ca_unenroll(self, *, team: str, server: str, confirmation):
        self.calls.append(("ca_unenroll", {"team": team, "server": server}))
        return {"result": {"status": "succeeded", "steps": [{"name": "precheck", "status": "ok"}]}}

    async def ca_revoke(self, *, team: str, serial: int, note: str | None = None):
        self.calls.append(("ca_revoke", {"team": team, "serial": serial, "note": note}))
        return {"serial": serial, "krl_version": 4}


@pytest.mark.asyncio
async def test_ca_screen_hosts_refresh_unenroll_revoke_and_every_server_disable() -> None:
    svc = _CaFullService()

    class _Host(App):
        CSS_PATH = CSS_FILES

        def __init__(self) -> None:
            super().__init__()
            self.vault_command_service = svc

        def on_mount(self) -> None:
            self.push_screen(CaScreen())

    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: "Host web-1: enrolled, needs refresh, KRL drift" in _static_text(app.screen.query_one("#ca_status", Static)))
        screen = app.screen
        server_picker = screen.query_one("#ca_server", Select)

        server_picker.value = _EVERY_ENROLLED_SERVER
        await pilot.pause()
        assert screen.query_one("#ca_enroll", Button).disabled is True
        assert screen.query_one("#ca_refresh_host", Button).disabled is True
        assert screen.query_one("#ca_unenroll", Button).disabled is True
        assert screen.query_one("#ca_krl", Button).disabled is False

        server_picker.value = "srv-web"
        await pilot.pause()
        assert screen.query_one("#ca_refresh_host", Button).disabled is False
        assert screen.query_one("#ca_unenroll", Button).disabled is False

        await click_action(pilot, "#ca_refresh_host")
        await wait_until(lambda: any(name == "ca_refresh" for name, _ in svc.calls))
        assert svc.calls[-3:] and any(name == "ca_status" for name, _ in svc.calls[-2:])

        await click_action(pilot, "#ca_unenroll")
        await wait_until(lambda: any(name == "ca_unenroll" for name, _ in svc.calls))

        await click_action(pilot, "#ca_revoke")
        await wait_until(lambda: isinstance(app.screen, CaRevokeModal))
        app.screen.query_one("#ca_revoke_serial", Input).value = "77"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: any(name == "ca_revoke" for name, _ in svc.calls))
        revoke_calls = [kw for name, kw in svc.calls if name == "ca_revoke"]
        assert revoke_calls == [{"team": "ops", "serial": 77, "note": None}]


@pytest.mark.asyncio
async def test_ca_screen_setup_bridges_no_teams_no_servers_no_identity() -> None:
    class _Host(App):
        CSS_PATH = CSS_FILES

        def __init__(self, svc) -> None:
            super().__init__()
            self.vault_command_service = svc
            self.pushed: list[object] = []

        def on_mount(self) -> None:
            self.push_screen(CaScreen())

    # 1. No teams -> Open teams visible
    app1 = _Host(_CaFullService(teams=[]))
    async with app1.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app1.screen.query_one("#ca_open_teams", Button).display is True)
        assert app1.screen.query_one("#ca_setup_bridges", ActionRow).display is True

    # 2. No shared servers -> Share servers… visible
    app2 = _Host(_CaFullService(servers=[]))
    async with app2.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app2.screen.query_one("#ca_share_servers", Button).display is True)
        assert app2.screen.query_one("#ca_open_teams", Button).display is False

    # 3. Missing vault identity -> Open vault visible
    app3 = _Host(_CaFullService(fail_identity=True))
    async with app3.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app3.screen.query_one("#ca_open_vault", Button).display is True)
