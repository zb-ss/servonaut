"""Targeted tests for workflow navigation bridges, power controls, and key pickers."""
from __future__ import annotations

import asyncio
import contextlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual import events
from textual.widgets import Button, Input, Select, Static

from servonaut.app import ServonautApp
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, DBProfile
from servonaut.mcp.tools import ServonautTools
from servonaut.runtime import RuntimeCapabilityError, RuntimeLayout
from servonaut.screens._ca_text import enroll_text
from servonaut.screens.ca import (
    _EVERY_ENROLLED_SERVER,
    CaEnrollmentConfirmModal,
    CaRevokeConfirmModal,
    CaRevokeModal,
    CaScreen,
)
from servonaut.screens.db_coverage_view import ConfirmDbRemoveModal, DbCoverageScreen
from servonaut.screens.findings import FindingDetailScreen, FindingsScreen
from servonaut.screens.secrets_setup import BwsInstallConfirmModal, SecretsSetupScreen
from servonaut.screens.settings import SettingsScreen
from servonaut.services.api_client import APIClient, APIError
from servonaut.services.auth_service import AuthService
from servonaut.services.aws_service import AWSService
from servonaut.services.bw_session_service import BwSessionService
from servonaut.services.bw_ssh_config_service import BwSshConfigService
from servonaut.services.entitlement_guard import EntitlementGuard
from servonaut.services.findings_service import FindingsService
from servonaut.services.hetzner_service import HetznerService
from servonaut.services.interfaces import SecretProviderInterface
from servonaut.services.ip_ban_service import IPBanService
from servonaut.services.redaction_service import RedactionService
from servonaut.services.relay_manager import RelayManager
from servonaut.services.ssh_service import SSHService
from servonaut.services.vault.errors import NO_LOCAL_IDENTITY, VaultUserError
from servonaut.services.vault.items import VaultItemService
from servonaut.services.vault.team_vault_client import TeamVaultClient, VaultStateError
from servonaut.widgets.action_button import ActionButton, ActionRow
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests._native_actions import click_action


def _static_text(widget: Static) -> str:
    return str(widget.render())


def _base_host_app(
    initial_screen_factory,
    *,
    tmp_path,
    config: AppConfig | None = None,
    demo: bool = False,
):
    cfg_path = tmp_path / "cfg.json"
    cm = ConfigManager(config_path=cfg_path)
    if config is not None:
        cm._config = config

    class _HostApp(ServonautApp):
        def __init__(self) -> None:
            super().__init__(config_path=cfg_path)
            self.demo_mode = demo
            self.redaction_service = RedactionService()
            self.config_manager = cm
            self.instances = []
            self._instances_pristine = []
            self.captured_notes: list[tuple[str, dict]] = []

        def on_mount(self, event: events.Mount) -> None:
            event.prevent_default()
            scr = initial_screen_factory() if callable(initial_screen_factory) else initial_screen_factory
            self.push_screen(scr)

        async def on_unmount(self, event: events.Unmount) -> None:
            event.prevent_default()

        def notify(self, message: str, **kwargs) -> None:
            self.captured_notes.append((str(message), dict(kwargs)))
            super().notify(message, **kwargs)

    return _HostApp()


def _guard(allow: bool = True) -> MagicMock:
    g = MagicMock(spec=EntitlementGuard)
    g.check = MagicMock(return_value=(allow, "OK" if allow else "upgrade"))
    return g


@pytest.mark.asyncio
async def test_secrets_setup_install_bws_requires_confirm_holds_and_hides_when_unsupported(tmp_path) -> None:
    installed_state = {"value": False}
    install_gate = asyncio.Event()
    proc = MagicMock(spec=asyncio.subprocess.Process)
    proc.returncode = 0
    proc.communicate = AsyncMock(return_value=(b"ok\n", b""))
    proc.terminate = MagicMock()
    proc.kill = MagicMock()
    proc.wait = AsyncMock(return_value=0)

    layout = MagicMock(spec=RuntimeLayout)
    layout.current_app_argv = MagicMock(
        return_value=["/usr/bin/python3", "-m", "servonaut.main", "secrets", "install", "bws", "--yes"]
    )
    auth = MagicMock(spec=AuthService)
    auth.is_authenticated = False

    # Unsupported platform/package manager hides #setup_install_bws
    app_manual = _base_host_app(SecretsSetupScreen, tmp_path=tmp_path)
    app_manual.auth_service = auth
    app_manual.entitlement_guard = _guard(True)
    app_manual.api_client = MagicMock(spec=APIClient)
    app_manual.ssh_service = MagicMock(spec=SSHService)
    app_manual.runtime_layout = layout
    with (
        patch("servonaut.services.bws_onboarding.bws_installed", return_value=False),
        patch("servonaut.services.bws_onboarding.bws_install_command", return_value=None),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
    ):
        async with app_manual.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: isinstance(app_manual.screen, SecretsSetupScreen) and app_manual.screen.is_mounted)
            assert app_manual.screen.query_one("#setup_install_bws", Button).display is False
            assert "manually" in _static_text(app_manual.screen.query_one("#setup_preflight", Static))

    # RuntimeCapabilityError also hides #setup_install_bws
    app_cap = _base_host_app(SecretsSetupScreen, tmp_path=tmp_path)
    app_cap.auth_service = auth
    app_cap.entitlement_guard = _guard(True)
    app_cap.api_client = MagicMock(spec=APIClient)
    app_cap.ssh_service = MagicMock(spec=SSHService)
    app_cap.runtime_layout = layout
    with (
        patch("servonaut.services.bws_onboarding.bws_installed", return_value=False),
        patch("servonaut.services.bws_onboarding.bws_install_command", return_value=["cargo", "install", "bws"]),
        patch("servonaut.runtime.validate_launch_argv", side_effect=RuntimeCapabilityError("frozen")),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
    ):
        async with app_cap.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: isinstance(app_cap.screen, SecretsSetupScreen) and app_cap.screen.is_mounted)
            assert app_cap.screen.query_one("#setup_install_bws", Button).display is False

    # Supported runtime: Cancel in BwsInstallConfirmModal skips subprocess; Confirm holds button, passes DEVNULL, installs & hides
    app = _base_host_app(SecretsSetupScreen, tmp_path=tmp_path)
    app.auth_service = auth
    app.entitlement_guard = _guard(True)
    app.api_client = MagicMock(spec=APIClient)
    app.ssh_service = MagicMock(spec=SSHService)
    app.runtime_layout = layout

    with (
        patch("servonaut.services.bws_onboarding.bws_installed", side_effect=lambda: installed_state["value"]),
        patch("servonaut.services.bws_onboarding.bws_install_command", return_value=["cargo", "install", "bws"]),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
        patch("servonaut.runtime.validate_launch_argv", side_effect=lambda argv, **_kw: list(argv)),
        patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc)) as exec_mock,
    ):
        async def _install(*_args, **_kwargs):
            await install_gate.wait()
            installed_state["value"] = True
            return proc

        exec_mock.side_effect = _install
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: isinstance(app.screen, SecretsSetupScreen) and app.screen.is_mounted)
            setup = app.screen
            install_btn = setup.query_one("#setup_install_bws", Button)
            login_btn = setup.query_one("#setup_open_login", Button)
            assert install_btn.display is True
            assert login_btn.display is True

            # Decline modal (Cancel has AUTO_FOCUS) -> zero subprocess calls
            await click_action(pilot, "#setup_install_bws")
            await wait_until(lambda: isinstance(app.screen, BwsInstallConfirmModal) and app.screen.is_mounted)
            assert app.focused is app.screen.query_one("#bws_install_cancel", Button)
            await pilot.press("escape")
            await wait_until(lambda: app.screen is setup and not setup._installing_bws)
            assert exec_mock.await_count == 0

            # Confirm modal -> holds #setup_install_bws disabled with stdin=DEVNULL while running
            await click_action(pilot, "#setup_install_bws")
            await wait_until(lambda: isinstance(app.screen, BwsInstallConfirmModal) and app.screen.is_mounted)
            await click_action(pilot, "#bws_install_confirm")
            await wait_until(lambda: exec_mock.await_count == 1)
            assert install_btn.disabled is True
            assert exec_mock.call_args.kwargs.get("stdin") == asyncio.subprocess.DEVNULL

            install_gate.set()
            await wait_until(
                lambda: app.screen is setup
                and not setup._installing_bws
                and setup.query_one("#setup_install_bws", Button).display is False
            )

    layout.current_app_argv.assert_called_with("secrets", "install", "bws", "--yes")


@pytest.mark.asyncio
async def test_secrets_setup_open_login_and_back_buttons(tmp_path) -> None:
    from servonaut.screens.login import LoginScreen

    auth = MagicMock(spec=AuthService)
    auth.is_authenticated = False
    auth.current_user = None
    app = _base_host_app(SecretsSetupScreen, tmp_path=tmp_path)
    app.auth_service = auth
    app.entitlement_guard = _guard(True)
    app.api_client = MagicMock(spec=APIClient)
    app.ssh_service = MagicMock(spec=SSHService)

    # First verify #setup_open_login pushes/switches cleanly to LoginScreen
    with (
        patch("servonaut.services.bws_onboarding.bws_installed", return_value=True),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
    ):
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: isinstance(app.screen, SecretsSetupScreen) and app.screen.is_mounted)
            assert app.screen.query_one("#setup_install_bws", Button).display is False
            assert app.screen.query_one("#setup_open_login", Button).display is True

            await click_action(pilot, "#setup_open_login")
            await wait_until(lambda: isinstance(app.screen, LoginScreen) and app.screen.is_mounted)

    # Second verify #setup_back pops SecretsSetupScreen from the real stack
    class _BackHost(ServonautApp):
        def __init__(self) -> None:
            super().__init__(config_path=tmp_path / "cfg_back.json")
            self.auth_service = auth
            self.entitlement_guard = _guard(True)
            self.api_client = MagicMock(spec=APIClient)
            self.ssh_service = MagicMock(spec=SSHService)

        def on_mount(self, event: events.Mount) -> None:
            event.prevent_default()
            self.push_screen(SecretsSetupScreen())

        async def on_unmount(self, event: events.Unmount) -> None:
            event.prevent_default()

    app2 = _BackHost()
    with (
        patch("servonaut.services.bws_onboarding.bws_installed", return_value=True),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
    ):
        async with app2.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: isinstance(app2.screen, SecretsSetupScreen) and app2.screen.is_mounted)
            setup = app2.screen
            await click_action(pilot, "#setup_back")
            await wait_until(lambda: app2.screen is not setup)


@pytest.mark.asyncio
async def test_secrets_setup_install_bws_cancel_terminates_child_and_matches_cli(tmp_path) -> None:
    from servonaut.cli import secrets as cli_secrets
    from servonaut.services import bws_onboarding

    with patch("servonaut.cli.secrets.shutil.which", return_value="/usr/bin/cargo"):
        assert cli_secrets._install_command_for("linux") == ["cargo", "install", "bws"]
        assert bws_onboarding.bws_install_command("linux", which_fn=lambda name: f"/usr/bin/{name}") == [
            "cargo", "install", "bws",
        ]
    with patch("servonaut.cli.secrets.shutil.which", return_value="/opt/homebrew/bin/brew"):
        assert cli_secrets._install_command_for("macos") == ["brew", "install", "bws"]
    assert cli_secrets._install_command_for("windows") is None

    started = asyncio.Event()
    never = asyncio.Event()
    proc_cancel = MagicMock(spec=asyncio.subprocess.Process)
    proc_cancel.pid = 43210
    proc_cancel.returncode = None
    proc_cancel.terminate = MagicMock()
    proc_cancel.kill = MagicMock()
    proc_cancel.wait = AsyncMock(return_value=-15)

    async def _blocking_comm():
        started.set()
        await never.wait()
        return b"", b""

    proc_cancel.communicate = AsyncMock(side_effect=_blocking_comm)

    app = _base_host_app(SecretsSetupScreen, tmp_path=tmp_path)
    app.auth_service = _auth_ok(authenticated=False)
    app.entitlement_guard = _guard(True)
    app.api_client = MagicMock(spec=APIClient)
    app.ssh_service = MagicMock(spec=SSHService)
    layout = MagicMock(spec=RuntimeLayout)
    layout.current_app_argv = MagicMock(
        return_value=["/usr/bin/python3", "-m", "servonaut.main", "secrets", "install", "bws", "--yes"]
    )
    app.runtime_layout = layout

    import os
    import signal

    with (
        patch("servonaut.services.bws_onboarding.bws_installed", return_value=False),
        patch("servonaut.services.bws_onboarding.bws_install_command", return_value=["cargo", "install", "bws"]),
        patch("servonaut.services.bws_onboarding.token_is_set", return_value=True),
        patch("servonaut.runtime.validate_launch_argv", side_effect=lambda argv, **_kw: list(argv)),
        patch("asyncio.create_subprocess_exec", AsyncMock(return_value=proc_cancel)) as exec_mock,
        patch("os.killpg") as killpg_mock,
    ):
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: isinstance(app.screen, SecretsSetupScreen) and app.screen.is_mounted)
            setup = app.screen
            await click_action(pilot, "#setup_install_bws")
            await wait_until(lambda: isinstance(app.screen, BwsInstallConfirmModal) and app.screen.is_mounted)
            await click_action(pilot, "#bws_install_confirm")
            await wait_until(lambda: started.is_set())

            if os.name == "posix":
                assert exec_mock.call_args.kwargs.get("start_new_session") is True
            setup.workers.cancel_group(setup, "secrets_setup_bws")
            if os.name == "posix":
                await wait_until(lambda: killpg_mock.call_count >= 1 and proc_cancel.wait.await_count >= 1)
                killpg_mock.assert_any_call(43210, signal.SIGTERM)
            else:
                await wait_until(lambda: proc_cancel.terminate.call_count == 1 and proc_cancel.wait.await_count >= 1)
            await wait_until(lambda: not setup._installing_bws)


@pytest.mark.asyncio
async def test_db_coverage_scan_selected_fleet_resume_and_ambiguous_target(tmp_path) -> None:
    cfg = AppConfig()
    cfg.db_profiles = [DBProfile(instance="web-1", password_secret="db/web-1")]
    provider = MagicMock(spec=SecretProviderInterface)
    provider.provider_name = "local"
    provider.list_secrets = AsyncMock(return_value=["db/web-1"])
    instances = [
        {"id": "web-1", "name": "dup-box"},
        {"id": "web-2", "name": "dup-box"},
        {"id": "other-id", "name": "web-1"},
    ]
    app = _base_host_app(DbCoverageScreen, tmp_path=tmp_path, config=cfg)
    app.auth_service = _auth_ok()
    app.entitlement_guard = _guard(True)
    app.instances = instances
    app.servonaut_tools = MagicMock(spec=ServonautTools)

    with patch("servonaut.services.secret_provider_resolver.resolve_secret_provider", return_value=provider):
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: isinstance(app.screen, DbCoverageScreen) and app.screen.is_mounted)
            await wait_until(lambda: provider.list_secrets.await_count == 1)
            cov = app.screen

            # Exact id match wins even when another server's name matches "web-1"
            matched = cov._instance_for_row(SimpleNamespace(instance_id="web-1", instance_name="dup-box"))
            assert matched is instances[0]

            # Ambiguous name without id match refuses (returns None, never fabricates a dict)
            ambiguous = cov._instance_for_row(SimpleNamespace(instance_id="", instance_name="dup-box"))
            assert ambiguous is None
            missing = cov._instance_for_row(SimpleNamespace(instance_id="no-such-id", instance_name="no-such-name"))
            assert missing is None
            # When instance_id is non-empty and misses, never fall back to instance_name ("web-1")
            id_miss = cov._instance_for_row(SimpleNamespace(instance_id="missing-id", instance_name="web-1"))
            assert id_miss is None

            pushed_args: list[object] = []
            orig_push = app.push_screen

            def _capture_push(screen, *args, **kwargs):
                pushed_args.append(screen)
                if type(screen).__name__ in ("DbCredentialScanScreen", "DbFleetScanScreen"):
                    return None
                return orig_push(screen, *args, **kwargs)

            app.push_screen = _capture_push  # type: ignore[method-assign]

            await click_action(pilot, "#db_cov_scan_one")
            await wait_until(lambda: len(pushed_args) == 1)
            assert type(pushed_args[0]).__name__ == "DbCredentialScanScreen"
            assert pushed_args[0]._instance == instances[0]
            assert cov._refresh_on_resume is True

            # Simulating return from pushed scan triggers refresh once.
            cov.on_screen_resume()
            await wait_until(lambda: provider.list_secrets.await_count == 2)
            assert cov._refresh_on_resume is False

            await click_action(pilot, "#db_cov_scan_fleet")
            await wait_until(lambda: len(pushed_args) == 2)
            assert type(pushed_args[1]).__name__ == "DbFleetScanScreen"
            assert pushed_args[1]._instances == instances
            cov._refresh_on_resume = False

            # Confirm modal dismiss does NOT trigger extra list_secrets refresh.
            app.push_screen = orig_push  # type: ignore[method-assign]
            cov.action_remove()
            await wait_until(lambda: isinstance(app.screen, ConfirmDbRemoveModal))
            await pilot.press("escape")
            await wait_until(lambda: app.screen is cov and not cov.workers)
            assert provider.list_secrets.await_count == 2

            # Missing target refuses scan_selected cleanly without pushing DbCredentialScanScreen
            app.instances = []
            prev_len = len(pushed_args)
            cov.action_scan_selected()
            await wait_until(lambda: any("missing or ambiguous" in m for m, _ in app.captured_notes))
            assert len(pushed_args) == prev_len


def _auth_ok(authenticated: bool = True, entitled: bool = True) -> MagicMock:
    auth = MagicMock(spec=AuthService)
    auth.is_authenticated = authenticated
    auth.current_user = None
    auth.has_feature = MagicMock(return_value=entitled)
    return auth


@pytest.mark.asyncio
async def test_findings_gate_cards_render_and_click_all_bridges(tmp_path) -> None:
    from servonaut.screens.login import LoginScreen

    # Unauthenticated: Open docs notifies & opens URL, Open login switches to LoginScreen
    app = _base_host_app(FindingsScreen, tmp_path=tmp_path)
    app.auth_service = _auth_ok(authenticated=False)
    app.findings_service = MagicMock(spec=FindingsService)
    with patch("webbrowser.open") as web_open:
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: len(list(app.screen.query("#btn_findings_login"))) == 1)
            assert isinstance(app.screen.query_one("#btn_findings_login"), ActionButton)
            assert isinstance(app.screen.query_one("#btn_findings_docs"), ActionButton)

            await click_action(pilot, "#btn_findings_docs")
            await wait_until(lambda: web_open.call_count == 1)

            await click_action(pilot, "#btn_findings_login")
            await wait_until(lambda: isinstance(app.screen, LoginScreen) and app.screen.is_mounted)

    # Free-tier entitlement: Open pricing clickable bridge opens pricing URL and warns if launcher fails
    app_up = _base_host_app(FindingsScreen, tmp_path=tmp_path)
    app_up.auth_service = _auth_ok(authenticated=True, entitled=False)
    app_up.findings_service = MagicMock(spec=FindingsService)
    with patch("webbrowser.open", return_value=True) as web_open:
        async with app_up.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: len(list(app_up.screen.query("#btn_findings_upgrade"))) == 1)
            await click_action(pilot, "#btn_findings_upgrade")
            await wait_until(lambda: web_open.call_count == 1)
            assert any("Opened https://servonaut.dev/pricing" in m for m, _ in app_up.captured_notes)

    app_fail_web = _base_host_app(FindingsScreen, tmp_path=tmp_path)
    app_fail_web.auth_service = _auth_ok(authenticated=True, entitled=False)
    app_fail_web.findings_service = MagicMock(spec=FindingsService)
    with patch("webbrowser.open", return_value=False) as web_open:
        async with app_fail_web.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: len(list(app_fail_web.screen.query("#btn_findings_upgrade"))) == 1)
            await click_action(pilot, "#btn_findings_upgrade")
            await wait_until(lambda: web_open.call_count == 1)
            assert any(
                "Open https://servonaut.dev/pricing in your browser." in m
                and kw.get("severity") == "warning"
                for m, kw in app_fail_web.captured_notes
            )


@pytest.mark.asyncio
async def test_findings_cli_not_connected_reveals_relay_bridge_and_settings(tmp_path) -> None:
    svc = MagicMock(spec=FindingsService)
    svc.list_findings = AsyncMock(return_value={"findings": [], "total": 0})

    async def _stream_fail(*_args, **_kwargs):
        raise APIError(code="cli_not_connected", message="Relay offline", status=503)
        yield  # pragma: no cover

    svc.stream_scan = _stream_fail
    relay_mgr = MagicMock(spec=RelayManager)
    relay_mgr.restart = AsyncMock(return_value=SimpleNamespace(state="connected", message=""))
    relay_mgr.status = MagicMock(return_value=SimpleNamespace(state="disconnected", pid=None, url=""))

    app = _base_host_app(FindingsScreen, tmp_path=tmp_path)
    app.auth_service = _auth_ok()
    app.findings_service = svc
    app.relay_manager = relay_mgr
    with patch("servonaut.widgets.relay_indicator._restart_relay", AsyncMock()) as restart_mock:
        async with app.run_test(size=(120, 40)) as pilot:
            await wait_until(lambda: svc.list_findings.await_count == 1)
            findings = app.screen
            bridge = findings.query_one("#findings_relay_bridge", ActionRow)
            assert bridge.has_class("hidden")

            findings.action_scan_now()
            await wait_until(lambda: not findings.query_one("#findings_relay_bridge", ActionRow).has_class("hidden"))
            assert any("Relay offline" in msg for msg, _ in app.captured_notes)

            await click_action(pilot, "#btn_findings_reconnect_relay")
            await wait_until(lambda: restart_mock.await_count == 1)
            await wait_until(lambda: findings.query_one("#findings_relay_bridge", ActionRow).has_class("hidden"))

            # Re-open relay bridge and verify Relay settings switches via real ServonautApp.open_settings_screen("relay")
            findings.action_scan_now()
            await wait_until(lambda: not findings.query_one("#findings_relay_bridge", ActionRow).has_class("hidden"))
            await click_action(pilot, "#btn_findings_relay_settings")
            await wait_until(lambda: isinstance(app.screen, SettingsScreen) and app.screen.is_mounted)


@pytest.mark.asyncio
async def test_finding_detail_missing_ip_ban_pushes_settings_and_returns_on_escape(tmp_path) -> None:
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
    svc = MagicMock(spec=FindingsService)
    svc.remediate_preview = AsyncMock()
    ip_ban = MagicMock(spec=IPBanService)
    ip_ban.get_configs = MagicMock(return_value=[])
    app = _base_host_app(lambda: FindingDetailScreen(finding), tmp_path=tmp_path)
    app.instances = [{"id": "web-1", "name": "web-1", "provider": "aws"}]
    app.auth_service = _auth_ok()
    app.findings_service = svc
    app.ip_ban_service = ip_ban
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app.screen, FindingDetailScreen) and len(app.screen._remediation_buttons) == 1)
        detail = app.screen
        assert detail.query_one("#finding_remediation_bridge", ActionRow).has_class("hidden")

        btn_id = next(iter(detail._remediation_buttons))
        await click_action(pilot, f"#{btn_id}")
        await wait_until(lambda: not detail.query_one("#finding_remediation_bridge", ActionRow).has_class("hidden"))
        svc.remediate_preview.assert_not_awaited()
        assert any(kw.get("severity") == "warning" for _, kw in app.captured_notes)

        bridge_btn = detail.query_one("#btn_finding_open_ip_ban", Button)
        bridge_btn.scroll_visible(animate=False, immediate=True)
        await click_action(pilot, "#btn_finding_open_ip_ban")
        await wait_until(lambda: isinstance(app.screen, SettingsScreen) and app.screen.is_mounted)
        assert app.screen._initial_panel == "ip_ban"

        # Escape/Back returns cleanly to FindingDetailScreen because SettingsScreen was pushed (not switch_screen)
        await pilot.press("escape")
        await wait_until(lambda: app.screen is detail)


@pytest.mark.asyncio
async def test_ca_confirm_modal_and_per_kind_enroll_text() -> None:
    assert "is enrolled" in enroll_text({"result": {"status": "succeeded"}}, server="web-1", kind="enroll")
    refresh_msg = enroll_text({"result": {"status": "succeeded"}, "resumed": True}, server="web-1", kind="refresh")
    assert "is refreshed" in refresh_msg and "a host refresh" in refresh_msg
    unenroll_msg = enroll_text({"result": {"status": "failed", "error_code": "err"}}, server="web-1", kind="unenroll")
    assert "Unenrolling web-1 did not complete" in unenroll_msg

    results: list[str] = []

    class _ModalHost(ServonautApp):
        def __init__(self, kind: str) -> None:
            super().__init__()
            self._kind = kind

        def on_mount(self, event: events.Mount) -> None:
            event.prevent_default()
            summary = {
                "kind": self._kind,
                "params": {"server": {"hostname": "web-1.example.com"}},
            }
            self.push_screen(CaEnrollmentConfirmModal(summary), callback=results.append)

        async def on_unmount(self, event: events.Unmount) -> None:
            event.prevent_default()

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
async def test_ca_revoke_modal_without_a_list_validates_the_typed_serial() -> None:
    dismissed: list[object] = []

    class _RevokeHost(ServonautApp):
        def __init__(self) -> None:
            super().__init__()
            self.notes: list[tuple[str, dict]] = []

        def notify(self, message: str, **kwargs) -> None:
            self.notes.append((str(message), dict(kwargs)))
            super().notify(message, **kwargs)

        def on_mount(self, event: events.Mount) -> None:
            event.prevent_default()
            self.push_screen(CaRevokeModal(), callback=dismissed.append)

        async def on_unmount(self, event: events.Unmount) -> None:
            event.prevent_default()

    app = _RevokeHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app.screen, CaRevokeModal) and app.screen.is_mounted)
        serial_inp = app.screen.query_one("#ca_revoke_serial", Input)
        # With no list to pick from, the serial field takes the keyboard.
        await wait_until(lambda: app.focused is serial_inp)
        await pilot.press("enter")
        await wait_until(lambda: bool(app.notes))
        assert dismissed == []
        app.notes.clear()

        serial_inp.value = "abc"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: bool(app.notes))
        assert isinstance(app.screen, CaRevokeModal)

        await wait_until(lambda: not app.screen.query_one("#ca_revoke_confirm", Button).has_class("-active"))
        serial_inp.value = "42"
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

    async def ca_certificate_summary(self, *, team: str, serial: int):
        self.calls.append(("ca_certificate_summary", {"team": team, "serial": serial}))
        return {"serial": serial, "key_id": "alice@ops", "principals": ["ubuntu", "deploy"], "user_id": "u-1"}

    async def ca_revoke(self, *, team: str, serial: int, note: str | None = None):
        self.calls.append(("ca_revoke", {"team": team, "serial": serial, "note": note}))
        return {"serial": serial, "krl_version": 4}


@contextlib.asynccontextmanager
async def _enrolled_ca_host(tmp_path):
    """The certificate screen with its one enrolled host chosen."""
    svc = _CaFullService()
    app = _base_host_app(CaScreen, tmp_path=tmp_path)
    app.vault_command_service = svc

    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: "Host web-1: enrolled, needs refresh, KRL drift" in _static_text(app.screen.query_one("#ca_status", Static)))
        screen = app.screen
        screen.query_one("#ca_server", Select).value = "srv-web"
        await wait_until(lambda: screen.query_one("#ca_refresh_host", Button).disabled is False)
        yield app, pilot, svc, screen


@pytest.mark.asyncio
async def test_ca_every_server_choice_disables_the_per_host_actions(tmp_path) -> None:
    async with _enrolled_ca_host(tmp_path) as (_app, _pilot, _svc, screen):
        server_picker = screen.query_one("#ca_server", Select)

        server_picker.value = _EVERY_ENROLLED_SERVER
        await wait_until(lambda: screen.query_one("#ca_enroll", Button).disabled is True)
        assert screen.query_one("#ca_refresh_host", Button).disabled is True
        assert screen.query_one("#ca_unenroll", Button).disabled is True
        assert screen.query_one("#ca_krl", Button).disabled is False

        server_picker.value = "srv-web"
        await wait_until(lambda: screen.query_one("#ca_refresh_host", Button).disabled is False)
        assert screen.query_one("#ca_unenroll", Button).disabled is False


@pytest.mark.asyncio
async def test_ca_refresh_and_unenroll_reach_the_service(tmp_path) -> None:
    async with _enrolled_ca_host(tmp_path) as (_app, pilot, svc, _screen):
        await click_action(pilot, "#ca_refresh_host")
        await wait_until(lambda: any(name == "ca_refresh" for name, _ in svc.calls))
        assert any(name == "ca_status" for name, _ in svc.calls[-2:])

        await click_action(pilot, "#ca_unenroll")
        await wait_until(lambda: any(name == "ca_unenroll" for name, _ in svc.calls))


@pytest.mark.asyncio
async def test_ca_revoke_needs_both_confirmations(tmp_path) -> None:
    async with _enrolled_ca_host(tmp_path) as (app, pilot, svc, screen):
        # Cancelling the second confirmation revokes nothing.
        await click_action(pilot, "#ca_revoke")
        await wait_until(lambda: isinstance(app.screen, CaRevokeModal) and app.screen.is_mounted)
        app.screen.query_one("#ca_revoke_serial", Input).value = "77"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: isinstance(app.screen, CaRevokeConfirmModal) and app.screen.is_mounted)
        assert app.focused is app.screen.query_one("#ca_revoke_final_cancel", Button)
        assert "alice@ops" in " ".join(_static_text(s) for s in app.screen.query(Static))
        await pilot.press("escape")
        await wait_until(lambda: app.screen is screen)
        assert [c for c in svc.calls if c[0] == "ca_revoke"] == []

        # The same screen can then revoke, with the serial and note as typed.
        await click_action(pilot, "#ca_revoke")
        await wait_until(lambda: isinstance(app.screen, CaRevokeModal) and app.screen.is_mounted)
        app.screen.query_one("#ca_revoke_serial", Input).value = "77"
        app.screen.query_one("#ca_revoke_note", Input).value = "Lost device"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: isinstance(app.screen, CaRevokeConfirmModal) and app.screen.is_mounted)
        await click_action(pilot, "#ca_revoke_final_confirm")
        await wait_until(lambda: any(name == "ca_revoke" for name, _ in svc.calls))
        revoke_calls = [kw for name, kw in svc.calls if name == "ca_revoke"]
        assert revoke_calls == [{"team": "ops", "serial": 77, "note": "Lost device"}]


@pytest.mark.asyncio
@pytest.mark.parametrize(("btn_id", "kind", "expected_prefix"), [
    ("#ca_refresh_host", "refresh", "Refreshing web-1… this connects over SSH and can take a minute"),
    ("#ca_unenroll", "unenroll", "Unenrolling web-1… this connects over SSH and can take a minute"),
], ids=["refresh", "unenroll"])
async def test_ca_busy_text_names_the_operation_after_confirmation(
    tmp_path, btn_id: str, kind: str, expected_prefix: str,
) -> None:
    async with _enrolled_ca_host(tmp_path) as (app, pilot, svc, screen):
        busy_messages: list[str] = []
        orig_say = screen._busy.say

        def _capture_say(job, text: str) -> None:
            busy_messages.append(text)
            orig_say(job, text)

        screen._busy.say = _capture_say  # type: ignore[method-assign]
        confirm_gate = asyncio.Event()

        async def _confirming_op(*, team: str, server: str, confirmation):
            res = await confirmation({"kind": kind, "params": {"server": {"hostname": "web-1"}}})
            assert res == "web-1"
            await confirm_gate.wait()
            return {"result": {"status": "succeeded", "steps": [{"name": "precheck", "status": "ok"}]}}

        setattr(svc, f"ca_{kind}", _confirming_op)
        await click_action(pilot, btn_id)
        await wait_until(lambda: isinstance(app.screen, CaEnrollmentConfirmModal) and app.screen.is_mounted)
        app.screen.query_one("#ca_confirm_host", Input).value = "web-1"
        await click_action(pilot, "#ca_confirm")
        await wait_until(lambda: expected_prefix in busy_messages)
        confirm_gate.set()
        await wait_until(lambda: app.screen is screen and not screen._busy.is_busy)


@pytest.mark.asyncio
async def test_ca_revoke_lookup_status_and_demo_scrub(tmp_path, caplog) -> None:
    import logging

    # 1. Lookup failure -> logs warning and tells operator lookup failed
    svc_fail = _CaFullService()
    svc_fail.ca_certificate_summary = AsyncMock(side_effect=RuntimeError("db down"))  # type: ignore[method-assign]
    app_fail = _base_host_app(CaScreen, tmp_path=tmp_path)
    app_fail.vault_command_service = svc_fail
    with caplog.at_level(logging.WARNING, logger="servonaut.screens.ca"):
        async with app_fail.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: "Host web-1:" in _static_text(app_fail.screen.query_one("#ca_status", Static)))
            await click_action(pilot, "#ca_revoke")
            await wait_until(lambda: isinstance(app_fail.screen, CaRevokeModal) and app_fail.screen.is_mounted)
            app_fail.screen.query_one("#ca_revoke_serial", Input).value = "88"
            await click_action(pilot, "#ca_revoke_confirm")
            await wait_until(lambda: isinstance(app_fail.screen, CaRevokeConfirmModal) and app_fail.screen.is_mounted)
            body = " ".join(_static_text(s) for s in app_fail.screen.query(Static))
            assert "Could not look up who holds this certificate." in body
            assert app_fail.focused is app_fail.screen.query_one("#ca_revoke_final_cancel", Button)
    assert any("serial #88" in rec.message for rec in caplog.records)

    # 2. Missing serial in log -> tells operator and defaults focus to Cancel
    svc_miss = _CaFullService()
    svc_miss.ca_certificate_summary = AsyncMock(return_value=None)  # type: ignore[method-assign]
    app_miss = _base_host_app(CaScreen, tmp_path=tmp_path)
    app_miss.vault_command_service = svc_miss
    async with app_miss.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: "Host web-1:" in _static_text(app_miss.screen.query_one("#ca_status", Static)))
        await click_action(pilot, "#ca_revoke")
        await wait_until(lambda: isinstance(app_miss.screen, CaRevokeModal) and app_miss.screen.is_mounted)
        app_miss.screen.query_one("#ca_revoke_serial", Input).value = "999"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: isinstance(app_miss.screen, CaRevokeConfirmModal) and app_miss.screen.is_mounted)
        body = " ".join(_static_text(s) for s in app_miss.screen.query(Static))
        assert "This serial was not found in the team's issued certificate log." in body
        assert app_miss.focused is app_miss.screen.query_one("#ca_revoke_final_cancel", Button)

    # 3. Demo mode -> holder email/IP/principals are scrubbed in CaRevokeConfirmModal
    svc_demo = _CaFullService()
    svc_demo.ca_certificate_summary = AsyncMock(return_value={  # type: ignore[method-assign]
        "serial": 77,
        "key_id": "alice@example.com",
        "principals": ["deploy@10.10.20.30"],
        "user_id": "u-1",
    })
    app_demo = _base_host_app(CaScreen, tmp_path=tmp_path, demo=True)
    app_demo.vault_command_service = svc_demo
    async with app_demo.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: "Host" in _static_text(app_demo.screen.query_one("#ca_status", Static)))
        await click_action(pilot, "#ca_revoke")
        await wait_until(lambda: isinstance(app_demo.screen, CaRevokeModal) and app_demo.screen.is_mounted)
        app_demo.screen.query_one("#ca_revoke_serial", Input).value = "77"
        app_demo.screen.query_one("#ca_revoke_note", Input).value = "Lost 10.10.20.30 laptop"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: isinstance(app_demo.screen, CaRevokeConfirmModal) and app_demo.screen.is_mounted)
        body = " ".join(_static_text(s) for s in app_demo.screen.query(Static))
        assert "alice@example.com" not in body
        assert "10.10.20.30" not in body
        app_demo.demo_mode = False
        app_demo.screen.refresh_after_demo_toggle()
        restored = _static_text(app_demo.screen.query_one("#ca_revoke_final_summary", Static))
        assert "alice@example.com" in restored
        assert "10.10.20.30" in restored
        app_demo.demo_mode = True
        app_demo.screen.refresh_after_demo_toggle()
        rescrubbed = _static_text(app_demo.screen.query_one("#ca_revoke_final_summary", Static))
        assert "alice@example.com" not in rescrubbed
        assert "10.10.20.30" not in rescrubbed

    # 4. Absent ca_certificate_summary attribute -> still warns operator lookup failed
    svc_missing_fn = _CaFullService()
    svc_missing_fn.ca_certificate_summary = None  # type: ignore[assignment]
    app_no_fn = _base_host_app(CaScreen, tmp_path=tmp_path)
    app_no_fn.vault_command_service = svc_missing_fn
    async with app_no_fn.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: "Host web-1:" in _static_text(app_no_fn.screen.query_one("#ca_status", Static)))
        await click_action(pilot, "#ca_revoke")
        await wait_until(lambda: isinstance(app_no_fn.screen, CaRevokeModal) and app_no_fn.screen.is_mounted)
        app_no_fn.screen.query_one("#ca_revoke_serial", Input).value = "404"
        await click_action(pilot, "#ca_revoke_confirm")
        await wait_until(lambda: isinstance(app_no_fn.screen, CaRevokeConfirmModal) and app_no_fn.screen.is_mounted)
        body = _static_text(app_no_fn.screen.query_one("#ca_revoke_final_summary", Static))
        assert "Could not look up who holds this certificate." in body


@pytest.mark.asyncio
async def test_ca_screen_setup_bridges_no_teams_no_servers_no_identity(tmp_path) -> None:
    from servonaut.screens.team_management import TeamManagementScreen
    from servonaut.screens.vault import VaultScreen

    # 1. No teams -> Open teams visible and clickable
    app1 = _base_host_app(CaScreen, tmp_path=tmp_path)
    app1.vault_command_service = _CaFullService(teams=[])
    async with app1.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app1.screen.query_one("#ca_open_teams", Button).display is True)
        assert app1.screen.query_one("#ca_setup_bridges", ActionRow).display is True
        pushed: list[object] = []
        orig_push = app1.push_screen
        app1.push_screen = lambda scr, *a, **kw: pushed.append(scr)  # type: ignore[method-assign]
        await click_action(pilot, "#ca_open_teams")
        await wait_until(lambda: len(pushed) == 1)
        assert isinstance(pushed[0], TeamManagementScreen)
        app1.push_screen = orig_push  # type: ignore[method-assign]

    # 2. No shared servers -> Share servers… visible and clickable
    app2 = _base_host_app(CaScreen, tmp_path=tmp_path)
    app2.vault_command_service = _CaFullService(servers=[])
    async with app2.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app2.screen.query_one("#ca_share_servers", Button).display is True)
        assert app2.screen.query_one("#ca_open_teams", Button).display is False
        ca = app2.screen
        with patch.object(ca, "_share_servers") as share_mock:
            await click_action(pilot, "#ca_share_servers")
            await wait_until(lambda: share_mock.call_count == 1)

    # 3. Missing vault identity -> Open vault visible and clickable
    app3 = _base_host_app(CaScreen, tmp_path=tmp_path)
    app3.vault_command_service = _CaFullService(fail_identity=True)
    async with app3.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app3.screen.query_one("#ca_open_vault", Button).display is True)
        pushed3: list[object] = []
        app3.push_screen = lambda scr, *a, **kw: pushed3.append(scr)  # type: ignore[method-assign]
        await click_action(pilot, "#ca_open_vault")
        await wait_until(lambda: len(pushed3) == 1)
        assert isinstance(pushed3[0], VaultScreen)


# ---------------------------------------------------------------------------
# Cloud provisioning loop, Open server, and public-key pickers
# ---------------------------------------------------------------------------


def _sample_ed25519_public_line(comment: str = "dev@example.com") -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pub = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
        .decode("ascii")
    )
    return f"{pub} {comment}"


def test_ssh_service_list_public_keys_parses_valid_and_skips_certs_and_oversize(tmp_path) -> None:
    from servonaut.services.bw_key_import import DEFAULT_MAX_KEY_BYTES
    from servonaut.services.ssh_service import SSHService as RealSSHService

    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    good_line = _sample_ed25519_public_line("alice@example.com")
    (ssh_dir / "id_ed25519.pub").write_text(f"# header\n{good_line}\n", encoding="utf-8")
    dirty_base = " ".join(_sample_ed25519_public_line("x").split()[:2])
    (ssh_dir / "dirty.pub").write_text(f"{dirty_base} alice\x1b[31m@host\x07\n", encoding="utf-8")
    (ssh_dir / "badwire.pub").write_text("ssh-ed25519 AAAA bad-wire\n", encoding="utf-8")
    (ssh_dir / "id_ed25519-cert.pub").write_text(
        f"ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5 {good_line}\n",
        encoding="utf-8",
    )
    (ssh_dir / "misnamed_cert.pub").write_text(
        f"ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5 {good_line}\n",
        encoding="utf-8",
    )
    (ssh_dir / "broken.pub").write_text("not-a-valid-key\n", encoding="utf-8")
    (ssh_dir / "oversize.pub").write_bytes(b"ssh-ed25519 " + b"A" * (DEFAULT_MAX_KEY_BYTES + 128))
    (ssh_dir / "id_ed25519").write_text("PRIVATE\n", encoding="utf-8")

    svc = RealSSHService(ConfigManager(config_path=tmp_path / "cfg.json"))
    svc._ssh_dir = ssh_dir

    entries = {e["name"]: e for e in svc.list_public_keys()}
    assert set(entries) == {"id_ed25519", "dirty"}
    entry = entries["id_ed25519"]
    assert entry["name"] == "id_ed25519"
    assert entry["filename"] == "id_ed25519.pub"
    assert entry["key_type"] == "ssh-ed25519"
    assert entry["fingerprint"].startswith("SHA256:")
    assert entry["comment"] == "alice@example.com"
    assert entry["public_key"] == good_line
    assert "\x1b" not in entries["dirty"]["comment"]
    assert "\x07" not in entries["dirty"]["public_key"]


@pytest.mark.asyncio
async def test_vault_command_service_readable_vaults_and_get_ssh_public_key_verification() -> None:
    from servonaut.services.vault import crypto
    from servonaut.services.vault.command_service import VaultCommandService

    svc = object.__new__(VaultCommandService)
    svc.list_vaults = AsyncMock(return_value=[
        {"vault_id": "v-personal", "name": "Personal", "kind": "personal", "my_grant": {"role": "owner"}},
        {"vault_id": "v-team-ro", "name": "Ops Team", "kind": "team", "team": {"slug": "ops"}, "my_grant": {"role": "reader"}},
        {"vault_id": "v-pending", "name": "Pending", "kind": "team", "team": {"slug": "eng"}, "my_grant": None},
    ])
    svc.own_server_key_refusal = lambda v: "team key refused on own servers" if v.get("kind") == "team" else None
    # A row listed as personal is read and checked before it is offered.
    svc.vaults = SimpleNamespace(get_vault=AsyncMock(return_value={"vault_id": "v-personal"}))
    svc.items = SimpleNamespace(is_own_personal_vault=lambda _vault: True)

    own_only = await svc.vault_choices()
    assert [c["vault_id"] for c in own_only] == ["v-personal"]

    valid_pub = _sample_ed25519_public_line("ops\x1b[31m@example.com")
    valid_fp = crypto.ssh_public_fingerprint(valid_pub)
    payload = {
        "name": "deploy-key",
        "public_key": valid_pub,
        "public_fingerprint": valid_fp,
        "private_key_openssh": "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----",
    }
    items_mock = MagicMock(spec=VaultItemService)
    items_mock.get_item = AsyncMock(return_value={
        "item_id": "item-1",
        "type": "ssh_key",
        "public_fingerprint": valid_fp,
    })
    items_mock.read_item = MagicMock(return_value=payload)
    svc.items = items_mock
    vaults_mock = MagicMock(spec=TeamVaultClient)
    vaults_mock.get_vault = AsyncMock(return_value={"vault_id": "v-team-ro"})
    svc.vaults = vaults_mock

    public = await svc.get_ssh_public_key(vault_id="v-team-ro", item_id="item-1")
    expected_clean_pub = valid_pub.replace("\x1b", "")
    assert public == {
        "item_id": "item-1",
        "name": "deploy-key",
        "public_key": expected_clean_pub,
        "fingerprint": valid_fp,
    }
    assert "\x1b" not in public["public_key"]
    assert "private_key_openssh" not in public
    assert payload == {}

    # Reject multi-line, malformed, invalid wire format, or fingerprint-mismatched vault public keys
    bad_wire = "ssh-ed25519 AAAA"
    bad_cases = [
        ({"name": "bad-nl", "public_key": f"{expected_clean_pub}\nssh-ed25519 AAAA"}, valid_fp),
        ({"name": "bad-fmt", "public_key": "not-an-openssh-key"}, valid_fp),
        ({"name": "bad-wire", "public_key": bad_wire}, crypto.ssh_public_fingerprint(bad_wire)),
        ({"name": "bad-fp", "public_key": _sample_ed25519_public_line("other@example.com")}, valid_fp),
        ({"name": "bad-payload-fp", "public_key": expected_clean_pub, "public_fingerprint": "SHA256:wrong"}, valid_fp),
        ({"name": "missing-fp", "public_key": expected_clean_pub}, None),
    ]
    for bad_payload, meta_fp in bad_cases:
        svc.items.get_item = AsyncMock(return_value={
            "item_id": "item-bad",
            "type": "ssh_key",
            "public_fingerprint": meta_fp,
        })
        svc.items.read_item = MagicMock(return_value=dict(bad_payload))
        with pytest.raises(VaultStateError):
            await svc.get_ssh_public_key(vault_id="v-team-ro", item_id="item-bad")


class _ReadCountClock:
    """The power poll's deadline clock, one unit per state read.

    The poll reads ``asyncio.get_running_loop().time()`` only for its
    deadline. Replacing that clock in the screen's module alone, with the
    number of reads so far, makes a timeout of N allow exactly the reads up
    to the N-th on any machine. asyncio itself keeps the real clock. A real
    wall-clock deadline let a slow runner make fewer reads.
    """

    def __init__(self, reads: AsyncMock) -> None:
        self._reads = reads

    def time(self) -> float:
        return float(self._reads.await_count)

    def installed(self):
        clock = self

        class _Asyncio:
            def __getattr__(self, name: str):
                return getattr(asyncio, name)

            def get_running_loop(self):
                return clock

        return patch("servonaut.screens.server_actions.asyncio", _Asyncio())


def _make_cloud_host(initial_factory, *, demo: bool = False):
    from servonaut.config.manager import ConfigManager as RealConfigManager
    from servonaut.services.ovh_cloud_service import OVHCloudService
    from servonaut.services.ovh_service import OVHService

    aws_rows = [
        {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "running",
         "public_ip": "1.1.1.1", "private_ip": "10.0.1.10", "region": "us-east-1", "key_name": "ops"},
        {"id": "i-example-2", "name": "db-1", "type": "t3.small", "state": "stopped",
         "public_ip": None, "private_ip": "10.0.1.20", "region": "us-east-1", "key_name": "ops"},
    ]
    ovh_rows = [
        {"id": "proj-1/inst-1", "name": "ovh-web-1", "type": "d2-2", "state": "running",
         "provider_type": "cloud", "public_ip": "8.8.8.8", "region": "GRA7", "is_ovh": True},
    ]
    hetzner_rows = [
        {"id": "101", "name": "hz-web-1", "type": "cx22", "state": "running",
         "public_ip": "9.9.9.9", "region": "fsn1", "is_hetzner": True, "username": "root"},
    ]

    class _HostApp(ServonautApp):
        def __init__(self) -> None:
            super().__init__()
            cfg = AppConfig()
            cfg.hetzner.enabled = True
            cfg.ovh.enabled = True
            cfg.ovh.cloud_project_ids = ["proj-1"]
            self._cfg = cfg
            cm = MagicMock(spec=RealConfigManager)
            cm.get.return_value = self._cfg
            cm.save = MagicMock()
            cm.update = MagicMock()
            self.config_manager = cm
            self.demo_mode = demo
            self.redaction_service = RedactionService()
            self.connection_service = SimpleNamespace(resolve_profile=lambda _inst: None)
            self.instances = []
            self._instances_pristine = []
            self.captured_notes: list[tuple[str, dict]] = []
            self.cache_service = SimpleNamespace(
                is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [],
            )
            self.aws_service = MagicMock(spec=AWSService)
            self.aws_service.fetch_instances_cached = AsyncMock(return_value=[dict(r) for r in aws_rows])
            self.aws_service.list_regions = AsyncMock(return_value=["us-east-1"])
            self.aws_service.list_amis = AsyncMock(return_value=[
                {"image_id": "ami-1", "name": "Linux", "architecture": "x86_64", "virtualization_type": "hvm", "creation_date": "2026-01-01"},
            ])
            self.aws_service.list_instance_types = AsyncMock(return_value=[
                {"instance_type": "t3.micro", "vcpus": 2, "memory_mib": 1024},
            ])
            self.aws_service.list_key_pairs = AsyncMock(return_value=[{"key_name": "ops", "key_pair_id": "kp-1", "fingerprint": "aa:bb"}])
            self.aws_service.list_subnets = AsyncMock(return_value=[{"subnet_id": "subnet-1", "vpc_id": "vpc-1", "cidr_block": "10.0.0.0/24"}])
            self.aws_service.list_security_groups = AsyncMock(return_value=[{"group_id": "sg-1", "group_name": "default", "vpc_id": "vpc-1"}])
            self.aws_service.run_instances = AsyncMock()
            self.aws_service.get_instance_state = AsyncMock(return_value=None)
            self.aws_service.last_fetch_error = None

            self.ovh_cloud_service = MagicMock(spec=OVHCloudService)
            self.ovh_cloud_service.list_regions = AsyncMock(return_value=["GRA7"])
            self.ovh_cloud_service.list_flavors = AsyncMock(return_value=[{"id": "flv-1", "name": "d2-2", "region": "GRA7", "available": True, "vcpus": 1, "ram": 2, "disk": 25}])
            self.ovh_cloud_service.list_images = AsyncMock(return_value=[{"id": "img-1", "name": "Debian 12", "os_type": "linux", "min_disk": 10, "region": "GRA7"}])
            self.ovh_cloud_service.list_ssh_keys = AsyncMock(return_value=[{"id": "k1", "name": "ops"}])
            self.ovh_cloud_service.create_ssh_key = AsyncMock()
            self.ovh_cloud_service.add_ssh_key = AsyncMock()
            self.ovh_cloud_service.delete_ssh_key = AsyncMock()

            self.ovh_service = MagicMock(spec=OVHService)
            self.ovh_service.fetch_instances_cached = AsyncMock(return_value=[dict(r) for r in ovh_rows])
            self.ovh_service.cloud = self.ovh_cloud_service
            self.ovh_service.last_fetch_error = None

            self.hetzner_service = MagicMock(spec=HetznerService)
            self.hetzner_service.get_grouped_server_monthly_price.return_value = ("4.20", "EUR")
            self.hetzner_service.fetch_instances_cached = AsyncMock(return_value=[dict(r) for r in hetzner_rows])
            self.hetzner_service.list_server_types = AsyncMock(return_value=[{"name": "cx22", "cores": 2, "memory_gb": 4, "disk_gb": 40, "architecture": "x86"}])
            self.hetzner_service.list_images = AsyncMock(return_value=[{"id": 1, "name": "Ubuntu 24.04", "architecture": "x86"}])
            self.hetzner_service.list_locations = AsyncMock(return_value=[{"name": "fsn1", "city": "Falkenstein", "country": "DE"}])
            self.hetzner_service.list_ssh_keys = AsyncMock(return_value=[{"id": 1, "name": "default-key", "fingerprint": "aa:bb"}])
            self.hetzner_service.create_ssh_key = AsyncMock(return_value={"id": 2, "name": "ops-key"})
            self.hetzner_service.delete_ssh_key = AsyncMock()
            self.hetzner_service.create_server = AsyncMock()
            self.hetzner_service.fetch_server_status = AsyncMock(return_value=None)
            self.hetzner_service.last_fetch_error = None

        def on_mount(self, event: events.Mount) -> None:
            event.prevent_default()
            self.push_screen(initial_factory())

        async def on_unmount(self, event: events.Unmount) -> None:
            event.prevent_default()

        def notify(self, message: str, **kwargs) -> None:
            self.captured_notes.append((str(message), dict(kwargs)))
            super().notify(message, **kwargs)

        def provider_inventory(self, provider: str):
            if provider == "aws":
                return self.aws_service
            if provider == "ovh":
                return self.ovh_service
            if provider == "hetzner":
                return self.hetzner_service
            return None

    return _HostApp()


@pytest.mark.asyncio
async def test_manager_open_server_preserves_fleet_and_syncs_demo_mode() -> None:
    from textual.widgets import DataTable
    from servonaut.screens.aws_manager import AWSManagerScreen
    from servonaut.screens.hetzner_manager import HetznerManagerScreen
    from servonaut.screens.ovh_manager import OVHManagerScreen
    from servonaut.screens.server_actions import ServerActionsScreen

    # Normal mode: OVH 'o' and Hetzner Enter open ServerActionsScreen pointing to live app.instances without overwriting fleet;
    # Stopping updates live_hz_row in place, Esc back to manager, 'o' re-opens the same live row still at "stopped".
    for screen_cls, table_id, expected_provider_key, trigger_key in (
        (OVHManagerScreen, "ovh_mgr_table", "is_ovh", "o"),
        (HetznerManagerScreen, "hetzner_mgr_table", "is_hetzner", "enter"),
    ):
        app = _make_cloud_host(screen_cls)
        app._cfg.power_poll_interval_seconds = 0.0
        live_hz_row = {
            "id": "101", "name": "hz-web-1", "type": "cx22", "state": "running",
            "public_ip": "9.9.9.9", "region": "fsn1", "is_hetzner": True, "username": "root",
        }
        other_account_row = {"id": "other-id", "name": "other-acct", "provider": "aws", "account": "secondary"}
        app.instances = [live_hz_row, other_account_row]
        app.hetzner_service.shutdown = AsyncMock(return_value=True)
        app.hetzner_service.fetch_server_status = AsyncMock(return_value="off")
        with patch("servonaut.screens._demo_resolve.replace_instances") as replace_mock:
            async with app.run_test(size=(160, 50)) as pilot:
                await wait_until(lambda: isinstance(app.screen, screen_cls) and app.screen.is_mounted)
                mgr = app.screen
                await wait_until(lambda: bool(mgr.query(f"#{table_id}")) and mgr.query_one(f"#{table_id}", DataTable).row_count > 0)
                mgr.query_one(f"#{table_id}", DataTable).focus()
                await pilot.press(trigger_key)
                await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
                assert app.screen._instance.get(expected_provider_key) is True
                assert other_account_row in app.instances
                if screen_cls is HetznerManagerScreen:
                    sa = app.screen
                    assert sa._instance is live_hz_row
                    with patch("servonaut.screens.server_actions.confirm_power_action", AsyncMock(return_value=True)):
                        await sa._run_power_action("stop")
                    assert live_hz_row["state"] == "stopped"
                    await pilot.press("escape")
                    await wait_until(lambda: app.screen is mgr)
                    mgr.query_one(f"#{table_id}", DataTable).focus()
                    await pilot.press("o")
                    await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
                    assert app.screen._instance is live_hz_row
                    assert app.screen._instance["state"] == "stopped"
            replace_mock.assert_not_called()

    # Demo mode AWS: terminated row disables Open; live row opens ServerActionsScreen resolved cleanly.
    app_demo = _make_cloud_host(AWSManagerScreen, demo=True)
    pristine_aws = [
        {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "running",
         "public_ip": "1.1.1.1", "private_ip": "10.0.1.10", "region": "us-east-1", "key_name": "ops"},
        {"id": "i-example-2", "name": "db-1", "type": "t3.small", "state": "stopped",
         "public_ip": None, "private_ip": "10.0.1.20", "region": "us-east-1", "key_name": "ops"},
    ]
    app_demo._instances_pristine = pristine_aws
    app_demo.instances = [app_demo.redaction_service.redact_instance(dict(r)) for r in pristine_aws]
    async with app_demo.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_demo.screen, AWSManagerScreen) and app_demo.screen.is_mounted)
        aws_mgr = app_demo.screen
        await wait_until(lambda: bool(aws_mgr.query("#aws_mgr_table")) and aws_mgr.query_one("#aws_mgr_table", DataTable).row_count == 2)

        aws_mgr._instances[1]["state"] = "terminated"
        table = aws_mgr.query_one("#aws_mgr_table", DataTable)
        table.move_cursor(row=1)
        open_btn = aws_mgr.query_one("#btn_aws_mgr_open", ActionButton)
        await wait_until(lambda: open_btn.disabled is True)
        assert "terminated" in str(open_btn.tooltip).lower()

        table.move_cursor(row=0)
        table.focus()
        await wait_until(lambda: aws_mgr.query_one("#btn_aws_mgr_open", ActionButton).disabled is False)
        await pilot.press("enter")
        await wait_until(lambda: isinstance(app_demo.screen, ServerActionsScreen) and app_demo.screen.is_mounted)
        real = app_demo.connection_instance(app_demo.screen._instance)
        assert real["id"] == "i-example-1"


@pytest.mark.asyncio
async def test_aws_create_empty_key_hint_refresh_and_dismiss_triggers_manager_reload() -> None:
    from servonaut.screens.aws_create import AWSCreateScreen
    from servonaut.screens.aws_manager import AWSManagerScreen

    app = _make_cloud_host(AWSManagerScreen)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, AWSManagerScreen) and app.screen.is_mounted)
        mgr = app.screen
        await wait_until(lambda: len(mgr._instances) == 2)
        refresh_calls: list[bool] = []
        mgr._refresh = lambda *, update_fleet=False: refresh_calls.append(update_fleet)

        key_calls = 0

        async def _list_keys(_region: str):
            nonlocal key_calls
            key_calls += 1
            if key_calls == 1:
                return []
            return [{"key_name": "fresh-key", "key_pair_id": "key-999", "fingerprint": "aa:bb"}]

        app.aws_service.list_key_pairs = _list_keys

        mgr.action_new()
        await wait_until(lambda: isinstance(app.screen, AWSCreateScreen) and app.screen.is_mounted)
        wizard = app.screen
        await wait_until(
            lambda: bool(wizard.query("#btn_aws_refresh_keys"))
            and wizard.query_one("#btn_aws_refresh_keys", Button).display is True
        )
        assert wizard.query_one("#aws_keys_hint", Static).display is True

        wizard.query_one("#btn_aws_refresh_keys", Button).press()
        await wait_until(lambda: wizard.query_one("#aws_keys_hint", Static).display is False)
        assert wizard.query_one("#btn_aws_refresh_keys", Button).display is False
        assert [kp["key_name"] for kp in wizard._key_pairs] == ["fresh-key"]

        wizard.dismiss(True)
        await wait_until(lambda: app.screen is mgr and refresh_calls == [True])


@pytest.mark.asyncio
async def test_ssh_key_pickers_policy_demo_refusal_and_inline_create_flows() -> None:
    from servonaut.screens._ssh_key_sources import VaultPublicKeyPickerModal
    from servonaut.screens.hetzner_create import HetznerCreateScreen
    from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen
    from servonaut.screens.ovh_cloud_create import OVHCloudCreateScreen
    from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen
    from servonaut.services.vault.command_service import VaultCommandService

    pub_line = _sample_ed25519_public_line("deploy@example.com")
    vault_pub_line = _sample_ed25519_public_line("vault@example.com")

    app = _make_cloud_host(HetznerCreateScreen)
    app.ssh_service = MagicMock(spec=SSHService)
    app.ssh_service.list_public_keys.return_value = [{
        "path": "/tmp/id_ed25519.pub",
        "name": "id_ed25519",
        "filename": "id_ed25519.pub",
        "key_type": "ssh-ed25519",
        "fingerprint": "SHA256:localfp",
        "comment": "deploy@example.com",
        "public_key": pub_line,
    }]
    vault_svc = MagicMock(spec=VaultCommandService)
    vault_svc.is_unlocked = True
    vault_svc.vault_choices = AsyncMock(return_value=[
        {"vault_id": "v1", "label": "Personal Vault", "kind": "personal"},
    ])
    vault_svc.ssh_key_choices = AsyncMock(return_value=[
        {"item_id": "k1", "label": "ops-key · SHA256:vfp", "name": "ops-key", "fingerprint": "SHA256:vfp"},
    ])
    vault_svc.get_ssh_public_key = AsyncMock(return_value={
        "item_id": "k1",
        "name": "ops-key",
        "public_key": vault_pub_line,
        "fingerprint": "SHA256:vfp",
    })
    app.vault_command_service = vault_svc

    registered_keys = [{"id": 1, "name": "default-key", "fingerprint": "aa:bb"}]
    async def _dynamic_hetzner_keys():
        return list(registered_keys)
    async def _create_hetzner_key(name: str, public_key: str):
        entry = {"id": "99", "name": name, "fingerprint": "SHA256:newfp", "public_key": public_key}
        registered_keys.append(entry)
        return entry
    app.hetzner_service.list_ssh_keys = _dynamic_hetzner_keys
    app.hetzner_service.create_ssh_key = _create_hetzner_key

    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, HetznerCreateScreen) and app.screen.is_mounted)
        wizard = app.screen
        await wait_until(lambda: len(wizard._ssh_keys) > 0)

        wizard.query_one("#btn_hetzner_register_key", Button).press()
        await wait_until(lambda: isinstance(app.screen, HetznerSSHKeysScreen) and app.screen.is_mounted)
        keys_screen = app.screen
        await wait_until(
            lambda: bool(keys_screen.query("#hetzner_ssh_add_form"))
            and not keys_screen.query_one("#hetzner_ssh_add_form").has_class("hidden")
        )

        # Select local .pub entry fills pubkey & blank name
        local_sel = keys_screen.query_one("#hetzner_ssh_select_local_pub", Select)
        local_sel.value = "/tmp/id_ed25519.pub"
        await wait_until(lambda: keys_screen.query_one("#hetzner_ssh_input_public_key", Input).value == pub_line)
        assert keys_screen.query_one("#hetzner_ssh_input_name", Input).value == "id_ed25519"

        # Clear name and pick from VaultPublicKeyPickerModal (uses own-server vault_choices() policy)
        keys_screen.query_one("#hetzner_ssh_input_name", Input).value = ""
        keys_screen.query_one("#btn_hetzner_ssh_pick_vault", Button).press()
        await wait_until(lambda: isinstance(app.screen, VaultPublicKeyPickerModal) and app.screen.is_mounted)
        modal = app.screen
        await wait_until(
            lambda: bool(modal.query("#vault_pubkey_vault"))
            and modal.query_one("#vault_pubkey_vault", Select).value == "v1"
        )
        vault_svc.vault_choices.assert_awaited_once_with()
        await wait_until(lambda: len(modal._keys) == 1 and bool(modal.query("#vault_pubkey_item")))
        modal.query_one("#vault_pubkey_item", Select).value = "k1"
        await wait_until(lambda: modal.query_one("#vault_pubkey_confirm", Button).disabled is False)
        modal.query_one("#vault_pubkey_confirm", Button).press()
        await wait_until(
            lambda: app.screen is keys_screen
            and keys_screen.query_one("#hetzner_ssh_input_public_key", Input).value == vault_pub_line
            and keys_screen.query_one("#hetzner_ssh_input_name", Input).value == "ops-key"
        )

        # Save + Back returns added key name and reloads + selects it in HetznerCreateScreen
        keys_screen.query_one("#btn_hetzner_ssh_save", Button).press()
        await wait_until(lambda: any(k.get("name") == "ops-key" for k in keys_screen._keys))
        keys_screen.action_back()
        await wait_until(lambda: app.screen is wizard)
        tbl = wizard.query_one("#hetzner_keys_table")
        await wait_until(
            lambda: len(wizard._ssh_keys) == tbl.row_count
            and 0 <= tbl.cursor_row < len(wizard._ssh_keys)
            and wizard._ssh_keys[tbl.cursor_row].get("name") == "ops-key"
        )

    # OVHCloudCreateScreen -> #btn_ovh_register_key -> OVHSSHKeysScreen -> #btn_ovh_ssh_pick_vault
    vault_svc.vault_choices.reset_mock()
    app_ovh = _make_cloud_host(OVHCloudCreateScreen)
    app_ovh.ssh_service = MagicMock(spec=SSHService)
    app_ovh.ssh_service.list_public_keys.return_value = [{
        "path": "/tmp/id_ed25519.pub",
        "name": "id_ed25519",
        "filename": "id_ed25519.pub",
        "key_type": "ssh-ed25519",
        "fingerprint": "SHA256:localfp",
        "comment": "deploy@example.com",
        "public_key": pub_line,
    }]
    app_ovh.vault_command_service = vault_svc
    async with app_ovh.run_test(size=(160, 50)) as pilot:
        ovh_wizard = await wait_for_screen_ready(
            app_ovh, OVHCloudCreateScreen, required=("#btn_ovh_register_key",),
        )
        await wait_until(lambda: bool(ovh_wizard._project_id))
        ovh_wizard.query_one("#btn_ovh_register_key", Button).press()
        await wait_until(lambda: isinstance(app_ovh.screen, OVHSSHKeysScreen) and app_ovh.screen.is_mounted)
        ovh_keys = app_ovh.screen
        await wait_until(
            lambda: bool(ovh_keys.query("#add_key_form"))
            and not ovh_keys.query_one("#add_key_form").has_class("hidden")
        )
        assert ovh_keys.query_one("#btn_ovh_ssh_pick_vault", Button).display is True
        ovh_keys.query_one("#ovh_ssh_select_local_pub", Select).value = "/tmp/id_ed25519.pub"
        await wait_until(lambda: ovh_keys.query_one("#input_public_key", Input).value == pub_line)
        assert ovh_keys.query_one("#input_key_name", Input).value == "id_ed25519"

        ovh_keys.query_one("#input_key_name", Input).value = ""
        ovh_keys.query_one("#btn_ovh_ssh_pick_vault", Button).press()
        await wait_until(lambda: isinstance(app_ovh.screen, VaultPublicKeyPickerModal) and app_ovh.screen.is_mounted)
        ovh_modal = app_ovh.screen
        await wait_until(
            lambda: bool(ovh_modal.query("#vault_pubkey_vault"))
            and ovh_modal.query_one("#vault_pubkey_vault", Select).value == "v1"
        )
        await wait_until(lambda: len(ovh_modal._keys) == 1)
        ovh_modal.query_one("#vault_pubkey_item", Select).value = "k1"
        await wait_until(lambda: ovh_modal.query_one("#vault_pubkey_confirm", Button).disabled is False)
        ovh_modal.query_one("#vault_pubkey_confirm", Button).press()
        await wait_until(
            lambda: app_ovh.screen is ovh_keys
            and ovh_keys.query_one("#input_public_key", Input).value == vault_pub_line
        )

    # Without vault_command_service, vault picker button is hidden; demo mode refuses local .pub autofill & resets to Select.NULL
    app_demo = _make_cloud_host(lambda: HetznerSSHKeysScreen(open_add_form=True), demo=True)
    app_demo.vault_command_service = None
    app_demo.ssh_service = MagicMock(spec=SSHService)
    app_demo.ssh_service.list_public_keys.return_value = [{
        "path": "/tmp/id_ed25519.pub",
        "name": "id_ed25519",
        "filename": "id_ed25519.pub",
        "key_type": "ssh-ed25519",
        "fingerprint": "SHA256:localfp",
        "comment": "deploy@example.com",
        "public_key": pub_line,
    }]
    async with app_demo.run_test(size=(160, 50)) as pilot:
        hk = await wait_for_screen_ready(
            app_demo,
            HetznerSSHKeysScreen,
            required=("#hetzner_ssh_add_form", "#btn_hetzner_ssh_pick_vault", "#hetzner_ssh_select_local_pub"),
        )
        await wait_until(
            lambda: not hk.query_one("#hetzner_ssh_add_form").has_class("hidden")
            and bool(hk._local_pub_keys)
        )
        assert hk.query_one("#btn_hetzner_ssh_pick_vault", Button).display is False
        sel = hk.query_one("#hetzner_ssh_select_local_pub", Select)
        sel.value = "/tmp/id_ed25519.pub"
        await wait_until(lambda: sel.value is Select.NULL)
        assert hk.query_one("#hetzner_ssh_input_public_key", Input).value == ""
        assert hk.query_one("#hetzner_ssh_input_name", Input).value == ""


# ---------------------------------------------------------------------------
# Context-aware '?' help
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_help_topic_for_screen_and_context_jump() -> None:
    from textual.widgets import Tree
    from servonaut.screens.help import (
        _SCREEN_TOPICS,
        HelpScreen,
        build_help_text,
        topic_for_screen,
    )
    from servonaut.screens.hetzner_manager import HetznerManagerScreen
    from servonaut.screens.instance_list import InstanceListScreen

    # Every non-None slug in _SCREEN_TOPICS must resolve to a real heading in build_help_text().
    manual = build_help_text()
    headings = [line.lstrip("# ").strip() for line in manual.splitlines() if line.startswith("#")]
    assert len(headings) <= 20
    assert all(len(title) <= 36 for title in headings)

    from textual.widgets._markdown import TrackedSlugs
    slugs = TrackedSlugs()
    known_slugs = {slugs.slug(title) for title in headings}
    for cls_name, slug in _SCREEN_TOPICS.items():
        if slug is not None:
            assert slug in known_slugs, f"{cls_name} -> {slug!r} missing from help headings"

    assert topic_for_screen(SimpleNamespace()) is None

    app = _make_cloud_host(HetznerManagerScreen)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, HetznerManagerScreen) and app.screen.is_mounted)
        assert topic_for_screen(app.screen) == "cloud-providers"
        assert topic_for_screen(SimpleNamespace(__class__=InstanceListScreen)) is None

        await pilot.press("question_mark")
        await wait_until(lambda: isinstance(app.screen, HelpScreen) and app.screen.is_mounted)
        help_screen = app.screen
        await wait_until(lambda: bool(help_screen.query("#help_container")))
        viewer = help_screen.query_one("#help_container")
        await wait_until(lambda: viewer._topic_applied and viewer.scroll_y > 0)
        tree = help_screen.query_one("#help_topics Tree", Tree)
        assert tree.max_scroll_x == 0
        # Ensure top TOC labels needed by E2E checks remain drawn at 160x50
        toc_labels = [str(node.label) for node in _iter_tree_nodes(tree.root)]
        assert any("Servonaut — Help" in label for label in toc_labels)
        assert any("Instance list" in label for label in toc_labels)


def _iter_tree_nodes(root):
    for child in root.children:
        yield child
        yield from _iter_tree_nodes(child)


# ---------------------------------------------------------------------------
# Bitwarden vault gate, ref picker, and migration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_bw_vault_manager_gate_actions_login_upgrade_unlock_and_resume() -> None:
    from textual.widgets import DataTable
    from servonaut.screens.bw_unlock_modal import BwUnlockModal
    from servonaut.screens.bw_vault_manager import BwVaultManagerScreen
    from servonaut.screens.login import LoginScreen
    from servonaut.services.bw_session_service import BwAuthState, BwItemSummary

    # Signed-out gate -> Open login button pushes LoginScreen; returning refreshes gate
    app = _make_cloud_host(BwVaultManagerScreen)
    app.auth_service = MagicMock(spec=AuthService)
    app.auth_service.is_authenticated = False
    app.auth_service.current_user = None
    app.entitlement_guard = None
    app.bw_session_service = MagicMock(spec=BwSessionService)
    app.bw_ssh_config_service = None
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, BwVaultManagerScreen) and app.screen.is_mounted)
        mgr = app.screen
        await wait_until(lambda: mgr.query_one("#btn_bw_vault_login", ActionButton).display is True)
        gate_row = mgr.query_one("#bw_vault_mgr_gate_actions")
        login_btn = mgr.query_one("#btn_bw_vault_login", ActionButton)
        upgrade_btn = mgr.query_one("#btn_bw_vault_upgrade", ActionButton)
        unlock_btn = mgr.query_one("#btn_bw_vault_unlock", ActionButton)
        assert gate_row.display is True
        assert login_btn.display is True
        assert upgrade_btn.display is False
        assert unlock_btn.display is False

        await click_action(pilot, "#btn_bw_vault_login")
        await wait_until(lambda: isinstance(app.screen, LoginScreen) and app.screen.is_mounted)
        with patch.object(mgr, "_refresh") as refresh_mock:
            app.pop_screen()
            await wait_until(lambda: app.screen is mgr and refresh_mock.call_count >= 1)
        assert mgr._refresh_on_resume is False

    # Free-tier gate -> shows Open pricing (#btn_bw_vault_upgrade); warns honestly if browser fails to launch
    app_free = _make_cloud_host(BwVaultManagerScreen)
    app_free.entitlement_guard = _guard(False)
    app_free.bw_session_service = MagicMock(spec=BwSessionService)
    app_free.bw_ssh_config_service = None
    with patch("webbrowser.open", return_value=False) as web_open:
        async with app_free.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: isinstance(app_free.screen, BwVaultManagerScreen) and app_free.screen.is_mounted)
            mgr = app_free.screen
            await wait_until(lambda: mgr.query_one("#btn_bw_vault_upgrade", ActionButton).display is True)
            assert mgr.query_one("#btn_bw_vault_login", ActionButton).display is False
            await click_action(pilot, "#btn_bw_vault_upgrade")
            await wait_until(lambda: web_open.call_count == 1)
            assert any(
                "Open https://servonaut.dev/pricing in your browser." in m
                and kw.get("severity") == "warning"
                for m, kw in app_free.captured_notes
            )

    # Locked vault gate -> dismissed unlock shows Unlock Bitwarden; clicking it unlocks & loads items
    unlock_state = {"state": BwAuthState.LOCKED}

    async def _status():
        return unlock_state["state"]

    bw_svc = MagicMock(spec=BwSessionService)
    bw_svc.status = _status
    bw_svc.ensure_servonaut_folder = AsyncMock(return_value="folder-1")
    bw_svc.list_items = AsyncMock(
        return_value=[BwItemSummary(id="item-1", name="ops-key", type=5, has_ssh_key=True)]
    )
    bw_cfg_svc = MagicMock(spec=BwSshConfigService)
    bw_cfg_svc.get_personal_config = AsyncMock(return_value={})
    bw_cfg_svc.list_personal_instances = AsyncMock(return_value=[])

    app_locked = _make_cloud_host(BwVaultManagerScreen)
    app_locked.entitlement_guard = _guard(True)
    app_locked.bw_session_service = bw_svc
    app_locked.bw_ssh_config_service = bw_cfg_svc
    async with app_locked.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app_locked.screen, BwUnlockModal)
            and app_locked.screen.is_mounted
        )
        mgr = next(s for s in app_locked.screen_stack if isinstance(s, BwVaultManagerScreen))
        app_locked.screen.dismiss(False)
        await wait_until(lambda: app_locked.screen is mgr and not mgr._loading)
        assert mgr.query_one("#bw_vault_mgr_gate_actions").display is True
        assert mgr.query_one("#btn_bw_vault_login", ActionButton).display is False
        assert mgr.query_one("#btn_bw_vault_unlock", ActionButton).display is True

        unlock_state["state"] = BwAuthState.UNLOCKED
        await click_action(pilot, "#btn_bw_vault_unlock")
        await wait_until(lambda: not mgr._loading and len(mgr._rows) == 1)
        assert mgr.query_one("#bw_vault_mgr_gate_actions").display is False
        assert mgr.query_one("#bw_vault_mgr_table", DataTable).row_count == 1


@pytest.mark.asyncio
async def test_bw_vault_manager_edit_ref_zero_one_many_and_replace_existing() -> None:
    from textual.widgets import DataTable
    from servonaut.screens.bw_vault_manager import (
        BwVaultManagerScreen,
        _BwRefServerPickerModal,
    )
    from servonaut.screens.ssh_ref_editor import SshRefEditorModal
    from servonaut.services.bw_session_service import BwAuthState, BwItemSummary

    aws_0 = {"id": "i-example-0", "name": "api-0", "provider": "aws"}
    aws_1 = {"id": "i-example-1", "name": "web-1", "provider": "aws"}
    aws_2 = {"id": "i-example-2", "name": "web-2", "provider": "aws"}
    aws_3 = {"id": "i-example-3", "name": "db-1", "provider": "aws"}

    refs_by_inst = {
        ("aws", "i-example-1"): {
            "ssh_credential_ref": {
                "item_id": "item-many",
                "provider": "bitwarden",
                "collection_id": "col-1",
                "vault_url": "https://vault-old.example.com",
            },
        },
        ("aws", "i-example-2"): {
            "ssh_credential_ref": {"item_id": "item-many", "provider": "bitwarden"},
        },
        ("aws", "i-example-3"): {
            "ssh_credential_ref": {"item_id": "item-one", "provider": "bitwarden"},
        },
    }

    async def _get_ref(provider: str, inst_id: str):
        return refs_by_inst.get((provider, inst_id))

    bw_svc = MagicMock(spec=BwSessionService)
    bw_svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
    bw_svc.ensure_servonaut_folder = AsyncMock(return_value="folder-1")
    bw_svc.list_items = AsyncMock(
        return_value=[
            BwItemSummary(id="item-zero", name="fresh-bw-key", type=5, has_ssh_key=True),
            BwItemSummary(id="item-many", name="shared-bw-key", type=5, has_ssh_key=True),
            BwItemSummary(id="item-one", name="solo-bw-key", type=5, has_ssh_key=True),
        ]
    )
    bw_cfg_svc = MagicMock(spec=BwSshConfigService)
    bw_cfg_svc.get_personal_config = AsyncMock(return_value={"config": {"vault_url": "https://vault.example.com"}})
    bw_cfg_svc.list_personal_instances = AsyncMock(
        return_value=[
            {"provider": "aws", "instance_id": "i-example-1", "ssh_verify_status": "verified"},
            {"provider": "aws", "instance_id": "i-example-2", "ssh_verify_status": "unverified"},
            {"provider": "aws", "instance_id": "i-example-3", "ssh_verify_status": "verified"},
        ]
    )
    bw_cfg_svc.get_personal_instance_ref = AsyncMock(side_effect=_get_ref)

    app = _make_cloud_host(BwVaultManagerScreen)
    app.entitlement_guard = _guard(True)
    app.instances = [aws_0, aws_1, aws_2, aws_3]
    app.bw_session_service = bw_svc
    app.bw_ssh_config_service = bw_cfg_svc

    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, BwVaultManagerScreen) and app.screen.is_mounted)
        mgr = app.screen
        await wait_until(lambda: not mgr._loading and len(mgr._rows) == 3)
        table = mgr.query_one("#bw_vault_mgr_table", DataTable)

        # Row 0 (0 refs): attach mode picks i-example-0 -> ADD mode; picking i-example-1 -> EDIT mode replacing ref & keeping collection_id
        table.move_cursor(row=0)
        await wait_until(lambda: table.cursor_row == 0)
        mgr.action_edit_ref()
        await wait_until(
            lambda: isinstance(app.screen, _BwRefServerPickerModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#bw_ref_picker_confirm"))
        )
        picker = app.screen
        assert picker._mode == "attach"
        picker.query_one("#bw_ref_picker_confirm", Button).press()
        await wait_until(
            lambda: isinstance(app.screen, SshRefEditorModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#item_id"))
        )
        editor = app.screen
        assert editor._edit_mode is False
        assert editor._existing_ref is None
        assert editor.query_one("#item_id", Input).value == "item-zero"
        assert "fresh-bw-key" in _static_text(editor.query_one("#ssh_ref_selected", Static))
        await wait_until(lambda: editor.query_one("#vault_url", Input).value == "https://vault.example.com")
        editor.action_cancel()
        await wait_until(lambda: app.screen is mgr)

        # Attach item-zero onto i-example-1 (already has item-many) -> preserves EDIT mode, clears old collection_id & vault_url
        with patch.object(app, "notify") as notify_mock:
            mgr.action_edit_ref()
            await wait_until(
                lambda: isinstance(app.screen, _BwRefServerPickerModal)
                and app.screen.is_mounted
                and bool(app.screen.query("#bw_ref_picker_select"))
            )
            picker2 = app.screen
            idx_ex1 = next(i for i, srv in enumerate(picker2._servers) if srv["id"] == "i-example-1")
            picker2.query_one("#bw_ref_picker_select", Select).value = idx_ex1
            picker2.query_one("#bw_ref_picker_confirm", Button).press()
            await wait_until(
                lambda: isinstance(app.screen, SshRefEditorModal)
                and app.screen.is_mounted
                and bool(app.screen.query("#item_id"))
            )
            ed_replace = app.screen
            assert ed_replace._edit_mode is True
            assert ed_replace.query_one("#item_id", Input).value == "item-zero"
            assert ed_replace.query_one("#collection_id", Input).value == ""
            await wait_until(
                lambda: ed_replace.query_one("#vault_url", Input).value == "https://vault.example.com"
            )
            assert ed_replace.query_one("#delete_btn", Button).display is True
            assert any("already has a Bitwarden key" in str(call.args[0]) for call in notify_mock.call_args_list)
            ed_replace.action_cancel()
            await wait_until(lambda: app.screen is mgr)

        # Row 1 (>1 refs): picker in manage mode lists only the 2 referencing servers; same item preserves collection/vault
        table.move_cursor(row=1)
        await wait_until(lambda: table.cursor_row == 1)
        mgr.action_edit_ref()
        await wait_until(
            lambda: isinstance(app.screen, _BwRefServerPickerModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#bw_ref_picker_confirm"))
        )
        picker_many = app.screen
        assert picker_many._mode == "manage"
        assert [srv["id"] for srv in picker_many._servers] == ["i-example-1", "i-example-2"]
        picker_many.query_one("#bw_ref_picker_select", Select).value = 0
        picker_many.query_one("#bw_ref_picker_confirm", Button).press()
        await wait_until(
            lambda: isinstance(app.screen, SshRefEditorModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#item_id"))
        )
        editor_many = app.screen
        assert editor_many._edit_mode is True
        assert editor_many._instance["id"] == "i-example-1"
        assert editor_many.query_one("#collection_id", Input).value == "col-1"
        assert editor_many.query_one("#vault_url", Input).value == "https://vault-old.example.com"
        editor_many.action_cancel()
        await wait_until(lambda: app.screen is mgr)

        # Row 2 (1 ref): fast path opens SshRefEditorModal directly without _BwRefServerPickerModal
        table.move_cursor(row=2)
        await wait_until(lambda: table.cursor_row == 2)
        mgr.action_edit_ref()
        await wait_until(
            lambda: isinstance(app.screen, SshRefEditorModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#item_id"))
        )
        assert app.screen._edit_mode is True
        assert app.screen._instance["id"] == "i-example-3"
        await wait_until(lambda: app.screen.query_one("#vault_url", Input).value == "https://vault.example.com")
        app.screen.action_cancel()
        await wait_until(lambda: app.screen is mgr)


@pytest.mark.asyncio
async def test_bw_ref_editor_initial_item_demo_mode_redacts_and_leaves_secret_blank() -> None:
    from servonaut.screens.ssh_ref_editor import SshRefEditorModal

    class _EditorHost(ServonautApp):
        def __init__(self) -> None:
            super().__init__()
            self.demo_mode = True
            self.redaction_service = RedactionService()

        def on_mount(self, event: events.Mount) -> None:
            event.prevent_default()
            self.push_screen(
                SshRefEditorModal(
                    {"id": "i-example-1", "name": "web-1", "provider": "aws"},
                    existing_ref={"ssh_credential_ref": {"item_id": "old-id", "collection_id": "real-col", "vault_url": "https://vault.example.com"}},
                    initial_item_id="bw-item-real-uuid",
                    initial_item_name="prod-ssh-key",
                )
            )

        async def on_unmount(self, event: events.Unmount) -> None:
            event.prevent_default()

    app = _EditorHost()
    async with app.run_test(size=(120, 40)) as pilot:
        await wait_until(lambda: isinstance(app.screen, SshRefEditorModal) and app.screen.is_mounted)
        modal = app.screen
        assert modal._edit_mode is True
        assert modal.query_one("#item_id", Input).value == ""
        assert modal.query_one("#collection_id", Input).value == ""
        assert modal.query_one("#vault_url", Input).value == ""
        selected_text = _static_text(modal.query_one("#ssh_ref_selected", Static))
        assert "prod-ssh-key" not in selected_text
        assert "bw-item-real-uuid" not in selected_text


@pytest.mark.asyncio
async def test_bw_vault_manager_migrate_to_vault_preselects_and_picks_target() -> None:
    from servonaut.screens.bw_vault_manager import (
        BwVaultManagerScreen,
        _VaultTargetPickerModal,
    )
    from servonaut.screens.vault import VaultScreen
    from servonaut.screens.vault_import_modal import VaultImportModal
    from servonaut.services.bw_session_service import BwAuthState, BwItemSummary
    from servonaut.services.vault.command_service import VaultCommandService

    bw_items = [
        BwItemSummary(id="item-1", name="key-one", type=5, has_ssh_key=True, fingerprint="SHA256:fp1"),
        BwItemSummary(id="item-2", name="key-two", type=5, has_ssh_key=True, fingerprint="SHA256:fp2"),
        BwItemSummary(id="item-dup", name="dup-key", type=5, has_ssh_key=True, fingerprint="SHA256:dup"),
    ]
    bw_svc = MagicMock(spec=BwSessionService)
    bw_svc.status = AsyncMock(return_value=BwAuthState.UNLOCKED)
    bw_svc.ensure_servonaut_folder = AsyncMock(return_value="folder-1")
    bw_svc.list_items = AsyncMock(return_value=bw_items)

    # Unavailable vault pushes VaultScreen
    app_unavail = _make_cloud_host(BwVaultManagerScreen)
    app_unavail.entitlement_guard = _guard(True)
    app_unavail.vault_available = False
    app_unavail.vault_command_service = None
    app_unavail.bw_session_service = bw_svc
    app_unavail.bw_ssh_config_service = None
    async with app_unavail.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_unavail.screen, BwVaultManagerScreen) and app_unavail.screen.is_mounted)
        mgr = app_unavail.screen
        await wait_until(lambda: not mgr._loading)
        pushed_vault: list[object] = []
        app_unavail.push_screen = lambda scr, *a, **kw: pushed_vault.append(scr)
        mgr.action_migrate_to_vault()
        await wait_until(lambda: len(pushed_vault) == 1)
        assert isinstance(pushed_vault[0], VaultScreen)

    # Single writable vault -> opens VaultImportModal with initial_source="bitwarden" & preselected key
    vault_svc_one = MagicMock(spec=VaultCommandService)
    vault_svc_one.vault_choices = AsyncMock(return_value=[{"vault_id": "v-personal", "label": "Personal", "kind": "personal"}])
    vault_svc_one.stored_keys = AsyncMock(return_value={"SHA256:dup": {"item_id": "v-old", "name": "dup"}})
    app_one = _make_cloud_host(BwVaultManagerScreen)
    app_one.entitlement_guard = _guard(True)
    app_one.vault_available = True
    app_one.vault_command_service = vault_svc_one
    app_one.bw_session_service = bw_svc
    app_one.bw_ssh_config_service = None
    async with app_one.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_one.screen, BwVaultManagerScreen) and app_one.screen.is_mounted)
        mgr = app_one.screen
        await wait_until(lambda: not mgr._loading and len(mgr._rows) == 3)
        await click_action(pilot, "#btn_bw_vault_migrate")
        await wait_until(
            lambda: isinstance(app_one.screen, VaultImportModal)
            and app_one.screen.is_mounted
            and bool(app_one.screen.query("#vault_import_confirm"))
        )
        modal = app_one.screen
        await wait_until(lambda: len(modal._bw_items) == 3 and not modal._loading)
        assert modal._vault_id == "v-personal"
        assert modal._initial_source == "bitwarden"
        assert modal._allow_break_glass is False
        assert modal._team_vault is False
        assert modal._picker().selected == [0]
        modal.action_cancel()
        await wait_until(lambda: app_one.screen is mgr)

    # Multiple writable vaults -> _VaultTargetPickerModal chooses 2nd vault then opens VaultImportModal
    vault_svc_many = MagicMock(spec=VaultCommandService)
    vault_svc_many.vault_choices = AsyncMock(
        return_value=[
            {"vault_id": "v-personal", "label": "Personal", "kind": "personal"},
            {"vault_id": "v-team", "label": "Ops team", "kind": "team"},
        ]
    )
    vault_svc_many.stored_keys = AsyncMock(return_value={})
    app_many = _make_cloud_host(BwVaultManagerScreen)
    app_many.entitlement_guard = _guard(True)
    app_many.vault_available = True
    app_many.vault_command_service = vault_svc_many
    app_many.bw_session_service = bw_svc
    app_many.bw_ssh_config_service = None
    async with app_many.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_many.screen, BwVaultManagerScreen) and app_many.screen.is_mounted)
        mgr = app_many.screen
        await wait_until(lambda: not mgr._loading and len(mgr._rows) == 3)
        await pilot.press("m")
        await wait_until(
            lambda: isinstance(app_many.screen, _VaultTargetPickerModal)
            and app_many.screen.is_mounted
            and bool(app_many.screen.query("#bw_vault_target_confirm"))
        )
        picker = app_many.screen
        picker.query_one("#bw_vault_target_select", Select).value = 1
        picker.query_one("#bw_vault_target_confirm", Button).press()
        await wait_until(
            lambda: isinstance(app_many.screen, VaultImportModal)
            and app_many.screen.is_mounted
            and bool(app_many.screen.query("#vault_import_confirm"))
        )
        modal = app_many.screen
        # Not loading is also true before the loading begins: wait for what it brings.
        await wait_until(lambda: len(modal._bw_items) == 3 and not modal._loading)
        assert modal._vault_id == "v-team"
        assert modal._allow_break_glass is False
        assert modal._team_vault is True
        modal.action_cancel()
        await wait_until(lambda: app_many.screen is mgr)


@pytest.mark.asyncio
async def test_vault_screen_break_glass_import_gating_names_and_bind_skip() -> None:
    from textual.widgets import DataTable
    from unittest.mock import create_autospec

    from servonaut.screens.vault import VaultScreen
    from servonaut.screens.vault_import_modal import VaultImportModal
    from servonaut.services.vault.command_service import VaultCommandService

    vault_svc = create_autospec(VaultCommandService, instance=True)
    vault_svc.has_existing_identity = True
    vault_svc.status.return_value = {
        "remote": {"identity": {"identity_id": "id-1", "trust_status": "confirmed"}},
        "local_identity": "local-id",
        "fingerprint": "SHA256:me",
    }
    vault_svc.unlock_existing_identity.return_value = False
    vault_svc.can_create_personal_vault.return_value = False
    vault_svc.drain_device_pending_events.return_value = []
    vault_svc.records_new_host_keys.return_value = True
    vault_svc.list_vaults.return_value = [
        {
            "vault_id": "v-team", "kind": "team", "name": "Ops team",
            "team": {"slug": "ops", "name": "Ops"},
            "my_role": "owner", "my_grant": {"version": 1},
            "permissions": {"grant": True}, "counts": {"items": 1},
        },
        {
            "vault_id": "v-member", "kind": "team", "name": "Member team",
            "team": {"slug": "members", "name": "Members"},
            "my_role": "member", "my_grant": {"version": 1},
            "permissions": {"grant": False}, "counts": {"items": 1},
        },
        {
            "vault_id": "v-personal", "kind": "personal", "name": "Personal",
            "team": None, "my_role": "owner", "my_grant": {"version": 1},
            "permissions": {"grant": True}, "counts": {"items": 0},
        },
    ]
    vault_svc.add_holder_names.side_effect = lambda vaults: vaults
    vault_svc.list_items.return_value = {
        "data": [{
            "item_id": "bg-1", "type": "break_glass", "revision": 1,
            "public_fingerprint": "SHA256:bgkey", "bound_server_ids": [], "deleted_at": None,
        }]
    }
    vault_svc.ssh_key_choices.return_value = [
        {"item_id": "bg-1", "name": "Emergency CA Root", "label": "Emergency CA Root", "fingerprint": "SHA256:bgkey"}
    ]

    app = _make_cloud_host(VaultScreen)
    app.vault_available = True
    app.vault_command_service = vault_svc
    app.bw_session_service = None
    app.auth_service = SimpleNamespace(
        is_authenticated=True,
        has_feature=lambda feature: feature in {"personal_vault", "team_vault", "ssh_ca"},
    )

    async with app.run_test(size=(160, 50)):
        await wait_until(lambda: isinstance(app.screen, VaultScreen) and app.screen.is_mounted)
        vs = app.screen
        await wait_until(lambda: len(vs._vaults) == 3 and not vs._busy_work)

        pushed: list[tuple[object, object]] = []
        orig_push = app.push_screen

        def _capture_import(screen, callback=None):
            if isinstance(screen, VaultImportModal):
                pushed.append((screen, callback))
                return None
            return orig_push(screen, callback)

        app.push_screen = _capture_import  # type: ignore[method-assign]

        # Row 0 (team owner + ssh_ca) passes allow_break_glass=True;
        # Row 1 (team member) and Row 2 (personal) pass allow_break_glass=False;
        # missing ssh_ca also forces allow_break_glass=False for team owner.
        table = vs.query_one("#vault_table", DataTable)
        vault_svc.others_can_read = AsyncMock(side_effect=lambda vault_id: vault_id != "v-personal")

        async def open_import(row: int) -> None:
            expected = len(pushed) + 1
            table.move_cursor(row=row)
            vs.action_import()
            await wait_until(lambda: len(pushed) == expected and not vs._busy_work)

        for row in (0, 1, 2):
            await open_import(row)
        app.auth_service = SimpleNamespace(is_authenticated=True, has_feature=lambda _f: False)
        await open_import(0)
        assert len(pushed) == 4
        assert [call[0]._allow_break_glass for call in pushed] == [True, False, False, False]
        # Rows 0, 1 and 3 are team vaults; row 2 is personal.
        assert [call[0]._team_vault for call in pushed] == [True, True, False, True]

        # _refresh_imported_vault_metadata skips server-binding offers for break_glass imports
        vs._offer_imported_bitwarden_binding = AsyncMock()
        await vs._refresh_imported_vault_metadata(
            "v-team",
            1,
            0,
            [
                {"vault_item_id": "bg-1", "source": "ssh", "source_ref": "id_bg", "type": "break_glass"},
                {"vault_item_id": "bg-2", "source": "bitwarden", "source_ref": "bw-1", "type": "break_glass"},
            ],
        )
        vs._offer_imported_bitwarden_binding.assert_not_awaited()
        assert vs._next_action != "vault_bind_key"

        # _load_items requests include_break_glass=True and displays decrypted name
        await vs._load_items("v-team")
        vault_svc.ssh_key_choices.assert_awaited_with(
            vault_id="v-team", name_limit=None, include_break_glass=True,
        )
        assert "Emergency CA Root" in str(vs._item_name_cell(vs._items[0]))

        # Team owner can open break-glass deletion review with CA consequence warning; member cannot.
        vault_svc.ssh_key_usage.reset_mock()
        vault_svc.ssh_key_usage.return_value = {
            "team_servers": [], "own_servers": [], "unchecked": [], "unchecked_targets": [],
            "other_members": {"members": 0, "servers": 0}, "can_unbind": False,
            "type": "break_glass", "name": "Emergency CA Root", "fingerprint": "SHA256:bgkey",
        }
        vault_svc.delete_ssh_key.reset_mock()
        vault_svc.delete_ssh_key.return_value = {"item_id": "bg-1", "deleted": True}
        confirmed: list[object] = []

        async def _confirm_delete(screen):
            confirmed.append(screen)
            return True

        with patch.object(app, "push_screen_wait", side_effect=_confirm_delete):
            await vs._load_items("v-member")
            vs.query_one("#vault_table", DataTable).move_cursor(row=0)
            vs.action_delete_key()
            await wait_until(lambda: any("owner or admin" in m for m, _kw in app.captured_notes))
            assert not confirmed

            await vs._load_items("v-team")
            vs.query_one("#vault_table", DataTable).move_cursor(row=0)
            vs.action_delete_key()
            await wait_until(lambda: len(confirmed) == 1)
            vault_svc.ssh_key_usage.assert_awaited_once_with(
                vault_id="v-team", item_id="bg-1", servers=[], allow_break_glass=True,
            )
            vault_svc.delete_ssh_key.assert_awaited_once_with(
                vault_id="v-team", item_id="bg-1", servers=[], allow_break_glass=True,
            )
        assert confirmed[0]._title == "Delete break-glass key"
        assert any("authorized_keys" in item for item in confirmed[0]._consequences)


# ---------------------------------------------------------------------------
# ServerActionsScreen clarity, bridges, and power cards
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_server_actions_ban_ip_blank_and_bitwarden_key_copy() -> None:
    from servonaut.screens._vault_bind import resolve_bw_ssh_key_path
    from servonaut.screens.ip_ban import IPBanScreen
    from servonaut.screens.server_actions import ServerActionsScreen
    from servonaut.services.bw_errors import BwItemNotFoundError
    from servonaut.services.bw_session_service import BwAuthState

    aws_row = {
        "id": "i-example-1",
        "name": "web-1",
        "type": "t3.micro",
        "state": "running",
        "public_ip": "1.1.1.1",
        "region": "us-east-1",
    }
    app = _make_cloud_host(lambda: ServerActionsScreen(aws_row))
    app.ip_ban_service = MagicMock(spec=IPBanService)
    app.ip_ban_service.get_configs.return_value = []
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
        sa = app.screen
        bw_btn = sa.query_one("#btn_manage_ssh_ref", ActionButton)
        assert bw_btn.words == "Bitwarden key"
        assert bw_btn._short == "BW key"

        # Ban IP… leaves prefill empty instead of pre-filling server's own public_ip
        sa.action_action_8()
        await wait_until(lambda: isinstance(app.screen, IPBanScreen) and app.screen.is_mounted)
        ban = app.screen
        assert ban._prefill_ip == ""
        assert ban._prefill_real_ip == ""
        app.pop_screen()
        await wait_until(lambda: app.screen is sa)

    # _vault_bind.py error copy references Bitwarden key / Secrets instead of Settings
    fake_app = SimpleNamespace(
        demo_mode=False,
        redaction_service=None,
        bw_session_service=SimpleNamespace(
            status=AsyncMock(return_value=BwAuthState.UNLOCKED),
            session=lambda: "tok",
        ),
        notify=MagicMock(),
    )
    with patch("servonaut.services.bw_resolver.BwResolver") as resolver_cls:
        resolver_cls.return_value.resolve_ssh_key.side_effect = BwItemNotFoundError("missing")
        result = await resolve_bw_ssh_key_path(fake_app, "missing-uuid")
    assert result is None
    err_msg = fake_app.notify.call_args.args[0]
    assert "Bitwarden key" in err_msg
    assert "Secrets" in err_msg
    assert "re-register via Settings" not in err_msg

    # ServerActionsScreen missing item_id notice omits Settings
    app2 = _make_cloud_host(lambda: ServerActionsScreen(aws_row))
    async with app2.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app2.screen, ServerActionsScreen) and app2.screen.is_mounted)
        sa2 = app2.screen
        sa2._ssh_ref_resolver = AsyncMock(return_value=MagicMock())
        resolved_stub = SimpleNamespace(source="personal", item_id="")
        with patch(
            "servonaut.services.ssh_ref_resolver.resolve_target",
            AsyncMock(return_value=(aws_row, resolved_stub)),
        ):
            with sa2._busy.running("Connecting…") as job:
                await sa2._resolve_and_launch_ssh(job)
        msg = next((m for m, _ in app2.captured_notes if "Bitwarden key" in m), "")
        assert "Bitwarden key" in msg
        assert "Settings" not in msg


@pytest.mark.asyncio
async def test_server_actions_local_key_prefill_demo_direct_ssh_and_shared_hide() -> None:
    from servonaut.screens.key_management import KeyManagementScreen
    from servonaut.screens.server_actions import ServerActionsScreen

    aws_row = {
        "id": "i-example-1",
        "name": "web-1",
        "type": "t3.micro",
        "state": "running",
        "public_ip": "1.1.1.1",
        "region": "us-east-1",
    }

    def _wire_ssh(app_obj):
        svc = MagicMock(spec=SSHService)
        svc.list_available_keys.return_value = []
        svc.check_key_permissions.return_value = True
        svc.check_ssh_agent.return_value = False
        app_obj.ssh_service = svc

    # Normal mode: Local key… opens KeyManagementScreen with target_instance_id pre-filled
    app = _make_cloud_host(lambda: ServerActionsScreen(aws_row), demo=False)
    app.instances = [aws_row]
    _wire_ssh(app)
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
        sa = app.screen
        await click_action(pilot, "#btn_local_key")
        await wait_until(
            lambda: isinstance(app.screen, KeyManagementScreen)
            and app.screen.is_mounted
            and bool(app.screen.query("#input_mapping_instance"))
        )
        km = app.screen
        assert km.query_one("#input_mapping_instance", Input).value == "i-example-1"
        km.action_back()
        await wait_until(lambda: app.screen is sa)

    # Demo mode: does NOT pre-fill real instance ID
    demo_redactor = RedactionService()
    shown_row = demo_redactor.redact_instance(dict(aws_row))
    app_demo = _make_cloud_host(lambda: ServerActionsScreen(shown_row), demo=True)
    app_demo.redaction_service = demo_redactor
    app_demo._instances_pristine = [dict(aws_row)]
    app_demo.instances = [shown_row]
    _wire_ssh(app_demo)
    async with app_demo.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_demo.screen, ServerActionsScreen) and app_demo.screen.is_mounted)
        app_demo.screen.action_local_key()
        await wait_until(
            lambda: isinstance(app_demo.screen, KeyManagementScreen)
            and app_demo.screen.is_mounted
            and bool(app_demo.screen.query("#input_mapping_instance"))
        )
        assert app_demo.screen._target_instance_id is None
        assert app_demo.screen.query_one("#input_mapping_instance", Input).value == ""

    # Shared team server OR row with direct ssh_key hides Local key… button and blocks action_local_key
    shared_row = {**aws_row, "is_shared": True, "team_slug": "ops"}
    direct_key_row = {
        "id": "101",
        "name": "hz-web-1",
        "type": "cx22",
        "state": "running",
        "public_ip": "9.9.9.9",
        "region": "fsn1",
        "is_hetzner": True,
        "ssh_key": "~/.ssh/custom_ed25519",
    }
    for blocked_row in (shared_row, direct_key_row):
        app_blocked = _make_cloud_host(lambda r=blocked_row: ServerActionsScreen(r), demo=False)
        _wire_ssh(app_blocked)
        async with app_blocked.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: isinstance(app_blocked.screen, ServerActionsScreen) and app_blocked.screen.is_mounted)
            sa_blocked = app_blocked.screen
            assert sa_blocked.query_one("#btn_local_key", ActionButton).display is False
            with patch.object(app_blocked, "push_screen") as push_mock:
                sa_blocked.action_local_key()
            push_mock.assert_not_called()
            assert app_blocked.screen is sa_blocked


@pytest.mark.asyncio
async def test_server_actions_custom_edit_rename_and_delete_lifecycle(tmp_path) -> None:
    from servonaut.config.schema import CustomServer
    from servonaut.screens.custom_servers import CustomServersScreen
    from servonaut.screens.server_actions import ServerActionsScreen
    from servonaut.services.custom_server_service import CustomServerService

    cfg_mgr = ConfigManager(tmp_path / "config.json")
    cs_svc = CustomServerService(cfg_mgr)
    srv = CustomServer(name="my-box", host="10.20.30.40", username="root", provider="OVH")
    cs_svc.add_server(srv)
    row = cs_svc.to_instance_dict(srv)

    # Non-custom row does not expose edit_custom_server
    aws_row = {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "running", "region": "us-east-1"}
    app_aws = _make_cloud_host(lambda: ServerActionsScreen(aws_row))
    async with app_aws.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_aws.screen, ServerActionsScreen) and app_aws.screen.is_mounted)
        assert not app_aws.screen.query("#btn_edit_server_details")
        assert app_aws.screen.check_action("edit_custom_server", ()) is False

    # Custom row mounts Edit server… (shortcut 'e'), opens CustomServersScreen directly in edit form,
    # refreshes on rename, and pops if deleted.
    app = _make_cloud_host(lambda: ServerActionsScreen(row))
    app.config_manager = cfg_mgr
    app.custom_server_service = cs_svc
    app.instances = [row]
    ssh_svc = MagicMock(spec=SSHService)
    ssh_svc.list_available_keys.return_value = []
    ssh_svc.check_key_permissions.return_value = True
    app.ssh_service = ssh_svc
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
        sa = app.screen
        assert sa.check_action("edit_custom_server", ()) is True
        assert sa.query_one("#btn_edit_server_details", ActionButton).display is True

        await pilot.press("e")
        await wait_until(
            lambda: isinstance(app.screen, CustomServersScreen)
            and app.screen.is_mounted
            and bool(app.screen.query("#input_name"))
        )
        cs = app.screen
        assert cs.query_one("#add_form").display is True
        assert cs.query_one("#input_name", Input).value == "my-box"

        # Rename & save directly in CustomServersScreen -> returning updates ServerActionsScreen
        cs.query_one("#input_name", Input).value = "my-box-renamed"
        await click_action(pilot, "#btn_save_server")
        await wait_until(lambda: cs._last_saved_name == "my-box-renamed")
        cs.action_back()
        await wait_until(
            lambda: app.screen is sa
            and "my-box-renamed" in str(sa.query_one("#server_context", Static).render())
        )

        # Re-open edit form and delete server -> returning pops ServerActionsScreen
        await click_action(pilot, "#btn_edit_server_details")
        await wait_until(
            lambda: isinstance(app.screen, CustomServersScreen)
            and app.screen.is_mounted
            and bool(app.screen.query("#input_name"))
        )
        cs2 = app.screen
        cs_svc.remove_server("my-box-renamed")
        app.instances = []
        cs2._last_saved_name = None
        # Back does what the form's Cancel does, also when the form was opened
        # from the server page: it closes the form and stays on the screen.
        cs2.action_back()
        await wait_until(lambda: not cs2.query_one("#add_form").display)
        assert app.screen is cs2
        cs2.action_back()
        await wait_until(lambda: app.screen is not cs2)
        await wait_until(lambda: app.screen is not sa)


@pytest.mark.asyncio
async def test_server_actions_card_placement_and_state_buttons() -> None:
    from servonaut.screens.server_actions import ServerActionsScreen

    # OVH: db_creds in #sa-diagnostics before ban_ip; Reinstall OS last in #sa-provider
    ovh_row = {
        "id": "proj-1/inst-1",
        "name": "ovh-web-1",
        "type": "d2-2",
        "state": "running",
        "provider_type": "cloud",
        "public_ip": "8.8.8.8",
        "region": "GRA7",
        "is_ovh": True,
    }
    app_ovh = _make_cloud_host(lambda: ServerActionsScreen(ovh_row))
    async with app_ovh.run_test(size=(160, 50)) as _pilot:
        await wait_until(
            lambda: isinstance(app_ovh.screen, ServerActionsScreen)
            and app_ovh.screen.is_mounted
            and bool(app_ovh.screen.query("#btn_ovh_reinstall"))
        )
        sa = app_ovh.screen
        assert [b.id for b in sa.query("#card_memory ActionButton")] == ["btn_memory", "btn_findings"]
        assert [b.id for b in sa.query("#sa-diagnostics ActionButton")] == [
            "btn_logs", "btn_ai_analysis", "btn_scan", "btn_db_creds", "btn_ban_ip",
        ]
        assert [b.id for b in sa.query("#sa-provider ActionButton")][-1] == "btn_ovh_reinstall"

    # AWS stopped, stopping (transitional), and terminated visibility/disabled rules
    for state_val, exp_start_dis, exp_stop_dis, exp_provider_vis in (
        ("stopped", False, True, True),
        ("stopping", True, True, True),
        ("terminated", True, True, False),
    ):
        row = {"id": "i-example-2", "name": "db-1", "type": "t3.small", "state": state_val, "region": "us-east-1"}
        app_state = _make_cloud_host(lambda r=row: ServerActionsScreen(r))
        async with app_state.run_test(size=(160, 50)) as _pilot:
            await wait_until(lambda: isinstance(app_state.screen, ServerActionsScreen) and app_state.screen.is_mounted)
            sa = app_state.screen
            if not exp_provider_vis:
                assert not sa.query("#sa-provider")
            else:
                await wait_until(lambda: bool(sa.query("#btn_power_start")))
                start_btn = sa.query_one("#btn_power_start", ActionButton)
                stop_btn = sa.query_one("#btn_power_stop", ActionButton)
                reboot_btn = sa.query_one("#btn_power_reboot", ActionButton)
                assert start_btn.has_class("-primary") is (state_val == "stopped")
                assert start_btn.disabled is exp_start_dis
                assert stop_btn.disabled is exp_stop_dis
                assert reboot_btn.disabled is True


async def _focus_and_click_action(pilot, selector: str) -> None:
    """Scroll *selector* into view, focus it, then click it through click_action."""
    btn = pilot.app.screen.query_one(selector, Button)
    btn.scroll_visible(animate=False, immediate=True)
    btn.focus(scroll_visible=False)
    await pilot.pause()
    await click_action(pilot, selector)


@pytest.mark.asyncio
async def test_server_actions_aws_power_lifecycle() -> None:
    from servonaut.screens._demo_resolve import replace_instances
    from servonaut.screens.power_confirm import PowerActionConfirmModal
    from servonaut.screens.server_actions import ServerActionsScreen

    aws_running = {
        "id": "i-example-1",
        "name": "web-1",
        "type": "t3.micro",
        "state": "running",
        "public_ip": "1.1.1.1",
        "region": "us-east-1",
    }
    app_aws = _make_cloud_host(lambda: ServerActionsScreen(aws_running))
    app_aws.instances = [aws_running]
    app_aws._instances_pristine = [dict(aws_running)]
    app_aws._cfg.power_poll_interval_seconds = 0.0
    app_aws._cfg.power_poll_timeout_seconds = 0.05
    app_aws.aws_service.start_instance = AsyncMock()
    app_aws.aws_service.stop_instance = AsyncMock()
    app_aws.aws_service.reboot_instance = AsyncMock()
    app_aws.aws_service.get_instance_state = AsyncMock(
        side_effect=["stopping", "stopped", "pending", "running", "running"]
    )

    async with app_aws.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app_aws.screen, ServerActionsScreen)
            and app_aws.screen.is_mounted
            and bool(app_aws.screen.query("#btn_power_stop"))
        )
        sa = app_aws.screen

        # Each poll may read up to ten times (see _ReadCountClock); a settled state ends it first.
        with (
            _ReadCountClock(app_aws.aws_service.get_instance_state).installed(),
            patch.object(sa, "_power_poll_bounds", return_value=(0.0, 10.0)),
        ):
            # Button press -> PowerActionConfirmModal with No focused; declining sends zero provider calls
            await _focus_and_click_action(pilot, "#btn_power_stop")
            await wait_until(lambda: isinstance(app_aws.screen, PowerActionConfirmModal) and app_aws.screen.is_mounted)
            assert app_aws.focused is app_aws.screen.query_one("#btn_power_confirm_no", Button)
            await pilot.press("enter")
            await wait_until(lambda: app_aws.screen is sa)
            app_aws.aws_service.stop_instance.assert_not_awaited()

            # Confirmed Stop polls stopping -> stopped
            await wait_until(lambda: not sa.query_one("#btn_power_stop", ActionButton).has_class("-active"))
            await _focus_and_click_action(pilot, "#btn_power_stop")
            await wait_until(lambda: isinstance(app_aws.screen, PowerActionConfirmModal) and app_aws.screen.is_mounted)
            await click_action(pilot, "#btn_power_confirm_yes")
            await wait_until(lambda: app_aws.aws_service.stop_instance.await_count == 1 and sa._instance["state"] == "stopped")
            assert app_aws.screen is sa
            assert sa.query_one("#btn_power_start", ActionButton).disabled is False

            # Start holds buttons across demo toggle & resize while waiting on start_instance
            hold_gate = asyncio.Event()

            async def _slow_start(_id: str, _reg: str):
                await hold_gate.wait()

            app_aws.aws_service.start_instance = AsyncMock(side_effect=_slow_start)
            await _focus_and_click_action(pilot, "#btn_power_start")
            await wait_until(lambda: app_aws.aws_service.start_instance.await_count == 1)
            assert sa.query_one("#btn_power_start", ActionButton).disabled is True
            assert sa.query_one("#btn_power_stop", ActionButton).disabled is True
            app_aws.action_toggle_demo()
            await pilot.resize_terminal(140, 44)
            assert sa.query_one("#btn_power_start", ActionButton).disabled is True
            assert sa.query_one("#btn_power_stop", ActionButton).disabled is True
            app_aws.action_toggle_demo()
            assert sa.query_one("#btn_power_start", ActionButton).disabled is True
            hold_gate.set()
            await wait_until(lambda: sa._instance["state"] == "running" and not sa._busy.holds("#btn_power_start"))
            await wait_until(lambda: not sa.query_one("#btn_power_reboot", ActionButton).disabled)
            assert sa.query_one("#btn_power_stop", ActionButton).disabled is False

            # Reboot confirms and completes via poll
            await _focus_and_click_action(pilot, "#btn_power_reboot")
            await wait_until(lambda: isinstance(app_aws.screen, PowerActionConfirmModal) and app_aws.screen.is_mounted)
            await click_action(pilot, "#btn_power_confirm_yes")
            await wait_until(lambda: app_aws.aws_service.reboot_instance.await_count == 1 and not sa._busy.holds("#btn_power_reboot"))

            # replace_instances updates app.instances and triggers on_fleet_refreshed -> hides #sa-provider when terminated
            terminated_copy = {**aws_running, "state": "terminated"}
            replace_instances(app_aws, "aws", [terminated_copy])
            await wait_until(lambda: sa._instance.get("state") == "terminated")
            assert sa.query_one("#sa-provider").display is False


@pytest.mark.asyncio
async def test_server_actions_hetzner_power_lifecycle() -> None:
    from servonaut.screens.server_actions import ServerActionsScreen

    # Hetzner "off" status enables Start; Stop calls shutdown (not power_off) and reports progress when still running
    hz_off = {
        "id": "101",
        "name": "hz-web-1",
        "type": "cx22",
        "state": "off",
        "public_ip": "9.9.9.9",
        "region": "fsn1",
        "is_hetzner": True,
    }
    app_hz = _make_cloud_host(lambda: ServerActionsScreen(hz_off))
    app_hz._cfg.power_poll_interval_seconds = 0.0
    app_hz._cfg.power_poll_timeout_seconds = 0.01
    app_hz.hetzner_service.power_on = AsyncMock(return_value=True)
    app_hz.hetzner_service.shutdown = AsyncMock(return_value=True)
    app_hz.hetzner_service.power_off = AsyncMock(return_value=True)
    app_hz.hetzner_service.reboot = AsyncMock(return_value=True)
    app_hz.hetzner_service.fetch_server_status = AsyncMock(return_value="running")

    async with app_hz.run_test(size=(160, 50)) as _pilot:
        await wait_until(
            lambda: isinstance(app_hz.screen, ServerActionsScreen)
            and app_hz.screen.is_mounted
            and bool(app_hz.screen.query("#btn_power_start"))
        )
        sa = app_hz.screen
        assert sa.query_one("#btn_power_start", ActionButton).disabled is False
        assert sa.query_one("#btn_power_stop", ActionButton).disabled is True

        # Start calls power_on -> observes running
        await sa._run_power_action("start")
        app_hz.hetzner_service.power_on.assert_awaited_once_with("101")
        assert sa._instance["state"] == "running"

        # Stop calls graceful shutdown (NOT power_off); exhausted poll reports in-progress, never faked "stopped"
        with (
            patch.object(sa, "_power_poll_bounds", return_value=(0.01, 0.03)),
            patch("servonaut.screens.server_actions.confirm_power_action", AsyncMock(return_value=True)),
        ):
            await sa._run_power_action("stop")
        app_hz.hetzner_service.shutdown.assert_awaited_once_with("101")
        app_hz.hetzner_service.power_off.assert_not_awaited()
        assert sa._instance["state"] == "running"
        assert any("still in progress (running)" in m for m, _ in app_hz.captured_notes)

        # Reboot calls reboot -> observes running
        with patch("servonaut.screens.server_actions.confirm_power_action", AsyncMock(return_value=True)):
            await sa._run_power_action("reboot")
        app_hz.hetzner_service.reboot.assert_awaited_once_with("101")


@pytest.mark.asyncio
async def test_server_actions_power_account_audit_and_shared_refusal() -> None:
    from servonaut.screens.power_confirm import PowerActionConfirmModal
    from servonaut.screens.server_actions import ServerActionsScreen
    from servonaut.services.accounts.registry import UnknownAccountError
    from servonaut.services.aws_audit import AWSAuditLogger

    aws_running = {
        "id": "i-example-1",
        "name": "web-1",
        "type": "t3.micro",
        "state": "running",
        "public_ip": "1.1.1.1",
        "region": "us-east-1",
    }
    app_err = _make_cloud_host(lambda: ServerActionsScreen(aws_running))
    app_err.instances = [aws_running]
    app_err._instances_pristine = [dict(aws_running)]
    app_err.aws_service.stop_instance = AsyncMock()
    app_err.aws_service.get_instance_state = AsyncMock(side_effect=["stopping", "stopped"])
    audit_mock = MagicMock(spec=AWSAuditLogger)
    audit_mock.log_action.side_effect = OSError("disk read-only")
    app_err.aws_audit = audit_mock

    async with app_err.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app_err.screen, ServerActionsScreen)
            and app_err.screen.is_mounted
            and bool(app_err.screen.query("#btn_power_stop"))
        )
        sa = app_err.screen

        # UnknownAccountError refuses BEFORE opening confirm dialog
        with patch("servonaut.screens.server_actions.row_service", side_effect=UnknownAccountError("bad account")):
            await _focus_and_click_action(pilot, "#btn_power_stop")
            await wait_until(lambda: any("bad account" in m for m, _ in app_err.captured_notes))
            assert app_err.screen is sa
            app_err.aws_service.stop_instance.assert_not_awaited()

        # on_fleet_refreshed refuses to rebind own row to a shared row with matching id
        app_err.instances = [{**aws_running, "state": "stopped", "is_shared": True, "provider": "aws"}]
        sa.on_fleet_refreshed()
        assert sa._instance is aws_running
        assert sa._instance["state"] == "running"
        app_err.instances = [aws_running]

        # Confirmed Stop completes even when aws_audit.log_action raises; polls stopping -> stopped
        with (
            _ReadCountClock(app_err.aws_service.get_instance_state).installed(),
            patch.object(sa, "_power_poll_bounds", return_value=(0.0, 10.0)),
        ):
            await wait_until(lambda: not sa.query_one("#btn_power_stop", ActionButton).has_class("-active"))
            await _focus_and_click_action(pilot, "#btn_power_stop")
            await wait_until(lambda: isinstance(app_err.screen, PowerActionConfirmModal) and app_err.screen.is_mounted)
            await click_action(pilot, "#btn_power_confirm_yes")
            await wait_until(
                lambda: app_err.aws_service.stop_instance.await_count == 1 and sa._instance["state"] == "stopped"
            )
        assert app_err.screen is sa
        assert sa.query_one("#btn_power_start", ActionButton).disabled is False
        assert audit_mock.log_action.call_count == 1


@pytest.mark.asyncio
async def test_server_actions_power_failure_paths_and_shared_row_refusal(tmp_path) -> None:
    from servonaut.screens.server_actions import ServerActionsScreen
    from servonaut.services.aws_audit import AWSAuditLogger

    # 1. Provider power error: surfaces error toast, skips audit log, re-enables buttons
    row_err = {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "running", "region": "us-east-1"}
    app_err = _make_cloud_host(lambda: ServerActionsScreen(row_err))
    app_err._cfg.power_poll_interval_seconds = 0.0
    app_err._cfg.power_poll_timeout_seconds = 9999.0
    app_err.aws_service.stop_instance = AsyncMock(side_effect=RuntimeError("EC2 request rejected"))
    app_err.aws_audit = MagicMock(spec=AWSAuditLogger)
    async with app_err.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_err.screen, ServerActionsScreen) and app_err.screen.is_mounted)
        sa = app_err.screen
        assert sa._power_poll_bounds() == (0.2, 300.0)
        warnings = ConfigManager(tmp_path / "validate-cfg.json")._validate(app_err._cfg)
        assert any("power_poll_interval_seconds" in w for w in warnings)
        assert any("power_poll_timeout_seconds" in w for w in warnings)
        with patch("servonaut.screens.server_actions.confirm_power_action", AsyncMock(return_value=True)):
            await sa._run_power_action("stop")
        app_err.aws_audit.log_action.assert_not_called()
        assert sa.query_one("#btn_power_stop", ActionButton).disabled is False
        assert any("EC2 request rejected" in m and kw.get("severity") == "error" for m, kw in app_err.captured_notes)

    # 2. State read raises after accepted stop: audit IS written before poll, retries until deadline, toast honest
    row_poll_err = {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "running", "region": "us-east-1"}
    app_poll = _make_cloud_host(lambda: ServerActionsScreen(row_poll_err))
    app_poll.aws_service.stop_instance = AsyncMock()
    app_poll.aws_service.get_instance_state = AsyncMock(side_effect=RuntimeError("describe failed"))
    app_poll.aws_audit = MagicMock(spec=AWSAuditLogger)
    async with app_poll.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_poll.screen, ServerActionsScreen) and app_poll.screen.is_mounted)
        sa = app_poll.screen
        reads = app_poll.aws_service.get_instance_state
        with (
            # The deadline is three reads away (see _ReadCountClock).
            _ReadCountClock(reads).installed(),
            patch.object(sa, "_power_poll_bounds", return_value=(0.01, 3.0)),
            patch("servonaut.screens.server_actions.confirm_power_action", AsyncMock(return_value=True)),
        ):
            await sa._run_power_action("stop")
        app_poll.aws_audit.log_action.assert_called_once()
        assert reads.await_count == 3
        assert sa._instance["state"] == "running"
        assert any("still in progress; the instance list will update on refresh." in m for m, _ in app_poll.captured_notes)

    # 2b. Mid-poll transient error retries cleanly, and Hetzner Start re-polls raw "off" -> "starting" -> "running"
    row_retry = {
        "id": "101", "name": "hz-web-1", "type": "cx22", "state": "stopped",
        "public_ip": "9.9.9.9", "region": "fsn1", "is_hetzner": True,
    }
    app_retry = _make_cloud_host(lambda: ServerActionsScreen(row_retry))
    app_retry.hetzner_service.power_on = AsyncMock(return_value=True)
    app_retry.hetzner_service.fetch_server_status = AsyncMock(
        side_effect=[RuntimeError("blip"), "off", "starting", "running"]
    )
    async with app_retry.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_retry.screen, ServerActionsScreen) and app_retry.screen.is_mounted)
        sa = app_retry.screen
        reads = app_retry.hetzner_service.fetch_server_status
        # Room for ten reads: "running" on the fourth must end the poll by itself.
        with _ReadCountClock(reads).installed(), patch.object(sa, "_power_poll_bounds", return_value=(0.01, 10.0)):
            await sa._run_power_action("start")
        assert reads.await_count == 4
        assert sa._instance["state"] == "running"
        assert sa.query_one("#btn_power_stop", ActionButton).disabled is False

    # 2c. Pushing a real transitional card triggers one background read even if on_screen_resume is bypassed,
    # dedupes across mount/resume, and re-syncs again when a pushed overlay dismisses.
    from textual.screen import ModalScreen, Screen

    row_mount = {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "stopping", "region": "us-east-1"}
    app_mount = _make_cloud_host(lambda: Screen())
    app_mount.aws_service.get_instance_state = AsyncMock(return_value="stopped")
    with patch.object(ServerActionsScreen, "on_screen_resume", lambda self: None):
        async with app_mount.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: app_mount.screen.is_mounted)
            app_mount.push_screen(ServerActionsScreen(row_mount))
            await wait_until(
                lambda: isinstance(app_mount.screen, ServerActionsScreen)
                and app_mount.screen.is_mounted
                and row_mount["state"] == "stopped"
                and app_mount.screen.query_one("#btn_power_start", ActionButton).disabled is False
            )
            app_mount.aws_service.get_instance_state.assert_awaited_once_with("i-example-1", "us-east-1")

    row_trans = {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "stopping", "region": "us-east-1"}
    app_trans = _make_cloud_host(lambda: Screen())

    async def _slow_stopped(*_args) -> str:
        await asyncio.sleep(0.02)
        return "stopped"

    app_trans.aws_service.get_instance_state = AsyncMock(side_effect=_slow_stopped)
    async with app_trans.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app_trans.screen.is_mounted)
        app_trans.push_screen(ServerActionsScreen(row_trans))
        await wait_until(
            lambda: isinstance(app_trans.screen, ServerActionsScreen)
            and app_trans.screen.is_mounted
            and row_trans["state"] == "stopped"
            and app_trans.screen.query_one("#btn_power_start", ActionButton).disabled is False
        )
        assert app_trans.aws_service.get_instance_state.await_count == 1
        sa = app_trans.screen
        sa._instance["state"] = "pending"
        app_trans.aws_service.get_instance_state = AsyncMock(return_value="running")
        overlay = ModalScreen()
        app_trans.push_screen(overlay)
        await wait_until(lambda: app_trans.screen is overlay and overlay.is_mounted)
        overlay.dismiss(None)
        await wait_until(
            lambda: app_trans.screen is sa
            and row_trans["state"] == "running"
            and not sa.query_one("#btn_power_stop", ActionButton).disabled
        )
        assert app_trans.aws_service.get_instance_state.await_count == 1

    # 3. Shared row hides #sa-provider and refuses power triggers before spawning any worker or provider call
    shared_aws = {
        "id": "i-example-1", "name": "shared-web", "type": "t3.micro",
        "state": "running", "region": "us-east-1", "is_shared": True,
    }
    app_shared = _make_cloud_host(lambda: ServerActionsScreen(shared_aws))
    app_shared.aws_service.stop_instance = AsyncMock()
    async with app_shared.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_shared.screen, ServerActionsScreen) and app_shared.screen.is_mounted)
        sa_shared = app_shared.screen
        assert not sa_shared.query("#sa-provider")
        with patch.object(sa_shared, "run_worker") as rw_mock:
            sa_shared._trigger_power_action("stop")
        rw_mock.assert_not_called()
        app_shared.aws_service.stop_instance.assert_not_awaited()
