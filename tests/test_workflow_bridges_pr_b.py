"""Targeted tests for workflow bridges added in Wave 1 (Slices 1–5)."""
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


# ---------------------------------------------------------------------------
# Slice 4 (O2): Cloud provisioning loop, Open server, and public-key pickers
# ---------------------------------------------------------------------------


def _sample_ed25519_public_line(comment: str = "dev@example.invalid") -> str:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    pub = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
        .decode("ascii")
    )
    return f"{pub} {comment}"


def test_ssh_service_list_public_keys_parses_valid_and_skips_certs(tmp_path) -> None:
    from servonaut.config.manager import ConfigManager
    from servonaut.services.ssh_service import SSHService

    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    good_line = _sample_ed25519_public_line("alice@example.invalid")
    (ssh_dir / "id_ed25519.pub").write_text(f"# header\n{good_line}\n", encoding="utf-8")
    (ssh_dir / "id_ed25519-cert.pub").write_text(
        f"ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5 {good_line}\n",
        encoding="utf-8",
    )
    (ssh_dir / "broken.pub").write_text("not-a-valid-key\n", encoding="utf-8")
    (ssh_dir / "id_ed25519").write_text("PRIVATE\n", encoding="utf-8")

    svc = SSHService(ConfigManager(config_path=tmp_path / "cfg.json"))
    svc._ssh_dir = ssh_dir

    entries = svc.list_public_keys()
    assert len(entries) == 1
    entry = entries[0]
    assert entry["name"] == "id_ed25519"
    assert entry["filename"] == "id_ed25519.pub"
    assert entry["key_type"] == "ssh-ed25519"
    assert entry["fingerprint"].startswith("SHA256:")
    assert entry["comment"] == "alice@example.invalid"
    assert entry["public_key"] == good_line


@pytest.mark.asyncio
async def test_vault_command_service_readable_vaults_and_get_ssh_public_key() -> None:
    from servonaut.services.vault.command_service import VaultCommandService

    svc = object.__new__(VaultCommandService)
    svc.list_vaults = AsyncMock(return_value=[
        {"vault_id": "v-personal", "name": "Personal", "kind": "personal", "my_grant": {"role": "owner"}},
        {"vault_id": "v-team-ro", "name": "Ops Team", "kind": "team", "team": {"slug": "ops"}, "my_grant": {"role": "reader"}},
        {"vault_id": "v-pending", "name": "Pending", "kind": "team", "team": {"slug": "eng"}, "my_grant": None},
    ])
    svc.own_server_key_refusal = lambda v: "team key refused on own servers" if v.get("kind") == "team" else None

    own_only = await svc.vault_choices()
    assert [c["vault_id"] for c in own_only] == ["v-personal"]

    all_readable = await svc.vault_choices(include_all_readable=True)
    assert [c["vault_id"] for c in all_readable] == ["v-personal", "v-team-ro"]

    payload = {
        "name": "deploy-key",
        "public_key": _sample_ed25519_public_line("ops@example.invalid"),
        "private_key_openssh": "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n-----END OPENSSH PRIVATE KEY-----",
    }
    svc.items = SimpleNamespace(
        get_item=AsyncMock(return_value={
            "item_id": "item-1",
            "type": "ssh_key",
            "public_fingerprint": "SHA256:testfp",
        }),
        read_item=MagicMock(return_value=payload),
    )
    svc.vaults = SimpleNamespace(get_vault=AsyncMock(return_value={"vault_id": "v-team-ro"}))

    public = await svc.get_ssh_public_key(vault_id="v-team-ro", item_id="item-1")
    assert public == {
        "item_id": "item-1",
        "name": "deploy-key",
        "public_key": public["public_key"],
        "fingerprint": "SHA256:testfp",
    }
    assert "private_key_openssh" not in public
    assert payload == {}


class _PrBCloudApp(App):
    """Lightweight host reusing ServonautApp dispatch without cloud or startup workers."""


def _make_cloud_host(initial_factory, *, demo: bool = False):
    from textual import events
    from servonaut.app import ServonautApp
    from servonaut.services.redaction_service import RedactionService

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
            self.config_manager = SimpleNamespace(
                get=lambda: self._cfg, save=MagicMock(), update=MagicMock(),
            )
            self.demo_mode = demo
            self.redaction_service = RedactionService()
            self.connection_service = SimpleNamespace(resolve_profile=lambda _inst: None)
            self.instances = []
            self._instances_pristine = []
            self.cache_service = SimpleNamespace(
                is_fresh=lambda: True, get_age=lambda: None, load_any=lambda: [],
            )
            self.aws_service = SimpleNamespace(
                fetch_instances_cached=AsyncMock(return_value=[dict(r) for r in aws_rows]),
                list_regions=AsyncMock(return_value=["us-east-1"]),
                list_amis=AsyncMock(return_value=[
                    {"image_id": "ami-1", "name": "Linux", "architecture": "x86_64", "virtualization_type": "hvm", "creation_date": "2026-01-01"},
                ]),
                list_instance_types=AsyncMock(return_value=[
                    {"instance_type": "t3.micro", "vcpus": 2, "memory_mib": 1024},
                ]),
                list_key_pairs=AsyncMock(return_value=[{"key_name": "ops", "key_pair_id": "kp-1", "fingerprint": "aa:bb"}]),
                list_subnets=AsyncMock(return_value=[{"subnet_id": "subnet-1", "vpc_id": "vpc-1", "cidr_block": "10.0.0.0/24"}]),
                list_security_groups=AsyncMock(return_value=[{"group_id": "sg-1", "group_name": "default", "vpc_id": "vpc-1"}]),
                run_instances=AsyncMock(),
                last_fetch_error=None,
            )
            self.ovh_cloud_service = SimpleNamespace(
                list_regions=AsyncMock(return_value=["GRA7"]),
                list_flavors=AsyncMock(return_value=[{"id": "flv-1", "name": "d2-2", "region": "GRA7", "available": True, "vcpus": 1, "ram": 2, "disk": 25}]),
                list_images=AsyncMock(return_value=[{"id": "img-1", "name": "Debian 12", "os_type": "linux", "min_disk": 10, "region": "GRA7"}]),
                list_ssh_keys=AsyncMock(return_value=[{"id": "k1", "name": "ops"}]),
                create_ssh_key=AsyncMock(),
                add_ssh_key=AsyncMock(),
                delete_ssh_key=AsyncMock(),
            )
            self.ovh_service = SimpleNamespace(
                fetch_instances_cached=AsyncMock(return_value=[dict(r) for r in ovh_rows]),
                cloud=self.ovh_cloud_service,
                last_fetch_error=None,
            )
            self.hetzner_service = SimpleNamespace(
                fetch_instances_cached=AsyncMock(return_value=[dict(r) for r in hetzner_rows]),
                list_server_types=AsyncMock(return_value=[{"name": "cx22", "cores": 2, "memory_gb": 4, "disk_gb": 40, "architecture": "x86"}]),
                list_images=AsyncMock(return_value=[{"id": 1, "name": "Ubuntu 24.04", "architecture": "x86"}]),
                list_locations=AsyncMock(return_value=[{"name": "fsn1", "city": "Falkenstein", "country": "DE"}]),
                list_ssh_keys=AsyncMock(return_value=[{"id": 1, "name": "default-key", "fingerprint": "aa:bb"}]),
                create_ssh_key=AsyncMock(return_value={"id": 2, "name": "ops-key"}),
                delete_ssh_key=AsyncMock(),
                create_server=AsyncMock(),
                last_fetch_error=None,
            )

        def on_mount(self, event: events.Mount) -> None:
            event.prevent_default()
            self.push_screen(initial_factory())

        async def on_unmount(self, event: events.Unmount) -> None:
            event.prevent_default()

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
async def test_manager_open_server_and_demo_mode_sync() -> None:
    from textual.widgets import DataTable
    from servonaut.screens.aws_manager import AWSManagerScreen
    from servonaut.screens.hetzner_manager import HetznerManagerScreen
    from servonaut.screens.ovh_manager import OVHManagerScreen
    from servonaut.screens.server_actions import ServerActionsScreen

    # Normal mode: OVH 'o' and Hetzner Enter open ServerActionsScreen with real row.
    for screen_cls, table_id, expected_provider_key, trigger_key in (
        (OVHManagerScreen, "ovh_mgr_table", "is_ovh", "o"),
        (HetznerManagerScreen, "hetzner_mgr_table", "is_hetzner", "enter"),
    ):
        app = _make_cloud_host(screen_cls)
        async with app.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: isinstance(app.screen, screen_cls) and app.screen.is_mounted)
            mgr = app.screen
            await wait_until(lambda: bool(mgr.query(f"#{table_id}")) and mgr.query_one(f"#{table_id}", DataTable).row_count > 0)
            mgr.query_one(f"#{table_id}", DataTable).focus()
            await pilot.press(trigger_key)
            await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
            assert app.screen._instance.get(expected_provider_key) is True

    # Demo mode AWS: terminated row disables Open; live row syncs app.instances & opens ServerActionsScreen.
    app_demo = _make_cloud_host(AWSManagerScreen, demo=True)
    async with app_demo.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_demo.screen, AWSManagerScreen) and app_demo.screen.is_mounted)
        aws_mgr = app_demo.screen
        await wait_until(lambda: bool(aws_mgr.query("#aws_mgr_table")) and aws_mgr.query_one("#aws_mgr_table", DataTable).row_count == 2)

        aws_mgr._instances[1]["state"] = "terminated"
        table = aws_mgr.query_one("#aws_mgr_table", DataTable)
        table.move_cursor(row=1)
        await pilot.pause()
        open_btn = aws_mgr.query_one("#btn_aws_mgr_open", ActionButton)
        assert open_btn.disabled is True
        assert "terminated" in str(open_btn.tooltip).lower()

        table.move_cursor(row=0)
        table.focus()
        await pilot.pause()
        assert aws_mgr.query_one("#btn_aws_mgr_open", ActionButton).disabled is False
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
async def test_ssh_key_pickers_and_inline_create_registration() -> None:
    from servonaut.screens._ssh_key_sources import VaultPublicKeyPickerModal
    from servonaut.screens.hetzner_create import HetznerCreateScreen
    from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen
    from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen
    from servonaut.services.ssh_service import SSHService

    pub_line = _sample_ed25519_public_line("deploy@example.invalid")
    vault_pub_line = _sample_ed25519_public_line("vault@example.invalid")

    app = _make_cloud_host(HetznerCreateScreen)
    app.ssh_service = MagicMock(spec=SSHService)
    app.ssh_service.list_public_keys.return_value = [{
        "path": "/tmp/id_ed25519.pub",
        "name": "id_ed25519",
        "filename": "id_ed25519.pub",
        "key_type": "ssh-ed25519",
        "fingerprint": "SHA256:localfp",
        "comment": "deploy@example.invalid",
        "public_key": pub_line,
    }]
    app.vault_command_service = SimpleNamespace(
        is_unlocked=True,
        vault_choices=AsyncMock(return_value=[
            {"vault_id": "v1", "label": "Personal Vault", "kind": "personal"},
        ]),
        ssh_key_choices=AsyncMock(return_value=[
            {"item_id": "k1", "label": "ops-key · SHA256:vfp", "name": "ops-key", "fingerprint": "SHA256:vfp"},
        ]),
        get_ssh_public_key=AsyncMock(return_value={
            "item_id": "k1",
            "name": "ops-key",
            "public_key": vault_pub_line,
            "fingerprint": "SHA256:vfp",
        }),
    )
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
        await pilot.pause()
        assert keys_screen.query_one("#hetzner_ssh_input_public_key", Input).value == pub_line
        assert keys_screen.query_one("#hetzner_ssh_input_name", Input).value == "id_ed25519"

        # Clear name and pick from VaultPublicKeyPickerModal
        keys_screen.query_one("#hetzner_ssh_input_name", Input).value = ""
        keys_screen.query_one("#btn_hetzner_ssh_pick_vault", Button).press()
        await wait_until(lambda: isinstance(app.screen, VaultPublicKeyPickerModal) and app.screen.is_mounted)
        modal = app.screen
        await wait_until(
            lambda: bool(modal.query("#vault_pubkey_vault"))
            and modal.query_one("#vault_pubkey_vault", Select).value == "v1"
        )
        await wait_until(lambda: len(modal._keys) == 1)
        modal.query_one("#vault_pubkey_item", Select).value = "k1"
        await pilot.pause()
        modal.query_one("#vault_pubkey_confirm", Button).press()
        await wait_until(lambda: app.screen is keys_screen)
        assert keys_screen.query_one("#hetzner_ssh_input_public_key", Input).value == vault_pub_line
        assert keys_screen.query_one("#hetzner_ssh_input_name", Input).value == "ops-key"

        # Save + Back returns added key name and reloads + selects it in HetznerCreateScreen
        keys_screen.query_one("#btn_hetzner_ssh_save", Button).press()
        await wait_until(lambda: any(k.get("name") == "ops-key" for k in keys_screen._keys))
        keys_screen.action_back()
        await wait_until(lambda: app.screen is wizard)
        await wait_until(lambda: any(k.get("name") == "ops-key" for k in wizard._ssh_keys))
        tbl = wizard.query_one("#hetzner_keys_table")
        assert wizard._ssh_keys[tbl.cursor_row]["name"] == "ops-key"

    # Also verify OVHSSHKeysScreen opens add form with local selector directly
    app_ovh = _make_cloud_host(lambda: OVHSSHKeysScreen(open_add_form=True))
    app_ovh.ssh_service = MagicMock(spec=SSHService)
    app_ovh.ssh_service.list_public_keys.return_value = [{
        "path": "/tmp/id_ed25519.pub",
        "name": "id_ed25519",
        "filename": "id_ed25519.pub",
        "key_type": "ssh-ed25519",
        "fingerprint": "SHA256:localfp",
        "comment": "deploy@example.invalid",
        "public_key": pub_line,
    }]
    async with app_ovh.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_ovh.screen, OVHSSHKeysScreen) and app_ovh.screen.is_mounted)
        ovh_keys = app_ovh.screen
        await wait_until(
            lambda: bool(ovh_keys.query("#add_key_form"))
            and not ovh_keys.query_one("#add_key_form").has_class("hidden")
        )
        ovh_keys.query_one("#ovh_ssh_select_local_pub", Select).value = "/tmp/id_ed25519.pub"
        await pilot.pause()
        assert ovh_keys.query_one("#input_public_key", Input).value == pub_line
        assert ovh_keys.query_one("#input_key_name", Input).value == "id_ed25519"


# ---------------------------------------------------------------------------
# Slice 5 (O8): Context-aware '?' help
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
# Wave 2 — Slice 6 (§5.C.1b): Bitwarden vault gate, ref picker & migration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_bw_vault_manager_gate_actions_login_and_unlock() -> None:
    from textual.widgets import DataTable
    from servonaut.screens.bw_unlock_modal import BwUnlockModal
    from servonaut.screens.bw_vault_manager import BwVaultManagerScreen
    from servonaut.screens.login import LoginScreen
    from servonaut.services.bw_session_service import BwAuthState, BwItemSummary

    # Signed-out gate -> Open login button pushes LoginScreen
    app = _make_cloud_host(BwVaultManagerScreen)
    app.entitlement_guard = None
    app.bw_session_service = MagicMock()
    app.bw_ssh_config_service = None
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, BwVaultManagerScreen) and app.screen.is_mounted)
        mgr = app.screen
        await pilot.pause()
        gate_row = mgr.query_one("#bw_vault_mgr_gate_actions")
        login_btn = mgr.query_one("#btn_bw_vault_login", ActionButton)
        unlock_btn = mgr.query_one("#btn_bw_vault_unlock", ActionButton)
        assert gate_row.display is True
        assert login_btn.display is True
        assert unlock_btn.display is False

        pushed: list[object] = []
        app.push_screen = lambda scr, cb=None: pushed.append((scr, cb))
        await click_action(pilot, "#btn_bw_vault_login")
        assert len(pushed) == 1
        assert isinstance(pushed[0][0], LoginScreen)

    # Locked vault gate -> dismissed unlock shows Unlock Bitwarden; clicking it unlocks & loads items
    unlock_state = {"state": BwAuthState.LOCKED}

    async def _status():
        return unlock_state["state"]

    app_locked = _make_cloud_host(BwVaultManagerScreen)
    app_locked.entitlement_guard = _guard(True)
    app_locked.bw_session_service = SimpleNamespace(
        status=_status,
        ensure_servonaut_folder=AsyncMock(return_value="folder-1"),
        list_items=AsyncMock(
            return_value=[BwItemSummary(id="item-1", name="ops-key", type=5, has_ssh_key=True)]
        ),
    )
    app_locked.bw_ssh_config_service = SimpleNamespace(
        get_personal_config=AsyncMock(return_value={}),
        list_personal_instances=AsyncMock(return_value=[]),
    )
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
async def test_bw_vault_manager_edit_ref_zero_one_and_many_servers() -> None:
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
            "ssh_credential_ref": {"item_id": "item-many", "provider": "bitwarden"},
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

    app = _make_cloud_host(BwVaultManagerScreen)
    app.entitlement_guard = _guard(True)
    app.instances = [aws_0, aws_1, aws_2, aws_3]
    app.bw_session_service = SimpleNamespace(
        status=AsyncMock(return_value=BwAuthState.UNLOCKED),
        ensure_servonaut_folder=AsyncMock(return_value="folder-1"),
        list_items=AsyncMock(
            return_value=[
                BwItemSummary(id="item-zero", name="fresh-bw-key", type=5, has_ssh_key=True),
                BwItemSummary(id="item-many", name="shared-bw-key", type=5, has_ssh_key=True),
                BwItemSummary(id="item-one", name="solo-bw-key", type=5, has_ssh_key=True),
            ]
        ),
    )
    app.bw_ssh_config_service = SimpleNamespace(
        get_personal_config=AsyncMock(return_value={"config": {"vault_url": "https://vault.example.invalid"}}),
        list_personal_instances=AsyncMock(
            return_value=[
                {"provider": "aws", "instance_id": "i-example-1", "ssh_verify_status": "verified"},
                {"provider": "aws", "instance_id": "i-example-2", "ssh_verify_status": "unverified"},
                {"provider": "aws", "instance_id": "i-example-3", "ssh_verify_status": "verified"},
            ]
        ),
        get_personal_instance_ref=AsyncMock(side_effect=_get_ref),
    )

    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app.screen, BwVaultManagerScreen) and app.screen.is_mounted)
        mgr = app.screen
        await wait_until(lambda: not mgr._loading and len(mgr._rows) == 3)
        table = mgr.query_one("#bw_vault_mgr_table", DataTable)

        # Row 0 (0 refs): picker in attach mode -> opens SshRefEditorModal ADD mode with initial item
        table.move_cursor(row=0)
        await pilot.pause()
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
        editor.action_cancel()
        await wait_until(lambda: app.screen is mgr)

        # Row 1 (>1 refs): picker in manage mode lists only the 2 referencing servers
        table.move_cursor(row=1)
        await pilot.pause()
        mgr.action_edit_ref()
        await wait_until(
            lambda: isinstance(app.screen, _BwRefServerPickerModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#bw_ref_picker_confirm"))
        )
        picker_many = app.screen
        assert picker_many._mode == "manage"
        assert [srv["id"] for srv in picker_many._servers] == ["i-example-1", "i-example-2"]
        picker_many.query_one("#bw_ref_picker_select", Select).value = 1
        await pilot.pause()
        picker_many.query_one("#bw_ref_picker_confirm", Button).press()
        await wait_until(
            lambda: isinstance(app.screen, SshRefEditorModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#item_id"))
        )
        editor_many = app.screen
        assert editor_many._edit_mode is True
        assert editor_many._instance["id"] == "i-example-2"
        editor_many.action_cancel()
        await wait_until(lambda: app.screen is mgr)

        # Row 2 (1 ref): fast path opens SshRefEditorModal directly without _BwRefServerPickerModal
        table.move_cursor(row=2)
        await pilot.pause()
        mgr.action_edit_ref()
        await wait_until(
            lambda: isinstance(app.screen, SshRefEditorModal)
            and app.screen.is_mounted
            and bool(app.screen.query("#item_id"))
        )
        assert app.screen._edit_mode is True
        assert app.screen._instance["id"] == "i-example-3"
        app.screen.action_cancel()
        await wait_until(lambda: app.screen is mgr)


@pytest.mark.asyncio
async def test_bw_ref_editor_initial_item_demo_mode_redacts_and_leaves_secret_blank() -> None:
    from textual import events
    from servonaut.app import ServonautApp
    from servonaut.screens.ssh_ref_editor import SshRefEditorModal
    from servonaut.services.redaction_service import RedactionService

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
                    existing_ref=None,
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
        assert modal._edit_mode is False
        assert modal._existing_ref is None
        assert modal.query_one("#item_id", Input).value == ""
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

    bw_items = [
        BwItemSummary(id="item-1", name="key-one", type=5, has_ssh_key=True, fingerprint="SHA256:fp1"),
        BwItemSummary(id="item-2", name="key-two", type=5, has_ssh_key=True, fingerprint="SHA256:fp2"),
        BwItemSummary(id="item-dup", name="dup-key", type=5, has_ssh_key=True, fingerprint="SHA256:dup"),
    ]
    bw_svc = SimpleNamespace(
        status=AsyncMock(return_value=BwAuthState.UNLOCKED),
        ensure_servonaut_folder=AsyncMock(return_value="folder-1"),
        list_items=AsyncMock(return_value=bw_items),
    )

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
    vault_svc_one = SimpleNamespace(
        vault_choices=AsyncMock(return_value=[{"vault_id": "v-personal", "label": "Personal"}]),
        stored_keys=AsyncMock(return_value={"SHA256:dup": {"item_id": "v-old", "name": "dup"}}),
    )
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
        assert modal._picker().selected == [0]
        modal.action_cancel()
        await wait_until(lambda: app_one.screen is mgr)

    # Multiple writable vaults -> _VaultTargetPickerModal chooses 2nd vault then opens VaultImportModal
    vault_svc_many = SimpleNamespace(
        vault_choices=AsyncMock(
            return_value=[
                {"vault_id": "v-personal", "label": "Personal"},
                {"vault_id": "v-team", "label": "Ops team"},
            ]
        ),
        stored_keys=AsyncMock(return_value={}),
    )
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
        await pilot.pause()
        picker.query_one("#bw_vault_target_confirm", Button).press()
        await wait_until(
            lambda: isinstance(app_many.screen, VaultImportModal)
            and app_many.screen.is_mounted
            and bool(app_many.screen.query("#vault_import_confirm"))
        )
        modal = app_many.screen
        await wait_until(lambda: not modal._loading)
        assert modal._vault_id == "v-team"
        modal.action_cancel()
        await wait_until(lambda: app_many.screen is mgr)


# ---------------------------------------------------------------------------
# Wave 2 — Slice 7 (O5): ServerActionsScreen clarity, bridges & power cards
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_server_actions_ban_ip_blank_and_bitwarden_key_copy() -> None:
    from servonaut.screens._vault_bind import resolve_bw_ssh_key_path
    from servonaut.screens.ip_ban import IPBanScreen
    from servonaut.screens.server_actions import ServerActionsScreen
    from servonaut.services.bw_errors import BwItemNotFoundError

    aws_row = {
        "id": "i-example-1",
        "name": "web-1",
        "type": "t3.micro",
        "state": "running",
        "public_ip": "1.1.1.1",
        "region": "us-east-1",
    }
    app = _make_cloud_host(lambda: ServerActionsScreen(aws_row))
    app.ip_ban_service = SimpleNamespace(get_configs=lambda: [])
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
    from servonaut.services.bw_session_service import BwAuthState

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
    app2.notify = MagicMock()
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
        msg = app2.notify.call_args.args[0]
        assert "Bitwarden key" in msg
        assert "Settings" not in msg


@pytest.mark.asyncio
async def test_server_actions_local_key_prefill_demo_and_shared_hide() -> None:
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
        app_obj.ssh_service = SimpleNamespace(
            list_available_keys=lambda: [],
            check_key_permissions=lambda _p: True,
            check_agent_status=lambda: False,
            check_ssh_agent=lambda: False,
            get_server_key=lambda _id: None,
        )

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
    from servonaut.services.redaction_service import RedactionService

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

    # Shared team server: hides Local key… button and blocks action_local_key
    shared_row = {**aws_row, "is_shared": True, "team_slug": "ops"}
    app_shared = _make_cloud_host(lambda: ServerActionsScreen(shared_row), demo=False)
    _wire_ssh(app_shared)
    async with app_shared.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: isinstance(app_shared.screen, ServerActionsScreen) and app_shared.screen.is_mounted)
        sa_shared = app_shared.screen
        assert sa_shared.query_one("#btn_local_key", ActionButton).display is False
        pushed: list[object] = []
        app_shared.push_screen = lambda scr, *a, **kw: pushed.append(scr)
        sa_shared.action_local_key()
        assert pushed == []


@pytest.mark.asyncio
async def test_server_actions_custom_edit_rename_and_delete_lifecycle(tmp_path) -> None:
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import CustomServer
    from servonaut.screens.custom_servers import CustomServersScreen
    from servonaut.screens.server_actions import ServerActionsScreen
    from servonaut.services.custom_server_service import CustomServerService

    cfg_mgr = ConfigManager(tmp_path / "config.json")
    cs_svc = CustomServerService(cfg_mgr)
    srv = CustomServer(name="my-box", host="198.51.100.10", username="root", provider="OVH")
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
    app.ssh_service = SimpleNamespace(
        list_available_keys=lambda: [],
        check_key_permissions=lambda _p: True,
    )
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
        cs2.action_back()
        await wait_until(lambda: app.screen is not cs2)
        await wait_until(lambda: app.screen is not sa)


@pytest.mark.asyncio
async def test_server_actions_card_placement_and_power_lifecycle() -> None:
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
    async with app_ovh.run_test(size=(160, 50)) as pilot:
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

    # AWS stopped row: Start is primary and enabled; Stop & Reboot disabled
    aws_stopped = {
        "id": "i-example-2",
        "name": "db-1",
        "type": "t3.small",
        "state": "stopped",
        "region": "us-east-1",
    }
    app_stopped = _make_cloud_host(lambda: ServerActionsScreen(aws_stopped))
    async with app_stopped.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app_stopped.screen, ServerActionsScreen)
            and app_stopped.screen.is_mounted
            and bool(app_stopped.screen.query("#btn_power_start"))
        )
        sa = app_stopped.screen
        start_btn = sa.query_one("#btn_power_start", ActionButton)
        assert start_btn.has_class("-primary")
        assert start_btn.disabled is False
        assert sa.query_one("#btn_power_stop", ActionButton).disabled is True
        assert sa.query_one("#btn_power_reboot", ActionButton).disabled is True

    # AWS running row: Stop confirms, calls stop_instance(id, region) + aws_audit
    aws_running = {
        "id": "i-example-1",
        "name": "web-1",
        "type": "t3.micro",
        "state": "running",
        "public_ip": "1.1.1.1",
        "region": "us-east-1",
    }
    app_aws = _make_cloud_host(lambda: ServerActionsScreen(aws_running))
    app_aws.aws_service.stop_instance = AsyncMock()
    app_aws.aws_audit = SimpleNamespace(log_action=MagicMock())
    async with app_aws.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app_aws.screen, ServerActionsScreen)
            and app_aws.screen.is_mounted
            and bool(app_aws.screen.query("#btn_power_start"))
        )
        sa = app_aws.screen
        with patch(
            "servonaut.screens.server_actions.confirm_power_action",
            AsyncMock(return_value=True),
        ) as confirm_mock:
            await sa._run_power_action("stop")
        confirm_mock.assert_awaited_once()
        app_aws.aws_service.stop_instance.assert_awaited_once_with("i-example-1", "us-east-1")
        app_aws.aws_audit.log_action.assert_called_once()
        assert sa._instance["state"] == "stopped"
        assert sa.query_one("#btn_power_start", ActionButton).disabled is False

    # Hetzner running row: Stop confirms and calls graceful shutdown (NOT power_off)
    hz_running = {
        "id": "101",
        "name": "hz-web-1",
        "type": "cx22",
        "state": "running",
        "public_ip": "9.9.9.9",
        "region": "fsn1",
        "is_hetzner": True,
    }
    app_hz = _make_cloud_host(lambda: ServerActionsScreen(hz_running))
    app_hz.hetzner_service.shutdown = AsyncMock()
    app_hz.hetzner_service.power_off = AsyncMock()
    async with app_hz.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app_hz.screen, ServerActionsScreen)
            and app_hz.screen.is_mounted
            and bool(app_hz.screen.query("#btn_power_start"))
        )
        sa = app_hz.screen
        with patch(
            "servonaut.screens.server_actions.confirm_power_action",
            AsyncMock(return_value=True),
        ) as confirm_mock:
            await sa._run_power_action("stop")
        confirm_mock.assert_awaited_once()
        app_hz.hetzner_service.shutdown.assert_awaited_once_with("101")
        app_hz.hetzner_service.power_off.assert_not_awaited()
        assert sa._instance["state"] == "stopped"
