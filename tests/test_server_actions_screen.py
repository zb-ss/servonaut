"""Tests for ServerActionsScreen — Verify SSH feature."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch, call

import pytest

from servonaut.screens.server_actions import ConfirmSshVerifyModal, ServerActionsScreen
from servonaut.services.ssh_ref_resolver import ResolvedSshRef


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_instance(
    instance_id: str = "i-abc123",
    provider: str = "aws",
    public_ip: str = "1.2.3.4",
    name: str = "test-server",
) -> dict:
    return {
        "id": instance_id,
        "provider": provider,
        "public_ip": public_ip,
        "name": name,
        "state": "running",
        "type": "t3.micro",
        "region": "us-east-1",
        "key_name": "my-key",
    }


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# ConfirmSshVerifyModal — unit tests (no Textual pilot needed)
# ---------------------------------------------------------------------------

class TestConfirmSshVerifyModal:
    def test_instantiates_with_ref(self):
        modal = ConfirmSshVerifyModal(host="1.2.3.4", has_ref=True)
        assert modal._host == "1.2.3.4"
        assert modal._has_ref is True

    def test_instantiates_without_ref(self):
        modal = ConfirmSshVerifyModal(host="10.0.0.1", has_ref=False)
        assert modal._has_ref is False

    def test_inherits_from_modal_screen(self):
        from textual.screen import ModalScreen
        assert issubclass(ConfirmSshVerifyModal, ModalScreen)

    def test_generic_param_is_bool(self):
        """ConfirmSshVerifyModal[bool] — check via __orig_bases__ or mro."""
        import inspect
        # The class must be declared as ModalScreen[bool]
        bases = getattr(ConfirmSshVerifyModal, "__orig_bases__", [])
        base_strs = [str(b) for b in bases]
        assert any("bool" in s for s in base_strs), (
            f"Expected ModalScreen[bool] in bases; got {base_strs}"
        )

    def test_escape_binding_exists(self):
        bindings = ConfirmSshVerifyModal.BINDINGS
        keys = [b.key for b in bindings]
        assert "escape" in keys


# ---------------------------------------------------------------------------
# ServerActionsScreen — compose includes Verify SSH button
# ---------------------------------------------------------------------------

class TestServerActionsScreenCompose:
    """Lightweight checks on ServerActionsScreen without a running pilot."""

    def test_verify_ssh_binding_registered(self):
        """'v' binding for action_verify_ssh must be in BINDINGS."""
        keys = [b.key for b in ServerActionsScreen.BINDINGS]
        assert "v" in keys, f"Expected 'v' in BINDINGS; got {keys}"

    def test_action_verify_ssh_method_exists(self):
        assert hasattr(ServerActionsScreen, "action_verify_ssh")
        assert callable(ServerActionsScreen.action_verify_ssh)

    def test_run_ssh_probe_method_exists(self):
        assert hasattr(ServerActionsScreen, "_run_ssh_probe")

    def test_verify_ssh_flow_method_exists(self):
        assert hasattr(ServerActionsScreen, "_verify_ssh_flow")

    def test_live_binding_registered(self):
        keys = [b.key for b in ServerActionsScreen.BINDINGS]
        assert "l" in keys, f"Expected 'l' in BINDINGS; got {keys}"


# ---------------------------------------------------------------------------
# Detail pane: live stats formatting + gating
# ---------------------------------------------------------------------------

class TestLiveStatsPanel:
    def test_format_live_stats_renders_fields(self):
        from servonaut.utils.live_stats import LiveStats
        from servonaut.utils.live_stats_panel import format_live_stats
        s = LiveStats(
            cpu_pct=12.0, mem_used_mb=3104, mem_total_mb=7976,
            load_1m=0.4, load_5m=0.5, load_15m=0.6, uptime="up 4 days",
            disk_used_gb=48, disk_total_gb=80, disk_pct=61,
        )
        out = format_live_stats(s)
        assert "12%" in out
        assert "3104/7976 MB" in out
        assert "0.40 0.50 0.60" in out
        assert "61%" in out
        assert "up 4 days" in out

    def test_format_live_stats_handles_none(self):
        from servonaut.utils.live_stats import LiveStats
        from servonaut.utils.live_stats_panel import format_live_stats
        out = format_live_stats(LiveStats())
        # Unparsable fields degrade to '?', never raise.
        assert out.count("?") >= 4

    def test_the_running_card_names_the_key_that_stops_it(self):
        from servonaut.screens.server_actions import ServerActionsScreen
        from servonaut.utils.live_stats import LiveStats
        from servonaut.utils.live_stats_panel import format_live_stats
        stop_keys = {b.key.lower() for b in ServerActionsScreen.BINDINGS if b.action == "toggle_live"}
        assert stop_keys == {"w"}
        assert "press [b]w[/b] to stop" in format_live_stats(LiveStats())

    def test_bar_thresholds(self):
        from servonaut.utils.live_stats_panel import stats_bar
        assert "$text-success" in stats_bar(10.0)
        assert "$text-warning" in stats_bar(80.0)
        assert "$text-error" in stats_bar(95.0)
        assert "dim" in stats_bar(None)

    def test_provider_for_memory_scans_all(self):
        screen = _make_screen()
        assert screen._provider_for_memory() == ""

    def test_toggle_live_without_monitoring_service_warns(self):
        fake_app = _FakeApp()
        screen = _make_screen(app=fake_app)
        screen._live_on = False
        screen.action_toggle_live()
        sevs = [n["severity"] for n in fake_app._notifications]
        assert "warning" in sevs


# ---------------------------------------------------------------------------
# Action descriptions live in tooltips, not in a clickable help line
# ---------------------------------------------------------------------------

class TestActionTooltips:
    def test_the_help_line_and_its_click_proxy_are_gone(self):
        assert "on_click" not in vars(ServerActionsScreen)
        assert "on_descendant_focus" not in vars(ServerActionsScreen)

    def test_every_described_action_button_carries_its_description_as_a_tooltip(self):
        from servonaut.screens.server_actions import _ACTION_HELP, _tip

        assert _tip("btn_files") == _ACTION_HELP["btn_files"]
        assert "side by side" in _tip("btn_files")
        for removed in ("btn_browse", "btn_command", "btn_scp"):
            assert removed not in _ACTION_HELP


# ---------------------------------------------------------------------------
# Files / Console launchers (no inline browse view any more)
# ---------------------------------------------------------------------------

class TestLaunchers:
    @pytest.mark.parametrize("action", ["action_action_1", "action_action_4"])
    def test_files_actions_open_files(self, action, monkeypatch):
        calls = []
        monkeypatch.setattr(
            "servonaut.screens.server_tools.open_files",
            lambda *args, **kwargs: calls.append((args, kwargs)),
        )
        fake_app = _FakeApp()
        screen = _make_screen(app=fake_app)
        screen._validate_instance_connection = lambda: True
        getattr(screen, action)()
        assert calls == [((fake_app, screen._instance), {})]

    def test_console_action_opens_the_run_tab(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            "servonaut.screens.server_tools.open_console",
            lambda *args, **kwargs: calls.append((args, kwargs)),
        )
        fake_app = _FakeApp()
        screen = _make_screen(app=fake_app)
        screen._validate_instance_connection = lambda: True
        screen.action_action_2()
        assert calls == [((fake_app, screen._instance), {})]

    def test_logs_action_opens_console_with_the_log_picker(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            "servonaut.screens.server_tools.open_console",
            lambda *args, **kwargs: calls.append((args, kwargs)),
        )
        fake_app = _FakeApp()
        screen = _make_screen(app=fake_app)
        screen._validate_instance_connection = lambda: True
        screen.action_action_6()
        assert calls == [((fake_app, screen._instance), {"pick_log": True})]

    @pytest.mark.parametrize("action", ["action_action_1", "action_action_2", "action_action_4", "action_action_6"])
    def test_invalid_connection_blocks_every_launcher(self, action, monkeypatch):
        calls = []
        for name in ("open_files", "open_console"):
            monkeypatch.setattr(
                f"servonaut.screens.server_tools.{name}",
                lambda *args, **kwargs: calls.append(1),
            )
        screen = _make_screen()
        screen._validate_instance_connection = lambda: False
        getattr(screen, action)()
        assert calls == []

    def test_there_is_no_inline_view_left(self):
        for name in ("_inline_view", "_clear_inline", "_open_inline_browse", "_inline_return_focus"):
            assert not hasattr(ServerActionsScreen, name)

    def test_back_pops_screen(self):
        fake_app = _FakeApp()
        popped = []
        fake_app.pop_screen = lambda: popped.append(1)
        screen = _make_screen(app=fake_app)
        screen.action_back()
        assert popped == [1]


# ---------------------------------------------------------------------------
# Detail pane: cached memory snapshot rendering
# ---------------------------------------------------------------------------

class TestMemoryPanelRender:
    def test_render_calls_get_all_modules_with_scan_all(self):
        fake_app = _FakeApp()
        mem = MagicMock()
        mem.is_memory_disabled.return_value = False
        mem.get_all_modules.return_value = {}
        fake_app.memory_service = mem
        screen = _make_screen(app=fake_app)

        updated = {}
        panel = MagicMock()
        panel.update = lambda text: updated.update({"text": text})
        screen.query_one = lambda sel, *a: panel

        screen._render_memory_panel()
        # provider "" → store scans every provider directory
        mem.get_all_modules.assert_called_once()
        assert mem.get_all_modules.call_args.args[1] == ""
        assert "No memory cached" in str(updated["text"])

    def test_render_disabled_shows_disabled_message(self):
        fake_app = _FakeApp()
        mem = MagicMock()
        mem.is_memory_disabled.return_value = True
        fake_app.memory_service = mem
        screen = _make_screen(app=fake_app)

        updated = {}
        panel = MagicMock()
        panel.update = lambda text: updated.update({"text": text})
        screen.query_one = lambda sel, *a: panel

        screen._render_memory_panel()
        assert "disabled" in updated["text"].lower()
        mem.get_all_modules.assert_not_called()


# ---------------------------------------------------------------------------
# _verify_ssh_flow — worker logic
# ---------------------------------------------------------------------------

class _FakeApp:
    """Minimal app double for testing ServerActionsScreen flow without Textual."""

    def __init__(self, bw_service=None, instances=None):
        self.bw_ssh_config_service = bw_service
        self.instances = instances or []
        self._notifications = []
        self._pushed_screens = []
        self._push_screen_wait_result = True
        self.demo_mode = False
        self.redaction_service = None

        # Minimal config manager double
        cfg = MagicMock()
        cfg.default_username = "root"
        cm = MagicMock()
        cm.get.return_value = cfg
        self.config_manager = cm

    def notify(self, message, *, severity="information", markup=True, timeout=None):
        self._notifications.append({"message": message, "severity": severity})

    async def push_screen_wait(self, modal):
        self._pushed_screens.append(modal)
        return self._push_screen_wait_result

    @property
    def screen_stack(self):
        return []


def _make_screen(instance=None, app=None) -> ServerActionsScreen:
    """Build ServerActionsScreen without mounting it in a Textual app."""
    inst = instance or _make_instance()
    screen = ServerActionsScreen(inst)
    if app is not None:
        screen._app = app  # bypass the Textual descriptor
    # Patch self.app to return the fake
    if app is not None:
        screen.__class__ = type(
            "PatchedServerActionsScreen",
            (ServerActionsScreen,),
            {"app": property(lambda self: app)},
        )
    return screen


class TestVerifySshFlowNoService:
    def test_no_bw_service_shows_warning(self):
        fake_app = _FakeApp(bw_service=None)
        screen = _make_screen(app=fake_app)
        _run(screen._verify_ssh_flow())
        sevs = [n["severity"] for n in fake_app._notifications]
        assert "warning" in sevs

    def test_no_bw_service_does_not_push_modal(self):
        fake_app = _FakeApp(bw_service=None)
        screen = _make_screen(app=fake_app)
        _run(screen._verify_ssh_flow())
        assert fake_app._pushed_screens == []


class TestVerifySshFlowNoRef:
    def test_no_ref_modal_pushed(self):
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(return_value=None)
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(app=fake_app)
        _run(screen._verify_ssh_flow())
        # First modal: ConfirmSshVerifyModal; second: SshRefEditorModal (new)
        assert len(fake_app._pushed_screens) >= 1
        assert isinstance(fake_app._pushed_screens[0], ConfirmSshVerifyModal)
        assert not fake_app._pushed_screens[0]._has_ref

    def test_no_ref_confirmed_pushes_editor_modal(self):
        """Confirm on no-ref now opens SshRefEditorModal instead of stub notify."""
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(return_value=None)
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(app=fake_app)
        _run(screen._verify_ssh_flow())
        # ConfirmSshVerifyModal + SshRefEditorModal
        assert len(fake_app._pushed_screens) == 2
        assert isinstance(fake_app._pushed_screens[1], SshRefEditorModal)
        # No stub "not yet implemented" notify should appear
        msgs = [n["message"] for n in fake_app._notifications]
        assert not any("not yet implemented" in m for m in msgs)

    def test_cancel_on_no_ref_no_stub_notify(self):
        """If user cancels on the no-ref modal, no stub notify is shown."""
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(return_value=None)
        fake_app = _FakeApp(bw_service=bw)
        fake_app._push_screen_wait_result = False
        screen = _make_screen(app=fake_app)
        _run(screen._verify_ssh_flow())
        msgs = [n["message"] for n in fake_app._notifications]
        assert not any("not yet implemented" in m for m in msgs)

    def test_decrypt_failed_shows_distinct_error_not_editor(self):
        """A 500 decrypt_failed must surface a distinct error, not reopen the editor."""
        from servonaut.services.api_client import APIError
        exc = APIError(
            code="decrypt_failed",
            message="Could not decrypt stored ref",
            status=500,
        )
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(side_effect=exc)
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(app=fake_app)
        # Should NOT raise — the flow returns early with a distinct notify.
        _run(screen._verify_ssh_flow())
        # (a) a distinct error notify mentioning decrypt is shown
        sevs = [n["severity"] for n in fake_app._notifications]
        assert "error" in sevs
        msgs = [n["message"] for n in fake_app._notifications]
        assert any("decrypt" in m.lower() for m in msgs)
        # (b) no modal (neither confirm nor editor) is pushed
        assert fake_app._pushed_screens == []


class TestVerifySshFlowWithRef:
    def _make_bw(self, report_result=None, report_exc=None):
        bw = MagicMock()
        ref_row = {
            "ssh_credential_ref": {"item_id": "bw-item-uuid"},
        }
        bw.get_personal_instance_ref = AsyncMock(return_value=ref_row)
        if report_exc:
            bw.report_personal_instance_verify = AsyncMock(side_effect=report_exc)
        else:
            bw.report_personal_instance_verify = AsyncMock(
                return_value=report_result or {}
            )
        return bw

    def test_has_ref_modal_is_has_ref_true(self):
        bw = self._make_bw()
        fake_app = _FakeApp(bw_service=bw)
        # Patch _run_ssh_probe so it returns 'verified' quickly
        async def _fast_probe(item_id, host):
            return "verified"
        screen = _make_screen(app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())
        assert fake_app._pushed_screens[0]._has_ref is True

    def test_verified_status_posts_verified(self):
        bw = self._make_bw()
        fake_app = _FakeApp(bw_service=bw)
        async def _fast_probe(item_id, host):
            return "verified"
        screen = _make_screen(app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())
        bw.report_personal_instance_verify.assert_awaited_once()
        call_kwargs = bw.report_personal_instance_verify.call_args
        assert call_kwargs.kwargs["status"] == "verified"
        assert call_kwargs.kwargs["resolution_tier"] == "personal"

    def test_not_found_status_posts_not_found(self):
        bw = self._make_bw()
        fake_app = _FakeApp(bw_service=bw)
        async def _fast_probe(item_id, host):
            return "not_found"
        screen = _make_screen(app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())
        call_kwargs = bw.report_personal_instance_verify.call_args
        assert call_kwargs.kwargs["status"] == "not_found"

    def test_local_verify_fallback_reports_local_resolution_tier(self):
        bw = self._make_bw()
        bw.get_personal_instance_ref.return_value = {"ssh_credential_ref": {}}
        fake_app = _FakeApp(bw_service=bw)

        async def _fast_probe(item_id, host):
            assert item_id is None
            return "verified"

        screen = _make_screen(app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())

        call_kwargs = bw.report_personal_instance_verify.call_args
        assert call_kwargs.kwargs["resolution_tier"] == "local"
        assert any("local fallback" in n["message"] for n in fake_app._notifications)

    def test_auth_failed_status_posts_auth_failed(self):
        bw = self._make_bw()
        fake_app = _FakeApp(bw_service=bw)
        async def _fast_probe(item_id, host):
            return "auth_failed"
        screen = _make_screen(app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())
        call_kwargs = bw.report_personal_instance_verify.call_args
        assert call_kwargs.kwargs["status"] == "auth_failed"

    def test_tier_gate_402_shows_friendly_notify(self):
        from servonaut.services.api_client import APIError
        exc = APIError(code="payment_required", message="Upgrade required", status=402)
        bw = self._make_bw(report_exc=exc)
        fake_app = _FakeApp(bw_service=bw)
        async def _fast_probe(item_id, host):
            return "verified"
        screen = _make_screen(app=fake_app)
        screen._run_ssh_probe = _fast_probe
        # Should NOT raise — 402 is handled gracefully
        _run(screen._verify_ssh_flow())
        sevs = [n["severity"] for n in fake_app._notifications]
        assert "warning" in sevs
        msgs = [n["message"] for n in fake_app._notifications]
        assert any("paid" in m.lower() or "plan" in m.lower() for m in msgs)

    def test_instance_dict_updated_after_probe(self):
        bw = self._make_bw()
        inst = _make_instance()
        fake_app = _FakeApp(bw_service=bw, instances=[inst])
        async def _fast_probe(item_id, host):
            return "verified"
        screen = _make_screen(instance=inst, app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())
        assert inst["ssh_verify_status"] == "verified"
        assert "ssh_verified_at" in inst

    def test_not_found_clears_verified_at(self):
        bw = self._make_bw()
        inst = _make_instance()
        inst["ssh_verified_at"] = "2026-05-20T00:00:00+00:00"
        fake_app = _FakeApp(bw_service=bw, instances=[inst])
        async def _fast_probe(item_id, host):
            return "not_found"
        screen = _make_screen(instance=inst, app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())
        assert inst.get("ssh_verified_at") is None

    def test_user_cancel_aborts_flow(self):
        bw = self._make_bw()
        fake_app = _FakeApp(bw_service=bw)
        fake_app._push_screen_wait_result = False  # user cancels
        async def _fast_probe(item_id, host):
            return "verified"
        screen = _make_screen(app=fake_app)
        screen._run_ssh_probe = _fast_probe
        _run(screen._verify_ssh_flow())
        bw.report_personal_instance_verify.assert_not_awaited()


class TestRunSshProbePort:
    """The verify probe must reach a custom server on its own SSH port."""

    def _probe_argv(self, instance: dict) -> list:
        from servonaut.services.connection_service import ConnectionService

        fake_app = _FakeApp()
        fake_app.connection_service = ConnectionService(fake_app.config_manager)
        screen = _make_screen(instance=instance, app=fake_app)
        proc = MagicMock(returncode=0)
        with patch("servonaut.screens.server_actions.subprocess.run",
                   return_value=proc) as run:
            status = _run(screen._run_ssh_probe(None, "10.0.0.5"))
        assert status == "verified"
        return run.call_args.args[0]

    def test_custom_server_port_is_passed(self):
        inst = {
            "id": "custom-web-1", "name": "web-1", "public_ip": "10.0.0.5",
            "is_custom": True, "port": 2222, "username": "deploy",
        }
        argv = self._probe_argv(inst)
        assert argv[argv.index("-p") + 1] == "2222"
        assert argv[-2:] == ["deploy@10.0.0.5", "true"]

    def test_default_port_adds_no_flag(self):
        custom_22 = {
            "id": "custom-web-2", "public_ip": "10.0.0.6",
            "is_custom": True, "port": 22,
        }
        assert "-p" not in self._probe_argv(custom_22)
        assert "-p" not in self._probe_argv(_make_instance())


# ---------------------------------------------------------------------------
# Helpers for SshRefResolver chain tests
# ---------------------------------------------------------------------------

def _make_connect_app(
    *,
    resolved: object = None,
    resolver_raises: Exception = None,
    bw_key_body: str = "FAKE_KEY",
    bw_resolver_raises: Exception = None,
    launch_result: bool = True,
    team_service=None,
    bw_service=None,
) -> "_FakeConnectApp":
    """Build a fake app pre-wired for _ssh_connect_flow tests."""

    class _FakeConnectApp:
        def __init__(self):
            self._notifications = []
            self.demo_mode = False
            self.redaction_service = None
            self.instances = []

            cfg = MagicMock()
            cfg.default_username = "ubuntu"
            cm = MagicMock()
            cm.get.return_value = cfg
            self.config_manager = cm

            self.ssh_service = MagicMock()
            self.ssh_service.build_ssh_command.return_value = ["ssh", "host"]
            self.ssh_service.get_key_path.return_value = "/home/user/.ssh/id_rsa"
            self.ssh_service.discover_key.return_value = "/home/user/.ssh/id_rsa"

            self.connection_service = MagicMock()
            self.connection_service.resolve_profile.return_value = None
            self.connection_service.get_target_host.return_value = "1.2.3.4"
            self.connection_service.get_proxy_args.return_value = []
            self.connection_service.get_extra_options.return_value = {}

            self.terminal_service = MagicMock()
            self.terminal_service.launch_ssh_in_terminal.return_value = launch_result

            self.bw_ssh_config_service = bw_service
            self.team_service = team_service

        def notify(self, message, *, severity="information", markup=True, timeout=None):
            self._notifications.append({"message": message, "severity": severity})

        @property
        def screen_stack(self):
            return []

    return _FakeConnectApp()


def _make_connect_screen(
    instance: dict = None,
    app=None,
) -> ServerActionsScreen:
    """Build a ServerActionsScreen for _ssh_connect_flow tests."""
    inst = instance or _make_instance()
    screen = ServerActionsScreen(inst)
    if app is not None:
        screen.__class__ = type(
            "ConnectScreen",
            (ServerActionsScreen,),
            {"app": property(lambda self: app)},
        )
    return screen


# ---------------------------------------------------------------------------
# TestSshConnectResolverChain
# ---------------------------------------------------------------------------

_PERSONAL_RESOLVED = ResolvedSshRef(
    source="personal",
    item_id="bw-uuid-personal",
    vault_url=None,
    collection_id=None,
    local_key_path=None,
    team_slug=None,
    server_id=None,
)

_TEAM_RESOLVED = ResolvedSshRef(
    source="team",
    item_id="bw-uuid-team",
    vault_url=None,
    collection_id=None,
    local_key_path=None,
    team_slug="acme",
    server_id="srv-1",
)

_LOCAL_RESOLVED = ResolvedSshRef(
    source="local",
    item_id=None,
    vault_url=None,
    collection_id=None,
    local_key_path="/home/user/.ssh/id_rsa",
    team_slug=None,
    server_id=None,
)


class TestSshConnectResolverChain:
    """SSH Connect walks SshRefResolver before falling back to local.

    Strategy: patch at source-module paths because all imports in
    _ssh_connect_flow are local (inside the function body).  The source
    module is the correct patch target for locally-imported names.
    """

    # Source-module patch targets (all imports in _ssh_connect_flow are local).
    _P_RESOLVE = "servonaut.services.ssh_ref_resolver.SshRefResolver.resolve"
    _P_BW_KEY = "servonaut.services.bw_resolver.BwResolver.resolve_ssh_key"
    _P_PERSIST = "servonaut.utils.ephemeral_key.persistent_bw_ssh_key"

    def _run_flow(self, screen):
        return asyncio.run(screen._ssh_connect_flow())

    def test_personal_match_uses_bw_resolver(self):
        """When resolver returns personal source, BwResolver is called and terminal launched."""
        app = _make_connect_app()

        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_PERSONAL_RESOLVED),
            patch(self._P_BW_KEY, return_value="FAKE_KEY"),
            patch(self._P_PERSIST, return_value="/tmp/bw-fake.key") as mock_persistent,
        ):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        mock_persistent.assert_called_once_with("FAKE_KEY")
        app.terminal_service.launch_ssh_in_terminal.assert_called_once()

    def test_team_match_uses_bw_resolver(self):
        """When resolver returns team source, BwResolver is called and terminal launched."""
        app = _make_connect_app()

        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_TEAM_RESOLVED),
            patch(self._P_BW_KEY, return_value="FAKE_TEAM_KEY"),
            patch(self._P_PERSIST, return_value="/tmp/bw-team.key") as mock_persistent,
        ):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        mock_persistent.assert_called_once_with("FAKE_TEAM_KEY")
        app.terminal_service.launch_ssh_in_terminal.assert_called_once()

    def test_local_match_uses_existing_ssh_service_path(self):
        """When resolver returns local source, BW is not involved and terminal launched."""
        app = _make_connect_app()

        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_LOCAL_RESOLVED),
            patch(self._P_PERSIST) as mock_persistent,
            patch(self._P_BW_KEY) as mock_bw,
        ):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        mock_persistent.assert_not_called()
        mock_bw.assert_not_called()
        app.terminal_service.launch_ssh_in_terminal.assert_called_once()
        assert any(
            "Local SSH fallback selected" in notification["message"]
            for notification in app._notifications
        )

    def test_robot_local_key_connect_skips_connection_rule_bastion(self):
        app = _make_connect_app()
        instance = _make_instance("hetzner-robot-v2-0123456789abcdef0123-123", "hetzner-robot", "192.0.2.10")
        instance.update(is_hetzner_robot=True, username="deploy")
        screen = _make_connect_screen(instance, app)
        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_LOCAL_RESOLVED),
            patch.object(screen, "_bastion_hop", new_callable=AsyncMock) as bastion,
        ):
            self._run_flow(screen)
        bastion.assert_not_awaited()
        app.terminal_service.launch_ssh_in_terminal.assert_called_once()

    def test_no_match_notifies_user(self):
        """When resolver returns None, user gets a warning and terminal is not launched."""
        app = _make_connect_app()

        with patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=None):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        app.terminal_service.launch_ssh_in_terminal.assert_not_called()
        sevs = [n["severity"] for n in app._notifications]
        assert "warning" in sevs

    def test_bw_cli_missing_surfaces_friendly_error(self):
        """BwCliMissingError from BwResolver -> notify error, no terminal launch."""
        from servonaut.services.bw_resolver import BwCliMissingError

        app = _make_connect_app()

        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_PERSONAL_RESOLVED),
            patch(self._P_BW_KEY, side_effect=BwCliMissingError("bw not found")),
        ):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        app.terminal_service.launch_ssh_in_terminal.assert_not_called()
        sevs = [n["severity"] for n in app._notifications]
        assert "error" in sevs
        msgs = [n["message"] for n in app._notifications]
        assert any("Bitwarden CLI" in m for m in msgs)

    def test_bw_session_locked_surfaces_friendly_error(self):
        """BwSessionMissingError -> notify error mentioning 'bw unlock'."""
        from servonaut.services.bw_resolver import BwSessionMissingError

        app = _make_connect_app()

        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_PERSONAL_RESOLVED),
            patch(self._P_BW_KEY, side_effect=BwSessionMissingError("vault locked")),
        ):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        app.terminal_service.launch_ssh_in_terminal.assert_not_called()
        msgs = [n["message"] for n in app._notifications]
        assert any("bw unlock" in m for m in msgs)

    def test_bw_item_not_found_surfaces_friendly_error(self):
        """BwItemNotFoundError -> notify error mentioning item UUID."""
        from servonaut.services.bw_resolver import BwItemNotFoundError

        app = _make_connect_app()

        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_PERSONAL_RESOLVED),
            patch(self._P_BW_KEY, side_effect=BwItemNotFoundError("not found")),
        ):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        app.terminal_service.launch_ssh_in_terminal.assert_not_called()
        msgs = [n["message"] for n in app._notifications]
        assert any("item" in m.lower() for m in msgs)

    def test_resolver_called_only_once_per_action(self):
        """SshRefResolver.resolve is invoked exactly once per connect action."""
        app = _make_connect_app()

        with patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=None) as mock_resolve:
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        mock_resolve.assert_awaited_once()

    def test_tier_notification_includes_source_name(self):
        """Notification message names the tier that resolved the credential."""
        app = _make_connect_app()

        with patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_LOCAL_RESOLVED):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        msgs = [n["message"] for n in app._notifications]
        assert any("local" in m.lower() for m in msgs)

    def test_personal_notification_names_personal_tier(self):
        """Notification says 'personal' when BW personal ref was used."""
        app = _make_connect_app()

        with (
            patch(self._P_RESOLVE, new_callable=AsyncMock, return_value=_PERSONAL_RESOLVED),
            patch(self._P_BW_KEY, return_value="KEY"),
            patch(self._P_PERSIST, return_value="/tmp/bw-fake.key"),
        ):
            screen = _make_connect_screen(app=app)
            self._run_flow(screen)

        msgs = [n["message"] for n in app._notifications]
        assert any("personal" in m.lower() for m in msgs)


# ---------------------------------------------------------------------------
# SshRefEditorModal — unit tests
# ---------------------------------------------------------------------------

class _FakeModalApp:
    """Minimal app double for SshRefEditorModal tests."""

    def __init__(self, bw_service=None):
        self.bw_ssh_config_service = bw_service
        self._notifications = []

    def notify(self, message, *, severity="information", markup=True, timeout=None):
        self._notifications.append({"message": message, "severity": severity})

    def run_worker(self, *args, **kwargs):
        pass


def _make_modal(instance=None, existing_ref=None, app=None):
    """Build SshRefEditorModal without mounting."""
    from servonaut.screens.ssh_ref_editor import SshRefEditorModal
    inst = instance or _make_instance()
    modal = SshRefEditorModal.__new__(SshRefEditorModal)
    modal._instance = inst
    modal._existing_ref = existing_ref
    modal._edit_mode = existing_ref is not None
    modal._dismissed_with = None
    if app is not None:
        modal.__class__ = type(
            "PatchedSshRefEditorModal",
            (SshRefEditorModal,),
            {"app": property(lambda self: app)},
        )
        app.screen_stack = [modal]  # the editor is on top
    return modal


class TestSshRefEditorModal:
    """Unit tests for SshRefEditorModal — no Textual pilot required."""

    def test_inherits_from_modal_screen(self):
        from textual.screen import ModalScreen
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        assert issubclass(SshRefEditorModal, ModalScreen)

    def test_generic_param_is_bool(self):
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        bases = getattr(SshRefEditorModal, "__orig_bases__", [])
        base_strs = [str(b) for b in bases]
        assert any("bool" in s for s in base_strs), (
            f"Expected ModalScreen[bool] in bases; got {base_strs}"
        )

    def test_add_mode_no_existing_ref(self):
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        inst = _make_instance()
        modal = SshRefEditorModal(inst, existing_ref=None)
        assert modal._edit_mode is False

    def test_edit_mode_with_existing_ref(self):
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        inst = _make_instance()
        existing = {"ssh_credential_ref": {"item_id": "bw-uuid-123"}}
        modal = SshRefEditorModal(inst, existing_ref=existing)
        assert modal._edit_mode is True

    def test_escape_binding_exists(self):
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        keys = [b.key for b in SshRefEditorModal.BINDINGS]
        assert "escape" in keys

    def test_save_empty_item_id_notifies_error_no_api_call(self):
        """Save with empty item_id → error notify, no API call."""
        bw = MagicMock()
        bw.put_personal_instance_ref = AsyncMock()
        fake_app = _FakeModalApp(bw_service=bw)
        modal = _make_modal(app=fake_app)

        # Patch Input query
        item_input = MagicMock()
        item_input.value = ""
        collection_input = MagicMock()
        collection_input.value = ""
        vault_input = MagicMock()
        vault_input.value = ""

        def _query_one(selector, widget_type=None):
            if "#item_id" in selector:
                return item_input
            if "#collection_id" in selector:
                return collection_input
            if "#vault_url" in selector:
                return vault_input
            raise ValueError(selector)

        modal.query_one = _query_one
        modal.dismiss = MagicMock()

        _run(modal._do_save())

        sevs = [n["severity"] for n in fake_app._notifications]
        assert "error" in sevs
        bw.put_personal_instance_ref.assert_not_awaited()
        modal.dismiss.assert_not_called()

    def test_save_success_calls_put_with_correct_body(self):
        """Save with valid item_id → PUT called with ssh_credential_ref body."""
        bw = MagicMock()
        bw.put_personal_instance_ref = AsyncMock(return_value={})
        fake_app = _FakeModalApp(bw_service=bw)
        inst = _make_instance(instance_id="i-abc123", provider="aws")
        modal = _make_modal(instance=inst, app=fake_app)

        item_input = MagicMock()
        item_input.value = "11111111-2222-3333-4444-555555555555"
        collection_input = MagicMock()
        collection_input.value = ""
        vault_input = MagicMock()
        vault_input.value = ""

        def _query_one(selector, widget_type=None):
            if "#item_id" in selector:
                return item_input
            if "#collection_id" in selector:
                return collection_input
            if "#vault_url" in selector:
                return vault_input
            raise ValueError(selector)

        modal.query_one = _query_one
        modal.dismiss = MagicMock()

        _run(modal._do_save())

        bw.put_personal_instance_ref.assert_awaited_once()
        call_kwargs = bw.put_personal_instance_ref.call_args
        assert call_kwargs.kwargs["ssh_credential_ref"]["item_id"] == "11111111-2222-3333-4444-555555555555"
        assert "ref" not in call_kwargs.kwargs  # never use 'ref' field directly
        modal.dismiss.assert_called_once_with(True)

    def test_save_optional_fields_included_when_set(self):
        """Collection ID and vault URL are included in ssh_credential_ref when set."""
        bw = MagicMock()
        bw.put_personal_instance_ref = AsyncMock(return_value={})
        fake_app = _FakeModalApp(bw_service=bw)
        modal = _make_modal(app=fake_app)

        item_input = MagicMock()
        item_input.value = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        collection_input = MagicMock()
        collection_input.value = "col-abc"
        vault_input = MagicMock()
        vault_input.value = "https://vault.example.com"

        def _query_one(selector, widget_type=None):
            if "#item_id" in selector:
                return item_input
            if "#collection_id" in selector:
                return collection_input
            if "#vault_url" in selector:
                return vault_input
            raise ValueError(selector)

        modal.query_one = _query_one
        modal.dismiss = MagicMock()

        _run(modal._do_save())

        call_kwargs = bw.put_personal_instance_ref.call_args
        ref = call_kwargs.kwargs["ssh_credential_ref"]
        assert ref["collection_id"] == "col-abc"
        assert ref["vault_url"] == "https://vault.example.com"

    def test_save_402_notifies_warning_modal_stays_open(self):
        """402 → warning notify, dismiss NOT called (modal stays open)."""
        from servonaut.services.api_client import APIError
        exc = APIError(code="payment_required", message="Upgrade required", status=402)
        bw = MagicMock()
        bw.put_personal_instance_ref = AsyncMock(side_effect=exc)
        fake_app = _FakeModalApp(bw_service=bw)
        modal = _make_modal(app=fake_app)

        item_input = MagicMock()
        item_input.value = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        collection_input = MagicMock()
        collection_input.value = ""
        vault_input = MagicMock()
        vault_input.value = ""

        def _query_one(selector, widget_type=None):
            if "#item_id" in selector:
                return item_input
            if "#collection_id" in selector:
                return collection_input
            if "#vault_url" in selector:
                return vault_input
            raise ValueError(selector)

        modal.query_one = _query_one
        modal.dismiss = MagicMock()

        _run(modal._do_save())

        sevs = [n["severity"] for n in fake_app._notifications]
        assert "warning" in sevs
        msgs = [n["message"] for n in fake_app._notifications]
        assert any("/pricing" in m for m in msgs)
        modal.dismiss.assert_not_called()

    def test_save_422_notifies_server_message_verbatim(self):
        """422 → server error message notified verbatim."""
        from servonaut.services.api_client import APIError
        server_msg = "item_id must be a valid UUID"
        exc = APIError(code="unprocessable", message=server_msg, status=422)
        bw = MagicMock()
        bw.put_personal_instance_ref = AsyncMock(side_effect=exc)
        fake_app = _FakeModalApp(bw_service=bw)
        modal = _make_modal(app=fake_app)

        item_input = MagicMock()
        item_input.value = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        collection_input = MagicMock()
        collection_input.value = ""
        vault_input = MagicMock()
        vault_input.value = ""

        def _query_one(selector, widget_type=None):
            if "#item_id" in selector:
                return item_input
            if "#collection_id" in selector:
                return collection_input
            if "#vault_url" in selector:
                return vault_input
            raise ValueError(selector)

        modal.query_one = _query_one
        modal.dismiss = MagicMock()

        _run(modal._do_save())

        msgs = [n["message"] for n in fake_app._notifications]
        assert server_msg in msgs

    def test_delete_calls_delete_api_and_dismisses_true(self):
        """Delete → calls delete_personal_instance_ref, dismisses True."""
        bw = MagicMock()
        bw.delete_personal_instance_ref = AsyncMock(return_value=None)
        fake_app = _FakeModalApp(bw_service=bw)
        inst = _make_instance(instance_id="i-abc123", provider="aws")
        existing = {"ssh_credential_ref": {"item_id": "bw-uuid"}}
        modal = _make_modal(instance=inst, existing_ref=existing, app=fake_app)
        modal.dismiss = MagicMock()

        _run(modal._do_delete())

        bw.delete_personal_instance_ref.assert_awaited_once_with(
            provider="aws",
            instance_id="i-abc123",
        )
        modal.dismiss.assert_called_once_with(True)

    def test_delete_api_error_notifies_and_stays_open(self):
        """Delete API error → notify error, dismiss not called."""
        from servonaut.services.api_client import APIError
        exc = APIError(code="not_found", message="Ref not found", status=404)
        bw = MagicMock()
        bw.delete_personal_instance_ref = AsyncMock(side_effect=exc)
        fake_app = _FakeModalApp(bw_service=bw)
        modal = _make_modal(app=fake_app)
        modal.dismiss = MagicMock()

        _run(modal._do_delete())

        sevs = [n["severity"] for n in fake_app._notifications]
        assert "error" in sevs
        modal.dismiss.assert_not_called()

    def test_cancel_action_dismisses_false(self):
        """action_cancel (ESC binding) dismisses with False."""
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        modal = SshRefEditorModal(_make_instance())
        modal.dismiss = MagicMock()
        modal.action_cancel()
        modal.dismiss.assert_called_once_with(False)


# ---------------------------------------------------------------------------
# ServerActionsScreen.action_manage_ssh_ref — integration
# ---------------------------------------------------------------------------

class TestManageSshRefAction:
    def test_manage_ssh_ref_binding_registered(self):
        """'r' binding for action_manage_ssh_ref must be in BINDINGS."""
        keys = [b.key for b in ServerActionsScreen.BINDINGS]
        assert "r" in keys, f"Expected 'r' in BINDINGS; got {keys}"

    def test_action_manage_ssh_ref_method_exists(self):
        assert hasattr(ServerActionsScreen, "action_manage_ssh_ref")
        assert callable(ServerActionsScreen.action_manage_ssh_ref)

    def test_manage_ssh_ref_flow_method_exists(self):
        assert hasattr(ServerActionsScreen, "_manage_ssh_ref_flow")

    def test_no_bw_service_shows_warning(self):
        """When bw_ssh_config_service is absent, shows warning."""
        fake_app = _FakeApp(bw_service=None)
        screen = _make_screen(app=fake_app)
        _run(screen._manage_ssh_ref_flow())
        sevs = [n["severity"] for n in fake_app._notifications]
        assert "warning" in sevs

    def test_pushes_modal_in_add_mode_when_no_existing_ref(self):
        """When no ref exists, SshRefEditorModal pushed in add mode."""
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(return_value=None)
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(app=fake_app)
        _run(screen._manage_ssh_ref_flow())
        assert len(fake_app._pushed_screens) == 1
        modal = fake_app._pushed_screens[0]
        assert isinstance(modal, SshRefEditorModal)
        assert modal._edit_mode is False

    def test_pushes_modal_in_edit_mode_when_ref_exists(self):
        """When ref exists, SshRefEditorModal pushed in edit mode."""
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        ref_row = {"ssh_credential_ref": {"item_id": "bw-existing"}}
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(return_value=ref_row)
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(app=fake_app)
        _run(screen._manage_ssh_ref_flow())
        assert len(fake_app._pushed_screens) == 1
        modal = fake_app._pushed_screens[0]
        assert isinstance(modal, SshRefEditorModal)
        assert modal._edit_mode is True


# ---------------------------------------------------------------------------
# ConfirmSshVerifyModal no-ref path now pushes SshRefEditorModal
# ---------------------------------------------------------------------------

class TestVerifySshNoRefPathPushesEditorModal:
    def test_no_ref_confirmed_pushes_ssh_ref_editor(self):
        """When has_ref=False and user confirms, SshRefEditorModal is pushed."""
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(return_value=None)
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(app=fake_app)
        _run(screen._verify_ssh_flow())
        # Two pushes: ConfirmSshVerifyModal first, then SshRefEditorModal
        assert len(fake_app._pushed_screens) == 2
        assert isinstance(fake_app._pushed_screens[0], ConfirmSshVerifyModal)
        assert isinstance(fake_app._pushed_screens[1], SshRefEditorModal)

    def test_no_ref_confirmed_does_not_show_stub_notify(self):
        """The old 'not yet implemented' stub notify must NOT appear."""
        bw = MagicMock()
        bw.get_personal_instance_ref = AsyncMock(return_value=None)
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(app=fake_app)
        _run(screen._verify_ssh_flow())
        msgs = [n["message"] for n in fake_app._notifications]
        assert not any("not yet implemented" in m for m in msgs)


def _bind_with(inst, *, connection_service=None, login=""):
    """Run Use Vault Key for *inst* and return the ``bind_personal`` arguments."""
    from servonaut.services.vault.command_service import VaultCommandService

    app = _FakeApp()
    app._push_screen_wait_result = {
        "vault_id": "v", "item_id": "i", "team": "", "login": login, "host_keys": "ssh-ed25519 AAAA",
    }
    service = MagicMock()
    service.bind_personal = AsyncMock(return_value={"source": "servonaut_vault"})
    # The real destination rule, with the connection rules given.
    runtime = SimpleNamespace(connection_service=connection_service)
    service.ssh_destination = lambda instance: VaultCommandService.ssh_destination(runtime, instance)
    app.vault_command_service = service
    screen = _make_screen(instance=inst, app=app)
    flows = []
    screen.run_worker = lambda coroutine, **_kwargs: flows.append(coroutine)

    screen.action_use_vault_key()
    _run(flows[0])
    return app, service.bind_personal.await_args


class TestUseVaultKeyForAwsServer:
    def test_an_aws_row_without_a_provider_binds_as_aws(self):
        # AWS inventory rows carry no provider key; binding used to send an
        # empty provider and fail validation.
        inst = {"id": "i-0abc", "name": "web-1", "public_ip": "198.51.100.7", "private_ip": "10.0.0.7"}

        app, call = _bind_with(inst, login="ubuntu")

        assert call is not None, app._notifications
        assert (call.kwargs["provider"], call.kwargs["instance_id"]) == ("aws", "i-0abc")
        assert (call.kwargs["hostname"], call.kwargs["port"]) == ("198.51.100.7", 22)

    def test_a_server_behind_a_bastion_is_pinned_under_its_private_address(self):
        inst = {"id": "i-0abc", "name": "web-1", "public_ip": "198.51.100.7", "private_ip": "10.0.0.7"}
        profile = SimpleNamespace(bastion_host="bastion.example.test")
        rules = MagicMock()
        rules.resolve_profile.return_value = profile
        rules.get_target_host.side_effect = lambda row, prof: row["private_ip"] if prof else row["public_ip"]

        _app, call = _bind_with(inst, connection_service=rules, login="ubuntu")

        assert call.kwargs["hostname"] == "10.0.0.7"

    def test_a_server_with_no_address_is_not_bound(self):
        inst = {"id": "i-0abc", "name": "web-1"}

        app, call = _bind_with(inst, login="ubuntu")

        assert call is None
        assert "no address" in app._notifications[-1]["message"]


class TestUseVaultKeyForCustomServer:
    def test_custom_server_binds_by_name_with_the_custom_provider(self):
        inst = {
            "id": "custom-Web 1", "name": "Web 1", "host": "192.0.2.10", "is_custom": True,
            "provider": "DigitalOcean", "port": 2222, "username": "deploy",
        }
        app, call = _bind_with(inst)

        kwargs = call.kwargs
        # The provider label of a custom server is free text: the binding uses
        # "custom" and the server's name, whatever the label says.
        assert (kwargs["provider"], kwargs["instance_id"]) == ("custom", "Web 1")
        assert (kwargs["hostname"], kwargs["port"], kwargs["login"]) == ("192.0.2.10", 2222, "deploy")
        assert app._notifications[-1]["message"] == "Vault key bound. Your key: Servonaut Vault."


# ---------------------------------------------------------------------------
# Personal Servonaut Vault bindings: details panel and Verify SSH
# ---------------------------------------------------------------------------

_VAULT_RESOLVED = ResolvedSshRef(
    source="vault",
    login_user="deploy",
    identity_agent="/run/agent.sock",
    identity_file="/run/key.pub",
    known_hosts_path="/run/known_hosts",
)


def _vault_app(*, binding=None, binding_raises=None, identity=True, verify_rc=0):
    """A connect-ready fake app with a vault service holding *binding*."""
    app = _make_connect_app()
    service = MagicMock()
    service.store.identity = object() if identity else None
    if binding_raises is not None:
        service.personal_binding = AsyncMock(side_effect=binding_raises)
    else:
        service.personal_binding = AsyncMock(return_value=binding)
    app.vault_command_service = service
    app.bw_ssh_config_service = MagicMock()
    app.bw_ssh_config_service.get_personal_instance_ref = AsyncMock(return_value=None)
    app._pushed = []

    async def push_screen_wait(modal):
        app._pushed.append(modal)
        return True

    app.push_screen_wait = push_screen_wait
    app._verify_rc = verify_rc
    return app


class TestPersonalVaultBindingLabel:
    def test_a_personal_binding_is_shown_as_servonaut_vault(self):
        app = _vault_app(binding={"source": "servonaut_vault", "valid": True})
        screen = _make_connect_screen(app=app)

        _run(screen._refresh_vault_binding())

        assert "SSH credential: Servonaut Vault" in screen._credential_source_line().plain
        app.vault_command_service.personal_binding.assert_awaited_once()

    def test_a_binding_without_a_source_is_still_a_vault_binding(self):
        app = _vault_app(binding={"valid": True})
        screen = _make_connect_screen(app=app)

        _run(screen._refresh_vault_binding())

        assert "Servonaut Vault" in screen._credential_source_line().plain

    def test_no_binding_keeps_automatic_resolution(self):
        app = _vault_app(binding=None)
        screen = _make_connect_screen(app=app)

        _run(screen._refresh_vault_binding())

        assert "Automatic resolution" in screen._credential_source_line().plain

    def test_a_failed_lookup_keeps_automatic_resolution(self):
        app = _vault_app(binding_raises=RuntimeError("offline"))
        screen = _make_connect_screen(app=app)

        _run(screen._refresh_vault_binding())

        assert "Automatic resolution" in screen._credential_source_line().plain

    def test_nothing_is_looked_up_without_an_unlocked_vault_identity(self):
        app = _vault_app(binding={"source": "servonaut_vault"}, identity=False)
        screen = _make_connect_screen(app=app)

        _run(screen._refresh_vault_binding())

        app.vault_command_service.personal_binding.assert_not_awaited()
        assert "Automatic resolution" in screen._credential_source_line().plain

    def test_a_shared_servers_own_binding_is_not_looked_up_again(self):
        inst = _make_instance()
        inst["credential_binding"] = {"source": "bitwarden"}
        app = _vault_app(binding={"source": "servonaut_vault"})
        screen = _make_connect_screen(instance=inst, app=app)

        _run(screen._refresh_vault_binding())

        app.vault_command_service.personal_binding.assert_not_awaited()
        assert "SSH credential: Bitwarden" in screen._credential_source_line().plain

    def test_a_late_empty_answer_does_not_undo_a_bind(self):
        app = _vault_app(binding=None)
        screen = _make_connect_screen(app=app)
        screen._vault_binding_source = "servonaut_vault"

        _run(screen._refresh_vault_binding())

        assert "Servonaut Vault" in screen._credential_source_line().plain


class TestVerifySshWithVaultKey:
    def _verify(self, app, *, resolved=_VAULT_RESOLVED, resolve_raises=None):
        screen = _make_connect_screen(app=app)
        resolver = MagicMock()
        if resolve_raises is not None:
            resolver.resolve = AsyncMock(side_effect=resolve_raises)
        else:
            resolver.resolve = AsyncMock(return_value=resolved)
        proc = SimpleNamespace(returncode=app._verify_rc, stdout="", stderr="")
        with patch.object(type(screen), "_ssh_ref_resolver", AsyncMock(return_value=resolver)), \
                patch("servonaut.screens.server_actions.run_ssh", return_value=proc) as run:
            _run(screen._verify_ssh_flow())
        return screen, run

    def test_a_vault_bound_server_is_checked_with_its_vault_key(self):
        app = _vault_app(binding={"source": "servonaut_vault"})

        screen, run = self._verify(app)

        modal = app._pushed[0]
        assert isinstance(modal, ConfirmSshVerifyModal) and modal._vault is True
        # The Bitwarden ref is never consulted for a vault-bound server.
        app.bw_ssh_config_service.get_personal_instance_ref.assert_not_awaited()
        build = app.ssh_service.build_ssh_command.call_args.kwargs
        assert build["remote_command"] == "true"
        assert build["identity_agent"] == "/run/agent.sock"
        assert build["known_hosts_file"] == "/run/known_hosts"
        assert "BatchMode=yes" in build["extra_options"]
        assert build["username"] == "deploy"
        run.assert_called_once()
        assert app._notifications[-1]["message"] == "SSH verified with the Servonaut Vault key."
        assert "Servonaut Vault" in screen._credential_source_line().plain

    def test_a_refused_vault_key_is_reported(self):
        app = _vault_app(binding={"source": "servonaut_vault"}, verify_rc=255)

        self._verify(app)

        note = app._notifications[-1]
        assert note["severity"] == "error"
        assert "pinned" in note["message"]

    def test_an_unusable_vault_credential_fails_closed(self):
        app = _vault_app(binding={"source": "servonaut_vault"})

        _screen, run = self._verify(app, resolve_raises=RuntimeError("locked"))

        run.assert_not_called()
        assert app._notifications[-1]["severity"] == "error"
        assert "could not be used" in app._notifications[-1]["message"]

    def test_a_non_vault_resolution_is_not_probed(self):
        app = _vault_app(binding={"source": "servonaut_vault"})

        _screen, run = self._verify(app, resolved=_LOCAL_RESOLVED)

        run.assert_not_called()
        assert "could not be loaded" in app._notifications[-1]["message"]

    def test_a_server_without_a_vault_binding_keeps_the_bitwarden_flow(self):
        app = _vault_app(binding=None)

        self._verify(app)

        app.bw_ssh_config_service.get_personal_instance_ref.assert_awaited_once()
        modal = app._pushed[0]
        assert isinstance(modal, ConfirmSshVerifyModal) and modal._vault is False


class TestConfirmSshVerifyModalVaultText:
    def test_the_vault_variant_describes_the_vault_check(self):
        modal = ConfirmSshVerifyModal(host="192.0.2.10", has_ref=False, vault=True)

        assert modal._vault is True
        assert modal._has_ref is False


# ---------------------------------------------------------------------------
# _resolve_and_launch_ssh — a team key that is gone
# ---------------------------------------------------------------------------

_LOST_KEY = (
    "Your vault key for this server is gone: it came from a team vault "
    "you no longer own or administer."
)


def _lost_key_connect(*, resolved: bool, takes: list):
    runtime = MagicMock()
    runtime.take_lost_team_key = MagicMock(side_effect=takes)
    app = MagicMock()
    app.demo_mode = False
    app.redaction_service = None
    app.instances = []
    app.vault_command_service = runtime
    app.vault_lease_cache = None
    app.connection_service.resolve_profile.return_value = None
    app.connection_service.get_extra_options.return_value = []
    app.ssh_service.get_key_path.return_value = None
    app.ssh_service.discover_key.return_value = None
    app.ssh_service.build_ssh_command.return_value = ["ssh"]
    app.terminal_service.launch_ssh_in_terminal.return_value = True
    app.config_manager.get.return_value.default_username = "ec2-user"
    ref = SimpleNamespace(source="local", local_key_path=None, login_user=None) if resolved else None
    resolver = MagicMock(resolve=AsyncMock(return_value=ref))
    screen = object.__new__(ServerActionsScreen)
    screen._instance = _make_instance()
    screen._vault_binding_source = "servonaut_vault"
    screen._render_server_info = MagicMock()

    async def connect():
        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: app)), \
                patch.object(type(screen), "is_mounted", new_callable=lambda: property(lambda self: True)), \
                patch.object(screen, "_ssh_ref_resolver", AsyncMock(return_value=resolver)):
            await screen._resolve_and_launch_ssh(MagicMock())

    return screen, app, connect


def _warnings(app) -> list:
    return [c for c in app.notify.call_args_list if c.args and c.args[0].startswith("Your vault key")]


class TestLostTeamKeyOnConnect:
    def test_the_notice_says_the_connection_goes_on_without_it(self):
        screen, app, connect = _lost_key_connect(resolved=True, takes=[True, False])
        asyncio.run(connect())
        (notice,) = _warnings(app)
        assert notice.args[0] == f"{_LOST_KEY} Connecting without it."
        assert notice.kwargs["markup"] is False
        assert notice.kwargs["severity"] == "warning"
        assert screen._vault_binding_source is None
        screen._render_server_info.assert_called_once()

    def test_the_notice_stands_alone_when_nothing_resolved(self):
        screen, app, connect = _lost_key_connect(resolved=False, takes=[True, False])
        asyncio.run(connect())
        (notice,) = _warnings(app)
        assert notice.args[0] == _LOST_KEY
        assert notice.kwargs["markup"] is False
        assert app.notify.call_args.args[0] == (
            "No SSH key configured for this instance. Press u to bind a Vault key or open Local SSH keys."
        )

    def test_it_is_not_repeated_on_the_next_connect(self):
        screen, app, connect = _lost_key_connect(resolved=True, takes=[True, False])
        asyncio.run(connect())
        asyncio.run(connect())
        assert len(_warnings(app)) == 1

    def test_nothing_is_said_without_a_lost_key(self):
        screen, app, connect = _lost_key_connect(resolved=True, takes=[False])
        asyncio.run(connect())
        assert _warnings(app) == []
        assert screen._vault_binding_source == "servonaut_vault"


# ---------------------------------------------------------------------------
# Custom servers: refs live under the shared route keys
# ---------------------------------------------------------------------------

_COLO = {
    "id": "custom-web-1", "name": "web-1", "provider": "Colo",
    "is_custom": True, "public_ip": "1.1.1.1",
}
_LEGACY = {**_COLO, "provider": "Hetzner"}


def _route_id() -> str:
    from servonaut.services.vault.personal_targets import custom_binding_id
    return custom_binding_id("web-1")


def _lookup_bw(held: dict):
    """A service double holding refs under the given (provider, id) keys."""
    bw = MagicMock()
    bw.lookups = []

    async def _get(provider, instance_id):
        bw.lookups.append((provider, instance_id))
        return held.get((provider, instance_id))

    bw.get_personal_instance_ref = AsyncMock(side_effect=_get)
    bw.report_personal_instance_verify = AsyncMock(return_value={})
    return bw


class TestCustomServerRefKeys:
    def test_manage_flow_preloads_new_key(self):
        row = {"ssh_credential_ref": {"item_id": "item-1"}}
        bw = _lookup_bw({("custom", _route_id()): row})
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(instance=dict(_COLO), app=fake_app)
        _run(screen._manage_ssh_ref_flow())
        assert bw.lookups == [("custom", _route_id())]
        modal = fake_app._pushed_screens[0]
        assert modal._edit_mode is True
        assert modal._existing_ref == row

    def test_manage_flow_falls_back_to_legacy_key(self):
        row = {"ssh_credential_ref": {"item_id": "item-1"}}
        bw = _lookup_bw({("hetzner", "custom-web-1"): row})
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(instance=dict(_LEGACY), app=fake_app)
        _run(screen._manage_ssh_ref_flow())
        assert bw.lookups == [("custom", _route_id()), ("hetzner", "custom-web-1")]
        assert fake_app._pushed_screens[0]._existing_ref == row

    def test_verify_flow_reports_under_new_key_and_marks_row(self):
        row = {"ssh_credential_ref": {"item_id": "item-1"}}
        bw = _lookup_bw({("custom", _route_id()): row})
        listed = {"id": "custom-web-1", "name": "web-1"}
        fake_app = _FakeApp(bw_service=bw, instances=[listed])
        screen = _make_screen(instance=dict(_COLO), app=fake_app)

        async def _probe(item_id, host):
            return "verified"

        screen._run_ssh_probe = _probe
        _run(screen._verify_ssh_flow())
        kwargs = bw.report_personal_instance_verify.call_args.kwargs
        assert (kwargs["provider"], kwargs["instance_id"]) == ("custom", _route_id())
        assert listed["ssh_verify_status"] == "verified"

    def test_verify_flow_reports_under_legacy_key(self):
        row = {"ssh_credential_ref": {"item_id": "item-1"}}
        bw = _lookup_bw({("hetzner", "custom-web-1"): row})
        fake_app = _FakeApp(bw_service=bw)
        screen = _make_screen(instance=dict(_LEGACY), app=fake_app)

        async def _probe(item_id, host):
            return "verified"

        screen._run_ssh_probe = _probe
        _run(screen._verify_ssh_flow())
        kwargs = bw.report_personal_instance_verify.call_args.kwargs
        assert (kwargs["provider"], kwargs["instance_id"]) == ("hetzner", "custom-web-1")


# ---------------------------------------------------------------------------
# Fleet list launchers
# ---------------------------------------------------------------------------

class TestFleetLaunchers:
    @staticmethod
    def _fleet(instance):
        from unittest.mock import PropertyMock

        from servonaut.screens.instance_list import InstanceListScreen

        screen = InstanceListScreen.__new__(InstanceListScreen)
        screen._get_selected_running_instance = lambda: instance
        patcher = patch.object(
            InstanceListScreen, "app", new_callable=PropertyMock, return_value="the-app"
        )
        return screen, patcher

    @pytest.mark.parametrize("action,launcher,kwargs", [
        ("action_open_files", "open_files", {}),
        ("action_open_console", "open_console", {}),
        ("action_follow_log", "open_console", {"pick_log": True}),
    ])
    def test_actions_call_the_launcher(self, action, launcher, kwargs, monkeypatch):
        calls = []
        monkeypatch.setattr(
            f"servonaut.screens.server_tools.{launcher}",
            lambda *args, **options: calls.append((args, options)),
        )
        instance = {"id": "i-1"}
        screen, patcher = self._fleet(instance)
        with patcher:
            getattr(screen, action)()
        assert calls == [(("the-app", instance), kwargs)]

    @pytest.mark.parametrize("action", ["action_open_files", "action_open_console", "action_follow_log"])
    def test_no_selected_server_launches_nothing(self, action, monkeypatch):
        calls = []
        for name in ("open_files", "open_console"):
            monkeypatch.setattr(
                f"servonaut.screens.server_tools.{name}", lambda *a, **k: calls.append(1)
            )
        screen, patcher = self._fleet(None)
        with patcher:
            getattr(screen, action)()
        assert calls == []

    def test_keys_are_bound_to_the_new_actions(self):
        from servonaut.screens.instance_list import InstanceListScreen

        bound = {b.key: (b.action, b.description) for b in InstanceListScreen.BINDINGS}
        assert bound["b"] == ("open_files", "Files")
        assert bound["t"] == ("open_files", "Files")
        assert bound["c"] == ("open_console", "Console")
        assert bound["l"] == ("follow_log", "Logs")


# ---- keys that press a button ------------------------------------------------


_AWS_ROW = {"id": "i-example-1", "name": "web-1", "type": "t3.micro", "state": "running",
            "public_ip": "1.1.1.1", "region": "us-east-1"}


class TestServerActionKeys:
    @pytest.mark.asyncio
    async def test_i_copies_the_id_exactly_as_the_click(self):
        from tests._async_bounds import wait_until
        from tests.test_workflow_navigation_bridges import _make_cloud_host

        app = _make_cloud_host(lambda: ServerActionsScreen(dict(_AWS_ROW)))
        async with app.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
            screen = app.screen
            copied = []
            with patch.object(screen, "_copy_to_clipboard", lambda text, what: copied.append(text)):
                screen.query_one("#btn_copy_id").press()
                await pilot.pause()
                await pilot.press("i")
                await pilot.pause()
            assert len(copied) == 2 and copied[0] == copied[1] == "i-example-1"

    @pytest.mark.asyncio
    async def test_x_opens_the_stop_question_and_stops_only_after_yes(self):
        from servonaut.screens.power_confirm import PowerActionConfirmModal
        from tests._async_bounds import wait_until
        from tests.test_workflow_navigation_bridges import _make_cloud_host

        app = _make_cloud_host(lambda: ServerActionsScreen(dict(_AWS_ROW)))
        app.aws_service.stop_instance = AsyncMock(return_value=True)
        async with app.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
            screen = app.screen
            await wait_until(lambda: not screen.query_one("#btn_power_stop").disabled)
            await pilot.press("x")
            await wait_until(lambda: isinstance(app.screen, PowerActionConfirmModal))
            await wait_until(lambda: app.focused is not None)
            assert app.focused.id == "btn_power_confirm_no"
            app.aws_service.stop_instance.assert_not_awaited()
            await pilot.press("y")
            await wait_until(lambda: app.aws_service.stop_instance.await_count == 1)

    @pytest.mark.asyncio
    async def test_keys_of_a_provider_card_that_is_not_shown_do_nothing(self):
        from tests._async_bounds import wait_until
        from tests.test_workflow_navigation_bridges import _make_cloud_host

        app = _make_cloud_host(lambda: ServerActionsScreen(dict(_AWS_ROW)))
        async with app.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
            screen = app.screen
            assert not screen.query("#btn_ovh_snapshots")
            await pilot.press("n", "z", "F", "I")
            await pilot.pause()
            assert app.screen is screen

    @pytest.mark.asyncio
    async def test_a_disabled_power_button_ignores_its_key(self):
        from servonaut.screens.power_confirm import PowerActionConfirmModal
        from tests._async_bounds import wait_until
        from tests.test_workflow_navigation_bridges import _make_cloud_host

        row = {"id": "i-example-2", "name": "db-1", "type": "t3.small", "state": "stopped",
               "region": "us-east-1"}
        app = _make_cloud_host(lambda: ServerActionsScreen(dict(row)))
        async with app.run_test(size=(160, 50)) as pilot:
            await wait_until(lambda: isinstance(app.screen, ServerActionsScreen) and app.screen.is_mounted)
            screen = app.screen
            await wait_until(lambda: bool(screen.query("#btn_power_stop")))
            assert screen.query_one("#btn_power_stop").disabled
            await pilot.press("x", "X")
            await pilot.pause()
            assert not isinstance(app.screen, PowerActionConfirmModal)


class TestDialogKeys:
    @staticmethod
    def _host(modal):
        from textual.app import App

        class _Host(App):
            def __init__(self):
                super().__init__()
                self.results = []

            def on_mount(self):
                self.push_screen(modal, self.results.append)

        return _Host()

    @pytest.mark.asyncio
    async def test_y_confirms_the_ssh_check_like_the_button(self):
        app = self._host(ConfirmSshVerifyModal("web-1", has_ref=True))
        async with app.run_test() as pilot:
            await pilot.pause()
            await pilot.press("y")
            await pilot.pause()
        assert app.results == [True]

    @pytest.mark.asyncio
    async def test_u_updates_the_own_key_while_enter_keeps_it(self):
        from servonaut.screens.server_actions import OwnKeyUpdateModal

        app = self._host(OwnKeyUpdateModal("Your key differs."))
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.focused.id == "own_key_keep"
            await pilot.press("u")
            await pilot.pause()
        assert app.results == [True]

    @pytest.mark.asyncio
    async def test_ctrl_s_continues_while_the_team_select_has_focus(self):
        from servonaut.screens.server_actions import TeamTargetModal

        teams = [{"slug": "ops", "name": "Ops"}, {"slug": "dev", "name": "Dev"}]
        app = self._host(TeamTargetModal(teams))
        async with app.run_test() as pilot:
            await pilot.pause()
            assert app.focused.id == "team_target_select"
            await pilot.press("ctrl+s")
            await pilot.pause()
        assert app.results == [teams[0]]
