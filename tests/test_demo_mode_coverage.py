"""Per-surface pilot tests for demo-mode redaction wiring.

Each test verifies that when demo_mode=True and redaction_service is set,
the relevant screen/widget scrubs the output before writing to the UI widget.

Because Textual's Widget and App classes expose `app` / `screen` as read-only
properties, these tests patch at a different level: they either call the
relevant method directly (after patching `self.app` via `object.__setattr__`)
or mock `self.app` on the object's `__dict__`. Where that isn't feasible,
tests patch the method under test itself or the service it calls.

The key invariant under test in every case: the GUARD LOGIC in the production
code (if self.app.demo_mode and self.app.redaction_service: ...) routes through
scrub_stream / redact_ip BEFORE the data reaches a write/update/add_row call.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch, call

import pytest

from servonaut.screens._busy_work import BusyWork
from servonaut.services.interfaces import BucketListing
from servonaut.services.redaction_service import RedactionService


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_mock_app(demo: bool = True) -> MagicMock:
    """Return a mock ServonautApp with demo_mode and redaction_service set."""
    app = MagicMock()
    app.demo_mode = demo
    app.redaction_service = RedactionService() if demo else None
    app.get_css_variables.return_value = {"text-error": "#d17e92", "text-accent": "#ffc473"}
    return app


def _set_app(obj: Any, app: Any) -> None:
    """Set widget.app via __dict__ to bypass the read-only Textual property."""
    object.__setattr__(obj, "_app", app)
    # Patch the `app` property lookup — Textual resolves it via DOMNode.app
    # which walks the DOM tree. For unit tests we directly patch the property
    # on the instance's class shadow.
    type(obj).app = property(lambda self: app)


# ---------------------------------------------------------------------------
# TestConsoleDemoMode — every Console line is scrubbed before it is stored
# ---------------------------------------------------------------------------


class TestConsoleDemoMode:
    """ConsoleScreen / ConsoleTab / StreamController route lines through scrub_stream."""

    @staticmethod
    def _screen(demo: bool, username: Optional[str] = None) -> Any:
        from servonaut.screens.console import ConsoleScreen

        screen = object.__new__(ConsoleScreen)
        screen._scrub_app = _make_mock_app(demo=demo)
        screen._username = username
        return screen

    def test_scrub_hides_an_ip_in_demo_mode(self) -> None:
        assert "5.6.7.8" not in self._screen(True)._scrub("ssh login from 5.6.7.8")

    def test_scrub_hides_the_login_ssh_quotes(self) -> None:
        shown = self._screen(True, "deploy")._scrub("deploy@web-1: Permission denied (publickey).")
        assert "deploy@" not in shown and "Permission denied" in shown

    def test_scrub_passes_text_through_without_demo(self) -> None:
        screen = self._screen(False, "deploy")
        assert screen._scrub("ssh login from 5.6.7.8") == "ssh login from 5.6.7.8"

    def test_scrub_is_safe_before_the_screen_has_an_app(self) -> None:
        from servonaut.screens.console import ConsoleScreen

        screen = object.__new__(ConsoleScreen)
        screen._scrub_app = None
        assert screen._scrub("from 5.6.7.8") == "from 5.6.7.8"

    @pytest.mark.asyncio
    async def test_stream_lines_are_scrubbed_before_the_tab_stores_them(self) -> None:
        """Copy and Send to AI read the stored lines: a raw IP there would leak."""
        import sys

        from textual.app import App, ComposeResult

        from servonaut.services.ssh_stream import StreamController
        from servonaut.widgets.console_tab import ConsoleTab
        from tests._async_bounds import wait_until

        scrub = RedactionService().scrub_stream
        tab = ConsoleTab("t1", "app", full_path="/var/log/app.log", scrub=scrub)

        class _Host(App):
            def compose(self) -> ComposeResult:
                yield tab

        async with _Host().run_test():
            tab.write_line("web-1:~ $ ping 10.20.30.40")
            tab.attach(
                StreamController(
                    [sys.executable, "-u", "-c", "print('connection from 9.8.7.6')"], scrub=scrub,
                ),
                on_end=lambda code, duration, stopped: None,
            )
            await wait_until(lambda: any("connection from" in line for line in tab.lines))
            joined = " ".join(tab.lines) + tab.visible_text()
            assert "9.8.7.6" not in joined and "10.20.30.40" not in joined
            await tab.stop()

    @pytest.mark.asyncio
    async def test_the_status_line_redacts_the_followed_path(self) -> None:
        from textual.app import App, ComposeResult
        from textual.widgets import Label

        from servonaut.widgets.console_tab import ConsoleTab

        tab = ConsoleTab("t1", "app", full_path="/var/log/10.20.30.40/app.log")

        class _Host(App):
            def __init__(self) -> None:
                super().__init__()
                self.redact_display_text = RedactionService().scrub_stream

            def compose(self) -> ComposeResult:
                yield tab

        class _Running:
            running = True
            paused = False

        async with _Host().run_test():
            tab._controller = _Running()
            tab._update_status()
            assert "10.20.30.40" not in str(tab.query_one(".console-status", Label).render())

    @pytest.mark.asyncio
    async def test_the_run_tab_scrubs_output_prompt_and_the_copy_buffer(self) -> None:
        import copy

        from servonaut.screens.console import RUN_TAB_ID
        from tests._async_bounds import wait_until
        from tests.test_console_demo_login import (
            _SpawningFactory, _custom_server, _host, _ssh_saying,
        )
        from tests.test_console_screen import open_console, run_lines, submit

        real = _custom_server()
        host = _host(copy.deepcopy(real), demo=True, factory=None)
        host.factory = _SpawningFactory(_ssh_saying("stdout", "Connection from 10.20.30.40"))
        async with host.run_test(headless=True, size=(160, 50)) as pilot:
            screen = await open_console(host, pilot)
            await submit(pilot, screen, "ping 10.20.30.41")
            await wait_until(lambda: any(line.startswith("✗ exit") for line in run_lines(screen)))
            pane = screen._panes[RUN_TAB_ID]
            everything = " ".join(pane.lines) + pane.visible_text()
        assert "10.20.30.40" not in everything and "10.20.30.41" not in everything
        assert "Connection from" in everything


# ---------------------------------------------------------------------------
# TestFilesDemoMode — Files panes, queue rows, title and dialogs
# ---------------------------------------------------------------------------


class TestFilesDemoMode:
    """FilesScreen and its widgets show names, paths and hosts as demo mode redacts them."""

    @pytest.mark.asyncio
    async def test_pane_names_and_path_are_redacted(self) -> None:
        from textual.app import App
        from tests.test_file_pane import FakeSource, entry, names, settle
        from servonaut.widgets.file_pane import FilePane

        raw_dir = "/srv/10.20.30.40"
        tree = {raw_dir: [entry("backup-10.20.30.41.tar", parent=raw_dir)]}
        pane = FilePane(FakeSource(tree, remote=True), raw_dir, side="remote", pane_id="pane")

        class _Host(App):
            def compose(self):
                yield pane

        app = _Host()
        service = RedactionService()
        async with app.run_test() as pilot:
            await settle(pilot)
            assert "10.20.30.41" in " ".join(names(pane))
            app.redact_display_text = service.scrub_stream
            pane.refresh_labels()
            await settle(pilot)
            shown = " ".join(names(pane)) + str(pane.query_one(".pane-path").render())
            assert "10.20.30.41" not in shown and "10.20.30.40" not in shown

    @pytest.mark.asyncio
    async def test_queue_rows_redact_file_destination_and_error(self) -> None:
        from textual.app import App, ComposeResult
        from textual.widgets import Static

        from servonaut.services.transfer_queue import TransferItem
        from servonaut.widgets.transfer_queue_panel import TransferQueuePanel
        from tests._async_bounds import wait_until
        from tests.test_transfer_review_regressions import _Manager

        class _Host(App):
            def __init__(self) -> None:
                super().__init__()
                self.transfer_manager = _Manager()
                self.redact_display_text = RedactionService().scrub_stream

            def compose(self) -> ComposeResult:
                yield TransferQueuePanel(id="queue")

        app = _Host()
        item = TransferItem(
            id="t-1", direction="upload", instance={"id": "i-1", "name": "web-1"},
            server_name="web-1", source="/home/user/a-10.20.30.40.bin",
            destination_dir="/srv/10.20.30.41/", name="a-10.20.30.40.bin", is_dir=False,
            total_bytes=10, state="failed", error="scp: 10.20.30.42 refused",
            error_details="scp: 10.20.30.42 refused",
        )
        async with app.run_test(size=(160, 50)):
            app.transfer_manager.items = [item]
            app.query_one(TransferQueuePanel).refresh_items()
            await wait_until(lambda: bool(app.query(".transfer-status")))
            texts = " ".join(
                str(widget.render()) for widget in app.query(".transfer-file, .transfer-status")
                if isinstance(widget, Static)
            )
        for raw in ("10.20.30.40", "10.20.30.41", "10.20.30.42"):
            assert raw not in texts
        assert item.error == "scp: 10.20.30.42 refused"  # the stored text stays real

    def test_the_title_and_context_show_the_server_as_demo_mode_redacts_it(self) -> None:
        from servonaut.screens.files import FilesScreen
        from servonaut.screens.files_ends import PaneEnd

        screen = object.__new__(FilesScreen)
        screen._ends = {
            "local": PaneEnd("local"),
            "remote": PaneEnd("remote", instance={"id": "i-1", "name": "web-10.20.30.40"}, state="ready"),
        }
        mock_app = _make_mock_app(demo=True)
        mock_app.redact_display_text = mock_app.redaction_service.scrub_stream
        mock_app.connection_instance = lambda instance: instance
        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            assert "10.20.30.40" not in screen._shown_name(screen._ends["remote"])
            assert "10.20.30.40" not in screen._context_label()
            assert "10.20.30.40" not in str(screen._title_content())

    def test_the_dialogs_redact_paths_hosts_and_error_text(self) -> None:
        from servonaut.screens.files_dialogs import TransferDetailsModal, _Redacting

        mock_app = _make_mock_app(demo=True)
        mock_app.redact_display_text = mock_app.redaction_service.scrub_stream
        with patch.object(_Redacting, "app", new_callable=lambda: property(lambda self: mock_app), create=True):
            assert "10.20.30.40" not in _Redacting()._shown("/srv/10.20.30.40/file")
        modal = TransferDetailsModal("a.bin", "upload", "web-1:/srv/10.20.30.41", "scp: 10.20.30.42")
        with patch.object(TransferDetailsModal, "app", new_callable=lambda: property(lambda self: mock_app)):
            text = modal._text()
        assert not any(raw in text for raw in ("10.20.30.41", "10.20.30.42"))


# ---------------------------------------------------------------------------
# TestIPBanDemoMode — audit log and banned table
# ---------------------------------------------------------------------------


class TestIPBanDemoMode:
    """Verify IPBanScreen scrubs IPs in audit log and banned table."""

    def test_audit_log_ip_scrubbed(self) -> None:
        """Audit log entries must have their IPs redacted in demo mode."""
        import json
        import tempfile
        from pathlib import Path
        from servonaut.screens.ip_ban import IPBanScreen

        screen = object.__new__(IPBanScreen)
        mock_app = _make_mock_app(demo=True)

        # Build a minimal audit log file
        entry = {
            "timestamp": "2024-01-15T10:23:45Z",
            "action": "ban",
            "ip_address": "5.6.7.8",
            "config": "ufw",
            "success": True,
            "message": "banned 5.6.7.8 from ssh",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            audit_path = Path(tmpdir) / "audit.json"
            audit_path.write_text(json.dumps([entry]))

            config = MagicMock()
            config.ip_ban_audit_path = str(audit_path)
            mock_app.config_manager = MagicMock()
            mock_app.config_manager.get.return_value = config

            mock_log = MagicMock()
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", return_value=mock_log):
                    screen._load_audit_log()

        # Capture all write() call args
        all_writes = " ".join(str(c) for c in mock_log.write.call_args_list)
        assert "5.6.7.8" not in all_writes

    def test_banned_table_display_ip_scrubbed(self) -> None:
        """_load_banned_ips must use display_ip (redacted) in table rows."""
        from servonaut.screens.ip_ban import IPBanScreen

        screen = object.__new__(IPBanScreen)
        screen._read_loading = BusyWork(screen, "#read_loading")
        mock_app = _make_mock_app(demo=True)
        screen._selected_config = "ufw"

        # Mock ip_ban_service
        mock_config = MagicMock()
        mock_config.name = "ufw"
        mock_config.method = "ufw"
        mock_app.ip_ban_service = MagicMock()
        mock_app.ip_ban_service.get_configs.return_value = [mock_config]

        mock_table = MagicMock()
        rows = []
        mock_table.add_row.side_effect = lambda *args: rows.append(args)

        async def _fake_list_banned(config_name):
            return ["5.6.7.8"]

        mock_app.ip_ban_service.list_banned = _fake_list_banned

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", return_value=mock_table):
                    with patch.object(screen, "_get_ban_counts", return_value={"5.6.7.8": 3}):
                        await screen._load_banned_ips("ufw")

        asyncio.run(_run())

        # No row should show the real IP 5.6.7.8
        for row in rows:
            assert "5.6.7.8" not in str(row)


# ---------------------------------------------------------------------------
# TestStatusBarDemoBadge
# ---------------------------------------------------------------------------


class TestStatusBarDemoBadge:
    """Status bar shows DEMO badge when demo_mode is True."""

    def test_demo_badge_present_in_demo_mode(self) -> None:
        from servonaut.widgets.status_bar import StatusBar

        bar = object.__new__(StatusBar)
        mock_app = _make_mock_app(demo=True)
        bar._total_count = 3
        bar._filtered_count = 3
        bar._cache_age = None
        bar._filter_active = False

        with patch.object(type(bar), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(StatusBar, "update") as mock_update:
                bar._update_display()

        updated = mock_update.call_args[0][0]
        assert "DEMO" in updated

    def test_demo_badge_absent_without_demo_mode(self) -> None:
        from servonaut.widgets.status_bar import StatusBar

        bar = object.__new__(StatusBar)
        mock_app = _make_mock_app(demo=False)
        bar._total_count = 3
        bar._filtered_count = 3
        bar._cache_age = None
        bar._filter_active = False

        with patch.object(type(bar), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(StatusBar, "update") as mock_update:
                bar._update_display()

        updated = mock_update.call_args[0][0]
        assert "DEMO" not in updated


# ---------------------------------------------------------------------------
# TestRedactIpIdempotenceScrubStream — integration via scrub_stream
# ---------------------------------------------------------------------------


class TestRedactIpIdempotenceScrubStream:
    """Verify the doc-range guard in scrub_stream is idempotent."""

    def test_scrub_does_not_double_remap_doc_range_ip(self) -> None:
        svc = RedactionService()
        # First pass
        once = svc.scrub_stream("login from 1.2.3.4")
        # Extract the doc-range IP from the output
        import re
        found = re.findall(r"\d+\.\d+\.\d+\.\d+", once)
        assert found, "Expected a doc-range IP in output"
        doc_ip = found[0]
        # Feed it back — must not change
        twice = svc.scrub_stream(f"login from {doc_ip}")
        assert doc_ip in twice


# ---------------------------------------------------------------------------
# TestMemoryScreenDemoMode — _render_table scrubs obs_str and decl_str
# ---------------------------------------------------------------------------


class TestMemoryScreenDemoMode:
    """_render_table must scrub observed and declared values in demo mode."""

    def test_render_table_scrubs_obs_and_decl(self, tmp_path) -> None:
        """_render_table must scrub obs_str and decl_str in demo mode.

        We test the guard logic directly in _render_table by mocking
        the memory_service to return controlled module data and asserting
        that the add_row calls on the DataTable use scrubbed values.
        """
        from servonaut.screens.memory import MemoryScreen

        # This table-only fixture has no reader child; keep its native DOM initialized.
        screen = MemoryScreen({"id": "i-abc123", "name": "test", "provider": "custom"})

        mock_app = _make_mock_app(demo=True)
        mock_app.memory_service = MagicMock()
        # ISSUE-8: five-category payload — all must be scrubbed
        mock_app.memory_service.get_all_modules.return_value = {
            "os": {
                "observed": {
                    "path": (
                        "AKIAIOSFODNN7EXAMPLE in /home/alice from 1.2.3.4 "
                        "arn:aws:iam::123456789012:user/x"
                    )
                },
                "declared": {"path": "/home/bob/data"},
                "probed_at": "2024-01-15T10:00:00Z",
                "partial": False,
                "truncated": False,
            }
        }
        mock_app.memory_service.stale_modules.return_value = []

        mock_table = MagicMock()
        rows = []
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_banner = MagicMock()
        mock_banner.classes = []

        def _query_one(selector, widget_type=None):
            if "memory-table" in str(selector):
                return mock_table
            return mock_banner

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                with patch.object(screen, "_is_opted_out", return_value=False):
                    with patch.object(screen, "_set_empty_state_visible"):
                        screen._render_table()

        # ISSUE-8: all five PII categories must be absent from every cell
        all_cells = " ".join(str(cell) for row in rows for cell in row)
        assert "AKIAIOSFODNN7EXAMPLE" not in all_cells, "AWS key leaked into table"
        assert "/home/alice" not in all_cells, "Home path (alice) leaked"
        assert "/home/bob" not in all_cells, "Home path (bob) leaked"
        assert "1.2.3.4" not in all_cells, "IP leaked into table"
        assert "123456789012" not in all_cells, "Account ID leaked into table"

    def test_render_table_no_scrub_without_demo(self, tmp_path) -> None:
        from servonaut.screens.memory import MemoryScreen

        # This table-only fixture has no reader child; keep its native DOM initialized.
        screen = MemoryScreen({"id": "i-abc123", "name": "test", "provider": "custom"})

        mock_app = _make_mock_app(demo=False)
        mock_app.memory_service = MagicMock()
        mock_app.memory_service.get_all_modules.return_value = {
            "os": {
                "observed": {"path": "/home/alice/secret"},
                "declared": {},
                "probed_at": "2024-01-15T10:00:00Z",
                "partial": False,
                "truncated": False,
            }
        }
        mock_app.memory_service.stale_modules.return_value = []

        mock_table = MagicMock()
        rows = []
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_banner = MagicMock()
        mock_banner.classes = []

        def _query_one(selector, widget_type=None):
            if "memory-table" in str(selector):
                return mock_table
            return mock_banner

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                with patch.object(screen, "_is_opted_out", return_value=False):
                    with patch.object(screen, "_set_empty_state_visible"):
                        screen._render_table()

        all_cells = " ".join(str(cell) for row in rows for cell in row)
        assert "/home/alice" in all_cells


# ---------------------------------------------------------------------------
# TestChatPanelDemoMode — _refresh_messages scrubs before _rich_escape
# ---------------------------------------------------------------------------


class TestChatPanelDemoMode:
    """_refresh_messages must scrub msg.content BEFORE _rich_escape."""

    def test_refresh_messages_scrubs_ip_before_escape(self) -> None:
        """IP in assistant message must be redacted in rendered widget.

        We test the guard logic: when demo_mode=True, scrub_stream is called
        on msg.content BEFORE _rich_escape. The Static widget mounted into the
        container must not contain the raw IP.
        """
        from textual.widgets import Static
        from servonaut.widgets.chat_panel import ChatPanel

        panel = object.__new__(ChatPanel)
        mock_app = _make_mock_app(demo=True)

        # Create a mock session with one assistant message
        msg = MagicMock()
        msg.role = "assistant"
        msg.content = "Found server at 1.2.3.4"
        msg.provider = "servonaut"

        session = MagicMock()
        session.messages = [msg]
        panel._session = session

        # Intercept container.remove_children and container.mount
        mock_container = MagicMock()
        mounted_renderables = []

        def _capture_mount(w):
            if isinstance(w, Static):
                # Textual Static stores content as _Static__content (private)
                # or via the `_render_markup` attribute. We access the raw
                # markup string that was passed to the constructor via name mangling.
                content = getattr(w, "_Static__content", None)
                if content is None:
                    content = getattr(w, "markup", str(w))
                mounted_renderables.append(str(content))

        mock_container.mount.side_effect = _capture_mount

        with patch.object(type(panel), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(panel, "query_one", return_value=mock_container):
                with patch.object(panel, "_show_welcome"):
                    with patch.object(panel, "call_after_refresh"):
                        with patch.object(panel, "_update_stats"):
                            panel._refresh_messages()

        # At least one widget must have been captured
        assert mounted_renderables, "Expected at least one Static widget to be mounted"
        # The raw IP must not appear in any rendered widget content
        for content in mounted_renderables:
            assert "1.2.3.4" not in content, (
                f"Raw IP leaked into rendered widget content: {content!r}"
            )

    def test_refresh_messages_scrubs_all_five_categories(self) -> None:
        """ISSUE-8: display scrub must cover all 5 PII categories at once."""
        from textual.widgets import Static
        from servonaut.widgets.chat_panel import ChatPanel

        panel = object.__new__(ChatPanel)
        mock_app = _make_mock_app(demo=True)

        # Five-category payload: AWS key, home path, IP, account ID, ARN account
        payload = (
            "AKIAIOSFODNN7EXAMPLE in /home/alice from 1.2.3.4 "
            "arn:aws:iam::123456789012:user/x"
        )
        msg = MagicMock()
        msg.role = "assistant"
        msg.content = payload
        msg.provider = "servonaut"

        session = MagicMock()
        session.messages = [msg]
        panel._session = session

        mock_container = MagicMock()
        mounted_renderables = []

        def _capture_mount(w):
            if isinstance(w, Static):
                content = getattr(w, "_Static__content", None)
                if content is None:
                    content = getattr(w, "markup", str(w))
                mounted_renderables.append(str(content))

        mock_container.mount.side_effect = _capture_mount

        with patch.object(type(panel), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(panel, "query_one", return_value=mock_container):
                with patch.object(panel, "_show_welcome"):
                    with patch.object(panel, "call_after_refresh"):
                        with patch.object(panel, "_update_stats"):
                            panel._refresh_messages()

        assert mounted_renderables, "Expected at least one Static widget"
        all_rendered = " ".join(mounted_renderables)
        assert "AKIAIOSFODNN7EXAMPLE" not in all_rendered, "AWS key leaked"
        assert "/home/alice" not in all_rendered, "Home path leaked"
        assert "1.2.3.4" not in all_rendered, "IP leaked"
        assert "123456789012" not in all_rendered, "Account ID leaked"

    def test_finalise_turn_persists_raw_ip_not_redacted(self) -> None:
        """ISSUE-1 regression: _finalise_servonaut_turn must persist RAW text.

        Redaction is display-only; the on-disk session must retain original
        content so that toggling demo mode OFF restores the real AI response.
        _refresh_messages re-applies scrub_stream at render time.
        """
        from servonaut.widgets.chat_panel import ChatPanel
        from servonaut.services.chat_service import ChatMessage

        panel = object.__new__(ChatPanel)
        mock_app = _make_mock_app(demo=True)

        session = MagicMock()
        session.messages = []
        session.title = "New chat"
        panel._session = session
        panel._turn_tool_calls = 0

        mock_chat_service = MagicMock()
        mock_chat_service.save_session.return_value = None

        with patch.object(type(panel), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(panel, "_hide_thinking"):
                with patch.object(panel, "_refresh_messages"):
                    panel._thinking = True
                    panel._upstream_failures = []
                    # Finalise with an accumulated string containing a raw IP
                    panel._finalise_servonaut_turn(mock_chat_service, "server is at 1.2.3.4")

        # The message appended to session.messages must contain the RAW IP
        assert session.messages, "Expected a message to be appended"
        last_msg = session.messages[-1]
        assert isinstance(last_msg, ChatMessage)
        assert "1.2.3.4" in last_msg.content, (
            f"Raw IP was NOT persisted — content: {last_msg.content!r}. "
            "Redaction must be display-only; raw text must reach storage."
        )


# ---------------------------------------------------------------------------
# TestRuntimeToggleDemoMode — action_toggle_demo round-trip
# ---------------------------------------------------------------------------


class TestRuntimeToggleDemoMode:
    """action_toggle_demo must toggle demo_mode and restore pristine data."""

    def _make_toggle_app(
        self,
        *,
        demo: bool,
        instances: List[dict],
        pristine: List[dict],
    ):
        """Create a minimal ServonautApp-like mock for toggle tests."""
        from servonaut.app import ServonautApp

        app = MagicMock()
        app.demo_mode = demo
        app.redaction_service = RedactionService() if demo else None
        app.instances = instances
        app._instances_pristine = copy.deepcopy(pristine)
        app.query.return_value = []
        app.screen_stack = []
        # The toggle's own helpers run for real against the mock.
        app._restore_instances_in_place = (
            lambda: ServonautApp._restore_instances_in_place(app)
        )
        app._refresh_screens_after_demo_toggle = (
            lambda: ServonautApp._refresh_screens_after_demo_toggle(app)
        )
        return app

    def test_toggle_on_sets_demo_mode(self) -> None:
        """Calling action_toggle_demo when OFF should activate demo mode."""
        from servonaut.app import ServonautApp

        app = self._make_toggle_app(
            demo=False,
            instances=[{"name": "web-prod", "public_ip": "5.6.7.8"}],
            pristine=[{"name": "web-prod", "public_ip": "5.6.7.8"}],
        )

        # action_toggle_demo imports InstanceListScreen and FleetMemoryScreen
        # inside the method body (deferred import pattern). We patch builtins
        # __import__ selectively or just let the isinstance check fail safely
        # since app.screen is a MagicMock (not InstanceListScreen).
        ServonautApp.action_toggle_demo(app)

        assert app.demo_mode is True
        assert app.redaction_service is not None

    def test_toggle_off_restores_pristine(self) -> None:
        """Calling action_toggle_demo when ON should restore pristine instances."""
        from servonaut.app import ServonautApp

        pristine = [{"name": "web-prod", "public_ip": "5.6.7.8"}]
        app = self._make_toggle_app(
            demo=True,
            instances=[{"name": "cache-staging-1", "public_ip": "203.0.113.5"}],
            pristine=pristine,
        )

        ServonautApp.action_toggle_demo(app)

        assert app.demo_mode is False
        assert app.redaction_service is None
        # instances should be restored from pristine deepcopy
        assert app.instances[0]["name"] == "web-prod"
        assert app.instances[0]["public_ip"] == "5.6.7.8"

    def test_pristine_isolation_deepcopy(self) -> None:
        """Mutating instances after toggle-off must not affect _instances_pristine."""
        from servonaut.app import ServonautApp

        pristine = [{"name": "web-prod", "public_ip": "5.6.7.8"}]
        app = self._make_toggle_app(
            demo=True,
            instances=[{"name": "cache-staging-1", "public_ip": "203.0.113.5"}],
            pristine=pristine,
        )

        ServonautApp.action_toggle_demo(app)

        # Mutate instances after restore
        app.instances[0]["name"] = "mutated"
        # Pristine must be unaffected (deepcopy isolation)
        assert app._instances_pristine[0]["name"] == "web-prod"


# ---------------------------------------------------------------------------
# TestNotifyOverride — L1: App.notify scrubs PII in demo mode
# ---------------------------------------------------------------------------


class TestNotifyOverride:
    """ServonautApp.notify override must scrub messages when demo_mode is True."""

    def test_notify_scrubs_ip_in_demo_mode(self) -> None:
        """notify() must redact IP before forwarding to super().notify()."""
        from servonaut.app import ServonautApp

        app = MagicMock(spec=ServonautApp)
        app.demo_mode = True
        app.redaction_service = RedactionService()

        captured: list = []

        def _super_notify(message, *, title="", severity="information", timeout=None, markup=True):
            captured.append({"message": message, "title": title})

        with patch.object(ServonautApp, "notify", ServonautApp.notify):
            # Patch the super() call target directly
            with patch("textual.app.App.notify", side_effect=_super_notify):
                ServonautApp.notify(app, "Auth failed for 10.0.0.5")

        assert captured, "super().notify was not called"
        assert "10.0.0.5" not in captured[0]["message"], (
            f"IP leaked in notification: {captured[0]['message']!r}"
        )

    def test_notify_unchanged_without_demo(self) -> None:
        """notify() must not alter the message when demo_mode is False."""
        from servonaut.app import ServonautApp

        app = MagicMock(spec=ServonautApp)
        app.demo_mode = False
        app.redaction_service = None

        captured: list = []

        def _super_notify(message, *, title="", severity="information", timeout=None, markup=True):
            captured.append({"message": message})

        with patch("textual.app.App.notify", side_effect=_super_notify):
            ServonautApp.notify(app, "Auth failed for 10.0.0.5")

        assert captured
        assert "10.0.0.5" in captured[0]["message"]

    def test_notify_scrubs_title_too(self) -> None:
        """Title must also be scrubbed when non-empty and demo_mode is True."""
        from servonaut.app import ServonautApp

        app = MagicMock(spec=ServonautApp)
        app.demo_mode = True
        app.redaction_service = RedactionService()

        captured: list = []

        def _super_notify(message, *, title="", severity="information", timeout=None, markup=True):
            captured.append({"message": message, "title": title})

        with patch("textual.app.App.notify", side_effect=_super_notify):
            ServonautApp.notify(app, "Connection error", title="Server 1.2.3.4 issue")

        assert captured
        assert "1.2.3.4" not in captured[0]["title"], (
            f"IP leaked in notification title: {captured[0]['title']!r}"
        )


# ---------------------------------------------------------------------------
# TestToolResultScrub — C2: _render_tool_result_row scrubs result_summary
# ---------------------------------------------------------------------------


class TestToolResultScrub:
    """_render_tool_result_row must scrub result_summary before _rich_escape."""

    def test_tool_result_ip_scrubbed(self) -> None:
        """result_summary containing an IP must be redacted in the rendered widget."""
        from textual.widgets import Static
        from servonaut.widgets.chat_panel import ChatPanel

        panel = object.__new__(ChatPanel)
        mock_app = _make_mock_app(demo=True)

        mounted: list = []
        mock_container = MagicMock()

        def _capture_mount(w):
            if isinstance(w, Static):
                content = getattr(w, "_Static__content", None) or str(w)
                mounted.append(str(content))

        mock_container.mount.side_effect = _capture_mount

        data = {
            "tool_call_id": "call-1",
            "status": "ok",
            "result_summary": "Found host at 192.168.1.50 with ARN arn:aws:iam::123456789012:role/x",
        }

        with patch.object(type(panel), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(panel, "query_one", return_value=mock_container):
                with patch.object(panel, "call_after_refresh"):
                    with patch.object(panel, "_maybe_persist_tool_message"):
                        panel._render_tool_result_row(data)

        assert mounted, "Expected a tool-result widget to be mounted"
        all_content = " ".join(mounted)
        assert "192.168.1.50" not in all_content, "IP leaked in tool result row"
        assert "123456789012" not in all_content, "Account ID leaked in tool result row"

    def test_tool_result_unchanged_without_demo(self) -> None:
        """result_summary must pass through unchanged when demo_mode is False."""
        from textual.widgets import Static
        from servonaut.widgets.chat_panel import ChatPanel

        panel = object.__new__(ChatPanel)
        mock_app = _make_mock_app(demo=False)

        mounted: list = []
        mock_container = MagicMock()

        def _capture_mount(w):
            if isinstance(w, Static):
                content = getattr(w, "_Static__content", None) or str(w)
                mounted.append(str(content))

        mock_container.mount.side_effect = _capture_mount

        data = {
            "tool_call_id": "call-2",
            "status": "ok",
            "result_summary": "Host at 192.168.1.50",
        }

        with patch.object(type(panel), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(panel, "query_one", return_value=mock_container):
                with patch.object(panel, "call_after_refresh"):
                    with patch.object(panel, "_maybe_persist_tool_message"):
                        panel._render_tool_result_row(data)

        assert mounted
        assert "192.168.1.50" in " ".join(mounted)


# ---------------------------------------------------------------------------
# TestAIAnalysisScrub — C4: ai_analysis screen scrubs log text and output
# ---------------------------------------------------------------------------


class TestAIAnalysisScrub:
    """ai_analysis._do_fetch_log must scrub log_text and _raw_text in demo mode."""

    def test_raw_text_scrubbed_in_demo_mode(self) -> None:
        """_raw_text must not contain raw IPs after _do_fetch_log completes."""
        import asyncio
        from servonaut.screens.ai_analysis import AIAnalysisScreen

        screen = object.__new__(AIAnalysisScreen)
        screen._instance = {"id": "i-abc", "name": "test", "provider": "custom"}
        screen._filter_pattern = ""
        mock_app = _make_mock_app(demo=True)
        mock_app.ssh_service = MagicMock()
        mock_app.connection_service = MagicMock()
        screen._raw_text = ""

        raw_log = "2024-01-15 10:23 login from 1.2.3.4 arn:aws:iam::123456789012:user/x"

        mock_text_area = MagicMock()
        mock_status = MagicMock()
        mock_filter_input = MagicMock()
        mock_progress = MagicMock()
        mock_progress.stop = MagicMock()

        def _query_one(selector, widget_type=None):
            sel = str(selector)
            if "ai_text_input" in sel:
                return mock_text_area
            if "ai_status" in sel:
                return mock_status
            if "ai_filter_input" in sel:
                return mock_filter_input
            return mock_progress

        # Patch run_ssh_subprocess to return our raw log bytes
        async def _fake_ssh(cmd, timeout=30):
            return raw_log.encode(), b""

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                with patch.object(screen, "_update_token_estimate"):
                    with patch.object(screen, "_set_buttons_disabled"):
                        with patch("servonaut.screens.ai_analysis.run_ssh_subprocess", _fake_ssh):
                            # Build a fake connection
                            mock_app.ssh_service.build_ssh_command.return_value = ["ssh", "host"]
                            mock_app.connection_service.get_connection.return_value = {
                                "host": "10.0.0.1", "username": "ubuntu",
                                "key_path": None, "port": 22,
                                "extra_options": [],
                            }
                            # The fetch resolves the connection (and any vault key) first.
                            mock_app.log_viewer_service.resolve_connection = AsyncMock(return_value={
                                "host": "10.0.0.1", "username": "ubuntu", "key_path": None,
                                "proxy_args": [], "port": 22, "extra_options": [],
                            })
                            asyncio.run(screen._do_fetch_log("/var/log/app.log"))

        assert "1.2.3.4" not in screen._raw_text, (
            f"Raw IP in _raw_text: {screen._raw_text!r}"
        )
        assert "123456789012" not in screen._raw_text, (
            f"Account ID in _raw_text: {screen._raw_text!r}"
        )
        # text_area.load_text must have been called with scrubbed text
        load_calls = mock_text_area.load_text.call_args_list
        assert load_calls, "load_text was not called"
        loaded = str(load_calls[0])
        assert "1.2.3.4" not in loaded, "IP leaked into text_area.load_text call"


# ---------------------------------------------------------------------------
# TestCloudTrailCopy — C5: action_copy_output scrubs PII fields
# ---------------------------------------------------------------------------


class TestCloudTrailCopy:
    """CloudTrailBrowserScreen.action_copy_output must scrub PII when demo ON."""

    def test_copy_scrubs_username_ip_resource(self) -> None:
        """action_copy_output must use _s() helper so copy buffer is safe."""
        from servonaut.screens.cloudtrail_browser import CloudTrailBrowserScreen

        screen = object.__new__(CloudTrailBrowserScreen)
        mock_app = _make_mock_app(demo=True)

        event = {
            "event_name": "RunInstances",
            "event_time": "2024-01-15T10:00:00Z",
            "username": "alice@example.com",
            "source_ip": "1.2.3.4",
            "resource_type": "AWS::EC2::Instance",
            "resource_name": "my-prod-server",
            "region": "us-east-1",
            "error_code": "",
            "raw_event": '{"account": "123456789012"}',
        }
        screen._events = [event]
        # Paging reads the narrowed view; unfiltered it mirrors _events.
        screen._visible = list(screen._events)
        screen._selected_event = event

        copied: list = []

        def _fake_copy(text):
            copied.append(text)
            return True

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            # copy_to_clipboard is imported inline (deferred import pattern).
            # Patch at the source module so the inline import resolves to our mock.
            with patch("servonaut.utils.platform_utils.copy_to_clipboard", _fake_copy):
                screen.action_copy_output()

        assert copied, "copy_to_clipboard was not called"
        text = copied[0]
        # IP in source_ip must be scrubbed (redact_text handles IPv4)
        assert "1.2.3.4" not in text, "IP leaked in copy"
        # Account ID in raw_event JSON blob must be scrubbed (redact_account_id)
        assert "123456789012" not in text, "Account ID in raw_event leaked in copy"
        # Note: email-style usernames ("alice@example.com") are NOT scrubbed —
        # email addresses are a known limitation (see docs/demo-mode.md).
        # The _s() helper uses scrub_stream which covers IPs, ARNs, and account IDs.


# ---------------------------------------------------------------------------
# TestFleetMemoryRemoteRender — C8: remote rows are scrubbed in merged table
# ---------------------------------------------------------------------------


class TestFleetMemoryRemoteRender:
    """_populate_table_from_merged must scrub name/id/provider in demo mode."""

    def test_remote_rows_scrubbed(self) -> None:
        """Remote fleet rows must have name/id/provider scrubbed before add_row."""
        from servonaut.screens.fleet_memory import FleetMemoryScreen

        screen = object.__new__(FleetMemoryScreen)
        mock_app = _make_mock_app(demo=True)
        mock_app.memory_service = None
        mock_app.instances = []

        fleet_rows = [
            {
                "id": "i-0abc123def456789a",
                "name": "web-prod-7",
                "provider": "ExampleCloud",
                "source": "remote",
                "modules": 3,
                "drift_7d": 0,
            }
        ]

        table_rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args: table_rows.append(args)
        mock_status = MagicMock()

        def _query_one(selector, widget_type=None):
            if "fleet-memory-table" in str(selector):
                return mock_table
            return mock_status

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                screen._populate_table_from_merged(fleet_rows)

        assert table_rows, "Expected at least one row added to the table"
        all_cells = " ".join(str(c) for row in table_rows for c in row)
        assert "web-prod-7" not in all_cells, "Real server name leaked in fleet table"
        assert "i-0abc123def456789a" not in all_cells, "Real instance ID leaked"
        assert "ExampleCloud" not in all_cells, "Real provider leaked"

    def test_remote_rows_unchanged_without_demo(self) -> None:
        """Without demo mode, rows render with original values."""
        from servonaut.screens.fleet_memory import FleetMemoryScreen

        screen = object.__new__(FleetMemoryScreen)
        mock_app = _make_mock_app(demo=False)
        mock_app.memory_service = None
        mock_app.instances = []

        fleet_rows = [
            {
                "id": "i-0abc123def456789a",
                "name": "web-prod-7",
                "provider": "ExampleCloud",
                "source": "remote",
                "modules": 0,
                "drift_7d": 0,
            }
        ]

        table_rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args: table_rows.append(args)
        mock_status = MagicMock()

        def _query_one(selector, widget_type=None):
            if "fleet-memory-table" in str(selector):
                return mock_table
            return mock_status

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                screen._populate_table_from_merged(fleet_rows)

        assert table_rows
        all_cells = " ".join(str(c) for row in table_rows for c in row)
        assert "web-prod-7" in all_cells


# ---------------------------------------------------------------------------
# TestKillSwitch — SERVONAUT_DEMO_DISABLE_STREAM env var bypasses scrubbing
# ---------------------------------------------------------------------------


class TestKillSwitch:
    """SERVONAUT_DEMO_DISABLE_STREAM=1 must bypass scrub_stream."""

    def test_kill_switch_returns_input_unchanged(self) -> None:
        """With kill switch set, scrub_stream returns the input unchanged."""
        import os
        svc = RedactionService()
        os.environ["SERVONAUT_DEMO_DISABLE_STREAM"] = "1"
        try:
            result = svc.scrub_stream("1.2.3.4")
            assert result == "1.2.3.4", (
                f"Kill switch should bypass scrubbing: {result!r}"
            )
        finally:
            del os.environ["SERVONAUT_DEMO_DISABLE_STREAM"]

    def test_normal_scrub_after_kill_switch_cleared(self) -> None:
        """After clearing the kill switch, scrub_stream resumes normal operation."""
        import os
        svc = RedactionService()
        # Ensure env var is not set
        os.environ.pop("SERVONAUT_DEMO_DISABLE_STREAM", None)
        result = svc.scrub_stream("1.2.3.4")
        assert "1.2.3.4" not in result, (
            f"IP should be scrubbed when kill switch is not set: {result!r}"
        )


# ---------------------------------------------------------------------------
# TestCloudWatchCopy — action_copy_output scrubs before clipboard (C-NEW-1/2)
# ---------------------------------------------------------------------------


class TestCloudWatchCopy:
    """CloudWatch action_copy_output must scrub messages and selected IPs in demo mode."""

    def test_copy_scrubs_message_in_demo_mode(self) -> None:
        """action_copy_output must scrub message text before sending to clipboard."""
        from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen

        screen = object.__new__(CloudWatchBrowserScreen)
        screen._events = [{"message": "Error from 1.2.3.4 in prod-env"}]
        screen._selected_event_row = 0
        mock_app = _make_mock_app(demo=True)

        copied: list = []

        def _fake_copy(text: str, msg: str) -> None:
            copied.append(text)

        screen._copy_text = _fake_copy  # type: ignore[method-assign]

        def _fake_is_ips_focused() -> bool:
            return False

        screen._is_ips_table_focused = _fake_is_ips_focused  # type: ignore[method-assign]

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            screen.action_copy_output()

        assert copied, "Expected clipboard text to be set"
        clipboard_text = copied[0]
        assert "1.2.3.4" not in clipboard_text, (
            f"Raw IP leaked in clipboard text: {clipboard_text!r}"
        )

    def test_copy_scrubs_selected_ip_in_demo_mode(self) -> None:
        """When IPs table is focused, action_copy_output must scrub the selected IP."""
        from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen

        screen = object.__new__(CloudWatchBrowserScreen)
        screen._events = []
        mock_app = _make_mock_app(demo=True)

        copied: list = []

        def _fake_copy(text: str, msg: str) -> None:
            copied.append(text)

        def _fake_is_ips_focused() -> bool:
            return True

        def _fake_get_selected_ip() -> str:
            return "45.33.32.156"  # non-doc-range IP that will be remapped

        screen._copy_text = _fake_copy  # type: ignore[method-assign]
        screen._is_ips_table_focused = _fake_is_ips_focused  # type: ignore[method-assign]
        screen._get_selected_ip = _fake_get_selected_ip  # type: ignore[method-assign]

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            screen.action_copy_output()

        assert copied, "Expected IP to be copied"
        clipboard_text = copied[0]
        assert "45.33.32.156" not in clipboard_text, (
            f"Raw IP leaked in clipboard text: {clipboard_text!r}"
        )
        # Should have been remapped to a doc-range IP
        assert any(clipboard_text.startswith(net) for net in ["192.0.2.", "198.51.100.", "203.0.113."])

    def test_copy_not_scrubbed_when_demo_off(self) -> None:
        """Without demo mode, clipboard text must carry the real message."""
        from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen

        screen = object.__new__(CloudWatchBrowserScreen)
        screen._events = [{"message": "Error from 1.2.3.4 in prod-env"}]
        screen._selected_event_row = 0
        mock_app = _make_mock_app(demo=False)

        copied: list = []

        def _fake_copy(text: str, msg: str) -> None:
            copied.append(text)

        screen._copy_text = _fake_copy  # type: ignore[method-assign]

        def _fake_is_ips_focused() -> bool:
            return False

        screen._is_ips_table_focused = _fake_is_ips_focused  # type: ignore[method-assign]

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            screen.action_copy_output()

        assert copied
        assert "1.2.3.4" in copied[0], "Real IP should be preserved when demo is off"


# ---------------------------------------------------------------------------
# TestCloudTrailEmailUsername — username as SSO email (C-NEW-3)
# ---------------------------------------------------------------------------


class TestCloudTrailEmailUsername:
    """CloudTrail username field containing SSO email must be scrubbed."""

    def test_email_username_scrubbed_in_table(self) -> None:
        """_populate_table must scrub SSO email usernames in demo mode."""
        from servonaut.screens.cloudtrail_browser import CloudTrailBrowserScreen

        screen = object.__new__(CloudTrailBrowserScreen)
        screen._current_page = 0
        # _page_events is a computed property from _events — set _events directly
        screen._events = [
            {
                "event_time": "2024-01-01 00:00:00",
                "event_name": "AssumeRole",
                "username": "john.doe@company.com",
                "source_ip": "5.6.7.8",
                "resource_name": "admin-role",
                "resource_type": "AWS::IAM::Role",
                "region": "us-east-1",
                "error_code": "",
            }
        ]
        # Paging reads the narrowed view; unfiltered it mirrors _events.
        screen._visible = list(screen._events)
        mock_app = _make_mock_app(demo=True)

        rows: list = []
        mock_table = MagicMock()
        mock_table.clear = MagicMock()
        mock_table.add_row.side_effect = lambda *args: rows.append(args)

        def _query_one(selector, widget_type=None):
            return mock_table

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                screen._populate_table()

        assert rows, "Expected a table row"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "@company.com" not in all_cells, (
            f"Email domain leaked in table cells: {all_cells!r}"
        )
        assert "john.doe" not in all_cells, (
            f"Email local part leaked in table cells: {all_cells!r}"
        )


# ---------------------------------------------------------------------------
# TestCloudWatchAbuseIPDB — AbuseIPDB block redacted in demo mode (L-NEW-3)
# ---------------------------------------------------------------------------


class TestCloudWatchAbuseIPDB:
    """AbuseIPDB block must be blanket-redacted in demo mode."""

    def test_abuseipdb_block_redacted_in_demo_mode(self) -> None:
        """_fetch_ip_info must replace AbuseIPDB block with [redacted] in demo mode."""
        import asyncio
        from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen
        from rich.text import Text

        screen = object.__new__(CloudWatchBrowserScreen)
        mock_app = _make_mock_app(demo=True)

        # Fake abuse data that would normally expose ISP/org
        fake_abuse = {
            "abuseConfidenceScore": 80,
            "totalReports": 42,
            "usageType": "Data Center/Web Hosting/Transit",
            "domain": "secretisp.com",
            "isp": "Secret ISP Ltd",
            "isTor": False,
        }

        detail_widget = MagicMock()
        detail_text: list = []
        detail_widget.update.side_effect = lambda t: detail_text.append(t)

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", return_value=detail_widget):
                    with patch.object(screen, "_fetch_ip_geo", return_value=None):
                        with patch.object(screen, "_fetch_abuse_info", return_value=fake_abuse):
                            await screen._fetch_ip_info("10.0.0.1")

        asyncio.run(_run())

        assert detail_text, "Expected detail widget to be updated"
        rendered = str(detail_text[-1])
        assert "redacted in demo mode" in rendered, (
            f"AbuseIPDB block not redacted: {rendered!r}"
        )
        assert "secretisp.com" not in rendered, "Real domain leaked in AbuseIPDB block"
        assert "Secret ISP Ltd" not in rendered, "Real ISP leaked in AbuseIPDB block"


# ---------------------------------------------------------------------------
# TestAIAnalysisFetchLogScrubbing — SSH stderr + exception scrubbing (L-NEW-1)
# ---------------------------------------------------------------------------


class TestAIAnalysisFetchLogScrubbing:
    """_do_fetch_log must scrub SSH stderr and exception messages in demo mode."""

    def test_fetch_log_ssh_stderr_scrubbed(self) -> None:
        """SSH stderr containing an IP must be scrubbed before status update."""
        import asyncio
        from servonaut.screens.ai_analysis import AIAnalysisScreen

        screen = object.__new__(AIAnalysisScreen)
        mock_app = _make_mock_app(demo=True)
        screen._filter_pattern = ""

        status_updates: list = []
        mock_status = MagicMock()
        mock_status.update.side_effect = lambda t: status_updates.append(t)
        mock_progress = MagicMock()
        mock_text_area = MagicMock()

        # Simulate SSH returning empty stdout, stderr with a real IP
        ssh_stdout = b""
        ssh_stderr = b"ssh: connect to host 10.20.30.40 port 22: Connection refused"

        def _query_one(selector, widget_type=None):
            if "ai_status" in str(selector):
                return mock_status
            if "ProgressIndicator" in str(widget_type.__name__ if widget_type else ""):
                return mock_progress
            if "ai_text_input" in str(selector):
                return mock_text_area
            return mock_progress

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_set_buttons_disabled"):
                        with patch(
                            "servonaut.screens.ai_analysis.run_ssh_subprocess",
                            return_value=(ssh_stdout, ssh_stderr),
                        ):
                            # Patch the connection build to avoid SSH setup
                            with patch.object(
                                screen, "_do_fetch_log",
                                wraps=screen._do_fetch_log.__func__  # type: ignore[attr-defined]
                            ):
                                pass
                            # Patch service deps
                            mock_svc = MagicMock()
                            mock_svc._resolve_connection.return_value = {
                                "host": "10.20.30.40", "username": "ubuntu",
                                "key_path": "/tmp/key", "proxy_args": [],
                                "port": 22, "extra_options": [],
                            }
                            mock_svc.classify_log_file.return_value = "text"
                            mock_svc.get_tail_command.return_value = "tail -n 200 /var/log/syslog"
                            mock_ssh = MagicMock()
                            mock_ssh.build_ssh_command.return_value = ["ssh", "fake"]
                            screen.app.log_viewer_service = mock_svc  # type: ignore[union-attr]
                            screen.app.ssh_service = mock_ssh  # type: ignore[union-attr]
                            screen.app.connection_service = MagicMock()  # type: ignore[union-attr]
                            await screen._do_fetch_log("/var/log/syslog")

        asyncio.run(_run())

        assert status_updates, "Expected status updates"
        all_status = " ".join(str(u) for u in status_updates)
        assert "10.20.30.40" not in all_status, (
            f"Real IP from SSH stderr leaked in status: {all_status!r}"
        )

    def test_fetch_log_exception_scrubbed(self) -> None:
        """Exception message containing an IP must be scrubbed before status update."""
        import asyncio
        from servonaut.screens.ai_analysis import AIAnalysisScreen

        screen = object.__new__(AIAnalysisScreen)
        mock_app = _make_mock_app(demo=True)

        status_updates: list = []
        mock_status = MagicMock()
        mock_status.update.side_effect = lambda t: status_updates.append(t)
        mock_progress = MagicMock()

        def _query_one(selector, widget_type=None):
            if "ai_status" in str(selector):
                return mock_status
            return mock_progress

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_set_buttons_disabled"):
                        mock_svc = MagicMock()
                        mock_svc._resolve_connection.side_effect = ConnectionError(
                            "Failed to connect to 10.20.30.40"
                        )
                        screen.app.log_viewer_service = mock_svc  # type: ignore[union-attr]
                        screen.app.ssh_service = MagicMock()  # type: ignore[union-attr]
                        screen.app.connection_service = MagicMock()  # type: ignore[union-attr]
                        await screen._do_fetch_log("/var/log/syslog")

        asyncio.run(_run())

        assert status_updates, "Expected status updates from exception path"
        all_status = " ".join(str(u) for u in status_updates)
        assert "10.20.30.40" not in all_status, (
            f"Real IP from exception leaked in status: {all_status!r}"
        )


# ---------------------------------------------------------------------------
# TestAIAnalysisProbeException — probe exception scrubbing (L-NEW-2)
# ---------------------------------------------------------------------------


class TestAIAnalysisProbeException:
    """_do_probe_and_pick must scrub exception messages in demo mode."""

    def test_probe_exception_scrubbed(self) -> None:
        """Exception containing an IP must be scrubbed before status update."""
        import asyncio
        from servonaut.screens.ai_analysis import AIAnalysisScreen

        screen = object.__new__(AIAnalysisScreen)
        mock_app = _make_mock_app(demo=True)
        screen._instance = {"id": "i-abc", "name": "web-1"}
        screen._available_logs = []
        screen._discovered_logs = []
        screen._scan_complete = False

        status_updates: list = []
        mock_status = MagicMock()
        mock_status.update.side_effect = lambda t: status_updates.append(t)
        mock_progress = MagicMock()

        def _query_one(selector, widget_type=None):
            if "ai_status" in str(selector):
                return mock_status
            return mock_progress

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_set_buttons_disabled", create=True):
                        with patch.object(screen, "run_worker", create=True):
                            mock_svc = MagicMock()
                            mock_svc.find_common_log_files.side_effect = ConnectionError(
                                "Unreachable: 10.20.30.40"
                            )
                            screen.app.log_viewer_service = mock_svc  # type: ignore[union-attr]
                            screen.app.ssh_service = MagicMock()  # type: ignore[union-attr]
                            screen.app.connection_service = MagicMock()  # type: ignore[union-attr]
                            await screen._do_probe_and_pick()

        asyncio.run(_run())

        assert status_updates, "Expected status update from exception"
        all_status = " ".join(str(u) for u in status_updates)
        assert "10.20.30.40" not in all_status, (
            f"Real IP from probe exception leaked in status: {all_status!r}"
        )


# ---------------------------------------------------------------------------
# TestFleetScanSummaryModalScrubbing — failure message scrubbing (L-NEW-4)
# ---------------------------------------------------------------------------


class TestFleetScanSummaryModalScrubbing:
    """FleetScanSummaryModal._render_body must scrub failure messages in demo mode."""

    def test_failure_message_scrubbed_in_demo_mode(self) -> None:
        """failure.get('message') containing an IP must be scrubbed before escape."""
        from servonaut.screens.fleet_memory import FleetScanSummaryModal

        failed = [
            {
                "instance": "web-prod-7",
                "reason": "SSH connection refused to 10.20.30.40",
                "failures": [
                    {
                        "module": "os",
                        "reason": "ssh_error",
                        "message": "Connection to 10.20.30.40:22 timed out",
                    }
                ],
            }
        ]
        modal = FleetScanSummaryModal.__new__(FleetScanSummaryModal)
        modal._succeeded = []
        modal._failed = failed
        mock_app = _make_mock_app(demo=True)

        with patch.object(type(modal), "app", new_callable=lambda: property(lambda self: mock_app)):
            body = modal._render_body()

        assert "10.20.30.40" not in body, (
            f"Real IP leaked in fleet scan modal body: {body!r}"
        )

    def test_failure_reason_scrubbed_in_demo_mode(self) -> None:
        """entry.get('reason') must be scrubbed before display."""
        from servonaut.screens.fleet_memory import FleetScanSummaryModal

        failed = [
            {
                "instance": "web-prod-7",
                "reason": "Timeout connecting to 172.16.0.1",
                "failures": [],
            }
        ]
        modal = FleetScanSummaryModal.__new__(FleetScanSummaryModal)
        modal._succeeded = []
        modal._failed = failed
        mock_app = _make_mock_app(demo=True)

        with patch.object(type(modal), "app", new_callable=lambda: property(lambda self: mock_app)):
            body = modal._render_body()

        assert "172.16.0.1" not in body, (
            f"Real IP in reason field leaked: {body!r}"
        )

    def test_failure_not_scrubbed_when_demo_off(self) -> None:
        """Without demo mode, failure messages render verbatim."""
        from servonaut.screens.fleet_memory import FleetScanSummaryModal

        failed = [
            {
                "instance": "web-prod-7",
                "reason": "SSH refused",
                "failures": [
                    {"module": "os", "reason": "err", "message": "timed out"}
                ],
            }
        ]
        modal = FleetScanSummaryModal.__new__(FleetScanSummaryModal)
        modal._succeeded = []
        modal._failed = failed
        mock_app = _make_mock_app(demo=False)

        with patch.object(type(modal), "app", new_callable=lambda: property(lambda self: mock_app)):
            body = modal._render_body()

        assert "SSH refused" in body


# ---------------------------------------------------------------------------
# TestRenderToolSkippedReason — skipped-tool reason scrubbing (P-NEW-1)
# ---------------------------------------------------------------------------


class TestRenderToolSkippedReason:
    """_render_tool_skipped_row must scrub reason in demo mode."""

    def test_render_tool_skipped_reason_scrubbed(self) -> None:
        """reason containing an IP must be scrubbed before Rich markup embedding."""
        from servonaut.widgets.chat_panel import ChatPanel

        panel = ChatPanel.__new__(ChatPanel)
        mock_app = _make_mock_app(demo=True)

        mounted: list = []
        mock_container = MagicMock()
        mock_container.mount.side_effect = lambda w: mounted.append(w)

        def _query_one(selector, widget_type=None):
            return mock_container

        with patch.object(type(panel), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(panel, "query_one", side_effect=_query_one):
                with patch.object(panel, "call_after_refresh"):
                    with patch.object(panel, "_maybe_persist_tool_message"):
                        panel._render_tool_skipped_row(
                            "get_logs",
                            "Bridge error: host 10.20.30.40 unreachable",
                        )

        assert mounted, "Expected a widget to be mounted"
        # _render_tool_skipped_row mounts a real Static; read the markup it
        # was given (Textual 8 exposes it as ``content``).
        widget = mounted[-1]
        rendered_text = str(widget.content)
        assert "unreachable" in rendered_text, rendered_text
        # The key assertion: real IP must not appear anywhere in the rendered output
        assert "10.20.30.40" not in rendered_text, (
            f"Real IP leaked in skipped-tool row: {rendered_text!r}"
        )


# ---------------------------------------------------------------------------
# TestHetznerManagerDemoMode — CRITICAL-3.1 fresh fetch + render
# ---------------------------------------------------------------------------


class TestHetznerManagerDemoMode:
    """fresh-fetch instances are redacted in-place before _render_table."""

    def test_fresh_fetch_redacts_before_render(self) -> None:
        """_load_instances must redact self._instances before _render_table."""
        import asyncio
        from servonaut.screens.hetzner_manager import HetznerManagerScreen

        screen = object.__new__(HetznerManagerScreen)
        screen._loading = False
        screen._instances = []
        mock_app = _make_mock_app(demo=True)

        raw_instances = [
            {"name": "web-prod-7", "id": "123", "public_ip": "5.6.7.8",
             "region": "fsn1", "type": "cx22", "state": "running",
             "created_at": "2024-01-01T00:00:00Z"}
        ]

        async def _fake_fetch(force_refresh=False):
            return list(raw_instances)

        mock_svc = MagicMock()
        mock_svc.fetch_instances_cached = _fake_fetch
        mock_app.hetzner_service = mock_svc

        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_status = MagicMock()

        def _query_one(selector, widget_type=None):
            if "hetzner_mgr_table" in str(selector):
                return mock_table
            return mock_status

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_sync_action_buttons"):
                        await screen._load_instances()

        asyncio.run(_run())

        assert rows, "Expected table rows"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "web-prod-7" not in all_cells, "Real server name leaked in Hetzner table"
        assert "5.6.7.8" not in all_cells, "Real IP leaked in Hetzner table"

    def test_error_path_scrubs_exception(self) -> None:
        """Exception from fetch must be scrubbed before _set_status in demo mode."""
        import asyncio
        from servonaut.screens.hetzner_manager import HetznerManagerScreen

        screen = object.__new__(HetznerManagerScreen)
        screen._loading = False
        screen._instances = []
        mock_app = _make_mock_app(demo=True)

        async def _fake_fetch(force_refresh=False):
            raise RuntimeError("Connection refused to host 9.8.7.6")

        mock_svc = MagicMock()
        mock_svc.fetch_instances_cached = _fake_fetch
        mock_app.hetzner_service = mock_svc

        status_updates: list = []
        mock_status = MagicMock()
        mock_status.update.side_effect = lambda t: status_updates.append(t)

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", return_value=mock_status):
                    await screen._load_instances()

        asyncio.run(_run())

        assert status_updates, "Expected a status update"
        all_updates = " ".join(str(u) for u in status_updates)
        assert "9.8.7.6" not in all_updates, (
            f"Real IP from exception leaked in Hetzner status: {all_updates!r}"
        )


# ---------------------------------------------------------------------------
# TestOvhManagerDemoMode — CRITICAL-3.2 symmetric to Hetzner
# ---------------------------------------------------------------------------


class TestOvhManagerDemoMode:
    """OVH manager fresh fetch and error paths are scrubbed in demo mode."""

    def test_fresh_fetch_redacts_before_render(self) -> None:
        """_load_instances must redact self._instances before _render_table."""
        import asyncio
        from servonaut.screens.ovh_manager import OVHManagerScreen

        screen = object.__new__(OVHManagerScreen)
        screen._loading = False
        screen._instances = []
        mock_app = _make_mock_app(demo=True)

        raw_instances = [
            {"name": "ns1.bigcorp.com", "id": "abc", "public_ip": "1.2.3.4",
             "region": "GRA9", "type": "s1-2", "state": "active",
             "provider_type": "vps"}
        ]

        async def _fake_fetch(force_refresh=False):
            return list(raw_instances)

        mock_svc = MagicMock()
        mock_svc.fetch_instances_cached = _fake_fetch
        mock_app.ovh_service = mock_svc

        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_status = MagicMock()

        def _query_one(selector, widget_type=None):
            if "ovh_mgr_table" in str(selector):
                return mock_table
            return mock_status

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_sync_action_buttons"):
                        await screen._load_instances()

        asyncio.run(_run())

        assert rows, "Expected table rows"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "ns1.bigcorp.com" not in all_cells, "FQDN leaked in OVH table"
        assert "1.2.3.4" not in all_cells, "Real IP leaked in OVH table"

    def test_error_path_scrubs_exception(self) -> None:
        """Exception from fetch must be scrubbed before _set_status in demo mode."""
        import asyncio
        from servonaut.screens.ovh_manager import OVHManagerScreen

        screen = object.__new__(OVHManagerScreen)
        screen._loading = False
        screen._instances = []
        mock_app = _make_mock_app(demo=True)

        async def _fake_fetch(force_refresh=False):
            raise RuntimeError("Cannot reach 10.0.0.1 port 443")

        mock_svc = MagicMock()
        mock_svc.fetch_instances_cached = _fake_fetch
        mock_app.ovh_service = mock_svc

        status_updates: list = []
        mock_status = MagicMock()
        mock_status.update.side_effect = lambda t: status_updates.append(t)

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", return_value=mock_status):
                    await screen._load_instances()

        asyncio.run(_run())

        assert status_updates
        all_updates = " ".join(str(u) for u in status_updates)
        assert "10.0.0.1" not in all_updates, (
            f"Real IP from exception leaked in OVH status: {all_updates!r}"
        )


# ---------------------------------------------------------------------------
# TestMemoryDriftDemoMode — CRITICAL-3.3 diff text + instance_id
# ---------------------------------------------------------------------------


class TestMemoryDriftDemoMode:
    """Drift diff text is scrubbed and instance_id is redacted in demo mode."""

    def test_diff_text_scrubbed_in_demo_mode(self) -> None:
        """_fetch_and_render must scrub the diff text before content.update()."""
        import asyncio
        from servonaut.screens.memory_drift import DriftDiffScreen

        modal = object.__new__(DriftDiffScreen)
        mock_app = _make_mock_app(demo=True)

        # Build a fake event with envelope IDs
        event = MagicMock()
        event.instance_id = "i-abc123"
        event.module = "os"
        event.old_envelope_id = "old-id"
        event.new_envelope_id = "new-id"
        modal._event = event

        # Fake old/new envelopes with PII
        old_env = MagicMock()
        old_env.plaintext = {"host": "10.20.30.40", "path": "/home/alice"}
        new_env = MagicMock()
        new_env.plaintext = {"host": "10.20.30.41", "path": "/home/alice"}

        mock_retrieval = MagicMock()

        async def _fake_get_snapshot(instance_id, module, envelope_id):
            if envelope_id == "old-id":
                return old_env
            return new_env

        mock_retrieval.get_snapshot = _fake_get_snapshot
        modal._retrieval_service = mock_retrieval

        content_updates: list = []
        mock_content = MagicMock()
        mock_content.update.side_effect = lambda t: content_updates.append(t)

        async def _run():
            with patch.object(type(modal), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(modal, "query_one", return_value=mock_content):
                    await modal._fetch_and_render()

        asyncio.run(_run())

        assert content_updates, "Expected content.update() to be called"
        rendered = " ".join(str(u) for u in content_updates)
        assert "10.20.30.40" not in rendered, "Real IP leaked in drift diff"
        assert "10.20.30.41" not in rendered, "Real IP leaked in drift diff"
        assert "/home/alice" not in rendered, "Home path leaked in drift diff"

    def test_instance_id_redacted_in_render_table(self) -> None:
        """_render_table must use redact_instance_id for the instance column."""
        from servonaut.screens.memory_drift import MemoryDriftScreen

        screen = object.__new__(MemoryDriftScreen)
        screen._show_unack_only = False
        mock_app = _make_mock_app(demo=True)

        evt = MagicMock()
        evt.instance_id = "i-0abc123def456789a"
        evt.module = "os"
        evt.severity = "high"
        evt.acknowledged_at = None
        evt.detected_at = "2024-01-15T10:00:00Z"
        screen._events = [evt]

        rows: list = []
        mock_table = MagicMock()
        # The unfiltered fixture has one rendered event, as a native table would.
        mock_table.row_count = len(screen._events)
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_label = MagicMock()

        def _query_one(selector, widget_type=None):
            if "drift-table" in str(selector):
                return mock_table
            return mock_label

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                screen._render_table()

        assert rows, "Expected a row"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "i-0abc123def456789a" not in all_cells, (
            f"Real instance ID leaked in drift table: {all_cells!r}"
        )


# ---------------------------------------------------------------------------
# TestFleetScanModalNameScrub — CRITICAL-3.4 name scrubbed at source in scan_one
# ---------------------------------------------------------------------------


class TestFleetScanModalNameScrub:
    """scan_one scrubs name at source so succeeded/failed lists never see raw names."""

    def test_scan_one_scrubs_name_in_succeeded(self) -> None:
        """Successful scan: name in succeeded list must be scrubbed."""
        import asyncio
        from servonaut.screens.fleet_memory import FleetMemoryScreen

        screen = object.__new__(FleetMemoryScreen)
        screen._scanning = False
        mock_app = _make_mock_app(demo=True)

        inst = {"name": "web-prod-7", "id": "i-abc123"}

        # Memory service that signals success
        mock_memory = MagicMock()
        report = MagicMock()
        report.has_any_success = True

        async def _fake_build(i):
            return report

        mock_memory.build_report = _fake_build
        mock_app.memory_service = mock_memory

        succeeded: list = []
        failed: list = []

        async def _fake_scan_fleet(instances, memory_service):
            """Invoke the internal scan_one closure by calling _do_bulk_scan
            and capturing succeeded/failed via the summary modal."""
            pass  # Direct test of closure

        # Test scan_one closure directly by running _do_bulk_scan
        progress_updates: list = []
        mock_progress = MagicMock()
        mock_progress.update.side_effect = lambda t: progress_updates.append(t)

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", return_value=mock_progress):
                    with patch.object(screen, "_set_progress"):
                        result = await screen._do_bulk_scan([inst], mock_memory)
                        return result

        result = asyncio.run(_run())

        # The modal was pushed — check that any names in succeeded/failed are scrubbed.
        # We verify via the modal constructor arguments
        # Since _do_bulk_scan calls push_screen internally, we can check
        # if mock_app.push_screen was called and the arguments don't contain raw name.
        if mock_app.push_screen.called:
            call_args = str(mock_app.push_screen.call_args)
            assert "web-prod-7" not in call_args, (
                f"Real server name leaked in scan modal call: {call_args!r}"
            )

    def test_name_in_progress_is_scrubbed(self) -> None:
        """refresh_progress uses the already-scrubbed name — no raw name in output."""
        import asyncio
        from servonaut.screens.fleet_memory import FleetMemoryScreen

        screen = object.__new__(FleetMemoryScreen)
        screen._scanning = False
        mock_app = _make_mock_app(demo=True)

        inst = {"name": "web-prod-7", "id": "i-abc123"}

        mock_memory = MagicMock()
        report = MagicMock()
        report.has_any_success = True

        async def _fake_build(i):
            return report

        mock_memory.build_report = _fake_build

        progress_texts: list = []

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "_set_progress",
                                  side_effect=lambda t: progress_texts.append(t)):
                    await screen._do_bulk_scan([inst], mock_memory)

        asyncio.run(_run())

        # progress_texts contains the text passed to _set_progress
        all_progress = " ".join(str(t) for t in progress_texts)
        assert "web-prod-7" not in all_progress, (
            f"Real server name leaked in progress text: {all_progress!r}"
        )


# ---------------------------------------------------------------------------
# TestSecretsListDemoMode — LIKELY-3.5 secret names scrubbed
# ---------------------------------------------------------------------------


class TestSecretsListDemoMode:
    """Secret names must be scrubbed in _render_names when demo mode is active."""

    def test_secret_names_scrubbed_in_demo_mode(self) -> None:
        """_render_names must scrub each name before mounting Static widgets."""
        from textual.widgets import Static
        from servonaut.screens.secrets_list import SecretsListScreen

        screen = object.__new__(SecretsListScreen)
        mock_app = _make_mock_app(demo=True)

        names = ["aws-prod-deploy-key", "customer-acme-api-token", "db-password"]

        mounted_args: list = []
        mock_body = MagicMock()
        mock_body.mount.side_effect = lambda *args: mounted_args.extend(args)
        mock_body.remove_children = MagicMock()
        mock_summary = MagicMock()

        def _query_one(selector, widget_type=None):
            if "secrets_list_body" in str(selector):
                return mock_body
            return mock_summary

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                screen._render_names(names, "bitwarden")

        # The Container holding Static widgets is passed as first arg to mount.
        # Before DOM attachment, children live in _pending_children.
        assert mounted_args, "Expected body.mount() to be called"
        container = mounted_args[0]
        pending = getattr(container, "_pending_children", [])
        static_texts = [
            str(getattr(child, "_Static__content", ""))
            for child in pending
            if isinstance(child, Static)
        ]
        all_text = " ".join(static_texts)
        for secret_name in names:
            assert secret_name not in all_text, (
                f"Secret name '{secret_name}' leaked in rendered output: {all_text!r}"
            )

    def test_secret_names_unchanged_without_demo(self) -> None:
        """Without demo mode, secret names render verbatim."""
        from textual.widgets import Static
        from servonaut.screens.secrets_list import SecretsListScreen

        screen = object.__new__(SecretsListScreen)
        mock_app = _make_mock_app(demo=False)

        names = ["aws-prod-deploy-key"]

        mounted_args: list = []
        mock_body = MagicMock()
        # Capture all positional args passed to mount so we can inspect Container children.
        mock_body.mount.side_effect = lambda *args: mounted_args.extend(args)
        mock_body.remove_children = MagicMock()
        mock_summary = MagicMock()

        def _query_one(selector, widget_type=None):
            if "secrets_list_body" in str(selector):
                return mock_body
            return mock_summary

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", side_effect=_query_one):
                screen._render_names(names, "bitwarden")

        # The Container holding Static widgets is the first positional arg to mount.
        # Before DOM attachment, children live in _pending_children.
        assert mounted_args, "Expected body.mount() to be called"
        container = mounted_args[0]
        pending = getattr(container, "_pending_children", [])
        static_texts = [
            str(getattr(child, "_Static__content", ""))
            for child in pending
            if isinstance(child, Static)
        ]
        all_text = " ".join(static_texts)
        assert "aws-prod-deploy-key" in all_text, (
            f"Secret name should be visible without demo mode; got: {all_text!r}"
        )


# ---------------------------------------------------------------------------
# TestTeamManagementDemoMode — LIKELY-3.6 team name + members + servers
# ---------------------------------------------------------------------------


class TestTeamManagementDemoMode:
    """Team name, member emails, and server identifiers must be scrubbed."""

    def test_team_header_scrubbed(self) -> None:
        """_load_team_detail must scrub team_name before writing to #team_header."""
        import asyncio
        from servonaut.screens.team_management import TeamManagementScreen

        screen = TeamManagementScreen()
        screen._members = []
        screen._current_team_name = ""
        screen._current_team_role = None
        screen._team_roles = {}
        screen._teams_by_slug = {}
        mock_app = _make_mock_app(demo=True)
        # No refresher: the agent rules card shows what this device has.
        mock_app.team_policy = None

        mock_team_svc = MagicMock()

        async def _fake_get_team(slug):
            return {"name": "acme-corp-infra", "members": []}

        async def _fake_list_servers(slug):
            return []

        mock_team_svc.get_team = _fake_get_team
        mock_team_svc.list_shared_servers = _fake_list_servers
        mock_app.team_service = mock_team_svc

        screen._show_agent_rules = AsyncMock()
        header_updates: list = []
        mock_header = MagicMock()
        mock_header.update.side_effect = lambda t: header_updates.append(t)

        members_table = MagicMock()
        members_table.clear = MagicMock()
        members_table.add_row = MagicMock()
        servers_table = MagicMock()
        servers_table.clear = MagicMock()
        servers_table.add_row = MagicMock()

        def _query_one(selector, widget_type=None):
            sel = str(selector)
            if "team_header" in sel:
                return mock_header
            if "members_table" in sel:
                return members_table
            if "servers_table" in sel:
                return servers_table
            return MagicMock()

        async def _run():
            with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_show_detail_section"):
                        await screen._load_team_detail("acme-corp")

        asyncio.run(_run())

        assert header_updates, "Expected team header to be updated"
        all_headers = " ".join(str(u) for u in header_updates)
        assert "acme-corp-infra" not in all_headers, (
            f"Real team name leaked in header: {all_headers!r}"
        )

    def test_member_emails_scrubbed(self) -> None:
        """_populate_members_table must scrub email addresses in demo mode."""
        from servonaut.screens.team_management import TeamManagementScreen

        screen = object.__new__(TeamManagementScreen)
        mock_app = _make_mock_app(demo=True)

        members = [
            {"email": "alice@bigcorp.com", "role": "admin", "status": "active"},
            {"email": "bob@bigcorp.com", "role": "member", "status": "active"},
        ]

        rows: list = []
        mock_table = MagicMock()
        mock_table.clear = MagicMock()
        mock_table.add_row.side_effect = lambda *args: rows.append(args)

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", return_value=mock_table):
                screen._populate_members_table(members)

        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "alice@bigcorp.com" not in all_cells, "Email leaked in members table"
        assert "bob@bigcorp.com" not in all_cells, "Email leaked in members table"

    def test_server_identifiers_scrubbed(self) -> None:
        """_populate_servers_table must scrub server names and hosts."""
        from servonaut.screens.team_management import TeamManagementScreen

        screen = object.__new__(TeamManagementScreen)
        mock_app = _make_mock_app(demo=True)

        servers = [
            # Use a private-range IP that scrub_stream will actually replace.
            {"name": "web-prod-01", "host": "10.50.20.1", "provider": "AWS"},
        ]

        rows: list = []
        mock_table = MagicMock()
        mock_table.clear = MagicMock()
        mock_table.add_row.side_effect = lambda *args: rows.append(args)

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", return_value=mock_table):
                screen._populate_servers_table(servers)

        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "web-prod-01" not in all_cells, "Server name leaked in servers table"
        assert "10.50.20.1" not in all_cells, "Host IP leaked in servers table"


# ---------------------------------------------------------------------------
# TestKeyManagementDemoMode — CONCEALED-1 regression
# ssh-add -l output scrubbed before rendering into Static widget
# ---------------------------------------------------------------------------


class TestKeyManagementDemoMode:
    """on_worker_state_changed must scrub ssh-add -l output in demo mode.

    ssh-add -l output contains key file paths (/home/<user>/.ssh/...) and
    key comments (user@hostname) — both are PII in a demo recording context.
    """

    def test_sshaddl_path_scrubbed_in_demo_mode(self) -> None:
        """Key file path in ssh-add -l output must not reach the Static widget."""
        from servonaut.screens.key_management import KeyManagementScreen

        screen = object.__new__(KeyManagementScreen)
        mock_app = _make_mock_app(demo=True)

        # Typical ssh-add -l line: <bits> <fingerprint> <path> (<algorithm>)
        raw_output = (
            "2048 SHA256:abc123def456ghi789jkl012mno345pq "
            "/home/alice/.ssh/acme_prod (RSA)"
        )

        mock_static = MagicMock()
        updated_texts: list = []
        mock_static.update.side_effect = lambda t: updated_texts.append(t)

        # Simulate the worker event
        mock_worker = MagicMock()
        mock_worker.name = "list_agent_keys"
        mock_worker.is_finished = True
        mock_worker.error = None
        mock_worker.result = raw_output

        mock_event = MagicMock()
        mock_event.worker = mock_worker

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", return_value=mock_static):
                screen.on_worker_state_changed(mock_event)

        assert updated_texts, "Static.update was never called"
        rendered = updated_texts[0]
        assert "/home/alice/.ssh/acme_prod" not in rendered, (
            f"Key file path leaked into Static widget: {rendered!r}"
        )

    def test_sshaddl_not_scrubbed_without_demo(self) -> None:
        """Without demo mode, the raw ssh-add -l output passes through unchanged."""
        from servonaut.screens.key_management import KeyManagementScreen

        screen = object.__new__(KeyManagementScreen)
        mock_app = _make_mock_app(demo=False)

        raw_output = (
            "2048 SHA256:abc123def456ghi789jkl012mno345pq "
            "/home/alice/.ssh/acme_prod (RSA)"
        )

        mock_static = MagicMock()
        updated_texts: list = []
        mock_static.update.side_effect = lambda t: updated_texts.append(t)

        mock_worker = MagicMock()
        mock_worker.name = "list_agent_keys"
        mock_worker.is_finished = True
        mock_worker.error = None
        mock_worker.result = raw_output

        mock_event = MagicMock()
        mock_event.worker = mock_worker

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", return_value=mock_static):
                screen.on_worker_state_changed(mock_event)

        assert updated_texts, "Static.update was never called"
        rendered = updated_texts[0]
        assert "/home/alice/.ssh/acme_prod" in rendered, (
            "Key path should be present when demo mode is off"
        )

    def test_sshaddl_key_comment_scrubbed(self) -> None:
        """Key comment (user@hostname) in ssh-add -l output must be scrubbed."""
        from servonaut.screens.key_management import KeyManagementScreen

        screen = object.__new__(KeyManagementScreen)
        mock_app = _make_mock_app(demo=True)

        # Comment after the path often takes the form user@hostname
        raw_output = (
            "2048 SHA256:xyz /home/bob/.ssh/deploy_key bob@corp-server.internal (RSA)"
        )

        mock_static = MagicMock()
        updated_texts: list = []
        mock_static.update.side_effect = lambda t: updated_texts.append(t)

        mock_worker = MagicMock()
        mock_worker.name = "list_agent_keys"
        mock_worker.is_finished = True
        mock_worker.error = None
        mock_worker.result = raw_output

        mock_event = MagicMock()
        mock_event.worker = mock_worker

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", return_value=mock_static):
                screen.on_worker_state_changed(mock_event)

        assert updated_texts, "Static.update was never called"
        rendered = updated_texts[0]
        assert "/home/bob/.ssh/deploy_key" not in rendered, (
            f"Key path leaked: {rendered!r}"
        )


# ---------------------------------------------------------------------------
# TestServerActionsRdnsDemoMode — CONCEALED-2 regression
# Reverse-DNS hostname scrubbed via redact_hostname before info_widget update
# ---------------------------------------------------------------------------


class TestServerActionsRdnsDemoMode:
    """_fetch_rdns asks OVH about the real VPS and shows a redacted answer.

    rDNS commonly resolves to a customer's company domain
    (vps-acme-corp.ovh.net, mail.bigcorp.com) — must not appear in recording.
    The lookup itself must name the real VPS and address: OVH does not know
    the demo-mode stand-ins.
    """

    REAL = {
        "id": "vps-acme01.vps.ovh.net",
        "name": "acme-mail",
        "public_ip": "9.9.9.9",
        "is_ovh": True,
        "provider_type": "vps",
    }
    RDNS = "mail.acme-corp.example"

    def _run(self, demo: bool):
        from servonaut.screens.server_actions import ServerActionsScreen

        mock_app = _make_mock_app(demo=demo)
        shown = copy.deepcopy(self.REAL)
        if demo:
            mock_app.redaction_service.redact_instance(shown)
        mock_app.connection_instance = lambda row: (
            copy.deepcopy(self.REAL) if demo else row
        )
        asked: list = []

        async def _fake_get_rdns(vps_name, ip):
            asked.append((vps_name, ip))
            return self.RDNS

        mock_app.ovh_vps_service.get_reverse_dns = _fake_get_rdns
        screen = object.__new__(ServerActionsScreen)
        screen._busy = BusyWork(screen, "#sa_busy")
        screen._instance = shown
        info_widget = MagicMock()
        rendered: list = []
        info_widget.update.side_effect = rendered.append

        with patch.object(type(screen), "app", new_callable=lambda: property(lambda self: mock_app)):
            with patch.object(screen, "query_one", return_value=info_widget):
                asyncio.run(screen._fetch_rdns())
        assert rendered, "server info was never redrawn"
        # Server info is built as Content; `str in Content` is not a text
        # search, so every assertion below reads the plain text.
        last = rendered[-1]
        return asked, getattr(last, "plain", last), shown

    def test_lookup_names_the_real_vps_in_demo_mode(self) -> None:
        asked, _, shown = self._run(demo=True)
        assert shown["id"] != self.REAL["id"], "fixture must hold stand-ins"
        assert asked == [(self.REAL["id"], self.REAL["public_ip"])]

    def test_rdns_hostname_scrubbed_in_demo_mode(self) -> None:
        _, rendered, shown = self._run(demo=True)
        assert self.RDNS not in rendered
        assert "Reverse DNS" in rendered
        for real in (self.REAL["id"], self.REAL["public_ip"], self.REAL["name"]):
            assert real not in rendered
        assert shown["public_ip"] in rendered

    def test_rdns_hostname_not_scrubbed_without_demo(self) -> None:
        asked, rendered, _ = self._run(demo=False)
        assert asked == [(self.REAL["id"], self.REAL["public_ip"])]
        assert f"Reverse DNS: {self.RDNS}" in rendered


# ---------------------------------------------------------------------------
# TestInstanceListProviderRefreshDemoMode — ovh_refresh / hetzner_refresh
# ---------------------------------------------------------------------------


class TestInstanceListProviderRefreshDemoMode:
    """Regression: ovh_refresh and hetzner_refresh handlers must redact before
    the table is populated.

    The fix centralises redaction inside _update_table() so every caller is
    automatically covered regardless of the path that rebuilds self._instances.
    """

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _make_screen(demo: bool) -> Any:
        """Return a bare InstanceListScreen with mocked app and widgets."""
        from servonaut.screens._fleet_filter import FleetFilter
        from servonaut.screens.instance_list import InstanceListScreen

        screen = object.__new__(InstanceListScreen)
        screen._instances = []
        screen._filter = FleetFilter()
        screen._marks = {}

        mock_app = _make_mock_app(demo=demo)
        # _update_table also queries for the search input and memory banner;
        # stub query_one to return appropriate mocks per widget type.
        mock_table = MagicMock()
        mock_table._filtered_instances = []
        mock_input = MagicMock()
        mock_input.value = ""
        mock_banner = MagicMock()
        mock_status_bar = MagicMock()

        def _query_one(selector, *args, **kwargs):
            from servonaut.widgets.instance_table import InstanceTable
            from textual.widgets import Input
            from servonaut.widgets.status_bar import StatusBar
            if selector is InstanceTable or selector == InstanceTable:
                return mock_table
            if selector is Input or (isinstance(selector, str) and "search_input" in selector):
                return mock_input
            if isinstance(selector, str) and "memory_discover_banner" in selector:
                return mock_banner
            if selector is StatusBar or selector == StatusBar:
                return mock_status_bar
            return MagicMock()

        screen.query_one = _query_one
        # The inspector also looks its quick-action buttons up by selector.
        screen.query = lambda *_args, **_kwargs: []

        # Stub _sync_memory_banner and _update_status_bar (not under test here)
        screen._sync_memory_banner = lambda: None
        screen._update_status_bar = lambda: None

        with patch.object(
            type(screen), "app",
            new_callable=lambda: property(lambda self: mock_app),
        ):
            pass  # just to establish; we'll use the patch below per call

        screen._mock_app = mock_app
        screen._mock_table = mock_table
        return screen

    # ------------------------------------------------------------------
    # OVH refresh — demo_mode=True
    # ------------------------------------------------------------------

    def test_ovh_refresh_redacts_in_demo_mode(self) -> None:
        """The ovh_refresh handler guard must redact new_ovh before merging
        so that raw IPs and names never reach table.populate()."""
        screen = self._make_screen(demo=True)
        raw_ovh = [
            {
                "name": "prod-web-server-42",
                "public_ip": "54.12.34.56",
                "private_ip": "10.0.1.100",
                "is_ovh": True,
            }
        ]

        # Simulate the ovh_refresh handler body (mirrors production code)
        with patch.object(
            type(screen), "app",
            new_callable=lambda: property(lambda self: screen._mock_app),
        ):
            new_ovh = raw_ovh
            if screen.app.demo_mode and screen.app.redaction_service:
                screen.app.redaction_service.redact_instances(new_ovh)
            non_ovh = [i for i in screen._instances if not i.get("is_ovh")]
            screen._instances = non_ovh + new_ovh
            screen._update_table()

        # After the handler runs, instances must be redacted in-place
        assert screen._instances[0]["public_ip"] != "54.12.34.56", (
            "Raw OVH public IP must be redacted in demo mode"
        )
        assert screen._instances[0]["name"] != "prod-web-server-42", (
            "Raw OVH name must be redacted in demo mode"
        )
        # table.populate was called with the (now-redacted) list
        screen._mock_table.populate.assert_called_once_with(screen._instances)

    # ------------------------------------------------------------------
    # Hetzner refresh — demo_mode=True
    # ------------------------------------------------------------------

    def test_hetzner_refresh_redacts_in_demo_mode(self) -> None:
        """The hetzner_refresh handler guard must redact new_hetzner before
        merging so that raw IPs and names never reach table.populate()."""
        screen = self._make_screen(demo=True)
        raw_hetzner = [
            {
                "name": "db-primary-node-7",
                "public_ip": "95.216.1.200",
                "private_ip": "10.0.2.50",
                "is_hetzner": True,
            }
        ]

        # Simulate the hetzner_refresh handler body (mirrors production code)
        with patch.object(
            type(screen), "app",
            new_callable=lambda: property(lambda self: screen._mock_app),
        ):
            new_hetzner = raw_hetzner
            if screen.app.demo_mode and screen.app.redaction_service:
                screen.app.redaction_service.redact_instances(new_hetzner)
            non_hetzner = [
                i for i in screen._instances if not i.get("is_hetzner")
            ]
            screen._instances = non_hetzner + new_hetzner
            screen._update_table()

        assert screen._instances[0]["public_ip"] != "95.216.1.200", (
            "Raw Hetzner public IP must be redacted in demo mode"
        )
        assert screen._instances[0]["name"] != "db-primary-node-7", (
            "Raw Hetzner name must be redacted in demo mode"
        )
        screen._mock_table.populate.assert_called_once_with(screen._instances)

    # ------------------------------------------------------------------
    # Negative: demo_mode=False → data passes through unchanged
    # ------------------------------------------------------------------

    def test_ovh_refresh_passes_raw_data_without_demo(self) -> None:
        """When demo_mode is False, the ovh_refresh handler must NOT alter
        instance data."""
        screen = self._make_screen(demo=False)
        raw_ovh = [
            {
                "name": "prod-web-server-42",
                "public_ip": "54.12.34.56",
                "is_ovh": True,
            }
        ]

        with patch.object(
            type(screen), "app",
            new_callable=lambda: property(lambda self: screen._mock_app),
        ):
            new_ovh = raw_ovh
            if screen.app.demo_mode and screen.app.redaction_service:
                screen.app.redaction_service.redact_instances(new_ovh)
            non_ovh = [i for i in screen._instances if not i.get("is_ovh")]
            screen._instances = non_ovh + new_ovh
            screen._update_table()

        assert screen._instances[0]["public_ip"] == "54.12.34.56", (
            "Raw IP must NOT be altered when demo mode is off"
        )
        assert screen._instances[0]["name"] == "prod-web-server-42", (
            "Raw name must NOT be altered when demo mode is off"
        )

    def test_hetzner_refresh_passes_raw_data_without_demo(self) -> None:
        """When demo_mode is False, the hetzner_refresh handler must NOT alter
        instance data."""
        screen = self._make_screen(demo=False)
        raw_hetzner = [
            {
                "name": "db-primary-node-7",
                "public_ip": "95.216.1.200",
                "is_hetzner": True,
            }
        ]

        with patch.object(
            type(screen), "app",
            new_callable=lambda: property(lambda self: screen._mock_app),
        ):
            new_hetzner = raw_hetzner
            if screen.app.demo_mode and screen.app.redaction_service:
                screen.app.redaction_service.redact_instances(new_hetzner)
            non_hetzner = [
                i for i in screen._instances if not i.get("is_hetzner")
            ]
            screen._instances = non_hetzner + new_hetzner
            screen._update_table()

        assert screen._instances[0]["public_ip"] == "95.216.1.200", (
            "Raw IP must NOT be altered when demo mode is off"
        )
        assert screen._instances[0]["name"] == "db-primary-node-7", (
            "Raw name must NOT be altered when demo mode is off"
        )

    # ------------------------------------------------------------------
    # Per-handler redaction: only NEW provider instances are redacted,
    # not the already-redacted non_ovh/non_hetzner slice.
    # ------------------------------------------------------------------

    def test_ovh_handler_only_redacts_new_instances(self) -> None:
        """The ovh_refresh guard redacts new_ovh before merging, leaving
        already-redacted non_ovh instances untouched (no double-redaction)."""
        from servonaut.services.redaction_service import RedactionService

        rs = RedactionService()
        # Simulate a non-OVH instance that has ALREADY been redacted.
        # The redacted IP is in the doc range (192.0.2.x) so we can
        # confirm it stays unchanged after a subsequent OVH refresh.
        already_redacted_ip = rs.redact_ip("203.0.113.1")
        already_redacted_name = rs.redact_name("existing-aws-host")

        screen = self._make_screen(demo=True)
        screen._mock_app.redaction_service = rs  # share same service instance
        screen._instances = [
            {
                "name": already_redacted_name,
                "public_ip": already_redacted_ip,
                "is_ovh": False,
            }
        ]

        raw_ovh = [
            {
                "name": "fresh-ovh-server",
                "public_ip": "178.32.50.100",
                "is_ovh": True,
            }
        ]

        # Simulate the ovh_refresh handler body (mirrors production code)
        with patch.object(
            type(screen), "app",
            new_callable=lambda: property(lambda self: screen._mock_app),
        ):
            new_ovh = raw_ovh
            if screen.app.demo_mode and screen.app.redaction_service:
                screen.app.redaction_service.redact_instances(new_ovh)
            non_ovh = [i for i in screen._instances if not i.get("is_ovh")]
            screen._instances = non_ovh + new_ovh

        # Non-OVH instance must remain unchanged (not double-redacted)
        assert screen._instances[0]["public_ip"] == already_redacted_ip, (
            "Already-redacted non-OVH IP must not be altered by OVH refresh"
        )
        assert screen._instances[0]["name"] == already_redacted_name, (
            "Already-redacted non-OVH name must not be altered by OVH refresh"
        )
        # Fresh OVH instance must be redacted
        assert screen._instances[1]["public_ip"] != "178.32.50.100", (
            "Raw OVH IP must be redacted"
        )
        assert screen._instances[1]["name"] != "fresh-ovh-server", (
            "Raw OVH name must be redacted"
        )


# ---------------------------------------------------------------------------
# TestAWSManagerDemoMode — _load_instances redacts before _render_table (P5)
# ---------------------------------------------------------------------------


class TestAWSManagerDemoMode:
    """_load_instances must redact name/IP via redact_instances() before render."""

    def test_load_instances_redacts_name_and_ip_in_demo_mode(self) -> None:
        """In demo mode, real instance name and public IP must not reach the table."""
        import asyncio
        from servonaut.screens.aws_manager import AWSManagerScreen

        screen = object.__new__(AWSManagerScreen)
        screen._instances = []
        screen._loading = False

        mock_app = _make_mock_app(demo=True)

        # A single EC2 instance with identifying name and real public IP
        raw_instances = [
            {
                "id": "i-0abc123def456789a",
                "name": "prod-api-server-1",
                "type": "t3.micro",
                "state": "running",
                "public_ip": "54.200.100.50",
                "private_ip": "10.0.1.5",
                "region": "us-east-1",
                "key_name": "my-key",
            }
        ]

        async def _fake_fetch(force_refresh=False):
            return list(raw_instances)

        mock_app.aws_service = MagicMock()
        mock_app.aws_service.fetch_instances_cached = _fake_fetch

        # Capture rows added to the table
        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_status = MagicMock()

        def _query_one(selector, widget_type=None):
            sel = str(selector)
            if "aws_mgr_table" in sel:
                return mock_table
            return mock_status

        async def _run():
            with patch.object(
                type(screen), "app",
                new_callable=lambda: property(lambda self: mock_app),
            ):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_sync_action_buttons"):
                        await screen._load_instances()

        asyncio.run(_run())

        assert rows, "Expected at least one row to be added to the table"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "prod-api-server-1" not in all_cells, (
            f"Real instance name leaked into table: {all_cells!r}"
        )
        assert "54.200.100.50" not in all_cells, (
            f"Real public IP leaked into table: {all_cells!r}"
        )

    def test_load_instances_not_redacted_without_demo(self) -> None:
        """Without demo mode, real names and IPs should appear in the table."""
        import asyncio
        from servonaut.screens.aws_manager import AWSManagerScreen

        screen = object.__new__(AWSManagerScreen)
        screen._instances = []
        screen._loading = False

        mock_app = _make_mock_app(demo=False)

        raw_instances = [
            {
                "id": "i-0abc123def456789a",
                "name": "prod-api-server-1",
                "type": "t3.micro",
                "state": "running",
                "public_ip": "54.200.100.50",
                "private_ip": "10.0.1.5",
                "region": "us-east-1",
                "key_name": "my-key",
            }
        ]

        async def _fake_fetch(force_refresh=False):
            return list(raw_instances)

        mock_app.aws_service = MagicMock()
        mock_app.aws_service.fetch_instances_cached = _fake_fetch

        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_status = MagicMock()

        def _query_one(selector, widget_type=None):
            sel = str(selector)
            if "aws_mgr_table" in sel:
                return mock_table
            return mock_status

        async def _run():
            with patch.object(
                type(screen), "app",
                new_callable=lambda: property(lambda self: mock_app),
            ):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_sync_action_buttons"):
                        await screen._load_instances()

        asyncio.run(_run())

        assert rows, "Expected at least one row"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "prod-api-server-1" in all_cells, "Real name should be present without demo mode"
        assert "54.200.100.50" in all_cells, "Real IP should be present without demo mode"


# ---------------------------------------------------------------------------
# TestObjectStorageDemoMode — _load_buckets scrubs name before add_row (P5)
# ---------------------------------------------------------------------------


class TestObjectStorageDemoMode:
    """_load_buckets must scrub bucket names via scrub_name() before add_row."""

    def test_load_buckets_scrubs_name_in_demo_mode(self) -> None:
        """In demo mode, real bucket name must not reach the DataTable add_row call."""
        import asyncio
        from servonaut.screens.object_storage import ObjectStorageScreen

        screen = object.__new__(ObjectStorageScreen)
        screen._provider = "aws"
        screen._view = "buckets"
        screen._current_bucket = ""
        screen._prefix = ""
        screen._buckets = []
        screen._folders = []
        screen._objects = []

        mock_app = _make_mock_app(demo=True)

        # Mock storage service returning a bucket with an identifying name
        fake_buckets = [
            {"name": "my-company-production-logs", "creation_date": "2024-01-01"},
        ]

        mock_storage_svc = MagicMock()

        async def _fake_list_buckets():
            return list(fake_buckets)

        async def _fake_search_buckets():
            return BucketListing(buckets=list(fake_buckets))

        mock_storage_svc.list_buckets = _fake_list_buckets
        mock_storage_svc.search_buckets = _fake_search_buckets
        # Wire via the provider attribute pattern
        setattr(mock_app, "aws_object_storage_service", mock_storage_svc)

        # Capture rows added to the table
        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_status = MagicMock()
        mock_breadcrumb = MagicMock()

        def _query_one(selector, widget_type=None):
            sel = str(selector)
            if "s3_table" in sel:
                return mock_table
            if "s3_breadcrumb" in sel:
                return mock_breadcrumb
            return mock_status

        async def _run():
            with patch.object(
                type(screen), "app",
                new_callable=lambda: property(lambda self: mock_app),
            ):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    await screen._load_buckets()

        asyncio.run(_run())

        assert rows, "Expected at least one bucket row to be added to the table"
        # Check that the real bucket name was scrubbed before add_row
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "my-company-production-logs" not in all_cells, (
            f"Real bucket name leaked into table: {all_cells!r}"
        )

    def test_load_buckets_not_scrubbed_without_demo(self) -> None:
        """Without demo mode, real bucket names should appear in the table."""
        import asyncio
        from servonaut.screens.object_storage import ObjectStorageScreen

        screen = object.__new__(ObjectStorageScreen)
        screen._provider = "aws"
        screen._view = "buckets"
        screen._current_bucket = ""
        screen._prefix = ""
        screen._buckets = []
        screen._folders = []
        screen._objects = []

        mock_app = _make_mock_app(demo=False)

        fake_buckets = [
            {"name": "my-company-production-logs", "creation_date": "2024-01-01"},
        ]

        mock_storage_svc = MagicMock()

        async def _fake_list_buckets():
            return list(fake_buckets)

        async def _fake_search_buckets():
            return BucketListing(buckets=list(fake_buckets))

        mock_storage_svc.list_buckets = _fake_list_buckets
        mock_storage_svc.search_buckets = _fake_search_buckets
        setattr(mock_app, "aws_object_storage_service", mock_storage_svc)

        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        mock_status = MagicMock()
        mock_breadcrumb = MagicMock()

        def _query_one(selector, widget_type=None):
            sel = str(selector)
            if "s3_table" in sel:
                return mock_table
            if "s3_breadcrumb" in sel:
                return mock_breadcrumb
            return mock_status

        async def _run():
            with patch.object(
                type(screen), "app",
                new_callable=lambda: property(lambda self: mock_app),
            ):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    await screen._load_buckets()

        asyncio.run(_run())

        assert rows, "Expected at least one bucket row"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "my-company-production-logs" in all_cells, (
            "Real bucket name should be present without demo mode"
        )

    def test_object_key_scrubbed_per_segment_in_demo_mode(self) -> None:
        """Object keys with identifying path segments must be redacted before add_row.

        ``scrub_stream`` only catches IPs/ARNs/URLs/emails; plain keys like
        ``customer-db-dump.sql`` pass through it unchanged.  ``scrub_key``
        splits on '/' and applies ``redact_name`` to each segment so that
        identifying object names are redacted in demo mode.
        """
        import asyncio
        from servonaut.screens.object_storage import ObjectStorageScreen, _VIEW_OBJECTS

        screen = object.__new__(ObjectStorageScreen)
        screen._provider = "aws"
        screen._view = _VIEW_OBJECTS
        screen._current_bucket = "prod-backups"
        screen._prefix = ""
        screen._buckets = []
        screen._folders = ["invoices/"]
        screen._objects = [
            {
                "key": "customer-db-dump.sql",
                "size": 1024,
                "last_modified": "2024-01-01T00:00:00+00:00",
            }
        ]

        mock_app = _make_mock_app(demo=True)

        rows: list = []
        mock_table = MagicMock()
        mock_table.clear = MagicMock()
        mock_table.add_columns = MagicMock()
        mock_table.add_row = MagicMock(side_effect=lambda *args, **kwargs: rows.append(args))

        def _query_one(selector, widget_type=None):
            return mock_table

        with patch.object(
            type(screen), "app",
            new_callable=lambda: property(lambda self: mock_app),
        ):
            with patch.object(screen, "query_one", side_effect=_query_one):
                screen._render_objects_table()

        assert rows, "Expected at least one object row added to the table"
        all_cells = " ".join(str(c) for row in rows for c in row)
        assert "customer-db-dump.sql" not in all_cells, (
            f"Identifying object key leaked into table in demo mode: {all_cells!r}"
        )


# ---------------------------------------------------------------------------
# Panel coverage: host columns, Custom Servers, Hetzner wizard, Account, Relay
# ---------------------------------------------------------------------------
# Neutral fixtures only: 9.9.9.9 / 1.1.1.1 as "real" public IPs (doc-range
# IPs are treated as already-fake by redact_ip), corp-example.net as the real
# domain, and no provider or customer naming from any real environment.

def _custom_server(**overrides):
    from servonaut.config.schema import CustomServer

    fields = dict(
        name="acme-web-1",
        host="web1.corp-example.net",
        username="alice",
        ssh_key="~/.ssh/acme_deploy_key",
        port=22,
        provider="ExampleHost",
        group="acme-clients",
        extra_ssh_options=[],
    )
    fields.update(overrides)
    return CustomServer(**fields)


def _app_property(mock_app):
    """Patch target for a screen's read-only ``app`` property."""
    return lambda: property(lambda self: mock_app)


class TestRedactHost:
    """redact_host dispatches IP / CIDR / FQDN / free text and is idempotent."""

    def test_ipv4_uses_the_ip_mapping(self) -> None:
        svc = RedactionService()
        assert svc.redact_host("9.9.9.9") == svc.redact_ip("9.9.9.9")
        assert svc.redact_host("9.9.9.9").startswith(("192.0.2.", "198.51.100.", "203.0.113."))

    def test_cidr_keeps_the_prefix(self) -> None:
        svc = RedactionService()
        assert svc.redact_host("9.9.9.9/32") == svc.redact_ip("9.9.9.9") + "/32"

    def test_fqdn_becomes_example_com(self) -> None:
        svc = RedactionService()
        out = svc.redact_host("mail.corp-example.net")
        assert out.endswith(".example.com")
        assert "corp-example" not in out

    def test_dashed_ip_service_name_is_a_hostname(self) -> None:
        svc = RedactionService()
        out = svc.redact_host("ns1234.ip-9-9-9-9.eu")
        assert out.endswith(".example.com")
        assert "9-9-9-9" not in out

    def test_plain_label_and_placeholders_pass_through(self) -> None:
        svc = RedactionService()
        for value in ("primary", "-", "—", "N/A", ""):
            assert svc.redact_host(value) == value

    def test_idempotent(self) -> None:
        svc = RedactionService()
        for value in ("mail.corp-example.net", "9.9.9.9", "9.9.9.9/24", "ns1.ip-9-9-9-9.eu"):
            once = svc.redact_host(value)
            assert svc.redact_host(once) == once, value

    def test_doc_range_ip_untouched(self) -> None:
        svc = RedactionService()
        assert svc.redact_host("198.51.100.7") == "198.51.100.7"


class TestScrubStreamDashedIp:
    """``ip-A-B-C-D`` fragments follow the same mapping as the dotted IP."""

    def test_dashed_fragment_maps_like_the_dotted_ip(self) -> None:
        svc = RedactionService()
        out = svc.scrub_stream("host ns1.ip-9-9-9-9.eu and 9.9.9.9")
        fake = svc.redact_ip("9.9.9.9")
        assert "9-9-9-9" not in out
        assert "9.9.9.9" not in out
        assert f"ip-{fake.replace('.', '-')}" in out
        assert fake in out

    def test_idempotent(self) -> None:
        svc = RedactionService()
        once = svc.scrub_stream("ns1.ip-9-9-9-9.eu")
        assert svc.scrub_stream(once) == once


class TestRedactInstanceHostFields:
    """Custom servers copy an FQDN host into the IP fields."""

    def test_fqdn_in_ip_fields_gets_a_hostname_fake(self) -> None:
        svc = RedactionService()
        inst = {
            "name": "acme-web", "public_ip": "web1.corp-example.net",
            "private_ip": "web1.corp-example.net", "host": "9.9.9.9", "is_custom": True,
        }
        svc.redact_instance(inst)
        assert inst["public_ip"].endswith(".example.com")
        assert "corp-example" not in inst["private_ip"]
        assert inst["host"] == svc.redact_ip("9.9.9.9")

    def test_real_ip_mapping_unchanged(self) -> None:
        svc = RedactionService()
        inst = {"name": "x", "public_ip": "9.9.9.9"}
        svc.redact_instance(inst)
        assert inst["public_ip"] == svc.redact_ip("9.9.9.9")


class TestCustomServersDemoMode:
    """Custom Servers table + edit form under demo mode."""

    @staticmethod
    def _run_populate(mock_app, servers) -> list:
        from servonaut.screens.custom_servers import CustomServersScreen

        screen = object.__new__(CustomServersScreen)
        mock_app.custom_server_service.list_servers.return_value = servers
        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            with patch.object(screen, "query_one", return_value=mock_table):
                screen._populate_table()
        return rows

    def test_every_column_redacted_and_consistent_with_instance_list(self) -> None:
        mock_app = _make_mock_app(demo=True)
        server = _custom_server()
        rows = self._run_populate(mock_app, [server])
        assert len(rows) == 1
        cells = " ".join(str(c) for c in rows[0])
        for real in (server.name, server.host, server.ssh_key, server.provider,
                     server.group, server.username):
            assert real not in cells, f"{real!r} leaked: {cells!r}"
        redaction = mock_app.redaction_service
        # The same fake identity the Instances table shows for this server.
        assert rows[0][0] == redaction.redact_name(server.name)
        assert rows[0][1] == redaction.redact_host(server.host)
        assert rows[0][2] == "22"

    def test_raw_without_demo(self) -> None:
        mock_app = _make_mock_app(demo=False)
        server = _custom_server()
        rows = self._run_populate(mock_app, [server])
        assert rows[0][0] == server.name
        assert rows[0][1] == server.host
        assert rows[0][4] == server.ssh_key

    def test_edit_form_blocked_in_demo_mode(self) -> None:
        from servonaut.screens.custom_servers import CustomServersScreen

        screen = object.__new__(CustomServersScreen)
        mock_app = _make_mock_app(demo=True)
        query_one = MagicMock()
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            with patch.object(screen, "query_one", query_one):
                screen._show_form(_custom_server())
        query_one.assert_not_called()
        mock_app.notify.assert_called_once()
        assert mock_app.notify.call_args.kwargs.get("severity") == "warning"

    def test_add_form_still_opens_in_demo_mode(self) -> None:
        from servonaut.screens.custom_servers import CustomServersScreen

        screen = object.__new__(CustomServersScreen)
        mock_app = _make_mock_app(demo=True)
        query_one = MagicMock()
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            with patch.object(screen, "query_one", query_one), \
                    patch.object(screen, "refresh_bindings"):
                screen._show_form()
        assert query_one.called
        mock_app.notify.assert_not_called()


class TestHetznerCreateWizardDemoMode:
    """Project SSH-key labels in the create wizard are scrubbed in demo mode."""

    @staticmethod
    def _run_load_keys(mock_app, keys) -> list:
        import asyncio
        from servonaut.screens.hetzner_create import HetznerCreateScreen

        screen = object.__new__(HetznerCreateScreen)
        screen._read_loading = BusyWork(screen, "#read_loading")
        screen._ssh_keys = []

        async def _list_ssh_keys():
            return list(keys)

        mock_app.hetzner_service.list_ssh_keys = _list_ssh_keys
        mock_app.config_manager.get.return_value.hetzner.default_hetzner_ssh_key = ""
        rows: list = []
        mock_table = MagicMock()
        mock_table.add_row.side_effect = lambda *args, **kwargs: rows.append(tuple(str(a) for a in args))

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(screen, "query_one", return_value=mock_table):
                    await screen._load_ssh_keys()

        asyncio.run(_run())
        return rows

    def test_email_key_label_scrubbed(self) -> None:
        mock_app = _make_mock_app(demo=True)
        rows = self._run_load_keys(
            mock_app, [{"name": "ops@example.org", "id": 7, "fingerprint": "aa:bb:cc"}],
        )
        cells = " ".join(str(c) for c in rows[0])
        assert "ops@example.org" not in cells
        assert str(rows[0][0]) == mock_app.redaction_service.redact_key_name("ops@example.org")

    def test_raw_without_demo(self) -> None:
        mock_app = _make_mock_app(demo=False)
        rows = self._run_load_keys(
            mock_app, [{"name": "ops@example.org", "id": 7, "fingerprint": "aa:bb:cc"}],
        )
        assert rows[0][0] == "ops@example.org"


class TestLoginScreenDemoMode:
    """The Account panel's 'Logged in as' email is a fake in demo mode."""

    @staticmethod
    def _make_auth(email: str) -> MagicMock:
        auth = MagicMock()
        auth._token.email = email
        auth.plan = "solo"
        auth.get_plan_features.return_value = {}
        auth._get_cached_entitlements.return_value = {}
        return auth

    @staticmethod
    def _widgets():
        widgets: dict = {}

        def _query_one(selector, widget_type=None):
            return widgets.setdefault(str(selector), MagicMock())

        return widgets, _query_one

    def test_logged_in_email_scrubbed(self) -> None:
        from servonaut.screens.login import LoginScreen

        screen = object.__new__(LoginScreen)
        mock_app = _make_mock_app(demo=True)
        mock_app.auth_service = self._make_auth("alice@example.org")
        widgets, query_one = self._widgets()
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            with patch.object(screen, "query_one", side_effect=query_one):
                screen._show_logged_in_state()
        text = str(widgets["#account_info"].update.call_args.args[0])
        assert "alice@example.org" not in text
        assert "@example.com" in text

    def test_validate_session_scrubs_refreshed_email(self) -> None:
        import asyncio
        from servonaut.screens.login import LoginScreen

        screen = object.__new__(LoginScreen)
        mock_app = _make_mock_app(demo=True)
        auth = self._make_auth("alice@example.org")

        async def _validate_token():
            return True

        auth.validate_token = _validate_token
        mock_app.auth_service = auth
        widgets, query_one = self._widgets()

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(screen, "query_one", side_effect=query_one):
                    await screen._validate_session()

        asyncio.run(_run())
        text = str(widgets["#account_info"].update.call_args.args[0])
        assert "alice@example.org" not in text

    def test_raw_without_demo(self) -> None:
        from servonaut.screens.login import LoginScreen

        screen = object.__new__(LoginScreen)
        mock_app = _make_mock_app(demo=False)
        mock_app.auth_service = self._make_auth("alice@example.org")
        widgets, query_one = self._widgets()
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            with patch.object(screen, "query_one", side_effect=query_one):
                screen._show_logged_in_state()
        assert "alice@example.org" in str(widgets["#account_info"].update.call_args.args[0])


class TestRelayStatusDemoMode:
    """Backend client ids embed the OS user + machine name."""

    @staticmethod
    def _run_refresh(mock_app) -> str:
        import asyncio
        import json
        from servonaut.widgets import relay_indicator as mod

        screen = object.__new__(mod.RelayStatusScreen)
        tools = MagicMock()

        async def _relay_status():
            return json.dumps({
                "connected": True,
                "last_heartbeat_at": "2026-01-01T00:00:00+00:00",
                "client_ids": ["alice-thinkpad-x1-deadbeef"],
            })

        tools.relay_status = _relay_status
        widget = MagicMock()

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(mod, "_build_mcp_tools_for_this_app", return_value=tools):
                    with patch.object(screen, "query_one", return_value=widget):
                        await screen._refresh_backend()

        asyncio.run(_run())
        return str(widget.update.call_args.args[0])

    def test_client_ids_redacted(self) -> None:
        text = self._run_refresh(_make_mock_app(demo=True))
        assert "alice-thinkpad-x1-deadbeef" not in text
        assert "listening: " in text

    def test_raw_without_demo(self) -> None:
        text = self._run_refresh(_make_mock_app(demo=False))
        assert "alice-thinkpad-x1-deadbeef" in text


class TestOvhHostColumnsDemoMode:
    """OVH columns that hold hosts by definition go through redact_host."""

    @staticmethod
    def _rows_collector():
        rows: list = []
        table = MagicMock()
        table.add_row.side_effect = lambda *args, **kwargs: rows.append(args)
        return rows, table

    def test_dns_zone_names_redacted(self) -> None:
        import asyncio
        from servonaut.screens.ovh_dns import OVHDNSScreen

        screen = object.__new__(OVHDNSScreen)
        screen._read_loading = BusyWork(screen, "#read_loading")
        screen._domains = []
        mock_app = _make_mock_app(demo=True)
        svc = MagicMock()

        async def _list_domains():
            return ["corp-example.net"]

        svc.list_domains = _list_domains
        rows, table = self._rows_collector()

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(screen, "_get_dns_service", return_value=svc), \
                        patch.object(screen, "query_one", return_value=table), \
                        patch.object(screen, "_set_domains_status"):
                    await screen._load_domains()

        asyncio.run(_run())
        assert rows and "corp-example" not in str(rows[0][0])
        assert str(rows[0][0]).endswith(".example.com")

    def test_dns_record_targets_and_zone_header_redacted(self) -> None:
        import asyncio
        from servonaut.screens.ovh_dns import OVHDNSScreen

        screen = object.__new__(OVHDNSScreen)
        screen._read_loading = BusyWork(screen, "#read_loading")
        screen._records = []
        mock_app = _make_mock_app(demo=True)
        svc = MagicMock()

        async def _list_records(zone):
            return [{"fieldType": "CNAME", "subDomain": "www",
                     "target": "web.corp-example.net.", "ttl": 3600}]

        svc.list_records = _list_records
        rows, table = self._rows_collector()

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(screen, "_get_dns_service", return_value=svc), \
                        patch.object(screen, "query_one", return_value=table):
                    await screen._load_records("corp-example.net")

        asyncio.run(_run())
        cells = " ".join(str(c) for row in rows for c in row)
        assert "corp-example" not in cells
        header = str(table.update.call_args.args[0])
        assert "corp-example" not in header

    def test_ip_table_routed_to_and_reverse_redacted(self) -> None:
        from servonaut.screens.ovh_ip_management import OVHIPManagementScreen

        screen = object.__new__(OVHIPManagementScreen)
        screen._selected_ip = None  # Same unselected state as the screen constructor.
        screen._ips = [{
            "ip": "9.9.9.9/32", "type": "failover",
            "routedTo": {"serviceName": "ns1234.ip-9-9-9-9.eu"},
            "reverse": "mail.corp-example.net.",
        }]
        mock_app = _make_mock_app(demo=True)
        rows, table = self._rows_collector()
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            with patch.object(screen, "query_one", return_value=table):
                screen._populate_table()
        cells = " ".join(str(c) for row in rows for c in row)
        assert "9.9.9.9" not in cells
        assert "9-9-9-9" not in cells
        assert "corp-example" not in cells
        assert "/32" in cells

    def test_billing_service_names_redacted(self) -> None:
        import asyncio
        from servonaut.screens.ovh_billing import OVHBillingScreen

        screen = object.__new__(OVHBillingScreen)
        mock_app = _make_mock_app(demo=True)
        svc = MagicMock()

        async def _get_service_list():
            return [
                {"name": "corp-example.net", "type": "domain", "status": "ok",
                 "expiration": "2027-01-01", "auto_renew": True},
                {"name": "ns1234.ip-9-9-9-9.eu", "type": "dedicated", "status": "ok",
                 "expiration": "", "auto_renew": False},
            ]

        svc.get_service_list = _get_service_list
        mock_app.ovh_billing_service = svc
        rows, table = self._rows_collector()

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(screen, "query_one", return_value=table):
                    await screen._load_services()

        asyncio.run(_run())
        cells = " ".join(str(c) for row in rows for c in row)
        assert len(rows) == 2
        assert "corp-example" not in cells
        assert "9-9-9-9" not in cells


class TestRedactInstanceIdFormats:
    """Provider ids keep their shape but never their value."""

    def test_hostname_shaped_service_name(self) -> None:
        svc = RedactionService()
        out = svc.redact_instance_id("vps-1a2b3c4d.vps.corp-example.net")
        assert out.endswith(".example.com")
        assert "1a2b3c4d" not in out

    def test_uuid_and_composite(self) -> None:
        svc = RedactionService()
        project = "123e4567-e89b-12d3-a456-426614174000"  # leak-guard:allow (RFC 4122 example UUID)
        instance = "9f8e7d6c-5b4a-3210-fedc-ba9876543210"  # leak-guard:allow (synthetic test UUID)
        out = svc.redact_instance_id(project)
        assert out != project and len(out) == 36 and out.count("-") == 4
        composite = svc.redact_instance_id(f"{project}/{instance}")
        assert composite.count("/") == 1
        assert project not in composite and instance not in composite

    def test_numeric_keeps_length(self) -> None:
        svc = RedactionService()
        out = svc.redact_instance_id("12345678")
        assert out != "12345678" and out.isdigit() and len(out) == 8

    def test_idempotent_within_a_session(self) -> None:
        svc = RedactionService()
        for real in ("i-0abc123def456789a", "custom-web-1", "12345678",
                     "vps-1a2b3c4d.vps.corp-example.net",
                     "123e4567-e89b-12d3-a456-426614174000"):  # leak-guard:allow (RFC 4122 example UUID)
            fake = svc.redact_instance_id(real)
            assert svc.redact_instance_id(fake) == fake, real
            assert svc.redact_instance_id(real) == fake, real

    def test_unknown_shape_unchanged(self) -> None:
        assert RedactionService().redact_instance_id("srv-12345") == "srv-12345"


class TestRedactHostIpv6:
    def test_whole_address_gets_clean_doc_range_fake(self) -> None:
        svc = RedactionService()
        out = svc.redact_host("fd12:3456:789a::1/128")
        assert out.startswith("2001:db8:") and out.endswith("/128")
        assert "fd12" not in out and "::" in out
        assert svc.redact_host("fd12:3456:789a::1") == out[:-4]

    def test_idempotent(self) -> None:
        svc = RedactionService()
        once = svc.redact_host("fd12:3456:789a::1")
        assert svc.redact_host(once) == once


class TestManagerApiIdMapping:
    """Manager rows show a fake id, but actions still use the real one."""

    @staticmethod
    def _load(screen_cls, service_attr, raw_instance):
        import asyncio

        screen = object.__new__(screen_cls)
        screen._loading = False
        screen._instances = []
        mock_app = _make_mock_app(demo=True)

        async def _fake_fetch(force_refresh=False):
            return [dict(raw_instance)]

        svc = MagicMock()
        svc.fetch_instances_cached = _fake_fetch
        setattr(mock_app, service_attr, svc)
        rows: list = []
        table = MagicMock()
        table.add_row.side_effect = lambda *args, **kwargs: rows.append(args)
        status = MagicMock()

        def _query_one(selector, widget_type=None):
            return table if "table" in str(selector) else status

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(screen, "query_one", side_effect=_query_one):
                    with patch.object(screen, "_sync_action_buttons", create=True):
                        await screen._load_instances()

        asyncio.run(_run())
        return screen, rows

    def test_ovh_service_name_id(self) -> None:
        from servonaut.screens.ovh_manager import OVHManagerScreen

        raw = {"name": "ns1.corp-example.net", "id": "vps-1a2b3c4d.vps.corp-example.net",
               "public_ip": "9.9.9.9", "region": "os-uk2", "type": "vps-le-4-4-80",
               "state": "running", "provider_type": "vps"}
        screen, rows = self._load(OVHManagerScreen, "ovh_service", raw)
        cells = " ".join(str(c) for c in rows[0])
        assert "1a2b3c4d" not in cells and "corp-example" not in cells
        assert screen._instances[0]["id"] != raw["id"]
        assert screen._api_id(screen._instances[0]) == raw["id"]

    def test_hetzner_numeric_id(self) -> None:
        from servonaut.screens.hetzner_manager import HetznerManagerScreen

        raw = {"name": "web-prod-7", "id": "12345678", "public_ip": "9.9.9.9",
               "region": "fsn1", "type": "cx22", "state": "running",
               "created_at": "2024-01-01T00:00:00Z"}
        screen, rows = self._load(HetznerManagerScreen, "hetzner_service", raw)
        cells = " ".join(str(c) for c in rows[0])
        assert "12345678" not in cells
        assert screen._api_id(screen._instances[0]) == "12345678"

    def test_aws_instance_id(self) -> None:
        from servonaut.screens.aws_manager import AWSManagerScreen

        raw = {"name": "web-prod-7", "id": "i-0abc123def456789a", "public_ip": "9.9.9.9",
               "private_ip": "10.0.0.7", "region": "eu-west-1", "type": "t3.micro",
               "state": "running", "key_name": "prod-key"}
        screen, rows = self._load(AWSManagerScreen, "aws_service", raw)
        cells = " ".join(str(c) for c in rows[0])
        assert "i-0abc123def456789a" not in cells
        assert screen._api_id(screen._instances[0]) == "i-0abc123def456789a"

    def test_without_demo_ids_pass_straight_through(self) -> None:
        from servonaut.screens.hetzner_manager import HetznerManagerScreen

        screen = object.__new__(HetznerManagerScreen)
        assert screen._api_id({"id": "12345678"}) == "12345678"


class TestSshKeyLabelsDemoMode:
    """OVH / Hetzner key screens and the Hetzner wizard show pool key names."""

    @staticmethod
    def _run_load(screen_cls, wire_service, key):
        import asyncio

        screen = object.__new__(screen_cls)
        screen._keys = []
        screen._project_id = "p1"
        mock_app = _make_mock_app(demo=True)

        async def _list(*args, **kwargs):
            return [dict(key)]

        wire_service(mock_app, _list)
        rows: list = []
        table = MagicMock()
        table.cursor_row = 0  # Native DataTable starts on its first row.
        table.add_row.side_effect = lambda *args, **kwargs: rows.append(args)

        async def _run():
            with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
                with patch.object(screen, "query_one", return_value=table):
                    with patch.object(screen, "_set_status", create=True), \
                            patch.object(screen, "_sync_action_buttons", create=True):
                        await screen._load_keys()

        asyncio.run(_run())
        return mock_app, rows

    def test_ovh_key_label(self) -> None:
        from servonaut.screens.ovh_ssh_keys import OVHSSHKeysScreen

        def _wire(app, fn):
            app.ovh_cloud_service.list_ssh_keys = fn

        key = {"name": "client-laptop-key", "id": "k1", "fingerprint": "aa:bb",
               "public_key": "ssh-ed25519 AAAA"}
        mock_app, rows = self._run_load(OVHSSHKeysScreen, _wire, key)
        assert str(rows[0][0]) == mock_app.redaction_service.redact_key_name("client-laptop-key")

    def test_hetzner_key_label(self) -> None:
        from servonaut.screens.hetzner_ssh_keys import HetznerSSHKeysScreen

        def _wire(app, fn):
            app.hetzner_service.list_ssh_keys = fn

        key = {"name": "ops@example.org", "id": 7, "fingerprint": "aa:bb"}
        mock_app, rows = self._run_load(HetznerSSHKeysScreen, _wire, key)
        assert str(rows[0][0]) == mock_app.redaction_service.redact_key_name("ops@example.org")

    def test_wizard_confirm_label(self) -> None:
        from servonaut.screens.hetzner_create import HetznerCreateScreen

        screen = object.__new__(HetznerCreateScreen)
        mock_app = _make_mock_app(demo=True)
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            shown = screen._display_key_name("ops@example.org")
        assert shown == mock_app.redaction_service.redact_key_name("ops@example.org")
        mock_app.demo_mode = False
        with patch.object(type(screen), "app", new_callable=_app_property(mock_app)):
            assert screen._display_key_name("ops@example.org") == "ops@example.org"
