"""TUI tests for the read-only AgentActivityScreen under Account."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock

from textual.app import App
from textual.widgets import DataTable, Input, Select, Static

from servonaut.config.schema import AppConfig
from servonaut.screens.agent_activity import AgentActivityScreen
from servonaut.services.redaction_service import RedactionService
from servonaut.styles import CSS_FILES
from servonaut.widgets.sidebar import Sidebar
from tests._async_bounds import wait_until


def _seed_audit(path: Path) -> None:
    now = datetime.now(timezone.utc)
    rows = [
        {
            "timestamp": (now - timedelta(minutes=25)).isoformat(),
            "tool": "run_command",
            "args": {"instance_id": "i-0abc1234567890def", "command": "uptime && echo '[ bold]safe'", "transport": "auto"},
            "allowed": True,
            "reason": "",
            "result_length": 64,
            "origin": "mcp",
            "source": "mcp",
            "client": "claude-code/1.2",
            "session_id": "s-100",
            "duration_ms": 810,
            "transport_used": "ssm",
            "ssh_fell_back": True,
            "ssm_command_id": "cmd-ssm-42",
            "exit_code": 0,
            "target": {
                "id": "i-0abc1234567890def",
                "name": "prod-web-1",
                "host": "10.0.1.5",
                "provider": "aws",
                "account": "acme-prod",
                "region": "eu-west-1",
            },
        },
        {
            "timestamp": (now - timedelta(minutes=15)).isoformat(),
            "tool": "run_command",
            "args": {"instance_id": "i-0abc1234567890def", "command": "sudo systemctl restart nginx", "transport": "ssh"},
            "allowed": False,
            "reason": "team_rule",
            "result_length": 0,
            "origin": "ui",
            "source": "ai_chat",
            "conversation_id": "conv-99",
            "duration_ms": 4,
            "target": {"id": "i-0abc1234567890def", "name": "prod-web-1", "host": "10.0.1.5"},
        },
        {
            "timestamp": (now - timedelta(minutes=5)).isoformat(),
            "tool": "docker_stats",
            "args": {"instance_id": "i-0abc1234567890def"},
            "allowed": True,
            "reason": "",
            "result_length": 420,
            "origin": "proactive",
            "source": "proactive",
            "duration_ms": 340,
            "transport_used": "ssh",
            "exit_code": 0,
            "target": {"id": "i-0abc1234567890def", "name": "prod-web-1", "host": "10.0.1.5"},
        },
    ]
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


class _AuditHostApp(App):
    CSS_PATH = CSS_FILES

    def __init__(self, audit_path: Path, *, demo: bool = False) -> None:
        super().__init__()
        cfg = AppConfig()
        cfg.mcp.audit_path = str(audit_path)
        self.config_manager = MagicMock()
        self.config_manager.get.return_value = cfg
        self.auth_service = None
        self.aws_service = None
        self.ovh_service = None
        self.hetzner_service = None
        self.relay_state = None
        self.vault_available = False
        self.demo_mode = demo
        self.redaction_service = RedactionService()
        self.copied: list[str] = []

    def provider_available(self, _provider: str) -> bool:
        return False

    def copy_to_clipboard(self, text: str) -> None:
        self.copied.append(text)

    def on_mount(self) -> None:
        self.push_screen(AgentActivityScreen())


def _slow_down_mount(monkeypatch) -> None:
    """Delay the screen's base mount handler so the first scan finishes before it returns."""
    base_mount = AgentActivityScreen.mount

    async def slow_mount(self, *widgets, **kwargs):
        await asyncio.sleep(0.4)
        return await base_mount(self, *widgets, **kwargs)

    monkeypatch.setattr(AgentActivityScreen, "mount", slow_mount)


async def _first_page(screen: AgentActivityScreen) -> None:
    """Wait until the first scan has been rendered and the loading state cleared."""
    table = screen.query_one("#aa_table", DataTable)
    await wait_until(lambda: screen._page_result is not None and not table.loading)


async def _next_page(screen: AgentActivityScreen, trigger) -> None:
    """Run *trigger* and wait until the scan it starts has been rendered."""
    table = screen.query_one("#aa_table", DataTable)
    before = screen._page_result
    trigger()
    await wait_until(lambda: screen._page_result is not before and not table.loading)


class TestAgentActivityScreen:
    def test_sidebar_placement_filtering_and_markup_safety(self, tmp_path):
        audit_file = tmp_path / "mcp_audit.jsonl"
        _seed_audit(audit_file)

        async def _run_case():
            app = _AuditHostApp(audit_file)
            async with app.run_test(size=(160, 44)) as pilot:
                await wait_until(lambda: isinstance(app.screen, AgentActivityScreen))
                screen = app.screen
                await _first_page(screen)
                assert isinstance(screen, AgentActivityScreen)
                # Mount must only kick off a single initial scan (not one per Select).
                assert screen._query_generation == 1

                sidebar = screen.query_one(Sidebar)
                monitor_section = sidebar.query_one("#section_monitor")
                nav_btn = monitor_section.query_one("#nav_agent_activity")
                assert "Agent activity" in str(nav_btn.label)
                assert nav_btn.has_class("--active")

                table = screen.query_one("#aa_table", DataTable)
                assert table.row_count == 3

                # Filter Origin = UI
                await _next_page(
                    screen, lambda: setattr(screen.query_one("#aa_select_origin", Select), "value", "ui"),
                )
                assert table.row_count == 1
                detail_text = str(screen.query_one("#aa_detail_text", Static).render())
                assert "systemctl restart nginx" in detail_text
                assert "team_rule" in detail_text

                # Reset + filter Transport = SSM (also verifies `[ bold]safe` renders safely)
                await _next_page(screen, screen.action_clear_filters)
                assert table.row_count == 3

                await _next_page(
                    screen, lambda: setattr(screen.query_one("#aa_select_transport", Select), "value", "ssm"),
                )
                assert table.row_count == 1
                ssm_detail = str(screen.query_one("#aa_detail_text", Static).render())
                assert "cmd-ssm-42" in ssm_detail
                assert "fell back to SSM" in ssm_detail
                assert "[ bold]safe" in ssm_detail

                # Copy JSON shortcut works
                screen.action_copy_detail()
                assert len(app.copied) == 1
                assert "cmd-ssm-42" in app.copied[0]

                # Search input filters
                await _next_page(screen, screen.action_clear_filters)
                inp = screen.query_one("#aa_search_input", Input)
                inp.value = "docker_stats"
                await _next_page(
                    screen, lambda: screen.on_input_submitted(Input.Submitted(inp, "docker_stats")),
                )
                assert table.row_count == 1

        asyncio.run(_run_case())

    def test_demo_mode_redacts_targets_ids_accounts_and_copy(self, tmp_path):
        audit_file = tmp_path / "mcp_audit.jsonl"
        _seed_audit(audit_file)

        async def _run_case():
            app = _AuditHostApp(audit_file, demo=True)
            async with app.run_test(size=(160, 44)) as pilot:
                await wait_until(lambda: isinstance(app.screen, AgentActivityScreen))
                screen = app.screen
                await _first_page(screen)
                # Select the SSM row which has name, id, host, and account populated.
                await _next_page(
                    screen, lambda: setattr(screen.query_one("#aa_select_transport", Select), "value", "ssm"),
                )

                detail_text = str(screen.query_one("#aa_detail_text", Static).render())
                assert "prod-web-1" not in detail_text
                assert "10.0.1.5" not in detail_text
                assert "i-0abc1234567890def" not in detail_text
                assert "acme-prod" not in detail_text

                screen.action_copy_detail()
                assert len(app.copied) == 1
                assert "prod-web-1" not in app.copied[0]
                assert "10.0.1.5" not in app.copied[0]
                assert "i-0abc1234567890def" not in app.copied[0]
                assert "acme-prod" not in app.copied[0]

                # Live demo toggle redraws unredacted data cleanly.
                app.demo_mode = False
                screen.refresh_after_demo_toggle()
                await wait_until(
                    lambda: "prod-web-1" in str(screen.query_one("#aa_detail_text", Static).render()),
                )

        asyncio.run(_run_case())

    def test_scan_finishing_before_mount_completes_is_still_shown(self, tmp_path, monkeypatch):
        """A scan that outruns the screen's other mount handlers must not be dropped."""
        audit_file = tmp_path / "mcp_audit.jsonl"
        _seed_audit(audit_file)
        _slow_down_mount(monkeypatch)

        async def _run_case():
            app = _AuditHostApp(audit_file)
            async with app.run_test(size=(140, 40)):
                await wait_until(lambda: isinstance(app.screen, AgentActivityScreen))
                await _first_page(app.screen)
                assert app.screen.query_one("#aa_table", DataTable).row_count == 3
                context = str(app.screen.query_one("#aa_context", Static).render())
                assert "Loading activity" not in context

        asyncio.run(_run_case())

    def test_empty_log_renders_gracefully(self, tmp_path, monkeypatch):
        _slow_down_mount(monkeypatch)
        missing = tmp_path / "does_not_exist.jsonl"

        async def _run_case():
            app = _AuditHostApp(missing)
            async with app.run_test(size=(140, 40)) as pilot:
                await wait_until(lambda: isinstance(app.screen, AgentActivityScreen))
                await _first_page(app.screen)

                table = app.screen.query_one("#aa_table", DataTable)
                assert not table.loading
                assert table.row_count == 0
                detail = str(app.screen.query_one("#aa_detail_text", Static).render())
                assert "No MCP / agent activity" in detail

        asyncio.run(_run_case())

    def test_demo_mode_redacts_plain_names_without_target_block(self, tmp_path):
        """Older rows and non-SSH tools carry only argument names, not a target block."""
        audit_file = tmp_path / "mcp_audit.jsonl"
        now = datetime.now(timezone.utc)
        rows = [
            {
                "timestamp": (now - timedelta(minutes=2)).isoformat(),
                "tool": "get_logs",
                "args": {"instance_id": "web-1", "log_path": "/var/log/syslog"},
                "allowed": True, "origin": "mcp", "result_length": 5,
            },
            {
                "timestamp": (now - timedelta(minutes=3)).isoformat(),
                "tool": "s3_list_objects",
                "args": {"bucket": "customer-assets"},
                "allowed": True, "origin": "mcp", "result_length": 5,
            },
            {
                "timestamp": (now - timedelta(minutes=4)).isoformat(),
                "tool": "ovh_dns_records",
                "args": {"zone": "example-shop.test"},
                "allowed": True, "origin": "mcp", "result_length": 5,
            },
        ]
        audit_file.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        real_names = ("web-1", "customer-assets", "example-shop.test")

        async def _run_case():
            app = _AuditHostApp(audit_file, demo=True)
            async with app.run_test(size=(160, 44)) as pilot:
                await wait_until(lambda: isinstance(app.screen, AgentActivityScreen))
                screen = app.screen
                await _first_page(screen)
                table = screen.query_one("#aa_table", DataTable)
                assert table.row_count == 3

                for entry in screen._page_result.entries:
                    label = screen._fmt_short_target(entry, max_len=80)
                    assert label not in real_names
                    screen._render_detail(entry)
                    detail = str(screen.query_one("#aa_detail_text", Static).render())
                    for name in real_names:
                        assert name not in detail
                    screen._selected_entry = entry
                    app.copied.clear()
                    screen.action_copy_detail()
                    for name in real_names:
                        assert name not in app.copied[0]

                # Plain names are not registered as instances in the shared id map.
                known = getattr(app.redaction_service, "_id_cache", {})
                for name in real_names:
                    assert name not in known

        asyncio.run(_run_case())

    def test_narrow_terminal_keeps_command_column_readable(self, tmp_path):
        audit_file = tmp_path / "mcp_audit.jsonl"
        _seed_audit(audit_file)

        async def _run_case():
            app = _AuditHostApp(audit_file)
            async with app.run_test(size=(100, 30)) as pilot:
                await wait_until(lambda: isinstance(app.screen, AgentActivityScreen))
                screen = app.screen
                await _first_page(screen)
                await pilot.pause()
                table = screen.query_one("#aa_table", DataTable)
                command_col = list(table.columns.values())[-1]
                assert len(table.columns) == 4
                assert str(command_col.label) == "Command / tool"
                assert command_col.get_render_width(table) >= 14

        asyncio.run(_run_case())

    def test_non_finite_duration_does_not_break_the_inspector(self, tmp_path):
        audit_file = tmp_path / "mcp_audit.jsonl"
        now = datetime.now(timezone.utc).isoformat()
        audit_file.write_text(
            '{"timestamp": "%s", "tool": "list_instances", "args": {}, "allowed": true,'
            ' "origin": "mcp", "duration_ms": NaN}\n' % now,
            encoding="utf-8",
        )

        async def _run_case():
            app = _AuditHostApp(audit_file)
            async with app.run_test(size=(140, 40)) as pilot:
                await wait_until(lambda: isinstance(app.screen, AgentActivityScreen))
                await _first_page(app.screen)
                assert app.screen.query_one("#aa_table", DataTable).row_count == 1

        asyncio.run(_run_case())


def test_rows_drawn_before_the_width_pass_are_redrawn_at_full_width():
    """The table redraws lines cached before its columns were measured."""
    from textual.app import ComposeResult

    from servonaut.screens.agent_activity import _ActivityTable

    long_text = "a-long-command-that-is-wider-than-its-header"

    class _Host(App):
        # A fixed height: a table that grows with its rows is resized, and a
        # resize drops the stale lines, which would hide the problem.
        CSS = "_ActivityTable { height: 8; }"

        def compose(self) -> ComposeResult:
            yield _ActivityTable()

    def drawn(table) -> str:
        return "\n".join(table.render_line(y).text for y in range(table.size.height))

    async def _run_case():
        app = _Host()
        async with app.run_test(size=(120, 12)) as pilot:
            table = app.query_one(_ActivityTable)
            table.add_columns("Time", "Command / tool")
            table.add_row("now", "short")
            await pilot.pause()
            table.clear()
            table.add_row("now", long_text)
            # A frame drawn before the idle pass has measured the new row.
            assert long_text not in drawn(table), (
                "DataTable now sizes rows as they are added; "
                "_ActivityTable._update_dimensions is no longer needed"
            )
            await wait_until(lambda: long_text in drawn(table))

    asyncio.run(_run_case())
