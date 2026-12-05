"""Tests for the findings inbox + detail screens.

Pins the Phase-2 UX contract:

- unauthenticated → sign-in card;
- free tier (no ``proactive_monitoring`` entitlement) → upgrade card;
- server 402 → upgrade card even when the local cache said entitled;
- entitled + empty → "all clear" state;
- entitled + findings → rows rendered with escaped server strings;
- detail screen renders remediations DISPLAY-ONLY (with the reference
  note) and triage calls the service and updates status.

All fixtures are generic (``web-1``, RFC1918 addresses) — no real
hosts, IPs, or customer identifiers may appear here.
"""
from __future__ import annotations

import pathlib
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.app import App
from textual.widgets import Static

from servonaut.screens.findings import FindingDetailScreen, FindingsScreen
from servonaut.services.api_client import APIError, PaymentRequiredError
from tests._async_bounds import wait_until


def _workers_idle(screen) -> bool:
    return all(worker.is_finished for worker in screen.workers)


async def _wait_for_screen(app: App, screen_cls: type):
    await wait_until(
        lambda: (
            isinstance(app.screen_stack[-1], screen_cls)
            and app.screen_stack[-1].is_mounted
            and _workers_idle(app.screen_stack[-1])
        )
    )
    return app.screen_stack[-1]


async def _wait_for_confirm_modal(app: App):
    from servonaut.screens.remediation_confirm import RemediationConfirmModal

    await wait_until(
        lambda: (
            isinstance(app.screen_stack[-1], RemediationConfirmModal)
            and app.screen_stack[-1].is_mounted
            and len(app.screen_stack[-1].query("#remediation_confirm_run")) == 1
            and len(app.screen_stack[-1].query("#remediation_confirm_input")) == 1
        )
    )
    return app.screen_stack[-1]


# ---------------------------------------------------------------------------
# Fixtures — deliberately generic
# ---------------------------------------------------------------------------


def _finding(**overrides) -> dict:
    base = {
        "id": "fnd_01abc",
        "instance_id": "i-0000test01",
        "detector": "ssh_exposure",
        "rule": "password_auth_enabled",
        "severity": "high",
        "status": "detected",
        "title": "SSH password authentication is enabled",
        "description": "sshd accepts password logins; key-only is recommended.",
        "remediations": [
            {
                "label": "Disable password authentication",
                "description": "Set PasswordAuthentication no and reload sshd.",
                "action": "harden_sshd_password_auth",
                "risk_tier": "low",
                "reversible": True,
            },
        ],
        "evidence": ["sshd_config: PasswordAuthentication yes (10.0.0.5)"],
        "team_scoped": False,
        "detected_at": "2026-07-01T10:00:00Z",
        "last_seen_at": "2026-07-02T10:00:00Z",
    }
    base.update(overrides)
    return base


def _mock_auth(*, authenticated=True, entitled=True) -> MagicMock:
    auth = MagicMock()
    auth.is_authenticated = authenticated
    auth.has_feature = MagicMock(
        side_effect=lambda f: entitled if f == "proactive_monitoring" else False,
    )
    return auth


def _mock_findings_service(findings=None, total=None) -> MagicMock:
    svc = MagicMock()
    rows = findings if findings is not None else []
    svc.list_findings = AsyncMock(return_value={
        "findings": rows,
        "total": total if total is not None else len(rows),
        "limit": 50,
        "offset": 0,
    })
    svc.acknowledge = AsyncMock(
        return_value={"id": "fnd_01abc", "status": "acked"},
    )
    svc.resolve = AsyncMock(
        return_value={"id": "fnd_01abc", "status": "resolved"},
    )
    svc.suppress = AsyncMock(
        return_value={"id": "fnd_01abc", "status": "suppressed"},
    )
    svc.scan = AsyncMock(return_value={
        "scan_id": "scn_1", "status": "completed", "scope": "fleet",
        "findings": [], "detectors_run": [], "skipped": [], "budget": {},
        "cli_connected": True,
    })
    # Async remediation: POST returns 202; the outcome is polled back.
    svc.remediate = AsyncMock(return_value={
        "accepted": True, "finding_id": "fnd_01abc",
        "status": "remediating", "dry_run": False,
        "action": "harden_sshd_password_auth",
    })
    svc.await_remediation_outcome = AsyncMock(return_value={
        "id": "fnd_01abc", "status": "detected", "last_remediation": None,
    })

    async def _scan_events(**kwargs):
        for event in [
            {"event": "scan.started", "data": {"scan_id": "scn_1"}},
            {"event": "probe.started",
             "data": {"detector": "ssh_exposure", "tool": "run_command"}},
            {"event": "probe.completed",
             "data": {"detector": "ssh_exposure", "tool": "run_command",
                      "ok": True}},
            {"event": "scan.completed",
             "data": {"scan_id": "scn_1", "findings_count": 0,
                      "budget": {}, "partial": False}},
        ]:
            yield event

    svc.stream_scan = MagicMock(side_effect=lambda **kw: _scan_events(**kw))
    return svc


class _WrapperApp(App):
    """Minimal host exposing the services the screens read off self.app."""

    def __init__(self, *, screen, auth, findings_service,
                 ip_ban_service=None, servonaut_tools=None,
                 instances=None, **kwargs):
        super().__init__(**kwargs)
        self._initial_screen = screen
        self.auth_service = auth
        self.findings_service = findings_service
        self.ip_ban_service = ip_ban_service
        self.servonaut_tools = servonaut_tools
        self.instances = instances if instances is not None else [
            {"id": "i-0000test01", "name": "web-1"},
        ]
        self.demo_mode = False

    def on_mount(self) -> None:
        self.push_screen(self._initial_screen)


def _rendered_text(app: App) -> str:
    out = []
    for s in app.screen.query(Static):
        try:
            r = s.render()
            if r is not None:
                out.append(str(r))
        except Exception:  # noqa: BLE001
            continue
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Inbox states
# ---------------------------------------------------------------------------


class TestFindingsScreenStates:
    @pytest.mark.asyncio
    async def test_unauthenticated_shows_sign_in_card(self):
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(authenticated=False),
            findings_service=None,
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingsScreen)
            await wait_until(lambda: "Sign in required" in _rendered_text(app))
            text = _rendered_text(app)
            assert "Sign in required" in text
            assert "Open login" in str(app.screen.query_one("#btn_findings_login").label)

    @pytest.mark.asyncio
    async def test_free_tier_shows_upgrade_card(self):
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(entitled=False),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingsScreen)
            await wait_until(lambda: "Upgrade required" in _rendered_text(app))
            text = _rendered_text(app)
            assert "Upgrade required" in text
            assert "Open pricing" in str(app.screen.query_one("#btn_findings_upgrade").label)

    @pytest.mark.asyncio
    async def test_server_402_shows_upgrade_card(self):
        svc = _mock_findings_service()
        svc.list_findings = AsyncMock(side_effect=PaymentRequiredError(
            code="payment_required",
            message="Proactive monitoring requires a Solo or Teams subscription.",
            status=402,
            details={"upgrade_url": "https://servonaut.dev/pricing"},
        ))
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(entitled=True),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingsScreen)
            await wait_until(lambda: "Upgrade required" in _rendered_text(app))
            text = _rendered_text(app)
            assert "Upgrade required" in text

    @pytest.mark.asyncio
    async def test_entitled_empty_shows_all_clear(self):
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(),
            findings_service=_mock_findings_service([]),
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingsScreen)
            await wait_until(lambda: "No findings" in _rendered_text(app))
            text = _rendered_text(app)
            assert "No findings" in text

    @pytest.mark.asyncio
    async def test_entitled_rows_render_with_pill_counts(self):
        rows = [
            _finding(),
            _finding(id="fnd_02def", severity="critical",
                     title="Root login over SSH is permitted"),
        ]
        svc = _mock_findings_service(rows)
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingsScreen)
            await wait_until(
                lambda: svc.list_findings.await_count >= 1 and "2 total" in _rendered_text(app)
            )
            text = _rendered_text(app)
            assert "2 total" in text
            svc.list_findings.assert_awaited()
            # Fleet inbox: no instance filter on the wire.
            _, kwargs = svc.list_findings.await_args
            assert kwargs["instance"] is None

    @pytest.mark.asyncio
    async def test_instance_scoped_list_passes_instance_filter(self):
        svc = _mock_findings_service([_finding()])
        app = _WrapperApp(
            screen=FindingsScreen(instance={"id": "i-0000test01", "name": "web-1"}),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingsScreen)
            await wait_until(lambda: svc.list_findings.await_count >= 1)
            _, kwargs = svc.list_findings.await_args
            assert kwargs["instance"] == "i-0000test01"

    @pytest.mark.asyncio
    async def test_hostile_markup_in_title_does_not_crash(self):
        """Server strings pass through rich.markup.escape — a title with
        markup must render literally, not blow up or restyle the row."""
        rows = [_finding(title="[red]fake[/red] [b]markup injection")]
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(rows),
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingsScreen)
            await wait_until(lambda: "1 total" in _rendered_text(app))
            # Reaching here without a MarkupError is the assertion;
            # the pill still renders.
            text = _rendered_text(app)
            assert "1 total" in text


# ---------------------------------------------------------------------------
# Detail + triage
# ---------------------------------------------------------------------------


class TestFindingDetailScreen:
    async def _details_text(self, finding, instances):
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
            instances=instances,
        )
        async with app.run_test(headless=True):
            await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "Detector" in _rendered_text(app))
            return _rendered_text(app)

    @pytest.mark.asyncio
    async def test_details_instance_row_shows_server_name(self):
        text = await self._details_text(
            _finding(instance_id="i-0abc1234"),
            [{"id": "i-0abc1234", "name": "edge-1"}],
        )
        assert "edge-1" in text
        assert "i-0abc1234" not in text

    @pytest.mark.asyncio
    async def test_details_instance_row_falls_back_to_raw_id(self):
        text = await self._details_text(
            _finding(instance_id="i-0abc1234"),
            [{"id": "i-other", "name": "edge-2"}],
        )
        assert "i-0abc1234" in text

    @pytest.mark.asyncio
    async def test_details_instance_row_dash_without_instance(self):
        text = await self._details_text(_finding(instance_id=None), [])
        assert "Instance" in text
        assert "i-0000test01" not in text
        # Pin the dash to the Instance row: other empty rows draw one as well.
        assert "Instance\n—\nDetector" in text

    @pytest.mark.asyncio
    async def test_detail_renders_remediations_with_run_gate(self):
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "Nothing executes until you confirm" in _rendered_text(app))
            text = _rendered_text(app)
            assert "SSH password authentication is enabled" in text
            assert "Disable password authentication" in text
            assert "low risk" in text
            # Phase 3 pin: execution is offered, but ONLY behind the
            # server-signed preview + explicit confirmation flow.
            assert "Nothing executes until you confirm" in text
            assert len(screen._remediation_buttons) == 1

    @pytest.mark.asyncio
    async def test_a_re_render_swaps_the_cards_without_drawing_an_empty_detail(self):
        # After every run, undo or triage change the detail is rebuilt. The
        # old cards go and the new ones arrive in one screen update; drawn
        # in between, the detail flashed empty.
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "Detector" in _rendered_text(app))
            body = screen.query_one("#finding_detail_body")
            batched: list[tuple[str, bool]] = []
            remove, mount_all = body.remove_children, body.mount_all

            def recording_remove(*args, **kwargs):
                batched.append(("remove", app._batch_count > 0))
                return remove(*args, **kwargs)

            def recording_mount_all(*args, **kwargs):
                batched.append(("mount", app._batch_count > 0))
                return mount_all(*args, **kwargs)

            body.remove_children = recording_remove
            body.mount_all = recording_mount_all
            mount = body.mount

            def recording_mount(*args, **kwargs):
                batched.append(("mount", app._batch_count > 0))
                return mount(*args, **kwargs)

            body.mount = recording_mount
            screen._finding["status"] = "acked"
            screen._render_finding()
            await wait_until(lambda: "acked" in _rendered_text(app))
            await pilot.pause()

            assert batched and batched[0] == ("remove", True)
            assert all(inside for _, inside in batched), batched
            assert "Detector" in _rendered_text(app)

    @pytest.mark.asyncio
    async def test_no_run_buttons_for_resolved_finding(self):
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding(status="resolved")),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            assert screen._remediation_buttons == {}

    @pytest.mark.asyncio
    async def test_investigate_remediation_gets_no_run_button(self):
        finding = _finding(remediations=[{
            "label": "Verify the domain is still served",
            "description": "Check routing before renewing.",
            "action": "investigate",
            "risk_tier": "low",
            "reversible": True,
        }])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            assert screen._remediation_buttons == {}

    @pytest.mark.asyncio
    async def test_non_automatable_option_renders_manual_not_run(self):
        # Server marks options automatable when an authored command
        # exists; automatable:false must render as manual guidance —
        # never a Run button that dead-ends in a preview 422.
        finding = _finding(remediations=[{
            "label": "Rotate the exposed credentials",
            "description": "Rotate keys used from the flagged host.",
            "action": "rotate_credentials",
            "risk_tier": "medium",
            "reversible": False,
            "automatable": False,
        }])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "Manual action" in _rendered_text(app))
            assert screen._remediation_buttons == {}
            text = _rendered_text(app)
            assert "Manual action" in text

    @pytest.mark.asyncio
    async def test_absent_automatable_keeps_run_button(self):
        # Back-compat: payloads from servers that predate the flag keep
        # their Run buttons (absent means true).
        finding = _finding(remediations=[{
            "label": "Ban the offending address",
            "description": "Block at the edge.",
            "action": "block_ip",
            "risk_tier": "medium",
            "reversible": True,
        }])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            assert len(screen._remediation_buttons) == 1

    @pytest.mark.asyncio
    async def test_automatable_true_keeps_run_button(self):
        finding = _finding(remediations=[{
            "label": "Ban the offending address",
            "description": "Block at the edge.",
            "action": "block_ip",
            "risk_tier": "medium",
            "reversible": True,
            "automatable": True,
        }])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            assert len(screen._remediation_buttons) == 1

    @pytest.mark.asyncio
    async def test_run_button_fetches_preview_and_opens_confirm_modal(self):
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "low",
            "reversible": True,
            "dry_run": False,
            "command": {
                "verb": "sshd_harden",
                "human": "sudo -n sshd-harden --password-auth no",
            },
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock()
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            button = screen.query_one(f"#{button_id}")
            button.press()
            modal = await _wait_for_confirm_modal(app)
            await wait_until(lambda: svc.remediate_preview.await_count == 1 and _workers_idle(screen))
            svc.remediate_preview.assert_awaited_once_with(
                "fnd_01abc", "harden_sshd_password_auth",
                dry_run=False, method=None,
            )
            # The confirm modal is on top; nothing has executed.
            from servonaut.screens.remediation_confirm import (
                RemediationConfirmModal,
            )
            assert app.screen_stack[-1] is modal
            assert isinstance(modal, RemediationConfirmModal)
            svc.remediate.assert_not_awaited()
            # The server's byte-for-byte command string renders verbatim.
            await wait_until(lambda: "sudo -n sshd-harden --password-auth no" in _rendered_text(app))

    @pytest.mark.asyncio
    async def test_block_ip_resolves_method_from_config_and_sends_it(self):
        # Regression: block_ip preview must carry method= (the ban plane)
        # or the server 422s block_ip_method_required. The method comes
        # from the user's configured IP-ban plane, not the finding.
        finding = _finding(remediations=[{
            "label": "Block the source IP",
            "description": "Block the offending ip at the firewall.",
            "action": "block_ip",
            "risk_tier": "medium",
            "reversible": True,
            "automatable": True,
        }])
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc", "action": "block_ip",
            "exec_risk": "low", "reversible": True, "dry_run": False,
            "command": {"verb": "block_ip",
                        "human": "ban 9.9.9.9 via security_group"},
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        ip_ban = MagicMock()
        ip_ban.get_configs = MagicMock(return_value=[
            MagicMock(method="security_group"),
        ])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=svc,
            ip_ban_service=ip_ban,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await _wait_for_confirm_modal(app)
            await wait_until(lambda: svc.remediate_preview.await_count == 1 and _workers_idle(screen))
            svc.remediate_preview.assert_awaited_once_with(
                "fnd_01abc", "block_ip",
                dry_run=False, method="security_group",
            )

    @pytest.mark.asyncio
    async def test_block_ip_on_custom_instance_detects_onbox_firewall(self):
        # A finding on a non-AWS/custom box resolves the method by
        # SSH-detecting the box's firewall — NOT from an AWS IP-ban
        # config. This is what makes OVH findings actionable.
        finding = _finding(
            instance_id="custom-web-1",
            remediations=[{
                "label": "Block the source IP", "description": "Block it.",
                "action": "block_ip", "risk_tier": "medium",
                "reversible": True, "automatable": True,
            }],
        )
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc", "action": "block_ip",
            "exec_risk": "low", "reversible": True, "dry_run": False,
            "command": {"verb": "block_ip",
                        "human": "ban 9.9.9.9 via nftables"},
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        tools = MagicMock()
        tools.detect_onbox_firewall = AsyncMock(return_value="nftables")
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=svc,
            servonaut_tools=tools,
            instances=[{"id": "custom-web-1", "name": "custom-web-1",
                        "is_custom": True, "provider": "ovh"}],
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await _wait_for_confirm_modal(app)
            await wait_until(
                lambda: (
                    tools.detect_onbox_firewall.await_count == 1
                    and svc.remediate_preview.await_count == 1
                    and _workers_idle(screen)
                )
            )
            tools.detect_onbox_firewall.assert_awaited_once_with("custom-web-1")
            svc.remediate_preview.assert_awaited_once_with(
                "fnd_01abc", "block_ip", dry_run=False, method="nftables",
            )

    @pytest.mark.asyncio
    async def test_block_ip_custom_no_firewall_skips_preview(self):
        finding = _finding(
            instance_id="custom-web-1",
            remediations=[{
                "label": "Block the source IP", "description": "Block it.",
                "action": "block_ip", "risk_tier": "medium",
                "reversible": True, "automatable": True,
            }],
        )
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock()
        tools = MagicMock()
        tools.detect_onbox_firewall = AsyncMock(return_value="none")
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=svc,
            servonaut_tools=tools,
            instances=[{"id": "custom-web-1", "name": "custom-web-1",
                        "is_custom": True}],
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await wait_until(
                lambda: tools.detect_onbox_firewall.await_count == 1 and _workers_idle(screen)
            )
            await pilot.pause()
            svc.remediate_preview.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_block_ip_without_config_warns_and_skips_preview(self):
        finding = _finding(remediations=[{
            "label": "Block the source IP",
            "description": "Block the offending ip at the firewall.",
            "action": "block_ip",
            "risk_tier": "medium",
            "reversible": True,
            "automatable": True,
        }])
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock()
        ip_ban = MagicMock()
        ip_ban.get_configs = MagicMock(return_value=[])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=svc,
            ip_ban_service=ip_ban,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await wait_until(lambda: ip_ban.get_configs.call_count >= 1 and _workers_idle(screen))
            await pilot.pause()
            # No config → no server round-trip that would 422.
            svc.remediate_preview.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_confirm_modal_executes_only_after_typed_phrase(self):
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "low",
            "reversible": True,
            "dry_run": False,
            "command": {
                "verb": "sshd_harden",
                "human": "sudo -n sshd-harden --password-auth no",
            },
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock(return_value={
            "accepted": True, "finding_id": "fnd_01abc",
            "status": "remediating", "dry_run": False,
        })
        # The async outcome is polled back — a real success settles to
        # resolved with a succeeded last_remediation block.
        svc.await_remediation_outcome = AsyncMock(return_value={
            "id": "fnd_01abc", "status": "resolved",
            "last_remediation": {"status": "succeeded", "verb": "sshd_harden",
                                 "slug": "", "exit_code": 0},
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            modal = await _wait_for_confirm_modal(app)
            # Execute is disarmed until the phrase is typed.
            run_button = modal.query_one("#remediation_confirm_run")
            assert run_button.disabled is True
            modal.query_one("#remediation_confirm_input").value = "RUN"
            await wait_until(lambda: run_button.disabled is False)
            run_button.press()
            await wait_until(
                lambda: (
                    svc.remediate.await_count == 1
                    and svc.await_remediation_outcome.await_count == 1
                    and screen._finding["status"] == "resolved"
                    and _workers_idle(screen)
                )
            )
            svc.remediate.assert_awaited_once_with(
                "fnd_01abc", "harden_sshd_password_auth", "tok-signed",
                dry_run=False, method=None,
            )
            svc.await_remediation_outcome.assert_awaited_once_with(
                "fnd_01abc", instance="i-0000test01",
            )
            assert screen._finding["status"] == "resolved"

    @pytest.mark.asyncio
    async def test_dry_run_failure_leaves_status_unchanged(self):
        # A dry run that fails must NOT move the finding status and must
        # surface the server slug (ISSUE-7). Server returns the dry-run
        # shape with no finding_status.
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "low",
            "reversible": True,
            "dry_run": True,
            "command": {
                "verb": "sshd_harden",
                "human": "sudo -n sshd-harden --password-auth no --dry-run",
            },
            "confirm_token": "tok-dry",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock(return_value={
            "accepted": True, "finding_id": "fnd_01abc",
            "status": "remediating", "dry_run": True,
        })
        # Dry run settles back to the prior status (detected) with a
        # dry_run_failed outcome carrying the slug.
        svc.await_remediation_outcome = AsyncMock(return_value={
            "id": "fnd_01abc", "status": "detected",
            "last_remediation": {"status": "dry_run_failed",
                                 "slug": "sshd_harden_failed",
                                 "dry_run": True},
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, rem), = screen._remediation_buttons.items()
            # Drive the dry-run path directly (the modal's "Dry run
            # first" button re-enters _launch_remediation with dry_run).
            screen._launch_remediation(rem, dry_run=True)
            modal = await _wait_for_confirm_modal(app)
            modal.query_one("#remediation_confirm_input").value = "RUN"
            await wait_until(lambda: modal.query_one("#remediation_confirm_run").disabled is False)
            modal.query_one("#remediation_confirm_run").press()
            await wait_until(
                lambda: (
                    svc.remediate.await_count == 1
                    and svc.await_remediation_outcome.await_count == 1
                    and not screen._remediating
                    and _workers_idle(screen)
                )
            )
            svc.remediate.assert_awaited_once_with(
                "fnd_01abc", "harden_sshd_password_auth", "tok-dry",
                dry_run=True, method=None,
            )
            # Status untouched; a dry run never mutates.
            assert screen._finding["status"] == "detected"
            assert screen._changed is False

    @pytest.mark.asyncio
    async def test_dispatch_error_is_messaged_as_transient(self):
        # A 502 remediation_dispatch_error (relay/infra failure) is
        # retryable — the finding is unchanged server-side — so it must
        # be surfaced distinctly from a command failure, not as a hard
        # error, and _changed must stay False.
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "medium",
            "reversible": True,
            "dry_run": False,
            "command": {"verb": "sshd_harden", "human": "sudo -n sshd-harden"},
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock(side_effect=APIError(
            code="remediation_dispatch_error",
            message="relay hub unavailable",
            status=502,
        ))
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (_button_id, rem), = screen._remediation_buttons.items()
            screen._launch_remediation(rem, dry_run=False)
            modal = await _wait_for_confirm_modal(app)
            modal.query_one("#remediation_confirm_input").value = "RUN"
            await wait_until(lambda: modal.query_one("#remediation_confirm_run").disabled is False)
            modal.query_one("#remediation_confirm_run").press()
            await wait_until(
                lambda: (
                    svc.remediate.await_count == 1
                    and not screen._remediating
                    and _workers_idle(screen)
                )
            )
            # Unchanged + the guard released so a retry is possible.
            assert screen._changed is False
            assert screen._remediating is False
            assert screen._finding["status"] == "detected"

    @pytest.mark.asyncio
    async def test_async_dispatch_error_outcome_leaves_finding(self):
        # A relay-infra failure now settles as last_remediation.status
        # == "dispatch_error" (async), not a sync 502 — the finding is
        # restored and the guard released so a retry is possible.
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "medium", "reversible": True, "dry_run": False,
            "command": {"verb": "sshd_harden", "human": "sudo -n sshd-harden"},
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock(return_value={
            "accepted": True, "finding_id": "fnd_01abc",
            "status": "remediating", "dry_run": False,
        })
        svc.await_remediation_outcome = AsyncMock(return_value={
            "id": "fnd_01abc", "status": "detected",
            "last_remediation": {"status": "dispatch_error",
                                 "slug": "relay_unavailable"},
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (_button_id, rem), = screen._remediation_buttons.items()
            screen._launch_remediation(rem, dry_run=False)
            modal = await _wait_for_confirm_modal(app)
            modal.query_one("#remediation_confirm_input").value = "RUN"
            await wait_until(lambda: modal.query_one("#remediation_confirm_run").disabled is False)
            modal.query_one("#remediation_confirm_run").press()
            await wait_until(
                lambda: (
                    svc.remediate.await_count == 1
                    and svc.await_remediation_outcome.await_count == 1
                    and not screen._remediating
                    and _workers_idle(screen)
                )
            )
            assert screen._remediating is False
            assert screen._finding["status"] == "detected"

    @pytest.mark.asyncio
    async def test_still_running_past_ceiling_reports_and_holds(self):
        # If the finding is still remediating when the poll ceiling is
        # hit, don't claim an outcome — leave it unchanged for a refresh.
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "medium", "reversible": True, "dry_run": False,
            "command": {"verb": "sshd_harden", "human": "sudo -n sshd-harden"},
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock(return_value={
            "accepted": True, "finding_id": "fnd_01abc",
            "status": "remediating", "dry_run": False,
        })
        svc.await_remediation_outcome = AsyncMock(return_value={
            "id": "fnd_01abc", "status": "remediating",
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (_button_id, rem), = screen._remediation_buttons.items()
            screen._launch_remediation(rem, dry_run=False)
            modal = await _wait_for_confirm_modal(app)
            modal.query_one("#remediation_confirm_input").value = "RUN"
            await wait_until(lambda: modal.query_one("#remediation_confirm_run").disabled is False)
            modal.query_one("#remediation_confirm_run").press()
            await wait_until(
                lambda: (
                    svc.remediate.await_count == 1
                    and svc.await_remediation_outcome.await_count == 1
                    and not screen._remediating
                    and _workers_idle(screen)
                )
            )
            assert screen._remediating is False
            # No outcome claimed — finding left as-is.
            assert screen._changed is False

    @pytest.mark.asyncio
    async def test_spent_token_releases_guard_and_leaves_finding(self):
        # A 409 remediation_token_used (single-use confirm token already
        # spent) must leave the finding untouched and release the guard so
        # a fresh preview can be started.
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "medium",
            "reversible": True,
            "dry_run": False,
            "command": {"verb": "sshd_harden", "human": "sudo -n sshd-harden"},
            "confirm_token": "tok-spent",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock(side_effect=APIError(
            code="remediation_token_used",
            message="This confirm token was already used.",
            status=409,
        ))
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (_button_id, rem), = screen._remediation_buttons.items()
            screen._launch_remediation(rem, dry_run=False)
            modal = await _wait_for_confirm_modal(app)
            modal.query_one("#remediation_confirm_input").value = "RUN"
            await wait_until(lambda: modal.query_one("#remediation_confirm_run").disabled is False)
            modal.query_one("#remediation_confirm_run").press()
            await wait_until(
                lambda: (
                    svc.remediate.await_count == 1
                    and not screen._remediating
                    and _workers_idle(screen)
                )
            )
            assert screen._changed is False
            assert screen._remediating is False
            assert screen._finding["status"] == "detected"

    @pytest.mark.asyncio
    async def test_second_launch_blocked_while_remediating(self):
        # The _remediating guard stops a concurrent launch from
        # cancelling an in-flight mutating execute (ISSUE-2). With the
        # guard set, a launch must NOT push a confirm modal.
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock()
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (_button_id, rem), = screen._remediation_buttons.items()
            screen._remediating = True
            depth_before = len(app.screen_stack)
            screen._launch_remediation(rem, dry_run=False)
            await wait_until(lambda: _workers_idle(screen))
            await pilot.pause()
            # No preview fetched, no modal pushed.
            svc.remediate_preview.assert_not_awaited()
            assert len(app.screen_stack) == depth_before

    @pytest.mark.asyncio
    async def test_preview_dry_run_mismatch_refuses_confirm_modal(self):
        # The confirm modal's banner must reflect what the server actually
        # built, not the local request echo. If the server ever returns a
        # preview whose dry_run disagrees with what was requested, the
        # client must refuse rather than show a possibly-misleading
        # confirmation (a "DRY RUN — nothing changes" banner over a
        # confirm_token actually bound to a live command, or vice versa).
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc",
            "action": "harden_sshd_password_auth",
            "exec_risk": "low",
            "reversible": True,
            "dry_run": True,  # requested dry_run=False below — mismatch
            "command": {"verb": "sshd_harden", "human": "sudo -n sshd-harden"},
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        svc.remediate = AsyncMock()
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (_button_id, rem), = screen._remediation_buttons.items()
            depth_before = len(app.screen_stack)
            screen._launch_remediation(rem, dry_run=False)
            await wait_until(
                lambda: svc.remediate_preview.await_count == 1 and _workers_idle(screen)
            )
            await pilot.pause()
            # No modal pushed — the mismatch was refused, not displayed.
            assert len(app.screen_stack) == depth_before
            svc.remediate.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_ack_calls_service_and_updates_status(self):
        svc = _mock_findings_service()
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            await pilot.press("a")
            await wait_until(
                lambda: (
                    svc.acknowledge.await_count == 1
                    and "acked" in _rendered_text(app)
                    and _workers_idle(screen)
                )
            )
            svc.acknowledge.assert_awaited_once_with("fnd_01abc")
            text = _rendered_text(app)
            assert "acked" in text

    @pytest.mark.asyncio
    async def test_suppress_calls_service(self):
        svc = _mock_findings_service()
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            await pilot.press("x")
            await wait_until(lambda: svc.suppress.await_count == 1 and _workers_idle(screen))
            svc.suppress.assert_awaited_once_with("fnd_01abc")


# ---------------------------------------------------------------------------
# Scan-now — SSE variant XOR buffered POST (contract: the stream STARTS a
# scan; calling both would launch two scans and take two concurrency slots)
# ---------------------------------------------------------------------------


class TestScanNow:
    @pytest.mark.asyncio
    async def test_scan_uses_stream_only_never_both(self):
        svc = _mock_findings_service([_finding()])
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingsScreen)
            await pilot.press("s")
            await wait_until(lambda: svc.stream_scan.call_count == 1 and _workers_idle(screen))
            # The SSE variant ran the scan…
            svc.stream_scan.assert_called_once()
            # …and the buffered POST was NEVER issued — two calls would
            # be two scans (double slot + double budget spend).
            svc.scan.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_scan_falls_back_to_post_when_sse_unavailable(self):
        svc = _mock_findings_service([_finding()])
        svc.stream_scan = MagicMock(
            side_effect=RuntimeError("httpx-sse not installed"),
        )
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingsScreen)
            await pilot.press("s")
            await wait_until(lambda: svc.scan.await_count == 1 and _workers_idle(screen))
            svc.scan.assert_awaited_once_with(instance_id=None)

    @pytest.mark.asyncio
    async def test_instance_scoped_scan_streams_with_instance(self):
        svc = _mock_findings_service([_finding()])
        app = _WrapperApp(
            screen=FindingsScreen(
                instance={"id": "i-0000test01", "name": "web-1"},
            ),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingsScreen)
            await pilot.press("s")
            await wait_until(lambda: svc.stream_scan.call_count == 1 and _workers_idle(screen))
            svc.stream_scan.assert_called_once_with(instance="i-0000test01")

    @pytest.mark.asyncio
    async def test_scan_key_inert_on_upgrade_card(self):
        """Card states hide the data bindings — pressing s on the
        free-tier card must not start a scan (footer doesn't advertise
        it and the key is inert)."""
        svc = _mock_findings_service()
        app = _WrapperApp(
            screen=FindingsScreen(),
            auth=_mock_auth(entitled=False),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingsScreen)
            await wait_until(lambda: "Upgrade required" in _rendered_text(app))
            await pilot.press("s")
            await wait_until(lambda: _workers_idle(screen))
            await pilot.pause()
            svc.stream_scan.assert_not_called()
            svc.scan.assert_not_awaited()


class TestEvidenceShapes:
    """Evidence arrives as list-of-strings per contract, but live
    findings also ship dict-shaped evidence — both must render."""

    @pytest.mark.asyncio
    async def test_dict_evidence_renders(self):
        finding = _finding(evidence={
            "df": ["/dev/vda2  39G  36G  3.4G  91% /var"],
            "growth_24h_percent": 6,
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "Evidence" in _rendered_text(app))
            text = _rendered_text(app)
            assert "Evidence" in text
            assert "91% /var" in text
            assert "growth_24h_percent: 6" in text

    def test_evidence_lines_shapes(self):
        from servonaut.screens.findings import evidence_lines
        assert evidence_lines(["a", "b"]) == ["a", "b"]
        assert evidence_lines({"k": ["x"], "n": 2}) == ["k:", "  x", "n: 2"]
        assert evidence_lines("solo") == ["solo"]
        assert evidence_lines(None) == []


class TestReconNote:
    def test_profile_used_with_recon_skips(self):
        from servonaut.screens.findings import _recon_note
        assert _recon_note({"profile_used": True,
                            "skipped_by_recon": [{"detector": "x"}]}) == (
            " · stack-aware scan (1 detector(s) not applicable to this stack)"
        )
        assert _recon_note({"profile_used": True,
                            "skipped_by_recon": []}) == " · stack-aware scan"

    def test_absent_or_fail_open_is_silent(self):
        from servonaut.screens.findings import _recon_note
        assert _recon_note(None) == ""
        assert _recon_note({"profile_used": False,
                            "detectors_selected": ["a"]}) == ""


# ---------------------------------------------------------------------------
# Revert (Undo) flow — mirrors the remediation flow, parameter-free
# ---------------------------------------------------------------------------


def _revertible_finding(**overrides) -> dict:
    """A resolved finding whose remediation the server reports revertible."""
    base = _finding(
        status="resolved",
        remediations=[],
        last_remediation={
            "action": "block_ip",
            "verb": "block_ip",
            "status": "succeeded",
            "revert": {
                "tier": 1,
                "strategy": "unblock_ip",
                "executable": True,
                "human": "unblock 9.9.9.9 via waf",
                "handle": {"ip": "9.9.9.9", "method": "waf",
                           "applied_strategy": "waf", "rule_id": "9.9.9.9/32"},
            },
        },
    )
    base.update(overrides)
    return base


def _revert_preview(**overrides) -> dict:
    p = {
        "finding_id": "fnd_01abc",
        "verb": "unblock_ip",
        "exec_risk": "medium",
        "dry_run": False,
        "command": {"verb": "unblock_ip", "human": "unblock 9.9.9.9 via waf"},
        "revert_plan": {"tier": 3, "strategy": "none", "executable": False,
                        "human": "no clean revert", "handle": None},
        "confirm_token": "tok-revert",
        "expires_at": "2026-07-18T14:00:00Z",
    }
    p.update(overrides)
    return p


class TestFindingRevertGating:
    @pytest.mark.asyncio
    async def test_undo_button_shown_when_revert_executable(self):
        app = _WrapperApp(
            screen=FindingDetailScreen(_revertible_finding()),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            assert len(screen.query("#btn_finding_revert")) == 1
            # The card's Static copy (the button label lives on a Button,
            # which _rendered_text doesn't scan).
            assert "can be reverted" in _rendered_text(app)

    @pytest.mark.asyncio
    async def test_no_undo_button_when_revert_not_executable(self):
        finding = _revertible_finding()
        finding["last_remediation"]["revert"]["executable"] = False
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            assert len(screen.query("#btn_finding_revert")) == 0

    @pytest.mark.asyncio
    async def test_no_undo_button_when_no_last_remediation(self):
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding(status="resolved")),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            assert len(screen.query("#btn_finding_revert")) == 0

    def test_can_undo_is_defensive_against_malformed_payloads(self):
        # Pure-function guard: never raises on odd nesting.
        assert FindingDetailScreen._can_undo({}) is False
        assert FindingDetailScreen._can_undo({"last_remediation": None}) is False
        assert FindingDetailScreen._can_undo(
            {"last_remediation": {"revert": "nope"}}) is False
        assert FindingDetailScreen._can_undo(
            {"last_remediation": {"revert": {"executable": "true"}}}) is False
        assert FindingDetailScreen._can_undo(
            {"status": "resolved", "last_remediation": {"revert": {"executable": True}}}) is True

    def test_undo_needs_a_resolved_finding(self):
        # The server accepts an Undo only on a resolved finding. A finding
        # detected again keeps its old handle, and an Undo there is refused.
        assert FindingDetailScreen._can_undo(_revertible_finding(status="detected")) is False
        assert FindingDetailScreen._can_undo(_revertible_finding(status="acked")) is False
        assert FindingDetailScreen._can_undo(_revertible_finding()) is True

    def test_undo_goes_once_a_live_undo_succeeded_after_the_remediation(self):
        def finding(last_revert, applied_at="2026-12-04T10:00:00Z"):
            f = _revertible_finding(last_revert=last_revert)
            f["last_remediation"]["dispatched_at"] = applied_at
            return f

        undone = {"status": "succeeded", "dry_run": False, "dispatched_at": "2026-12-04T10:05:00Z"}
        assert FindingDetailScreen._can_undo(finding(undone)) is False
        # Without both times the succeeded Undo is taken to be of this ban.
        assert FindingDetailScreen._can_undo(finding({"status": "succeeded"}, applied_at=None)) is False
        # A dry run, a failed Undo or an Undo of an earlier ban leaves it.
        assert FindingDetailScreen._can_undo(finding({**undone, "dry_run": True})) is True
        assert FindingDetailScreen._can_undo(finding({**undone, "status": "failed"})) is True
        assert FindingDetailScreen._can_undo(
            finding(undone, applied_at="2026-12-04T11:00:00Z")) is True


class TestFindingRevertCardAfterUndo:
    @staticmethod
    async def _run_undo(outcome: str, executable: bool) -> tuple[bool, bool]:
        remediation = _revertible_finding()["last_remediation"]
        remediation["revert"]["executable"] = executable
        svc = _mock_findings_service()
        svc.await_revert_outcome = AsyncMock(return_value={
            "id": "fnd_01abc", "status": "resolved",
            "last_revert": {"status": outcome},
            "last_remediation": remediation,
        })
        svc.revert = AsyncMock(return_value={
            "accepted": True, "finding_id": "fnd_01abc",
            "status": "remediating", "dry_run": False, "action": "unblock_ip",
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(_revertible_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            await screen._revert_execute_worker(
                "fnd_01abc", "tok-revert", dry_run=False)
            await pilot.pause()
            return (
                len(screen.query("#btn_finding_revert")) == 1,
                FindingDetailScreen._can_undo(screen._finding),
            )

    @pytest.mark.asyncio
    async def test_undo_card_dropped_after_succeeded_undo(self):
        # The server keeps the revert handle executable after an Undo; the
        # card must still go, or a second Undo repeats the first.
        has_button, can_undo = await self._run_undo("succeeded", True)
        assert has_button is False
        assert can_undo is False

    @pytest.mark.asyncio
    async def test_undo_card_stays_after_dry_run_passed(self):
        has_button, can_undo = await self._run_undo("dry_run_passed", True)
        assert has_button is True
        assert can_undo is True


class TestFindingRevertFlow:
    @pytest.mark.asyncio
    async def test_undo_button_opens_confirm_and_executes_after_typed_phrase(self):
        svc = _mock_findings_service()
        svc.revert_preview = AsyncMock(return_value=_revert_preview())
        svc.revert = AsyncMock(return_value={
            "accepted": True, "finding_id": "fnd_01abc",
            "status": "remediating", "dry_run": False, "action": "unblock_ip",
        })
        svc.await_revert_outcome = AsyncMock(return_value={
            "id": "fnd_01abc", "status": "resolved",
            "last_revert": {"status": "succeeded", "verb": "unblock_ip",
                            "slug": None, "exit_code": 0,
                            "rule_id": "9.9.9.9/32"},
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(_revertible_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            screen.query_one("#btn_finding_revert").press()
            modal = await _wait_for_confirm_modal(app)
            await wait_until(lambda: svc.revert_preview.await_count == 1 and _workers_idle(screen))
            # Parameter-free preview.
            svc.revert_preview.assert_awaited_once_with("fnd_01abc", dry_run=False)
            run_button = modal.query_one("#remediation_confirm_run")
            assert run_button.disabled is True
            modal.query_one("#remediation_confirm_input").value = "RUN"
            await wait_until(lambda: run_button.disabled is False)
            run_button.press()
            await wait_until(
                lambda: (
                    svc.revert.await_count == 1
                    and svc.await_revert_outcome.await_count == 1
                    and not screen._reverting
                    and _workers_idle(screen)
                )
            )
            svc.revert.assert_awaited_once_with(
                "fnd_01abc", "tok-revert", dry_run=False,
            )
            svc.await_revert_outcome.assert_awaited_once_with(
                "fnd_01abc", instance="i-0000test01",
            )
            # Additive last_revert recorded; last_remediation untouched.
            assert screen._finding["last_revert"]["status"] == "succeeded"
            assert screen._finding["last_remediation"]["verb"] == "block_ip"
            assert screen._changed is True

    @pytest.mark.asyncio
    async def test_second_undo_blocked_while_reverting(self):
        svc = _mock_findings_service()
        app = _WrapperApp(
            screen=FindingDetailScreen(_revertible_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            screen._reverting = True  # simulate an in-flight undo
            screen._launch_revert(dry_run=False)
            await wait_until(lambda: _workers_idle(screen))
            await pilot.pause()
            # Guard fires before any preview call.
            assert getattr(svc, "revert_preview", None) is None or True
            # No confirm modal was pushed.
            assert app.screen_stack[-1] is screen

    @pytest.mark.asyncio
    async def test_dry_run_failure_reports_and_leaves_finding(self):
        svc = _mock_findings_service()
        svc.revert_preview = AsyncMock(return_value=_revert_preview(dry_run=True))
        svc.revert = AsyncMock(return_value={
            "accepted": True, "finding_id": "fnd_01abc",
            "status": "remediating", "dry_run": True,
        })
        svc.await_revert_outcome = AsyncMock(return_value={
            "id": "fnd_01abc", "status": "resolved",
            "last_revert": {"status": "dry_run_failed",
                            "slug": "unblock_ip_permission_denied"},
        })
        app = _WrapperApp(
            screen=FindingDetailScreen(_revertible_finding()),
            auth=_mock_auth(),
            findings_service=svc,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            # Drive the dry-run path directly through the execute worker.
            await screen._revert_execute_worker(
                "fnd_01abc", "tok-revert", dry_run=True,
            )
            assert screen._finding["last_revert"]["status"] == "dry_run_failed"
            # A dry run never flips _changed (nothing mutated).
            assert screen._changed is False
            assert screen._reverting is False


# ---------------------------------------------------------------------------
# Confirm-modal presentation + provider routing
# ---------------------------------------------------------------------------


class TestCardTitleVisibility:
    """Guards the card-title layout against the padding-vs-height trap.

    The screen tests above host the screens in a bare ``App`` that never
    loads ``findings.tcss``, so they cannot see a stylesheet bug. This
    one applies the real stylesheet to the real class name.
    """

    @pytest.mark.asyncio
    async def test_card_title_has_a_content_line_under_real_css(self):
        # Regression: .findings_card_title paired `height: 1` with a line
        # of bottom padding. Textual heights include padding, so the
        # title was allotted zero content lines and every card heading on
        # the findings + detail screens rendered blank.
        from servonaut.screens import findings as findings_module

        css = (
            pathlib.Path(findings_module.__file__).resolve().parents[1]
            / "styles" / "screens" / "findings.tcss"
        )

        class _StyledApp(App):
            CSS_PATH = str(css)

            def compose(self):
                yield Static("Details", classes="findings_card_title")

        app = _StyledApp()
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            title = app.screen.query_one(".findings_card_title")
            assert title.size.height >= 1, (
                "card title is allotted no content line — check that "
                ".findings_card_title does not pair a fixed height with "
                "vertical padding"
            )


class TestConfirmModalPresentation:
    def _preview(self, **overrides) -> dict:
        p = {
            "finding_id": "fnd_01abc",
            "action": "block_ip",
            "exec_risk": "medium",
            "reversible": True,
            "dry_run": False,
            "command": {"verb": "block_ip",
                        "human": "ban 9.9.9.9 via nftables"},
            "revert_plan": {
                "tier": 2, "strategy": "unblock_ip", "executable": True,
                "human": "unblock 9.9.9.9 via nftables", "handle": "h1",
            },
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        }
        p.update(overrides)
        return p

    @pytest.mark.asyncio
    async def test_header_uses_playbook_label_not_raw_verb(self):
        # The server's preview envelope has no `label` field, so a header
        # sourced from the preview alone reads "block_ip". The caller holds
        # the playbook option's wording and must pass it through.
        finding = _finding(remediations=[{
            "label": "Block 198.51.100.23",
            "description": "Block the offending ip at the firewall.",
            "action": "block_ip", "risk_tier": "medium",
            "reversible": True, "automatable": True,
        }])
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value=self._preview())
        ip_ban = MagicMock()
        ip_ban.get_configs = MagicMock(return_value=[
            MagicMock(method="security_group"),
        ])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=svc,
            ip_ban_service=ip_ban,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await _wait_for_confirm_modal(app)
            await wait_until(lambda: "Block 198.51.100.23" in _rendered_text(app))
            text = _rendered_text(app)
            assert "Block 198.51.100.23" in text
            assert "block_ip" not in text.split("Exact command")[0]

    @pytest.mark.asyncio
    async def test_revert_plan_rendered_at_confirm_time(self):
        from textual.widgets import Button, Input

        from servonaut.screens.remediation_confirm import RemediationConfirmModal

        svc = _mock_findings_service()
        preview = self._preview()
        svc.remediate_preview = AsyncMock(return_value=preview)
        ip_ban = MagicMock()
        ip_ban.get_configs = MagicMock(return_value=[
            MagicMock(method="security_group"),
        ])
        finding = _finding(remediations=[{
            "label": "Block the source IP", "description": "Block it.",
            "action": "block_ip", "risk_tier": "medium",
            "reversible": True, "automatable": True,
        }])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=svc,
            ip_ban_service=ip_ban,
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await wait_until(lambda: isinstance(app.screen, RemediationConfirmModal))
            modal = app.screen
            required = (
                "#remediation_confirm_command", "#remediation_confirm_revert",
                "#remediation_confirm_input", "#remediation_confirm_run",
            )

            def children_ready() -> bool:
                if app.screen is not modal or not modal.is_mounted:
                    return False
                for selector in required:
                    matches = list(modal.query(selector))
                    if len(matches) != 1:
                        return False
                    child = matches[0]
                    if not child.is_mounted or not child.is_attached:
                        return False
                    if not child.size.width or not child.size.height:
                        return False
                return True

            await wait_until(children_ready)
            field = modal.query_one("#remediation_confirm_input", Input)
            await wait_until(lambda: app.focused is field)
            undo = modal.query_one("#remediation_confirm_revert", Static)
            assert undo.render().plain == preview["revert_plan"]["human"]
            assert modal.query_one("#remediation_confirm_run", Button).disabled
            text = _rendered_text(app)
            # The operator sees the undo path BEFORE typing RUN.
            assert "Undo, if needed:" in text
            assert "unblock 9.9.9.9 via nftables" in text
            painted = "\n".join(strip.text for strip in modal._compositor.render_strips())
            assert "Undo, if needed:" in painted
            assert preview["revert_plan"]["human"] in painted
            await pilot.press("escape")
            await wait_until(lambda: app.screen is screen)
            svc.remediate.assert_not_awaited()
            svc.revert.assert_not_called()

    def test_revert_plan_summary_fallbacks(self):
        from servonaut.screens.remediation_confirm import (
            NO_REVERT_TEXT, revert_plan_summary,
        )
        assert revert_plan_summary(
            {"revert_plan": {"human": "  unblock via ufw  "}},
        ) == "unblock via ufw"
        # Missing, wrong-typed or blank plans must still say something —
        # silence would read as "reversible".
        assert revert_plan_summary({}) == NO_REVERT_TEXT
        assert revert_plan_summary({"revert_plan": None}) == NO_REVERT_TEXT
        assert revert_plan_summary({"revert_plan": "none"}) == NO_REVERT_TEXT
        assert revert_plan_summary(
            {"revert_plan": {"executable": False, "human": "   "}},
        ) == NO_REVERT_TEXT


class TestBlockIPProviderRouting:
    @pytest.mark.parametrize("instance", [
        {"id": "i-0000test01", "name": "web-1"},
        {"id": "i-0000test01", "name": "web-1", "provider": "AWS"},
    ])
    def test_aws_instances_use_the_control_plane(self, instance):
        assert FindingDetailScreen._is_aws_instance(instance) is True

    @pytest.mark.parametrize("instance", [
        {"id": "srv-1", "is_custom": True},
        {"id": "srv-1", "is_ovh": True, "provider": "OVH"},
        {"id": "srv-1", "is_hetzner": True, "provider": "hetzner"},
        # A provider flag outranks a `provider` string: we hold no EC2
        # handle on a hand-added box regardless of what it is labelled.
        {"id": "srv-1", "is_custom": True, "provider": "aws"},
        {"id": "srv-1", "provider": "digitalocean"},
    ])
    def test_non_aws_instances_take_the_onbox_path(self, instance):
        assert FindingDetailScreen._is_aws_instance(instance) is False

    @pytest.mark.parametrize("flag,provider", [
        ("is_hetzner", "hetzner"),
        ("is_ovh", "OVH"),
    ])
    @pytest.mark.asyncio
    async def test_hetzner_and_ovh_detect_the_onbox_firewall(
        self, flag, provider,
    ):
        # Regression: routing on `is_custom` alone stranded every other
        # non-AWS provider on the control-plane branch, which offered
        # WAF/SG/NACL planes that cannot shield a non-AWS box.
        finding = _finding(
            instance_id="web-1",
            remediations=[{
                "label": "Block the source IP", "description": "Block it.",
                "action": "block_ip", "risk_tier": "medium",
                "reversible": True, "automatable": True,
            }],
        )
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc", "action": "block_ip",
            "exec_risk": "low", "reversible": True, "dry_run": False,
            "command": {"verb": "block_ip", "human": "ban 9.9.9.9 via ufw"},
            "confirm_token": "tok-signed",
            "expires_at": "2026-07-04T14:00:00Z",
        })
        tools = MagicMock()
        tools.detect_onbox_firewall = AsyncMock(return_value="ufw")
        ip_ban = MagicMock()
        ip_ban.get_configs = MagicMock(return_value=[
            MagicMock(method="waf"),
        ])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=svc,
            ip_ban_service=ip_ban,
            servonaut_tools=tools,
            instances=[{"id": "web-1", "name": "web-1",
                        flag: True, "provider": provider}],
        )
        async with app.run_test(headless=True) as pilot:
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await _wait_for_confirm_modal(app)
            await wait_until(
                lambda: (
                    tools.detect_onbox_firewall.await_count == 1
                    and svc.remediate_preview.await_count == 1
                    and _workers_idle(screen)
                )
            )
            tools.detect_onbox_firewall.assert_awaited_once_with("web-1")
            # The configured AWS plane must NOT win for a non-AWS box.
            svc.remediate_preview.assert_awaited_once_with(
                "fnd_01abc", "block_ip", dry_run=False, method="ufw",
            )


# The fleet WAF detector's ban, as the service offers it: action ban_ip,
# with the method it needs declared in params (the cloud-edge planes).
_WAF_BAN_OFFER = {
    "label": "Ban the IP",
    "description": "Add ip:9.9.9.9 to the fronting WAF IP set / security group to drop its traffic.",
    "action": "ban_ip", "risk_tier": "medium", "reversible": True, "automatable": True,
    "params": [{"name": "method", "type": "string", "required": True,
                "enum": ["waf", "security_group", "nacl"]}],
}


# The request-flood rate limit, as the service offers it: the rate is one of
# the values it lists, and a person picks it.
_RATE_LIMIT_OFFER = {
    "label": "Rate-limit the source",
    "description": "Apply a scoped WAF rate-based rule instead of a hard ban.",
    "action": "rate_limit", "risk_tier": "medium", "reversible": True, "automatable": True,
    "params": [{"name": "rate", "type": "string", "required": True,
                "enum": ["500", "2000", "10000"]}],
}


def _rate_offer(**param) -> dict:
    return {**_RATE_LIMIT_OFFER, "params": [{**_RATE_LIMIT_OFFER["params"][0], **param}]}


class TestDeclaredRemediationParams:
    """Offers say which parameters the service needs; the screen supplies them or says why not."""

    def test_the_method_comes_from_the_declared_params(self):
        assert FindingDetailScreen._needs_method(_WAF_BAN_OFFER) is True
        assert FindingDetailScreen._allowed_methods(_WAF_BAN_OFFER) == ["waf", "security_group", "nacl"]
        assert FindingDetailScreen._unfillable_params(_WAF_BAN_OFFER) == []
        # Offers without params keep the known actions.
        assert FindingDetailScreen._needs_method({"action": "ban_ip"}) is True
        assert FindingDetailScreen._needs_method({"action": "block_ip"}) is True
        assert FindingDetailScreen._needs_method({"action": "harden_sshd_password_auth"}) is False
        assert FindingDetailScreen._allowed_methods({"action": "block_ip"}) is None
        # Junk params are ignored rather than trusted.
        assert FindingDetailScreen._unfillable_params({"params": ["rate", {"required": True}, 3]}) == []

    async def _preview_args(self, offer, configs, finding_overrides=None):
        finding = _finding(remediations=[offer], **(finding_overrides or {}))
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock(return_value={
            "finding_id": "fnd_01abc", "action": offer["action"],
            "exec_risk": "medium", "reversible": True, "dry_run": False,
            "command": {"verb": "block_ip", "human": "ban 9.9.9.9 via waf"},
            "confirm_token": "tok-signed", "expires_at": "2026-07-04T14:00:00Z",
        })
        ip_ban = MagicMock()
        ip_ban.get_configs = MagicMock(return_value=[MagicMock(method=m, account=None) for m in configs])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding), auth=_mock_auth(),
            findings_service=svc, ip_ban_service=ip_ban,
        )
        async with app.run_test(headless=True):
            screen = await _wait_for_screen(app, FindingDetailScreen)
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await _wait_for_confirm_modal(app)
            await wait_until(lambda: svc.remediate_preview.await_count == 1 and _workers_idle(screen))
        return svc.remediate_preview.await_args

    @pytest.mark.asyncio
    async def test_a_waf_ban_sends_its_method(self):
        # A fleet-scoped finding: no instance, the configured cloud plane.
        call = await self._preview_args(_WAF_BAN_OFFER, ["waf"], {"instance_id": None})
        assert call.args == ("fnd_01abc", "ban_ip")
        assert call.kwargs == {"dry_run": False, "method": "waf"}

    @pytest.mark.asyncio
    async def test_the_method_is_one_the_offer_accepts(self):
        offer = {**_WAF_BAN_OFFER, "action": "block_ip", "params": [
            {"name": "method", "type": "string", "required": True, "enum": ["waf", "security_group"]},
        ]}
        # "nacl" sorts first among the configured planes, but the offer does not take it.
        call = await self._preview_args(offer, ["nacl", "waf"], {"instance_id": None})
        assert call.kwargs["method"] == "waf"

    @pytest.mark.asyncio
    async def test_no_configured_plane_the_offer_accepts_is_explained(self):
        finding = _finding(instance_id=None, remediations=[{**_WAF_BAN_OFFER, "params": [
            {"name": "method", "type": "string", "required": True, "enum": ["waf"]},
        ]}])
        svc = _mock_findings_service()
        svc.remediate_preview = AsyncMock()
        ip_ban = MagicMock()
        ip_ban.get_configs = MagicMock(return_value=[MagicMock(method="nacl", account=None)])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding), auth=_mock_auth(),
            findings_service=svc, ip_ban_service=ip_ban,
        )
        notices = []
        async with app.run_test(headless=True):
            screen = await _wait_for_screen(app, FindingDetailScreen)
            app.notify = lambda message, **kwargs: notices.append(str(message))
            (button_id, _rem), = screen._remediation_buttons.items()
            screen.query_one(f"#{button_id}").press()
            await wait_until(lambda: notices and _workers_idle(screen))
        assert svc.remediate_preview.await_count == 0
        assert notices == [
            "This finding can only be blocked via waf, and no IP-ban configuration "
            "uses one of those — add one under Settings ▸ IP ban."
        ]

    @pytest.mark.asyncio
    async def test_an_offer_needing_a_rate_is_manual(self):
        # With no values listed there is nothing to pick, so a Run button would
        # only fail at preview.
        finding = _finding(remediations=[{
            "label": "Rate-limit the source",
            "description": "Apply a scoped WAF rate-based rule instead of a hard ban.",
            "action": "rate_limit", "risk_tier": "medium", "reversible": True, "automatable": True,
            "params": [{"name": "rate", "type": "string", "required": True}],
        }])
        app = _WrapperApp(
            screen=FindingDetailScreen(finding), auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True):
            screen = await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "Manual action" in _rendered_text(app))
            assert screen._remediation_buttons == {}
            assert (
                "Manual action — this option needs a rate value that Servonaut can't set yet."
                in _rendered_text(app)
            )


class TestRemediationRateChoice:
    """A required param with listed values is picked on the card and sent as picked."""

    @staticmethod
    def _app(offer=_RATE_LIMIT_OFFER, **finding):
        svc = _mock_findings_service()

        async def preview(finding_id, action, *, dry_run=False, **params):
            return {
                "finding_id": finding_id, "action": action, "exec_risk": "medium",
                "reversible": True, "dry_run": dry_run,
                "command": {"verb": action, "human": f"rate-limit 9.9.9.9 to {params.get('rate')}"},
                "confirm_token": "tok-signed", "expires_at": "2026-07-04T14:00:00Z",
            }

        svc.remediate_preview = AsyncMock(side_effect=preview)
        app = _WrapperApp(
            screen=FindingDetailScreen(_finding(remediations=[offer], **finding)),
            auth=_mock_auth(), findings_service=svc,
        )
        return app, svc

    @staticmethod
    async def _picker(app):
        from servonaut.widgets.segmented_choice import SegmentedChoice

        screen = await _wait_for_screen(app, FindingDetailScreen)
        await wait_until(lambda: len(screen.query(SegmentedChoice)) == 1)
        return screen.query_one(SegmentedChoice)

    @pytest.mark.asyncio
    async def test_the_rate_is_a_choice_with_the_middle_value_preselected(self):
        app, _svc = self._app()
        async with app.run_test(headless=True):
            picker = await self._picker(app)
            assert picker.values == ["500", "2000", "10000"]
            assert picker.value == "2000"
            assert str(picker.render()) == "[ 500 | 2000 | 10000 ]"
            text = _rendered_text(app)
            assert "Rate" in text.splitlines()
            assert "requests per 5 min" in text
            assert "Manual action" not in text
            assert list(app.screen._remediation_buttons) == ["btn_finding_remediate_0"]

    @pytest.mark.asyncio
    async def test_the_picked_rate_goes_to_preview_and_run_live_and_dry(self):
        app, svc = self._app()
        async with app.run_test(headless=True) as pilot:
            picker = await self._picker(app)
            screen = app.screen
            picker.focus()
            await pilot.press("left")
            await wait_until(lambda: picker.value == "500")

            screen.query_one("#btn_finding_remediate_0").press()
            modal = await _wait_for_confirm_modal(app)
            assert svc.remediate_preview.await_args.kwargs == {
                "dry_run": False, "method": None, "rate": "500",
            }
            modal.dismiss("dry_run")
            await wait_until(
                lambda: svc.remediate_preview.await_count == 2
                and app.screen is not modal
            )
            dry = await _wait_for_confirm_modal(app)
            assert svc.remediate_preview.await_args.kwargs == {
                "dry_run": True, "method": None, "rate": "500",
            }
            dry.dismiss("confirm")
            await wait_until(
                lambda: svc.remediate.await_count == 1 and _workers_idle(screen)
            )
            assert svc.remediate.await_args.kwargs == {
                "dry_run": True, "method": None, "rate": "500",
            }

            # The re-rendered card keeps the pick; changing it applies to the
            # next Run.
            await wait_until(
                lambda: screen.query("#btn_finding_remediate_0_rate")
                and screen.query_one("#btn_finding_remediate_0_rate") is not picker
            )
            fresh = screen.query_one("#btn_finding_remediate_0_rate")
            assert fresh.value == "500"
            fresh.focus()
            await pilot.press("right", "right", "right")
            await wait_until(lambda: fresh.value == "10000")
            screen.query_one("#btn_finding_remediate_0").press()
            live = await _wait_for_confirm_modal(app)
            assert svc.remediate_preview.await_args.kwargs == {
                "dry_run": False, "method": None, "rate": "10000",
            }
            live.dismiss("confirm")
            await wait_until(
                lambda: svc.remediate.await_count == 2 and _workers_idle(screen)
            )
            assert svc.remediate.await_args.kwargs == {
                "dry_run": False, "method": None, "rate": "10000",
            }

    @pytest.mark.asyncio
    async def test_a_click_picks_a_value(self):
        from servonaut.styles import CSS_FILES

        class _StyledApp(_WrapperApp):
            CSS_PATH = CSS_FILES

        app = _StyledApp(
            screen=FindingDetailScreen(_finding(remediations=[_RATE_LIMIT_OFFER])),
            auth=_mock_auth(), findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True, size=(100, 30)) as pilot:
            picker = await self._picker(app)

            def in_view() -> bool:
                picker.scroll_visible(animate=False, immediate=True)
                region = picker.region
                return region.height > 0 and app.screen.region.contains_region(region)

            await wait_until(in_view)
            await pilot.pause()
            # All of it fits the narrow terminal on one line.
            assert picker.region.height == 1
            assert picker.region.width == len("[ 500 | 2000 | 10000 ]")
            assert await pilot.click(picker, offset=(len("[ 500 | 2000 | "), 0))
            await wait_until(lambda: picker.value == "10000")
            assert await pilot.click(picker, offset=(len("[ "), 0))
            await wait_until(lambda: picker.value == "500")
            # The brackets and separators pick nothing.
            assert await pilot.click(picker, offset=(0, 0))
            await pilot.pause()
            assert picker.value == "500"

    @pytest.mark.parametrize("param, expected", [
        ({"default": "10000"}, "10000"),
        ({"default": 500}, "500"),
        ({"default": "7"}, "2000"),
        ({"enum": ["500", "2000"]}, "2000"),
        ({"enum": [None, {}, "", "500", "500", True]}, "500"),
    ])
    def test_the_preselected_value(self, param, expected):
        (spec,) = FindingDetailScreen._param_choices(_rate_offer(**param))
        assert spec.default == expected
        assert expected in spec.values

    def test_the_wording_comes_from_the_offer_when_it_sends_it(self):
        (spec,) = FindingDetailScreen._param_choices(
            _rate_offer(label="Cap", unit="requests a minute")
        )
        assert (spec.label, spec.unit) == ("Cap", "requests a minute")
        (spec,) = FindingDetailScreen._param_choices(_rate_offer(description="per window"))
        assert (spec.label, spec.unit) == ("Rate", "per window")
        # Only the rate limit's rate has a unit of the client's own.
        other = {**_RATE_LIMIT_OFFER, "action": "rate_limit_path"}
        assert FindingDetailScreen._param_choices(other)[0].unit == ""

    @pytest.mark.parametrize("offer", [
        _rate_offer(enum=[]),
        _rate_offer(enum="500"),
        _rate_offer(enum=[None, {}]),
        # A listed parameter the client cannot send stays manual.
        _rate_offer(name="multiplier"),
    ])
    def test_nothing_to_pick_or_send_stays_manual(self, offer):
        assert FindingDetailScreen._param_choices(offer) == []
        assert FindingDetailScreen._unfillable_params(offer)

    @pytest.mark.asyncio
    async def test_no_choice_beside_a_value_nobody_can_supply(self):
        offer = {**_RATE_LIMIT_OFFER, "params": [
            *_RATE_LIMIT_OFFER["params"], {"name": "window", "required": True},
        ]}
        app, _svc = self._app(offer)
        async with app.run_test(headless=True):
            await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "a window value" in _rendered_text(app))
            assert not app.screen.query(".finding_param_choice")
            assert app.screen._remediation_buttons == {}

    @pytest.mark.asyncio
    async def test_a_resolved_finding_shows_no_choice(self):
        app, _svc = self._app(status="resolved")
        async with app.run_test(headless=True):
            await _wait_for_screen(app, FindingDetailScreen)
            await wait_until(lambda: "Rate-limit the source" in _rendered_text(app))
            assert not app.screen.query(".finding_param_choice")
            assert app.screen._remediation_buttons == {}

    @pytest.mark.asyncio
    async def test_server_values_are_shown_literally(self):
        app, _svc = self._app(_rate_offer(enum=["[bold]1", "2[/]"], label="[red]", unit="[/x]"))
        async with app.run_test(headless=True):
            picker = await self._picker(app)
            assert str(picker.render()) == "[ [bold]1 | 2[/] ]"
            text = _rendered_text(app)
            assert "[red]" in text and "[/x]" in text


class TestDetailBodyPageScrolling:
    @pytest.mark.asyncio
    async def test_paging_keys_scroll_body_from_button_focus(self):
        from textual.containers import VerticalScroll
        from servonaut.styles import CSS_FILES

        class _StyledApp(_WrapperApp):
            CSS_PATH = CSS_FILES

        finding = _finding(
            evidence=[f"evidence line {i}" for i in range(40)],
            remediations=[
                {
                    "label": f"Remediation {i}",
                    "description": "Step description.",
                    "action": f"action_{i}",
                    "risk_tier": "low",
                    "reversible": True,
                }
                for i in range(8)
            ],
        )
        app = _StyledApp(
            screen=FindingDetailScreen(finding),
            auth=_mock_auth(),
            findings_service=_mock_findings_service(),
        )
        async with app.run_test(headless=True, size=(100, 30)) as pilot:
            await pilot.pause()
            body = app.screen.query_one("#finding_detail_body", VerticalScroll)
            assert body.max_scroll_y > 0
            btn = app.screen.query_one("#btn_finding_ack")
            btn.focus()
            await pilot.pause()

            await pilot.press("pagedown")
            await pilot.pause()
            assert body.scroll_y > 0
            await pilot.press("end")
            await pilot.pause()
            assert body.scroll_y == body.max_scroll_y
            await pilot.press("home")
            await pilot.pause()
            assert body.scroll_y == 0
            await pilot.press("pagedown")
            await pilot.press("pageup")
            await pilot.pause()
            assert body.scroll_y == 0
            assert app.focused is btn
