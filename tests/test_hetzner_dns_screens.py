"""DNS inventory and reviews keep the selected generation and project."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from textual import events
from textual.widgets import Button, DataTable, Input, Select, Static

from servonaut.screens._hetzner_dns_dialogs import DNSChoiceDialog, DNSReviewDialog
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens.hetzner_dns import HetznerDNSScreen
from tests._async_bounds import wait_for_screen_ready, wait_until
from tests.test_hetzner_images_screen import _EXTRA, _PRIMARY, _Host
from tests.test_workspace_reflow import _painted

_PROJECT = "#hetzner_dns_project_select"
_ZONES = "#hetzner_dns_zones"


class _DNSHost(_Host):
    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(HetznerDNSScreen())


def _setup(service: SimpleNamespace, zone_id: int, name: str, *, protected: bool = False) -> dict:
    zone = {"id": zone_id, "name": name, "mode": "primary", "ttl": 600, "delete_protected": protected, "status": "ok"}
    service.dns_review_scope = AsyncMock(return_value=f"scope-{zone_id}")
    service.list_dns_zones = AsyncMock(return_value=[zone])
    service.get_dns_zone = AsyncMock(return_value=zone)
    service.list_dns_rrsets = AsyncMock(return_value=[])
    service.prepare_dns_action = AsyncMock()
    service.apply_dns_action = AsyncMock()
    return zone


@pytest.mark.asyncio
async def test_stale_dns_list_is_discarded_before_rendering_another_project() -> None:
    app = _DNSHost()
    first = _setup(app.primary, 123, "example.net")
    _setup(app.extra, 456, "example.org")
    entered, release = asyncio.Event(), asyncio.Event()

    async def delayed():
        entered.set()
        try:
            await release.wait()
        except asyncio.CancelledError:
            return [first]
        return [first]

    app.primary.list_dns_zones.side_effect = delayed
    async with app.run_test(size=(90, 25)):
        screen = await wait_for_screen_ready(app, HetznerDNSScreen, required=(_PROJECT, _ZONES))
        await asyncio.wait_for(entered.wait(), 10)
        screen.query_one(_PROJECT, Select).value = _EXTRA
        release.set()
        await wait_until(lambda: screen.query_one(_ZONES, DataTable).row_count == 1)
        assert str(screen.query_one(_ZONES, DataTable).get_row_at(0)[0]) == "456"


@pytest.mark.asyncio
async def test_switching_project_under_dns_confirmation_prevents_submission() -> None:
    app = _DNSHost()
    zone = _setup(app.primary, 123, "example.net")
    _setup(app.extra, 456, "example.net")
    app.primary.prepare_dns_action.return_value = {
        "operation": "delete_zone", "target": "dns/zone/123/example.net", "arguments": {"zone": 123},
        "zone": zone, "before": zone, "after": None, "changes": {"added": [], "removed": []}, "affected_rrsets": [],
        "repeat_warning": "The earlier DNS change may already have occurred.",
    }
    async with app.run_test(size=(90, 25)):
        screen = await wait_for_screen_ready(app, HetznerDNSScreen, required=(_PROJECT, _ZONES))
        await wait_until(lambda: not screen.query_one("#btn_hetzner_dns_inspect", Button).disabled)
        screen.query_one("#btn_hetzner_dns_inspect", Button).press()
        await wait_until(lambda: not screen.query_one("#btn_hetzner_dns_zone_actions", Button).disabled)
        screen.query_one("#btn_hetzner_dns_zone_actions", Button).press()
        chooser = await wait_for_screen_ready(app, DNSChoiceDialog, required=("#hetzner_dns_choice",))
        chooser.query_one("#hetzner_dns_choice", Select).value = "delete_zone"
        await wait_until(lambda: not chooser.query_one("#btn_hetzner_dns_continue", Button).disabled)
        chooser.query_one("#btn_hetzner_dns_continue", Button).press()
        review = await wait_for_screen_ready(app, DNSReviewDialog, required=("#hetzner_dns_confirmation",))
        content = review.query_one("#hetzner_dns_review_content", Static).render().plain
        assert "123" in content and "The earlier DNS change may already have occurred." in content
        screen.query_one(_PROJECT, Select).value = _EXTRA
        await wait_until(lambda: screen._account == _EXTRA)
        review.query_one("#hetzner_dns_confirmation", Input).value = "delete"
        await wait_until(lambda: not review.query_one("#btn_hetzner_dns_confirm", Button).disabled)
        review.query_one("#btn_hetzner_dns_confirm", Button).press()
        await wait_until(lambda: app.screen is screen and not screen._busy)
    app.primary.apply_dns_action.assert_not_awaited()
    app.extra.apply_dns_action.assert_not_awaited()


@pytest.mark.asyncio
async def test_short_desktop_dns_paints_zone_rows_at_exact_terminal_size() -> None:
    app = _DNSHost()
    primary = _setup(app.primary, 123, "example.net")
    other = {**primary, "id": 234, "name": "example.org", "mode": "secondary"}
    app.primary.list_dns_zones.return_value = [primary, other]
    async with app.run_test(size=(100, 27)):
        screen = await wait_for_screen_ready(app, HetznerDNSScreen, required=(_PROJECT, _ZONES))
        table = screen.query_one(_ZONES, DataTable)
        await wait_until(lambda: table.row_count == 2 and table.region.height >= 5)
        visible_rows = _painted(app, table)
        assert "123" in visible_rows and "example.net" in visible_rows
        assert "234" in visible_rows and "example.org" in visible_rows


@pytest.mark.asyncio
@pytest.mark.parametrize("switch_project", [False, True], ids=["confirm", "switch-project"])
async def test_pending_dns_acknowledgement_checks_project_and_keeps_provider_status(switch_project: bool) -> None:
    app = _DNSHost()
    _setup(app.primary, 123, "example.net")
    _setup(app.extra, 456, "example.org")
    marker = "a" * 32
    receipt = {"operation": "create_zone", "target": "example.net", "status": "unknown", "submission_id": marker}
    review = {
        "account": _PRIMARY, "operation": "create_zone", "target": "example.net", "marker": marker,
        "confirmation_target": f"{_PRIMARY}/dns/create_zone/example.net/{marker}/acknowledge",
        "overview": {"zone": "example.net", "expected": {"mode": "primary", "ttl": 600}},
    }
    app.primary.list_pending_dns_actions = AsyncMock(return_value=[receipt])
    app.primary.prepare_dns_acknowledgement = AsyncMock(return_value=review)
    app.primary.acknowledge_dns_receipt = AsyncMock(return_value={
        **receipt, "operator_disposition": {"fence_active": False},
    })
    async with app.run_test(size=(100, 30)):
        screen = await wait_for_screen_ready(app, HetznerDNSScreen, required=(_PROJECT, _ZONES))
        pending = screen.query_one("#btn_hetzner_dns_pending", Button)
        await wait_until(lambda: not pending.disabled)
        pending.press()
        chooser = await wait_for_screen_ready(app, DNSChoiceDialog, required=("#hetzner_dns_choice",))
        chooser.query_one("#hetzner_dns_choice", Select).value = 0
        button = chooser.query_one("#btn_hetzner_dns_acknowledge", Button)
        await wait_until(lambda: not button.disabled)
        button.press()
        modal = await wait_for_screen_ready(app, HetznerReceiptAcknowledgement, required=("#confirm_input",))
        assert '"ttl": 600' in modal.query_one("#modal_description", Static).render().plain
        confirm = modal.query_one("#btn_confirm", Button)
        assert confirm.disabled
        if switch_project:
            screen.query_one(_PROJECT, Select).value = _EXTRA
            await wait_until(lambda: screen._account == _EXTRA)
        modal.query_one("#confirm_input", Input).value = review["confirmation_target"]
        await wait_until(lambda: not confirm.disabled)
        confirm.press()
        await wait_until(lambda: app.screen is screen and not screen._busy)
        if not switch_project:
            status = screen.query_one("#hetzner_dns_status", Static)
            await wait_until(lambda: "Provider status remains unknown" in status.render().plain)

    app.primary.prepare_dns_acknowledgement.assert_awaited_once_with(marker, account=_PRIMARY)
    if switch_project:
        app.primary.acknowledge_dns_receipt.assert_not_awaited()
    else:
        app.primary.acknowledge_dns_receipt.assert_awaited_once_with(
            marker, account=_PRIMARY, review=review, confirmation=review["confirmation_target"], surface="tui",
        )
    app.primary.apply_dns_action.assert_not_awaited()
