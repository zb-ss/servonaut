"""Edit one apex value through the narrow terminal workspace."""
from __future__ import annotations

import pytest
from textual.widgets import Button, Input, Static

from e2e.harness import hetzner_dns as fixtures
from e2e.harness.controls import choose, table_text
from e2e.harness.hetzner_dns_fixtures import STAGING, seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_narrow_dns_edit_preserves_sibling_and_redacts_the_review(tui, seed, providers):
    seed_projects(seed, providers)
    async with tui(size=(80, 24)) as t:
        await t.nav("nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await t.press("z")
        await t.wait_for_screen("HetznerDNSScreen")
        await choose(t, "#hetzner_dns_project_select", STAGING)
        await t.wait_until(lambda: any(str(fixtures.STAGING_ZONE_ID) in row for row in table_text(t, "#hetzner_dns_zones")), desc="staging zone loaded")
        await t.click("#btn_hetzner_dns_inspect")
        await t.wait_until(lambda: len(table_text(t, "#hetzner_dns_rrsets")) == 2, desc="paginated records loaded")
        await t.click("#btn_hetzner_dns_record_actions")
        await t.wait_for_screen("DNSChoiceDialog")
        await choose(t, "#hetzner_dns_choice", "Edit one value")
        await t.click("#btn_hetzner_dns_continue")
        await t.wait_for_screen("DNSChoiceDialog")
        await choose(t, "#hetzner_dns_choice", fixtures.STAGING_TXT["value"])
        await t.click("#btn_hetzner_dns_continue")
        await t.wait_for_screen("DNSActionForm")
        typed = '"service=updated"'
        await t.fill("#hetzner_dns_form_value", typed)
        field = t.on_screen("#hetzner_dns_form_value", Input)
        await t.press("ctrl+e")
        await t.wait_until(lambda: field.password, desc="value masked during demo mode")
        assert field.value == typed
        await t.press("ctrl+e")
        await t.wait_until(lambda: not field.password, desc="normal display restored")
        await t.click("#btn_hetzner_dns_form_review")
        await t.wait_for_screen("DNSReviewDialog")
        description = t.on_screen("#hetzner_dns_review_content", Static)
        await t.wait_until(lambda: fixtures.STAGING_SIBLING_TXT["comment"] in description.render().plain, desc="sibling appears in complete diff")
        assert f"{STAGING}/dns/zone/{fixtures.STAGING_ZONE_ID}/" in description.render().plain
        await t.press("ctrl+e")
        await t.wait_until(lambda: typed not in description.render().plain, desc="record details redrawn for demo mode")
        assert fixtures.STAGING_SIBLING_TXT["comment"] not in description.render().plain
        await t.press("ctrl+e")
        await t.wait_until(lambda: typed in description.render().plain, desc="the original review redrawn")
        assert t.on_screen("#btn_hetzner_dns_confirm", Button).disabled
        assert providers.mutations("hetzner") == []
        await t.fill("#hetzner_dns_confirmation", "apply")
        await t.wait_until(lambda: not t.on_screen("#btn_hetzner_dns_confirm", Button).disabled, desc="typed confirmation enables action")
        await t.click("#btn_hetzner_dns_confirm")
        await t.wait_for_screen("HetznerDNSScreen")
        await t.wait_for_text("DNS change completed.", screen_only=True)
    (submitted,) = providers.mutations("hetzner")
    assert submitted["account"] == STAGING and submitted["api_path"].endswith("/actions/set_records")
    assert fixtures.STAGING_SIBLING_TXT in submitted["body"]["records"]
    assert {**fixtures.STAGING_TXT, "value": typed} in submitted["body"]["records"]
