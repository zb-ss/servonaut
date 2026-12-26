"""Journey: the Hetzner lists in an 80x24 terminal.

The user opens volumes, firewalls or load balancers and sees the project, the
rows and the details of the selected one at the same time.
"""

from __future__ import annotations

import pytest

from e2e.harness.controls import table_text
from e2e.harness.hetzner_volumes import seed_volume_projects
from e2e.harness.load_balancer_fleet import seed_load_balancers
from e2e.journeys.hetzner_firewalls import seed_projects

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

SEEDS = {
    "volumes": seed_volume_projects,
    "firewalls": seed_projects,
    "load_balancers": seed_load_balancers,
}


@pytest.mark.parametrize("kind", SEEDS)
async def test_the_list_shows_its_rows(tui, seed, providers, kind):
    SEEDS[kind](seed, providers)
    async with tui(size=(80, 24)) as t:
        await t.nav("nav_hetzner_manage")
        await t.wait_for_screen("HetznerManagerScreen")
        await t.click(f"#btn_hetzner_mgr_{kind}")
        table = await t.wait_until(
            lambda: next(iter(t.app.screen.query(f"#hetzner_{kind}_table")), None), desc="list page",
        )
        await t.wait_until(lambda: table.row_count > 0, desc="rows loaded")
        project = t.on_screen(f"#hetzner_{kind}_project")
        await t.wait_until(lambda: project.region.height == 1, desc="project on one line")
        await t.wait_until(
            lambda: table.scrollable_content_region.height - table.header_height >= 4,
            desc="room for rows",
        )
        shown = table_text(t, f"#hetzner_{kind}_table")
        for row in shown[:4]:
            await t.wait_for_text(row[1], screen_only=True)
        detail = t.on_screen(f"#hetzner_{kind}_detail_panel")
        assert detail.region.height >= 3
