"""Journey: one project of a Google Cloud account has the Compute Engine API off.

The servers of the other projects are listed, the notice names the project
that could not be read, and what was read is cached: a restarted app shows it
without asking Google again.
"""

from __future__ import annotations

from typing import Any

import pytest

from e2e.harness import fleet, gcp_fleet
from e2e.harness.fake_providers import gcp

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

# Everything but example-lab's web-1.
ROWS = sorted([fleet.APP_1.name, gcp_fleet.WEB_1, gcp_fleet.DB_1, gcp_fleet.BUILD_1])


def _seed(seed, moto, providers) -> None:
    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    gcp.seed_fleet(providers.gcp)
    providers.gcp.projects[gcp.LAB_PROJECT].api_disabled = True
    gcp_fleet.install_sign_ins(seed.home, providers)
    seed.config(aws=seed.aws_config(regions=[fleet.APP_1.region]), gcp=gcp_fleet.gcp_config())


def _names(t: Any) -> list[str]:
    return sorted(row[1] for row in t.table_rows("InstanceTable"))


async def test_the_other_projects_are_listed_and_the_notice_names_the_one_off(
    tui, seed, moto, providers
):
    _seed(seed, moto, providers)

    async with tui() as t:
        await t.wait_until(lambda: _names(t) == ROWS, desc="the servers of the readable projects")
        message = await t.wait_for_toast(
            r"^Google Cloud refresh incomplete\.", severity="warning"
        )
        assert (
            f"{gcp_fleet.PRIMARY}: {gcp.LAB_PROJECT}: The Compute Engine API is not enabled "
            f"in project {gcp.LAB_PROJECT}."
        ) in message, message
        await t.settle()
        assert _names(t) == ROWS

    asked = len(providers.requests("gcp", method="GET"))

    async with tui() as t:
        await t.wait_until(lambda: _names(t) == ROWS, desc="the cached servers")
        await t.settle()
        assert len(providers.requests("gcp", method="GET")) == asked
