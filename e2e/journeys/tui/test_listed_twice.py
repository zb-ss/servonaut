"""Journeys: a server added by hand that a connector lists too.

The connector was added from its folder, and one of its servers has the
address of a server the user added by hand before. The list says so; in the
review the user hides the hand-added entry, or keeps both. The choice holds
across a restart. A hidden entry comes back by itself when the connector no
longer lists its twin, and on request from the connector's settings.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from e2e.harness import fake_connector, fleet
from e2e.harness.fake_connector import forget_connectors  # noqa: F401 (fixture)
from e2e.harness.fake_providers import contract
from e2e.journeys.tui.test_connector_settings import PAGE
from e2e.journeys.tui.test_multi_account_settings import (
    _activate,
    _fleet,
    _open_settings_panel,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

OWN = "old-box"
ADDRESS = "1.1.1.1"
TITLE = f"{fake_connector.TITLE} (unreviewed)"
LINE = f"1 server you added by hand is also listed by {TITLE}."


@pytest.fixture
def listed_twice(seed, servonaut_cmd, moto, providers, journey, forget_connectors):  # noqa: F811
    """One hand-added server at the address of the connector's ``web-1``."""
    from servonaut.config.schema import CustomServer

    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    seed.config(
        aws=seed.aws_config(regions=[fleet.APP_1.region]),
        custom_servers=[CustomServer(name=OWN, host=ADDRESS, username="root")],
    )
    contract.seed_fleet(providers.contract, ssh_port=22)
    python = fake_connector.install(journey.directory, journey.child_env(journey.ctx.sandbox))
    main = providers.contract.get(contract.PRIMARY_ACCOUNT)
    fake_connector.add_account(
        servonaut_cmd, journey, journey.ctx.sandbox, python, providers.contract_url, main
    )
    return main


async def _open_review(t: Any) -> None:
    await t.wait_for_text(LINE)
    await t.press("i")
    await t.wait_for_screen("FleetNotesModal")
    await t.click("#note_open_0")
    await t.wait_for_screen("ListedTwiceScreen")
    await t.wait_until(
        lambda: t.focused_id() == "listed_twice_table"
        and t.on_screen("#listed_twice_table").row_count == 1,
        desc="the one pair",
    )


def _line(t: Any) -> str:
    from servonaut.widgets.fleet_notes import FleetNotes

    line = t.on_screen(FleetNotes)
    return str(line.render()) if line.display else ""


async def test_hide_then_restart_then_the_twin_goes_and_show_again(tui, listed_twice):
    main = listed_twice
    async with tui() as t:
        await _fleet(t, contains={OWN, "web-1"})
        await _open_review(t)
        await t.press("h")
        await t.wait_for_toast(f"Hidden: {OWN}")
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")
        await _fleet(t, contains={"web-1"}, lacks={OWN})
        await t.wait_until(lambda: not _line(t), desc="the line gone")

    async with tui() as t:
        await _fleet(t, contains={"web-1"}, lacks={OWN})
        assert not _line(t)

        # The connector no longer lists the twin: the entry is back by itself.
        twin = main.servers.pop(contract.MAIN_WEB_1_ID)
        await t.press("r")
        await _fleet(t, contains={OWN})

        main.servers[contract.MAIN_WEB_1_ID] = twin
        await t.press("r")
        await _fleet(t, contains={"web-1"}, lacks={OWN})

        await _open_settings_panel(t, PAGE)
        await t.wait_for_text("Hidden hand-added servers")
        await _activate(t, f"#panel_{PAGE} .hidden-show")
        await t.wait_for_toast(f"{OWN} is in the list again.")
        await _fleet(t, contains={OWN, "web-1"})
        await t.wait_for_text(LINE)


async def test_keep_both_then_restart(tui, listed_twice):
    async with tui() as t:
        await _fleet(t, contains={OWN, "web-1"})
        await _open_review(t)
        await t.press("k")
        await t.wait_for_toast("Both stay in your list.")
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")
        await _fleet(t, contains={OWN, "web-1"})
        await t.wait_until(lambda: not _line(t), desc="the line gone")

    async with tui() as t:
        await _fleet(t, contains={OWN, "web-1"})
        assert not _line(t)


async def test_a_connector_whose_files_changed_is_said_at_start(tui, listed_twice, journey):
    """As after an edit of its folder: the record no longer matches it."""
    stored = journey.ctx.sandbox.home / ".servonaut" / "connectors" / "installed.json"
    document = json.loads(stored.read_text(encoding="utf-8"))
    records = document["connectors"] if isinstance(document, dict) else document
    for record in records.values() if isinstance(records, dict) else records:
        record["manifest_sha256"] = "0" * 64
    stored.write_text(json.dumps(document), encoding="utf-8")

    async with tui() as t:
        await _fleet(t, contains={OWN})
        await t.wait_for_text(f"{fake_connector.TITLE} stopped: its files have changed.")
        # No key is trusted yet, so there is no Connectors page to lead to.
        assert "Open Connectors" not in _line(t)
