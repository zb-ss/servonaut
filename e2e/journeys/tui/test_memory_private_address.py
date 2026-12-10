"""Journey: a team's server that matches one of the user's own by a private address.

The account lists a custom server ``db-1`` at ``10.0.0.5``. The team Ops lists
a server at the same private address that records another instance id, so the
match rests on the address alone. A teammate shared notes and a probed module
for it.

* The Memory screen of ``db-1`` shows the teammate's notes with a notice that
  the two are treated as one server, and "Same server?" asks which it is.
* "Different server" stops the team's memory there: its notes and module go,
  and one line says it is not used, with Undo.
* Undo brings the team's memory back and the notice with it.
"""

from __future__ import annotations

import json

import pytest

from servonaut.config.schema import CustomServer
from servonaut.widgets.instance_table import InstanceTable

from e2e.harness import fleet
from e2e.harness.memory_sync import open_memory_sync, plain, unlock, use_passphrase
from e2e.harness.session_seed import seed_session
from e2e.harness.team_shared_readers import SLUG, TEAM, TEAMMATE_ID
from e2e.harness.vault_custody import seed_incoming_share

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

ADDRESS = "10.0.0.5"
TEAM_SERVER = {
    "id": "srv-5", "name": "db", "hostname": ADDRESS, "port": 22,
    "instance_id": "i-teammate-db", "status": "active",
}
NOTES_MARKER = "private-address-notes-marker-4d19"


def _notes(t) -> str:
    return plain(t.on_screen("#memory-notes").render())


def _notices(t) -> str:
    from servonaut.widgets.same_server_notices import SameServerNotices
    from textual.widgets import Static

    return " | ".join(plain(s.render()) for s in t.on_screen(SameServerNotices).query(Static))


def _answers(seed) -> list[dict]:
    saved = json.loads((seed.data_dir / "config.json").read_text())
    return saved.get("memory", {}).get("team_server_answers", [])


async def test_a_private_address_match_is_asked_about_and_can_be_undone(tui, seed, fake_cloud, monkeypatch):
    fake_cloud.configure(plan="teams", mcp_connections=0)
    fake_cloud.account.configure(teams=[TEAM], shared_servers={SLUG: [dict(TEAM_SERVER)]})
    seed.config(custom_servers=[CustomServer(
        name="db-1", host=ADDRESS, username="deploy", ssh_key="", port=22, provider="colo",
    )])
    seed.cache(fleet.cache_rows(), fresh=True)
    seed_session(seed.home, fake_cloud)
    use_passphrase(monkeypatch)

    async with tui() as t:  # Memory Sync is set up here, then a teammate shares
        await open_memory_sync(t)
        await unlock(t)
    key = fake_cloud.memory.enrolled_key()
    fake_cloud.memory.add_team_member(SLUG, fake_cloud.entitlements()["user_id"], key["public_key"])
    seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=TEAMMATE_ID, instance_id=TEAM_SERVER["instance_id"],
        module="annotations", observed={}, payload={"content": f"Runbook {NOTES_MARKER}"},
    )

    async with tui() as t:
        await open_memory_sync(t)
        await unlock(t)
        await t.nav("nav_list")
        await t.wait_for_screen("InstanceListScreen")
        # The team's server list folds into the row: wait until it says so, so
        # the Memory screen opens with the team's row known.
        shown = "db-1 · shared"
        await t.wait_until(
            lambda: shown in [row[1] for row in t.table_rows(InstanceTable)],
            desc=f"{shown} in the fleet table",
        )
        table = await t.focus_instance_table()
        target = [row[1] for row in t.table_rows(InstanceTable)].index(shown)
        while table.cursor_row != target:
            await t.press("down" if table.cursor_row < target else "up")
        assert table.get_selected_instance()["id"] == "custom-db-1"
        await t.press("m")
        await t.wait_for_screen("MemoryScreen")
        # The notices are redrawn after the notes, so wait for both.
        await t.wait_until(
            lambda: NOTES_MARKER in _notes(t) and "shares a server at" in _notices(t),
            desc="the team's notes and the same-server notice",
        )
        assert f"shares a server at {ADDRESS}:22, the same private address or local name as db-1" in _notices(t)
        assert "matched by private address" in _notes(t)

        buttons = {plain(b.label): b for b in t.on_screen("#memory-same-server").query("Button")}
        await t.click(buttons["Same server?"])
        await t.wait_for_screen("SameServerModal")
        assert "Only memory follows this answer" in plain(t.on_screen("#same_server_note").render())
        await t.click("#btn_same_different")
        await t.wait_for_screen("MemoryScreen")
        await t.wait_until(
            lambda: NOTES_MARKER not in _notes(t) and "Not using" in _notices(t),
            desc="the team's notes gone and the answer shown",
        )
        assert "Not using Ops's memory for this server" in _notices(t)
        [saved] = _answers(seed)
        assert {k: saved.get(k) for k in (
            "server_id", "team_slug", "same_server", "shared_instance_id", "shared_host", "shared_port",
        )} == {
            "server_id": "custom-db-1", "team_slug": SLUG, "same_server": False,
            "shared_instance_id": TEAM_SERVER["instance_id"], "shared_host": ADDRESS, "shared_port": 22,
        }

        undo = next(b for b in t.on_screen("#memory-same-server").query("Button") if plain(b.label) == "Undo")
        await t.click(undo)
        await t.wait_until(
            lambda: NOTES_MARKER in _notes(t) and "shares a server at" in _notices(t),
            desc="the team's notes and the same-server notice back",
        )
        assert "shares a server at" in _notices(t)
        assert _answers(seed) == []
