"""The team and AI pages show names with square brackets as they are."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest
from textual.content import Content
from textual.widgets import Button, DataTable

from servonaut.app import ServonautApp
from servonaut.screens.ai_picker_modal import AIProviderFirstRunModal
from servonaut.screens.team_management import TeamManagementScreen
from tests._async_bounds import wait_until
from tests._literal_probe import PAYLOADS, assert_literal, no_backstop  # noqa: F401
from tests.i18n._team_ai_samples import SHARED_SERVERS, Host as SampleHost


class Host(SampleHost):
    CSS_PATH = ServonautApp.CSS_PATH

    def notify(self, message: str, *, markup: bool = True, **options: Any) -> None:
        """Keep the text as the notice draws it."""
        super().notify(Content.from_markup(message).plain if markup else message, **options)

    def action_ran(self) -> None:  # an action an outside name could name
        raise AssertionError("an action named by an outside name must not run")


async def _open_team(app: Host, pilot: Any) -> TeamManagementScreen:
    page = TeamManagementScreen()
    await app.push_screen(page)
    await wait_until(lambda: page.query_one("#teams_table", DataTable).row_count > 0)
    page.query_one("#btn_view_team", Button).press()
    await wait_until(lambda: page.query_one("#configs_table", DataTable).row_count > 0)
    await pilot.pause()
    return page


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
@pytest.mark.parametrize("field", ["version", "description", "pushed_by_name"])
async def test_the_list_of_team_configs_shows_the_whole_text(no_backstop, field: str, kind: str) -> None:  # noqa: F811
    app = Host()
    config = {"id": "config-1", "version": 1, "description": "", "created_at": "", field: PAYLOADS[kind]}
    app.team_service.list_team_configs.return_value = [config]
    async with app.run_test(size=(160, 50)) as pilot:
        page = await _open_team(app, pilot)
        page.query_one("#configs_table", DataTable).scroll_visible(animate=False, immediate=True)
        await pilot.pause()
        assert_literal(app, PAYLOADS[kind])


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
async def test_the_notice_after_a_push_shows_the_whole_version(no_backstop, kind: str) -> None:  # noqa: F811
    app = Host()
    app.team_service.push_team_config = AsyncMock(return_value={"version": PAYLOADS[kind]})
    async with app.run_test(size=(160, 50)) as pilot:
        page = await _open_team(app, pilot)
        await page._do_push_config(page._current_team_slug, {}, None)
        assert f"Pushed config version {PAYLOADS[kind]}." in app.notices


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
async def test_the_first_choice_of_a_provider_shows_the_whole_name(no_backstop, kind: str) -> None:  # noqa: F811
    app = Host()
    async with app.run_test(size=(160, 50)) as pilot:
        dialog = AIProviderFirstRunModal(PAYLOADS[kind])
        await app.push_screen(dialog)
        await pilot.pause()
        # The name is shown in title case, as it always was.
        assert str(dialog.query_one("#btn_pick_existing", Button).label) == f"Keep {PAYLOADS[kind].lower().title()}"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", list(PAYLOADS))
async def test_the_removal_of_shared_servers_shows_the_whole_name(no_backstop, kind: str) -> None:  # noqa: F811
    app = Host()
    app.team_service.list_shared_servers.return_value = [{**SHARED_SERVERS[0], "name": PAYLOADS[kind]}]
    async with app.run_test(size=(160, 50)) as pilot:
        page = await _open_team(app, pilot)
        await wait_until(lambda: bool(page._shared_servers))
        page._action_remove_shared_servers()
        await wait_until(lambda: app.screen is not page)
        await pilot.pause()
        assert_literal(app, PAYLOADS[kind])
