"""Open project inventories from the aggregate Hetzner Manager."""

from __future__ import annotations

from dataclasses import dataclass, replace

import pytest
from textual.widgets import DataTable, Select

from e2e.harness import fleet, hetzner_dns, hetzner_images, hetzner_storage_boxes
from e2e.harness.controls import table_text
from e2e.harness.desktop import click_widget, nav, open_session
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

_MANAGER = "HetznerManagerScreen"
_SERVER_TABLE = "#hetzner_mgr_table"
_STAGING = fleet.HETZNER_SECOND_ACCOUNT


@dataclass(frozen=True)
class Workspace:
    key: str
    button: str
    screen: str
    prefix: str
    inventory: str
    provider: str
    path: str
    colliding_label: str
    primary: frozenset[int]
    staging: int


_WORKSPACES = (
    Workspace("i", "images", "HetznerImagesScreen", "hetzner_images", "table", "hetzner", "/images",
              hetzner_images.PRIMARY_SNAPSHOT.description, frozenset({
                  hetzner_images.PRIMARY_SNAPSHOT_ID, hetzner_images.PRIMARY_BACKUP_ID,
                  hetzner_images.UNKNOWN_SOURCE_SNAPSHOT_ID,
              }), hetzner_images.SECOND_SNAPSHOT_ID),
    Workspace("z", "dns", "HetznerDNSScreen", "hetzner_dns", "zones", "hetzner", "/zones",
              hetzner_dns.ZONE_NAME, frozenset({hetzner_dns.PRIMARY_ZONE_ID, hetzner_dns.SECONDARY_ZONE_ID}),
              hetzner_dns.STAGING_ZONE_ID),
    Workspace("x", "boxes", "HetznerStorageBoxesScreen", "storage_boxes", "table", "hetzner-storage", "/storage_boxes",
              hetzner_storage_boxes.NAME, frozenset({hetzner_storage_boxes.PRIMARY_BOX, hetzner_storage_boxes.PROTECTED_BOX}),
              hetzner_storage_boxes.STAGING_BOX),
)


def _seed(seed, providers, *, servers: bool = True) -> None:
    if servers:
        fleet.seed_provider_fleet(providers, ovh=False)
        fleet.seed_second_accounts(providers, ovh=False)
    else:
        providers.add_hetzner_project(_STAGING)
    hetzner_images.seed_images(providers)
    hetzner_dns.seed_dns(providers.hetzner, providers.hetzner_projects.get(_STAGING))
    hetzner_storage_boxes.seed_box_fleet(providers)
    seed.config(hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(_STAGING)]))
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)


async def _highlight_staging_server(terminal, press, up: str, down: str) -> None:
    target = str(fleet.HZ_SECOND_WEB_1.server_id)
    await terminal.wait_until(
        lambda: any(target in row for row in terminal.table_rows(_SERVER_TABLE)),
        desc="staging server in the aggregate inventory",
    )
    table = terminal.on_screen(_SERVER_TABLE, DataTable)
    await terminal.wait_until(lambda: table.has_focus, desc="manager server table focused")
    row = next(index for index, cells in enumerate(terminal.table_rows(_SERVER_TABLE)) if target in cells)
    while table.cursor_row != row:
        step = 1 if table.cursor_row < row else -1
        expected = table.cursor_row + step
        await press(down if step > 0 else up)
        await terminal.wait_until(lambda: table.cursor_row == expected, desc="manager selection advanced")


async def _check_inventory(terminal, providers, workspace: Workspace, project: str) -> None:
    await terminal.wait_for_screen(workspace.screen)
    picker = terminal.on_screen(f"#{workspace.prefix}_project_select", Select)
    assert picker.value == project
    table = f"#{workspace.prefix}_{workspace.inventory}"
    expected = {workspace.staging} if project == _STAGING else workspace.primary
    await terminal.wait_until(
        lambda: {int(row[0]) for row in table_text(terminal, table)} == expected,
        desc=f"{workspace.screen} shows exact inventory for {project}",
    )
    assert any(workspace.colliding_label in row for row in table_text(terminal, table))
    requests = providers.requests(workspace.provider, method="GET", path=workspace.path)
    assert {request["account"] for request in requests} == {project}


@pytest.mark.parametrize("selected_server", [True, False], ids=["staging", "fallback"])
async def test_manager_projects_follow_selection_or_default(tui, seed, providers, selected_server):
    _seed(seed, providers, servers=selected_server)
    async with tui(size=(120, 34)) as terminal:
        await terminal.nav("nav_hetzner_manage")
        await terminal.wait_for_screen(_MANAGER)
        if selected_server:
            await _highlight_staging_server(terminal, terminal.press, "up", "down")
        else:
            await terminal.wait_for_text("No servers in this project", screen_only=True)
        project = _STAGING if selected_server else PRIMARY_LABEL
        for workspace in _WORKSPACES:
            await terminal.press(workspace.key)
            await _check_inventory(terminal, providers, workspace, project)
            await terminal.press("escape")
            await terminal.wait_for_screen(_MANAGER)
    assert not providers.mutations("hetzner") and not providers.mutations("hetzner-storage")


@pytest.mark.needs_browser
async def test_desktop_manager_workspace_buttons_inherit_selected_project(desktop, seed, providers):
    _seed(seed, providers)
    async with desktop.in_process() as app, desktop.browser() as browser:
        page = await open_session(browser, app)
        terminal = app.tui
        await nav(page, app, "nav_hetzner_manage")
        await terminal.wait_for_screen(_MANAGER)
        await _highlight_staging_server(terminal, page.press, "ArrowUp", "ArrowDown")
        for workspace in _WORKSPACES:
            await click_widget(page, app, terminal.on_screen(f"#btn_hetzner_mgr_{workspace.button}"))
            await _check_inventory(terminal, providers, workspace, _STAGING)
            await page.press("Escape")
            await terminal.wait_for_screen(_MANAGER)
        assert page.errors() == []
    assert not providers.mutations("hetzner") and not providers.mutations("hetzner-storage")


@pytest.mark.parametrize("registry_removed", [False, True], ids=["project-removed", "registry-unavailable"])
async def test_manager_rejects_an_unavailable_selected_project(tui, seed, providers, registry_removed):
    _seed(seed, providers)
    async with tui(size=(120, 34)) as terminal:
        await terminal.nav("nav_hetzner_manage")
        await terminal.wait_for_screen(_MANAGER)
        await _highlight_staging_server(terminal, terminal.press, "up", "down")
        app = terminal.app
        if registry_removed:
            app.accounts = None
        else:
            config = app.config_manager.get()
            app.accounts.rebuild(replace(config, hetzner=replace(config.hetzner, accounts=[])))

        # The highlighted row remains on screen while the Settings change takes effect.
        await terminal.click("#btn_hetzner_mgr_floating_ips")
        await terminal.wait_for_toast("project is unavailable", severity="warning")
        assert terminal.screen_name() == _MANAGER
        for key in ("i", "z", "x", "w", "g", "v", "l", "f", "u"):
            previous = len(terminal.toasts())
            await terminal.press(key)
            await terminal.wait_until(
                lambda: len(terminal.toasts()) > previous or terminal.screen_name() != _MANAGER,
                desc=f"manager responded to {key}",
            )
            assert terminal.screen_name() == _MANAGER, key

    inventory = r"/(images|zones|floating_ips|networks|placement_groups|volumes|load_balancers|firewalls)"
    assert not providers.requests("hetzner", method="GET", path=inventory)
    assert not providers.requests("hetzner-storage", method="GET", path="/storage_boxes")
    assert not providers.mutations("hetzner") and not providers.mutations("hetzner-storage")
