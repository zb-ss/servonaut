"""Reach scrolled actions and sidebar navigation deterministically in pilot tests."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from textual.pilot import Pilot
from textual.widgets import Button

from tests._async_bounds import wait_until

if TYPE_CHECKING:
    from textual.screen import Screen

    from servonaut.widgets.sidebar import Sidebar
    from servonaut.widgets.workspace import WorkspaceScreen


async def enter_navigation(
    pilot: Pilot,
    screen: "WorkspaceScreen | None" = None,
) -> "Sidebar":
    """Press Shift+F6 and wait until keyboard focus enters the sidebar rail."""
    from servonaut.widgets.sidebar import Sidebar

    target_screen = pilot.app.screen if screen is None else screen
    await pilot.press("shift+f6")
    sidebar = target_screen.query_one(Sidebar)
    await wait_until(lambda: sidebar.navigation_mode and sidebar.has_focus_within)
    return sidebar


async def leave_navigation(
    pilot: Pilot,
    screen: "WorkspaceScreen | None" = None,
    *,
    key: str = "escape",
) -> "Sidebar":
    """Press *key* and wait until navigation mode and sidebar focus clear."""
    from servonaut.widgets.sidebar import Sidebar

    target_screen = pilot.app.screen if screen is None else screen
    sidebar = target_screen.query_one(Sidebar)
    await pilot.press(key)
    await wait_until(lambda: not sidebar.navigation_mode and not sidebar.has_focus_within)
    return sidebar


async def press_inert_workspace_keys(
    pilot: Pilot,
    modal: "Screen",
    expected_focus: Any = None,
) -> None:
    """Press workspace shortcuts individually and verify the modal retains focus."""
    app = pilot.app
    target_focus = app.focused if expected_focus is None else expected_focus
    for key in ("shift+f6", "f2", "ctrl+g"):
        await pilot.press(key)
        await pilot.pause()
        assert app.screen is modal
        assert app.focused is target_focus


async def click_action(pilot: Pilot, selector: str) -> None:
    """Tab to an enabled action, then verify and click its visible center."""
    app = pilot.app
    target = app.screen.query_one(selector, Button)
    for _ in range(len(app.screen.focus_chain) + 1):
        if app.focused is target:
            break
        await pilot.press("tab")
    assert app.focused is target, f"Tab did not reach {selector}"
    await pilot.wait_for_scheduled_animations()
    assert app.screen.region.contains_region(target.region)
    hit = app.get_widget_at(*target.content_region.center)[0]
    assert hit is target or target in hit.ancestors, (selector, hit, target.region)
    center_x, center_y = target.content_region.center
    offset = (center_x - target.region.x, center_y - target.region.y)
    assert await pilot.click(target, offset=offset), selector
