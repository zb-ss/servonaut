"""The way between the Connectors page and a connector's settings page.

Neither page offers a way that leads nowhere: the settings page of a connector
exists only while it is added and connectors are on, and it is not offered for
one that may not start. The Connectors page exists only once the marketplace is
open in this release.
"""

from __future__ import annotations

import logging
from dataclasses import replace
from typing import Any, Optional, Tuple

from servonaut.connectors import registration
from servonaut.connectors.accounts import connector_store
from servonaut.connectors.limits import limits_from
from servonaut.connectors.market import catalog
from servonaut.connectors.market.service import ConnectorMarket, MarketError
from servonaut.connectors.store import StoreError
from servonaut.i18n import tr
from servonaut.screens._provider_accounts import shown_label
from servonaut.widgets.sidebar import is_nav_route_visible

logger = logging.getLogger(__name__)


def about_available(app: Any) -> bool:
    """Whether the Connectors page can show a connector."""
    return is_nav_route_visible(app, "nav_connectors")


def settings_available(app: Any, entry: catalog.Entry) -> bool:
    """Whether *entry* has a settings page to set accounts up on."""
    if not entry.installed or entry.unreadable:
        return False
    if entry.verdict is not None and not entry.verdict.starts:
        return False
    return has_page(app, entry.family)


def has_page(app: Any, family: str) -> bool:
    """Whether *family* can take an account: added, on, and usable."""
    return any(
        item.record.family == family and item.manifest is not None
        for item in registration.installed(app.config_manager.get())
    )


def read_entry(manager: Any, family: str) -> Tuple[Optional[catalog.Entry], bool]:
    """What the Connectors page knows of an installed connector, and whether
    updating is off because the stored list ran out. Blocks: use a thread.

    ``(None, False)`` when the page can't say anything.
    """
    try:
        overview = ConnectorMarket(manager).overview()
    except MarketError:
        return None, False
    entry = next(
        (item for item in overview.entries if item.installed and item.family == family), None,
    )
    return entry, overview.out_of_date


def is_gone(manager: Any, family: str) -> bool:
    """Whether *family* is not installed any more. Blocks: use a thread."""
    records, unusable = connector_store(limits_from(manager.get())).scan()
    return family not in unusable and all(item.family != family for item in records)


def shown_entry(app: Any, entry: catalog.Entry) -> catalog.Entry:
    """*entry* with its account labels as a screen may show them."""
    return replace(entry, accounts=tuple(shown_label(app, item) for item in entry.accounts))


def open_settings(app: Any, family: str, *, add_account: bool = False) -> None:
    """Show the settings page of *family* above the screen the person is on.

    With a Settings screen already below, it goes back to that one, so that
    there are never two.
    """
    from servonaut.screens.settings import SettingsScreen
    from servonaut.screens.settings.panels.connector import panel_id

    refused = getattr(app, "_refuse_navigation", None)
    if callable(refused) and refused():
        return
    try:
        gone = is_gone(app.config_manager, family)
    except StoreError as exc:
        # Settings opens all the same, and says that the list can't be read.
        logger.warning("connector settings: %s", type(exc).__name__)
        gone = False
    if gone:
        app.notify(
            tr("This connector is not installed any more."), severity="warning", markup=False,
        )
        return
    stack = app.screen_stack
    existing = next(
        (screen for screen in reversed(stack) if isinstance(screen, SettingsScreen)), None,
    )
    if existing is None:
        app.push_screen(SettingsScreen(panel_id(family), add_account=add_account))
        return
    for _ in range(len(stack) - 1 - stack.index(existing)):
        app.pop_screen()
    existing.call_after_refresh(existing.show_connector, panel_id(family), add_account)
