"""What a running app or agent server does for the installed connectors.

Without something installed from the list this looks at two paths and does
nothing else: nothing of the marketplace is loaded and nothing is requested.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import threading
import time
from typing import TYPE_CHECKING, AsyncIterator, Callable, Optional

from servonaut.connectors import registration
from servonaut.connectors.limits import market_limits_from
from servonaut.connectors.rules import ORIGIN_INDEX
from servonaut.connectors.store import ConnectorStore, default_root

if TYPE_CHECKING:
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import AppConfig

logger = logging.getLogger(__name__)

_working = threading.Lock()


def has_leftovers() -> bool:
    """Whether an install that ended early left something behind."""
    try:
        return any((default_root() / "staging").iterdir())
    except OSError:
        return False


def sweep(config_manager: "ConfigManager") -> None:
    """Remove the leftovers, unless somebody is installing. Blocks."""
    if not has_leftovers():
        return
    from servonaut.connectors.market.service import ConnectorMarket

    ConnectorMarket(config_manager).sweep_leftovers()


def interval_seconds(config: "AppConfig") -> float:
    """How often to look: a failed refresh is tried again after this long."""
    return market_limits_from(config).market_retry_seconds


def _has_index_install() -> bool:
    records = ConnectorStore(default_root(), 0).records()
    return any(record.origin == ORIGIN_INDEX for record in records)


def _refresh(config: "AppConfig") -> None:
    """Fetch the list if it is due, and wait for that."""
    from servonaut.connectors.market import gate
    from servonaut.connectors.market.index_store import IndexStore
    from servonaut.connectors.market.refresh import MarketRefresh

    settings = gate.reader_settings()
    refresh = MarketRefresh(
        IndexStore(default_root(), settings), settings, market_limits_from(config),
        clock=time.time,
    )
    thread = refresh.maybe_refresh(_has_index_install)
    if thread is not None:
        thread.join()


def _look(config: "AppConfig") -> None:
    try:
        if not _has_index_install():
            return
        _refresh(config)
        # Also without a refresh here: another process may have done one.
        registration.reconcile(config)
    except Exception as exc:  # noqa: BLE001 — the thread's boundary
        logger.warning("The connectors could not be looked after: %s", type(exc).__name__)
    finally:
        _working.release()


def start(config: "AppConfig") -> Optional[threading.Thread]:
    """Refresh the list if due and stop what it no longer allows.

    Returns at once. The thread never holds the program at exit.

    Returns:
        The thread at work, or None when there is nothing to do.
    """
    # Not Path.exists(): that raises for a folder that may not be read.
    if not os.path.exists(default_root() / "installed.json"):
        return None
    if not _working.acquire(blocking=False):
        return None
    thread = threading.Thread(
        target=_look, args=(config,), name="connector-upkeep", daemon=True,
    )
    thread.start()
    return thread


async def _again_and_again(load_config: Callable[[], "AppConfig"]) -> None:
    from servonaut.config.schema import ConnectorsConfig

    said: set = set()
    while True:
        wait: float = ConnectorsConfig.market_retry_seconds
        try:
            config = load_config()
            start(config)
            wait = interval_seconds(config)
        except Exception as exc:  # noqa: BLE001 — a later round may work again
            if type(exc) not in said:
                said.add(type(exc))
                logger.warning(
                    "The connectors could not be looked after, and are tried again: %s",
                    type(exc).__name__,
                )
        await asyncio.sleep(wait)


@contextlib.asynccontextmanager
async def kept_up(
    load_config: Optional[Callable[[], "AppConfig"]],
) -> AsyncIterator[None]:
    """For a program without the app's screens: the connectors while it runs.

    Looks after them at once and then again and again, so that a block reaches
    a program that runs for months, and stops them when it ends.

    Args:
        load_config: Reads the settings; None where there are none to read.
    """
    looking = (
        asyncio.create_task(_again_and_again(load_config)) if load_config else None
    )
    try:
        yield
    finally:
        if looking is not None:
            looking.cancel()
        registration.shutdown()
