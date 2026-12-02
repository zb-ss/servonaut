"""Single entry point for opening the Files and Console screens.

Files and Console link to each other ("Open in Files", "Console here").
Routing through one helper keeps that from stacking Files -> Console ->
Files -> ... : when the target screen for the same server is already on
top, or directly below the current screen, it is reused.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from servonaut.screens._demo_resolve import connection_instance


def _server_id(app: Any, instance: Dict[str, Any]) -> Optional[str]:
    resolved = connection_instance(app, instance)
    if isinstance(resolved, dict):
        return resolved.get("id")
    return None


def _is_target(screen: Any, target: type, sid: Optional[str]) -> bool:
    return isinstance(screen, target) and screen.server_id == sid


def _route(app: Any, target: type, instance: Dict[str, Any], request: Dict[str, Any]) -> None:
    sid = _server_id(app, instance)
    if _is_target(app.screen, target, sid):
        app.screen.apply_request(**request)
        return
    stack = app.screen_stack
    if len(stack) >= 2 and _is_target(stack[-2], target, sid):
        below = stack[-2]
        app.pop_screen()
        below.apply_request(**request)
        return
    app.push_screen(target(instance, **request))


def open_files(
    app: Any,
    instance: Dict[str, Any],
    *,
    remote_path: Optional[str] = None,
    show_transfers: bool = False,
) -> None:
    """Open (or reuse) the Files screen for *instance*."""
    from servonaut.screens.files import FilesScreen

    _route(app, FilesScreen, instance, {
        "remote_path": remote_path,
        "show_transfers": show_transfers,
    })


def open_console(
    app: Any,
    instance: Dict[str, Any],
    *,
    working_folder: Optional[str] = None,
    follow_path: Optional[str] = None,
    pick_log: bool = False,
) -> None:
    """Open (or reuse) the Console screen for *instance*."""
    from servonaut.screens.console import ConsoleScreen

    _route(app, ConsoleScreen, instance, {
        "working_folder": working_folder,
        "follow_path": follow_path,
        "pick_log": pick_log,
    })
