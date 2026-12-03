"""Driver helpers for the Files screen journeys.

Everything that reaches into the screen's widgets lives here, so a journey
reads as what a user does (open a folder, mark two files, press F5, wait for
the queue) and a change in the screen's internals is fixed in one place.
Waits are conditions, never fixed times.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional

PARENT = ".."


@dataclass(frozen=True)
class QueueRow:
    """One transfer as the queue shows it."""

    name: str
    state: str
    direction: str
    destination: str
    error: str


# ---------------------------------------------------------------------------
# Panes
# ---------------------------------------------------------------------------


def pane(t: Any, side: str) -> Any:
    """The ``FilePane`` for ``"local"`` or ``"remote"``."""
    return t.on_screen(f"#pane_{side}")


def names(t: Any, side: str) -> list[str]:
    """Names of the rows the pane shows now, top to bottom ('..' first)."""
    return [str(entry["name"]) for entry in pane(t, side)._shown]


def entry(t: Any, side: str, name: str) -> Optional[dict]:
    return next((e for e in pane(t, side)._shown if e["name"] == name), None)


def marked_names(t: Any, side: str) -> set[str]:
    p = pane(t, side)
    return {str(e["name"]) for e in p.entries if e["path"] in p.marked}


def columns(t: Any, side: str) -> list[str]:
    """Header labels of the pane's table."""
    return [str(column.label) for column in pane(t, side).table.columns.values()]


def sort_state(t: Any, side: str) -> tuple:
    p = pane(t, side)
    return (p.sort_column, p.sort_descending)


async def click_header(t: Any, side: str, key: str) -> None:
    """Click the header cell of column *key* ("name", "size", "modified"), as a user sorts."""
    table = pane(t, side).table
    x = 0
    for column in table.ordered_columns:
        width = column.get_render_width(table)
        if column.key.value == key:
            before = sort_state(t, side)
            await t.pilot.click(table, offset=(x + width // 2, 0))
            await t.wait_until(
                lambda: sort_state(t, side) != before and settled(t, side),
                desc=f"{side} pane sorted by a click on {key!r}",
            )
            return
        x += width
    raise AssertionError(f"the {side} pane shows no {key!r} column")


def settled(t: Any, side: str, path: Optional[str] = None) -> bool:
    p = pane(t, side)
    if not p.is_ready or p.is_loading or p.listing_error is not None:
        return False
    if path is not None and p.path.rstrip("/") != path.rstrip("/"):
        return False
    return p.table.row_count == len(p._shown)


async def wait_listing(
    t: Any, side: str, *, path: Optional[str] = None, has: Iterable[str] = (),
    lacks: Iterable[str] = (),
) -> Any:
    """Wait until *side* shows a finished listing (of *path*, with/without names)."""
    has, lacks = list(has), list(lacks)

    def ready() -> bool:
        if not settled(t, side, path):
            return False
        shown = names(t, side)
        return all(n in shown for n in has) and not any(n in shown for n in lacks)

    await t.wait_until(
        ready, desc=f"{side} pane listing path={path!r} has={has} lacks={lacks}; "
        f"shows {names(t, side) if pane(t, side).is_ready else '?'}",
    )
    return pane(t, side)


async def wait_listing_error(t: Any, side: str) -> str:
    """Wait for the pane's own error line and return its text."""
    p = pane(t, side)
    await t.wait_until(lambda: p.listing_error is not None and not p.is_loading,
                       desc=f"{side} pane error")
    return str(p.listing_error)


async def focus_pane(t: Any, side: str) -> Any:
    """Make *side* the active pane with Tab, as a user does."""
    screen = t.screen
    if screen._active_side != side or not screen._pane_has_focus():
        await t.press("tab")
        await t.wait_until(
            lambda: t.screen._active_side == side and t.screen._pane_has_focus(),
            desc=f"{side} pane active",
        )
    return pane(t, side)


async def cursor_to(t: Any, side: str, name: str) -> dict:
    """Move the cursor onto the row called *name* with the arrow keys."""
    p = await focus_pane(t, side)
    shown = names(t, side)
    if name not in shown:
        raise AssertionError(f"{name!r} is not listed in the {side} pane: {shown}")
    target = shown.index(name)
    for _ in range(len(shown) + 2):
        row = p.table.cursor_row
        if row == target:
            break
        await t.press("down" if row < target else "up")
        await t.wait_until(lambda before=row: p.table.cursor_row != before, desc="cursor moved")
    assert p.table.cursor_row == target, f"cursor stuck at {p.table.cursor_row}"
    return p._shown[target]


async def open_folder(t: Any, side: str, name: str) -> None:
    """Enter a folder (or '..') and wait for its listing."""
    target = await cursor_to(t, side, name)
    await t.press("enter")
    await wait_listing(t, side, path=target["path"])


async def go_up(t: Any, side: str) -> None:
    p = await focus_pane(t, side)
    parent = p.up_path()
    await t.press("backspace")
    await wait_listing(t, side, path=parent)


async def mark(t: Any, side: str, *wanted: str) -> None:
    """Mark each name with Space (which moves the cursor down)."""
    p = await focus_pane(t, side)
    for name in wanted:
        row = await cursor_to(t, side, name)
        await t.press("space")
        await t.wait_until(lambda path=row["path"]: path in p.marked, desc=f"{name!r} marked")


async def show_server(t: Any, side: str, name: str) -> None:
    """Show server *name* in the pane through its source menu, as a user does."""
    await t.click(pane(t, side).query_one(".pane-source"))
    await wait_dialog(t, "ServerPickerModal")
    await t.wait_until(lambda: t.focused_id() == "server_picker_filter", desc="picker filter focus")
    await t.type(name)
    await t.wait_until(
        lambda: t.on_screen("#server_picker_list").option_count >= 1,
        desc=f"picker lists {name!r}",
    )
    await t.press("enter")
    await t.wait_for_screen("FilesScreen")
    await wait_listing(t, side)


def partial_folders(remote: Any, folder: str) -> list[str]:
    """Names of the hidden partial folders left in *folder* on the server."""
    root = remote.path(folder)
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if p.name.startswith(".servonaut-partial-"))


# ---------------------------------------------------------------------------
# Transfer queue
# ---------------------------------------------------------------------------


def queue_rows(t: Any) -> list[QueueRow]:
    """The queue's rows, oldest first (the manager is the panel's data)."""
    return [
        QueueRow(i.name, i.state, i.direction, i.destination_path, i.error)
        for i in t.app.transfer_manager.items
    ]


def queue_states(t: Any) -> dict[str, str]:
    return {row.name: row.state for row in queue_rows(t)}


async def wait_queue(t: Any, expected: dict[str, str]) -> None:
    """Wait until every ``name -> state`` in *expected* holds."""
    await t.wait_until(
        lambda: all(queue_states(t).get(n) == s for n, s in expected.items()),
        desc=f"queue {expected}; now {queue_states(t)}",
    )


async def wait_queue_idle(t: Any) -> None:
    await t.wait_until(lambda: not t.app.transfer_manager.has_active(),
                       desc=f"no active transfers; now {queue_states(t)}")


# ---------------------------------------------------------------------------
# Dialogs
# ---------------------------------------------------------------------------


async def wait_dialog(t: Any, screen_name: str) -> Any:
    """Wait for a modal by class name, with its buttons laid out."""
    screen = await t.wait_for_screen(screen_name)
    await t.settle(2)
    return screen


async def press_button(t: Any, button_id: str) -> None:
    await t.click(f"#{button_id}")


async def paste(t: Any, selector: str, text: str) -> None:
    """Replace an input's text the way a user pastes it (one paste)."""
    from textual import events
    from textual.widgets import Input

    field = t.on_screen(selector, Input)
    await t.click(field)
    await t.wait_until(lambda: field.has_focus, desc=f"focus on {selector}")
    field.clear()
    field.post_message(events.Paste(text))
    await t.wait_until(lambda: field.value == text, desc=f"{selector} == {text!r}")


async def answer_name(t: Any, value: str) -> None:
    """Fill the one-line name/path prompt and confirm it with Enter."""
    await wait_dialog(t, "NameInputModal")
    await paste(t, "#name_input", value)
    await t.press("enter")
