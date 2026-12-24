"""Open pages of the app and use everything on them, collecting each text that appears.

Shared by the child processes that check a group of pages in the test language.
A host collects its notices in ``app.notices`` and forgets them in ``start_over``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from textual import events
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Input, Select

from servonaut.app import ServonautApp
from tests.i18n._child import page_texts, screen_texts


_CONVERTED = frozenset(
    (Path(__file__).parents[1] / "ui_text_converted.txt").read_text(encoding="utf-8").split("\n")
)


@dataclass(frozen=True)
class Pages:
    """The pages of one group and what a person does on them."""

    make: Mapping[str, Callable[[], Screen]]
    # What a person could type into a field, by a part of the field's id.
    typed: Mapping[str, str] = field(default_factory=dict)
    # Actions that have a key but no button, by page; a button that comes first is pressed.
    keys: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # The pages opened with the cursor on the second entry of their table.
    second_entry: frozenset[str] = frozenset()
    # The pages that are a form themselves: their buttons are also pressed with every field filled in.
    forms: frozenset[str] = frozenset()
    # Parts of the ids of buttons that only lead to another page.
    leading_away: tuple[str, ...] = ("back", "cancel", "open", "roots")
    # A part of the ids of tables where Enter opens another page.
    leading_tables: str = "_mgr_"
    # What a person answers in a dialog, by its class; every other question gets a yes.
    answers: Mapping[str, Any] = field(default_factory=dict)
    # What a person does first on a page, by page.
    begin: Mapping[str, Callable[[Any, Any, Screen], Awaitable[None]]] = field(default_factory=dict)


class QuietApp(ServonautApp):
    """The app's own styles and actions without its start-up work; it keeps the notices."""

    def __init__(self) -> None:
        super().__init__()
        self.notices: list[str] = []

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(Screen())

    async def on_unmount(self, event: events.Unmount) -> None:
        event.prevent_default()

    def notify(self, message: str, *, title: str = "", **options: Any) -> None:
        """Keep the notices, which disappear from the screen again."""
        self.notices += [text for text in (title, str(message)) if text]

    def copy_to_clipboard(self, text: str) -> None:
        """Keep what would be copied; nothing leaves the test."""
        self.notices.append(text)


async def idle(app: Any, pilot: Any) -> None:
    """Wait until the page that was just opened or used has finished its work."""
    asked = 0
    for _ in range(200):
        await pilot.pause()
        if all(worker.is_finished for worker in app.workers):
            await pilot.pause()
            return
        # The worker that opened a question runs until it is answered.
        asked = asked + 1 if isinstance(app.screen, ModalScreen) else 0
        if asked == 5:
            return
    raise TimeoutError(f"{type(app.screen).__name__} is still working")


def _buttons(pages: Pages, page: Screen) -> dict[str, Button]:
    """The buttons a person can press now, without the ones that only lead to another page."""
    return {
        button.id: button for button in page.query(".workspace-content Button").results(Button)
        if button.id and button.region.area and not button.disabled
        and not any(word in button.id for word in pages.leading_away)
    }


def _is_converted(screen: Screen) -> bool:
    """Whether the file of *screen* is on the list of the source check."""
    return type(screen).__module__.removeprefix("servonaut.").replace(".", "/") + ".py" in _CONVERTED


def shown_now(app: Any) -> dict[str, list[str]]:
    notices, app.notices = app.notices, []
    if type(app.screen) is Screen or not _is_converted(app.screen):
        # The page closed itself, or a dialog opened that is not translated yet.
        return {"statics": notices}
    texts = {**page_texts(app.screen), **screen_texts(app.screen)}
    return {**texts, "statics": texts["statics"] + notices}


def _type(pages: Pages, page: Screen) -> None:
    for field in page.query(Input):
        if field.region.area and not field.value:
            known = (text for part, text in pages.typed.items() if part in (field.id or ""))
            field.value = next(known, "web-2")


async def open_page(pages: Pages, app: Any, pilot: Any, name: str) -> Screen:
    app.start_over()
    page = pages.make[name]()
    await app.push_screen(page)
    await idle(app, pilot)
    if name in pages.begin:
        await pages.begin[name](app, pilot, page)
        await idle(app, pilot)
    for select in page.query(Select):
        values = [value for _, value in select._options if value is not Select.NULL]
        if select.value is Select.NULL and values:
            select.value = values[0]
            await idle(app, pilot)
    await _choose_entries(pages, app, pilot, page, name)
    return page


async def _choose_entries(pages: Pages, app: Any, pilot: Any, page: Screen, name: str) -> None:
    for table in page.query(DataTable):
        # Enter on a server in a provider's list opens the server's own page.
        if table.row_count and table.region.area and pages.leading_tables not in (table.id or ""):
            table.focus()
            await pilot.press("enter")
            await idle(app, pilot)
        elif name in pages.second_entry:
            table.move_cursor(row=1)
            await idle(app, pilot)


async def close_page(app: Any, pilot: Any, page: Screen) -> None:
    while page in app.screen_stack:
        await app.pop_screen()
    await idle(app, pilot)


async def _press(pages: Pages, app: Any, pilot: Any, page: Screen, button: Button, name: str, shown: dict) -> None:
    """Press *button*; answer the question it asks with yes."""
    button.press()
    await idle(app, pilot)
    shown[name] = shown_now(app)
    if app.screen is page or page not in app.screen_stack:
        return
    if isinstance(app.screen, ModalScreen):
        kind = type(app.screen).__name__
        app.screen.dismiss(pages.answers.get(kind, True))
        await idle(app, pilot)
        shown[f"{name}, yes"] = shown_now(app)
    while page in app.screen_stack and app.screen is not page:
        await app.pop_screen()


async def walk(pages: Pages, app: Any, pilot: Any, name: str, shown: dict) -> None:
    page = await open_page(pages, app, pilot, name)
    shown[name] = shown_now(app)
    first = list(_buttons(pages, page))
    for pressed in first:
        if app.screen is not page or pressed not in _buttons(pages, page):
            # The button before this one closed the page or opened a form.
            await close_page(app, pilot, page)
            page = await open_page(pages, app, pilot, name)
        if pressed not in _buttons(pages, page):
            shown.setdefault("not pressed", {"statics": []})["statics"].append(f"{name}, {pressed}")
            continue
        await _press(pages, app, pilot, page, _buttons(pages, page)[pressed], f"{name}, {pressed}", shown)
        for sent in [key for key in _buttons(pages, page) if key not in first]:
            for state in ("empty", "filled"):
                if state == "filled":
                    _type(pages, page)
                    await idle(app, pilot)
                button = _buttons(pages, page).get(sent)
                if button is not None and app.screen is page:
                    await _press(pages, app, pilot, page, button, f"{name}, {pressed}, {sent}, {state}", shown)
    for pressed in (first if name in pages.forms else ()):
        await close_page(app, pilot, page)
        page = await open_page(pages, app, pilot, name)
        _type(pages, page)
        await idle(app, pilot)
        await _press(pages, app, pilot, page, _buttons(pages, page)[pressed], f"{name}, {pressed}, filled", shown)
    if name in pages.keys:
        await close_page(app, pilot, page)
        page = await open_page(pages, app, pilot, name)
    for action in pages.keys.get(name, ()):
        if action in _buttons(pages, page):
            _buttons(pages, page)[action].press()
            await idle(app, pilot)
            await _choose_entries(pages, app, pilot, page, name)
            continue
        await app.run_action(f"screen.{action}")
        await idle(app, pilot)
        shown[f"{name}, {action}"] = shown_now(app)
    await close_page(app, pilot, page)
