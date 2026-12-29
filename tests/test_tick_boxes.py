"""Boxes must be visible, and ticked ones told apart by shape, not only by colour."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest
from textual.app import App, ComposeResult
from textual.geometry import Region
from textual.widget import Widget
from textual.widgets import Checkbox, RadioButton, RadioSet, SelectionList
from textual.widgets._toggle_button import ToggleButton

from servonaut.styles import CSS_FILES
from servonaut.styles.themes import SERVONAUT_THEMES, theme_options
from servonaut.widgets.tick_boxes import EMPTY_MARK, TickBox, TickList, TickRadioButton

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "servonaut"
HELPER = SRC_ROOT / "widgets" / "tick_boxes.py"

# Textual's widgets that draw a mark in the box whatever their state.
_STOCK = {"Checkbox": "TickBox", "RadioButton": "TickRadioButton", "SelectionList": "TickList"}


# Textual's own light themes dim a disabled mark to about 1.7.
MINIMUM_MARK_CONTRAST = 1.5
MINIMUM_BRACKET_CONTRAST = 3.0


class _Boxes(App):
    CSS_PATH = CSS_FILES

    def __init__(self) -> None:
        super().__init__()
        for theme in SERVONAUT_THEMES:
            self.register_theme(theme)
        self.changes: list[tuple[str, object]] = []

    def compose(self) -> ComposeResult:
        yield TickBox("box", id="box")
        yield TickBox("ticked box", True, id="ticked")
        yield Checkbox("stock", id="stock")
        yield RadioSet(
            TickRadioButton("first", value=True, id="first"),
            TickRadioButton("second", id="second"),
        )
        yield TickList(("one", 1, True), ("two", 2), id="list")

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        self.changes.append((event.checkbox.id, event.value))

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        self.changes.append(("radio", event.pressed.id))

    def on_selection_list_selected_changed(self, event: SelectionList.SelectedChanged) -> None:
        self.changes.append(("list", sorted(event.selection_list.selected)))


def _contrast(style) -> float:
    """WCAG contrast ratio of a cell's text against its background."""

    def luminance(colour) -> float:
        parts = [value / 255 for value in colour.get_truecolor()]
        linear = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in parts]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    low, high = sorted((luminance(style.color), luminance(style.bgcolor)))
    return (high + 0.05) / (low + 0.05)


def _strips(widget: Widget) -> list:
    """The widget's lines as drawn, with tints and opacity applied."""
    return widget.render_lines(Region(0, 0, widget.outer_size.width, widget.outer_size.height))


def _button_cells(strip) -> tuple:
    """The segments of the left bracket, the mark and the right bracket of a line's box."""
    segments = list(strip)
    for position, segment in enumerate(segments):
        if segment.text in (TickBox.BUTTON_LEFT, TickRadioButton.BUTTON_LEFT):
            return tuple(segments[position:position + 3])
    raise AssertionError(f"no box in {strip.text!r}")


def _mark(widget: Widget, line: int | None = None):
    """The segment inside the box of a button, or of one line of a list."""
    if line is None:
        line = 0 if widget.outer_size.height == 1 else 1
    return _button_cells(_strips(widget)[line])[1]


def _list_line(listing: TickList, option: int) -> int:
    return option + (listing.outer_size.height - listing.content_size.height) // 2


@pytest.mark.asyncio
async def test_a_box_is_empty_until_it_is_ticked():
    app = _Boxes()
    async with app.run_test(size=(60, 30)) as pilot:
        box = app.query_one("#box", TickBox)
        assert _mark(box).text == EMPTY_MARK
        assert _mark(app.query_one("#ticked")).text == "X"
        box.value = True
        await pilot.pause()
        assert _mark(box).text == "X"
        box.value = False
        await pilot.pause()
        assert _mark(box).text == EMPTY_MARK


@pytest.mark.asyncio
async def test_only_the_chosen_radio_button_is_marked():
    app = _Boxes()
    async with app.run_test(size=(60, 30)) as pilot:
        first, second = app.query_one("#first"), app.query_one("#second")
        assert (_mark(first).text, _mark(second).text) == (RadioButton.BUTTON_INNER, EMPTY_MARK)
        await pilot.click("#second")
        await pilot.pause()
        assert (_mark(first).text, _mark(second).text) == (EMPTY_MARK, RadioButton.BUTTON_INNER)
        assert ("radio", "second") in app.changes


@pytest.mark.asyncio
async def test_only_the_ticked_options_of_a_list_are_marked():
    app = _Boxes()
    async with app.run_test(size=(60, 30)) as pilot:
        listing = app.query_one("#list", TickList)

        def marks() -> list[str]:
            return [_mark(listing, _list_line(listing, option)).text for option in (0, 1)]

        assert marks() == ["X", EMPTY_MARK]
        listing.focus()
        await pilot.press("space", "down", "space")
        await pilot.pause()
        assert marks() == [EMPTY_MARK, "X"]
        assert app.changes[-1] == ("list", [2])
        await pilot.click("#list", offset=(2, _list_line(listing, 0)))
        await pilot.pause()
        assert marks() == ["X", "X"]


@pytest.mark.asyncio
async def test_a_tick_box_behaves_and_is_styled_as_a_check_box():
    app = _Boxes()
    async with app.run_test(size=(60, 30)) as pilot:
        box = app.query_one("#box", TickBox)
        assert box in app.query("Checkbox")
        assert box.outer_size.height == app.query_one("#stock").outer_size.height
        unticked_width = box.outer_size.width
        box.focus()
        for key in ("space", "enter"):
            await pilot.press(key)
            await pilot.pause()
        await pilot.click("#box")
        await pilot.pause()
        assert app.changes == [("box", True), ("box", False), ("box", True)]
        assert box.outer_size.width == unticked_width


@pytest.mark.asyncio
async def test_a_box_stands_in_brackets_whether_it_is_chosen_or_not():
    app = _Boxes()
    async with app.run_test(size=(60, 30)) as pilot:
        def text(selector: str, line: int) -> str:
            return "".join(cell.text for cell in _button_cells(_strips(app.query_one(selector))[line]))

        listing = app.query_one("#list", TickList)
        await pilot.pause()
        assert (text("#box", 1), text("#ticked", 1)) == ("[ ]", "[X]")
        assert (text("#first", 0), text("#second", 0)) == ("(\u25cf)", "( )")
        assert [text("#list", _list_line(listing, option)) for option in (0, 1)] == ["[X]", "[ ]"]


@pytest.mark.asyncio
async def test_brackets_and_mark_can_be_seen_in_every_theme_and_state():
    app = _Boxes()
    async with app.run_test(size=(60, 30)) as pilot:
        boxes = [app.query_one(selector) for selector in ("#box", "#ticked")]
        radios = [app.query_one(selector) for selector in ("#first", "#second")]
        listing = app.query_one("#list", TickList)
        widgets = [*boxes, *radios, listing]
        faint: list[str] = []

        def look(theme: str, state: str) -> None:
            rows = [(f"#{box.id}", box, 1) for box in boxes]
            rows += [(f"#{radio.id}", radio, 0) for radio in radios]
            rows += [(f"list option {option}", listing, _list_line(listing, option)) for option in (0, 1)]
            for name, widget, line in rows:
                left, mark, right = _button_cells(_strips(widget)[line])
                chosen = mark.text != EMPTY_MARK
                for segment, minimum in (
                    (left, MINIMUM_BRACKET_CONTRAST), (right, MINIMUM_BRACKET_CONTRAST),
                    *([(mark, MINIMUM_MARK_CONTRAST)] if chosen else []),
                ):
                    style = segment.style
                    if app.current_theme.ansi:
                        # The terminal's colours can't be measured, only told apart.
                        seen = style.color.is_default or style.color != style.bgcolor
                    else:
                        seen = _contrast(style) >= minimum
                    if not seen:
                        faint.append(f"{theme}, {state}: {name} {segment.text!r}")

        for _label, theme in theme_options(app.available_themes):
            app.theme = theme
            for widget in widgets:
                widget.disabled = False
            app.set_focus(None)
            listing.highlighted = 1
            await pilot.pause()
            look(theme, "at rest")
            for widget in (boxes[0], radios[0], listing):
                widget.focus()
                for option in (0, 1):
                    listing.highlighted = option
                    await pilot.pause()
                    look(theme, f"#{widget.id} focused, row {option} highlighted")
                app.set_focus(None)
                await pilot.hover(f"#{widget.id}", offset=(2, 1))
                await pilot.pause()
                look(theme, f"#{widget.id} hovered")
            for widget in widgets:
                widget.disabled = True
            await pilot.pause()
            look(theme, "disabled")
        assert not faint, "Too faint: " + "; ".join(sorted(set(faint)))


def test_textual_still_draws_a_button_through_the_property_tick_box_replaces():
    source = inspect.getsource(ToggleButton)
    assert "button = self._button" in source, (
        "Textual no longer draws a toggle button through ToggleButton._button, which "
        "src/servonaut/widgets/tick_boxes.py replaces: compare them and update both."
    )


def test_textual_still_draws_a_list_box_as_tick_list_expects():
    """TickList redraws the first three segments of the line Textual's list returns."""
    source = inspect.getsource(SelectionList.render_line)
    for expected in ("Segment(ToggleButton.BUTTON_INNER, style=button_style)", 'meta={"option": selection_index}'):
        assert expected in source, (
            "Textual's SelectionList.render_line no longer draws its box the way TickList in "
            "src/servonaut/widgets/tick_boxes.py expects: compare them and update both."
        )


def _name(node: ast.expr) -> str:
    if isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _stock_box_uses(source: str) -> list[int]:
    """Lines where *source* builds or subclasses one of Textual's boxes.

    Queries, annotations and messages may still name Textual's classes: the
    app's widgets are subclasses of them.
    """
    tree = ast.parse(source)
    aliases = {name: name for name in _STOCK}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("textual.widgets"):
            aliases.update({alias.asname: alias.name for alias in node.names if alias.asname and alias.name in _STOCK})
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            used = [node.func]
            # RadioSet builds Textual's own button from a plain label.
            if _name(node.func) == "RadioSet" and any(
                not (isinstance(arg, ast.Call) and _name(arg.func) == "TickRadioButton") for arg in node.args
            ):
                lines.append(node.lineno)
        elif isinstance(node, ast.ClassDef):
            used = node.bases
        else:
            continue
        lines += [part.lineno for part in used if aliases.get(_name(part), _name(part)) in _STOCK]
    return sorted(lines)


@pytest.mark.parametrize("source", [
    "Checkbox('a')",
    "widgets.RadioButton('a')",
    "SelectionList[str](id='a')",
    "class Mine(Checkbox):\n    pass",
    "from textual.widgets import Checkbox as Box\nBox('a')",
    "RadioSet('a', 'b')",
])
def test_the_guard_sees_each_way_of_using_a_stock_box(source):
    assert _stock_box_uses(source)


def test_the_app_builds_no_box_of_textuals_own():
    offenders = [
        f"{path.relative_to(SRC_ROOT)}:{line}"
        for path in sorted(SRC_ROOT.rglob("*.py")) if path != HELPER
        for line in _stock_box_uses(path.read_text(encoding="utf-8"))
    ]
    assert not offenders, (
        "Use TickBox, TickRadioButton or TickList from servonaut.widgets.tick_boxes: "
        "Textual's own show a mark in an unticked box. " + ", ".join(offenders)
    )
