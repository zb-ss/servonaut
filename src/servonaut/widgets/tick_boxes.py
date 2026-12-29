"""Check boxes, radio buttons and selection lists that show what is chosen.

Textual draws the same mark in a box whether it is chosen or not and changes
only the mark's colour, so the two states are hard to tell apart. Its box is
drawn with a background colour that in many themes barely differs from the
surface around it. These subclasses put the box in brackets in the text
colour, ``[ ]`` and ``( )``, and leave it empty until it is chosen. Size, keys,
mouse handling, messages and styling stay Textual's: a subclass still matches
the CSS type selectors of the widget it extends.

The brackets are dimmed with the rest of a disabled widget. Where a theme's
text colour would then get too faint, they are drawn closer to black or white.
"""

from __future__ import annotations

from rich.segment import Segment
from rich.style import Style as RichStyle
from textual.color import Color
from textual.content import Content
from textual.strip import Strip
from textual.style import Style
from textual.widget import Widget
from textual.widgets import Checkbox, RadioButton, SelectionList
from textual.widgets.selection_list import SelectionType

from servonaut.styles.readability import contrast_ratio

# What an unchosen box holds; one cell wide, like every mark.
EMPTY_MARK = " "
# WCAG 2 minimum for the outline of a control.
MIN_BRACKET_CONTRAST = 3.0


def _bracket_colour(widget: Widget, box: Color) -> Color:
    """The colour of the brackets around a box of background *box*.

    It is the colour of the widget's ordinary text, whatever is focused or
    highlighted, unless that would be too faint once the widget is drawn.
    """
    text = widget.visual_style.foreground
    if text.ansi is not None or box.ansi is not None:
        return text  # The terminal's own colours can't be measured.
    behind = widget.background_colors[0]
    opacity = 1.0
    for node in widget.ancestors_with_self:
        opacity *= node.styles.opacity
    drawn_box = behind.blend(box, opacity)
    solid = box + text
    end = box.get_contrast_text(1.0)
    colour = solid
    for step in range(11):
        colour = solid.blend(end, step / 10)
        if contrast_ratio(behind.blend(colour, opacity), drawn_box) >= MIN_BRACKET_CONTRAST:
            break
    return colour


class _Bracketed:
    """Draw a toggle button as brackets around a mark that shows only while on."""

    BUTTON_LEFT = "["
    BUTTON_RIGHT = "]"

    @property
    def BUTTON_INNER(self) -> str:  # noqa: N802 - Textual's name
        return super().BUTTON_INNER if self.value else EMPTY_MARK

    @property
    def _button(self) -> Content:
        box = self.get_visual_style("toggle--button")
        under = self.background_colors[1] + box.background
        edge = Style(foreground=_bracket_colour(self, under), background=box.background)
        return Content.assemble(
            (self.BUTTON_LEFT, edge), (self.BUTTON_INNER, box), (self.BUTTON_RIGHT, edge),
        )


class TickBox(_Bracketed, Checkbox):
    """``Checkbox`` drawn as ``[ ]`` until ticked."""


class TickRadioButton(_Bracketed, RadioButton):
    """``RadioButton`` drawn as ``( )`` until chosen.

    Hand instances to ``RadioSet``: from a plain string it builds Textual's
    own button.
    """

    BUTTON_LEFT = "("
    BUTTON_RIGHT = ")"


class TickList(SelectionList[SelectionType]):
    """``SelectionList`` whose boxes are drawn as ``[ ]`` until ticked."""

    def render_line(self, y: int) -> Strip:
        line = super().render_line(y)
        segments = list(line)
        # An option's line starts with the button: left edge, mark, right
        # edge. The mark's style names the option it belongs to.
        if len(segments) < 3:
            return line
        mark = segments[1]
        index = mark.style.meta.get("option") if mark.style else None
        if index is None:
            return line
        under = mark.style.bgcolor
        box = Color.from_rich_color(under) if under else self.background_colors[1]
        brackets = RichStyle(
            color=_bracket_colour(self, box).rich_color, bgcolor=under, meta={"option": index},
        )
        segments[0] = Segment(TickBox.BUTTON_LEFT, brackets)
        segments[2] = Segment(TickBox.BUTTON_RIGHT, brackets)
        if self.get_option_at_index(index).value not in self.selected:
            segments[1] = Segment(EMPTY_MARK, mark.style)
        return Strip(segments, line.cell_length)


__all__ = ["EMPTY_MARK", "TickBox", "TickList", "TickRadioButton"]
