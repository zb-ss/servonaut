"""The selected server's full values, each one a click or a key away from the clipboard."""

from __future__ import annotations

from typing import Optional

from math import ceil

from rich.cells import cell_len
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, VerticalScroll
from textual.events import Click, MouseDown, MouseUp
from textual.widget import Widget
from textual.widgets import Static

from servonaut.i18n import tr, trc
from servonaut.providers.descriptors import calls_project_subscription, project_of, title_for
from servonaut.providers.rows import ssh_hints
from servonaut.utils.instance_resolver import display_name, is_contract_row
from servonaut.utils.markup import literal
from servonaut.utils.platform_utils import CopyOutcome, copy_text
from servonaut.widgets._layout_refit import LayoutRefitMixin
from servonaut.widgets.instance_table import InstanceTable

# How long a copied value shows its confirmation in place of itself (seconds).
COPIED_SECONDS = 1.5

# Every value a row can carry, the ones people copy most first, with the label
# the list shows and the shorter one the one-line form shows. A server without
# a value for a field simply has no row for it.
VALUE_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("name", tr("Name"), tr("Name")),
    ("public_ip", tr("Public IP"), trc("short field label", "IP")),
    ("private_ip", tr("Private IP"), trc("short field label", "Priv")),
    ("hostname", tr("Hostname"), trc("short field label", "Host")),
    ("project", tr("Project"), trc("short field label", "Proj")),
    ("region", tr("Region"), tr("Region")),
    ("type", tr("Type"), tr("Type")),
    ("id", tr("ID"), tr("ID")),
    ("key_name", trc("table column: SSH key", "Key"), trc("table column: SSH key", "Key")),
    ("state", tr("State"), tr("State")),
    ("provider", tr("Provider"), trc("short field label", "Prov")),
    ("team_name", tr("Team"), tr("Team")),
    ("login_user", tr("Team login"), trc("short field label", "Login")),
    ("username", tr("Username"), trc("short field label", "User")),
    ("port", tr("Port"), tr("Port")),
    ("group", tr("Group"), tr("Group")),
    ("account", tr("Account"), trc("short field label", "Acct")),
    ("account_id", tr("Account ID"), trc("short field label", "Acct ID")),
)
# What the "project" row is called for a provider that has subscriptions.
_SUBSCRIPTION_LABELS = (tr("Subscription"), trc("short field label", "Sub"))
_ACCOUNT_FIELDS = frozenset({"account", "account_id"})
# The list's label column as the stylesheet sets it; longer labels widen it.
_LABEL_WIDTH = 11


def instance_values(instance: Optional[dict]) -> dict[str, str]:
    """The labelled values to show for ``instance``, keyed by field."""
    if not instance:
        return {}
    qualified = bool(instance.get("account_qualified") and instance.get("account"))
    # The screens package imports the server table, so the import waits.
    from servonaut.screens._fleet_filter import provider_label, state_label

    values: dict[str, str] = {}
    shared = instance.get("is_shared") is True
    for key, _label, _short in VALUE_FIELDS:
        if key in _ACCOUNT_FIELDS and not qualified:
            continue
        if key == "name":
            value = display_name(instance)
        elif key == "team_name":
            value = (
                (instance.get("team_name") or instance.get("team_slug")) if shared else None
            )
        elif key == "provider" and shared:
            value = provider_label(instance)
        elif key == "state":
            value = state_label(instance)
        elif key == "provider" and is_contract_row(instance):
            value = title_for(instance)
        elif key == "project":
            value = project_of(instance)
        elif key == "hostname":
            # Only a registered provider's row: other rows keep their own list.
            value = ssh_hints(instance).hostname
        else:
            value = instance.get(key)
        if value not in (None, ""):
            values[key] = str(value)
    return values


_CONFIRMATIONS = {
    CopyOutcome.COPIED: tr("✓ copied"),
    CopyOutcome.SENT_TO_TERMINAL: tr("sent to terminal"),
}


class ValueRow(Horizontal):
    """One labelled value; a click, or enter while it has the focus, copies it."""

    BINDINGS = [Binding("enter", "copy", tr("Copy value"), show=False)]

    def __init__(self, field: str, label: str, compact: bool) -> None:
        super().__init__(
            id=f"fleet_value_{'line' if compact else 'list'}_{field}",
            classes="value-row -compact" if compact else "value-row",
        )
        self.field = field
        self.label = label
        self.value = ""
        self.copied = False
        self._label_widget = Static(label, markup=False, classes="value-label")
        self._value_widget = Static("", markup=False, classes="value-text")
        self._copied_timer = None
        self._returns_to: Optional[Widget] = None
        self.tooltip = tr("Click to copy this value, or press {key} and pick it with the keys", key="Y")

    def compose(self) -> ComposeResult:
        yield self._label_widget
        yield self._value_widget

    @property
    def value_widget(self) -> Static:
        return self._value_widget

    @property
    def shown_text(self) -> str:
        """What the value cell currently paints (the value, or its confirmation)."""
        return self._value_widget.visual.plain

    def allow_focus(self) -> bool:
        # Only "Y" (or a click) walks the values: they stay out of the Tab chain.
        parent = self.parent
        return isinstance(parent, _ValueWalker) and parent.walking

    def set_label(self, label: str) -> None:
        if label != self.label:
            self.label = label
            self._label_widget.update(label)

    def set_value(self, value: str) -> None:
        self.value = value
        self._clear_copied()
        self._paint()

    def _paint(self) -> None:
        self._value_widget.update(literal(self.value))

    def on_hide(self) -> None:
        # A value that leaves the screen (chat toggled, window narrowed) must
        # not keep the keyboard: it is handed back to the table.
        if self.has_focus and isinstance(self.parent, _ValueWalker):
            self.parent.leave()

    def on_mouse_down(self, event: MouseDown) -> None:
        if event.button != 1 or not isinstance(self.parent, _ValueWalker):
            return
        # Taking the focus for the gesture keeps keyboard focus clean while
        # clicking or dragging a value; focus then goes back to where it was.
        # Notify the app directly in case a widget handles/stops MouseDown.
        focused = self.screen.focused
        self._returns_to = None if isinstance(focused, ValueRow) else focused
        started = getattr(self.app, "pointer_gesture_started", None)
        if callable(started):
            started()
        self.parent.walking = True
        self.focus()

    def on_mouse_up(self, event: MouseUp) -> None:
        if event.button != 1:
            return
        # Queued behind the app's selection hook, which reads the focus.
        self.app.call_later(self.give_focus_back)

    def give_focus_back(self) -> None:
        """After a click or a drag, return the focus to where it was before the gesture."""
        target, self._returns_to = self._returns_to, None
        parent = self.parent
        if target is None or not isinstance(parent, _ValueWalker) or not self.has_focus:
            return
        parent.walking = False
        if target.is_attached and target.focusable:
            target.focus()
        else:
            parent.leave()

    def on_click(self, event: Click) -> None:
        # A drag that selects part of the value already copies just that part.
        if event.button != 1 or self.screen.get_selected_text():
            return
        event.stop()
        self.action_copy()

    def action_copy(self) -> None:
        if not self.value:
            return
        outcome = copy_text(self.app, self.value)
        if outcome is CopyOutcome.UNAVAILABLE:
            self.app.notify(tr("Clipboard not available"), severity="warning")
            return
        self._show_copied(_CONFIRMATIONS[outcome])

    def _show_copied(self, confirmation: str) -> None:
        self._clear_copied()
        self.copied = True
        self.add_class("-copied")
        self._value_widget.update(literal(confirmation, "$text-success"))
        self._copied_timer = self.set_timer(COPIED_SECONDS, self._end_copied)

    def _end_copied(self) -> None:
        self._copied_timer = None
        self._clear_copied()
        self._paint()

    def _clear_copied(self) -> None:
        if self._copied_timer is not None:
            self._copied_timer.stop()
            self._copied_timer = None
        self.copied = False
        self.remove_class("-copied")


class _ValueWalker:
    """Filling the rows and walking them with the keyboard, for both layouts."""

    compact = False
    walking = False
    can_focus = False

    def compose(self) -> ComposeResult:
        for key, label, short in VALUE_FIELDS:
            row = ValueRow(key, short if self.compact else label, compact=self.compact)
            row.display = False
            yield row

    def on_mount(self) -> None:
        self._size_labels()

    def _name_project(self, instance: Optional[dict]) -> None:
        """Label the project row by what the server's provider calls it."""
        label, short = next(
            (label, short) for key, label, short in VALUE_FIELDS if key == "project"
        )
        if instance and calls_project_subscription(instance):
            label, short = _SUBSCRIPTION_LABELS
        for row in self.query(ValueRow):
            if row.field == "project":
                row.set_label(short if self.compact else label)
        self._size_labels()

    def _size_labels(self) -> None:
        """Widen the list's label column when a label does not fit it."""
        if self.compact:
            return
        rows = self.query(ValueRow)
        longest = max((cell_len(row.label) for row in rows), default=0)
        width = longest + 1 if longest >= _LABEL_WIDTH else None
        for row in rows:
            row._label_widget.styles.width = width

    def set_instance(self, instance: Optional[dict]) -> None:
        values = instance_values(instance)
        self._name_project(instance)
        for row in self.query(ValueRow):
            value = values.get(row.field)
            row.display = value is not None
            if value is not None and value != row.value:
                row.set_value(value)
        if self.walking and not self._visible_rows():
            self.leave()

    def _visible_rows(self) -> list[ValueRow]:
        return [row for row in self.query(ValueRow) if row.display]

    def begin_walk(self) -> bool:
        """Move the focus onto the first value; ``False`` when there is none."""
        rows = self._visible_rows()
        if not rows:
            return False
        self.walking = True
        if self.screen.focused not in rows:
            rows[0].focus()
        return True

    def action_step(self, offset: int) -> None:
        rows = self._visible_rows()
        focused = self.screen.focused
        if focused not in rows:
            return
        target = rows[max(0, min(len(rows) - 1, rows.index(focused) + offset))]
        target.focus()
        target.scroll_visible()

    def action_leave(self) -> None:
        self.leave()

    def leave(self) -> None:
        """End the walk and hand the focus back to the fleet table."""
        self.walking = False
        self.screen.query_one(InstanceTable).focus()

    def on_descendant_blur(self) -> None:
        # Moving between rows blurs one and focuses the next; only a focus
        # that ends up outside the rows ends the walk.
        self.call_after_refresh(self._end_walk_if_outside)

    def _end_walk_if_outside(self) -> None:
        if self.screen.focused not in self._visible_rows():
            self.walking = False


class FleetValues(_ValueWalker, VerticalScroll):
    """The values as a labelled list, in the fleet inspector (up and down)."""

    BINDINGS = [
        Binding("up", "step(-1)", tr("Previous value"), show=False),
        Binding("down", "step(1)", tr("Next value"), show=False),
        Binding("escape", "leave", tr("Back to the table"), show=False),
    ]


# The one-line form shows its values in this many columns when they fit,
# most columns first, and in as many lines as it may grow to.
_LINE_COLUMN_CHOICES = (4, 3, 2)
_LINE_MAX_LINES = 3


class FleetValueLine(_ValueWalker, LayoutRefitMixin, Grid):
    """The values as a short block under the table (left and right)."""

    compact = True

    def set_instance(self, instance: Optional[dict]) -> None:
        super().set_instance(instance)
        self.fit_columns()

    def on_resize(self) -> None:
        self.fit_columns()

    def _refit_for_layout(self) -> None:
        self.fit_columns()

    def fit_columns(self) -> None:
        """Use the most columns whose widest values fit the strip.

        When even two do not fit, the columns share the strip equally and cut
        long values with an ellipsis, so no value is ever beyond the edge.
        """
        rows = self._visible_rows()
        width = self.content_size.width
        if not rows or width <= 0:
            return
        self._mark_layout_fitted()
        needed = [cell_len(row.label) + 1 + cell_len(row.value) for row in rows]
        chosen = "-flexible"
        for count in _LINE_COLUMN_CHOICES:
            columns = [max(needed[start::count]) for start in range(min(count, len(needed)))]
            if sum(columns) + len(columns) - 1 <= width and ceil(len(rows) / count) <= _LINE_MAX_LINES:
                chosen = f"-columns-{count}"
                break
        for name in ("-columns-4", "-columns-3", "-columns-2", "-flexible"):
            self.set_class(name == chosen, name)

    BINDINGS = [
        Binding("left", "step(-1)", tr("Previous value"), show=False),
        Binding("right", "step(1)", tr("Next value"), show=False),
        Binding("escape", "leave", tr("Back to the table"), show=False),
    ]
