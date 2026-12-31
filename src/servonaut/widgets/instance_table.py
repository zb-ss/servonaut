"""Instance table widget for Servonaut v2.0."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from rich.cells import cell_len
from rich.text import Text
from textual.color import Color, ColorParseError

from servonaut.i18n import tr, trc
from servonaut.providers.descriptors import project_of, title_for
from servonaut.providers.rows import ssh_hints
from servonaut.utils.instance_resolver import display_name, is_contract_row, row_identity
from servonaut.services.shared_servers import fold_shared
from servonaut.widgets._layout_refit import LayoutRefitMixin
from servonaut.widgets.fleet_fields import field_label
from servonaut.widgets.redrawn_table import RedrawnTable

# What an empty cell shows.
_EMPTY = "-"


@dataclass(frozen=True)
class _Column:
    """One fleet-table column.

    Attributes:
        key: Column key, also used by ``get_column_index``: the name of the
            fact it shows, where it shows one (see ``fleet_fields``).
        label: Header text.
        max_width: Longest value shown in full; a longer one is cut short with
            an ellipsis (the detail panel below the table shows it whole).
            ``None`` for columns whose values are short by construction.
        optional: Left out while no row has a value for it.
    """

    key: str
    label: str
    max_width: Optional[int] = None
    optional: bool = False


def _fact(field_id: str, max_width: Optional[int] = None) -> _Column:
    """A column for one of the server's facts, headed by the fact's label."""
    return _Column(field_id, field_label(field_id), max_width)


# Every column is as wide as its longest value, up to its maximum, so short
# values leave room for the rest. Most important first: when the terminal is
# too narrow, the table scrolls sideways and the last columns are the ones
# out of view. The private address, the id, the key and the memory status are
# in the fleet inspector, not here.
COLUMNS: Sequence[_Column] = (
    _Column("index", "#"),
    _fact("name", max_width=32),
    _fact("state"),
    _fact("provider", max_width=24),
    _fact("public_ip", max_width=24),
    _fact("type", max_width=20),
    _fact("region", max_width=16),
    # SSH verify status — at-a-glance BW probe result badge. Shown once any
    # server has a result, so a fleet that never verifies keeps the room.
    _Column("ssh_check", "SSH", optional=True),
)

# When the room is short, columns give way in this order before the table
# scrolls. Region and Type are in the fleet inspector's Details, so they only
# give way while the inspector sits beside the table. The Name column then
# gives up width, never below the minimum (the full name is in the inspector
# or the value line). #, Name, State, Provider and Public IP never leave.
_GIVE_WAY_ORDER = ("ssh_check", "region", "type")
_NAME_MINIMUM = 16

# Shown in the table's bottom border while some columns are out of view.
SCROLL_HINT = tr("← → more columns")


def _fit(value: str, max_width: Optional[int]) -> Text:
    """*value* as plain text (never markup), cut to *max_width* with an ellipsis."""
    text = Text(value, no_wrap=True, end="")
    if max_width is not None and text.cell_len > max_width:
        text.truncate(max_width, overflow="ellipsis")
    return text


# Appended to the State cell of a row a refresh added or changed.
MARK_NEW = trc("fleet row mark", "new")


def mark_was(state: str) -> str:
    """The mark of a row whose state was *state* before the refresh."""
    return tr("was {state}", state=state)


# Marks one of the user's own servers that a team shares too.
_SHARED = trc("fleet row mark", "shared")
SHARED_MARK = f" · {_SHARED}"


def _name_cell(
    instance: dict, max_width: Optional[int], *, shared: bool = False, marked: bool = False,
) -> Text:
    """The Name cell: ``account/name`` when the provider has several accounts.

    The account part is dimmed so the server name stays the eye's anchor;
    a provider with a single account shows the plain name, as before. One of
    the user's own servers that a team shares too ends in a dim ``· shared``.
    """
    shown = display_name(instance)
    name = str(instance.get("name") or "")
    if shown == name and not shared:
        text = _fit(name or _EMPTY, max_width)
        if marked:
            text.stylize("bold")
        return text
    text = Text(no_wrap=True, end="", style="bold" if marked else "")
    if shown == name:
        text.append(name or _EMPTY)
    else:
        account, _, rest = shown.partition("/")
        text.append(f"{account}/", style="dim")
        text.append(rest)
    if shared:
        text.append(SHARED_MARK, style="dim")
    if max_width is not None and text.cell_len > max_width:
        text.truncate(max_width, overflow="ellipsis")
    return text


def _search_fields(
    instance: dict, shared_with: Sequence[str] = (), also: Sequence[str] = (),
) -> List[str]:
    """What the search box matches: name, type, id, provider, account and addresses.

    ``shared`` and the team's name match a team's server, and one of the
    user's own servers that a team shares too. A custom server keeps its
    host in both IP fields, so its hostname matches as well; a registered
    provider's server carries its host name as an SSH hint, and is found by
    its provider's full name and its project too.
    """
    fields = [
        instance.get("name"),
        instance.get("type"),
        instance.get("id"),
        instance.get("provider"),
        instance.get("account") if instance.get("account_qualified") else None,
        instance.get("public_ip"),
        instance.get("private_ip"),
        ssh_hints(instance).hostname,
        project_of(instance),
        title_for(instance) if is_contract_row(instance) else None,
        # Other names of the same server, such as a hidden hand-added entry's.
        *also,
    ]
    if instance.get("is_shared") is True:
        # The screens package imports this table, so the import waits.
        from servonaut.screens._fleet_filter import provider_label

        fields.append(provider_label(instance))
    if shared_with:
        fields.extend(["shared", _SHARED, *shared_with])
    return [str(value).lower() for value in fields if value]


def _marked_unreviewed(instance: dict) -> bool:
    """Whether the Provider cell of *instance* can say "(unreviewed)"."""
    from servonaut.connectors.registration import UNREVIEWED
    from servonaut.screens._fleet_filter import provider_label

    return is_contract_row(instance) and provider_label(instance).endswith(f" {UNREVIEWED}")


def _short_provider(instance: dict) -> str:
    """A connector's title without its mark, for a table without room for both."""
    from servonaut.connectors.registration import UNREVIEWED
    from servonaut.screens._fleet_filter import provider_label

    label = provider_label(instance)
    return label.removesuffix(f" {UNREVIEWED}") if is_contract_row(instance) else label


def _is_shown_word(query: str, instance: dict) -> bool:
    """Whether *query* is the server's provider or state in the words on screen.

    The provider matches from the start of one of its words. The state, as the
    table or its filter chip shows it, matches only as a whole: a search for
    ``run`` looks for names, and must not list every running server.
    """
    from servonaut.screens._fleet_filter import STATE_LABELS, provider_label, row_state, state_label

    if not query:
        return False
    states = (instance.get("state"), state_label(instance), STATE_LABELS[row_state(instance)])
    if query in {str(state or "").strip().lower() for state in states}:
        return True
    return f" {provider_label(instance).lower()}".find(f" {query}") >= 0


class InstanceTable(LayoutRefitMixin, RedrawnTable):
    """DataTable subclass for displaying EC2 instances."""

    ALLOW_SELECT = True

    def __init__(self) -> None:
        """Initialize instance table."""
        super().__init__(cursor_type="row")
        self._all_instances: List[dict] = []
        self._filtered_instances: List[dict] = []
        # id() of an own row -> the teams that share it too (see fold_shared).
        self._shared_by: Dict[int, List[str]] = {}
        self._also_known: Dict[str, List[str]] = {}
        # Whether the Provider column says the title alone, for lack of room.
        self._short_titles = False
        self._query = ""
        self._row_filter: Optional[Callable[[dict], bool]] = None
        # Row identity -> what the last refresh did to it (see ``set_marks``).
        self._marks: Dict[str, str] = {}
        self._shown_columns: List[_Column] = []
        # Which columns have given way, and the Name cap, for the room there is.
        self._given_way: frozenset = frozenset()
        self._name_cap: Optional[int] = None
        self.inspector_beside = False
        # The widths the whole fleet needs, until its rows or marks change; the
        # room the plan was last made for; and a redraw already queued.
        self._widths_cache: Optional[tuple[tuple, Dict[str, int]]] = None
        self._planned_for: Optional[tuple[int, bool]] = None
        self._redraw_queued = False
        self._setup_columns([column for column in COLUMNS if not column.optional])

    def _setup_columns(self, columns: Sequence[_Column]) -> None:
        """Add *columns*, each sized to its content (see ``COLUMNS``)."""
        for column in columns:
            self.add_column(column.label, key=column.key)
        self._shown_columns = list(columns)

    def on_resize(self) -> None:
        """Re-check the scroll hint: the view got wider or narrower."""
        self._mark_layout_fitted()
        self._sync_scroll_hint()
        self.replan()

    def _refit_for_layout(self) -> None:
        self._mark_layout_fitted()
        self._sync_scroll_hint()
        self.replan()

    def replan(self) -> None:
        """Fit the columns to the room there is now; redraw only when the plan changes.

        Cheap to call on every resize: nothing is measured while the room and
        the inspector's place are the ones the plan was made for.
        """
        room = (self.scrollable_content_region.width, self.inspector_beside)
        if room == self._planned_for:
            return
        self._planned_for = room
        before = self._short_titles
        plan = self._plan_columns()
        changed = plan != (self._given_way, self._name_cap) or before != self._short_titles
        self._short_titles = before
        if changed and not self._redraw_queued:
            self._redraw_queued = True
            self.call_after_refresh(self._run_queued_redraw)

    def _run_queued_redraw(self) -> None:
        self._redraw_queued = False
        self.redraw()

    def _wanted_columns(self) -> List[_Column]:
        """The columns this fleet shows when there is room for all of them."""
        return [
            column for column in COLUMNS
            if not column.optional
            or any(self._optional_cell(column.key, i) for i in self._all_instances)
        ]

    def _natural_widths(self, columns: Sequence[_Column]) -> Dict[str, int]:
        """The width each column takes for its longest value over the whole fleet, padding included.

        The columns keep the widths of every row, filtered out or not, so the
        plan must measure every row too. The result is kept until the rows or
        the marks change.
        """
        stamp = (id(self._all_instances), len(self._all_instances), len(self._marks),
                 self.cell_padding, tuple(column.key for column in columns))
        if self._widths_cache is not None and self._widths_cache[0] == stamp:
            return self._widths_cache[1]
        padding = 2 * self.cell_padding
        widths = {column.key: cell_len(column.label) for column in columns}
        for index, instance in enumerate(self._all_instances):
            cells = self._row_cells(index, instance, name_cap=None)
            for column in columns:
                cell = cells[column.key]
                text = Text.from_markup(cell) if isinstance(cell, str) else cell
                widths[column.key] = max(widths[column.key], text.cell_len)
        measured = {key: width + padding for key, width in widths.items()}
        self._widths_cache = (stamp, measured)
        return measured

    def _plan_columns(self) -> tuple[frozenset, Optional[int]]:
        """Which columns give way, and the Name cap, so the table needs no sideways scroll."""
        available = self.scrollable_content_region.width
        columns = self._wanted_columns()
        if available <= 0 or not columns:
            return self._given_way, self._name_cap
        widths = self._natural_widths(columns)
        total = sum(widths.values())
        # "(unreviewed)" is there in full or not at all, and goes before any
        # column or name gives way: the inspector, the filter chip and every
        # question keep it.
        self._short_titles = total > available and "provider" in widths
        if self._short_titles:
            total -= widths["provider"] - self._short_provider_width()
        wanted = {column.key for column in columns}
        given_way = set()
        for key in _GIVE_WAY_ORDER:
            if total <= available:
                break
            if key in wanted and (key == "ssh_check" or self.inspector_beside):
                given_way.add(key)
                total -= widths[key]
        cap = None
        if total > available and "name" in wanted:
            content = widths["name"] - 2 * self.cell_padding
            cap = max(_NAME_MINIMUM, content - (total - available))
            if cap >= content:
                cap = None
        return frozenset(given_way), cap

    def _short_provider_width(self) -> int:
        """The Provider column's width with every title alone, padding included."""
        column = next(column for column in COLUMNS if column.key == "provider")
        longest = max(
            (_fit(_short_provider(row), column.max_width).cell_len for row in self._all_instances),
            default=0,
        )
        return max(cell_len(column.label), longest) + 2 * self.cell_padding

    def _sync_scroll_hint(self) -> None:
        """Say so in the bottom border while columns are out of view."""
        hidden = self.virtual_size.width > self.scrollable_content_region.width
        self.border_subtitle = SCROLL_HINT if hidden else ""

    def _update_dimensions(self, *args: Any, **kwargs: Any) -> None:
        """Size the columns and redraw stale rows (``RedrawnTable``), then re-check the scroll hint.

        The hint is synced on every call, also when no width changed.
        """
        super()._update_dimensions(*args, **kwargs)
        self._sync_scroll_hint()

    def populate(self, instances: List[dict]) -> None:
        """Populate table with instances.

        A team's shared server that is also one of the user's own is listed
        once, as the user's own row marked as shared. The search and the row
        filter stay applied, and the cursor stays on its server (or, when
        that server is gone, on the row at the same place).

        Args:
            instances: List of instance dictionaries.
        """
        previous = self._cursor_anchor()
        self._all_instances, self._shared_by = fold_shared(instances)
        self._widths_cache = None
        self._apply_filters()
        self._refresh_table()
        self._restore_cursor(previous)

    def _shared_with(self, instance: dict) -> List[str]:
        """The teams sharing *instance*: its own team, or the teams sharing an own row."""
        if instance.get("is_shared") is True:
            return [str(instance.get("team_name") or instance.get("team_slug") or "")]
        return self._shared_by.get(id(instance), [])

    def filter(
        self, query: str, row_filter: Optional[Callable[[dict], bool]] = None,
    ) -> None:
        """Filter table rows by query string and an optional row predicate.

        Case-insensitive substring match on name, type, id, provider and,
        when the provider has several accounts, the account label — so
        ``prod/`` lists that account's servers. The provider and the state
        match in the words on screen too (see ``_is_shown_word``).
        *row_filter* narrows the matches further (the screen's state and
        provider chips).

        Args:
            query: Search query string.
            row_filter: Keeps only the rows it returns True for.
        """
        previous = self._cursor_anchor()
        self._query = query
        self._row_filter = row_filter
        self._apply_filters()
        self._refresh_table()
        self._restore_cursor(previous)

    def searched_rows(self) -> List[dict]:
        """The rows the search text lets through, before any row filter."""
        return [row for row in self._all_instances if self._matches_query(row)]

    def _matches_query(self, inst: dict) -> bool:
        if not self._query:
            return True
        query_lower = self._query.lower()
        return any(
            query_lower in value
            for value in _search_fields(
                inst, self._shared_with(inst), self._also_known.get(row_identity(inst) or "", ()),
            )
        ) or query_lower in display_name(inst).lower() or _is_shown_word(query_lower.strip(), inst)

    def _apply_filters(self) -> None:
        keep = self._row_filter
        self._filtered_instances = [
            inst for inst in self._all_instances
            if self._matches_query(inst) and (keep is None or keep(inst))
        ]

    def set_also_known(self, names: Dict[str, List[str]]) -> None:
        """More names the search finds a server by, keyed by ``row_identity``."""
        self._also_known = dict(names)

    def configure_filters(
        self, query: str, row_filter: Optional[Callable[[dict], bool]],
    ) -> None:
        """Set the search and row filter the next ``populate`` applies, without redrawing."""
        self._query = query
        self._row_filter = row_filter

    def set_marks(self, marks: Dict[str, str], *, redraw: bool = True) -> None:
        """Mark servers a refresh added (``MARK_NEW``) or changed (``mark_was``).

        Keyed by ``row_identity``. Pass ``{}`` to clear them. Unless *redraw* is
        False the rows redraw now, with the cursor kept.
        """
        if marks == self._marks:
            return
        self._marks = dict(marks)
        self._widths_cache = None
        if redraw:
            self.redraw()

    def _cursor_anchor(self) -> tuple[Optional[str], int]:
        """The selected server's id and row, to put the cursor back after a redraw."""
        selected = self.get_selected_instance()
        return (row_identity(selected) if selected else None), self.cursor_row

    def _restore_cursor(self, anchor: tuple[Optional[str], int]) -> None:
        """Move the cursor back to its server, else to the nearest row."""
        instance_id, row = anchor
        if not self._filtered_instances:
            return
        target = min(max(row, 0), len(self._filtered_instances) - 1)
        if instance_id:
            target = next(
                (
                    index for index, inst in enumerate(self._filtered_instances)
                    if row_identity(inst) == instance_id
                ),
                target,
            )
        self.move_cursor(row=target, animate=False)

    def redraw(self) -> None:
        """Re-render the rows from ``_filtered_instances``, keeping the cursor.

        The active filter is preserved and the cursor row restored, so a
        background change never yanks the selection to the top. A no-op when
        the table is empty.
        """
        self._widths_cache = None
        if not self._filtered_instances:
            return
        saved_row = self.cursor_row
        self._refresh_table()
        try:
            if 0 <= saved_row < len(self._filtered_instances):
                self.move_cursor(row=saved_row)
        except Exception:
            pass

    def get_selected_instance(self) -> Optional[dict]:
        """Get the currently selected instance.

        Returns:
            Instance dictionary for selected row, or None if no selection.
        """
        if not self._filtered_instances:
            return None

        cursor_row = self.cursor_row
        if cursor_row < 0 or cursor_row >= len(self._filtered_instances):
            return None

        return self._filtered_instances[cursor_row]

    def get_selected_field(self, field: str) -> Optional[str]:
        """Get a specific field value from the selected instance.

        Args:
            field: Field key (e.g. 'public_ip', 'private_ip', 'name', 'id').

        Returns:
            Field value string, or None if no selection or field is empty.
        """
        instance = self.get_selected_instance()
        if not instance:
            return None
        value = instance.get(field, '') or ''
        return value if value else None

    def _refresh_table(self) -> None:
        """Refresh table display with current filtered instances."""
        # Judged on the whole fleet, not the filtered rows, so a search does
        # not make an optional column come and go.
        self._given_way, self._name_cap = self._plan_columns()
        self._planned_for = (self.scrollable_content_region.width, self.inspector_beside)
        columns = [c for c in self._wanted_columns() if c.key not in self._given_way]
        # The columns are rebuilt every time: a column left in place keeps the
        # widest width it ever had (a mark that has expired, a long name that
        # is gone), which would bring the sideways scroll back.
        self.clear(columns=True)
        self._setup_columns(columns)
        for idx, instance in enumerate(self._filtered_instances):
            cells = self._row_cells(idx, instance)
            self.add_row(*(cells[column.key] for column in columns))

    def _row_cells(
        self, idx: int, instance: dict, *, name_cap: Optional[int] = -1,
    ) -> Dict[str, Any]:
        """Every column's cell for one server, by column key."""
        # The screens package imports this table, so the import waits.
        from servonaut.screens._fleet_filter import provider_label, state_label

        limits = {column.key: column.max_width for column in COLUMNS}
        cap = self._name_cap if name_cap == -1 else name_cap
        if cap is not None:
            limits["name"] = cap

        def plain(key: str, value: Any) -> Text:
            return _fit(str(value or "") or _EMPTY, limits[key])

        state = state_label(instance)
        coloured = self._colorize_state(state)
        return {
            "index": str(idx + 1),
            "name": self._tinted(_name_cell(
                instance, limits["name"], shared=id(instance) in self._shared_by,
                marked=row_identity(instance) in self._marks,
            ), instance),
            # A state without a colour is provider text: never read as markup.
            "state": self._state_cell(instance, coloured, plain("state", state), state),
            # The full title while the widths are measured (``name_cap`` None).
            "provider": self._provider_cell(
                instance, limits["provider"], short=self._short_titles and name_cap == -1,
            ),
            "public_ip": plain("public_ip", instance.get("public_ip")),
            "type": plain("type", instance.get("type")),
            "region": plain("region", instance.get("region")),
            "ssh_check": self._ssh_verify_cell(instance),
        }

    def _provider_cell(self, instance: dict, limit: Optional[int], *, short: bool) -> Text:
        """The Provider cell; a title that carries its mark is never cut mid-mark."""
        from servonaut.screens._fleet_filter import provider_label

        if short:
            return _fit(_short_provider(instance) or _EMPTY, limit)
        if _marked_unreviewed(instance):
            limit = None
        return _fit(provider_label(instance) or _EMPTY, limit)

    def _state_cell(self, instance: dict, coloured: str, plain_cell: Text, state: str) -> Any:
        """The State cell, followed by what the last refresh did to the server."""
        cell = coloured if coloured != state else plain_cell
        mark = self._marks.get(row_identity(instance) or "")
        if not mark:
            return cell
        text = Text.from_markup(cell) if isinstance(cell, str) else cell.copy()
        text.append(f" {mark}", style="dim")
        return self._tinted(text, instance)

    def _tinted(self, text: Text, instance: dict) -> Text:
        """*text* on a faint row tint when a refresh added or changed the server.

        The tint blends the theme's success (new) or warning (changed) colour
        into its background; a theme whose colours are not plain values (the
        terminal-colour themes) keeps just the bold name and the note.
        """
        mark = self._marks.get(row_identity(instance) or "")
        if not mark:
            return text
        token = "success" if mark == MARK_NEW else "warning"
        try:
            colours = self.app.get_css_variables()
            tint = Color.parse(colours[token]).blend(Color.parse(colours["background"]), 0.8)
        except (KeyError, ColorParseError):
            return text
        text.stylize(f"on {tint.hex}")  # not-ui: style
        return text

    def _optional_cell(self, key: str, instance: dict) -> Optional[str]:
        """The cell an optional column shows for *instance*, or None if nothing."""
        if key == "ssh_check":
            from servonaut.utils.formatting import format_ssh_verify_state

            cell = self._ssh_verify_cell(instance)
            return None if cell == format_ssh_verify_state(None, None) else cell
        return None

    def _ssh_verify_cell(self, instance: dict) -> str:
        """Return Rich-markup badge for the SSH verify status column.

        Delegates to :func:`format_ssh_verify_state` so the formatter is the
        single source of truth for badge text / colour.
        """
        from servonaut.utils.formatting import format_ssh_verify_state
        return format_ssh_verify_state(
            instance.get("ssh_verify_status"),
            instance.get("ssh_verified_at"),
            compact=True,
        )

    def _colorize_state(self, state: str) -> str:
        """Add color markup to instance state.

        Args:
            state: Instance state string.

        Returns:
            Colorized state string with markup.
        """
        state_colors = {
            'running': '[green]running[/green]',
            'stopped': '[red]stopped[/red]',
            'stopping': '[yellow]stopping[/yellow]',
            'pending': '[cyan]pending[/cyan]',
            'terminated': '[dim]terminated[/dim]',
            'deleting': '[dim]deleting[/dim]',
        }
        return state_colors.get(state, state)
