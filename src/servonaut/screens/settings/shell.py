"""Settings shell — master/detail side-menu screen.

A left nav rail of grouped category buttons + a content pane that shows ONLY
the selected panel. Panels are built and mounted LAZILY — on first selection —
via registry factories, each wrapped in a per-panel try/except so one broken
panel can't break the screen. Switching toggles ``display`` and the
``--active`` nav class. A search box filters nav buttons by title + keywords
(nav buttons come from static spec metadata, so search works for panels that
have never been built), and an unsaved-changes guard intercepts panel switches
and back.

Why lazy: mounting all panels up front cost ~4 s before the screen could
paint. Each ``mount()`` re-applies the stylesheet against a growing widget
tree, so 24 panels (~1100 widgets) was far more than 24× the cost of one —
and 23 of them were mounted only to be hidden immediately. Building on demand
restores the laziness the registry's factories were already written for.
"""

from __future__ import annotations

import logging
from typing import Dict, Iterable, List, Optional, Tuple

from rich.cells import cell_len

from servonaut.connectors import registration
from servonaut.connectors.registration import UNREVIEWED
from servonaut.connectors.store import ORIGIN_FOLDER
from servonaut.utils.markup import escape_markup as escape, literal
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widget import AwaitMount, Widget
from textual.widgets import Button, Footer, Input, Static

from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._footer_fit import fit_footer
from servonaut.screens.settings.base import SettingsPanel
from servonaut.screens.settings.registry import PANELS, PanelSpec, with_connector_pages
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.action_button import action_label
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.sidebar_section import SidebarSection
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

logger = logging.getLogger(__name__)


class DiscardChangesModal(ButtonKeysMixin, ModalScreen[bool]):
    """Tiny confirm modal: discard unsaved changes in a panel and proceed.

    Returns ``True`` (discard + proceed) or ``False`` (stay) via ``dismiss``.
    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        Binding("d", "press_button('discard-confirm')", tr("Discard"), show=False),
    ]
    AUTO_FOCUS = "#discard-cancel"

    def __init__(self, panel_title: str) -> None:
        super().__init__(classes="dialog-screen")
        self._panel_title = panel_title

    def compose(self) -> ComposeResult:
        """Compose the discard-changes prompt."""
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Unsaved changes"), id="discard-title"),
            body=DialogBody(
                Static(
                    # TRANSLATORS: {panel} is the title of a settings page
                    escape(tr("Discard unsaved changes in {panel}?", panel=self._panel_title)),
                    id="discard-message",
                ),
            ),
            actions=DialogActions(
                Button(tr("Keep editing"), variant="default", id="discard-cancel"),
                Button(action_label(tr("Discard"), "d"), variant="warning", id="discard-confirm"),
                id="discard-buttons",
            ),
            id="discard-box",
            size="compact",
            severity="warning",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Resolve the modal based on the chosen button."""
        self.dismiss(event.button.id == "discard-confirm")

    def action_cancel(self) -> None:
        """Escape = keep editing."""
        self.dismiss(False)


# What a name in the category list has room for, at its width of 28 columns.
_NAV_LABEL_COLUMNS = 20


class _SettingsSection(SidebarSection):
    """Settings categories participate in ordinary content Tab traversal."""

    def on_mount(self) -> None:
        header = self.query_one("Button.section-header", Button)
        header.can_focus = True
        header.tooltip = self._title


class SettingsScreen(ButtonKeysMixin, WorkspaceScreen):
    """Master/detail settings editor with per-panel save + unsaved guard."""

    AUTO_FOCUS = "#settings-search"

    CHAT_REFLOW = True
    # Leave room for the contextual category rail beside the settings panel.
    CHAT_MIN_CONTENT_WIDTH = 70
    # Stack form labels and actions according to the remaining content space.
    CONTENT_NARROW_WIDTH = 95

    # Keep terminal breakpoints consistent with the other workspace screens.
    # Form/action stacking follows ``-content-narrow``; below 40 rows trim padding.
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (120, "-wide")]
    VERTICAL_BREAKPOINTS = [(0, "-short"), (40, "-tall")]

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("ctrl+f", "focus_search", tr("Search"), show=True),
        Binding("ctrl+s", "save_panel", tr("Save"), show=True),
    ]

    # Footer shortcuts, most useful first; the rest go when the row is full.
    FOOTER_PRIORITY = ("back", "save_panel", "choose", "new_theme", "focus_search")

    @property
    def active_bindings(self):
        """Active bindings, with the footer kept to the shortcuts that fit."""
        return fit_footer(
            super().active_bindings, self, self.FOOTER_PRIORITY, include_widgets=True,
        )

    def on_resize(self) -> None:
        self.refresh_bindings()

    def on_descendant_focus(self) -> None:
        # The footer is fitted to the focused widget's shortcuts as well.
        self.call_after_refresh(self.refresh_bindings)

    def __init__(
        self, initial_panel: Optional[str] = None, *, add_account: bool = False,
    ) -> None:
        """Create the screen.

        Args:
            initial_panel: ``PanelSpec.id`` to open on, e.g. ``"ai_provider"``.
                ``None`` or an unknown id opens the first category.
            add_account: Open a connector page with the form for a new account.
        """
        super().__init__()
        # panel_id -> mounted SettingsPanel (only successfully-built panels).
        self._panels: Dict[str, SettingsPanel] = {}
        # panel_id -> the mounted widget shown for it: the panel itself, or an
        # "unavailable" placeholder when its factory raised. Drives display
        # toggling; _panels stays panels-only so the dirty guard never sees a
        # placeholder.
        self._content_of: Dict[str, Widget] = {}
        self._active_id: Optional[str] = None
        # group name -> its collapsible SidebarSection, and panel id -> group.
        self._sections: Dict[str, SidebarSection] = {}
        # The built-in pages; on_mount adds those of the added connectors.
        self._use_specs(PANELS)
        self._initial_panel: Optional[str] = initial_panel
        self._add_account = add_account
        # The pages without those of connectors; None until mounted.
        self._base_specs: Optional[List[PanelSpec]] = None
        # A first-field focus that found every field still disabled: the
        # panel, what had focus then, and the request's keep_user_focus.
        # Finished when the panel's fields are ready, unless focus moved or a
        # search started meanwhile.
        self._focus_when_ready: Optional[Tuple[SettingsPanel, Optional[Widget], bool]] = None
        self._following = False

    def _use_specs(self, specs: List[PanelSpec]) -> None:
        self._specs = list(specs)
        self._group_of: Dict[str, str] = {spec.id: spec.group for spec in specs}
        self._spec_of: Dict[str, PanelSpec] = {spec.id: spec for spec in specs}

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        """Compose the nav rail + search + content switcher."""
        yield SafeHeader()
        yield WorkspaceControls(tr("Settings"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Horizontal(id="settings-body", classes="workspace-content"):
                with Vertical(id="settings-nav") as navigation:
                    navigation.border_title = tr("Categories")
                    yield Button(tr("‹ Back"), id="settings-back")
                    yield Input(placeholder=tr("Search settings…"), id="settings-search")
                    yield Static(
                        tr("No matching settings. Try another search."),
                        id="settings-search-empty",
                        markup=False,
                    )
                    yield Button(tr("Clear search"), id="settings-search-clear")
                    yield VerticalScroll(id="settings-nav-list", can_focus=False)
                    yield Static(
                        tr("Save each category separately."),
                        id="settings-nav-note",
                        markup=False,
                    )
                yield Vertical(id="settings-content")
        yield Footer()

    def on_mount(self) -> None:
        """Mount the initial panel, then build the nav around the one it chose."""
        self._base_specs = list(self._spec_of.values())
        self._use_specs(with_connector_pages(self._base_specs, self.app))
        if self._initial_panel not in self._spec_of:
            if (self._initial_panel or "").startswith("connector_"):
                self._say_gone()
            self._initial_panel = None
        # Panels first: the nav expands the group of the panel that actually
        # opened, which differs from the requested one if that panel failed.
        self._mount_panels()
        if self._add_account and self._initial_panel == self._active_id:
            panel = self._panels.get(self._active_id or "")
            if hasattr(panel, "add_when_loaded"):
                panel.add_when_loaded = True
        self._build_nav()
        # Nav buttons live inside SidebarSections that mount asynchronously, so
        # the initial _set_nav_active (during _mount_panels) can run before the
        # active button exists. Re-assert the highlight once everything settled.
        if self._active_id is not None:
            self.call_after_refresh(self._set_nav_active, self._active_id)
        # Opened on a named panel: start in its form rather than the search box.
        if self._initial_panel is not None and self._initial_panel == self._active_id:
            self._focus_first_field(self._initial_panel, keep_user_focus=True)
        self.query_one("#settings-search-empty").display = False
        self.query_one("#settings-search-clear").display = False

    async def on_screen_resume(self, _event: events.ScreenResume) -> None:
        """Refresh the active panel after a pushed management screen closes."""
        await self._follow_connectors()
        current = self._current_panel()
        # A page built just now reads everything as it mounts.
        if current is not None and current._loaded:
            current.refresh_external_state()

    def refresh_after_demo_toggle(self) -> None:
        """Let every mounted panel re-show its identifiers for the new mode."""
        for panel_id, panel in self._panels.items():
            try:
                panel.refresh_after_demo_toggle()
            except Exception as exc:  # noqa: BLE001 — one panel must not block the rest
                logger.warning("Demo toggle refresh failed on panel %s: %s", panel_id, exc)

    def _build_nav(self) -> List[AwaitMount]:
        """Mount one collapsible :class:`SidebarSection` per group.

        Groups appear as contiguous runs in ``PANELS``. Only the group holding
        the active panel (set by :meth:`_mount_panels`, which runs first)
        starts expanded; the rest start collapsed so the rail stays compact,
        mirroring the main sidebar.
        Search re-expands groups that contain matches (see :meth:`_apply_filter`).
        """
        nav = self.query_one("#settings-nav-list", VerticalScroll)
        # Preserve PANELS order while grouping.
        ordered_groups: list[str] = []
        buttons_by_group: Dict[str, list[Button]] = {}
        for spec in self._specs:
            if spec.group not in buttons_by_group:
                buttons_by_group[spec.group] = []
                ordered_groups.append(spec.group)
            # Preview features get a dim "· preview" tag so the not-yet-live
            # state is signalled before the user even opens the panel.
            name, tip = spec.title, spec.title
            entry = spec.connector
            if entry is not None and entry.record.origin == ORIGIN_FOLDER:
                tip = f"{spec.title} {UNREVIEWED}"
                if cell_len(tip) <= _NAV_LABEL_COLUMNS:
                    name = tip
            label = escape(name)
            if spec.preview:
                label = tr("{panel} [dim]· preview[/dim]", panel=label)
            buttons_by_group[spec.group].append(
                Button(
                    label,
                    id=f"navbtn_{spec.id}",
                    classes="settings-nav-btn",
                    # Literal: a tooltip reads a plain text as markup.
                    tooltip=literal(
                        tr("{panel} (preview)", panel=spec.title) if spec.preview else tip
                    ),
                )
            )
        open_group = self._group_of.get(self._active_id or "", ordered_groups[0])
        mounts: List[AwaitMount] = []
        for index, group in enumerate(ordered_groups):
            section = _SettingsSection(
                group,
                *buttons_by_group[group],
                section_id=f"settings_sec_{index}",
                collapsed=group != open_group,
            )
            self._sections[group] = section
            mounts.append(nav.mount(section))
        return mounts

    def _mount_panels(self) -> None:
        """Build + show only the initial panel; the rest mount on first use.

        Tries the requested initial panel first, then walks ``PANELS`` in order
        and stops at the first one that builds, so a broken leading panel still
        falls through to the next (its placeholder is mounted by
        :meth:`_ensure_content`, as before). Every other panel is deferred to
        :meth:`_ensure_content` on first selection — see the module docstring
        for why mounting all of them here was the wrong trade.
        """
        candidates = [spec.id for spec in self._specs]
        if self._initial_panel is not None:
            candidates.insert(0, self._initial_panel)
        for panel_id in candidates:
            self._ensure_content(panel_id)
            panel = self._panels.get(panel_id)
            if panel is None:
                continue  # factory raised — try the next one for the initial view
            panel.display = True
            self._active_id = panel_id
            self._set_nav_active(panel_id)
            return

    def _ensure_content(self, panel_id: str) -> Optional[Widget]:
        """Return the mounted widget for *panel_id*, building it on first use.

        Idempotent and cached: a panel is only ever constructed once, so
        revisiting a panel is a pure ``display`` toggle with no rebuild cost.
        Newly built widgets are mounted hidden — the caller owns visibility.

        A factory that raises (panel not built / broken) mounts an
        "unavailable" placeholder in its place so one bad panel never breaks
        the screen; the failure is cached too, so a broken factory is not
        retried on every click.

        Args:
            panel_id: A ``PanelSpec.id`` from the registry.

        Returns:
            The mounted panel, the placeholder standing in for a broken one, or
            ``None`` when *panel_id* is not a known panel.
        """
        existing = self._content_of.get(panel_id)
        if existing is not None:
            return existing
        spec = self._spec_of.get(panel_id)
        if spec is None:
            return None

        content = self.query_one("#settings-content", Vertical)
        try:
            widget: Widget = spec.factory()()
        except Exception as exc:
            logger.error("Settings panel %s failed to build: %s", spec.id, exc)
            widget = Static(
                # TRANSLATORS: {panel} is the title of a settings page
                escape(tr("⚠ {panel}: unavailable", panel=spec.title)),
                id=f"placeholder_{spec.id}",
                classes="settings-panel panel-unavailable",
            )
        else:
            self._panels[spec.id] = widget  # type: ignore[assignment]

        widget.display = False
        content.mount(widget)
        self._content_of[panel_id] = widget
        return widget

    # ------------------------------------------------------------------
    # Navigation + switching
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle nav button clicks (panel Save buttons are handled in-panel)."""
        button_id = event.button.id or ""
        if button_id == "settings-back":
            event.stop()
            self.action_back()
            return
        if button_id == "settings-search-clear":
            event.stop()
            self.query_one("#settings-search", Input).value = ""
            self.action_focus_search()
            return
        if not button_id.startswith("navbtn_"):
            return
        event.stop()
        target_id = button_id[len("navbtn_"):]
        self._request_switch(target_id)

    def show_panel(self, panel_id: str) -> None:
        """Open *panel_id* from elsewhere in the app and focus its first field.

        The unsaved-changes prompt applies as it does to a nav click.
        """
        if panel_id.startswith("connector_") and panel_id not in self._spec_of:
            self.show_connector(panel_id)
        elif panel_id == self._active_id:
            self._focus_first_field(panel_id)
        else:
            self._request_switch(panel_id, focus_field=True)

    def _request_switch(self, target_id: str, *, focus_field: bool = False) -> None:
        """Switch to *target_id*, guarding unsaved changes in the current panel.

        Validity is checked against the static spec catalog, not ``_panels`` —
        with lazy mounting a valid target legitimately has no instance yet.
        """
        if target_id == self._active_id or target_id not in self._spec_of:
            return
        current = self._current_panel()
        if current is not None and current.has_unsaved_changes():
            self.app.push_screen(
                DiscardChangesModal(current.TITLE),
                lambda discard: self._after_guard(discard, current, target_id, focus_field),
            )
            return
        self._switch_and_focus(target_id, focus_field)

    def _after_guard(
        self, discard: bool, current: SettingsPanel, target_id: str, focus_field: bool
    ) -> None:
        """Resume a guarded switch once the discard modal resolves."""
        if not discard:
            return
        current.discard()
        self._switch_and_focus(target_id, focus_field)

    def _switch_and_focus(self, target_id: str, focus_field: bool) -> None:
        self._switch_to(target_id)
        if focus_field:
            self._focus_first_field(target_id)

    def _focus_first_field(self, panel_id: str, *, keep_user_focus: bool = False) -> None:
        """Focus the first field of *panel_id* once its form has been laid out.

        With *keep_user_focus*, a focus or search the user started meanwhile stays.
        """
        panel = self._panels.get(panel_id)
        if panel is not None:
            panel.call_after_refresh(self._focus_panel_field, panel, keep_user_focus)

    def _focus_panel_field(self, panel: SettingsPanel, keep_user_focus: bool) -> None:
        # The screen may have been left again before the form was laid out.
        search = next(iter(self.query("#settings-search").results(Input)), None)
        if search is None or self.is_being_dismantled() or panel.PANEL_ID != self._active_id:
            return
        if keep_user_focus:
            if self.focused not in (None, search) or search.value:
                return
        if self.focused is not None and panel in self.focused.ancestors:
            return
        # Reading (DOM) order, not the focus chain's: that order follows where the
        # last layout put each widget, which lags a panel refitting itself to the
        # terminal's width, so the first field would depend on timing.
        focusable = set(self.focus_chain)
        for body in panel.query(".panel-body"):
            field = next((widget for widget in body.query("*") if widget in focusable), None)
            if field is not None:
                field.focus(scroll_visible=not panel.keeps_its_top())
                return
        if panel.fields_loading():
            self._focus_when_ready = (panel, self.focused, keep_user_focus)

    def on_settings_panel_fields_ready(self, event: SettingsPanel.FieldsReady) -> None:
        """Finish a first-field focus that had to wait for the panel to load."""
        pending = self._focus_when_ready
        if pending is None or pending[0] is not event.panel:
            return
        self._focus_when_ready = None
        event.panel.call_after_refresh(self._focus_field_when_ready, *pending)

    def _focus_field_when_ready(
        self, panel: SettingsPanel, focused_then: Optional[Widget], keep_user_focus: bool
    ) -> None:
        # A focus the user moved, or a search they typed, while the panel loaded stays.
        search = next(iter(self.query("#settings-search").results(Input)), None)
        if self.focused is focused_then and not (search is not None and search.value):
            self._focus_panel_field(panel, keep_user_focus)

    def _switch_to(self, target_id: str) -> None:
        """Hide the current panel, show *target_id*, update nav highlight.

        Builds *target_id* on first visit (see :meth:`_ensure_content`), so the
        first switch to a panel costs its mount and every later one is a plain
        ``display`` toggle.
        """
        widget = self._ensure_content(target_id)
        if widget is None:
            return
        # Hide by mounted widget, not _current_panel(), so an active
        # "unavailable" placeholder is hidden too.
        current = self._content_of.get(self._active_id or "")
        if current is not None:
            current.display = False
        widget.display = True
        self._active_id = target_id
        self._set_nav_active(target_id)
        # Keep only the active group expanded (sections are mounted by now, so
        # the chevron updates correctly). Skip while searching — the filter owns
        # section state then.
        if not self._search_query():
            self._apply_default_collapse()

    def _set_nav_active(self, target_id: str) -> None:
        """Move the ``--active`` class to the *target_id* nav button.

        When not filtering, keep only the active panel's group expanded so the
        active item is always visible (mirrors the main sidebar). During a
        search, leave section state to :meth:`_apply_filter`.
        """
        for button in self.query(".settings-nav-btn"):
            button.remove_class("--active")
        try:
            self.query_one(f"#navbtn_{target_id}", Button).add_class("--active")
        except Exception:
            pass
        spec = self._spec_of.get(target_id)
        if spec is not None:
            for controls in self.query(WorkspaceControls):
                controls.set_context(tr("Settings › {panel}", panel=spec.title))

    def _search_query(self) -> str:
        """Current lowercased search text, or ``""`` if the box is empty/absent."""
        try:
            return self.query_one("#settings-search", Input).value.strip().lower()
        except Exception:
            return ""

    def _apply_default_collapse(self) -> None:
        """Show every section; expand only the active panel's group."""
        active_group = self._group_of.get(self._active_id or "", "")
        for group, section in self._sections.items():
            section.display = True
            section.collapsed = group != active_group

    # ------------------------------------------------------------------
    # Connectors that were added, changed or removed meanwhile
    # ------------------------------------------------------------------

    @staticmethod
    def _connector_entries(specs: Iterable[PanelSpec]) -> Dict[str, object]:
        return {spec.id: spec.connector for spec in specs if spec.connector is not None}

    async def _follow_connectors(self) -> None:
        """Bring the connector pages in line with what is installed now.

        A page that changed is built again; what was typed into its account form
        is put back. For a connector that is gone, the person is told that the
        form was not saved.
        """
        if self._base_specs is None or self._following:
            return
        specs = with_connector_pages(self._base_specs, self.app)
        before = self._connector_entries(self._specs)
        after = self._connector_entries(specs)
        if before == after and list(before) == list(after):
            return
        self._following = True
        try:
            await self._rebuild_connector_pages(specs, before, after)
        finally:
            self._following = False

    async def _rebuild_connector_pages(
        self, specs: List[PanelSpec], before: Dict[str, object], after: Dict[str, object],
    ) -> None:
        active = self._active_id
        titles = {spec.id: spec.title for spec in self._specs}
        typed = switch = None
        for panel_id, entry in before.items():
            if after.get(panel_id) == entry:
                continue
            panel = self._panels.pop(panel_id, None)
            content = self._content_of.pop(panel_id, None)
            form = panel.typed_form() if hasattr(panel, "typed_form") else None
            enabled = panel.unsaved_switch() if hasattr(panel, "unsaved_switch") else None
            if panel_id not in after:
                if form is not None:
                    self._warn(tr(
                        "{provider} was removed. What you typed into its account form "
                        "wasn't saved.", provider=titles[panel_id],
                    ))
                elif enabled is not None:
                    self._warn(tr(
                        "{provider} was removed. Your change to its settings wasn't saved.",
                        provider=titles[panel_id],
                    ))
            elif panel_id == active:
                typed, switch = form, enabled
            elif form is not None:
                self._warn(tr(
                    "{provider} changed. What you typed into its account form wasn't saved.",
                    provider=titles[panel_id],
                ))
            if content is not None:
                await content.remove()
        self._use_specs(specs)
        nav = self.query_one("#settings-nav-list", VerticalScroll)
        await nav.remove_children()
        self._sections.clear()
        for mounted in self._build_nav():
            await mounted  # a section queries its header as it mounts
        if active not in self._content_of:
            fallback = active if active in self._spec_of else "aws"
            if fallback not in self._spec_of:
                fallback = self._specs[0].id
            self._active_id = None
            self._switch_to(fallback)
            panel = self._panels.get(fallback)
            if hasattr(panel, "restore_when_loaded"):  # it says what it put back
                panel.restore_when_loaded = typed
                panel.switch_when_loaded = switch
        self.call_after_refresh(self._set_nav_active, self._active_id)
        if query := self._search_query():
            self.call_after_refresh(self._apply_filter, query)

    def _say_gone(self) -> None:
        """A connector page was asked for that there is none of."""
        if any(item.code == "list_unreadable" for item in registration.problems()):
            # Then nothing is known about it, so it may well be installed.
            self._warn(tr(
                "The list of installed connectors can't be read. Fix or remove {file}.",
                file="~/.servonaut/connectors/installed.json",
            ))
        else:
            self._warn(tr("This connector is not installed any more."))

    def _warn(self, message: str) -> None:
        self.app.notify(message, severity="warning", timeout=10, markup=False)

    def show_connector(self, panel_id: str, add_account: bool = False) -> None:
        """Open the page of a connector, which may have been added just now."""
        self.run_worker(
            self._show_connector(panel_id, add_account), group="settings_connector",
            exit_on_error=False,
        )

    async def _show_connector(self, panel_id: str, add_account: bool) -> None:
        await self._follow_connectors()
        if panel_id not in self._spec_of:
            self._say_gone()
            return
        if panel_id != self._active_id:
            self._request_switch(panel_id, focus_field=not add_account)
        if not add_account or panel_id != self._active_id:
            return  # unsaved changes elsewhere are asked about first
        panel = self._panels.get(panel_id)
        if panel is None:
            return
        if panel._loaded:
            panel.call_after_refresh(panel.start_add)
        else:
            panel.add_when_loaded = True

    def _current_panel(self) -> Optional[SettingsPanel]:
        if self._active_id is None:
            return None
        return self._panels.get(self._active_id)

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    def on_input_changed(self, event: Input.Changed) -> None:
        """Filter nav buttons + group labels by the search query."""
        if event.input.id != "settings-search":
            return
        event.stop()
        self._apply_filter(event.value.strip().lower())

    def _apply_filter(self, query: str) -> None:
        """Show only nav buttons whose title/keywords match *query*.

        Search is section-aware: groups containing a match are shown and
        force-expanded (so a match is never hidden inside a collapsed group),
        and groups with no match are hidden entirely. Clearing the query
        restores every button and the default collapse state.
        """
        has_matches = not query or any(self._spec_matches(spec, query) for spec in self._specs)
        self.query_one("#settings-search-empty").display = not has_matches
        self.query_one("#settings-search-clear").display = not has_matches
        if not query:
            for spec in self._specs:
                try:
                    self.query_one(f"#navbtn_{spec.id}", Button).display = True
                except Exception:
                    pass
            self._apply_default_collapse()
            return

        groups_with_match = set()
        for spec in self._specs:
            match = self._spec_matches(spec, query)
            try:
                self.query_one(f"#navbtn_{spec.id}", Button).display = match
            except Exception:
                continue
            if match:
                groups_with_match.add(spec.group)
        for group, section in self._sections.items():
            has_match = group in groups_with_match
            section.display = has_match
            if has_match:
                section.collapsed = False

    @staticmethod
    def _spec_matches(spec: PanelSpec, query: str) -> bool:
        if not query:
            return True
        haystack = " ".join([spec.title.lower(), *(k.lower() for k in spec.keywords)])
        return query in haystack

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_save_panel(self) -> None:
        """ctrl+s: save the open account form, else the panel (as its Save button does)."""
        # The account form's own Save wins: pressing the panel's Save instead
        # would leave the half-typed account behind.
        current = self._current_panel()
        form_saves = ["btn_aws_account_save", "btn_gcp_account_save"]
        # A page made at run time names its own.
        own = getattr(current, "form_save_id", None)
        if own:
            form_saves.append(own)
        for form_save in form_saves:
            if self.pressable_button(form_save) is not None:
                self.action_press_button(form_save)
                return
        if current is not None:  # the Appearance panel has no Save button
            self.action_press_button(f"save_{current.PANEL_ID}")

    def action_focus_search(self) -> None:
        """Focus the search box."""
        try:
            self.query_one("#settings-search", Input).focus()
        except Exception:
            pass

    def action_back(self) -> None:
        """Leave settings, guarding unsaved changes in the current panel."""
        current = self._current_panel()
        if current is not None and current.close_open_form():
            return
        if current is not None and current.has_unsaved_changes():
            self.app.push_screen(
                DiscardChangesModal(current.TITLE),
                self._after_back_guard,
            )
            return
        self._do_back()

    def _after_back_guard(self, discard: bool) -> None:
        if not discard:
            return
        current = self._current_panel()
        if current is not None:
            current.discard()
        self._do_back()

    def _do_back(self) -> None:
        """Pop back to the previous screen."""
        self.app.pop_screen()
