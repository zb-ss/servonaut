"""DbScanRootsScreen — define extra root paths for the DB-credential scan.

The DB-credential scan defaults to a fixed set of web roots. On boxes with
apps installed outside those roots (or deeper than the default depth), the
scan misses them. This screen lets the operator add explicit root paths —
either by browsing the server's filesystem or by typing a path — and persists
them per-instance so the choice sticks across sessions.

Reuses :class:`RemoteTree` (the SSH-backed directory browser) so
directory selection walks the *remote* box, not the local machine.
"""

from __future__ import annotations

import logging
from typing import List, Optional

from servonaut.i18n import tr
from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, Footer, Input, OptionList, Static
from textual.widgets.option_list import Option

from servonaut.widgets.remote_tree import RemoteTree
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.screens._demo_resolve import connection_instance
from servonaut.utils.instance_resolver import display_name
from servonaut.services.connection_service import hinted_login
from servonaut.services.shared_servers import shared_login

logger = logging.getLogger(__name__)

# Starting points for the remote browser — common places apps live. The tree
# lazily expands over SSH, so listing several roots is cheap until opened.
_BROWSE_ROOTS = ["/home", "/var/www", "/srv", "/opt", "/usr/share/nginx", "/"]


class DbScanRootsScreen(WorkspaceScreen):
    """Add / remove per-instance root paths for the DB-credential scan."""

    AUTO_FOCUS = "#db_roots_list"
    CHAT_REFLOW = True
    # Body padding plus the Add selected directory / Remove selected /
    # Save / Cancel row at the global button minimum.
    CHAT_MIN_CONTENT_WIDTH = 72
    CONTENT_NARROW_WIDTH = 88

    BINDINGS = [
        Binding("escape", "cancel", tr("Back"), show=True),
        Binding("a", "add_typed", tr("Add typed path"), show=True),
        Binding("b", "add_browsed", tr("Add selected dir"), show=True),
        Binding("d", "remove_selected", tr("Remove"), show=True),
        Binding("ctrl+s", "save", tr("Save"), show=True),
    ]

    def __init__(self, instance: dict, roots: Optional[List[str]] = None) -> None:
        super().__init__()
        self._instance = instance
        # Working copy — committed to config only on Save.
        self._roots: List[str] = list(roots or [])

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        name = escape(str(display_name(self._instance) or self._instance.get("id") or "?"))
        yield WorkspaceControls(tr("DB scan roots"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield Container(
                Container(
                    Static(tr("Database scan roots"), id="db_roots_title"),
                    Static(
                        tr(
                            "Choose extra directories on [b]{server}[/b]. "
                            "Leave the list empty to use the built-in web roots. "
                            "Changes apply when you save.",
                            server=name,
                        ),
                        id="db_roots_subtitle",
                    ),
                    classes="db-view-heading",
                ),
                VerticalScroll(
                    Horizontal(
                        Vertical(
                            Static(tr("Directories to scan"), classes="db-section-title"),
                            Static("", id="db_roots_current"),
                            Horizontal(
                                Input(
                                    placeholder="/absolute/path/to/app",  # not-ui: example path
                                    id="db_roots_input",
                                ),
                                Button(tr("Add"), id="db_roots_add_typed", variant="primary"),
                                id="db_roots_add_row",
                            ),
                            OptionList(id="db_roots_list"),
                            Button(tr("Remove selected"), id="db_roots_remove", variant="warning"),
                            id="db_roots_editor",
                        ),
                        Vertical(
                            Static(tr("Browse this server"), classes="db-section-title"),
                            Static(tr("Select a directory to add it to the scan."), classes="db-action-hint"),
                            self._build_tree(),
                            Button(tr("Add selected directory"), id="db_roots_add_browsed"),
                            id="db_roots_browser",
                        ),
                        id="db_roots_workspace",
                    ),
                    id="db_roots_body",
                ),
                Horizontal(
                    Button(tr("Save"), id="db_roots_save", variant="success"),
                    Button(tr("Cancel"), id="db_roots_cancel"),
                    id="db_roots_buttons",
                    classes="db-action-row",
                ),
                id="db_roots_container",
                classes="workspace-content",
            )
        yield Footer()

    def _build_tree(self) -> RemoteTree:
        app = self.app
        if self._instance.get("is_custom"):
            username = self._instance.get("username") or "root"
        else:
            real = connection_instance(app, self._instance)
            profile = app.connection_service.resolve_profile(real)
            default_username = app.config_manager.get().default_username
            if real.get("is_shared") is True:
                username = shared_login(real, profile, default_username)
            else:
                username = hinted_login(real, profile) or default_username
        return RemoteTree(
            instance=self._instance,
            ssh_service=app.ssh_service,
            connection_service=app.connection_service,
            username=username,
            scan_paths=_BROWSE_ROOTS,
            id="db_roots_tree",
        )

    def on_mount(self) -> None:
        self._render_roots()

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _render_roots(self) -> None:
        current = self.query_one("#db_roots_current", Static)
        if self._roots:
            current.update(f"[dim]{tr('{total} custom root(s):', total=len(self._roots))}[/dim]")
        else:
            current.update(tr("[dim]No custom roots — using the built-in defaults.[/dim]"))
        option_list = self.query_one("#db_roots_list", OptionList)
        option_list.clear_options()
        for r in self._roots:
            option_list.add_option(Option(escape(r), id=r))

    def _set_status(self, msg: str) -> None:
        self.query_one("#db_roots_subtitle", Static).update(msg)

    # ------------------------------------------------------------------
    # Mutations
    # ------------------------------------------------------------------

    def _add_root(self, path: str) -> None:
        path = (path or "").strip()
        if not path:
            return
        if not path.startswith("/") and not path.startswith("~"):
            self._set_status(
                tr("[$text-warning]Enter an absolute path (starting with / or ~).[/$text-warning]")
            )
            return
        if path in self._roots:
            self._set_status(tr("[$text-warning]That path is already in the list.[/$text-warning]"))
            return
        self._roots.append(path)
        self._render_roots()

    def action_add_typed(self) -> None:
        inp = self.query_one("#db_roots_input", Input)
        self._add_root(inp.value)
        inp.value = ""

    def action_add_browsed(self) -> None:
        tree = self.query_one("#db_roots_tree", RemoteTree)
        node = tree.cursor_node
        data = getattr(node, "data", None) if node is not None else None
        if not data or data.get("type") != "directory" or not data.get("path"):
            self._set_status(
                tr(
                    "[$text-warning]Select a directory in the tree first (files can't be "
                    "roots).[/$text-warning]"
                )
            )
            return
        self._add_root(str(data["path"]))

    def action_remove_selected(self) -> None:
        option_list = self.query_one("#db_roots_list", OptionList)
        idx = option_list.highlighted
        if idx is None or idx < 0 or idx >= len(self._roots):
            self._set_status(tr("[$text-warning]Highlight a root in the list to remove it.[/$text-warning]"))
            return
        del self._roots[idx]
        self._render_roots()

    def action_save(self) -> None:
        config = self.app.config_manager.get()
        instance_id = str(
            self._instance.get("id") or self._instance.get("name") or ""
        )
        if not instance_id:
            self._set_status(tr("[$text-error]Cannot save — instance has no id.[/$text-error]"))
            return
        if self._roots:
            config.db_scan_roots[instance_id] = list(self._roots)
        else:
            # Empty → drop the key so we fall back to built-in defaults.
            config.db_scan_roots.pop(instance_id, None)
        try:
            self.app.config_manager.save(config)
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to save db_scan_roots: %s", exc)
            self._set_status(tr("[$text-error]Save failed: {error}[/$text-error]", error=escape(str(exc))))
            return
        self.dismiss(list(self._roots))

    def action_cancel(self) -> None:
        self.dismiss(None)

    # ------------------------------------------------------------------
    # Buttons
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        handlers = {
            "db_roots_add_typed": self.action_add_typed,
            "db_roots_add_browsed": self.action_add_browsed,
            "db_roots_remove": self.action_remove_selected,
            "db_roots_save": self.action_save,
            "db_roots_cancel": self.action_cancel,
        }
        handler = handlers.get(event.button.id or "")
        if handler is not None:
            handler()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "db_roots_input":
            self.action_add_typed()
