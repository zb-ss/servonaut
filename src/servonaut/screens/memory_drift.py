"""Memory Drift screen — fleet-wide drift event list and diff viewer.

Shows configuration drift events across all synced server instances.
Tier-gated on ``memory_drift`` entitlement.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.content import Content
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Static
from textual.widgets.data_table import CellDoesNotExist

from servonaut.i18n import tr, trc
from servonaut.providers.descriptors import registered
from servonaut.screens._busy_work import BusyWork
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._demo_resolve import connection_instance, refuse_unresolved
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.utils.markup import literal
from servonaut.utils.theme_text import rebuild_keeping_cursor, themed_text
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import DialogActions, DialogFrame, DialogNotificationSpace
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

_SEVERITY_STYLE: Dict[str, str] = {
    "high": "bold $text-error",
    "medium": "$text-warning",
    "low": "dim",
}
# Severities as the table words them; any other value is shown as sent.
_SEVERITY_WORDS: Dict[str, str] = {
    "high": trc("finding severity", "high"),
    "medium": trc("finding severity", "medium"),
    "low": trc("finding severity", "low"),
}


def _instance_real_row(app: Any, inst: dict) -> dict:
    """Resolve the underlying pre-redaction dict for an inventory row."""
    resolved = connection_instance(app, inst)
    if resolved is not inst:
        return resolved
    demo = bool(getattr(app, "demo_mode", False))
    real_lookup = getattr(app, "real_instance_id", None)
    if demo and callable(real_lookup):
        inst_id = str(inst.get("id") or "")
        real_id = str(real_lookup(inst_id) or "")
        if real_id and real_id != inst_id:
            return {**inst, "id": real_id}
    return inst


def _build_memory_only_drift_row(
    app: Any,
    instance_id: str,
    *,
    real_name: str,
    real_provider: str,
) -> dict:
    """Create a read-only, demo-safe memory row for a drift event outside inventory."""
    from servonaut.services.memory.shared_view import apply_display_names

    row: Dict[str, Any] = {
        "memory_only": True,
        "state": "unknown",
        "real_id": instance_id,
        "real_name": real_name or instance_id,
        "real_provider": real_provider,
        "instance_id": instance_id,
    }
    apply_display_names(row, app)
    return row


def resolve_drift_target_detail(
    app: Any, instance_id: str,
) -> tuple[Optional[dict], Optional[dict], str]:
    """Resolve *(inventory_instance, memory_instance, reason)* for a drift *instance_id*.

    Never invents SSH connection metadata for unpaired records, refuses
    ambiguous ID/name matches, refuses cross-device ``custom-*`` IDs for
    ``Open server``, and returns a read-only ``memory_only`` record with
    ``apply_display_names`` when only local memory exists.
    """
    from servonaut.services.memory.provider import index_entry_provider

    if not instance_id:
        return None, None, "missing"

    is_custom_id = instance_id.lower().startswith("custom-")
    instances = [inst for inst in (getattr(app, "instances", None) or ()) if isinstance(inst, dict)]

    if not is_custom_id:
        id_matches = [
            inst for inst in instances
            if str(_instance_real_row(app, inst).get("id") or "") == instance_id
        ]
        if len(id_matches) > 1:
            return None, None, "ambiguous"
        if len(id_matches) == 1:
            return id_matches[0], id_matches[0], "ok"

    memory_service = getattr(app, "memory_service", None)
    exact_mem: Optional[dict] = None
    mem_entries: list[dict] = []
    if memory_service is not None:
        list_all = getattr(memory_service, "list_all", None)
        if callable(list_all):
            try:
                for entry in list_all() or ():
                    if not isinstance(entry, dict):
                        continue
                    entry_id = str(entry.get("instance_id") or entry.get("id") or "")
                    if entry_id == instance_id:
                        mem_entries.append(entry)
            except Exception:
                logger.debug("Drift target lookup via list_all failed", exc_info=True)
        if len(mem_entries) > 1:
            return None, None, "ambiguous"
        if len(mem_entries) == 1:
            entry = mem_entries[0]
            exact_mem = _build_memory_only_drift_row(
                app,
                instance_id,
                real_name=str(entry.get("name") or instance_id),
                real_provider=index_entry_provider(entry),
            )
        else:
            get_all = getattr(memory_service, "get_all_modules", None)
            if callable(get_all):
                provider_hits: list[tuple[str, dict]] = []
                for provider in (
                    "aws", "ovh", "hetzner", "hetzner-robot",
                    *(descriptor.id for descriptor in registered()), "custom",
                ):
                    try:
                        modules = get_all(instance_id, provider)
                    except Exception:
                        continue
                    if isinstance(modules, dict) and modules:
                        provider_hits.append((provider, modules))
                if len(provider_hits) > 1:
                    import json

                    canonical_payloads = {
                        json.dumps(mods, sort_keys=True, default=str)
                        for _, mods in provider_hits
                    }
                    if len(canonical_payloads) > 1:
                        return None, None, "ambiguous"
                    real_provider = index_entry_provider(
                        {"instance_id": instance_id, "provider": "custom"}
                    )
                    exact_mem = _build_memory_only_drift_row(
                        app, instance_id, real_name=instance_id, real_provider=real_provider,
                    )
                elif len(provider_hits) == 1:
                    real_provider = index_entry_provider(
                        {"instance_id": instance_id, "provider": provider_hits[0][0]}
                    )
                    exact_mem = _build_memory_only_drift_row(
                        app, instance_id, real_name=instance_id, real_provider=real_provider,
                    )

    if not is_custom_id:
        candidate_name = (
            str(mem_entries[0].get("name") or "").strip() if len(mem_entries) == 1 else ""
        ) or instance_id
        name_matches = [
            inst for inst in instances
            if not inst.get("is_shared")
            and str(_instance_real_row(app, inst).get("name") or "").strip() == candidate_name
        ]
        if len(name_matches) > 1:
            return None, exact_mem, "ambiguous"
        if len(name_matches) == 1:
            return (
                name_matches[0],
                exact_mem,
                ("ok" if exact_mem is not None else "not_found"),
            )

    if exact_mem is not None:
        return None, exact_mem, ("custom_id" if is_custom_id else "memory_only")

    return None, None, ("custom_id" if is_custom_id else "not_found")


def resolve_drift_target(app: Any, instance_id: str) -> tuple[Optional[dict], Optional[dict]]:
    """Resolve *(inventory_instance, memory_instance)* for a drift *instance_id*."""
    inv, mem, _reason = resolve_drift_target_detail(app, instance_id)
    return inv, mem


def _drift_unresolved_message(target_kind: str, reason: str) -> str:
    """Return a clear, safe explanation when a drift target cannot open directly."""
    if reason == "ambiguous":
        return tr(
            "Multiple local servers match this drift event's ID or name; "
            "open it from Fleet Inventory or Fleet Memory."
        )
    if reason == "custom_id":
        if target_kind == "server":
            return tr(
                "Synced custom server IDs are name-based and cannot be matched safely "
                "across devices; open the custom server directly from Fleet Inventory."
            )
        return tr("No local memory entry found for this custom server ID on this device.")
    if target_kind == "server":
        return tr("Server is not in local inventory on this device.")
    return tr("No local memory or inventory entry found for this server on this device.")


class DriftDiffScreen(ModalScreen[None]):
    """Modal showing a unified diff of the old vs. new envelope payload.

    Args:
        drift_event: DriftEvent dict with at least ``old_payload`` and
            ``new_payload`` keys (both are plain dicts).
    """

    DEFAULT_CSS = """
    DriftDiffScreen {
        align: center middle;
    }

    #drift-diff-container {
        width: 90%;
        height: 80%;
        border: round $primary;
        background: transparent;
        padding: 1 2;
    }

    #drift-diff-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #drift-diff-body {
        height: 1fr;
        overflow: auto;
        border: round $panel;
        padding: 0 1;
    }

    #drift-diff-close-row {
        height: auto;
        align: right middle;
        margin-top: 1;
    }
    """

    BINDINGS = [
        Binding("escape", "close", tr("Close"), show=True),
        Binding("o", "open_server", tr("Open server"), show=True),
        Binding("m", "open_memory", tr("Open memory"), show=True),
    ]

    def __init__(self, drift_event: Any, retrieval_service: Any = None) -> None:
        super().__init__(classes="dialog-screen")
        self._event = drift_event
        self._retrieval_service = retrieval_service

    def _raw_instance_id(self) -> str:
        return str(getattr(self._event, "instance_id", "") or "")

    def _resolved_targets(self) -> tuple[Optional[dict], Optional[dict], str]:
        return resolve_drift_target_detail(self.app, self._raw_instance_id())

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action in ("open_server", "open_memory"):
            inv, mem, _reason = self._resolved_targets()
            if action == "open_server":
                return inv is not None
            return mem is not None
        return super().check_action(action, parameters)

    def compose(self) -> ComposeResult:
        raw_instance_id = self._raw_instance_id()
        inventory_inst, memory_inst = resolve_drift_target(self.app, raw_instance_id)
        instance_id = raw_instance_id or "?"
        if self.app.demo_mode and self.app.redaction_service:
            instance_id = self.app.redaction_service.redact_instance_id(instance_id)
        module = str(getattr(self._event, "module", "?"))
        old_hash = str(getattr(self._event, "old_hash", "") or "")[:12]
        new_hash = str(getattr(self._event, "new_hash", "") or "")[:12]
        header = Content.assemble(
            literal(
                tr("Drift diff: {server} / {module}", server=instance_id, module=module),
                "bold $text-accent",
            ),
            "\n",
            literal(tr("old: {old} → new: {new}", old=old_hash, new=new_hash), "dim"),
        )
        action_buttons: list[Button] = []
        if inventory_inst is not None:
            action_buttons.append(Button(tr("Open server"), variant="default", id="drift-diff-open-server"))
        if memory_inst is not None:
            action_buttons.append(Button(tr("Open memory"), variant="default", id="drift-diff-open-memory"))
        action_buttons.append(Button(tr("Close"), variant="default", id="drift-diff-close"))
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(header, id="drift-diff-title"),
            body=VerticalScroll(
                Static(tr("[dim]Loading snapshot diff…[/dim]"), id="drift-diff-content"),
                id="drift-diff-body",
            ),
            actions=DialogActions(
                *action_buttons,
                id="drift-diff-close-row",
            ),
            id="drift-diff-container",
            size="fill",
        )

    def on_mount(self) -> None:
        self.run_worker(self._fetch_and_render(), group="memory_drift")

    async def _fetch_and_render(self) -> None:
        content = self.query_one("#drift-diff-content", Static)
        if self._retrieval_service is None:
            content.update(tr("[$text-error]Retrieval service unavailable — cannot fetch snapshots.[/$text-error]"))
            return
        try:
            instance_id = getattr(self._event, "instance_id", "")
            module = getattr(self._event, "module", "")
            old_id = getattr(self._event, "old_envelope_id", None)
            new_id = getattr(self._event, "new_envelope_id", None)
            if not new_id:
                content.update(tr(
                    "[$text-error]Drift event missing {field}.[/$text-error]",
                    field="new_envelope_id",  # not-ui: field name
                ))
                return
            old_env = None
            if old_id:
                try:
                    old_env = await self._retrieval_service.get_snapshot(
                        instance_id, module, old_id,
                    )
                except Exception as exc:
                    logger.warning("Could not fetch old snapshot %s: %s", old_id, exc)
            new_env = await self._retrieval_service.get_snapshot(
                instance_id, module, new_id,
            )
            # Scrub the raw JSON payload diff — it may contain hostnames,
            # paths, ports, package versions, and account IDs.
            scrubber = None
            if self.app.demo_mode and self.app.redaction_service:
                scrubber = self.app.redaction_service.scrub_stream
            content.update(self._build_diff_text(old_env, new_env, scrubber))
        except Exception as exc:
            logger.exception("Drift diff fetch failed: %s", exc)
            content.update(literal(tr("Diff fetch failed: {error}", error=exc), "$text-error"))

    def _build_diff_text(
        self, old_env: Any, new_env: Any, scrubber: Optional[Callable[[str], str]] = None,
    ) -> Content:
        import json
        import difflib
        old_payload = getattr(old_env, "plaintext", {}) if old_env is not None else {}
        new_payload = getattr(new_env, "plaintext", {}) if new_env is not None else {}
        old_lines = json.dumps(old_payload, indent=2, sort_keys=True).splitlines()
        new_lines = json.dumps(new_payload, indent=2, sort_keys=True).splitlines()
        diff = list(difflib.unified_diff(old_lines, new_lines, lineterm=""))
        if not diff:
            return Content.styled(tr("(no textual differences)"), "dim")
        parts: List[Content] = []
        for line in diff:
            if scrubber is not None:
                line = scrubber(line)
            if line.startswith("+") and not line.startswith("+++"):
                parts.append(literal(line, "$text-success"))
            elif line.startswith("-") and not line.startswith("---"):
                parts.append(literal(line, "$text-error"))
            elif line.startswith("@@"):
                parts.append(literal(line, "$text-accent"))
            else:
                parts.append(literal(line))
        return Content("\n").join(parts)

    def action_open_server(self) -> None:
        inventory_inst, _, reason = self._resolved_targets()
        if inventory_inst is None:
            self.app.notify(
                _drift_unresolved_message("server", reason),
                severity="warning",
                markup=False,
            )
            return
        if refuse_unresolved(self.app, inventory_inst):
            return
        from servonaut.screens.server_actions import ServerActionsScreen

        app = self.app
        target = ServerActionsScreen(inventory_inst)
        self.dismiss(None)
        app.call_later(app.push_screen, target)

    def action_open_memory(self) -> None:
        _, memory_inst, reason = self._resolved_targets()
        if memory_inst is None:
            self.app.notify(
                _drift_unresolved_message("memory", reason),
                severity="warning",
                markup=False,
            )
            return
        if not memory_inst.get("memory_only") and refuse_unresolved(self.app, memory_inst):
            return
        from servonaut.screens.memory import MemoryScreen

        app = self.app
        target = MemoryScreen(memory_inst)
        self.dismiss(None)
        app.call_later(app.push_screen, target)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "drift-diff-open-server":
            self.action_open_server()
            return
        if bid == "drift-diff-open-memory":
            self.action_open_memory()
            return
        self.dismiss()

    def action_close(self) -> None:
        self.dismiss()


def compose_drift_container(*, include_busy: bool = True, extra_classes: str = "") -> ComposeResult:
    """Yield the Drift events body container, shared by screen and tabbed pane."""
    children: list = []
    if include_busy:
        children.append(BusyIndicator(id="read_loading", classes="read-loading"))
    children.extend(
        [
            Container(
                Static(
                    tr("[bold]Memory drift events[/bold]"),
                    id="drift-title",
                    classes="screen-title",
                ),
                Static("", id="drift-filter-label"),
                id="drift-context",
            ),
            Container(
                Static(tr("Event actions"), classes="memory-secondary-heading"),
                ActionRow(
                    ActionButton(tr("Refresh"), "r", id="btn-drift-refresh"),
                    ActionButton(tr("View diff"), "enter", id="btn-drift-diff"),
                    ActionButton(tr("Acknowledge"), "a", short=tr("Ack"), id="btn-drift-ack"),
                    ActionButton(tr("Unacknowledged only"), "u", short=trc("short button label", "Unack only"), id="btn-drift-unack"),
                    ActionButton(tr("Open server"), "o", short=trc("short button label", "Server"), id="btn-drift-open-server"),
                    ActionButton(tr("Open memory"), "m", short=trc("short button label", "Memory"), id="btn-drift-open-memory"),
                    ActionButton(tr("Open Memory Sync"), "y", short=tr("Memory Sync"), id="btn-drift-open-sync"),
                    id="drift-actions",
                ),
                id="drift-tools",
            ),
            Container(
                Static(
                    tr("Configuration changes · Enter opens the diff"),
                    classes="memory-secondary-heading",
                ),
                Static("", id="drift-empty-state", classes="hidden"),
                RedrawnTable(id="drift-table", zebra_stripes=True),
                id="drift-records",
            ),
        ]
    )
    container_kwargs = {"classes": extra_classes} if extra_classes else {}
    yield Container(*children, id="drift-container", **container_kwargs)


class _MemoryDriftContentMixin:
    """Shared Drift event table logic used by MemoryDriftScreen and MemoryDriftPane."""

    _drift_load_gen: int = 0
    _loading_drift: bool = False
    _drift_target_cache: Optional[
        Dict[tuple[str, bool], tuple[Optional[dict], Optional[dict], str]]
    ] = None

    def invalidate_target_cache(self) -> None:
        """Drop cached drift target resolutions (called on fleet/drift/mode updates)."""
        cache = getattr(self, "_drift_target_cache", None)
        if isinstance(cache, dict):
            cache.clear()

    def _resolve_cached_target_detail(
        self, instance_id: str,
    ) -> tuple[Optional[dict], Optional[dict], str]:
        if not instance_id:
            return None, None, "no_selection"
        cache = getattr(self, "_drift_target_cache", None)
        if cache is None:
            cache = {}
            self._drift_target_cache = cache
        key = (instance_id, bool(getattr(self.app, "demo_mode", False)))
        cached = cache.get(key)
        if cached is None:
            cached = resolve_drift_target_detail(self.app, instance_id)
            cache[key] = cached
        return cached

    def _is_loading_drift(self) -> bool:
        return bool(
            self._loading_drift
            or any(
                w.node is self and w.name == "drift_load" and w.is_running
                for w in self.workers
            )
        )

    def _load_drift_events(self) -> None:
        self._drift_load_gen += 1
        gen = self._drift_load_gen
        self._loading_drift = True
        self.run_worker(
            self._do_load(gen),
            group="memory_drift",
            name="drift_load",
            exclusive=True,
        )

    async def _do_load(self, gen: Optional[int] = None) -> None:
        try:
            sync_svc = getattr(self.app, "memory_sync_service", None)
            sync_unconfigured = (
                sync_svc is not None and not getattr(sync_svc, "is_configured", False)
            )
            drift_service = getattr(self.app, "drift_service", None)
            if drift_service is None:
                if sync_unconfigured:
                    self._events = []
                    self._loaded_once = False
                    self._render_table()
                else:
                    self.app.notify(tr("Drift service not available."), severity="warning")
                return
            if sync_unconfigured:
                self._events = []
                self._loaded_once = False
                self._render_table()
                return
            with self._read_loading.running(tr('Loading drift events…')):
                try:
                    events = await drift_service.list_drift()
                except Exception as exc:
                    logger.error("Failed to load drift events: %s", exc)
                    self.app.notify(tr("Drift load failed: {error}", error=exc), severity="error", markup=False)
                    return
                self.invalidate_target_cache()
                self._events = events
                self._loaded_once = True
                self._render_table()
        finally:
            if gen is not None and gen == self._drift_load_gen:
                self._loading_drift = False

    def _render_table(self) -> None:
        table = self.query_one("#drift-table", DataTable)
        table.clear()
        label = self.query_one("#drift-filter-label", Static)
        label.update(
            tr("[dim]Showing: unacknowledged only[/dim]")
            if self._show_unack_only
            else tr("[dim]Showing: all events[/dim]")
        )
        # Row keys index ``self._events`` (the unfiltered list) so a row still
        # maps to its own event while the unack-only filter hides others.
        for idx, evt in enumerate(self._events):
            if self._show_unack_only and getattr(evt, "acknowledged_at", None) is not None:
                continue
            raw_instance_id = str(getattr(evt, "instance_id", "?"))
            # Use the sharper redact_instance_id primitive — instance IDs are
            # more identifying than freeform text and deserve precise masking.
            if self.app.demo_mode and self.app.redaction_service:
                raw_instance_id = self.app.redaction_service.redact_instance_id(
                    raw_instance_id
                )
            instance_id = themed_text(self.app, raw_instance_id)
            module = themed_text(self.app, str(getattr(evt, "module", "?")))
            severity = str(getattr(evt, "severity", "low"))
            status = (
                trc("drift event state", "acknowledged")
                if getattr(evt, "acknowledged_at", None)
                else trc("drift event state", "open")
            )
            status = themed_text(self.app, status)
            detected_at = str(getattr(evt, "detected_at", ""))[:19].replace("T", " ")
            severity_cell = themed_text(
                self.app, _SEVERITY_WORDS.get(severity, severity),
                _SEVERITY_STYLE.get(severity, ""),
            )
            table.add_row(
                detected_at,
                instance_id,
                module,
                severity_cell,
                status,
                key=str(idx),
            )

        empty = self.query_one("#drift-empty-state", Static)
        sync_svc = getattr(self.app, "memory_sync_service", None)
        sync_unconfigured = (
            sync_svc is not None and not getattr(sync_svc, "is_configured", False)
        )
        if sync_unconfigured and not self._events:
            empty.update(
                tr(
                    "Memory Sync is not set up on this device yet. "
                    "Click Open Memory Sync above to configure it and inspect drift events."
                )
            )
        else:
            empty.update(
                tr("No unacknowledged drift events.")
                if self._show_unack_only
                else tr("No drift events captured yet. Refresh to check for changes.")
            )
        empty.set_class(table.row_count > 0, "hidden")
        self._sync_target_buttons()

    def action_refresh(self) -> None:
        self._load_drift_events()

    def _event_for_row_key(self, row_key_value: Optional[str]) -> Optional[Any]:
        """Map a table row key (an index into ``self._events``) to its event."""
        try:
            idx = int(row_key_value) if row_key_value is not None else -1
        except ValueError:
            return None
        if idx < 0 or idx >= len(self._events):
            return None
        return self._events[idx]

    def _event_at_cursor(self) -> Optional[Any]:
        """Return the event under the table cursor, or ``None``."""
        table = self.query_one("#drift-table", DataTable)
        try:
            cell_key = table.coordinate_to_cell_key(table.cursor_coordinate)
        except CellDoesNotExist:
            return None
        return self._event_for_row_key(cell_key.row_key.value)

    def action_ack_selected(self) -> None:
        table = self.query_one("#drift-table", DataTable)
        if table.row_count == 0:
            self.app.notify(tr("No events to acknowledge."), severity="warning")
            return
        evt = self._event_at_cursor()
        if evt is None:
            self.app.notify(tr("Select an event row first."), severity="warning")
            return
        self.run_worker(
            self._do_ack(evt),
            group="memory_drift",
            name="drift_ack",
        )

    async def _do_ack(self, evt: Any) -> None:
        drift_service = getattr(self.app, "drift_service", None)
        if drift_service is None:
            return
        try:
            drift_id = getattr(evt, "id", None)
            await drift_service.acknowledge_drift(drift_id)
            self.app.notify(tr("Drift event acknowledged."))
            await self._do_load()
        except Exception as exc:
            logger.error("Acknowledge failed: %s", exc)
            self.app.notify(tr("Acknowledge failed: {error}", error=exc), severity="error", markup=False)

    def action_toggle_unack(self) -> None:
        self._show_unack_only = not self._show_unack_only
        self._render_table()

    def action_view_diff(self) -> None:
        evt = self._event_at_cursor()
        if evt is not None:
            self._open_diff(evt)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Enter (or a click) on a focused row opens that event's diff.

        The focused DataTable consumes Enter for its own ``select_cursor``
        binding, so the screen-level ``enter`` binding never fires while the
        table has focus; the table reports the choice as ``RowSelected``.
        """
        event.stop()
        evt = self._event_for_row_key(event.row_key.value)
        if evt is not None:
            self._open_diff(evt)

    def _cursor_drift_target_detail(self) -> tuple[Optional[dict], Optional[dict], str]:
        evt = self._event_at_cursor()
        if evt is None:
            return None, None, "no_selection"
        instance_id = str(getattr(evt, "instance_id", "") or "")
        return self._resolve_cached_target_detail(instance_id)

    def _cursor_drift_targets(self) -> tuple[Optional[dict], Optional[dict]]:
        inv, mem, _reason = self._cursor_drift_target_detail()
        return inv, mem

    def _sync_target_buttons(self) -> None:
        inv, mem = self._cursor_drift_targets()
        has_selection = self._event_at_cursor() is not None
        try:
            self.query_one("#btn-drift-open-server", ActionButton).disabled = not (
                has_selection and inv is not None
            )
        except NoMatches:
            pass
        try:
            self.query_one("#btn-drift-open-memory", ActionButton).disabled = not (
                has_selection and mem is not None
            )
        except NoMatches:
            pass
        if getattr(self, "is_mounted", False):
            try:
                refresh_bindings = getattr(self.screen, "refresh_bindings", None)
                if callable(refresh_bindings):
                    refresh_bindings()
            except Exception:
                pass

    def on_data_table_row_highlighted(self, _event: DataTable.RowHighlighted) -> None:
        self._sync_target_buttons()

    def _sync_open_sync_button(self) -> None:
        sync_svc = getattr(self.app, "memory_sync_service", None)
        configured = bool(sync_svc and getattr(sync_svc, "is_configured", False))
        try:
            btn = self.query_one("#btn-drift-open-sync", ActionButton)
            btn.display = not configured
            set_role = getattr(btn, "set_role", None)
            if callable(set_role):
                set_role("primary" if not configured else "default")
        except NoMatches:
            return
        # The y key follows the button.
        self.screen.refresh_bindings()
        try:
            self.query_one("#drift-actions", ActionRow).fit()
        except NoMatches:
            pass

    def _open_diff(self, evt: Any) -> None:
        retrieval = getattr(self.app, "memory_retrieval_service", None)
        self.app.push_screen(DriftDiffScreen(evt, retrieval_service=retrieval))

    def action_open_server(self) -> None:
        evt = self._event_at_cursor()
        if evt is None:
            self.app.notify(tr("Select an event row first."), severity="warning")
            return
        instance_id = str(getattr(evt, "instance_id", "") or "")
        inventory_inst, _, reason = resolve_drift_target_detail(self.app, instance_id)
        if inventory_inst is None:
            self.app.notify(
                _drift_unresolved_message("server", reason),
                severity="warning",
                markup=False,
            )
            return
        if refuse_unresolved(self.app, inventory_inst):
            return
        from servonaut.screens.server_actions import ServerActionsScreen

        self.app.push_screen(ServerActionsScreen(inventory_inst))

    def action_open_memory(self) -> None:
        evt = self._event_at_cursor()
        if evt is None:
            self.app.notify(tr("Select an event row first."), severity="warning")
            return
        instance_id = str(getattr(evt, "instance_id", "") or "")
        _, memory_inst, reason = resolve_drift_target_detail(self.app, instance_id)
        if memory_inst is None:
            self.app.notify(
                _drift_unresolved_message("memory", reason),
                severity="warning",
                markup=False,
            )
            return
        if not memory_inst.get("memory_only") and refuse_unresolved(self.app, memory_inst):
            return
        from servonaut.screens.memory import MemoryScreen

        self.app.push_screen(MemoryScreen(memory_inst))

    def action_open_memory_sync(self) -> None:
        open_sync = getattr(self.app, "open_memory_sync", None)
        if callable(open_sync):
            open_sync(push=True)
            return
        from servonaut.screens.memory_sync_setup import MemorySyncSetupScreen

        self.app.push_screen(MemorySyncSetupScreen())

    def _handle_drift_button(self, button_id: Optional[str]) -> bool:
        handler = {
            "btn-drift-refresh": self.action_refresh,
            "btn-drift-diff": self.action_view_diff,
            "btn-drift-ack": self.action_ack_selected,
            "btn-drift-unack": self.action_toggle_unack,
            "btn-drift-open-server": self.action_open_server,
            "btn-drift-open-memory": self.action_open_memory,
            "btn-drift-open-sync": self.action_open_memory_sync,
        }.get(button_id or "")
        if handler is None:
            return False
        handler()
        return True


class MemoryDriftScreen(ButtonKeysMixin, _MemoryDriftContentMixin, WorkspaceScreen):
    """Screen for viewing and managing memory drift events.

    Lists drift events from the ``DriftService`` with columns:
    When, Instance, Module, Severity, Hash Delta, Status.

    Tier-gated on ``memory_drift`` — pushes ``UpsellModal`` on mount if
    the entitlement is missing.
    """

    DEFAULT_CSS = """
    MemoryDriftScreen .workspace-content > BusyIndicator.read-loading {
        dock: top;
        height: 1;
    }
    """

    AUTO_FOCUS = "#drift-table"

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        Binding("a", "ack_selected", tr("Ack"), show=True),
        Binding("u", "toggle_unack", tr("Unacknowledged only"), show=True),
        Binding("enter", "view_diff", tr("Diff"), show=True),
        Binding("o", "open_server", tr("Open server"), show=True),
        Binding("m", "open_memory", tr("Open memory"), show=True),
        # Shown only while Memory Sync is not set up (the button is hidden after).
        Binding("y", "press_button('btn-drift-open-sync')", tr("Memory Sync"), show=True),
    ]

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "press_button":
            return super().check_action(action, parameters)
        if action in ("open_server", "open_memory"):
            inv, mem = self._cursor_drift_targets()
            if action == "open_server" and inv is None:
                return False
            if action == "open_memory" and mem is None:
                return False
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def __init__(self) -> None:
        super().__init__()
        self._read_loading = BusyWork(self, "#read_loading")
        self._show_unack_only: bool = False
        self._events: List[Any] = []
        self._loaded_once: bool = False
        self._drift_target_cache = {}

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Memory drift"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            yield from compose_drift_container(include_busy=True, extra_classes="workspace-content")
        yield Footer()

    # ------------------------------------------------------------------
    # Mount
    # ------------------------------------------------------------------

    def _restyle_rows(self, _theme: Any = None) -> None:
        """Cells carry theme colours fixed at add time: rebuild on a theme change."""
        self.call_after_refresh(
            rebuild_keeping_cursor,
            self.query_one("#drift-table", DataTable),
            self._render_table,
        )

    def sync_workspace_controls(self) -> None:
        if self.is_being_dismantled():
            return
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_mount(self) -> None:
        self.app.theme_changed_signal.subscribe(self, self._restyle_rows)
        self._sync_open_sync_button()
        self._sync_target_buttons()
        sync_compact_buttons(self)
        self.call_after_refresh(lambda: sync_compact_buttons(self))
        auth = getattr(self.app, "auth_service", None)
        if auth and not auth.has_feature("memory_drift"):
            from servonaut.widgets.upsell_modal import UpsellModal
            self.app.push_screen(UpsellModal("memory_drift"))
            return
        table = self.query_one("#drift-table", DataTable)
        table.cursor_type = "row"
        table.add_column(tr("When"), key="when")
        table.add_column(tr("Instance"), key="instance")
        table.add_column(tr("Module"), key="module")
        table.add_column(tr("Severity"), key="severity")
        table.add_column(tr("Status"), key="status")
        self._load_drift_events()

    def on_screen_resume(self) -> None:
        super().on_screen_resume()
        self.invalidate_target_cache()
        self._sync_open_sync_button()
        self._sync_target_buttons()
        sync_compact_buttons(self)
        sync_svc = getattr(self.app, "memory_sync_service", None)
        if (
            sync_svc is not None
            and getattr(sync_svc, "is_configured", False)
            and not self._loaded_once
            and not self._is_loading_drift()
        ):
            self._load_drift_events()

    def refresh_after_demo_toggle(self) -> None:
        """Invalidate cached target lookups and rebuild rows under the current mode."""
        self.invalidate_target_cache()
        if self._events and self.is_attached:
            try:
                table = self.query_one("#drift-table", DataTable)
            except NoMatches:
                return
            rebuild_keeping_cursor(table, self._render_table)
        else:
            self._sync_target_buttons()

    # ------------------------------------------------------------------
    # Navigation & buttons
    # ------------------------------------------------------------------

    def action_back(self) -> None:
        self.app.pop_screen()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self._handle_drift_button(event.button.id):
            event.stop()
