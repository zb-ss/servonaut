"""Bitwarden SSH vault manager — fleet view of vault SSH keys.

The "manager panel like all providers" for the Bitwarden SSH picker: a
top-level screen (Header + Sidebar + DataTable + action toolbar, modeled on
:class:`servonaut.screens.aws_manager.AWSManagerScreen`) that lists the SSH-key
items in the Servonaut vault folder, **joined with the personal instances that
reference each one** and that instance's last verify status.

The join uses the *N-lookup* approach: ``list_personal_instances`` returns a
verify rollup but not each instance's ref ``item_id``, so we fan out one
``get_personal_instance_ref`` per personal instance (concurrently via
``asyncio.gather``) to learn which vault item each server points at, then group
servers under their item.

Everything is local: the item list comes from the ``bw`` CLI on this machine.
Gated to Solo / Teams.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Dict, List, Optional, TYPE_CHECKING

from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import escape_markup as escape, literal
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Label, Select, Static, TextArea

from servonaut.screens._browser import open_browser_url
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._vault_blocked import unopenable_sentence
from servonaut.screens._vault_command_words import newer_on
from servonaut.screens._demo_resolve import connection_instance, display_text
from servonaut.screens.bw_unlock_modal import BwUnlockModal
from servonaut.services.bw_errors import BwError
from servonaut.services.bw_session_service import BwAuthState, BwSessionService
from servonaut.services.plan_labels import PRICING_URL
from servonaut.services.ssh_ref_keying import RefKey, read_ref, ref_target
from servonaut.services.vault import platform_support
from servonaut.screens._vault_platform_text import vault_unsupported_text
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.utils.instance_resolver import display_name
from servonaut.utils.theme_text import follow_theme, themed_text
from servonaut.utils.vault_demo import learn_vault_choices, vault_text
from servonaut.widgets.redrawn_table import RedrawnTable

if TYPE_CHECKING:
    from servonaut.app import ServonautApp

logger = logging.getLogger(__name__)

_ENTITLEMENT_FEATURE = "secrets_management"
_DEFAULT_VAULT_BASE = "https://vault.bitwarden.com"
_VERIFIED = "verified"
_FAILED_STATUSES = {"not_found", "auth_failed"}
# The words shown for an instance's SSH check result.
_VERIFY_WORD = {
    "verified": trc("SSH check result", "verified"),
    "unverified": trc("SSH check result", "unverified"),
    "not_found": trc("SSH check result", "not_found"),
    "auth_failed": trc("SSH check result", "auth_failed"),
}


def _verify_word(status: object) -> str:
    """The word for a check result; an unknown one is shown as it is."""
    return _VERIFY_WORD.get(str(status), str(status))


class _BwRefServerPickerModal(ModalScreen[Optional[dict]]):
    """Choose a personal server to attach or manage a Bitwarden SSH ref."""

    DEFAULT_CLASSES = "dialog-screen"
    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=True)]
    AUTO_FOCUS = "#bw_ref_picker_select"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(
        self,
        servers: List[dict],
        *,
        item_name: str,
        mode: str,
    ) -> None:
        super().__init__(classes="dialog-screen")
        self._servers = list(servers)
        self._item_name = item_name
        self._mode = mode

    def scrub_text(self, text: str) -> str:
        text = display_text(self.app, text)
        if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
            return self.app.redaction_service.scrub_stream(text)
        return text

    def _options(self) -> list[tuple[Content, int]]:
        redactor = (
            getattr(self.app, "redaction_service", None)
            if getattr(self.app, "demo_mode", False)
            else None
        )
        options: list[tuple[Content, int]] = []
        for idx, server in enumerate(self._servers):
            name = str(display_name(server) or server.get("id") or f"server-{idx + 1}")
            provider = str(server.get("provider") or "").upper()
            server_id = str(server.get("id") or "")
            if redactor is not None:
                name = redactor.redact_name(name)
                if server_id:
                    server_id = redactor.redact_identifier(server_id)
            parts = [name]
            if provider:
                parts.append(provider)
            if server_id and server_id != name:
                parts.append(server_id)
            options.append((literal(" · ".join(parts)), idx))
        return options

    def _intro_text(self) -> str:
        key_label = self.scrub_text(self._item_name) if self._item_name else ""
        if self._mode == "attach":
            if not key_label:
                return tr("No server references “selected key” yet. Choose a server to attach it to:")
            return tr("No server references “{key}” yet. Choose a server to attach it to:", key=key_label)
        if not key_label:
            return tr("Multiple servers reference “selected key”. Choose which server to manage:")
        return tr("Multiple servers reference “{key}”. Choose which server to manage:", key=key_label)

    def compose(self) -> ComposeResult:
        options = self._options()
        initial = options[0][1] if options else Select.NULL
        confirm_label = tr("Attach key") if self._mode == "attach" else tr("Manage ref")
        title = tr("Attach Bitwarden key") if self._mode == "attach" else tr("Choose referencing server")
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"[bold]{title}[/bold]", id="bw_ref_picker_title"),
            body=DialogBody(
                Static(self._intro_text(), id="bw_ref_picker_intro", markup=False),
                Label(tr("Server")),
                Select(
                    options,
                    value=initial,
                    allow_blank=False,
                    id="bw_ref_picker_select",
                ),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="bw_ref_picker_cancel"),
                Button(confirm_label, variant="primary", id="bw_ref_picker_confirm"),
            ),
            size="standard",
            id="bw_ref_picker_modal",
        )

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#bw_ref_picker_intro", Static).update(self._intro_text())
        select = self.query_one("#bw_ref_picker_select", Select)
        current = select.value
        options = self._options()
        select.set_options(options)
        if isinstance(current, int) and 0 <= current < len(options):
            select.value = current
        select.mutate_reactive(Select.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "bw_ref_picker_cancel":
            self.dismiss(None)
            return
        if event.button.id == "bw_ref_picker_confirm":
            value = self.query_one("#bw_ref_picker_select", Select).value
            if isinstance(value, int) and 0 <= value < len(self._servers):
                self.dismiss(self._servers[value])

    def action_cancel(self) -> None:
        self.dismiss(None)


class _VaultTargetPickerModal(ModalScreen[Optional[dict]]):
    """Choose which writable Servonaut Vault receives migrated Bitwarden SSH keys."""

    DEFAULT_CLASSES = "dialog-screen"
    BINDINGS = [Binding("escape", "cancel", tr("Cancel"), show=True)]
    AUTO_FOCUS = "#bw_vault_target_select"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(self, choices: List[dict]) -> None:
        super().__init__(classes="dialog-screen")
        self._choices = list(choices)

    def _options(self) -> list[tuple[Content, int]]:
        learn_vault_choices(self.app, self._choices)
        options: list[tuple[Content, int]] = []
        for idx, choice in enumerate(self._choices):
            label = str(choice.get("label") or choice.get("vault_id") or tr("Vault {number}", number=idx + 1))
            options.append((literal(vault_text(self.app, label)), idx))
        return options

    def compose(self) -> ComposeResult:
        options = self._options()
        initial = options[0][1] if options else Select.NULL
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Migrate to Servonaut Vault[/bold]"), id="bw_vault_target_title"),
            body=DialogBody(
                Static(
                    tr("Choose the destination vault for your Bitwarden SSH keys:"),
                    id="bw_vault_target_intro",
                ),
                Label(tr("Destination vault")),
                Select(
                    options,
                    value=initial,
                    allow_blank=False,
                    id="bw_vault_target_select",
                ),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="bw_vault_target_cancel"),
                Button(tr("Continue"), variant="primary", id="bw_vault_target_confirm"),
            ),
            size="compact",
            id="bw_vault_target_modal",
        )

    def refresh_after_demo_toggle(self) -> None:
        select = self.query_one("#bw_vault_target_select", Select)
        current = select.value
        options = self._options()
        select.set_options(options)
        if isinstance(current, int) and 0 <= current < len(options):
            select.value = current
        select.mutate_reactive(Select.value)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "bw_vault_target_cancel":
            self.dismiss(None)
            return
        if event.button.id == "bw_vault_target_confirm":
            value = self.query_one("#bw_vault_target_select", Select).value
            if isinstance(value, int) and 0 <= value < len(self._choices):
                self.dismiss(self._choices[value])

    def action_cancel(self) -> None:
        self.dismiss(None)


class BwVaultManagerScreen(WorkspaceScreen):
    """Fleet view of Bitwarden SSH-key items joined with referencing servers."""

    CHAT_REFLOW = True
    # Container padding and scrollbar plus the item and server columns beside
    # the chat column (as the provider managers).
    CHAT_MIN_CONTENT_WIDTH = 64
    # Keep the full action row only where labels, spacing and scrollbar fit.
    CONTENT_NARROW_WIDTH = 83

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("f5", "refresh", tr("Refresh"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=False),
        Binding("o", "open_in_bw", tr("Open in Bitwarden"), show=True),
        Binding("e", "edit_ref", tr("Manage ref"), show=True),
        Binding("a", "import_keys", tr("Import keys"), show=True),
        Binding("m", "migrate_to_vault", tr("Migrate to vault"), show=True),
    ]

    DEFAULT_CSS = """
    BwVaultManagerScreen #bw_vault_mgr_gate_actions {
        height: auto;
        margin: 0 0 1 0;
    }
    """

    @property
    def app(self) -> "ServonautApp":  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def __init__(self, session_service: Optional[BwSessionService] = None) -> None:
        super().__init__()
        self._svc = session_service
        # One entry per vault item: {item_id, name, refs:[{provider, instance_id, name, verify_status}]}
        self._rows: List[dict] = []
        self._vault_base: str = _DEFAULT_VAULT_BASE
        self._loading: bool = False
        self._import_running: bool = False
        self._refresh_on_resume: bool = False

    def _service(self) -> Optional[BwSessionService]:
        return self._svc or getattr(self.app, "bw_session_service", None)

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Bitwarden SSH vault"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with ScrollableContainer(id="bw_vault_mgr_container", classes="workspace-content"):
                with Vertical(classes="bw_vault_mgr_overview"):
                    yield Static(tr("Bitwarden SSH vault"), id="bw_vault_mgr_header", classes="screen-title")
                    yield Static(
                        tr(
                            "SSH-key items in your Servonaut vault folder, joined with the "
                            "servers that reference them. Local-only — your vault never leaves this "
                            "machine. [b]o[/b] Open in Bitwarden · [b]e[/b] Manage ref for the selected key."
                        ),
                        id="bw_vault_mgr_hint",
                        classes="screen-description",
                    )
                yield Static("", id="bw_vault_mgr_status")
                yield BusyIndicator()
                with ActionRow(id="bw_vault_mgr_gate_actions"):
                    yield ActionButton(tr("Open login"), role="primary", id="btn_bw_vault_login")
                    yield ActionButton(tr("Open pricing"), role="primary", id="btn_bw_vault_upgrade")
                    yield ActionButton(tr("Unlock Bitwarden"), short=tr("Unlock"), role="primary", id="btn_bw_vault_unlock")
                with Horizontal(id="bw_vault_mgr_workspace"):
                    with Vertical(id="bw_vault_mgr_catalog"):
                        with Vertical(id="bw_vault_mgr_records"):
                            yield Static(tr("SSH keys & server references"), classes="secrets_section_title")
                            yield RedrawnTable(id="bw_vault_mgr_table", zebra_stripes=True, cursor_type="row")
                        yield TextArea(
                            tr("Select an SSH-key item to inspect its complete reference details."),
                            read_only=True,
                            soft_wrap=True,
                            tab_behavior="focus",
                            id="bw_vault_mgr_detail",
                        )
                    with Horizontal(id="bw_vault_mgr_actions"):
                        with Vertical(classes="credential_task_group"):
                            yield Static(tr("Catalog"), classes="credential_action_heading")
                            with ActionRow(keep_hints=True):
                                yield ActionButton(tr("Refresh"), "F5", id="btn_bw_vault_refresh")
                        with Vertical(classes="credential_task_group"):
                            yield Static(tr("Selected key"), classes="credential_action_heading")
                            with ActionRow(keep_hints=True):
                                yield ActionButton(tr("Open in Bitwarden"), "o", short=trc("verb", "Open"), id="btn_bw_vault_open")
                                yield ActionButton(tr("Manage ref"), "e", id="btn_bw_vault_edit")
                        with Vertical(classes="credential_task_group"):
                            yield Static(tr("Add keys"), classes="credential_action_heading")
                            with ActionRow(keep_hints=True):
                                yield ActionButton(tr("Import keys"), "a", id="btn_bw_vault_import")
                                yield ActionButton(tr("Migrate to vault"), "m", short=tr("Migrate"), id="btn_bw_vault_migrate")
        yield Footer()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def _set_gate_actions(
        self,
        *,
        login: bool = False,
        upgrade: bool = False,
        unlock: bool = False,
    ) -> None:
        try:
            login_btn = self.query_one("#btn_bw_vault_login", Button)
            upgrade_btn = self.query_one("#btn_bw_vault_upgrade", Button)
            unlock_btn = self.query_one("#btn_bw_vault_unlock", Button)
            row = self.query_one("#bw_vault_mgr_gate_actions")
            login_btn.display = login
            upgrade_btn.display = upgrade
            unlock_btn.display = unlock
            row.display = login or upgrade or unlock
        except Exception:  # noqa: BLE001
            pass

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        # Nowhere to migrate to where the vault can't work.
        if action == "migrate_to_vault" and platform_support.vault_unsupported():
            return False
        return super().check_action(action, parameters)

    def on_mount(self) -> None:
        self._set_gate_actions()
        self.query_one("#btn_bw_vault_migrate").display = not platform_support.vault_unsupported()
        follow_theme(self, "#bw_vault_mgr_table", self._render_table)
        sync_compact_buttons(self)
        table = self.query_one("#bw_vault_mgr_table", DataTable)
        table.add_columns(
            tr("Name"), tr("Item ID"), tr("Servers"), trc("column title: SSH check result", "Verify"),
        )
        self._refresh()

    def on_screen_resume(self) -> None:
        if self._refresh_on_resume:
            self._refresh_on_resume = False
            self._refresh()

    def _set_status(self, markup: str) -> None:
        try:
            self.query_one("#bw_vault_mgr_status", Static).update(markup)
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _refresh(self) -> None:
        if self._loading:
            return
        guard = getattr(self.app, "entitlement_guard", None)
        if guard is None:
            self._set_gate_actions(login=True)
            self._set_status(
                tr("[$text-warning]Sign in to Servonaut to use the Bitwarden SSH vault manager.[/$text-warning]")
            )
            return
        allowed, reason = guard.check(_ENTITLEMENT_FEATURE)
        if not allowed:
            self._set_gate_actions(upgrade=True)
            self._set_status(tr(
                "[$text-warning]Upgrade required.[/$text-warning] The Bitwarden SSH vault is a Solo/Teams "
                "feature. [dim]{reason}[/dim]",
                reason=escape(reason),
            ))
            return
        if self._service() is None:
            self._set_gate_actions()
            self._set_status(tr("[$text-error]Bitwarden session service unavailable.[/$text-error]"))
            return
        self._set_gate_actions()
        self._loading = True
        self._set_status(tr("[dim]Loading vault items…[/dim]"))
        self.run_worker(self._load(), group="bw_vault_mgr", exclusive=True, name="bw_vault_load")

    async def _load(self) -> None:
        svc = self._service()
        try:
            if svc is None:
                return
            state = await svc.status()
            if state is not BwAuthState.UNLOCKED:
                unlocked = await self.app.push_screen_wait(BwUnlockModal(svc))
                if not unlocked:
                    self._set_gate_actions(unlock=True)
                    self._set_status(tr("[$text-warning]Vault locked — unlock to view your SSH keys.[/$text-warning]"))
                    return

            self._set_gate_actions()

            from servonaut.utils.bw_folder import resolved_bw_vault_folder
            folder = resolved_bw_vault_folder(self.app)
            folder_id = await svc.ensure_servonaut_folder(folder)
            items = await svc.list_items(folder_id=folder_id, ssh_only=True)

            refs_by_item = await self._join_referencing_instances()
            self._rows = [
                {
                    "item_id": item.id,
                    "name": item.name,
                    "refs": refs_by_item.get(item.id, []),
                }
                for item in items
            ]
            self._render_table()
            n = len(self._rows)
            linked = sum(1 for r in self._rows if r["refs"])
            self._set_status(trn(
                "[dim]{count} SSH key in “{folder}” · {linked} referenced by a server.[/dim]",
                "[dim]{count} SSH keys in “{folder}” · {linked} referenced by a server.[/dim]",
                count=n,
                folder=escape(folder),
                linked=linked,
            ))
        except BwError as exc:
            self._set_status(f"[$text-error]{escape(self._demo_safe(exc.message))}[/$text-error]")
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to load BW vault manager: %s", exc)
            self._set_status(tr(
                "[$text-error]Failed to load vault items: {error}[/$text-error]",
                error=escape(self._demo_safe(str(exc))),
            ))
        finally:
            self._loading = False

    def _demo_safe(self, text: str) -> str:
        """Scrub server/vault-origin error text in demo mode before display."""
        if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
            return self.app.redaction_service.scrub_stream(text)
        return text

    def _instances_by_ref_key(self) -> Dict[RefKey, dict]:
        """Map every route key an inventory row can hold a ref under to the row."""
        by_key: Dict[RefKey, dict] = {}
        for row in getattr(self.app, "instances", []):
            target = ref_target(connection_instance(self.app, row))
            if target is None:
                continue
            for key in target.keys:
                by_key.setdefault(key, row)
        return by_key

    async def _join_referencing_instances(self) -> Dict[str, List[dict]]:
        """N-lookup: map each vault item_id to the personal instances referencing it.

        ``list_personal_instances`` yields a verify rollup without the ref
        ``item_id``, so we fan out one ``get_personal_instance_ref`` per instance
        (concurrently) and group the results by the resolved item id.
        """
        bw_cfg = getattr(self.app, "bw_ssh_config_service", None)
        if bw_cfg is None:
            return {}

        # Cache the vault base URL for the open-in-bw deep link while we're here.
        try:
            cfg = await bw_cfg.get_personal_config()
            if cfg:
                vault_url = (cfg.get("config") or {}).get("vault_url")
                if isinstance(vault_url, str) and vault_url.startswith(("http://", "https://")):
                    self._vault_base = vault_url.rstrip("/")
        except Exception as exc:  # noqa: BLE001
            logger.debug("vault base lookup failed: %s", exc)

        try:
            instances = await bw_cfg.list_personal_instances()
        except Exception as exc:  # noqa: BLE001
            logger.debug("list_personal_instances failed: %s", exc)
            return {}
        if not instances:
            return {}

        by_key = self._instances_by_ref_key()

        async def _ref_for(inst: dict) -> Optional[dict]:
            provider = str(inst.get("provider", "")).lower()
            instance_id = str(inst.get("instance_id", ""))
            if not provider or not instance_id:
                return None
            try:
                row = await bw_cfg.get_personal_instance_ref(provider, instance_id)
            except Exception as exc:  # noqa: BLE001
                logger.debug("ref lookup failed: %s", type(exc).__name__)
                return None
            if not row:
                return None
            ref = row.get("ssh_credential_ref") if isinstance(row, dict) else None
            item_id = ref.get("item_id") if isinstance(ref, dict) else None
            if not item_id:
                return None
            key = RefKey(provider, instance_id)
            return {
                "item_id": str(item_id),
                "provider": provider,
                "instance_id": instance_id,
                "name": display_name(by_key[key]) if key in by_key else instance_id,
                "verify_status": inst.get("ssh_verify_status"),
            }

        results = await asyncio.gather(*[_ref_for(i) for i in instances])
        grouped: Dict[str, List[dict]] = {}
        for ref in results:
            if ref is not None:
                grouped.setdefault(ref["item_id"], []).append(ref)
        return grouped

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def refresh_after_demo_toggle(self) -> None:
        """Redraw the vault items and the servers using them."""
        self._render_table()

    def _render_table(self) -> None:
        try:
            table = self.query_one("#bw_vault_mgr_table", DataTable)
        except Exception:  # noqa: BLE001
            return
        table.clear()
        if not self._rows:
            table.add_row(tr("[dim]No SSH-key items in this folder[/dim]"), "", "", "", key="__empty__")
            self._show_selected_item()
            return
        # Demo-mode: vault item names and server names can reveal real identity,
        # so scrub them before they reach the rendered row.
        demo = getattr(self.app, "demo_mode", False)
        redactor = getattr(self.app, "redaction_service", None) if demo else None
        for row in self._rows:
            name = row["name"] or ""
            if redactor is not None:
                name = redactor.scrub_stream(name) if name else name
            table.add_row(
                escape(name) or tr("[dim](unnamed)[/dim]"),
                escape(self._short_id(row["item_id"])),
                self._servers_cell(row["refs"], redactor),
                self._verify_cell(row["refs"]),
                key=row["item_id"],
            )

        self._show_selected_item()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "bw_vault_mgr_table":
            self._show_selected_item()

    def _show_selected_item(self) -> None:
        """Read complete metadata already loaded for the selected SSH-key item."""
        detail = self.query_one("#bw_vault_mgr_detail", TextArea)
        row = self._selected_row()
        if row is None:
            detail.load_text(tr("Select an SSH-key item to inspect its complete reference details."))
            return
        redactor = (
            getattr(self.app, "redaction_service", None)
            if getattr(self.app, "demo_mode", False) else None
        )
        name = str(row.get("name") or "")
        item_id = str(row.get("item_id") or "")
        if redactor is not None:
            name = redactor.redact_name(name)
            item_id = redactor.redact_identifier(item_id)
        lines = [
            tr("Name: {name}", name=name) if name else tr("Name: (unnamed)"),
            tr("Item ID: {item_id}", item_id=item_id),
        ]
        refs = row.get("refs") or []
        lines.append(tr("Server references: {total}", total=len(refs)))
        for ref in refs:
            instance_id = str(ref.get("instance_id") or "")
            server_name = str(ref.get("name") or "")
            if redactor is not None:
                instance_id = redactor.redact_identifier(instance_id)
                server_name = redactor.redact_name(server_name)
            lines.extend([
                "",
                tr("Server: {server}", server=server_name or instance_id or "?"),
                tr("Provider: {provider}", provider=ref.get("provider") or ""),
                tr("Instance ID: {instance_id}", instance_id=instance_id),
                tr("Verify: {result}", result=_verify_word(ref.get("verify_status") or "unverified")),
            ])
        detail.load_text(self._demo_safe("\n".join(lines)))

    @staticmethod
    def _short_id(item_id: str) -> str:
        return f"{item_id[:8]}…" if len(item_id) > 9 else item_id

    @staticmethod
    def _servers_cell(refs: List[dict], redactor) -> str:  # noqa: ANN001
        if not refs:
            return "[dim]—[/dim]"
        names = []
        for ref in refs:
            n = ref.get("name") or ref.get("instance_id") or "?"
            if redactor is not None:
                n = redactor.scrub_stream(n)
            names.append(escape(str(n)))
        shown = trc("between items of a list", ", ").join(names[:3])
        if len(names) > 3:
            shown += f" +{len(names) - 3}"
        return f"{len(refs)}: {shown}"

    def _verify_cell(self, refs: List[dict]) -> Text:
        if not refs:
            return themed_text(self.app, "—", "dim")
        statuses = [r.get("verify_status") for r in refs]
        if all(s == _VERIFIED for s in statuses):
            return themed_text(self.app, _verify_word(_VERIFIED), "$text-success")
        failed = next((s for s in statuses if s in _FAILED_STATUSES), None)
        if failed is not None:
            return themed_text(self.app, _verify_word(str(failed)), "$text-error")
        return themed_text(self.app, _verify_word("unverified"), "$text-warning")

    # ------------------------------------------------------------------
    # Selection + actions
    # ------------------------------------------------------------------

    def _selected_row(self) -> Optional[dict]:
        try:
            table = self.query_one("#bw_vault_mgr_table", DataTable)
        except Exception:  # noqa: BLE001
            return None
        row = table.cursor_row
        if row < 0 or row >= len(self._rows):
            return None
        return self._rows[row]

    def _open_login(self) -> None:
        from servonaut.screens.login import LoginScreen

        self._refresh_on_resume = True
        self.app.push_screen(LoginScreen())

    def action_open_upgrade(self) -> None:
        open_browser_url(self.app.notify, PRICING_URL)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        mapping = {
            "btn_bw_vault_login": self._open_login,
            "btn_bw_vault_upgrade": self.action_open_upgrade,
            "btn_bw_vault_unlock": self.action_refresh,
            "btn_bw_vault_refresh": self.action_refresh,
            "btn_bw_vault_open": self.action_open_in_bw,
            "btn_bw_vault_edit": self.action_edit_ref,
            "btn_bw_vault_import": self.action_import_keys,
            "btn_bw_vault_migrate": self.action_migrate_to_vault,
        }
        handler = mapping.get(event.button.id or "")
        if handler is not None:
            handler()

    def _notify_no_selection(self) -> None:
        if not self._rows:
            self.app.notify(
                tr(
                    "No SSH-key items to act on — add SSH keys to your vault folder, "
                    "or pick one from a server's Manage/Verify SSH Ref screen."
                ),
                severity="warning",
                markup=False,
            )
        else:
            self.app.notify(tr("Select a key in the table first."), severity="warning", markup=False)

    def action_back(self) -> None:
        self.app.pop_screen()

    def action_refresh(self) -> None:
        self._refresh()

    def action_open_in_bw(self) -> None:
        row = self._selected_row()
        if row is None:
            self._notify_no_selection()
            return
        url = f"{self._vault_base}/#/vault?itemId={row['item_id']}"
        if not url.startswith(("http://", "https://")):
            self.app.notify(tr("Open this item manually: {url}", url=url), markup=False)
            return
        open_browser_url(self.app.notify, url)

    def action_edit_ref(self) -> None:
        row = self._selected_row()
        if row is None:
            self._notify_no_selection()
            return
        refs = row["refs"]
        if not refs:
            candidates = [
                inst
                for inst in getattr(self.app, "instances", [])
                if inst.get("is_shared") is not True
                and ref_target(connection_instance(self.app, inst)) is not None
            ]
            if not candidates:
                self.app.notify(
                    tr("No personal servers in your fleet yet — refresh Instances or add a custom server first."),
                    severity="warning",
                    markup=False,
                )
                return
            self.run_worker(
                self._pick_server_and_edit_ref(candidates, row, mode="attach"),
                group="bw_vault_edit_ref",
                exclusive=True,
            )
            return
        by_key = self._instances_by_ref_key()
        if len(refs) == 1:
            # Keep the fast path when one server references the selected key.
            instance = by_key.get(RefKey(str(refs[0]["provider"]), str(refs[0]["instance_id"])))
            if instance is None:
                self.app.notify(
                    tr("Referencing server is not in the current instance list — refresh it first."),
                    severity="warning",
                    markup=False,
                )
                return
            self.run_worker(self._do_edit_ref(instance), group="bw_vault_edit_ref", exclusive=True)
            return

        resolved: list[dict] = []
        seen_ids: set[int] = set()
        for ref in refs:
            inst = by_key.get(RefKey(str(ref["provider"]), str(ref["instance_id"])))
            if inst is not None and id(inst) not in seen_ids:
                seen_ids.add(id(inst))
                resolved.append(inst)
        if not resolved:
            self.app.notify(
                tr("Referencing servers are not in the current instance list — refresh Instances first."),
                severity="warning",
                markup=False,
            )
            return
        if len(resolved) == 1:
            self.run_worker(self._do_edit_ref(resolved[0]), group="bw_vault_edit_ref", exclusive=True)
            return
        self.run_worker(
            self._pick_server_and_edit_ref(resolved, row, mode="manage"),
            group="bw_vault_edit_ref",
            exclusive=True,
        )

    async def _pick_server_and_edit_ref(
        self,
        servers: List[dict],
        row: dict,
        *,
        mode: str,
    ) -> None:
        chosen = await self.app.push_screen_wait(
            _BwRefServerPickerModal(
                servers,
                item_name=str(row.get("name") or row.get("item_id") or ""),
                mode=mode,
            )
        )
        if chosen is None:
            return
        if mode == "attach":
            await self._do_edit_ref(
                chosen,
                initial_item_id=str(row.get("item_id") or ""),
                initial_item_name=str(row.get("name") or ""),
            )
        else:
            await self._do_edit_ref(chosen)

    def action_migrate_to_vault(self) -> None:
        if platform_support.vault_unsupported():
            self.app.notify(vault_unsupported_text(), severity="warning", markup=False)
            return
        guard = getattr(self.app, "entitlement_guard", None)
        if guard is None:
            self.app.notify(
                tr("Sign in to Servonaut to use the Bitwarden SSH vault manager."),
                severity="warning",
                markup=False,
            )
            return
        allowed, _reason = guard.check(_ENTITLEMENT_FEATURE)
        if not allowed:
            self.app.notify(
                tr("Upgrade required — migrating keys to Servonaut Vault requires a Solo/Teams plan."),
                severity="warning",
                markup=False,
            )
            return
        if self._import_running:
            return
        if self._loading:
            self.app.notify(
                tr("Vault is still loading — try again in a moment."),
                severity="warning",
                markup=False,
            )
            return
        self._import_running = True
        self.run_worker(self._do_migrate_to_vault(), group="bw_vault_import", exclusive=True)

    async def _do_migrate_to_vault(self) -> None:
        from servonaut.screens.vault import VaultScreen
        from servonaut.screens.vault_import_modal import VaultImportModal

        try:
            vault_svc = getattr(self.app, "vault_command_service", None)
            if vault_svc is None or not getattr(self.app, "vault_available", False):
                self.app.notify(
                    tr("Set up or unlock your Servonaut Vault first to migrate SSH keys."),
                    severity="warning",
                    markup=False,
                )
                self.app.push_screen(VaultScreen())
                return
            # Each personal vault is read and verified before it is offered.
            busy = self.query_one(BusyIndicator)
            busy.start(tr("Loading your vaults…"))
            try:
                choices = await vault_svc.vault_choices()
            except Exception as exc:  # noqa: BLE001
                self.app.notify(
                    unopenable_sentence(exc, newer=newer_on(self.app))
                    or tr("Could not read Servonaut vaults: {error}", error=self._demo_safe(str(exc))),
                    severity="error",
                    markup=False,
                )
                return
            finally:
                busy.stop()
            if not choices:
                self.app.notify(
                    tr("Unlock your Servonaut Vault (or request write access) before migrating keys."),
                    severity="warning",
                    markup=False,
                )
                self.app.push_screen(VaultScreen())
                return

            if len(choices) == 1:
                chosen = choices[0]
            else:
                chosen = await self.app.push_screen_wait(_VaultTargetPickerModal(list(choices)))
                if chosen is None:
                    return

            selected = self._selected_row()
            preselect_id = str(selected["item_id"]) if selected and selected.get("item_id") else None
            learn_vault_choices(self.app, [chosen])
            vault_name = str(chosen.get("label") or "")
            summary = await self.app.push_screen_wait(
                VaultImportModal(
                    vault_svc,
                    str(chosen["vault_id"]),
                    session_service=self._service(),
                    vault_name=vault_name,
                    initial_source="bitwarden",
                    preselect_bw_item_id=preselect_id,
                    team_vault=chosen.get("kind") == "team",
                )
            )
            if isinstance(summary, dict) and (summary.get("imported") or summary.get("duplicates")):
                self.app.notify(
                    tr(
                        "Migrated to vault: {imported} imported, {duplicates} duplicate(s), "
                        "{skipped} skipped, {failed} failed.",
                        imported=summary.get("imported", 0),
                        duplicates=summary.get("duplicates", 0),
                        skipped=summary.get("skipped", 0),
                        failed=summary.get("failed", 0),
                    ),
                    markup=False,
                )
        finally:
            self._import_running = False

    def action_import_keys(self) -> None:
        # Same Solo/Teams gate as _refresh — the screen itself is reachable
        # from the sidebar unconditionally, so every data path must enforce it.
        guard = getattr(self.app, "entitlement_guard", None)
        if guard is None:
            self.app.notify(
                tr("Sign in to Servonaut to use the Bitwarden SSH vault manager."),
                severity="warning",
                markup=False,
            )
            return
        allowed, _reason = guard.check(_ENTITLEMENT_FEATURE)
        if not allowed:
            self.app.notify(
                tr("Upgrade required — the Bitwarden SSH vault is a Solo/Teams feature."),
                severity="warning",
                markup=False,
            )
            return
        if self._service() is None:
            self.app.notify(
                tr("Bitwarden session service unavailable."), severity="error", markup=False
            )
            return
        if self._import_running:
            return
        if self._loading:
            # _load may itself be resolving auth (and about to push its own
            # unlock modal); starting the import gate now would stack a second
            # unlock modal and skip the post-import refresh (_refresh
            # early-returns while _loading). Mirror of the _import_running
            # guard, in the other direction.
            self.app.notify(
                tr("Vault is still loading — try again in a moment."),
                severity="warning",
                markup=False,
            )
            return
        # Own group: sharing "bw_vault_mgr" with exclusive=True would cancel a
        # still-running _load, stranding an empty table on a "Loading…" status.
        self._import_running = True
        self.run_worker(self._do_import_keys(), group="bw_vault_import", exclusive=True)

    async def _do_import_keys(self) -> None:
        """Unlock → pick a directory → run the import modal → summarize."""
        from servonaut.screens.bw_dir_picker import BwDirPickerModal
        from servonaut.screens.bw_key_import import BwKeyImportModal

        try:
            svc = self._service()
            if svc is None:
                return
            state = await svc.status()
            if state is not BwAuthState.UNLOCKED:
                unlocked = await self.app.push_screen_wait(BwUnlockModal(svc))
                if not unlocked:
                    # Match the actual blocker — a fixed "locked" message would
                    # contradict the guidance the unlock modal just rendered
                    # for a missing CLI or a logged-out account.
                    if state is BwAuthState.NOT_INSTALLED:
                        message = tr(
                            "Bitwarden CLI not found — install it and ensure "
                            "`{command}` is on your PATH to import keys.",
                            command="bw",
                        )
                    elif state is BwAuthState.UNAUTHENTICATED:
                        message = tr(
                            "Not logged in to Bitwarden — run `{command}` in "
                            "your terminal, then retry.",
                            command="bw login",  # not-ui: command
                        )
                    else:
                        message = tr("Vault locked — unlock Bitwarden to import keys.")
                    self.app.notify(message, severity="warning", markup=False)
                    return

            directory = await self.app.push_screen_wait(BwDirPickerModal())
            if directory is None:
                return

            result = await self.app.push_screen_wait(BwKeyImportModal(directory, svc))
            if result is None:
                return
            self.app.notify(
                tr(
                    "Import finished: {imported} imported, {duplicates} duplicate(s), "
                    "{skipped} skipped, {failed} failed.",
                    imported=result.get("imported", 0),
                    duplicates=result.get("duplicates", 0),
                    skipped=result.get("skipped", 0),
                    failed=result.get("failed", 0),
                ),
                markup=False,
            )
            self._refresh()
        finally:
            self._import_running = False

    async def _do_edit_ref(
        self,
        instance: dict,
        *,
        initial_item_id: str = "",
        initial_item_name: str = "",
    ) -> None:
        from servonaut.screens.ssh_ref_editor import SshRefEditorModal

        target = ref_target(connection_instance(self.app, instance))
        bw_cfg = getattr(self.app, "bw_ssh_config_service", None)
        existing_ref = None
        if bw_cfg is not None:
            try:
                stored = await read_ref(bw_cfg, target) if target is not None else None
                existing_ref = stored.row if stored is not None else None
            except Exception as exc:  # noqa: BLE001
                logger.debug("existing ref lookup failed: %s", type(exc).__name__)
        if initial_item_id:
            existing_item_id = ""
            if isinstance(existing_ref, dict):
                cred = existing_ref.get("ssh_credential_ref")
                if isinstance(cred, dict):
                    existing_item_id = str(cred.get("item_id") or "")
            if existing_ref is not None and existing_item_id != initial_item_id:
                self.app.notify(
                    tr("This server already has a Bitwarden key — Save will replace it with the selected item."),
                    severity="warning",
                    markup=False,
                )
            modal = SshRefEditorModal(
                instance,
                existing_ref=existing_ref,
                initial_item_id=initial_item_id,
                initial_item_name=initial_item_name,
            )
        else:
            modal = SshRefEditorModal(instance, existing_ref=existing_ref)
        changed = await self.app.push_screen_wait(modal)
        if changed:
            self._refresh()
