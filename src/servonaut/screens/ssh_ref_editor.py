"""Per-instance Bitwarden SSH ref manager modal."""

from __future__ import annotations

import logging
from typing import Optional

from servonaut.i18n import tr
from servonaut.utils.markup import escape_markup as escape
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen

from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.widgets.action_button import action_label
from servonaut.widgets.dialogs import (
    DialogActions, DialogBody, DialogFrame, DialogNotificationSpace,
)
from textual.widgets import Button, Collapsible, Input, Label, Static

from servonaut.screens.bw_item_picker import BwItemPickerModal
from servonaut.services.bw_ssh_config_service import BITWARDEN_PM_PROVIDER
from servonaut.utils.validation import validate_item_id, ValidationError
from servonaut.screens._demo_resolve import connection_instance, refuse_unresolved
from servonaut.services.ssh_ref_keying import (
    CustomRefsUnsupportedError,
    RefTarget,
    delete_ref,
    ref_target,
    save_ref,
)

logger = logging.getLogger(__name__)

_HELP_TEXT = tr(
    "Browse your Bitwarden vault and pick the SSH key for this server. "
    "The item must be a native SSH item (BW 2023.10+). The picker is local — "
    "Servonaut's servers never see your vault."
)

_CUSTOM_REFS_UNSUPPORTED = tr(
    "The Servonaut service does not accept Bitwarden SSH refs for custom servers "
    "yet. Nothing was saved."
)
_UNSUPPORTED_SERVER = tr(
    "Bitwarden SSH refs are not available for this kind of server. "
    "Nothing was changed."
)


class SshRefEditorModal(CloseWhenShownMixin, ButtonKeysMixin, ModalScreen[bool]):
    """Per-instance BW SSH ref manager.

    Returns True if a ref was saved or deleted (so the caller can refresh
    the instance table). Returns False if the user cancelled.
    """

    DEFAULT_CLASSES = "dialog-screen"

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel")),
        Binding("ctrl+o", "press_button('pick_btn')", tr("Pick from vault"), show=False),
        Binding("ctrl+s", "press_button('save_btn')", tr("Save"), show=False),
    ]

    DEFAULT_CSS = ""  # all styling lives in the styles/ bundle

    def __init__(
        self,
        instance: dict,
        existing_ref: Optional[dict] = None,
        *,
        initial_item_id: str = "",
        initial_item_name: str = "",
    ) -> None:
        """
        Args:
            instance: Servonaut instance dict (must have 'id', 'provider',
                'name'). Used to render context. The route key of the ref is
                derived by the shared keying from the server's real record
                (the one behind a demo-mode row), not from this dict's label.
            existing_ref: If set, the modal is in EDIT mode (Delete + Save
                buttons enabled, fields pre-populated from
                existing_ref['ssh_credential_ref']). If None, ADD mode
                (only Save + Cancel, no Delete).
            initial_item_id: Optional Bitwarden SSH item UUID to pre-fill in ADD mode.
            initial_item_name: Optional display label for *initial_item_id*.
        """
        super().__init__()
        self._instance = instance
        self._existing_ref = existing_ref
        self._edit_mode = existing_ref is not None
        self._initial_item_id = initial_item_id.strip()
        self._initial_item_name = initial_item_name.strip()
        # Display name of the currently selected item (set by the picker, or the
        # stored UUID when editing a pre-existing ref whose name we don't have).
        self._selected_item_name: str = ""
        # Defaults sourced from the saved personal ssh-config (loaded in on_mount).
        self._default_collection_id: str = ""
        self._default_vault_url: str = ""

    def _selected_text(self) -> str:
        """Markup for the read-only "Selected:" line."""
        if self._selected_item_name:
            return tr("[bold]Selected:[/bold] {name}", name=escape(self._selected_item_name))
        return tr("[dim]No SSH key selected — pick one from your vault (or use Advanced).[/dim]")

    def compose(self) -> ComposeResult:
        """Compose the SSH ref editor modal."""
        ref = (
            self._existing_ref.get("ssh_credential_ref", {})
            if self._existing_ref
            else {}
        )
        safe_name = escape(self._instance.get("name") or self._instance.get("id", ""))

        if self._edit_mode:
            title = tr("[bold]Edit BW SSH Ref — {server}[/bold]", server=safe_name)
        else:
            title = tr("[bold]Add BW SSH Ref — {server}[/bold]", server=safe_name)

        existing_item_id = ref.get("item_id", "") if isinstance(ref, dict) else ""
        existing_collection_id = ref.get("collection_id", "") if isinstance(ref, dict) else ""
        existing_vault_url = ref.get("vault_url", "") if isinstance(ref, dict) else ""

        # Demo mode: the stored ids identify the operator's vault records.
        # Show a same-shaped fake on the Selected line and leave the editable
        # fields empty — a save with an empty item id is rejected, so the
        # stored ref cannot be overwritten with the fake.
        redaction = getattr(self.app, "redaction_service", None)
        self._demo = bool(getattr(self.app, "demo_mode", False) and redaction)
        if self._initial_item_id:
            if self._demo:
                shown_item_id = (
                    redaction.redact_name(self._initial_item_name)
                    if self._initial_item_name
                    else redaction.redact_instance_id(self._initial_item_id)
                )
                existing_item_id = ""
                if self._edit_mode:
                    existing_collection_id = existing_vault_url = ""
            else:
                if self._edit_mode and str(self._initial_item_id) != str(existing_item_id or ""):
                    existing_collection_id = ""
                    existing_vault_url = ""
                existing_item_id = self._initial_item_id
                shown_item_id = self._initial_item_name or self._initial_item_id
        elif self._demo:
            shown_item_id = redaction.redact_instance_id(existing_item_id) if existing_item_id else ""
            existing_item_id = existing_collection_id = existing_vault_url = ""
        else:
            shown_item_id = existing_item_id

        # Pre-existing ref: we only persisted the UUID, so show it on the
        # Selected line until/unless the user re-picks from the vault.
        if shown_item_id:
            self._selected_item_name = shown_item_id

        buttons: list = [
            Button(tr("Cancel"), variant="default", id="cancel_btn"),
        ]
        if self._edit_mode:
            buttons.append(Button(tr("Delete"), variant="error", id="delete_btn"))
        # A server without a route key can't hold a ref: offer nothing that would be refused.
        supported = self._ref_target() is not None
        if supported:
            buttons.append(Button(action_label(tr("Save"), "ctrl+s"), variant="primary", id="save_btn"))

        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Vertical(
                Static(title, id="ssh_ref_editor_title"),
                Static(_HELP_TEXT, id="ssh_ref_editor_help"),
            ),
            body=DialogBody(
                Static(self._selected_text() if supported else _UNSUPPORTED_SERVER, id="ssh_ref_selected"),
                *([Horizontal(
                    Button(action_label(tr("Pick from vault…"), "ctrl+o"), variant="primary", id="pick_btn"),
                    classes="ssh_ref_pick_row",
                )] if supported else []),
                *([Collapsible(
                    Label(tr("Item ID")),
                    Input(
                        value=existing_item_id,
                        id="item_id",
                        placeholder=tr("Bitwarden item UUID"),
                    ),
                    Label(tr("Collection ID (optional)")),
                    Input(
                        value=existing_collection_id,
                        id="collection_id",
                        placeholder=tr("(optional) collection UUID"),
                    ),
                    Label(tr("Vault URL (optional)")),
                    Input(
                        value=existing_vault_url,
                        id="vault_url",
                        placeholder=tr("(optional) {url}", url="https://vault.bitwarden.com"),
                    ),
                    title=tr("Advanced — paste UUID / collection / vault"),
                    collapsed=True,
                    id="ssh_ref_advanced",
                )] if supported else []),
                id="ssh_ref_fields",
            ),
            actions=DialogActions(*buttons, classes="ssh_ref_actions_row"),
            size="large",
            id="ssh_ref_editor_container",
        )

    def on_mount(self) -> None:
        """Load saved ssh-config defaults so the user never re-enters them."""
        self.run_worker(self._load_defaults(), group="ssh_ref_io", exclusive=False)

    async def _load_defaults(self) -> None:
        """Pre-fill empty collection/vault fields from the personal ssh-config."""
        svc = getattr(self.app, "bw_ssh_config_service", None)
        if svc is None:
            return
        try:
            cfg = await svc.get_personal_config()
        except Exception as exc:  # noqa: BLE001 — defaults are best-effort
            logger.debug("ssh-config default load failed: %s", exc)
            return
        if not cfg:
            return
        inner = cfg.get("config") or {}
        self._default_vault_url = inner.get("vault_url", "") or ""
        self._default_collection_id = inner.get("default_collection_id", "") or ""
        if getattr(self, "_demo", False):
            # Same reasoning as the stored ids: keep the vault URL and the
            # collection id off the editable fields while recording.
            return
        try:
            vault_input = self.query_one("#vault_url", Input)
            if not vault_input.value and self._default_vault_url:
                vault_input.value = self._default_vault_url
            coll_input = self.query_one("#collection_id", Input)
            if not coll_input.value and self._default_collection_id:
                coll_input.value = self._default_collection_id
        except Exception:  # noqa: BLE001
            pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Route button presses."""
        btn_id = event.button.id
        if btn_id == "cancel_btn":
            self.dismiss(False)
        elif btn_id == "pick_btn":
            self.run_worker(self._do_pick(), group="ssh_ref_io", exclusive=True)
        elif btn_id == "save_btn":
            self.run_worker(self._do_save(), group="ssh_ref_io", exclusive=True)
        elif btn_id == "delete_btn":
            self.run_worker(self._do_delete(), group="ssh_ref_io", exclusive=True)

    def action_cancel(self) -> None:
        """Escape binding — dismiss False."""
        self.dismiss(False)

    async def _do_pick(self) -> None:
        """Launch the vault picker and apply the chosen item to the form."""
        current_collection = self.query_one("#collection_id", Input).value.strip()
        current_vault = self.query_one("#vault_url", Input).value.strip()
        result = await self.app.push_screen_wait(
            BwItemPickerModal(
                default_collection_id=current_collection or self._default_collection_id or None,
                default_vault_url=current_vault or self._default_vault_url or None,
            )
        )
        if not result:
            return
        item_id = result.get("item_id")
        if not item_id:
            return
        # The Advanced item_id Input is the canonical store the save path reads.
        self.query_one("#item_id", Input).value = item_id
        display_name = result.get("item_name") or item_id
        # Demo-mode: the picker already scrubs item_name, but guard here too so
        # the Selected line never renders an un-redacted vault name.
        if getattr(self.app, "demo_mode", False) and getattr(self.app, "redaction_service", None):
            display_name = self.app.redaction_service.scrub_stream(display_name)
        self._selected_item_name = display_name
        self.query_one("#ssh_ref_selected", Static).update(self._selected_text())
        if result.get("collection_id"):
            self.query_one("#collection_id", Input).value = result["collection_id"]
        if result.get("vault_url"):
            self.query_one("#vault_url", Input).value = result["vault_url"]

    def _forget_bw_refs(self, *item_ids: str) -> None:
        """Drop the memoised refs, and the key files of *item_ids*, so a saved or removed ref applies at once."""
        forget = getattr(getattr(self.app, "bw_ssh_keys", None), "forget_refs", None)
        if callable(forget):
            forget([item for item in (*item_ids, self._existing_item_id()) if item])

    def _existing_item_id(self) -> str:
        """The item id of the ref this editor opened with ('' when none)."""
        ref = (self._existing_ref or {}).get("ssh_credential_ref", {})
        return str(ref.get("item_id") or "") if isinstance(ref, dict) else ""

    def _ref_target(self) -> Optional[RefTarget]:
        """Route key(s) for this server, from its real record."""
        return ref_target(connection_instance(self.app, self._instance))

    async def _do_save(self) -> None:
        """Validate inputs and call PUT API."""
        from servonaut.services.api_client import APIError

        if refuse_unresolved(self.app, self._instance):
            return

        item_id_input = self.query_one("#item_id", Input)
        collection_id_input = self.query_one("#collection_id", Input)
        vault_url_input = self.query_one("#vault_url", Input)

        item_id_value = item_id_input.value.strip()
        collection_id_value = collection_id_input.value.strip()
        vault_url_value = vault_url_input.value.strip()

        if not item_id_value:
            self.app.notify(
                tr("Pick an SSH key from your vault first (or paste an Item ID under Advanced)."),
                severity="error",
                markup=False,
            )
            return

        try:
            validate_item_id(item_id_value)
        except ValidationError:
            self.app.notify(
                tr("Item ID looks invalid — expected a Bitwarden UUID (alphanumeric + hyphens)."),
                severity="error",
                markup=False,
            )
            return

        bw_service = getattr(self.app, "bw_ssh_config_service", None)
        if bw_service is None:
            self.app.notify(
                tr("BW SSH service not available (sign in required)."),
                severity="warning",
                markup=False,
            )
            return

        target = self._ref_target()
        if target is None:
            self.app.notify(_UNSUPPORTED_SERVER, severity="error", markup=False)
            return

        ssh_credential_ref: dict = {"item_id": item_id_value}
        if collection_id_value:
            ssh_credential_ref["collection_id"] = collection_id_value
        if vault_url_value:
            ssh_credential_ref["vault_url"] = vault_url_value

        try:
            await save_ref(
                bw_service, target, ssh_credential_ref, BITWARDEN_PM_PROVIDER,
            )
        except CustomRefsUnsupportedError:
            self.app.notify(
                _CUSTOM_REFS_UNSUPPORTED, severity="error", markup=False,
            )
            return
        except APIError as exc:
            if exc.status == 402:
                self.app.notify(
                    tr("Personal SSH refs require a paid plan. Upgrade at /pricing."),
                    severity="warning",
                    markup=False,
                )
            elif exc.status == 422:
                self.app.notify(exc.message, severity="error", markup=False)
            else:
                self.app.notify(
                    tr("Failed to save SSH ref: {reason}", reason=exc.message),
                    severity="error",
                    markup=False,
                )
            return
        except Exception as exc:
            self.app.notify(
                tr("Failed to save SSH ref: {reason}", reason=exc),
                severity="error",
                markup=False,
            )
            return

        self._forget_bw_refs(item_id_value)
        self.dismiss_when_shown(True)

    async def _do_delete(self) -> None:
        """Call DELETE API and dismiss."""
        from servonaut.services.api_client import APIError

        if refuse_unresolved(self.app, self._instance):
            return

        bw_service = getattr(self.app, "bw_ssh_config_service", None)
        if bw_service is None:
            self.app.notify(
                tr("BW SSH service not available (sign in required)."),
                severity="warning",
                markup=False,
            )
            return

        target = self._ref_target()
        if target is None:
            self.app.notify(_UNSUPPORTED_SERVER, severity="error", markup=False)
            return

        try:
            await delete_ref(bw_service, target)
        except APIError as exc:
            # One of the keys may already be gone: drop what is memoised.
            self._forget_bw_refs()
            self.app.notify(
                tr("Failed to delete SSH ref: {reason}", reason=exc.message),
                severity="error",
                markup=False,
            )
            return
        except Exception as exc:
            self._forget_bw_refs()
            self.app.notify(
                tr("Failed to delete SSH ref: {reason}", reason=exc),
                severity="error",
                markup=False,
            )
            return

        self._forget_bw_refs()
        self.dismiss_when_shown(True)
