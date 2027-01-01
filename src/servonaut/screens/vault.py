"""Native encrypted-vault TUI surface.

Names are decrypted locally for selection; secret values require a confirmed reveal.
The application injects ``vault_command_service`` during paid-service setup;
the screen never constructs cryptographic or HTTP services itself.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import re
import secrets
import time
from dataclasses import replace
from pathlib import Path
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from typing import Any, Optional

from rich.text import Text
from textual.content import Content
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.message import Message
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, DataTable, Footer, Input, Select, SelectionList, Static
from textual.widgets.selection_list import Selection
from textual.timer import Timer
from textual.worker import Worker

from servonaut.screens._vault_command_words import as_sentence, cause_words, failure_words, names_of, said_words
from servonaut.services.vault.crypto_v2 import RECOVERY_KEY_PREFIXES
from servonaut.i18n import tr, trc, trn
from servonaut.utils.markup import cell, literal
from servonaut.utils.vault_demo import (
    learn, learn_create_choices, learn_devices, learn_ids, learn_people, learn_server_choices,
    learn_team_choices, learn_vaults, said_with_stand_ins, stand_in, vault_text, with_stand_ins,
)
from servonaut.screens._account_refresh import refresh_account
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._vault_devices_part import NewerDevicesPart
from servonaut.screens._vault_key_change_part import KeyChangePart
from servonaut.screens._vault_recover_part import RecoverVaultPart
from servonaut.screens._vault_recovery_keys_part import RecoveryKeysPart
from servonaut.screens._vault_status_part import NewerStatusPart
from servonaut.screens._vault_upgrade_part import UpgradePart
from servonaut.screens import _vault_reset_wait as reset_wait
from servonaut.screens._vault_reset import (
    confirm_reset, let_in_message, replaced_recovery_key_message, spent_recovery_key_message,
)
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault_first_recipients import NamingConfirmScreen
from servonaut.screens._vault_platform_text import vault_unsupported_text
from servonaut.screens._demo_resolve import UNRESOLVED_MESSAGE, real_fleet_rows, team_rows
from servonaut.screens._numbers_hidden import approval_button, numbers_hidden, numbers_note, refuse_hidden_numbers, sync_approval
from servonaut.screens._batch_status import failure_details
from servonaut.screens._vault_bind import apply_vault_binding, format_vault_bind_error
from servonaut.services.vault.device_flow2 import conflict_words
from servonaut.screens.bulk_action import BulkActionModal, BulkPreset
from servonaut.screens.vault_rename_key_modal import VaultRenameKeyModal
from servonaut.screens.vault_start_over import (
    IMPORT_SSH,
    MEMORY_SYNC,
    AfterStartOver,
    VaultStartOverScreen,
)
from servonaut.services.api_client import APIError, ClientUpdateRequiredError
from servonaut.services.client_identity import format_update_required_message
from servonaut.screens._vault_next_part import RECOVER, NextStepPart, nothing_left_to_confirm
from servonaut.screens._vault_blocked import blocked_sentence, state_word, unfinished_sentence
from servonaut.services.vault.reset_impact import ResetImpact
from servonaut.services import format2_switch
from servonaut.services.vault import onboarding, platform_support
from servonaut.services.vault.ca_certificates import when_label
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.app_update import client_switch, needs_app_update
from servonaut.services.vault.role_limits import refused_by_role
from servonaut.services.vault.start_over import key_change_out_of_reach, offer, shows_newer_format, vault_state
from servonaut.services.vault.display import (
    IdentityApprovalRequest, approval_title, device_status_label, exposure_subject, grant_summary,
    key_change_refusal, key_change_required, markup_literal, may_change_vault_key, member_approval_lines,
    own_identity_reported, registered_question_who, role_label, roster_status_label, vault_allows,
    rotation_summary, ssh_rotation_failure, vault_key_rotated_first,
    shown_text, strip_terminal_controls, terminal_safe,
)
from servonaut.services.vault.safety_numbers import (
    NUMBER_LINES, UNCHECKED_REASON, Numbers, State, of_hex, without_numbers,
)
from servonaut.services.vault.team_vault_client import (
    VaultIdentityApprovalNeeded, VaultNoAccessError, VaultRecoveryUnfinished,
)
from servonaut.services.vault.errors import (
    APP_KEY_NOT_SHOWN, RECOVERY_KEY_NOT_A_KEY, RECOVERY_KEY_NOT_THIS_IDENTITY, RECOVERY_KEY_TYPO, key_change_of,
    VaultKeyInUse, VaultRecoveryNotConfirmed, loggable_failure,
    VaultDeviceRejected,
)
from servonaut.services.vault.identity_client import RecoveryKeyMismatchError
from servonaut.services.vault.identity_store import home_relative
from servonaut.services.vault.pending_reset import AWAITING_RESET, pending_reset, with_reset_device
from servonaut.services.vault.items import APP_KEY_LABELS
from servonaut.services.vault.removed_keys import short_id
from servonaut.services.vault.duplicates import copy_state, created_time, duplicate_copies
from servonaut.widgets.action_button import ActionButton, ActionRow, action_label
from servonaut.widgets.filterable_selection import SortOrder
from servonaut.widgets.busy_indicator import BusyIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickList
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.widgets.dialogs import (
    DIALOG_MINIMAL,
    DIALOG_ROOMY,
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions, DialogBody, DialogContent, DialogFrame, DialogNotificationSpace,
)
from servonaut.widgets.secret_input import SecretInput
from servonaut.widgets.redrawn_table import RedrawnTable

logger = logging.getLogger(__name__)

_STRAIGHT_QUOTES = re.compile('"([^"\n]*)"')

_ITEM_NAME_DISPLAY_MAX = 60

# The views of the records table: button id, words, key hint, short words.
_VIEW_TABS = (
    ("vault_vaults", tr("Vaults"), "l", None),
    ("vault_items", tr("Items"), "i", None),
    ("vault_devices", tr("Devices"), "d", None),
    ("vault_roster", tr("Members"), "m", None),
    ("vault_exposures", tr("Exposures"), "e", None),
    ("vault_recovery_keys", tr("Recovery keys"), "j", tr("Recovery")),
)
# Why an exposure was opened, by the service's code.
_EXPOSURE_REASON = {
    "member_removed": tr("A member was removed"),
    "member_left": tr("A member left the team"),
    "member_demoted": tr("A member became a viewer"),
    "device_compromised": tr("A device was reported compromised"),
    "identity_compromised": tr("An identity was reported compromised"),
}
# The view each table mode belongs to; a rotation result is part of Exposures.
_VIEW_FOR_MODE = {
    "vaults": "vault_vaults", "items": "vault_items", "devices": "vault_devices",
    "roster": "vault_roster", "exposures": "vault_exposures", "rotation": "vault_exposures",
    "recovery_keys": "vault_recovery_keys",
}
_COUNT_KEY_FOR_HEADING = {
    "vaults": "vault_vaults", "items": "vault_items", "devices": "vault_devices",
    "roster": "vault_roster", "exposures": "vault_exposures", "recovery_keys": "vault_recovery_keys",
}
# The app remembers the last view for the session, so reopening the screen returns to it.
# Seconds the cursor rests before the inspector shows the new row.
_FACTS_DELAY = 0.1
_LAST_VIEW_ATTR = "vault_last_view"
_LAST_VAULT_ATTR = "vault_last_vault"
# The inspector's groups in their usual order; the group holding the suggested next step leads.
_GROUP_ORDER = (
    "vault_onboarding_group", "vault_keys_group", "vault_recovery_group", "vault_identity_group",
    "vault_maintenance_group", "vault_danger_group",
)
# Off while the selected vault takes a newer version to open; its facts say why. Items,
# members and exposures stay, and say it in place of their list.
_ACTIONS_NEEDING_THE_VAULT_KEY = (
    "vault_import", "vault_bind_key", "vault_grants", "vault_rotate", "vault_reveal", "vault_rename_key",
    "vault_delete_key", "vault_delete_keys", "vault_resolve_exposure", "vault_rotate_exposure",
    "vault_new_recovery_key", "vault_upgrade",
)
# The vault permission each of these actions needs; without it the action is off, and not
# offered at all when the reader's role is why. "Process grants" is not one of them: a member
# approves a changed identity on this computer with it.
_NEEDED_PERMISSION = {
    "vault_import": "write_items", "vault_rename_key": "write_items", "vault_delete_key": "write_items",
    "vault_delete_keys": "write_items", "vault_rotate": "rotate",
    "vault_exposures": "view_exposures", "vault_resolve_exposure": "view_exposures",
    "vault_rotate_exposure": "view_exposures",
}
# Their keys. Each still answers, with who may do this, when the reader's role rules it out.
_GUARDED_KEYS = {
    "p": "vault_import", "n": "vault_rename_key", "x": "vault_delete_key", "D": "vault_delete_keys",
    "R": "vault_rotate", "e": "vault_exposures", "o": "vault_resolve_exposure",
    "t": "vault_rotate_exposure",
}
# Actions whose role marks them as risky; the suggested next step never replaces it.
_FIXED_ROLES = frozenset({
    "vault_rotate", "vault_recovery_rotate", "vault_reset", "vault_delete_key",
    "vault_start_over", "vault_lost_devices",
    "vault_delete_keys", "vault_rotate_exposure", "vault_cancel_wait",
    "vault_upgrade", "vault_remove_recovery_key",
})
_KIND_WORD = {"personal": trc("vault kind", "personal"), "team": trc("vault kind", "team")}
# The line naming the suggested next step, by the button that performs it.
_NEXT_STEP = {
    "vault_setup": tr("Next: Setup"),
    "vault_add_device": tr("Next: Add device"),
    "vault_recover": tr("Next: Recover"),
    "vault_reset": tr("Next: Reset identity"),
    "vault_confirm_identity": tr("Next: Send a new link"),
    "vault_create": tr("Next: Create vault"),
    "vault_check_link": tr("Next: I opened it: check now"),
    "vault_approve": tr("Next: Approve device"),
    "vault_new_recovery_key": tr("Next: New recovery key"),
    "vault_remove_recovery_key": tr("Next: Remove key"),
    "vault_rotate": tr("Next: Change vault key"),
    "vault_recover_vault": tr("Next: Recover this vault"),
}
# Views that act on one chosen vault; reopening them needs a vault to be selected.
_SCOPED_VIEWS = ("vault_items", "vault_roster", "vault_exposures", "vault_recovery_keys")
# The controls only the newer vault format has, by the method that says whether one is offered.
# Each is shown when its part lists it in ``SHOWN`` as well.
_NEWER_OFFERS = {
    "vault_recovery_keys": "_offers_recovery_keys",
    "vault_new_recovery_key": "_offers_new_recovery_key",
    "vault_remove_recovery_key": "_offers_remove_recovery_key",
    "vault_upgrade": "_offers_upgrade",
    "vault_recover_vault": "_offers_recover_vault",
}


_IDENTITY_KEY_REFUSALS = (RECOVERY_KEY_NOT_A_KEY, RECOVERY_KEY_TYPO, RECOVERY_KEY_NOT_THIS_IDENTITY)


def _log_identity_failure(action: str, exc: BaseException) -> None:
    """Log an identity step that failed: the toast names only the error type."""
    logger.warning("Vault %s failed", action, exc_info=exc)


async def _invoke(service: Any, method: str, /, **kwargs: Any) -> Any:
    target = getattr(service, method, None)
    if target is None and isinstance(service, Mapping):
        target = service.get(method)
    if target is None:
        raise RuntimeError(f"Vault service does not provide {method}().")  # not-ui: developer error
    result = target(**kwargs)
    return await result if hasattr(result, "__await__") else result


def scrub_for_demo(app: Any, value: object) -> str:
    """Redact rendered server/user metadata in demo mode; values stay real.

    Terminal control characters are removed from everything shown, so text
    from the service or a teammate cannot send escape sequences to the
    terminal; line breaks and tabs stay.
    """
    return vault_text(app, strip_terminal_controls(value))


def _exposure_who(row: Mapping[str, Any]) -> str:
    return exposure_subject(row, lambda user_id: tr("User {id}", id=user_id))


def _exposure_reason(row: Mapping[str, Any]) -> str:
    """The reason in words; a code without words is shown as it reads."""
    code = str(row.get("reason") or "")
    return _EXPOSURE_REASON.get(code) or code.replace("_", " ")


def _approval_poll_delay(service: Any, attempt: int) -> float:
    """Read a validated approval/reset backoff from the injected facade."""
    delay_for = getattr(service, "approval_poll_delay", None)
    if not callable(delay_for):
        raise RuntimeError("Vault approval polling is not configured.")  # not-ui: developer error
    delay = delay_for(attempt)
    if isinstance(delay, bool) or not isinstance(delay, (int, float)) or not math.isfinite(delay) or delay <= 0:
        raise RuntimeError("Vault approval polling is not configured.")  # not-ui: developer error
    return float(delay)


class VaultRevealModal(ModalScreen[None]):
    """Show one explicitly requested plaintext value without Rich interpolation."""

    DEFAULT_CLASSES = "dialog-screen"

    BINDINGS = [Binding("escape", "dismiss_modal", tr("Close"), show=True)]

    def __init__(self, item: Mapping[str, Any]) -> None:
        super().__init__()
        self._item = item

    def compose(self) -> ComposeResult:
        plaintext = self._item.get("plaintext")
        plaintext = plaintext if isinstance(plaintext, Mapping) else self._item
        value = plaintext.get("value") or plaintext.get("private_key_openssh") or ""
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Revealed vault item[/bold]")),
            body=DialogBody(Static(markup_literal(strip_terminal_controls(str(value))), id="vault_revealed_value")),
            actions=DialogActions(Button(tr("Close"), id="vault_reveal_close")),
            size="large", id="vault_reveal_modal",
        )

    def on_button_pressed(self, _event: Button.Pressed) -> None:
        self.dismiss()

    def action_dismiss_modal(self) -> None:
        self.dismiss()


class VaultSecretPromptModal(ButtonKeysMixin, ModalScreen[Optional[str]]):
    """Collect one secret through a masked Textual input without displaying it."""

    DEFAULT_CLASSES = "dialog-screen"
    # Escape is the dialog's Cancel: the same button, so the same result.
    BINDINGS = [Binding("escape", "press_button('vault_secret_cancel')", tr("Cancel"), show=False)]

    DEFAULT_CSS = """
    VaultSecretPromptModal .vault-secret-error { width: 1fr; height: auto; color: $text-error; }
    """

    def __init__(
        self, title: str, prompt: str, *, printed_key: bool = False, value: str = "", error: str = "",
    ) -> None:
        """*printed_key* keeps an empty field open; *value* and *error* are of a key that was refused."""
        super().__init__()
        self._title = title
        self._prompt = prompt
        self._printed_key = printed_key
        self._value = value
        self._error = error

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(markup_literal(self._title)),
            body=DialogBody(Static(markup_literal(self._prompt))),
            status=SecretInput(id="vault_secret_input"),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_secret_cancel"),
                Button(tr("Continue"), id="vault_secret_continue"),
            ),
            size="standard", id="vault_secret_modal",
        )

    def on_mount(self) -> None:
        field = self.query_one("#vault_secret_input", Input)
        if self._value:  # never empties what is in the field already
            field.value = self._value
        field.focus()
        if self._error:  # only then: the dialog looks as ever without it
            entry = self.query_one(SecretInput)
            entry.parent.mount(Static(self._error, classes="vault-secret-error", markup=False), after=entry)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Enter in the field is Continue."""
        event.stop()
        self.action_press_button("vault_secret_continue")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vault_secret_continue":
            value = self.query_one("#vault_secret_input", Input).value
            if value or not self._printed_key:
                self.dismiss(value or None)
        else:
            self.dismiss(None)


def _grouped_key(key: str, per_line: int = 6) -> str:
    """Break a recovery key only between groups, so no group is split across lines."""
    groups = [group for group in key.split("-") if group]
    lines = ["-".join(groups[index : index + per_line]) for index in range(0, len(groups), per_line)]
    return "-\n".join(lines)


RECOVERY_CANCEL_HINT_SETUP = tr("Cancel to set up later.")
RECOVERY_CANCEL_HINT_ROTATE = tr("Cancel keeps your current recovery key.")
RECOVERY_CANCEL_HINT_RESET = tr("Cancel keeps your current vault identity.")


class VaultRecoveryConfirmModal(ButtonKeysMixin, ModalScreen[bool]):
    """Show a recovery key once and require two randomly selected groups."""

    DEFAULT_CLASSES = "dialog-screen"
    # Escape is the Cancel button: it sets was_cancelled the same way.
    BINDINGS = [Binding("escape", "press_button('vault_recovery_cancel')", tr("Cancel"), show=False)]
    # The key is shown once, so all of it is in view without scrolling. With the
    # two re-entry fields, the buttons and a line about the sheet that needs 42
    # rows; a shorter terminal takes the shared compact chrome.
    VERTICAL_BREAKPOINTS = [(0, DIALOG_MINIMAL), (42, DIALOG_ROOMY)]

    def __init__(
        self, recovery_key: str, *, cancel_hint: str = "", heading: str = "", sheet: str = "",
        cancel: str = "", confirm: str = "",
    ) -> None:
        """*heading*, *cancel* and *confirm* replace the dialog's own words.

        *sheet* is what to write on the paper above the key.
        """
        super().__init__()
        self._recovery_key = recovery_key
        self._cancel_hint = cancel_hint
        self._heading = heading
        self._sheet = sheet
        self._cancel_words = cancel
        self._confirm_words = confirm
        self.was_cancelled = False
        self._groups = [part for part in recovery_key.replace(" ", "-").split("-") if part]
        # The leading format marker is public; proving it does not prove that
        # the user recorded any recovery-key material. Retain original indexes
        # so the displayed group numbers match the key the user wrote down.
        secret_indices = [
            index for index, group in enumerate(self._groups)
            if group.upper() not in RECOVERY_KEY_PREFIXES
        ]
        self._checks = sorted(secrets.SystemRandom().sample(secret_indices, 2)) if len(secret_indices) >= 2 else []

    def compose(self) -> ComposeResult:
        fields = [
            SecretInput(placeholder=tr("Re-enter group {number}", number=index + 1), id=f"vault_recovery_group_{index}")
            for index in self._checks
        ]
        hint = (
            [Static(self._cancel_hint, id="vault_recovery_cancel_hint", markup=False)]
            if self._cancel_hint else []
        )
        sheet = [Static(self._sheet, id="vault_recovery_sheet", markup=False)] if self._sheet else []
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(self._heading or tr(
                "[bold]Record this recovery key offline. It will not be shown again.[/bold]")),
            body=DialogBody(
                *sheet,
                Static(markup_literal(_grouped_key(self._recovery_key)), id="vault_recovery_key"),
                Static(tr("Groups are counted from the left; the first group is group 1."), id="vault_recovery_hint"),
            ),
            status=Vertical(self._mismatch_notice(), *fields),
            # The hint says how to leave, so it sits beside the buttons: the
            # body scrolls and would hide it on a short terminal.
            actions=DialogActions(
                *hint,
                Button(action_label(self._cancel_words or tr("Cancel"), "esc"), id="vault_recovery_cancel"),
                Button(self._confirm_words or tr("Confirm"), id="vault_recovery_confirm"),
            ),
            size="large", id="vault_recovery_confirm_modal",
        )

    @staticmethod
    def _mismatch_notice() -> Static:
        """Hidden until a re-entered group does not match."""
        notice = Static("", id="vault_recovery_mismatch", markup=False)
        notice.display = False
        return notice

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Enter moves to the next re-entry field; in the last one it confirms."""
        event.stop()
        fields = [self.query_one(f"#vault_recovery_group_{index}", Input) for index in self._checks]
        if event.input not in fields:
            return
        position = fields.index(event.input)
        if position + 1 < len(fields):
            fields[position + 1].focus()
        elif all(field.value.strip() for field in fields):
            self.action_press_button("vault_recovery_confirm")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.was_cancelled = event.button.id == "vault_recovery_cancel"
        if event.button.id != "vault_recovery_confirm" or len(self._checks) != 2:
            self.dismiss(False)
            return
        wrong = [
            index for index in self._checks
            if self.query_one(f"#vault_recovery_group_{index}", Input).value.strip().upper() != self._groups[index].upper()
        ]
        if wrong:
            self._show_mismatch(wrong)
            return
        self.dismiss(True)

    def _show_mismatch(self, wrong: list[int]) -> None:
        """Keep the key on screen and point at each group that does not match."""
        numbers = [index + 1 for index in wrong]
        if len(numbers) == 1:
            message = tr("Group {number} does not match. Check what you wrote down and try again.", number=numbers[0])
        else:
            message = tr(
                "Groups {first} and {second} do not match. Check what you wrote down and try again.",
                first=numbers[0], second=numbers[1],
            )
        notice = self.query_one("#vault_recovery_mismatch", Static)
        notice.update(message)
        notice.display = True
        for index in wrong:
            self.query_one(f"#vault_recovery_group_{index}", Input).value = ""
        self.query_one(f"#vault_recovery_group_{wrong[0]}", Input).focus()


class VaultSasConfirmModal(ButtonKeysMixin, ModalScreen[bool]):
    """Hold the one approval comparison at the UI boundary."""

    DEFAULT_CLASSES = "dialog-screen"
    # Escape is the dialog's Cancel: the same button, so the same result.
    BINDINGS = [
        Binding("escape", "press_button('vault_sas_no')", tr("Cancel"), show=False),
        Binding("n", "press_button('vault_sas_no')", tr("Mismatch"), show=False),
        # Matches has no key: the same y that opens this dialog (or its repeat)
        # must never accept the comparison before the number is read.
    ]

    def __init__(self, sas: str) -> None:
        super().__init__()
        self._sas = sas

    def _sas_shown(self) -> str:
        if numbers_hidden(self.app):
            return tr("(hidden)")
        return markup_literal(strip_terminal_controls(self._sas))

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Compare this safety number on both devices[/bold]")),
            body=DialogBody(Static(self._sas_shown(), id="vault_sas"), numbers_note()),
            actions=DialogActions(
                Button(action_label(tr("Mismatch"), "n"), id="vault_sas_no"),
                approval_button(self.app, Button(tr("Matches"), id="vault_sas_yes")),
            ),
            id="vault_sas_modal",
        )

    def on_mount(self) -> None:
        sync_approval(self, "#vault_sas_yes", "#vault_sas_no", hidden=numbers_hidden(self.app))

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#vault_sas", Static).update(self._sas_shown())
        sync_approval(self, "#vault_sas_yes", "#vault_sas_no", hidden=numbers_hidden(self.app))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vault_sas_yes" and refuse_hidden_numbers(self.app):
            return
        self.dismiss(event.button.id == "vault_sas_yes")


class VaultMemberApprovalModal(ButtonKeysMixin, ModalScreen[bool]):
    """Approve or skip one team member waiting for vault access; Skip is the default."""

    DEFAULT_CLASSES = "dialog-screen"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    BINDINGS = [
        Binding("escape", "skip", tr("Skip"), show=False),
        # Approve has no key: dialogs follow each other and a repeated key
        # must not approve a member whose identity was not read.
    ]

    def __init__(
        self, entry: Mapping[str, Any], safety_number: str, changed: bool, vault_name: str = "",
    ) -> None:
        super().__init__()
        self._vault_name = vault_name
        self._entry = entry
        self._lines = member_approval_lines(entry, safety_number, changed)
        self._safety_number = safety_number
        self._changed = changed

    def _learn_names(self) -> None:
        learn_people(self.app, [self._entry])
        learn(self.app, "person", getattr(self._entry, "seen_for", None))
        learn(self.app, "vault", self._vault_name)

    def compose(self) -> ComposeResult:
        self._learn_names()
        yield SafeHeader()
        yield DialogNotificationSpace()
        title, lines = self._title_and_lines()
        body = [Static(Text(self._shown(line)), classes="-member-line") for line in lines]
        named = [Static(literal(self._vault_line()), classes="-member-name")] if self._vault_name else []
        yield DialogFrame(
            heading=Static(f"[bold]{title}[/bold]"),
            body=DialogBody(*named, *body[:-1]),
            status=Vertical(Static(Text(self._numbers_shown()), id="vault_member_sas"), numbers_note(), body[-1]),
            actions=DialogActions(
                Button(action_label(tr("Skip"), "esc"), id="vault_member_skip"),
                approval_button(self.app, Button(
                    tr("Approve"), id="vault_member_approve", variant="warning" if self._changed else "primary")),
            ),
            size="large", id="vault_member_modal",
        )

    def _shown(self, line: str) -> str:
        """A line of the dialog; names are replaced in demo mode, and numbers where `_hides_numbers`."""
        shown = scrub_for_demo(self.app, line)
        return without_numbers(shown, tr("(hidden)")) if numbers_hidden(self.app) else shown

    def _vault_line(self) -> str:
        return tr("Vault: {name}", name=scrub_for_demo(self.app, self._vault_name))

    def _numbers_shown(self) -> str:
        """The number to compare and, where there are two, the older one under it."""
        hidden = tr("(hidden)") if numbers_hidden(self.app) else ""
        number = hidden or strip_terminal_controls(self._safety_number)
        older = getattr(getattr(self._safety_number, "numbers", None), "older", "")
        if not older:
            return number
        return "\n".join((number, tr("Older Servonaut apps show:"), hidden or older))

    def refresh_after_demo_toggle(self) -> None:
        _title, lines = self._title_and_lines()
        for static, line in zip(self.query("#vault_member_modal Static.-member-line").results(Static), lines):
            static.update(Text(self._shown(line)))
        for static in self.query(".-member-name").results(Static):
            static.update(literal(self._vault_line()))
        self.query_one("#vault_member_sas", Static).update(Text(self._numbers_shown()))
        self._sync_approval()

    def _sync_approval(self) -> None:
        sync_approval(self, "#vault_member_approve", "#vault_member_skip", hidden=numbers_hidden(self.app))

    def _title_and_lines(self) -> tuple[str, list[str]]:
        """The heading and the sentences above and below the safety number."""
        entry = self._entry
        if not (isinstance(entry, IdentityApprovalRequest) and entry.registered_again):
            said = [line for line in self._lines if not line.startswith(NUMBER_LINES)]
            return approval_title(entry, self._changed), said
        about = self._about_the_numbers()
        who = registered_question_who(entry)
        first = who[:1].upper() + who[1:]
        if not entry.seen_for:
            return tr("Approve a vault identity that was registered again?"), [
                tr("{who}'s vault identity was registered again, with the same keys you approved before.", who=first),
                tr("Approve it only if {who} confirms that they did this.", who=who),
                *about,
            ]
        if entry.seen_for_self:
            said = [tr("This computer first saw this ID for {who} with other keys.", who=who)]
        else:
            said = [
                tr("This computer first saw this ID for {other}.", other=entry.seen_for),
                tr("One of the two was shown wrongly."),
            ]
        if entry.seen_number:
            said.append(
                tr("Safety number of the other keys: {number}", number=entry.seen_number) if entry.seen_for_self
                else tr("Safety number of {other}: {number}", other=entry.seen_for, number=entry.seen_number))
        return tr("Approve a vault identity under an ID seen before?"), [
            *said, *about, tr("Compare this safety number with {who} before approving.", who=who)]

    def _about_the_numbers(self) -> list[str]:
        """What the service says under a number, for the questions written here."""
        numbers = getattr(self._safety_number, "numbers", None)
        if getattr(numbers, "older", ""):
            return [tr("Compare the first number. If their Servonaut is older, it shows the second one.")]
        if getattr(numbers, "state", None) is State.UNCHECKED:
            return [tr("This computer can't check this person's newer keys, so this number doesn't cover them."),
                    said_words(self.app, UNCHECKED_REASON)]
        return []

    def on_mount(self) -> None:
        self.query_one("#vault_member_skip", Button).focus()
        self._sync_approval()

    def action_skip(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "vault_member_approve" and refuse_hidden_numbers(self.app):
            return
        self.dismiss(event.button.id == "vault_member_approve")


class VaultPendingDeviceModal(ButtonKeysMixin, ModalScreen[bool]):
    """Offer an approver the verified pending-device review path."""

    DEFAULT_CLASSES = "dialog-screen"
    # Escape is the dialog's Cancel: the same button, so the same result.
    BINDINGS = [
        Binding("escape", "press_button('vault_pending_device_later')", tr("Cancel"), show=False),
        Binding("r", "press_button('vault_pending_device_review')", tr("Review devices"), show=False),
    ]

    def __init__(self, device: Mapping[str, Any]) -> None:
        super().__init__()
        self._device = device

    def _device_line(self) -> str:
        learn_devices(self.app, [self._device])
        name = shown_text(self._device.get("device_name") or self._device.get("name") or "", tr("New device"))
        platform = str(self._device.get("platform") or tr("unknown platform"))
        return markup_literal(vault_text(self.app, f"{terminal_safe(name)} · {terminal_safe(platform)}"))

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#vault_pending_device_name", Static).update(self._device_line())

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]A device is waiting for vault approval[/bold]")),
            body=DialogBody(
                Static(self._device_line(), id="vault_pending_device_name"),
                Static(tr("Review the device and compare its safety number before approving.")),
            ),
            actions=DialogActions(
                Button(action_label(tr("Later"), "esc"), id="vault_pending_device_later"),
                Button(action_label(tr("Review devices"), "r"), id="vault_pending_device_review"),
            ),
            id="vault_pending_device_modal",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "vault_pending_device_review")


async def show_pending_device(app: Any, service: Any, device: Mapping[str, Any]) -> None:
    """Present a verified pending-device review from whichever screen is active."""
    if not isinstance(device, Mapping):
        return

    def reviewed(open_devices: bool) -> None:
        if not open_devices:
            return
        current = getattr(app, "screen", None)
        if isinstance(current, VaultScreen):
            current.action_devices()
            return
        app.push_screen(VaultScreen())

    app.push_screen(VaultPendingDeviceModal(device), reviewed)


_MAX_SEVERAL_IN_USE_LINES = 3
_NO_SHARED_SERVERS = tr("No shared servers in this team: share one from Team management.")


class VaultSharedServerPicker(Vertical):
    """A team picker and that team's shared servers, loaded from the vault service.

    With ``multiple`` the servers are a checklist; otherwise one server is
    chosen. A list with a single entry is chosen for the user. Labels are shown
    as plain text, never as markup. Posts :class:`VaultSharedServerPicker.Changed`
    whenever the choice or the loaded lists change.
    """

    DEFAULT_CSS = """
    VaultSharedServerPicker {
        height: auto;
    }
    VaultSharedServerPicker SelectionList {
        height: auto;
        max-height: 8;
    }
    """

    class Changed(Message):
        """The chosen team or servers changed."""

        def __init__(self, picker: "VaultSharedServerPicker") -> None:
            super().__init__()
            self.picker = picker

        @property
        def control(self) -> "VaultSharedServerPicker":
            return self.picker

    def __init__(self, service: Any, *, team_id: str, server_id: str, message_id: str, multiple: bool) -> None:
        super().__init__()
        self._service = service
        self._team_id = team_id
        self._server_id = server_id
        self._message_id = message_id
        self._multiple = multiple
        # The team whose servers are listed: a choice only counts for that team,
        # even before this picker has handled a newer team change.
        self._servers_team: Optional[str] = None
        # The team whose servers were last asked for. A redraw re-posts
        # Select.Changed for the same team; this keeps it from reloading.
        self._servers_requested: Optional[str] = None
        # Unredacted labels and message, so a demo-mode toggle can redraw them.
        self._team_choices: list[tuple[str, str]] = []
        self._server_choices: list[tuple[str, str]] = []
        self._message: Optional[str] = None
        # Counts server loads; only the newest one may end the loading indicator.
        self._servers_load = 0

    def compose(self) -> ComposeResult:
        yield Select([], prompt=tr("Loading teams…"), disabled=True, id=self._team_id)
        if self._multiple:
            servers = TickList[str](id=self._server_id, disabled=True)
            servers.display = False
            yield servers
        else:
            yield Select([], prompt=tr("Choose a team first"), disabled=True, id=self._server_id)
        yield BusyIndicator()
        yield Static("", markup=False, id=self._message_id)

    def on_mount(self) -> None:
        self._say(None)
        self._loading(tr("Loading your teams…"))
        self.run_worker(self._load_teams(), group="vault-picker-teams", exclusive=True)

    def _loading(self, message: Optional[str]) -> None:
        """Show what the picker is waiting for; ``None`` when it has its answer."""
        try:
            busy = self.query_one(BusyIndicator)
        except NoMatches:
            return  # the dialog is closing
        if message:
            busy.start(message)
        else:
            busy.stop()

    @property
    def team(self) -> Optional[str]:
        value = self._team_select().value
        return value if isinstance(value, str) else None

    @property
    def server_ids(self) -> list[str]:
        if self._servers_team is None or self._servers_team != self.team:
            return []
        servers = self._servers()
        if isinstance(servers, SelectionList):
            return [value for value in servers.selected if isinstance(value, str)]
        return [servers.value] if isinstance(servers.value, str) else []

    def _team_select(self) -> Select[str]:
        return self.query_one(f"#{self._team_id}", Select)

    def _servers(self) -> Select[str] | SelectionList[str]:
        return self.query_one(f"#{self._server_id}")  # type: ignore[return-value]

    def refresh_after_demo_toggle(self) -> None:
        """Redraw names and the message under the current demo mode, keeping the choices."""
        if self._team_choices:
            self._relabel(self._team_select(), self._team_choices)
        servers = self._servers()
        if isinstance(servers, SelectionList):
            for index, (label, _value) in enumerate(self._server_choices):
                servers.replace_option_prompt_at_index(index, self._label(label))
        elif self._server_choices:
            self._relabel(servers, self._server_choices)
        self._say(self._message)

    def _relabel(self, select: Select[str], choices: list[tuple[str, str]]) -> None:
        kept = select.value
        select.set_options(self._labelled(choices))
        if any(value == kept for _label, value in choices):
            select.value = kept
        select.mutate_reactive(Select.value)  # an unchanged value keeps its old words otherwise

    def _say(self, message: Optional[str]) -> None:
        self._message = message
        note = self.query_one(f"#{self._message_id}", Static)
        note.update(scrub_for_demo(self.app, message or ""))
        note.display = bool(message)

    def _label(self, label: str) -> Text:
        return Text(scrub_for_demo(self.app, label))

    def _labelled(self, choices: list[tuple[str, str]]) -> list[tuple[Text, str]]:
        return [(self._label(label), value) for label, value in choices]

    @staticmethod
    def _choices(rows: Any, key: str) -> list[tuple[str, str]]:
        """Unredacted ``(label, value)`` pairs, without blank or repeated values."""
        choices: list[tuple[str, str]] = []
        seen: set[str] = set()
        for row in rows or []:
            value = row.get(key) if isinstance(row, Mapping) else None
            if not isinstance(value, str) or not value or value in seen:
                continue
            seen.add(value)
            choices.append((str(row.get("label") or value), value))
        return choices

    async def _load_teams(self) -> None:
        try:
            await self._load_teams_now()
        finally:
            self._loading(None)

    async def _load_teams_now(self) -> None:
        select = self._team_select()
        if self._service is None:
            select.prompt = tr("No teams")
            self._say(tr("Vault services are unavailable in this session."))
            return
        try:
            rows = await _invoke(self._service, "team_choices")
            learn_team_choices(self.app, rows)
            choices = self._choices(rows, "slug")
        except Exception as exc:
            select.prompt = tr("Teams unavailable")
            self._say(tr("Could not load your teams ({reason}).", reason=failure_words(self.app, exc)))
            return
        if not choices:
            select.prompt = tr("No teams")
            self._say(tr("No teams yet. Create one in Team management, or accept an invitation from a team owner or admin."))
            return
        self._team_choices = choices
        select.prompt = tr("Choose a team")
        select.set_options(self._labelled(choices))
        select.disabled = False
        self._say(None)
        if self.screen.focused is None:
            select.focus()
        if len(choices) == 1:
            select.value = choices[0][1]

    @on(Select.Changed)
    def _choice_changed(self, event: Select.Changed) -> None:
        event.stop()
        if event.select.id == self._team_id and self.team != self._servers_requested:
            self._reload_servers(self.team)
        self.post_message(self.Changed(self))

    @on(SelectionList.SelectedChanged)
    def _servers_toggled(self, event: SelectionList.SelectedChanged) -> None:
        event.stop()
        self.post_message(self.Changed(self))

    def _reload_servers(self, team: Optional[str]) -> None:
        self._servers_requested = team
        self._clear_servers(tr("Loading servers…") if team else tr("Choose a team first"))
        if team is None:
            self._say(None)
            self._loading(None)
            return
        self._say(None)
        self._loading(tr("Loading this team's shared servers…"))
        self._servers_load += 1
        self.run_worker(self._load_servers(team, self._servers_load), group="vault-picker-servers", exclusive=True)

    def _clear_servers(self, prompt: str) -> None:
        self._servers_team = None
        self._server_choices = []
        servers = self._servers()
        if isinstance(servers, SelectionList):
            servers.clear_options()
            servers.display = False
        else:
            servers.prompt = prompt
            servers.set_options([])
        servers.disabled = True

    async def _load_servers(self, team: str, load: int) -> None:
        try:
            await self._load_servers_now(team)
        finally:
            # A newer load may still be running; it ends its own indicator.
            if load == self._servers_load:
                self._loading(None)

    async def _load_servers_now(self, team: str) -> None:
        try:
            rows = await _invoke(self._service, "shared_server_choices", team=team)
            learn_server_choices(self.app, rows)
            choices = self._choices(rows, "server_id")
        except Exception as exc:
            if self.team == team:
                self._clear_servers(tr("Servers unavailable"))
                self._say(tr("Could not load this team's servers ({reason}).", reason=failure_words(self.app, exc)))
            return
        if self.team != team:  # the user chose another team meanwhile
            return
        if not choices:
            self._clear_servers(tr("No shared servers"))
            self._say(_NO_SHARED_SERVERS)
            return
        self._say(None)
        self._show_servers(team, choices)
        self.post_message(self.Changed(self))

    def _show_servers(self, team: str, choices: list[tuple[str, str]]) -> None:
        self._servers_team = team
        self._server_choices = choices
        servers = self._servers()
        only_one = len(choices) == 1
        if isinstance(servers, SelectionList):
            servers.add_options([Selection(label, value, only_one) for label, value in self._labelled(choices)])
            servers.display = True
        else:
            servers.prompt = tr("Choose a server")
            servers.set_options(self._labelled(choices))
            if only_one:
                servers.value = choices[0][1]
        servers.disabled = False
        if self.screen.focused in (None, self._team_select()):
            servers.focus()


_EXPOSURE_RESOLUTIONS: tuple[tuple[str, str], ...] = (
    (tr("Rotated: the key has been replaced"), "rotated"),
    (tr("Accepted risk: keep using this key"), "accepted_risk"),
    (tr("Not deployed: the key is not on any server"), "not_deployed"),
)


class VaultExposureActionModal(ButtonKeysMixin, ModalScreen[Optional[dict[str, str]]]):
    """Collect an explicit exposure resolution or per-host rotation request.

    Dismisses with ``{"resolution", "note"}``, or for a rotation with
    ``{"team", "servers"}`` where ``servers`` is the chosen server IDs joined
    by commas; ``None`` when cancelled.
    """

    DEFAULT_CLASSES = "dialog-screen"

    AUTO_FOCUS = ""  # the pickers focus themselves once their options load
    # A note field takes printable keys, so Continue is a ctrl+ key.
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=False),
        Binding("ctrl+s", "press_button('vault_exposure_confirm')", tr("Continue"), show=False),
    ]
    DEFAULT_CSS = """
    VaultExposureActionModal #vault_exposure_modal > Horizontal {
        height: auto;
    }
    VaultExposureActionModal #vault_exposure_message {
        color: $text-muted;
    }
    """

    def __init__(self, *, rotation: bool, service: Any = None) -> None:
        super().__init__()
        self._rotation = rotation
        self._service = service

    def compose(self) -> ComposeResult:
        fields: list[Any] = []
        if self._rotation:
            fields.append(VaultSharedServerPicker(
                self._service, team_id="vault_exposure_team", server_id="vault_exposure_servers",
                message_id="vault_exposure_message", multiple=True,
            ))
        else:
            fields.extend((
                Select(_EXPOSURE_RESOLUTIONS, prompt=tr("Choose how it was resolved"), id="vault_exposure_resolution"),
                Input(placeholder=tr("Note (optional)"), id="vault_exposure_note"),
            ))
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Rotate exposed SSH key[/bold]") if self._rotation else tr("[bold]Resolve exposure[/bold]")),
            body=DialogBody(*fields),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_exposure_cancel"),
                Button(action_label(tr("Continue"), "ctrl+s"), id="vault_exposure_confirm", disabled=True),
            ),
            size="large" if self._rotation else "standard", id="vault_exposure_modal",
        )

    def on_mount(self) -> None:
        if not self._rotation:
            self.query_one("#vault_exposure_resolution", Select).focus()

    def _values(self) -> Optional[dict[str, str]]:
        if self._rotation:
            picker = self.query_one(VaultSharedServerPicker)
            team, servers = picker.team, picker.server_ids
            return {"team": team, "servers": ",".join(servers)} if team and servers else None
        resolution = self.query_one("#vault_exposure_resolution", Select).value
        note = self.query_one("#vault_exposure_note", Input).value.strip()
        valid = isinstance(resolution, str) and resolution in {value for _label, value in _EXPOSURE_RESOLUTIONS}
        return {"resolution": resolution, "note": note} if valid else None

    @on(Select.Changed)
    @on(VaultSharedServerPicker.Changed)
    def _sync_confirm(self) -> None:
        self.query_one("#vault_exposure_confirm", Button).disabled = self._values() is None

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "vault_exposure_confirm":
            self.dismiss(None)
        elif (values := self._values()) is not None:
            self.dismiss(values)

    def action_cancel(self) -> None:
        self.dismiss(None)

    def refresh_after_demo_toggle(self) -> None:
        """Redraw team and server names under the current demo mode."""
        for picker in self.query(VaultSharedServerPicker):
            picker.refresh_after_demo_toggle()


class VaultImportedReferenceModal(ButtonKeysMixin, ModalScreen[Optional[dict[str, str]]]):
    """Choose one imported Bitwarden reference for an explicit migration."""

    DEFAULT_CLASSES = "dialog-screen"
    # Escape is the Keep references button; Enter belongs to the focused list.
    BINDINGS = [
        Binding("escape", "press_button('vault_import_bind_cancel')", tr("Keep references"), show=False),
        Binding("ctrl+s", "press_button('vault_import_bind_continue')", tr("Choose server"), show=False),
    ]

    def __init__(self, references: list[dict[str, str]]) -> None:
        super().__init__()
        self._references = references

    def _label(self, reference: Mapping[str, str], index: int) -> str:
        learn(self.app, "key", reference.get("name"))
        name = reference.get("name") or tr("Imported Bitwarden SSH key {number}", number=index + 1)
        name = scrub_for_demo(self.app, terminal_safe(name))
        if len(name) > _ITEM_NAME_DISPLAY_MAX:
            name = name[:_ITEM_NAME_DISPLAY_MAX] + "…"
        label = markup_literal(name)
        fingerprint = reference.get("fingerprint")
        if fingerprint:
            fingerprint = scrub_for_demo(self.app, terminal_safe(fingerprint))
            label += f"  [dim]{markup_literal(fingerprint)} [/dim]"
        return label

    def _options(self, selected: set[int]) -> list[Selection]:
        return [
            Selection(self._label(reference, index), index, initial_state=index in selected)
            for index, reference in enumerate(self._references)
        ]

    def refresh_after_demo_toggle(self) -> None:
        """Redraw imported key labels while keeping the selection."""
        listing = self.query_one("#vault_import_bind_list", SelectionList)
        selected = set(listing.selected)
        listing.clear_options()
        listing.add_options(self._options(selected))

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Bind an imported Bitwarden SSH key[/bold]")),
            body=DialogContent(
                Static(
                    tr("Select one imported key to connect to a matching team server. "
                    "Use a server's Use vault key action to bind an imported key to personal or shared servers. "
                    "No server binding or Bitwarden reference will change until you confirm later steps.")
                ),
                TickList(*self._options({0}), id="vault_import_bind_list"),
            ),
            actions=DialogActions(
                Button(action_label(tr("Keep references"), "esc"), id="vault_import_bind_cancel"),
                Button(action_label(tr("Choose server"), "ctrl+s"), id="vault_import_bind_continue"),
            ),
            size="large", id="vault_import_bind_reference_modal",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "vault_import_bind_continue":
            self.dismiss(None)
            return
        selected = list(self.query_one("#vault_import_bind_list", SelectionList).selected)
        if len(selected) != 1 or not isinstance(selected[0], int):
            self.dismiss(None)
            return
        self.dismiss(self._references[selected[0]] if 0 <= selected[0] < len(self._references) else None)


class VaultImportedTeamBindingModal(ButtonKeysMixin, ModalScreen[Optional[dict[str, str]]]):
    """Collect an explicit team target for a matching imported reference.

    Dismisses with ``{"team", "server_id", "login"}``, or ``None`` when cancelled.
    """

    DEFAULT_CLASSES = "dialog-screen"

    AUTO_FOCUS = ""  # the pickers focus themselves once their options load
    # A login field takes printable keys, so Review is a ctrl+ key.
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=False),
        Binding("ctrl+s", "press_button('vault_import_bind_target_continue')", tr("Review binding"), show=False),
    ]
    DEFAULT_CSS = """
    VaultImportedTeamBindingModal #vault_import_bind_message {
        color: $text-muted;
    }
    """

    def __init__(self, service: Any) -> None:
        super().__init__()
        self._service = service

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Connect imported key to team server[/bold]")),
            body=DialogBody(
                Static(tr("Choose the team server that still uses this Bitwarden key.")),
                VaultSharedServerPicker(
                    self._service, team_id="vault_import_bind_team", server_id="vault_import_bind_server",
                    message_id="vault_import_bind_message", multiple=False,
                ),
            ),
            status=Input(placeholder=tr("SSH login (optional)"), id="vault_import_bind_login"),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_import_bind_target_cancel"),
                Button(action_label(tr("Review binding"), "ctrl+s"), id="vault_import_bind_target_continue", disabled=True),
            ),
            size="large", id="vault_import_bind_target_modal",
        )

    def _values(self) -> Optional[dict[str, str]]:
        picker = self.query_one(VaultSharedServerPicker)
        team, servers = picker.team, picker.server_ids
        login = self.query_one("#vault_import_bind_login", Input).value.strip()
        return {"team": team, "server_id": servers[0], "login": login} if team and servers else None

    @on(VaultSharedServerPicker.Changed)
    def _sync_continue(self) -> None:
        self.query_one("#vault_import_bind_target_continue", Button).disabled = self._values() is None

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "vault_import_bind_target_continue":
            self.dismiss(None)
        elif (values := self._values()) is not None:
            self.dismiss(values)

    def action_cancel(self) -> None:
        self.dismiss(None)

    def refresh_after_demo_toggle(self) -> None:
        """Redraw team and server names under the current demo mode."""
        self.query_one(VaultSharedServerPicker).refresh_after_demo_toggle()


def _rotation_summary(exposures: Any) -> str:
    """Status text after a rotation finished on every host."""
    done = tr("SSH key rotation completed on all selected hosts.")
    if not isinstance(exposures, Mapping):
        return done
    failed = [entry for entry in exposures.get("failed") or [] if isinstance(entry, Mapping)]
    if failed:
        return tr(
            "SSH key rotation completed on all selected hosts. "
            "The exposure could not be marked resolved ({reason}); resolve it from Exposures.",
            reason=failed[0].get("reason"),
        )
    if exposures.get("needs_owner"):
        return tr("SSH key rotation completed on all selected hosts. Ask an owner or admin to resolve the exposure.")
    resolved = exposures.get("resolved") or []
    if resolved:
        return trn(
            "SSH key rotation completed on all selected hosts. {count} exposure resolved as rotated.",
            "SSH key rotation completed on all selected hosts. {count} exposures resolved as rotated.",
            count=len(resolved),
        )
    return done


class VaultCreateModal(ButtonKeysMixin, ModalScreen[Optional[Mapping[str, Any]]]):
    """Pick which vault to create: a personal one, or one for a team you run."""

    DEFAULT_CLASSES = "dialog-screen"
    # Escape is the dialog's Cancel: the same button, so the same result.
    BINDINGS = [
        Binding("escape", "press_button('vault_create_cancel')", tr("Cancel"), show=False),
        Binding("ctrl+s", "press_button('vault_create_confirm')", tr("Create"), show=False),
    ]

    def __init__(self, options: list[Mapping[str, Any]]) -> None:
        super().__init__()
        self._options = list(options)

    def _shown_options(self) -> list[tuple[str, int]]:
        learn_create_choices(self.app, self._options)
        return [
            (markup_literal(vault_text(self.app, terminal_safe(option.get("label") or ""))), index)
            for index, option in enumerate(self._options)
        ]

    def refresh_after_demo_toggle(self) -> None:
        target = self.query_one("#vault_create_target", Select)
        chosen = target.value
        target.set_options(self._shown_options())
        target.value = chosen
        target.mutate_reactive(Select.value)  # an unchanged value keeps its old words otherwise

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Create a vault[/bold]"), id="vault_create_title"),
            body=DialogBody(Static(
                tr("Servonaut creates the vault key on this device and encrypts everything with it; "
                "the service only stores what it cannot read."),
                id="vault_create_text",
            )),
            status=Select(
                self._shown_options(), value=0, allow_blank=False, id="vault_create_target",
            ),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_create_cancel"),
                Button(action_label(tr("Create"), "ctrl+s"), id="vault_create_confirm"),
            ),
            id="vault_create_modal",
        )

    def on_mount(self) -> None:
        self.query_one("#vault_create_target", Select).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "vault_create_confirm":
            self.dismiss(None)
            return
        index = self.query_one("#vault_create_target", Select).value
        self.dismiss(self._options[index] if isinstance(index, int) and 0 <= index < len(self._options) else None)


class VaultServerTargetModal(ButtonKeysMixin, ModalScreen[Optional[dict[str, Any]]]):
    """Pick a server before opening VaultBindingModal from VaultScreen."""

    DEFAULT_CLASSES = "dialog-screen"
    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=False),
        Binding("ctrl+s", "press_button('vault_bind_target_confirm')", tr("Continue"), show=False),
    ]
    DEFAULT_CSS = """
    VaultServerTargetModal #vault_bind_target_modal {
        width: 72;
        max-width: 92%;
        height: auto;
        border: round $primary;
        background: $surface;
        padding: 1 2;
    }
    VaultServerTargetModal #vault_bind_target_title { text-style: bold; }
    VaultServerTargetModal #vault_bind_target_text { margin-top: 1; height: auto; }
    VaultServerTargetModal #vault_bind_target_select { width: 100%; margin-top: 1; }
    VaultServerTargetModal #vault_bind_target_cancel,
    VaultServerTargetModal #vault_bind_target_confirm { width: auto; min-width: 12; }
    """

    def __init__(
        self, options: list[tuple[str, dict[str, Any]]], *, team_mode: bool = False,
        label: Optional[Callable[[Mapping[str, Any]], str]] = None,
    ) -> None:
        """*label* names a row again when demo mode is switched."""
        super().__init__()
        self._options = list(options)
        self._team_mode = team_mode
        self._label = label

    def _shown_options(self) -> list[tuple[str, int]]:
        return [
            (markup_literal(terminal_safe(self._label(row) if self._label else label)), index)
            for index, (label, row) in enumerate(self._options)
        ]

    def refresh_after_demo_toggle(self) -> None:
        target = self.query_one("#vault_bind_target_select", Select)
        chosen = target.value
        target.set_options(self._shown_options())
        target.value = chosen
        target.mutate_reactive(Select.value)  # an unchanged value keeps its old words otherwise

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("[bold]Bind vault key to a server[/bold]"), id="vault_bind_target_title"),
            body=DialogBody(
                Static(
                    tr("Choose the shared team server to bind.")
                    if self._team_mode
                    else tr("Choose the server to bind to this vault key."),
                    id="vault_bind_target_text",
                )
            ),
            status=Select(
                self._shown_options(),
                value=0,
                allow_blank=False,
                id="vault_bind_target_select",
            ),
            actions=DialogActions(
                Button(action_label(tr("Cancel"), "esc"), id="vault_bind_target_cancel"),
                Button(action_label(tr("Continue"), "ctrl+s"), variant="primary", id="vault_bind_target_confirm"),
            ),
            id="vault_bind_target_modal",
        )

    def on_mount(self) -> None:
        self.query_one("#vault_bind_target_select", Select).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "vault_bind_target_confirm":
            self.dismiss(None)
            return
        index = self.query_one("#vault_bind_target_select", Select).value
        if isinstance(index, int) and 0 <= index < len(self._options):
            self.dismiss(self._options[index][1])
            return
        self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class VaultAddDeviceModal(ButtonKeysMixin, ModalScreen[Optional[str]]):
    """Say who approves this computer before it asks, and offer Recover instead.

    Dismisses with ``"start"``, ``"recover"`` or ``None``.
    """

    DEFAULT_CLASSES = "dialog-screen"

    DEFAULT_CSS = """
    #vault_add_device_title { text-style: bold; }
    #vault_add_device_steps { margin-top: 1; }
    #vault_add_device_other { margin-top: 1; color: $text-muted; }
    #vault_add_device_modal > Horizontal { height: auto; margin-top: 1; }
    #vault_add_device_cancel, #vault_add_device_recover, #vault_add_device_start { width: 1fr; min-width: 0; }
    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=False),
        Binding("r", "press_button('vault_add_device_recover')", tr("Use Recover instead"), show=False),
    ]

    def __init__(self, device_name: str, *, key_file_missing: bool, newer: bool = False) -> None:
        super().__init__()
        self._device_name = device_name
        self._key_file_missing = key_file_missing
        self._newer = newer  # names the identity recovery key, not just "recovery key"

    def compose(self) -> ComposeResult:
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Add this computer as a vault device"), id="vault_add_device_title"),
            body=DialogBody(
                Static(self._steps(self._shown_name()), id="vault_add_device_steps"),
                Static(self._other_way(), id="vault_add_device_other"),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="vault_add_device_cancel"),
                Button(action_label(tr("Use Recover instead"), "r"), id="vault_add_device_recover"),
                Button(tr("Start"), variant="primary", id="vault_add_device_start"),
            ),
            size="large", id="vault_add_device_modal",
        )

    def on_mount(self) -> None:
        preferred = "#vault_add_device_recover" if self._key_file_missing else "#vault_add_device_start"
        self.query_one(preferred, Button).focus()

    def _steps(self, name: str) -> Text:
        approve = tr(
            "On the other device, open Vault, choose Devices, select “{name}” and choose Approve device.",
            name=name,
        )
        return Text("\n".join((
            tr("A device where your vault is already unlocked has to approve this computer."),
            f"  1. {tr('Choose Start. This computer then waits for the approval.')}",
            f"  2. {approve}",
            f"  3. {tr('Check that both screens show the same safety number.')}",
        )))

    def _other_way(self) -> str:
        if self._key_file_missing:
            if self._newer:
                return tr("This computer used your vault before, but its vault key file is missing. Unless another "
                          "device still has your vault unlocked, choose Recover and enter your identity recovery key.")
            return (
                tr("This computer used your vault before, but its vault key file is missing. Unless another "
                "device still has your vault unlocked, choose Recover and enter your recovery key.")
            )
        if self._newer:
            return tr("No other device with your vault unlocked? Use Recover with your identity recovery key instead.")
        return tr("No other device with your vault unlocked? Use Recover with your recovery key instead.")

    def _shown_name(self) -> str:
        learn(self.app, "device", self._device_name)
        return _hide_device_name(self.app, scrub_for_demo(self.app, self._device_name), self._device_name)

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#vault_add_device_steps", Static).update(self._steps(self._shown_name()))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        choices = {"vault_add_device_start": "start", "vault_add_device_recover": "recover"}
        self.dismiss(choices.get(event.button.id or ""))

    def action_cancel(self) -> None:
        self.dismiss(None)


class _RunningWork:
    """One running piece of work the Vault screen shows; its message can change."""

    def __init__(self, screen: "VaultScreen", message: str, *, holds_screen: bool = False) -> None:
        self._screen = screen
        self.message = message
        # A change that leaving the screen would cut off halfway.
        self.holds_screen = holds_screen

    def say(self, message: str) -> None:
        self.message = message
        self._screen._show_busy()


def _hide_device_name(app: Any, text: str, device_name: Optional[str]) -> str:
    """The add-this-computer dialog's name for it in demo mode: a host name is personal.

    Only for that dialog's own name: elsewhere another device may be named alike.
    """
    if device_name and getattr(app, "demo_mode", False):
        redactor = getattr(app, "redaction_service", None)
        text = said_with_stand_ins(app, text)
        shown = redactor.scrub_stream(device_name) if redactor is not None else device_name
        text = text.replace(shown, tr("this computer"))
        return text.replace(device_name, tr("this computer"))
    return text


def _key_file_label(service: Any) -> str:
    """Where this computer keeps its vault keys, home-relative when it can be."""
    path = getattr(getattr(service, "store", None), "path", None)
    if not isinstance(path, Path):
        return "~/.servonaut/vault/vault_keys.json"
    return home_relative(path)


def _device_name(service: Any) -> str:
    """The name this computer registers under, as the approving device lists it."""
    name_for = getattr(service, "default_device_name", None)
    name = name_for() if callable(name_for) else None
    return name if isinstance(name, str) and name else "this computer"  # not-ui: registered device name


def _computer_keys_saved(service: Any) -> str | None:
    state = getattr(service, "computer_keys_saved", None)
    return state if state in ("added", "owed") else None


async def _cancel_pending_device(service: Any, *, remove_saved: bool = False) -> None:
    """Withdraw this computer's unapproved device and destroy its keys.

    Shielded, so leaving the screen (which cancels its worker) cannot cut the
    withdrawal short.
    """
    cancel = getattr(service, "cancel_pending_device", None)
    if not callable(cancel):
        return
    with contextlib.suppress(Exception):
        result = cancel(remove_saved=True) if remove_saved else cancel()
        if hasattr(result, "__await__"):
            await asyncio.shield(result)


def _names_local_identity(status: Mapping[str, Any]) -> bool:
    """Whether *status* was read while the vault was unlocked on this computer."""
    fingerprint = status.get("local_identity") or status.get("fingerprint")
    return isinstance(fingerprint, str) and bool(fingerprint)


# The identity states in which this computer has no usable identity of an existing account.
_NEEDS_THIS_DEVICE = ("remote_identity", "custody_missing", "device_removed")


class VaultScreen(
    KeyChangePart, UpgradePart, NextStepPart, NewerStatusPart, RecoveryKeysPart, NewerDevicesPart, RecoverVaultPart,
    ButtonKeysMixin, WorkspaceScreen,
):
    """Full-screen vault metadata, device state, and exposure entry point."""

    CHAT_REFLOW = True
    # The records table first, as the header's Refresh sits before it in focus order.
    AUTO_FOCUS = "#vault_table, #vault_actions Button"
    # Leave room for two action columns and content padding.
    CHAT_MIN_CONTENT_WIDTH = 64
    # Wider content can show action groups side by side.
    CONTENT_NARROW_WIDTH = 110

    DEFAULT_CSS = """
    VaultScreen #vault_busy_row { height: auto; }
    VaultScreen #vault_busy { width: 1fr; }
    VaultScreen #vault_cancel_wait { display: none; min-width: 16; }
    VaultScreen #vault_cancel_wait.-shown { display: block; }
    VaultScreen #vault_bind_key { width: 1fr; }
    VaultScreen .vault-newer { display: none; }
    VaultScreen .-not-allowed { display: none; }
    VaultScreen .-nothing-to-approve, VaultScreen .-no-lost-device { display: none; }
    VaultScreen .-reset-waits, VaultScreen .-nobody-approves { display: none; }
    """

    _reset_waits_elsewhere = False  # a reset another computer asked for, where this one has no identity
    _reset_asked_here = False  # that reset is the one noted here: it is only confirmed, not judged
    _nobody_approves = False  # no device could approve this one, so only the recovery key brings the identity here

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("r", "refresh", tr("Refresh"), show=True),
        Binding("v", "reveal", tr("Reveal selected"), show=True),
        Binding("e", "exposures", tr("Exposures"), show=True),
        Binding("d", "devices", tr("Devices"), show=True),
        Binding("g", "grants", tr("Process grants"), show=True),
        Binding("l", "vaults", tr("Vaults"), show=False),
        Binding("i", "items", tr("Items"), show=False),
        Binding("m", "roster", tr("Members"), show=False),
        Binding("w", "press_button('vault_cancel_wait')", tr("Stop waiting"), show=False),
        Binding("s", "press_button('vault_setup')", tr("Setup"), show=False),
        Binding("a", "press_button('vault_add_device')", tr("Add device"), show=False),
        Binding("k", "press_button('vault_recover')", tr("Recover"), show=False),
        Binding("c", "press_button('vault_create')", tr("Create vault"), show=False),
        Binding("p", "press_button('vault_import')", tr("Import SSH"), show=False),
        Binding("n", "press_button('vault_rename_key')", tr("Rename key"), show=False),
        Binding("x", "press_button('vault_delete_key')", tr("Delete key"), show=False),
        Binding("u", "press_button('vault_auto_bind')", tr("Auto-bind keys"), show=False),
        Binding("b", "press_button('vault_bind_key')", tr("Bind to server"), show=False),
        Binding("f", "press_button('vault_confirm_identity')", tr("Send a new link"), show=False),
        Binding("y", "press_button('vault_approve')", tr("Approve device"), show=False),
        Binding("o", "press_button('vault_resolve_exposure')", tr("Resolve exposure"), show=False),
        Binding("t", "press_button('vault_rotate_exposure')", tr("Rotate exposed key"), show=False),
        Binding("K", "press_button('vault_recovery_rotate')", tr("Rotate recovery key"), show=False),
        Binding("R", "press_button('vault_rotate')", tr("Rotate vault key"), show=False),
        Binding("X", "press_button('vault_reset')", tr("Reset identity"), show=False),
        Binding("N", "press_button('vault_start_over')", tr("Start over"), show=False),
        Binding("D", "press_button('vault_delete_keys')", tr("Delete multiple"), show=False),
        Binding("j", "recovery_keys", tr("Recovery keys"), show=False),
        Binding("h", "press_button('vault_new_recovery_key')", tr("New recovery key"), show=False),
        Binding("z", "press_button('vault_remove_recovery_key')", tr("Remove key"), show=False),
        Binding("U", "press_button('vault_upgrade')", tr("Stronger encryption"), show=False),
        Binding("V", "press_button('vault_recover_vault')", tr("Recover this vault"), show=False),
        # Tried when the binding above for the same key is off.
        *(Binding(key, f"role_refusal('{button_id}')", show=False) for key, button_id in _GUARDED_KEYS.items()),
    ]

    _READY_ACTIONS = (
        "vault_create", "vault_vaults", "vault_items", "vault_reveal", "vault_exposures", "vault_resolve_exposure",
        "vault_rotate_exposure", "vault_devices", "vault_approve", "vault_recovery_rotate",
        "vault_reset", "vault_import", "vault_auto_bind", "vault_bind_key", "vault_roster", "vault_grants", "vault_rotate",
        "vault_rename_key", "vault_delete_key", "vault_delete_keys",
        "vault_recovery_keys", "vault_new_recovery_key", "vault_remove_recovery_key", "vault_upgrade",
        "vault_recover_vault",
    )

    # Footer keys that open vault records: offered only once the identity is ready.
    _READY_KEYS = frozenset({
        "vaults", "items", "reveal", "exposures", "devices", "roster", "grants", "recovery_keys",
    })

    def __init__(self) -> None:
        super().__init__()
        self._setup_running = False
        # Actions the selected vault does not allow, and those of them the reader's role
        # rules out, as last applied.
        self._not_allowed: frozenset[str] = frozenset()
        self._role_hidden: frozenset[str] = frozenset()
        self._vaults: list[dict[str, Any]] = []
        # The identity status read with the vault list: what may be said about an unopenable vault.
        self._identity_status: Mapping[str, Any] = {}
        self._items: list[dict[str, Any]] = []
        self._key_names: dict[str, Optional[str]] = {}
        self._devices: list[dict[str, Any]] = []
        self._exposures: list[dict[str, Any]] = []
        self._recovery_keys: list[dict[str, Any]] = []
        self._selected_vault_id: Optional[str] = None
        self._identity_state = "loading"
        self._status_raw = tr("Loading encrypted vault metadata…")
        #: Text whose names can't all be found again, with what demo mode shows for it.
        self._private_details: dict[str, Callable[[], str]] = {}
        self._table_mode = "vaults"
        self._roster: list[dict[str, Any]] = []
        self._rotation_hosts: list[dict[str, Any]] = []
        # Work in progress, newest last; actions stay disabled while any runs.
        self._busy_work: list[_RunningWork] = []
        # What the last read said; a new action goes back to it.
        self._standing_status: Optional[str] = None
        self._focused_next: Optional[Button] = None
        # The record whose details are shown, to tell another one from a redraw.
        self._details_record: Optional[tuple[str, Optional[str], int]] = None
        self._deletion_review_active = False
        # Set while a wait can be stopped from the screen (Add device).
        self._stop_waiting: Optional[Callable[[], None]] = None
        self._add_device_worker: Optional[Worker[None]] = None
        self._stopped_adding = False
        self._adding_this_computer = False
        #: The number this computer last showed while it waited to be approved. Kept after the
        #: wait: a sentence with it may still stand on the screen.
        self._waiting_number = ""
        self._approve_worker: Optional[Worker[None]] = None
        # This computer's name once a device is shown or added (hidden in demo mode).
        self._device_name: Optional[str] = None
        self._focus_before_busy: Optional[Widget] = None
        # The action the status line names, focused (and so scrolled into view) once work ends.
        self._next_action: Optional[str] = None
        self._last_summary_action: Optional[str] = None
        # The identity step the status line names, and the action shown as primary.
        self._identity_action: Optional[str] = None
        self._primary: Optional[str] = None
        self._facts_heading = ""
        self._facts_timer: Optional[Timer] = None
        self._restore_vault: Optional[str] = None
        # Rows loaded per view, shown in the view switch once a view has been opened.
        self._view_counts: dict[str, int] = {}
        self._table_had_focus = False  # when a view without rows hid it
        # The view this screen reopens once the vault is ready (the last one used).
        self._restore_view: Optional[str] = None
        # While the identity waits for its e-mailed link: when it was last checked, the
        # one-second tick that keeps "Last checked" current, and the identity shown.
        self._link_checked_at: Optional[float] = None
        self._link_timer: Optional[Timer] = None
        self._link_checking = False
        self._link_fingerprint = ""
        #: (fingerprint, numbers) as `_read_own_numbers` last read them.
        self._own_numbers: Optional[tuple[str, Optional[Numbers]]] = None
        self._facts_name_your_number = False
        # Where the vault can't work the screen only says so: no dead controls.
        self._unsupported = platform_support.vault_unsupported()
        self._selected_needs_update = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Vault"))
        if self._unsupported:
            yield from self._compose_unsupported()
            return
        with Horizontal(id="vault_layout"):
            with Horizontal(id="main-layout", classes="workspace-chat-layout"):
                yield self.workspace_sidebar()
                with Vertical(id="vault_content", classes="workspace-content"):
                    with Vertical(id="vault_identity_panel"):
                        with Horizontal(id="vault_identity_heading"):
                            yield Static(tr("Vault"), id="vault_title", classes="screen-title")
                            yield Static(tr("Checking identity"), id="vault_identity_state")
                            yield ActionButton(tr("Refresh"), "r", id="vault_refresh")
                        yield Static(tr("Loading encrypted vault metadata…"), id="vault_status")
                        yield Static("", id="vault_next_step", markup=False)
                        with Horizontal(id="vault_busy_row"):
                            yield BusyIndicator(id="vault_busy")
                            yield ActionButton(tr("Stop waiting"), "w", id="vault_cancel_wait", role="error", disabled=True)
                    with ActionRow(id="vault_views", prefer_one_line=True):
                        for button_id, text, key, short in _VIEW_TABS:
                            classes = "vault_view vault-newer" if button_id in _NEWER_OFFERS else "vault_view"
                            yield ActionButton(text, key, short=short, id=button_id, classes=classes)
                    with Horizontal(id="vault_workspace"):
                        with Vertical(id="vault_records_panel"):
                            with Horizontal(id="vault_records_header"):
                                yield Static(tr("Vaults"), id="vault_records_heading", markup=False)
                                yield Static("", id="vault_records_context", markup=False)
                            yield Static(
                                tr("Metadata only · values require Reveal confirmation."),
                                id="vault_records_hint",
                            )
                            yield Static("", id="vault_records_empty", markup=False)
                            yield RedrawnTable(id="vault_table", cursor_type="row", zebra_stripes=True)
                        with VerticalScroll(id="vault_action_scroll"):
                            with Vertical(id="vault_inspector", classes="vault_action_group"):
                                yield Static(tr("Selected vault"), id="vault_inspector_heading", classes="vault_group_heading")
                                yield Static("", id="vault_inspector_facts")
                            with Vertical(id="vault_actions"):
                                with Vertical(id="vault_onboarding_group", classes="vault_action_group"):
                                    yield Static(tr("Identity and devices"), classes="vault_group_heading")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Setup"), "s", id="vault_setup")
                                        yield ActionButton(tr("Add device"), "a", id="vault_add_device")
                                        yield ActionButton(tr("Recover"), "k", id="vault_recover")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("I lost every device"), id="vault_lost_devices", role="error")
                                    # While the identity waits for its e-mailed link.
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("I opened it: check now"), "r", short=tr("Check now"), id="vault_check_link")
                                        yield ActionButton(tr("Send a new link"), "f", short=tr("New link"), id="vault_confirm_identity")
                                with Vertical(id="vault_keys_group", classes="vault_action_group"):
                                    yield Static(tr("Keys and items"), classes="vault_group_heading")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Create vault"), "c", id="vault_create")
                                        yield ActionButton(tr("Import SSH"), "p", id="vault_import")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Reveal"), "v", id="vault_reveal")
                                        yield ActionButton(tr("Rename key"), "n", id="vault_rename_key")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Delete key"), "x", id="vault_delete_key", role="error")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Auto-bind keys"), "u", id="vault_auto_bind")
                                        yield ActionButton(tr("Bind to server"), "b", id="vault_bind_key")
                                with Vertical(id="vault_recovery_group", classes="vault_action_group vault-newer"):
                                    yield Static(tr("Recovery keys of this vault"), classes="vault_group_heading")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("New recovery key"), "h", id="vault_new_recovery_key", classes="vault-newer")
                                        yield ActionButton(tr("Remove key"), "z", id="vault_remove_recovery_key", role="error", classes="vault-newer")
                                with Vertical(id="vault_identity_group", classes="vault_action_group"):
                                    yield Static(tr("Identity and access"), classes="vault_group_heading")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Approve device"), "y", short=tr("Approve"), id="vault_approve")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Process grants"), "g", id="vault_grants")
                                    with ActionRow(classes="vault_group_buttons vault-newer"):
                                        yield ActionButton(tr("Recover this vault"), "V", id="vault_recover_vault", classes="vault-newer")
                                with Vertical(id="vault_maintenance_group", classes="vault_action_group"):
                                    yield Static(tr("Exposures"), classes="vault_group_heading")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Resolve exposure"), "o", short=tr("Resolve"), id="vault_resolve_exposure")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Rotate exposed SSH key"), "t", short=tr("Rotate key"), id="vault_rotate_exposure", role="warning")
                                with Vertical(id="vault_danger_group", classes="vault_action_group"):
                                    yield Static(tr("Irreversible"), classes="vault_group_heading")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Start over"), "N", id="vault_start_over", role="error")
                                        yield ActionButton(tr("Stronger encryption"), "U", id="vault_upgrade", role="error", classes="vault-newer")
                                        yield ActionButton(tr("Rotate vault key"), "R", short=tr("Rotate vault"), id="vault_rotate", role="error")
                                        yield ActionButton(tr("Reset identity"), "X", id="vault_reset", role="error")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Rotate recovery key"), "K", short=tr("Rotate recovery"), id="vault_recovery_rotate", role="error")
                                    with ActionRow(classes="vault_group_buttons"):
                                        yield ActionButton(tr("Delete multiple"), "D", short=tr("Delete keys"), id="vault_delete_keys", role="error")
        yield Footer()

    def _compose_unsupported(self) -> ComposeResult:
        with Horizontal(id="vault_layout"):
            with Horizontal(id="main-layout", classes="workspace-chat-layout"):
                yield self.workspace_sidebar()
                with Vertical(id="vault_content", classes="workspace-content"):
                    yield Static(tr("Vault"), id="vault_title", classes="screen-title")
                    yield Static(vault_unsupported_text(), id="vault_unsupported", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self._sync_compact_layout()
        if self._unsupported:
            return
        self._restore_view = getattr(self.app, _LAST_VIEW_ATTR, None)
        self._restore_vault = getattr(self.app, _LAST_VAULT_ATTR, None)
        table = self.query_one("#vault_table", DataTable)
        table.add_columns(tr("Name"), tr("Kind"), tr("Items"), tr("Open exposures"), tr("Vault ID"))
        self._mount_newer_controls()
        self._sync_compact_buttons()
        self._sync_inspector()
        self._set_identity_state("loading")
        # Coming back to the terminal is a good moment to look for an opened link.
        self.watch(self.app, "app_focus", self._on_terminal_focus, init=False)
        service = self._service()
        if callable(getattr(service, "drain_device_pending_events", None)):
            self.run_worker(self._drain_pending_device_events(), group="vault-events", exclusive=True)
        self.run_worker(self._load(), group="vault", exclusive=True)
        # A plan or team changed elsewhere since the last check shows now.
        self.run_worker(
            refresh_account(self.app, manual=False),
            group="account_refresh",
            exclusive=True,
            exit_on_error=False,
        )

    def _newer_on(self) -> bool:
        """Whether this screen takes part in the newer vault format."""
        switch = self._format_switch() or format2_switch.release_switch()
        return switch.ready

    def _words(self, newer: str, older: str) -> str:
        """*newer* where the newer vault format is on, else the words of the older one."""
        return newer if self._newer_on() else older

    def _recovery_heading(self) -> dict[str, str]:
        """What the key dialog is told for the identity recovery key; nothing keeps its own words."""
        if not self._newer_on():
            return {}
        return {"heading": tr("[bold]Write down this identity recovery key. It is shown only once.[/bold]")}

    def _mount_newer_controls(self) -> None:
        newer = self._newer_on()
        self.set_class(newer, "-newer")
        if newer:
            self._describe_key("R", tr("Change vault key"))
            self._describe_key("K", tr("Replace identity recovery key"))
            self.query_one("#vault_rotate", ActionButton).set_text(tr("Change vault key"), short=tr("Change key"))
            self.query_one("#vault_recovery_rotate", ActionButton).set_text(
                tr("Replace identity recovery key"), short=tr("Identity key"))
        self._show_newer_buttons()

    def _describe_key(self, key: str, description: str) -> None:
        """What this screen's key help says for *key*; the class's bindings stay as they are.

        The key's answer for a role that may not use it stays without a description.
        """
        bindings = self._bindings.key_to_bindings
        bindings[key] = [
            replace(binding, description=description) if binding.description else binding for binding in bindings[key]
        ]

    def _show_newer_buttons(self) -> None:
        """Show the newer format's controls that work and are offered now; the others take no room."""
        offered: set[str] = set()
        if self._newer_on() and self._identity_state == "ready":
            working = {i for part in type(self).__mro__ for i in part.__dict__.get("SHOWN", ())}
            selected = self._selected_vault()
            offered = {i for i in working if getattr(self, _NEWER_OFFERS[i])(selected)}
        changed: set[ActionRow] = set()
        for node in self.query(".vault-newer"):
            buttons = [node] if isinstance(node, Button) else node.query(Button)
            visible = any(button.id in offered for button in buttons)
            if node.display != visible and isinstance(node.parent, ActionRow):
                changed.add(node.parent)
            # Set on the widget: a stylesheet rule that shows enabled actions must not win.
            node.display = visible
        for row in changed:
            row.request_fit()

    def on_resize(self) -> None:
        """Update the short-terminal action area."""
        self._sync_compact_layout()

    def _sync_compact_layout(self) -> None:
        self.set_class(self.size.height <= 32, "-short")

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        self._sync_compact_buttons()

    def _sync_compact_buttons(self) -> None:
        """One-row borderless buttons whenever the layout is narrow."""
        compact = self.has_class("-narrow") or self.has_class("-content-narrow")
        changed = False
        for button in self.query(ActionButton):
            changed = changed or button.compact != compact
            button.compact = compact
        for row in self.query(ActionRow):
            row.fit()
        if changed:
            # Scrolling done for the old button sizes no longer fits: start from the top.
            self.query_one("#vault_action_scroll").scroll_home(animate=False)
            self.call_after_refresh(self._reveal_focused_action)

    def _sync_chat_layout(self) -> None:
        was_narrow = self.has_class("-content-narrow")
        super()._sync_chat_layout()
        if not self._unsupported:
            self.call_after_refresh(self._fit_vault_title)
        if self.has_class("-content-narrow") != was_narrow:
            self.call_after_refresh(self._reveal_focused_action)

    def _reveal_focused_action(self) -> None:
        """Keep the same action visible after its responsive grid has reflowed."""
        focused = self.focused
        if self._unsupported:
            return
        if (
            self.app.screen is self and isinstance(focused, Button)
            and focused.is_attached and focused.focusable
            and self.query_one("#vault_actions") in focused.ancestors
        ):
            self.query_one("#vault_action_scroll").scroll_to_widget(focused, animate=False)
            self._reveal_in_content(focused)
        elif self.app.screen is self and (focused is None or isinstance(focused, DataTable)):
            for button in self.query("#vault_actions Button.-next-action"):
                self._reveal_summary_action(button)

    def _service(self) -> Any:
        return getattr(self.app, "vault_command_service", None)

    def vault_names(self) -> list[str]:
        """The names in view that somebody chose: a command inside one is part of the name."""
        return names_of(self._vaults, self._items, self._roster, self._devices, self._exposures,
                        getattr(self, "_recovery_keys", ()))

    def app_sentence(self, sentence: str) -> str:
        """A service sentence as this screen says it: the button instead of the command."""
        return said_words(self.app, sentence)

    def failure_reason(self, exc: BaseException) -> str:
        """Why something failed, in the app's words; the only way a reason gets onto this screen."""
        return failure_words(self.app, exc)

    def scrub_for_display(self, value: object) -> str:
        """Redact rendered server/user metadata while preserving local state."""
        number = getattr(self, "_waiting_number", "")
        if number and getattr(self.app, "demo_mode", False):
            # Six digits look like any figure: only the very number of this wait is taken out.
            value = str(self._without_private_detail(value)).replace(number, tr("(hidden)"))
        return scrub_for_demo(self.app, self._without_private_detail(value))

    def _private_fact(self, label: str, value: object) -> Content:
        """A safety number: not shown in demo mode."""
        if value and getattr(self.app, "demo_mode", False):
            value = tr("(hidden)")
        return self._fact(label, value)

    def _own_safety_facts(self) -> list[Content]:
        """"Your safety number", made from the keys on this computer; nothing without them."""
        fingerprint = self._own_identity_fingerprint()
        number, older, state = of_hex(fingerprint), "", None
        if fingerprint and self._own_numbers is not None:
            read_for, numbers = self._own_numbers
            if read_for != fingerprint or numbers is None:
                return []  # nothing rather than a number that may be the wrong one
            number, older, state = numbers.number, numbers.older, numbers.state
        facts = [self._private_fact(label, value) for label, value in (
            (tr("Your safety number"), number), (tr("Older Servonaut apps show"), older)) if value]
        if state is State.OWN_UNCHECKED:
            facts.append(literal(tr(
                "This computer can't show your current safety number. Read it on another computer of yours.")))
        self._facts_name_your_number = bool(facts)
        return facts

    def _own_identity_fingerprint(self) -> str:
        identity = getattr(getattr(self._service(), "store", None), "identity", None)
        return str(getattr(identity, "fingerprint", None) or "")

    async def _read_own_numbers(self, service: Any, status: Any) -> Optional[tuple[str, Optional[Numbers]]]:
        """Our numbers as `vault status` has them; ``None`` where the identity alone gives the number."""
        fingerprint = self._own_identity_fingerprint()
        if not fingerprint or getattr(service, "own_numbers", None) is None:
            return None
        try:
            remote = status.get("remote") if isinstance(status, Mapping) else None
            numbers = await _invoke(service, "own_numbers", remote=remote)
        except Exception as exc:
            logger.debug("Could not work out your safety number: %s", type(exc).__name__)
            return fingerprint, None
        return None if numbers is None else (fingerprint, numbers)

    def _own_device_id(self) -> str:
        identity = getattr(getattr(self._service(), "store", None), "identity", None)
        return str(getattr(getattr(identity, "device", None), "device_id", "") or "")

    def _report_vault_failure(self, lead: Callable[[str], str], exc: BaseException) -> None:
        """Tell the user why a vault read failed; a vault waiting for an identity approval says what to do."""
        if self._newer_on() and self._say_newer_refusal(exc):
            return
        if isinstance(exc, VaultIdentityApprovalNeeded) and self._newer_on():
            self._waits_for_approval(str(exc.vault_id))
        if isinstance(exc, VaultRecoveryUnfinished):  # before its parent: it has its own step
            message = unfinished_sentence(
                terminal_safe(exc.vault_id), waiting=bool(exc.identities), newer=self._newer_on())
            self._status(message)
            self.app.notify(message, severity="warning", markup=False)
            return
        if isinstance(exc, VaultIdentityApprovalNeeded):
            message = (
                tr("This vault cannot be opened on this computer until a vault identity is approved. "
                "Choose Process grants (g) to compare its safety number.")
            )
            self._status(message)
            self.app.notify(message, severity="warning", markup=False)
            return
        self.app.notify(lead(self.failure_reason(exc)), severity="error", markup=False)

    def _learn_records(self) -> None:
        """Tell demo mode the names and IDs this screen has read."""
        learn_vaults(self.app, self._vaults)
        learn_devices(self.app, self._devices)
        learn(self.app, "device", self._device_name)
        learn_ids(self.app, *(row.get("item_id") for row in self._items))
        learn(self.app, "key", *self._key_names.values())
        learn_people(self.app, self._roster)
        for row in self._recovery_keys:
            escrow_id = str(row.get("escrow_id") or "")
            learn(self.app, "key", row.get("label"))
            learn_ids(self.app, escrow_id, short_id(escrow_id))
        for row in self._exposures:
            learn_ids(self.app, row.get("item_id"), row.get("exposure_id"))
            subject = row.get("subject")  # a name the service gives, or a fingerprint
            if isinstance(subject, str) and not subject.startswith("SHA256:"):
                learn(self.app, "key", subject)
        learn(self.app, "server", *(
            host.get("server") for host in self._rotation_hosts))

    def _private_detail(self, said: str, in_demo: Callable[[], str]) -> str:
        """*said*, for which demo mode shows what *in_demo* gives, also when it is switched on later.

        For an outcome the services wrote around names and labels somebody chose:
        which words those are can't be told from the text.
        """
        if said:
            self._private_details[said] = in_demo
        return said

    def _outcome(self, sentence: Callable[[Any], str], result: Any) -> str:
        """What *sentence* makes of *result*; demo mode shows it with stand-ins for the names."""
        return self._private_detail(
            self.app_sentence(sentence(result)),
            lambda: self.app_sentence(sentence(with_stand_ins(self.app, result))))

    def _without_private_detail(self, value: Any) -> Any:
        details = getattr(self, "_private_details", None)
        if not details or not isinstance(value, str) or not getattr(self.app, "demo_mode", False):
            return value
        # The longest first: a shorter one may be the beginning of it.
        for said in sorted(details, key=len, reverse=True):
            if said in value:
                value = value.replace(said, details[said]())
        return value

    def _status(self, message: str) -> None:
        self._learn_records()
        self._status_raw = message
        own_hidden = getattr(self, "_own_name_hidden", None)
        safe = self._without_private_detail(message)
        shown = self.scrub_for_display(own_hidden(safe) if own_hidden else safe)
        if self._newer_on():
            # One kind of quotes, also in the sentences the services wrote.
            shown = _STRAIGHT_QUOTES.sub("“\\1”", shown)
        self.query_one("#vault_status", Static).update(markup_literal(shown))

    def refresh_after_demo_toggle(self) -> None:
        """Repaint cached metadata after demo mode changes without re-fetching."""
        if self._unsupported:
            return
        render = getattr(self, f"_render_{self._table_mode}", None)
        if callable(render):
            render()
        self._status(self._status_raw)
        self._show_busy()

    @contextlib.asynccontextmanager
    async def _busy(
        self, message: str, *, stop: Optional[Callable[[], None]] = None, holds_screen: bool = False,
    ) -> AsyncIterator[_RunningWork]:
        """Show *message* while the block runs and hold every action until it ends.

        Vault workers are exclusive, so a second action would cancel this one;
        the block also ends when its worker is cancelled. *stop*, when given,
        is offered as "Stop waiting". *holds_screen* also holds Back, for
        changes that leaving would cut off halfway. (The other vault dialogs
        share ``BusyWork``; this screen's actions instead follow an identity
        state that can change while work runs, so it keeps its own.)
        """
        work = _RunningWork(self, message, holds_screen=holds_screen)
        if (holds_screen and not self._busy_work and self._newer_on()
                and self._standing_status not in (None, self._status_raw)):
            self._status(self._standing_status)  # what the action before said is over
        if not self._busy_work:
            # Disabled buttons lose focus; give it back once the work is done.
            self._focus_before_busy = self.focused
        self._busy_work.append(work)
        if stop is not None:
            self._stop_waiting = stop
        self._show_busy()
        try:
            yield work
        finally:
            self._busy_work.remove(work)
            if stop is not None:
                self._stop_waiting = None
            self._show_busy()
            if not self._busy_work:
                self._restore_focus()
                if holds_screen and self._newer_on():
                    self.call_after_refresh(self._details_to_top)

    def _details_to_top(self) -> None:
        """Show the details from their top again, after another record or a finished action."""
        with contextlib.suppress(NoMatches):  # the screen is closing
            # The next step's button, just given the focus, is at the top and keeps it.
            if (self.focused is not None and self.focused is not self._focused_next
                    and self.query_one("#vault_actions") in self.focused.ancestors):
                self.query_one("#vault_table", DataTable).focus()
            self.query_one("#vault_action_scroll").scroll_home(animate=False)

    def _restore_focus(self) -> None:
        widget, self._focus_before_busy = self._focus_before_busy, None
        button_id, self._next_action = self._next_action, None
        self._focused_next = None
        # The table takes focus when the screen opens; focus moved elsewhere (the sidebar) stays.
        if button_id and self.app.screen is self and (self.focused is None or isinstance(self.focused, DataTable)):
            with contextlib.suppress(NoMatches):
                button = self.query_one(f"#{button_id}", Button)
                if button.focusable:
                    button.focus(scroll_visible=False)
                    self._focused_next = button
                    self.call_after_refresh(self._reveal_focused_action)
                    return
        if self.focused is None and widget is not None and widget.is_attached and widget.focusable:
            widget.focus()
            self.call_after_refresh(self._reveal_focused_action)

    def _show_busy(self) -> None:
        try:
            indicator = self.query_one("#vault_busy", BusyIndicator)
            stop = self.query_one("#vault_cancel_wait", Button)
        except NoMatches:
            return  # the screen is closing
        if self._busy_work:
            indicator.start(self.scrub_for_display(self._own_name_hidden(self._busy_work[-1].message)))
        elif self._own_reset_waits:  # shown, and holds nothing
            indicator.start(tr("Cannot check the reset right now. Servonaut keeps trying.")
                            if reset_wait.troubled(self.app)
                            else tr("Waiting for you to confirm the reset from the e-mail…"))
        else:
            indicator.stop()
        stop.set_class(self._stop_waiting is not None, "-shown")
        stop.disabled = self._stop_waiting is None
        self._apply_action_state()

    def _refuse_while_busy(self) -> bool:
        """Explain instead of starting work that would cancel what is running."""
        if not self._busy_work:
            return False
        self.app.notify(
            tr("Please wait: {task}", task=self.scrub_for_display(self._busy_work[-1].message)),
            severity="warning",
            markup=False,
        )
        return True

    def _render_vaults(self) -> None:
        self._records_heading("vaults", len(self._vaults))
        table = self.query_one("#vault_table", DataTable)
        table.clear(columns=True)
        table.add_columns(tr("Name"), tr("Kind"), tr("Items"), tr("Open exposures"), tr("Vault ID"))
        for row in self._vaults:
            counts = row.get("counts") if isinstance(row.get("counts"), Mapping) else {}
            table.add_row(
                cell(self.scrub_text(row.get("name") or tr("Unnamed vault"))),
                cell(self.scrub_text(_KIND_WORD.get(row.get("kind"), row.get("kind") or ""))),
                cell(str(counts.get("items", 0))), cell(str(counts.get("open_exposures", 0))),
                cell(self.scrub_text(row.get("vault_id") or "")),
            )
        # The highlight stays on the vault that was last chosen.
        chosen = next((i for i, row in enumerate(self._vaults) if row.get("vault_id") == self._selected_vault_id), None)
        if chosen is not None:
            table.move_cursor(row=chosen)

    def _item_name_cell(self, row: Mapping[str, Any]) -> Text | str:
        if row.get("type") in APP_KEY_LABELS:
            return cell(APP_KEY_LABELS[row["type"]])
        if row.get("type") not in {"ssh_key", "break_glass"}:
            return ""
        text = self._key_display_name(str(row.get("item_id") or ""))
        if len(text) > _ITEM_NAME_DISPLAY_MAX:
            text = text[:_ITEM_NAME_DISPLAY_MAX] + "…"
        return cell(text)

    def _key_display_name(self, item_id: str) -> str:
        name = self._key_names.get(item_id)
        return tr("(name unknown)") if name is None else self._display_record_name(name, "key")

    def _display_record_name(self, name: object, kind: str = "server") -> str:
        return strip_terminal_controls(stand_in(self.app, kind, name))

    def _render_items(self) -> None:
        self._records_heading("items", len(self._items), scoped=True)
        table = self.query_one("#vault_table", DataTable)
        table.clear(columns=True); table.add_columns(tr("Name"), tr("Type"), tr("Revision"), tr("Fingerprint"), tr("Item ID"))
        for row in self._items:
            table.add_row(
                self._item_name_cell(row),
                cell(self.scrub_text(row.get("type") or tr("unsupported"))),
                cell(self.scrub_text(row.get("revision") or "")),
                cell(self.scrub_text(row.get("public_fingerprint") or "")),
                cell(self.scrub_text(row.get("item_id") or "")),
            )

    def _render_exposures(self) -> None:
        self._records_heading("exposures", len(self._exposures), scoped=True)
        table = self.query_one("#vault_table", DataTable)
        table.clear(columns=True); table.add_columns(tr("Subject"), tr("Reason"), tr("Note"), tr("Item ID"), tr("Exposure ID"))
        for row in self._exposures:
            note = tr("Key replaced in vault; old key may still be on servers") if row.get("key_replaced") is True else ""
            table.add_row(cell(self.scrub_text(_exposure_who(row) or "-")), cell(self.scrub_text(_exposure_reason(row))), note, cell(self.scrub_text(row.get("item_id") or "")), cell(self.scrub_text(row.get("exposure_id") or "")))

    def _render_rotation(self) -> None:
        self._records_heading("rotation", len(self._rotation_hosts), scoped=True)
        table = self.query_one("#vault_table", DataTable)
        table.clear(columns=True); table.add_columns(tr("Server"), tr("Status"), tr("Detail"))
        for host in self._rotation_hosts:
            server, error = self._rotation_host_shown(host)
            table.add_row(cell(self.scrub_text(server)), cell(self.scrub_text(host.get("status") or trc("host status", "unknown"))), cell(self.scrub_text(error)))

    def _rotation_host_shown(self, host: Mapping[str, Any]) -> tuple[object, object]:
        """A server of an SSH key rotation and what went wrong there, as the view may show them.

        In demo mode the error is hidden whole: a server says what it likes in it.
        """
        server = host.get("server_id") or host.get("server") or ""
        error = host.get("error") or ""
        if not getattr(self.app, "demo_mode", False):
            return server, error
        return stand_in(self.app, "server", server) if server else "", tr("(hidden)") if error else ""

    def _render_devices(self) -> None:
        self._records_heading("devices", len(self._devices))
        table = self.query_one("#vault_table", DataTable)
        table.clear(columns=True); table.add_columns(tr("Name"), tr("Platform"), tr("Status"), tr("Device ID"))
        for row in self._devices:
            table.add_row(cell(self.scrub_text(self._device_row_name(row) or "")), cell(self.scrub_text(row.get("platform") or "")), cell(self.scrub_text(device_status_label(row.get("status")))), cell(self.scrub_text(row.get("device_id") or "")))

    def _device_row_name(self, row: Mapping[str, Any]) -> object:
        """A listed device's name, marked where it is this computer.

        Demo mode calls this computer "this computer": only its own row and details.
        """
        name = row.get("name")
        own_id = self._own_device_id()
        own = row.get("device_id") and row.get("device_id") == own_id
        if not own_id and getattr(self.app, "demo_mode", False):
            own = bool(self._device_name) and name == self._device_name  # no id to tell it apart by
        if not own:
            return name
        if getattr(self.app, "demo_mode", False):
            return tr("this computer")
        name = name or tr("Unnamed")
        return tr("{name} (this computer)", name=name)

    def _render_roster(self) -> None:
        self._records_heading("roster", len(self._roster), scoped=True)
        table = self.query_one("#vault_table", DataTable)
        table.clear(columns=True); table.add_columns(tr("Member"), tr("Role"), tr("Status"), tr("Fingerprint"))
        for member in self._roster:
            identity = member.get("identity") if isinstance(member.get("identity"), Mapping) else {}
            table.add_row(cell(self.scrub_text(member.get("display_name") or member.get("user_id") or "")), cell(self.scrub_text(role_label(member.get("role")))), cell(self.scrub_text(roster_status_label(member))), cell(self.scrub_text(identity.get("fingerprint") or "")))

    def _records_heading(self, view: str, count: int, *, scoped: bool = False) -> None:
        """Frame the current native table without changing its rows or selection."""
        self._learn_records()
        context = trn("{count} record", "{count} records", count=count)
        vault = None
        if scoped:
            vault = next((row for row in self._vaults if row.get("vault_id") == self._selected_vault_id), None)
            if vault is not None:
                context += f" · {self._display_record_name(vault.get('name') or tr('Unnamed vault'), 'vault')}"
        heading = {
            "vaults": tr("Vaults"), "items": tr("Items"), "exposures": tr("Exposures"),
            "rotation": tr("Key rotation"), "devices": tr("Devices"), "roster": tr("Members"),
            "recovery_keys": tr("Recovery keys"),
        }[view]
        self.query_one("#vault_records_heading", Static).update(heading)
        self.query_one("#vault_records_context", Static).update(context)
        self.query_one("#vault_records_hint", Static).update(self._records_hint(view))
        empty = self.query_one("#vault_records_empty", Static)
        empty.update({
            "vaults": tr("No vaults available. Use Create vault to review the vaults your account can create."),
            "items": tr("No items in this vault. Use Import SSH to add an existing key."),
            "exposures": tr("No exposures returned for this vault."),
            "rotation": tr("No server rotation results to display."),
            "devices": tr("No devices returned."),
            "roster": (
                tr("Only you can open your personal vault. To share a key, save it in a team vault.")
                if vault is not None and vault.get("kind") == "personal"
                else tr("No members returned for this vault.")
            ),
            "recovery_keys": tr("This vault has no recovery key."),
        }.get(view, tr("No records to display.")))
        empty.set_class(count == 0, "-shown")
        self.query_one("#vault_records_panel").set_class(count == 0, "-empty")
        self.set_class(count == 0, "-records-empty")
        self._show_records_table(count != 0)
        count_key = _COUNT_KEY_FOR_HEADING.get(view)
        if count_key is not None:
            self._view_counts[count_key] = count
        self._remember_view()
        self._sync_inspector()
        if self._newer_on():  # the recovery key view puts its own group first
            self._order_groups(self._identity_action)
        # What is offered differs from view to view, also when a view has no row to highlight.
        self._apply_action_state()
        self._apply_roles()

    def _show_records_table(self, shown: bool) -> None:
        """Show the table, or hide it for a view without rows; the arrow keys work again after that."""
        table = self.query_one("#vault_table", DataTable)
        if not shown:
            self._table_had_focus = self._table_had_focus or table.has_focus
            table.display = False
            return
        table.display = True
        if self._table_had_focus and self.focused is None:  # a hidden table loses the focus to nothing
            table.focus()
        self._table_had_focus = False

    def _identity_summary(self, label: str, action: Optional[str] = None) -> None:
        """Surface the existing next step while keeping its original action widget."""
        try:
            self.query_one("#vault_identity_state", Static).update(label)
            next_step = self.query_one("#vault_next_step", Static)
        except NoMatches:
            return  # the screen is closing
        by_email = self._email_step()
        if by_email:
            action = None
            if self._identity_state != "ready":  # nothing is to be added here: the e-mail comes first
                self.query_one("#vault_identity_state", Static).update(tr("Reset waiting"))
        self._identity_action = action
        next_step.set_class(action is not None or by_email is not None, "-shown")
        if by_email:
            next_step.update(by_email)
        for button in self.query("#vault_actions Button"):
            is_next = button.id == action
            button.set_class(is_next, "-next-action")
            if is_next:
                words = button.words if isinstance(button, ActionButton) else button.label
                next_step.update(_NEXT_STEP.get(action) or tr("Next: {action}", action=words))
                if action != self._last_summary_action:
                    self.call_after_refresh(self._reveal_summary_action, button)
                self._last_summary_action = action
        self._order_groups(action)
        self._apply_roles()

    def _name_step_again(self) -> None:
        try:
            label = str(self.query_one("#vault_identity_state", Static).render())
        except NoMatches:
            return  # the screen is closing
        self._identity_summary(label, self._identity_action)
        self._apply_action_state()

    def _order_groups(self, next_action: Optional[str]) -> None:
        """Put the group that holds the suggested next step first, so it is in view on arrival."""
        led = None if next_action else self._vault_next_action()
        self._lead_row(led)
        next_action = next_action or led
        actions = self.query_one("#vault_actions")
        groups = [self.query_one(f"#{group_id}") for group_id in _GROUP_ORDER]
        lead = next((g for g in groups if next_action and g.query(f"#{next_action}")), None)
        if lead is None and self._table_mode == "recovery_keys":
            lead = next(g for g in groups if g.id == "vault_recovery_group")
        if lead is not None:
            groups.remove(lead)
            groups.insert(0, lead)
        for group in groups:
            group.set_class(group is lead, "-lead")
        moved = False
        for index, group in enumerate(groups):
            if actions.children[index] is not group:
                actions.move_child(group, before=index)
                moved = True
        if moved:
            # Earlier scrolling targeted the old layout: start again from the top, then
            # keep the focused action in view.
            self.query_one("#vault_action_scroll").scroll_home(animate=False)
            self.call_after_refresh(self._reveal_focused_action)

    def _reveal_summary_action(self, button: Button) -> None:
        """Scroll the inspector so the button's group, heading first, is in view."""
        if not button.is_attached or not button.display:
            return
        shelf = self.query_one("#vault_action_scroll")
        group = next((a for a in button.ancestors if a.has_class("vault_action_group")), None)
        if group is None or not group.region.height:
            shelf.scroll_to_widget(button, animate=False)
            self._reveal_in_content(button)
            return
        # The narrow layout pins the selection on the first row of the shelf.
        pinned = 1 if self.has_class("-content-narrow") else 0
        top = shelf.content_region.y + pinned
        if not (top <= group.region.y and shelf.content_region.contains_region(button.region)):
            shelf.scroll_to(y=max(0, group.region.y - shelf.content_region.y + shelf.scroll_y - pinned), animate=False)
        self._reveal_in_content(button)

    def _reveal_in_content(self, button: Button) -> None:
        """Scroll the page to *button* only when it cannot show the whole button.

        Judged after the action shelf has settled, over two frames. Where the
        shelf already shows the button the page stays put and the header stays
        in view; a terminal too short for both gets the action.
        """
        self.call_after_refresh(self.call_after_refresh, self._scroll_content_to, button)

    def _scroll_content_to(self, button: Button) -> None:
        if not button.is_attached:
            return
        content = self.query_one("#vault_content")
        if not content.can_view_entire(button):
            content.scroll_to_widget(button, animate=False)

    @on(DataTable.RowHighlighted, "#vault_table")
    def _row_highlighted(self) -> None:
        if self._table_mode == "vaults":
            vault = self._selected_vault()
            if vault is not None:
                self._selected_vault_id = str(vault.get("vault_id") or "") or None
                if (needs_app_update(vault, self._format_switch()) != self._selected_needs_update
                        or self._forbidden_actions(vault) != (self._not_allowed, self._role_hidden)):
                    self._apply_action_state()  # its actions go off, or come back, with the row
        elif self._table_mode == "devices":
            self._apply_action_state()
        self._selection_changed()

    def _remember_view(self) -> None:
        """Keep the open view for the rest of the session."""
        view = _VIEW_FOR_MODE.get(self._table_mode)
        if view is not None:
            setattr(self.app, _LAST_VIEW_ATTR, view)
            setattr(self.app, _LAST_VAULT_ATTR, self._selected_vault_id)

    def _reopen_view(self) -> None:
        """Return to the view used last, on the vault it showed, once the vault is ready."""
        view, self._restore_view = self._restore_view, None
        vault_id, self._restore_vault = self._restore_vault, None
        if view is None or view == "vault_vaults" or self._identity_state != "ready":
            return
        if view in _SCOPED_VIEWS:
            row = next((i for i, v in enumerate(self._vaults) if v.get("vault_id") == vault_id), None)
            if row is None:
                return
            self.query_one("#vault_table", DataTable).move_cursor(row=row)
        handler = {
            "vault_items": self.action_items,
            "vault_devices": self.action_devices,
            "vault_roster": self.action_roster,
            "vault_exposures": self.action_exposures,
            "vault_recovery_keys": self.action_recovery_keys,
        }.get(view)
        if handler is not None:
            handler()

    def action_vaults(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        self._table_mode = "vaults"
        self._render_vaults()
        # What is offered depends on the vault under the cursor.
        self._apply_action_state()
        if self._vaults_stale:
            self.run_worker(self._load(), group="vault", exclusive=True)

    def _sync_inspector(self) -> None:
        """Follow the open view: the switch, the facts and the suggested next step."""
        try:
            active = _VIEW_FOR_MODE.get(self._table_mode)
            for button_id, text, _key, _short in _VIEW_TABS:
                tab = self.query_one(f"#{button_id}", ActionButton)
                tab.set_class(button_id == active, "-current-view")
                count = self._view_counts.get(button_id)
                tab.set_text(text if count is None else f"{text} ({count})")
            self.query_one("#vault_views", ActionRow).fit()
            self._sync_facts()
        except NoMatches:
            return  # the screen is closing
        self._apply_roles()

    def _sync_facts(self) -> None:
        """Show the selected row; this is all a cursor move changes."""
        if self._facts_timer is not None:
            self._facts_timer.stop()
            self._facts_timer = None
        self._facts_name_your_number = False
        heading, facts = self._inspector_facts()
        # A narrow screen keeps the facts to one row; your safety number needs more.
        inspector = self.query_one("#vault_inspector")
        inspector.set_class(self._facts_name_your_number, "-own-number")
        two = self._own_numbers is not None and bool(getattr(self._own_numbers[1], "older", ""))
        inspector.set_class(two and self._facts_name_your_number, "-two-numbers")
        if heading != self._facts_heading:
            self._facts_heading = heading
            self.query_one("#vault_inspector_heading", Static).update(heading)
        self.query_one("#vault_inspector_facts", Static).update(facts)

    def _selection_changed(self) -> None:
        """Repaint the facts once the cursor rests, and the roles when the suggested step moved.

        Painting a second region on every key press of a held arrow made long
        lists slower, so the facts wait for a short pause.
        """
        if self._facts_timer is not None:
            self._facts_timer.stop()
        self._facts_timer = self.set_timer(_FACTS_DELAY, self._repaint_facts)
        if self._primary_action() != self._primary:
            self._apply_roles()

    def _repaint_facts(self) -> None:
        self._facts_timer = None
        with contextlib.suppress(NoMatches):  # the screen is closing
            if self._newer_on():
                table = self.query_one("#vault_table", DataTable)
                record = (self._table_mode, self._selected_vault_id, table.cursor_row)
                before, self._details_record = self._details_record, record
                # Chosen in the list: a view that just opened keeps its next step in view.
                if before is not None and before != record and before[0] == record[0] and self.focused is table:
                    self.query_one("#vault_action_scroll").scroll_home(animate=False)
            self._sync_facts()
            # Whether the key can be changed differs from vault to vault.
            self._apply_action_state()

    def _apply_roles(self) -> None:
        """Make the suggested next step primary; destructive actions keep their own role."""
        primary = self._primary = self._primary_action()
        if self._identity_action is None and self._vault_next_action() != self._led_action:
            self._order_groups(None)
        for button in self.query("#vault_actions ActionButton"):
            if button.id in _FIXED_ROLES:
                continue
            button.set_role("primary" if button.id == primary else "default")
        self._show_device_step(primary)

    def _show_device_step(self, primary: Optional[str]) -> None:
        """Name the pending device's Approve as the next step when no identity step is due."""
        by_email = self._email_step()
        if by_email:  # only the e-mail can take this further
            waiting = self.query_one("#vault_next_step", Static)
            waiting.set_class(True, "-shown")
            waiting.update(by_email)
            return
        if self._identity_action is not None:
            return
        next_step = self.query_one("#vault_next_step", Static)
        newer = self._newer_next_step(primary) if self._newer_on() else None
        text = newer or {
            "vault_approve": tr("Next: Approve device"), "vault_start_over": tr("Next: Start over (N)"),
        }.get(primary or "")
        next_step.set_class(text is not None, "-shown")
        if text is not None:
            next_step.update(text)

    def _primary_action(self) -> Optional[str]:
        """The identity step when one is due, else the pending device being reviewed."""
        if self._identity_action is not None:
            return self._identity_action
        device = self._selected_row(self._devices) if self._table_mode == "devices" else None
        if device is not None and device.get("status") == "pending":
            return "vault_approve"
        waiting = self._vault_next_action()
        if waiting is not None:
            return waiting
        vault = self._replaceable_vault()
        # Never the suggested step while the vault still has something that may open it.
        if vault is not None and vault.get("my_grant") is None \
                and offer(vault, self._identity_status, self._format_switch()).kind == "start_over":
            return "vault_start_over"
        return None

    def _selected_row(self, rows: Sequence[Mapping[str, Any]]) -> Optional[Mapping[str, Any]]:
        cursor = self.query_one("#vault_table", DataTable).cursor_row
        return rows[cursor] if 0 <= cursor < len(rows) else None

    def _inspector_facts(self) -> tuple[str, Content]:
        """The selected row of the open view as labelled facts (names shown literally)."""
        mode = self._table_mode
        heading, rows, build = {
            "vaults": (tr("Selected vault"), self._vaults, self._vault_facts),
            "items": (tr("Selected item"), self._items, self._item_facts),
            "devices": (tr("Selected device"), self._devices, self._device_facts),
            "roster": (tr("Selected member"), self._roster, self._member_facts),
            "exposures": (tr("Selected exposure"), self._exposures, self._exposure_facts),
            "rotation": (tr("Selected server"), self._rotation_hosts, self._rotation_facts),
            "recovery_keys": (tr("Selected recovery key"), self._recovery_keys, self._recovery_key_facts),
        }[mode]
        row = self._selected_row(rows)
        if row is None:
            return heading, Content.styled(tr("Nothing selected."), "$text-muted")
        return heading, Content("\n").join(build(row))

    def scrub_text(self, value: object) -> str:
        """Text from the service or teammates as inert, redacted display text."""
        return self.scrub_for_display(terminal_safe(self._without_private_detail(value)))

    def _fact(self, label: str, value: object, style: str = "") -> Content:
        text = self.scrub_text(value) if value not in (None, "") else "-"
        return Content.assemble((f"{label}: ", "$text-muted"), (text, style) if style else text)

    def _title_fact(self, value: object, status: object = None, status_label: object = None) -> Content:
        name = self.scrub_text(value or tr("Unnamed"))
        if not status:
            return Content.styled(name, "bold")
        style = "$text-warning" if status == "pending" else "$text-muted"
        return Content.assemble((name, "bold"), "  ", (self.scrub_text(status_label or status), style))

    def _vault_facts(self, row: Mapping[str, Any]) -> list[Content]:
        counts = row.get("counts") if isinstance(row.get("counts"), Mapping) else {}
        return [
            self._vault_title(self.scrub_text(row.get("name") or tr("Unnamed vault")), self._state_of(row))
            if self._one_line_vault() else self._title_fact(row.get("name") or tr("Unnamed vault")),
            *self._waiting_facts(row),
            self._fact(tr("Kind"), _KIND_WORD.get(row.get("kind"), row.get("kind"))),
            *([] if self._one_line_vault() else [
                self._fact(tr("State"), self._state_of(row)), *self._access_wait_facts(row)]),
            self._fact(tr("Items"), counts.get("items", 0)),
            self._fact(tr("Open exposures"), counts.get("open_exposures", 0)),
            self._fact(tr("Vault ID"), row.get("vault_id")),
            # A vault of a newer format says nothing about roles: its reason is under the facts.
            *([] if may_change_vault_key(row) or needs_app_update(row, self._format_switch())
              else [literal(self._no_key_change_sentence(row))]),
            *self._blocked_facts(row),
            *(self._newer_vault_facts(row) if self._newer_on() else []),
        ]

    def _access_wait_facts(self, row: Mapping[str, Any]) -> list[Content]:
        count = self._people_waiting(row)
        if not count:
            return []
        return [self._fact(tr("Waiting for access"), trn("{count} person", "{count} people", count=count))]

    def _waiting_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """What a member waiting for a team vault is asked for by the person who lets them in."""
        number = self._own_safety_facts() if row.get("kind") == "team" and vault_state(row) == "waiting" else []
        if not number:
            return []
        # TRANSLATORS: said to a member; "it" is their safety number, "them" that person.
        said = [tr("The person who lets you in asks you to read it to them.")]
        if self._own_numbers is not None and getattr(self._own_numbers[1], "older", ""):
            # TRANSLATORS: said to a member about their two safety numbers; "they" lets them in.
            said.append(tr("If they can't find it, their Servonaut is older: read them the second number."))
        return [*number, *(literal(line) for line in said)]

    def _blocked_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """Why this vault cannot be opened, under its facts."""
        explanation = self._blocked_explanation(row)
        due = self._key_change_line(row)
        return [fact for line in (explanation, due) if line for fact in (Content(""), Content(line))]

    def _key_change_line(self, vault: Mapping[str, Any]) -> Optional[str]:
        """Said until the key of a vault taken from a reported identity was changed."""
        due = getattr(self._service(), "key_change_due_ids", None)
        ids = due() if callable(due) else []
        name = vault.get("name") or tr("Unnamed vault")
        if not isinstance(ids, list) or vault.get("vault_id") not in ids:
            return self._required_key_change_line(vault, name)
        return self._words(
            tr("{vault}: access came from a member whose vault identity was reported. Change the vault key "
               "now (Change vault key). Until then nothing is written to it and nobody is given access.",
               vault=self.scrub_text(name)),
            tr("{vault}: access came from a member whose vault identity was reported. Change the vault key "
               "now (Rotate vault key). Until then nothing is written to it and nobody is given access.",
               vault=self.scrub_text(name)),
        )

    def _required_key_change_line(self, vault: Mapping[str, Any], name: object) -> Optional[str]:
        """Said while the service says the vault key has to be changed."""
        # Who can't open the vault can't change its key: how to get access is said instead.
        if not key_change_required(vault) or key_change_out_of_reach(vault, self._format_switch()):
            return None
        if vault.get("my_role") in {"owner", "admin"}:
            if not may_change_vault_key(vault):
                return tr("{vault}: the vault key must be changed. {why}",
                          vault=self.scrub_text(name), why=self._no_key_change_sentence(vault))
            return self._words(
                tr("{vault}: the vault key must be changed (Change vault key).", vault=self.scrub_text(name)),
                tr("{vault}: the vault key must be changed (Rotate vault key).", vault=self.scrub_text(name)),
            )
        return tr("{vault}: the vault key must be changed. Ask an owner or admin to do it.",
                  vault=self.scrub_text(name))

    def _no_key_change_sentence(self, vault: Mapping[str, Any]) -> str:
        """Why Rotate vault key is off for this vault."""
        remote = self._identity_status.get("remote")
        identity = remote.get("identity") if isinstance(remote, Mapping) else None
        identity = identity if isinstance(identity, Mapping) else {}
        reported = own_identity_reported(vault, identity.get("user_id"), identity.get("trust_status"))
        reason = key_change_refusal(vault, reported=reported)
        if reason == "reported":
            return tr("This vault identity can't change the vault key. An owner or admin whose vault identity "
                      "was not reported can.")
        if reason == "role":
            return tr("Only an owner or admin can change the vault key.")
        return tr("The vault key can't be changed from this computer now.")

    def _blocked_explanation(self, vault: Mapping[str, Any]) -> Optional[str]:
        code = onboarding.vault_problem(vault, self._identity_status, self._format_switch())
        return None if code is None else blocked_sentence(code, vault, self.scrub_text, newer=self._newer_on())

    def _item_facts(self, row: Mapping[str, Any]) -> list[Content]:
        if row.get("type") in APP_KEY_LABELS:
            title = APP_KEY_LABELS[row["type"]]
        elif row.get("type") in {"ssh_key", "break_glass"}:
            title = self._key_display_name(str(row.get("item_id") or ""))
        else:
            title = row.get("type") or tr("unsupported")
        return [
            Content.styled(self.scrub_text(title), "bold"),
            self._fact(tr("Type"), row.get("type") or tr("unsupported")),
            self._fact(tr("Revision"), row.get("revision")),
            self._fact(tr("Fingerprint"), row.get("public_fingerprint")),
            self._fact(tr("Item ID"), row.get("item_id")),
        ]

    def _device_facts(self, row: Mapping[str, Any]) -> list[Content]:
        return [
            self._title_fact(self._device_row_name(row), row.get("status"), device_status_label(row.get("status"))),
            *(self._own_safety_facts()
              if row.get("device_id") and row.get("device_id") == self._own_device_id() else []),
            self._fact(tr("Platform"), row.get("platform")),
            self._fact(tr("Device ID"), row.get("device_id")),
        ]

    def _member_facts(self, row: Mapping[str, Any]) -> list[Content]:
        identity = row.get("identity") if isinstance(row.get("identity"), Mapping) else {}
        return [
            self._title_fact(row.get("display_name") or row.get("user_id"), row.get("status"), roster_status_label(row)),
            self._fact(tr("Role"), role_label(row.get("role"))),
            self._fact(tr("Fingerprint"), identity.get("fingerprint")),
            *(self._newer_member_facts(row) if self._newer_on() else []),
        ]

    def _exposure_facts(self, row: Mapping[str, Any]) -> list[Content]:
        return [
            Content.styled(self.scrub_text(_exposure_who(row) or tr("Exposure")), "bold"),
            self._fact(tr("Reason"), _exposure_reason(row)),
            self._fact(tr("Since"), when_label(row["opened_at"]) if row.get("opened_at") else None),
            self._fact(tr("Item ID"), row.get("item_id")),
            self._fact(tr("Exposure ID"), row.get("exposure_id")),
        ]

    def _rotation_facts(self, row: Mapping[str, Any]) -> list[Content]:
        server, error = self._rotation_host_shown(row)
        return [
            self._title_fact(
                server, row.get("status") or "unknown",
                None if row.get("status") else trc("host status", "unknown"),
            ),
            self._fact(tr("Detail"), error),
        ]

    def _set_identity_state(self, state: str) -> None:
        """Make only the safe next identity action available for this state."""
        self._identity_state = state
        label, action = {
            "loading": (tr("Checking identity"), None),
            "first_user": (tr("Setup needed"), "vault_setup"),
            "remote_identity": (tr("Add this device"), "vault_add_device"),
            "custody_missing": (tr("Recovery needed"), "vault_recover"),
            "custody_unavailable": (tr("Identity locked"), None),
            "device_removed": (tr("Add this device"), "vault_add_device"),
            "unverified": (tr("Identity not verified"), None),
            "update_required": (tr("Update required"), None),
            "confirming": (tr("Waiting for e-mail"), "vault_check_link"),
            "ready": (tr("Identity available"), None),
        }.get(state, (tr("Identity not verified"), None))
        self._identity_summary(label, action)
        self._apply_action_state()

    def _format_switch(self) -> Any:
        return client_switch(getattr(self._service(), "vaults", None))

    def _can_start_over(self, vault: Optional[Mapping[str, Any]]) -> bool:
        """Only for a personal vault that cannot be opened and may be replaced."""
        return (
            vault is not None and vault.get("kind") == "personal" and onboarding.is_closed(vault, self._format_switch())
            # A newer vault is started over here only while the newer format is on.
            and (self._newer_on() or not shows_newer_format(vault))
            and offer(vault, self._identity_status, self._format_switch()).kind != "not_offered"
        )

    def _replaceable_vault(self) -> Optional[Mapping[str, Any]]:
        """The listed personal vault that may be replaced, whichever row is selected (an account has one)."""
        if self._table_mode != "vaults":
            return None
        return next((vault for vault in self._vaults if self._can_start_over(vault)), None)

    def action_start_over(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        vault = self._replaceable_vault()
        if vault is None:
            return
        self.app.push_screen(VaultStartOverScreen(str(vault.get("vault_id"))), self._after_start_over)

    def _after_start_over(self, then: Optional[AfterStartOver]) -> None:
        if then is not None and then.action == MEMORY_SYNC:
            self.app.open_memory_sync()  # leaves this screen, so there is nothing to reload
            return
        self.run_worker(self._reload_after_start_over(then), group="vault", exclusive=True)

    async def _reload_after_start_over(self, then: Optional[AfterStartOver]) -> None:
        if then is not None and then.vault_id:
            self._selected_vault_id = then.vault_id
        await self._load()
        if then is not None and then.action == IMPORT_SSH:
            self._import_into_new_vault(then.vault_id)

    def _import_into_new_vault(self, vault_id: Optional[str]) -> None:
        """Import into exactly the vault that was just made, or not at all."""
        vault = next((row for row in self._vaults if vault_id and row.get("vault_id") == vault_id), None)
        if (
            self._identity_state != "ready" or vault is None or vault.get("kind") != "personal"
            or onboarding.is_closed(vault, self._format_switch())
        ):
            self._status(tr("Your new personal vault can't be used here yet, so nothing was imported. "
                            "Choose Refresh, then select it and choose Import SSH."))
            return
        self._import_into(vault)

    async def _settle_start_over(self, service: Any) -> list[str]:
        """Finish a removal whose answer never arrived; what to tell the person, when there was one."""
        noted = getattr(service, "start_over_unsettled", None)
        try:
            if not callable(noted) or noted() is not True:
                return []
            finished = await _invoke(service, "finish_pending_start_over")
        except Exception as exc:  # noqa: BLE001 - the note stays, and the screen works without it
            logger.info("Could not settle an earlier vault removal (%s)", loggable_failure(exc))
            return []
        if finished is None:
            return []
        removed = finished.removed
        lines = [tr("Your old personal vault was already removed. Finishing on this computer.")]
        if removed is None or removed.memory_key_retired:
            lines.append(tr("Memory Sync: open Memory Sync and choose Set up Memory Sync; this computer then "
                            "uploads its memory again."))
        if removed is None or removed.config_snapshots:
            lines.append(tr("Config sync: your next upload makes a new key."))
        lines.append(tr("Public keys of the old vault may still be on your servers: remove them from "
                        "authorized_keys."))
        return lines

    def _tell_settled(self, lines: list[str]) -> str:
        said = " ".join(lines)
        if said:
            self.app.notify(said, timeout=30, markup=False)
        return said

    def action_lost_devices(self) -> None:
        if not self._allows_identity_action(*_NEEDS_THIS_DEVICE):
            return
        self._start_reset("lost_all_devices")

    def _apply_action_state(self) -> None:
        """Enable the actions this identity state allows, none while work runs."""
        idle = not self._busy_work
        state = self._identity_state
        focused = self.focused
        try:
            for button_id in self._READY_ACTIONS:
                self.query_one(f"#{button_id}", Button).disabled = not (idle and state == "ready")
            selected = self._selected_vault()
            self._apply_forbidden(*self._forbidden_actions(selected), focused)
            self._selected_needs_update = selected is not None and needs_app_update(selected, self._format_switch())
            if self._selected_needs_update:
                for button_id in _ACTIONS_NEEDING_THE_VAULT_KEY:
                    self.query_one(f"#{button_id}", Button).disabled = True
            self.query_one("#vault_setup", Button).disabled = not (idle and state == "first_user")
            needs_device = idle and state in _NEEDS_THIS_DEVICE
            self.query_one("#vault_recover", Button).disabled = not needs_device
            add = self.query_one("#vault_add_device", Button)
            add.set_class(self._nobody_approves, "-nobody-approves")
            add.disabled = not needs_device or self._nobody_approves
            lost = self.query_one("#vault_lost_devices", Button)
            # Classes, not ``display``: a value set here would win over the rules of a pending identity.
            lost.set_class(state not in _NEEDS_THIS_DEVICE, "-no-lost-device")
            lost.set_class(self._own_reset_waits, "-reset-waits")
            lost.disabled = not needs_device or self._own_reset_waits  # enabled, its state rule would draw it
            start_over = self.query_one("#vault_start_over", Button)
            start_over.display = self._replaceable_vault() is not None
            start_over.disabled = not (idle and state == "ready" and start_over.display)
            # The e-mail finishes a reset: there is nothing to approve on its device.
            self.query_one("#vault_approve", Button).set_class(self._reset_device_selected(), "-nothing-to-approve")
            self.query_one("#vault_reset", Button).set_class(self._own_reset_waits, "-reset-waits")
            waiting = idle and state == "confirming"
            self.query_one("#vault_check_link", Button).disabled = not waiting
            self.query_one("#vault_confirm_identity", Button).disabled = not waiting
            self.query_one("#vault_refresh", Button).disabled = not idle
            if self._newer_on():
                self._apply_newer_state(idle, state, selected)
            self._show_newer_buttons()
        except NoMatches:
            return  # the screen is closing
        self._sync_link_watch()
        self._sync_presentation_state()
        # Keys follow the buttons: one whose button is disabled leaves the footer.
        self.refresh_bindings()

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        """Leave a record key out of the footer, and inert, until the identity is ready.

        Needing an update is the exception: those keys stay and say so.
        """
        if self._unsupported and action != "back":
            if any(binding.action.partition("(")[0] == action for binding in VaultScreen.BINDINGS):
                return False
        if action == "role_refusal":
            return self._role_rules_out(str(parameters[0])) and super().check_action(action, parameters)
        if action in self._READY_KEYS and self._identity_state not in ("ready", "update_required"):
            return False
        # Keys leave the footer with their buttons.
        button = str(parameters[0]) if action == "press_button" else f"vault_{action}"
        if self._selected_needs_update and button in _ACTIONS_NEEDING_THE_VAULT_KEY:
            return False
        if button in _NEWER_OFFERS:
            shown = self._find_button(button)
            if shown is None or not shown.display:
                return False
        if button in self._not_allowed or (
                button in ("vault_reset", "vault_lost_devices") and self._own_reset_waits) or (
                button == "vault_add_device" and self._nobody_approves):
            return False
        if action == "press_button" and button == "vault_approve" and self._reset_device_selected():
            return True  # no button to press, and the key still answers
        return super().check_action(action, parameters)

    def _forbidden_actions(self, vault: Optional[Mapping[str, Any]]) -> tuple[frozenset[str], frozenset[str]]:
        """The buttons of the actions *vault* does not allow, and those the reader's role rules out.

        A vault that takes a newer Servonaut to open refuses for that reason only, and
        an update ends it: its buttons stay, greyed.
        """
        switch = self._format_switch()
        if vault is None or needs_app_update(vault, switch):
            return frozenset(), frozenset()
        not_allowed = frozenset(
            button_id for button_id, permission in _NEEDED_PERMISSION.items()
            if not vault_allows(vault, permission)
        )
        return not_allowed, frozenset(
            button_id for button_id in not_allowed if refused_by_role(vault, _NEEDED_PERMISSION[button_id], switch)
        )

    def _apply_forbidden(
        self, not_allowed: frozenset[str], role_hidden: frozenset[str], focused: Optional[Widget],
    ) -> None:
        """Disable what the vault does not allow; take what the role rules out off the screen.

        A row or group with nothing left in it goes too.
        """
        changed = role_hidden != self._role_hidden
        self._not_allowed, self._role_hidden = not_allowed, role_hidden
        for button_id in not_allowed:
            self.query_one(f"#{button_id}", Button).disabled = True
        if focused is not None and focused.id in not_allowed:
            self.query_one("#vault_table", DataTable).focus()
        if not changed:
            return
        for button_id in _NEEDED_PERMISSION:
            self.query_one(f"#{button_id}", Button).set_class(button_id in role_hidden, "-not-allowed")
        for box in self.query("#vault_actions .vault_group_buttons, #vault_actions .vault_action_group"):
            buttons = list(box.query(Button))
            box.set_class(
                any(button.id in role_hidden for button in buttons)
                and all(button.id in role_hidden or not button.display for button in buttons),
                "-not-allowed",
            )
        for row in self.query(ActionRow):
            row.fit()

    def _role_rules_out(self, button_id: str) -> bool:
        """Whether only the reader's role stands between them and this action."""
        if button_id not in self._role_hidden or self._identity_state != "ready":
            return False
        return not self._busy_work

    def action_role_refusal(self, button_id: str) -> None:
        self.app.notify(tr("Only an owner or admin of the team can do this."), severity="warning", markup=False)

    def _sync_presentation_state(self) -> None:
        """Show the existing allowed controls without changing their guards."""
        self.set_class(self._identity_state != "ready", "-identity-pending")
        self.set_class(self._identity_state == "update_required", "-update-required", update=False)  # no rule uses it
        # Its only rule needs "-identity-pending" too. Without that, restyling the screen would only take time.
        self.set_class(bool(self._busy_work), "-vault-busy", update=self._identity_state != "ready")
        self.set_class(
            self._identity_state in {"unverified", "custody_unavailable", "update_required"},
            "-identity-error",
        )
        for button in self.query("#vault_actions Button"):
            button.set_class(not button.disabled, "-state-action")
        self._apply_roles()

    def _allows_identity_action(self, *states: str) -> bool:
        """Keep keyboard actions from bypassing the disabled-button state."""
        if self._refuse_while_busy():
            return False
        if self._identity_state in states:
            return True
        self.app.notify(
            tr("Update Servonaut to use this Vault action.")
            if self._identity_state == "update_required"
            else tr("Complete the vault identity step shown above before using this action."),
            severity="warning",
            markup=False,
        )
        return False

    @staticmethod
    async def _keys_of_another_account(service: Any) -> bool:
        try:
            return await _invoke(service, "keys_belong_to_another_account") is True
        except Exception:  # noqa: BLE001 - then the general sentence is shown
            return False

    async def _identity_readiness(self, service: Any, status: Any) -> str:
        """Classify custody from a status read before any signed vault request."""
        if not isinstance(status, Mapping):
            return "unverified"
        remote = status.get("remote")
        if not isinstance(remote, Mapping):
            return "unverified"
        remote_identity = remote.get("identity")
        if remote_identity is not None and not isinstance(remote_identity, Mapping):
            return "unverified"
        if _names_local_identity(status):
            return "ready"
        unlock = getattr(service, "unlock_existing_identity", None)
        if callable(unlock):
            try:
                if await _invoke(service, "unlock_existing_identity"):
                    return "ready"
            except Exception:
                # A persisted but locked, corrupt, or foreign identity must
                # never be mistaken for an empty first-user store.
                return "custody_unavailable"
        if not isinstance(remote_identity, Mapping):
            return "first_user"
        return "custody_missing" if status.get("custody_missing") is True else "remote_identity"

    # -- an identity waiting for its e-mailed link -------------------------------

    def _wait_for_link(self, status: Mapping[str, Any]) -> None:
        """Show the e-mail step in words and look for the opened link by itself."""
        fingerprint = status.get("fingerprint") or status.get("local_identity")
        self._link_fingerprint = fingerprint if isinstance(fingerprint, str) else ""
        self._link_checked_at = time.monotonic()
        self._set_identity_state("confirming")
        self._render_link_wait()

    def _link_check_seconds(self) -> float:
        """How often the screen asks whether the link was opened (``vault`` config)."""
        manager = getattr(self.app, "config_manager", None)
        try:
            return float(manager.get().vault.identity_confirmation_check_seconds)
        except (AttributeError, TypeError, ValueError):
            return 30.0

    def _account_email(self) -> str:
        auth = getattr(self.app, "auth_service", None)
        email = getattr(auth, "account_email", "")
        return email if isinstance(email, str) else ""

    def _render_link_wait(self) -> None:
        if self._identity_state != "confirming":
            return
        email = self._account_email()
        sent = (
            tr("We e-mailed a link to {email}. Open it to confirm this computer's vault identity.", email=email)
            if email else tr("We e-mailed you a link. Open it to confirm this computer's vault identity.")
        )
        seconds = self._link_check_seconds()
        every = trn(
            "Servonaut checks again by itself every second and when you come back to it. {checked}",
            "Servonaut checks again by itself every {seconds} seconds and when you come back to it. {checked}",
            count=1 if seconds == 1 else max(2, int(seconds)),
            seconds=f"{seconds:g}", checked=self._link_checked_text(),
        )
        fingerprint = self._link_fingerprint
        if len(fingerprint) > 20:
            fingerprint = f"{fingerprint[:8]}…{fingerprint[-8:]}"
        if fingerprint:
            learn_ids(self.app, fingerprint)
        self._status("\n".join((
            tr("Check your e-mail."),
            sent,
            every,
            tr("No e-mail? Look in spam, or send a new link. After a recent two-factor sign-in, "
            "Send a new link confirms at once instead."),
            tr("Identity fingerprint {fingerprint}", fingerprint=fingerprint)
            if fingerprint else tr("Identity fingerprint unknown"),
            tr("Vault actions open once your identity is confirmed."),
        )))

    def _link_checked_text(self) -> str:
        if self._link_checking:
            return tr("Checking…")
        if self._link_checked_at is None:
            return ""
        age = int(time.monotonic() - self._link_checked_at)
        if age < 5:
            return tr("Last checked just now.")
        if age < 60:
            return tr("Last checked {seconds} s ago.", seconds=age)
        return tr("Last checked {minutes} min ago.", minutes=age // 60)

    def _sync_link_watch(self) -> None:
        """Run the one-second tick only while the identity waits for its link."""
        waiting = self._identity_state == "confirming"
        if waiting and self._link_timer is None:
            self._link_timer = self.set_interval(1.0, self._tick_link_wait)
        elif not waiting and self._link_timer is not None:
            self._link_timer.stop()
            self._link_timer = None

    def _tick_link_wait(self) -> None:
        if self._identity_state != "confirming":
            return
        checked = self._link_checked_at
        if checked is None or time.monotonic() - checked >= self._link_check_seconds():
            self._check_link_now()
        self._render_link_wait()

    def _on_terminal_focus(self, focused: bool) -> None:
        if focused:
            self._check_link_now()

    def on_screen_resume(self) -> None:
        self._check_link_now()

    def _check_link_now(self) -> None:
        """Ask once whether the link was opened, unless other vault work runs or a dialog is open."""
        if self._identity_state != "confirming" or self._busy_work or self.app.screen is not self:
            return
        if self._link_checking:
            return
        self._link_checking = True
        self.run_worker(self._check_link(), group="vault-link", exclusive=True)

    async def _check_link(self) -> None:
        status = None
        try:
            service = self._service()
            if service is not None:
                status = await _invoke(service, "status")
        except Exception as exc:  # a failed check is retried on the next tick
            logger.debug("Vault identity confirmation check failed: %s", type(exc).__name__)
        finally:
            self._link_checking = False
            self._link_checked_at = time.monotonic()
        if self._identity_state != "confirming" or self._busy_work:
            return
        if isinstance(status, Mapping) and onboarding.identity_step(status) is not onboarding.CONFIRM_IDENTITY:
            self.app.notify(tr("Your vault identity is confirmed."), markup=False)
            self.run_worker(self._load(), group="vault", exclusive=True)
            return
        self._render_link_wait()

    def _replaced_sentence(self, status: Any) -> str:
        """What an old computer is told once the account has another identity."""
        if not onboarding.identity_replaced(status, self._own_identity_fingerprint()):
            return ""
        return tr(
            "Your account now has another vault identity than the one this computer holds. That is expected "
            "after a reset; if you did not reset your vault identity yourself, contact support.")

    def _reset_sentence(self, status: Any) -> str:
        """What a computer that still works says while somebody's reset waits for its e-mail."""
        remote = status.get("remote") if isinstance(status, Mapping) else None
        reset = pending_reset(remote)
        if reset is None:
            return ""
        return tr(
            "A reset of your vault identity was requested on {when}. The link in the e-mail finishes it. "
            "If you did not ask for this, cancel it with the link in the e-mail.",
            when=when_label(reset.get("requested_at")))

    def _say_not_on_this_computer(self, status: Any) -> None:
        """A computer without the identity: how to get it here, and what a waiting reset changes."""
        if self._own_reset_waits:  # said by the wait, once the load is done
            return
        remote = status.get("remote") if isinstance(status, Mapping) else None
        reset = pending_reset(remote)
        asked_here = getattr(self._service(), "reset_asked_here", None)
        if reset is not None and callable(asked_here) and asked_here(remote) is True:
            self._reset_waits_elsewhere = self._reset_asked_here = True
            self._next_action = None
            self._name_step_again()
            when = when_label(reset.get("requested_at"))
            self._status(self._words(
                tr("A reset of your vault identity was requested from this computer on {when}. Confirm it with "
                   "the link in the e-mail, then choose Recover here and enter the identity recovery key shown for "
                   "that request.", when=when),
                tr("A reset of your vault identity was requested from this computer on {when}. Confirm it with "
                   "the link in the e-mail, then choose Recover here and enter the recovery key shown for that "
                   "request.", when=when),
            ))
            return
        if reset is not None:
            self._reset_waits_elsewhere = True
            self._next_action = None
            self._name_step_again()
            when = when_label(reset.get("requested_at"))
            self._status(self._words(
                tr("A reset of your vault identity was requested on {when}. Confirm it with the link in the "
                   "e-mail, or cancel it there if you did not ask for it. Once it is finished, choose Recover here "
                   "and enter your new identity recovery key.", when=when),
                tr("A reset of your vault identity was requested on {when}. Confirm it with the link in the "
                   "e-mail, or cancel it there if you did not ask for it. Once it is finished, choose Recover here "
                   "and enter your new recovery key.", when=when),
            ))
            return
        approvable = not onboarding.nobody_can_approve(status)
        self._next_action = "vault_add_device" if approvable else "vault_recover"
        if not approvable:
            self._nobody_approves = True
            self._identity_summary(tr("Recovery needed"), "vault_recover")
            self._status(self._words(
                tr("Your vault identity is not on this computer. Choose Recover and enter your identity "
                   "recovery key."),
                tr("Your vault identity is not on this computer. Choose Recover and enter your recovery key."),
            ))
            return
        self._status(self._words(
            tr("Your vault identity is not on this computer. Choose Recover and enter your identity "
               "recovery key, or Add device to have a device where your vault is unlocked approve this one."),
            tr("Your vault identity is not on this computer. Choose Recover and enter your recovery key, "
               "or Add device to have a device where your vault is unlocked approve this one."),
        ))

    def _unfinished_removal_sentence(self, service: Any) -> str:
        """A removal of the personal vault that the load could not finish; Refresh asks again."""
        noted = getattr(service, "start_over_unsettled", None)
        try:
            if not callable(noted) or noted() is not True:
                return ""
        except Exception as exc:  # noqa: BLE001 - the screen works without the note
            logger.debug("Could not read the note about a vault removal: %s", type(exc).__name__)
            return ""
        return tr(
            "An earlier removal of your personal vault got no answer, so it may not be finished. "
            "Refresh (r) to ask again.")

    @staticmethod
    def _reset_device_sentence() -> str:
        return tr(
            "This device belongs to the waiting reset of your vault identity, so there is nothing to approve: "
            "the link in the e-mail finishes the reset, or cancels it.")

    def action_press_button(self, button_id: str) -> None:
        """The Approve key on the reset's own device says why there is no button."""
        if button_id == "vault_approve" and self.app.screen is self and self._reset_device_selected():
            self.action_approve()
            return
        super().action_press_button(button_id)

    def _reset_device_selected(self) -> bool:
        if self._table_mode != "devices":
            return False
        row = self._selected_row(self._devices)
        return row is not None and row.get("status") == AWAITING_RESET

    async def _drain_pending_device_events(self) -> None:
        service = self._service()
        if service is None:
            return
        try:
            events = await _invoke(service, "drain_device_pending_events")
        except Exception:
            return
        for event in events or []:
            if isinstance(event, Mapping):
                await self._on_pending_device_event(event)

    async def _on_pending_device_event(self, device: Mapping[str, Any]) -> None:
        """Present only a REST-reread pending-device summary to the approver."""
        self._status(tr("A new device is waiting for approval."))
        self._note_waiting_devices([device], keep=True)
        self._apply_action_state()
        await show_pending_device(self.app, self._service(), device)

    async def _load(self) -> None:
        service = self._service()
        if service is not None and getattr(service, "identity_reset_waiting", False) is True:
            self._start_reset_wait(service)
        self._reset_waits_elsewhere = self._reset_asked_here = self._nobody_approves = False
        async with self._busy(tr("Checking your vault…")):
            await self._load_now()
        if self._restore_view is not None:
            self.call_after_refresh(self._reopen_view)
        if self._own_reset_waits and self._identity_state not in {"loading", "unverified", "update_required"}:
            self._show_reset_wait()

    async def _load_now(self) -> None:
        self._standing_status = None  # until this read says what stands
        service = self._service()
        if service is None:
            self._identity_summary(tr("Vault unavailable"))
            self._status(tr("Vault services are unavailable in this session."))
            return
        try:
            status = await _invoke(service, "status")
            readiness = await self._identity_readiness(service, status)
            if readiness == "ready" and not _names_local_identity(status):
                # The vault was unlocked after this status was read, so it still describes a locked one.
                status = await _invoke(service, "status")
        except ClientUpdateRequiredError as exc:
            self._show_update_required(exc)
            return
        except Exception as exc:
            self._set_identity_state("unverified")
            self._status(tr("Could not check vault identity state ({reason}).", reason=self.failure_reason(exc)))
            return
        if isinstance(status, Mapping):
            self._identity_status = status
            remote = status.get("remote")
            devices = remote.get("devices") if isinstance(remote, Mapping) else None
            self._note_waiting_devices(with_reset_device(devices, remote))
        if readiness not in {"unverified", "ready"}:
            self._resume_after_update_refusal()
        if readiness == "first_user":
            self._set_identity_state(readiness)
            self._status(self._words(
                tr("No vault identity exists yet. Choose Setup to create one and write down its identity recovery key."),
                tr("No vault identity exists yet. Choose Setup to create one and record its recovery key."),
            ))
            return
        if readiness == "remote_identity":
            self._set_identity_state(readiness)
            self._say_not_on_this_computer(status)
            return
        if readiness == "custody_missing":
            self._set_identity_state(readiness)
            self._next_action = "vault_recover"
            message = self._words(
                tr("This computer used your vault before, but its vault key file is missing. Recover it with "
                   "your identity recovery key: your vaults and items are safe on the server."),
                onboarding.RECOVER_DEVICE.message,
            )
            self._status(tr("{message} (Expected at {path}.)", message=message, path=_key_file_label(service)))
            return
        if readiness == "custody_unavailable":
            self._set_identity_state(readiness)
            if await self._keys_of_another_account(service):
                self._status(tr(
                    "The vault keys on this computer belong to another Servonaut account. "
                    "Sign in as that account, or move {path} somewhere safe to use this account here. "
                    "To switch back, swap the two files.",
                    path=_key_file_label(service),
                ))
                return
            self._status("\n".join((
                tr("Existing local vault custody could not be unlocked. Setup and device enrollment are unavailable."),
                tr("If these are another Servonaut account's keys, sign in as that account to use them."),
            )))
            return
        if readiness != "ready":
            self._set_identity_state("unverified")
            self._status(tr("Vault identity state could not be verified. Review account and local vault custody before continuing."))
            return
        if onboarding.identity_step(status) is onboarding.CONFIRM_IDENTITY:
            self._resume_after_update_refusal()
            self._wait_for_link(status)
            return
        self._own_numbers = await self._read_own_numbers(service, status)
        settled = await self._settle_start_over(service)
        try:
            vaults = await _invoke(service, "list_vaults")
        except ClientUpdateRequiredError as exc:
            self._tell_settled(settled)  # the note is gone: this is the only time it is said
            self._show_update_required(exc)
            return
        except Exception as exc:
            self._tell_settled(settled)
            if isinstance(exc, APIError) and exc.code == "device_not_active":
                # The keys here stay until new ones are stored: Recover and Add device replace them.
                self._set_identity_state("device_removed")
                if onboarding.nobody_can_approve(status):
                    self._nobody_approves = True
                    self._identity_summary(tr("Recovery needed"), "vault_recover")
                    recover = tr("This computer is no longer one of your vault devices. Choose Recover and enter "
                                 "your identity recovery key.")
                    self._status(f"{self._replaced_sentence(status)} {recover}".lstrip())
                    return
                self._next_action = "vault_add_device"
                removed = self._words(
                    tr("This computer is no longer one of your vault devices. Choose Recover and enter your "
                       "identity recovery key, or Add device to have a device where your vault is unlocked "
                       "approve it again."),
                    tr("This computer is no longer one of your vault devices. Choose Recover and enter your "
                       "recovery key, or Add device to have a device where your vault is unlocked approve it "
                       "again."),
                )
                self._status(f"{self._replaced_sentence(status)} {removed}".lstrip())
                return
            self._set_identity_state("unverified")
            self._status(tr("Could not load vault metadata ({reason}).", reason=self.failure_reason(exc)))
            return
        self._resume_after_update_refusal()
        self._set_identity_state("ready")
        retire = getattr(service, "retire_unused_device", None)
        if callable(retire):
            await _invoke(service, "retire_unused_device")
        self._vaults = await self._with_holder_names(service, [dict(row) for row in vaults or []])
        learn_vaults(self.app, self._vaults)
        self._forget_changed_waits()
        for view in _SCOPED_VIEWS:
            self._view_counts.pop(view, None)
        fingerprint = getattr(status, "fingerprint", None)
        if fingerprint is None and isinstance(status, Mapping):
            fingerprint = status.get("fingerprint") or status.get("local_identity")
        if fingerprint:
            learn_ids(self.app, str(fingerprint))
        line = (
            tr("Identity fingerprint: {fingerprint}", fingerprint=fingerprint)
            if fingerprint else tr("Identity fingerprint: not enrolled")
        )
        if isinstance(status, Mapping):
            listed = self._vaults  # a reload may replace it while this one waits
            step = onboarding.next_step(
                status, listed, can_create_personal=await self._can_create_personal(service),
                switch=self._format_switch(),
            )
            if step is onboarding.RESET_IDENTITY:
                loss = await self._reset_impact(service)
                step = onboarding.before_reset(step, loss)
                if step is not onboarding.RESET_IDENTITY:
                    line += f" · {let_in_message(loss, self.scrub_text)}"
                else:
                    line += f" · {self._step_message(step, status)}"
            elif step.code != "ready":
                line += f" · {self._step_message(step, status)}"
            for vault in self._vaults:
                due = self._key_change_line(vault)
                if due:
                    line += f" · {due}"
            label = {"reset_identity": tr("Recovery needed")}.get(step.code, tr("Identity available"))
            self._identity_summary(label, step.action)
        if settled:
            if (not any(vault.get("kind") == "personal" for vault in self._vaults)
                    and await self._can_create_personal(service)):
                settled.insert(1, tr("You have no personal vault now. To make a new, empty one, choose "
                                     "Create vault (c)."))
            line = f"{self._tell_settled(settled)} · {line}"
        noted = None
        reset = self._reset_sentence(status)
        if self._newer_on():
            line = await self._newer_notice(service, status, line)
            noted = self._newer_note.vault_id if self._newer_note is not None else None
        for notice in (reset, self._unfinished_removal_sentence(service)):
            if notice:
                line = f"{notice} · {line}"
        self._go_to_lead(noted)
        self._vaults_stale = False
        self._standing_status = line
        self._status(line)
        self._table_mode = "vaults"
        self._render_vaults()
        # What is offered depends on the vault under the cursor.
        self._apply_action_state()
        self._apply_roles()

    @staticmethod
    async def _with_holder_names(service: Any, vaults: list[dict[str, Any]]) -> list[dict[str, Any]]:
        try:
            return await _invoke(service, "add_holder_names", vaults=vaults)
        except Exception:
            return vaults  # names are a courtesy: the sentence then says "a member"

    def _step_message(self, step: onboarding.NextStep, status: Mapping[str, Any]) -> str:
        """The step's own message; a vault that cannot be opened is explained in the screen's language."""
        blocked = onboarding.blocking_vaults(self._vaults, status, self._format_switch())
        if not blocked or blocked[0][0] != step.code:
            return self.app_sentence(step.message)
        newer = self._newer_on()
        return " ".join(blocked_sentence(code, vault, self.scrub_text, newer=newer) for code, vault in blocked)

    def _show_update_required(self, error: ClientUpdateRequiredError) -> None:
        self._set_identity_state("update_required")
        self._status(format_update_required_message(error, runtime=getattr(self.app, "runtime_layout", None)))

    def _resume_after_update_refusal(self) -> None:
        resume = getattr(self.app, "resume_vault_after_update_refusal", None)
        if callable(resume):
            resume()

    @staticmethod
    async def _can_create_personal(service: Any) -> bool:
        try:
            return bool(await _invoke(service, "can_create_personal_vault"))
        except Exception:
            return False

    def _refuse_without_access(self, vault: Mapping[str, Any]) -> bool:
        """Explain a vault this user holds no key for, instead of a server refusal."""
        explanation = self._blocked_explanation(vault)
        if explanation is not None:
            self._status(explanation)
            if needs_app_update(vault, self._format_switch()):  # the facts may be scrolled away: answer the press
                self.app.notify(explanation, severity="warning", markup=False)
            return True
        if not onboarding.is_awaiting_access(vault, self._format_switch()):
            return False
        self._status(self.app_sentence(onboarding.AWAITING_ACCESS.message))
        return True

    def _vault_label(self, vault: Mapping[str, Any]) -> str:
        """A vault's name as the dialogs show it (inert, hidden in demo mode)."""
        return self.scrub_for_display(terminal_safe(vault.get("name") or tr("Unnamed vault")))

    def _selected_vault(self) -> Optional[dict[str, Any]]:
        """The vault the user is looking at.

        The cursor picks a vault only while the vault list is shown. In any
        other view the table holds items, devices or members, so its cursor
        says nothing about vaults: the vault whose records are open is used.
        """
        if self._table_mode == "vaults":
            row = self.query_one("#vault_table", DataTable).cursor_row
            return self._vaults[row] if 0 <= row < len(self._vaults) else None
        if not self._selected_vault_id:
            return None
        return next((v for v in self._vaults if v.get("vault_id") == self._selected_vault_id), None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        actions = {
            "vault_refresh": self.action_refresh,
            "vault_vaults": self.action_vaults,
            "vault_setup": self.action_setup,
            "vault_check_link": self.action_refresh,
            "vault_confirm_identity": self.action_confirm_identity,
            "vault_create": self.action_create,
            "vault_items": self.action_items,
            "vault_reveal": self.action_reveal,
            "vault_exposures": self.action_exposures,
            "vault_resolve_exposure": self.action_resolve_exposure,
            "vault_rotate_exposure": self.action_rotate_exposure,
            "vault_devices": self.action_devices,
            "vault_add_device": self.action_add_device,
            "vault_cancel_wait": self.action_stop_waiting,
            "vault_approve": self.action_approve,
            "vault_recover": self.action_recover,
            "vault_recovery_rotate": self.action_recovery_rotate,
            "vault_reset": self.action_reset,
            "vault_start_over": self.action_start_over,
            "vault_lost_devices": self.action_lost_devices,
            "vault_import": self.action_import,
            "vault_auto_bind": self.action_auto_bind,
            "vault_bind_key": self.action_bind_key,
            "vault_roster": self.action_roster,
            "vault_grants": self.action_grants,
            "vault_rename_key": self.action_rename_key,
            "vault_delete_key": self.action_delete_key,
            "vault_delete_keys": self.action_delete_keys,
            "vault_rotate": self.action_rotate,
            "vault_recovery_keys": self.action_recovery_keys,
            "vault_new_recovery_key": self.action_new_recovery_key,
            "vault_remove_recovery_key": self.action_remove_recovery_key,
            "vault_upgrade": self.action_upgrade,
            "vault_recover_vault": self.action_recover_vault,
        }
        handler = actions.get(event.button.id or "")
        if handler:
            handler()

    def action_refresh(self) -> None:
        if self._refuse_while_busy():
            return
        self.run_worker(self._load(), group="vault", exclusive=True)

    def action_stop_waiting(self) -> None:
        if self._stop_waiting is not None:
            self._stop_waiting()

    def action_setup(self) -> None:
        if not self._allows_identity_action("first_user"):
            return
        # A second press would cancel the running setup while its recovery-key
        # dialog is open (vault workers are exclusive), stranding that dialog.
        if self._setup_running:
            return
        self._setup_running = True
        cancelled = False
        async def confirm(recovery_key: str) -> bool:
            nonlocal cancelled
            modal = VaultRecoveryConfirmModal(
                recovery_key, cancel_hint=RECOVERY_CANCEL_HINT_SETUP, **self._recovery_heading(),
            )
            confirmed = bool(await self.app.push_screen_wait(modal))
            cancelled = modal.was_cancelled
            return confirmed
        self.run_worker(
            self._setup(confirm, was_cancelled=lambda: cancelled),
            group="vault", exclusive=True,
        )

    async def _setup(
        self, confirmation: Any, *, was_cancelled: Callable[[], bool] | None = None,
    ) -> None:
        try:
            await self._run_setup(confirmation, was_cancelled=was_cancelled)
        finally:
            self._setup_running = False

    async def _run_setup(
        self, confirmation: Any, *, was_cancelled: Callable[[], bool] | None = None,
    ) -> None:
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr('Creating your vault identity…'), holds_screen=True):
                await _invoke(service, "setup", device_name=None, platform=None, recovery_confirmation=confirmation)
        except Exception as exc:
            if (
                isinstance(exc, VaultRecoveryNotConfirmed)
                and was_cancelled is not None
                and was_cancelled()
            ):
                return
            _log_identity_failure("setup", exc)
            self.app.notify(tr("Vault setup failed ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        self._set_identity_state("ready")
        self.app.notify(tr("Vault identity created."), markup=False)
        # Reload so the status line shows the next step (confirm, create a vault…).
        await self._load()

    def action_confirm_identity(self) -> None:
        if not self._allows_identity_action("confirming"):
            return
        self.run_worker(self._confirm_identity(), group="vault", exclusive=True)

    async def _confirm_identity(self) -> None:
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr('Confirming your vault identity…')):
                result = await _invoke(service, "confirm_identity")
        except Exception as exc:
            self.app.notify(tr("Could not confirm the vault identity ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        confirmation = result.get("confirmation") if isinstance(result, Mapping) else None
        state = confirmation.get("state") if isinstance(confirmation, Mapping) else None
        if state == "email_sent":
            self.app.notify(
                tr("We e-mailed you a new link. Open it: Servonaut notices by itself."), markup=False,
            )
            self._link_checked_at = time.monotonic()
            self._render_link_wait()
            return
        self.app.notify(tr("Your vault identity is confirmed."), markup=False)
        await self._load()

    def action_create(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        self.run_worker(self._create_vault(), group="vault", exclusive=True)

    async def _create_vault(self) -> None:
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr('Checking which vaults you can create…')):
                options = await _invoke(service, "creatable_vaults", vaults=self._vaults)
        except Exception as exc:
            self.app.notify(tr("Could not check which vaults you can create ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        if not options:
            personal = next((row for row in self._vaults if row.get("kind") == "personal"), None)
            explanation = None if personal is None else self._blocked_explanation(personal)
            if explanation is not None:
                self._status(tr(
                    "{reason} A new personal vault cannot be created while this one exists.", reason=explanation,
                ))
                return
            self._status(
                tr("There is no vault to create: you already have a personal vault or your plan does not include one, "
                "and each team you own or administer already has a vault.")
            )
            return
        choice = await self.app.push_screen_wait(VaultCreateModal(options))
        if not isinstance(choice, Mapping):
            return
        try:
            async with self._busy(tr('Creating the vault…'), holds_screen=True):
                await _invoke(service, "create_vault", team=choice.get("team"), name=None, grant_policy="auto")
        except Exception as exc:
            self.app.notify(tr("Could not create the vault ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        self.app.notify(tr("Vault created."), markup=False)
        await self._load()

    def action_back(self) -> None:
        if self._deletion_review_active:
            self.app.notify(tr("Finish or cancel the key deletion review before leaving."), severity="warning", markup=False)
            return
        holding = next((work for work in self._busy_work if work.holds_screen), None)
        if holding is not None:
            self.app.notify(
                tr(
                    "Wait for this to finish: {task} Leaving now would stop it halfway.",
                    task=self.scrub_for_display(holding.message),
                ),
                severity="warning",
                markup=False,
            )
            return
        self.app.pop_screen()

    def navigation_hold_reason(self) -> str | None:
        if self._deletion_review_active:
            return tr("Finish or cancel the key deletion review before leaving.")
        if any(work.holds_screen for work in self._busy_work):
            return tr("Wait for the vault changes to finish before leaving.")
        return None

    def action_items(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        if self._refuse_without_access(selected):
            return
        self._selected_vault_id = str(selected.get("vault_id") or "")
        self.run_worker(self._load_items(self._selected_vault_id), group="vault", exclusive=True)

    def _load_is_current(self, vault_id: str) -> bool:
        """Whether a finished load still belongs to what the user has selected.

        The vault list stays interactive while a view loads. If the user moved
        to another vault meanwhile, the records that arrived belong to a vault
        that is no longer the target, so they are dropped rather than shown
        next to another vault's selection.
        """
        if self._table_mode == "vaults" and self._selected_vault_id != vault_id:
            self._status(tr("The selection changed while loading. Choose the view again for the vault you want."))
            return False
        return True

    async def _load_items(self, vault_id: Optional[str] = None) -> None:
        """Load a vault's items (the selected vault when none is given)."""
        vault_id = vault_id or self._selected_vault_id
        if not vault_id:
            return
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr("Loading the vault's items…")):
                response = await _invoke(service, "list_items", vault_id=vault_id)
                raw_rows = response.get("data", []) if isinstance(response, Mapping) else response
                has_break_glass = any(
                    isinstance(row, Mapping) and row.get("type") == "break_glass"
                    for row in (raw_rows or [])
                )
                names, name_failure = await self._read_key_names(
                    service, vault_id, include_break_glass=has_break_glass,
                )
        except Exception as exc:
            self._report_vault_failure(lambda reason: tr("Could not load item metadata ({reason}).", reason=reason), exc)
            return
        if not self._load_is_current(vault_id):
            return
        self._items = [dict(row) for row in raw_rows or []]
        self._read_went_through(vault_id)
        self._key_names = names
        self._selected_vault_id = vault_id
        self._table_mode = "items"
        self._render_items()
        reported = self._reported_items_line(service, vault_id)
        if reported is not None:
            self._status(reported)
        elif name_failure is not None:
            if self._role_withholds(vault_id, "write_items"):
                self._status(tr(
                    "Item metadata loaded, but SSH key names could not be read ({reason}).", reason=name_failure))
                return
            self._status(tr(
                "Item metadata loaded, but SSH key names could not be read ({reason}). Rename and delete remain available.",
                reason=name_failure,
            ))
        elif self._role_withholds(vault_id, "write_items"):
            self._status(tr("Items loaded. Press v to reveal."))
        else:
            self._status(tr("Items loaded. Use Rename key, Delete key or Delete multiple on SSH keys; press v to reveal."))

    def _role_withholds(self, vault_id: str, permission: str) -> bool:
        """Whether the reader's role rules *permission* out here: a sentence then doesn't offer it."""
        vault = next((row for row in self._vaults if row.get("vault_id") == vault_id), None)
        return vault is not None and refused_by_role(vault, permission, self._format_switch())

    def _reported_items_line(self, service: Any, vault_id: str) -> Optional[str]:
        """While the key change is due: which of these items the reported member saved."""
        ask = getattr(service, "reported_items", None)
        labels = ask(vault_id=vault_id, rows=self._items, names=self._key_names) if callable(ask) else []
        if not isinstance(labels, list) or not labels:
            return None
        shown = ", ".join(self.scrub_text(label) for label in labels[:5])
        if len(labels) > 5:
            more = len(labels) - 5
            shown = trn("{names} and {count} more", "{names} and {count} more", count=more, names=shown)
        return tr("Last saved under the reported vault identity: {names}. This computer cannot tell whether that "
                  "member saved them; check them before you use them. Change the vault key now.", names=shown)

    async def _read_key_names(
        self,
        service: Any,
        vault_id: str,
        *,
        include_break_glass: bool = False,
    ) -> tuple[dict[str, Optional[str]], Optional[str]]:
        try:
            kwargs: dict[str, Any] = {"vault_id": vault_id, "name_limit": None}
            if include_break_glass:
                kwargs["include_break_glass"] = True
            choices = await _invoke(service, "ssh_key_choices", **kwargs)
        except VaultIdentityApprovalNeeded:
            # A vault closed until an identity is approved is not a name
            # problem: the caller says what to do instead of listing items.
            raise
        except Exception as exc:
            return {}, self.failure_reason(exc)
        names: dict[str, Optional[str]] = {}
        for row in choices or []:
            if isinstance(row, Mapping) and isinstance(row.get("item_id"), str):
                name = row.get("name")
                names[row["item_id"]] = name if isinstance(name, str) and name.strip() else None
        return names, None

    def _selected_item(self) -> Optional[dict[str, Any]]:
        """The highlighted item, only while the items table is the one shown."""
        if self._table_mode != "items":
            return None
        row = self.query_one("#vault_table", DataTable).cursor_row
        return self._items[row] if 0 <= row < len(self._items) else None

    def action_reveal(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        item = self._selected_item()
        if item is None or not self._selected_vault_id:
            self.app.notify(tr("Load a vault's items and select one first."), severity="warning", markup=False)
            return
        item_id = str(item.get("item_id") or "")
        if not item_id:
            return
        if item.get("type") in APP_KEY_LABELS:
            self.app.notify(APP_KEY_NOT_SHOWN.capitalize() + ".", severity="warning", markup=False)
            return

        async def reveal_after_confirmation(confirmed: bool) -> None:
            if not confirmed:
                return
            service = self._service()
            if service is None:
                return
            try:
                async with self._busy(tr('Decrypting the item…')):
                    revealed = await _invoke(service, "show_item", vault_id=self._selected_vault_id, item_id=item_id, reveal=True)
            except Exception as exc:
                self._report_vault_failure(lambda reason: tr("Could not reveal item ({reason}).", reason=reason), exc)
                return
            if not isinstance(revealed, Mapping):
                self.app.notify(tr("The selected item cannot be revealed."), severity="warning", markup=False)
                return
            self.app.push_screen(VaultRevealModal(revealed))

        def callback(confirmed: bool) -> None:
            self.run_worker(reveal_after_confirmation(confirmed), group="vault", exclusive=True)

        self.app.push_screen(
            ConfirmActionScreen(
                tr("Reveal vault item"),
                tr("The value will be shown in this terminal session."),
                [tr("The item read is recorded in the vault audit trail.")],
                "REVEAL",
                tr("Reveal"),
                severity="warning",
                consequences_label=tr("Good to know:"),
            ),
            callback,
        )

    def _selected_ssh_key(self, *, allow_break_glass: bool = False) -> Optional[dict[str, Any]]:
        if not self._allows_identity_action("ready"):
            return None
        if self._table_mode != "items":
            self.app.notify(tr("Load a vault's items first."), severity="warning", markup=False)
            return None
        item = self._selected_item()
        if item is None or not self._selected_vault_id:
            self.app.notify(tr("Load a vault's items and select an SSH key first."), severity="warning", markup=False)
            return None
        allowed = {"ssh_key", "break_glass"} if allow_break_glass else {"ssh_key"}
        if item.get("type") not in allowed or not item.get("item_id"):
            self.app.notify(tr("Select an SSH key item first."), severity="warning", markup=False)
            return None
        return item

    def action_rename_key(self) -> None:
        item = self._selected_ssh_key()
        if item is None:
            return
        item_id = str(item["item_id"])
        self.run_worker(self._rename_vault_key(item_id, self._key_names.get(item_id)), group="vault", exclusive=True)

    async def _rename_vault_key(self, item_id: str, current_name: Optional[str]) -> None:
        new_name = await self.app.push_screen_wait(VaultRenameKeyModal(current_name))
        if not isinstance(new_name, str):
            return
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr("Renaming the vault key…")):
                result = await _invoke(service, "rename_ssh_key", vault_id=self._selected_vault_id, item_id=item_id, name=new_name)
        except Exception as exc:
            self.app.notify(tr("Could not rename the vault key ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        name = result["name"] if isinstance(result, Mapping) else new_name
        self.app.notify(tr("Renamed to {name}.", name=self.scrub_for_display(terminal_safe(name))), markup=False)
        await self._load_items()

    def action_delete_key(self) -> None:
        item = self._selected_ssh_key(allow_break_glass=True)
        if item is None:
            return
        if item.get("type") == "break_glass":
            selected_vault = self._selected_vault()
            if (
                not isinstance(selected_vault, Mapping)
                or selected_vault.get("kind") != "team"
                or selected_vault.get("my_role") not in {"owner", "admin"}
            ):
                self.app.notify(
                    tr("Only a team owner or admin can delete a break-glass key."),
                    severity="warning",
                    markup=False,
                )
                return
        self.run_worker(self._delete_vault_key(item, str(item["item_id"])), group="vault", exclusive=True)

    def _notify_key_in_use(self, refusal: VaultKeyInUse) -> None:
        reason = self.failure_reason(refusal)
        lines = [f"{reason[0].upper()}{reason[1:]}."]
        lines.extend(self._key_usage_lines(refusal))
        self.app.notify("\n".join(lines), severity="warning", markup=False)

    def _key_usage_lines(self, refusal: VaultKeyInUse) -> list[str]:
        """Who uses the key: the servers by name, other members' only as counts."""
        lines = []
        for message, names in (
            (lambda names: tr("Team servers: {names}", names=names), refusal.team_servers),
            (lambda names: tr("Your servers: {names}", names=names), refusal.own_servers),
            (lambda names: tr("Could not check: {names}", names=names), refusal.unchecked),
        ):
            if names:
                shown = (self._display_record_name(name) for name in names)
                lines.append(message(trc("between items of a list", ", ").join(shown)))
        if refusal.other_servers > 0:
            lines.append(self._other_members_text(refusal))
        return lines

    @staticmethod
    def _other_members_text(refusal: VaultKeyInUse) -> str:
        """Other members' usage as counts only; their server names are never shown."""
        return tr(
            "Other members: {servers} server(s) of {members} member(s)",
            servers=refusal.other_servers, members=refusal.other_members,
        )

    def _unbind_key_confirmation(self, item: Mapping[str, Any], usage: Mapping[str, Any] | VaultKeyInUse) -> ConfirmActionScreen:
        refusal = usage if isinstance(usage, VaultKeyInUse) else VaultKeyInUse.from_usage(usage)
        details = {} if isinstance(usage, VaultKeyInUse) else usage
        name = details.get("name") or self._key_names.get(str(item["item_id"])) or tr("(name unknown)")
        fingerprint = details.get("fingerprint") or item.get("public_fingerprint") or ""
        name = markup_literal(self._display_record_name(name, "key"))
        fingerprint = markup_literal(self.scrub_for_display(terminal_safe(fingerprint)))

        def names(values: Sequence[str]) -> str:
            shown = (self._display_record_name(value) for value in values)
            return markup_literal(trc("between items of a list", ", ").join(shown))

        consequences = [tr("remove the key {name} ({fingerprint}) from this vault", name=name, fingerprint=fingerprint)]
        if refusal.team_servers:
            consequences.append(tr("remove its saved assignment from team servers: {names}", names=names(refusal.team_servers)))
        if refusal.own_servers:
            consequences.append(tr("remove its saved assignment from your servers: {names}", names=names(refusal.own_servers)))
        if refusal.other_servers > 0:
            consequences.append(
                tr(
                    "remove its saved assignment from {servers} server(s) of {members} other member(s)",
                    servers=refusal.other_servers, members=refusal.other_members,
                )
            )
        consequences.extend([
            tr("leave those servers without a vault key until another one is assigned"),
            tr("not remove it from servers: those that accept it keep accepting it until it is removed from their authorized_keys"),
        ])
        confirmation = ConfirmActionScreen(
            tr("Unbind and delete vault key"), tr("Unbind the vault key {name} everywhere and delete it?", name=name),
            consequences,
            "UNBIND AND DELETE",  # not-ui: typed confirmation phrase
            tr("Unbind and delete"), severity="danger",
        )
        confirmation.add_class("vault_key_delete")
        confirmation.add_class("vault_key_unbind")
        return confirmation

    def _item_for_key(self, item_id: str) -> Mapping[str, Any]:
        for item in self._items:
            if str(item.get("item_id")) == item_id:
                return item
        return {"item_id": item_id}

    def _delete_key_confirmation(self, item: Mapping[str, Any], usage: Mapping[str, Any]) -> ConfirmActionScreen:
        name = usage.get("name") or self._key_names.get(str(item["item_id"])) or tr("(name unknown)")
        fingerprint = usage.get("fingerprint") or item.get("public_fingerprint") or ""
        name = markup_literal(self._display_record_name(name, "key"))
        fingerprint = markup_literal(self.scrub_for_display(terminal_safe(fingerprint)))
        is_break_glass = item.get("type") == "break_glass"
        if is_break_glass:
            consequences = [
                tr(
                    "remove the break-glass key {name} ({fingerprint}) from this vault "
                    "so it can no longer be chosen during CA enrollment",
                    name=name, fingerprint=fingerprint,
                ),
                tr("keep any emergency key already written to enrolled hosts in root's authorized_keys until CA enrollment is re-run or it is removed manually"),
            ]
        else:
            consequences = [
                tr("remove the key {name} ({fingerprint}) from this vault", name=name, fingerprint=fingerprint),
                tr("not remove it from servers: those that accept it keep accepting it until it is removed from their authorized_keys"),
            ]
        unchecked = usage.get("unchecked") or []
        if unchecked:
            shown = (self._display_record_name(name) for name in unchecked)
            listed = markup_literal(trc("between items of a list", ", ").join(shown))
            consequences.append(tr(
                "delete despite unavailable saved assignments for: {names}; "
                "this may leave servers pointing to a missing vault key",
                names=listed,
            ))
        confirmation = ConfirmActionScreen(
            tr("Delete break-glass key") if is_break_glass else tr("Delete vault key"),
            tr("Delete the break-glass key {name}?", name=name) if is_break_glass
            else tr("Delete the vault key {name}?", name=name),
            consequences,
            "DELETE UNCHECKED" if unchecked else "DELETE",  # not-ui: typed confirmation phrase
            tr("Delete"),
            severity="danger",
        )
        confirmation.add_class("vault_key_delete")
        return confirmation

    async def _delete_vault_key(self, item: dict[str, Any], item_id: str) -> None:
        self._deletion_review_active = True
        try:
            await self._review_single_key_deletion(item, item_id)
        finally:
            self._deletion_review_active = False

    async def _review_single_key_deletion(self, item: dict[str, Any], item_id: str) -> None:
        service = self._service()
        if service is None:
            return
        servers = await self._deletion_servers(service, self._selected_vault_id)
        if servers is None:
            return
        is_break_glass = item.get("type") == "break_glass"
        usage_kwargs: dict[str, Any] = {
            "vault_id": self._selected_vault_id,
            "item_id": item_id,
            "servers": servers,
        }
        if is_break_glass:
            usage_kwargs["allow_break_glass"] = True
        try:
            async with self._busy(tr("Checking where this key is used…")):
                usage = await _invoke(service, "ssh_key_usage", **usage_kwargs)
        except Exception as exc:
            logger.warning("Vault key deletion failed: %s", self._key_deletion_log(exc))
            self.app.notify(tr("Could not check key usage ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        refusal = VaultKeyInUse.from_usage(usage)
        if refusal.in_use and not refusal.can_unbind:
            logger.warning("Vault key deletion failed: %s", self._key_deletion_log(refusal))
            self._notify_key_in_use(refusal)
            return
        if refusal.in_use:
            if await self.app.push_screen_wait(self._unbind_key_confirmation(item, usage)):
                await self._remove_vault_key(
                    service, item_id, servers, unbind=True, confirmed_usage=usage, allow_break_glass=is_break_glass,
                )
            return
        confirmation = self._delete_key_confirmation(item, usage)
        if await self.app.push_screen_wait(confirmation):
            await self._remove_vault_key(
                service, item_id, servers, unchecked_targets=usage.get("unchecked_targets") or (),
                allow_break_glass=is_break_glass,
            )

    async def _deletion_servers(
        self, service: Any, vault_id: str | None, *, notify: bool = True,
    ) -> list[dict[str, Any]] | None:
        servers = real_fleet_rows(self.app)
        if servers is not None:
            return servers
        try:
            needed = await _invoke(service, "key_checks_read_own_servers", vault_id=vault_id)
        except Exception:
            needed = True
        if needed:
            if notify:
                self.app.notify(UNRESOLVED_MESSAGE, severity="error", markup=False)
            return None
        return []

    async def _remove_vault_key(
        self, service: Any, item_id: str, servers: list[dict[str, Any]], *,
        unchecked_targets: Sequence[Sequence[str]] = (), unbind: bool = False,
        confirmed_usage: Mapping[str, Any] | None = None,
        allow_break_glass: bool = False,
    ) -> None:
        servers = await self._deletion_servers(service, self._selected_vault_id)
        if servers is None:
            return
        offer: VaultKeyInUse | None = None
        try:
            async with self._busy(tr("Deleting the vault key…"), holds_screen=True):
                options: dict[str, Any] = (
                    {"allow_unchecked": True, "unchecked_targets": list(unchecked_targets)} if unchecked_targets else {}
                )
                if unbind:
                    options["unbind"] = True
                    options["confirmed_usage"] = confirmed_usage
                if allow_break_glass:
                    options["allow_break_glass"] = True
                await _invoke(service, "delete_ssh_key", vault_id=self._selected_vault_id, item_id=item_id, servers=servers, **options)
        except VaultKeyInUse as exc:
            logger.warning("Vault key deletion failed: %s", self._key_deletion_log(exc))
            if not (exc.in_use and exc.can_unbind and not unbind):
                self._notify_key_in_use(exc)
                return
            offer = exc
        except Exception as exc:
            logger.warning("Vault key deletion failed: %s", self._key_deletion_log(exc))
            self.app.notify(tr("Could not delete the vault key ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        if offer is not None:
            if await self.app.push_screen_wait(self._unbind_key_confirmation(self._item_for_key(item_id), offer)):
                await self._remove_vault_key(
                    service, item_id, servers, unbind=True, confirmed_usage=offer.usage(),
                    allow_break_glass=allow_break_glass,
                )
            return
        self.app.notify(tr("Vault key deleted."), markup=False)
        await self._load_items()

    def action_delete_keys(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        if self._table_mode != "items" or not self._selected_vault_id:
            self.app.notify(tr("Load a vault's items first."), severity="warning", markup=False)
            return
        keys = [dict(item) for item in self._items if item.get("type") == "ssh_key"
                and item.get("item_id") and not item.get("deleted") and not item.get("deleted_at")]
        if not keys:
            self.app.notify(tr("No SSH keys to delete in this vault."), markup=False)
            return
        vault_id = self._selected_vault_id
        self.run_worker(self._open_delete_keys(vault_id, keys), group="vault", exclusive=True)

    async def _open_delete_keys(self, vault_id: str, keys: list[dict[str, Any]]) -> None:
        overview, problem = await self._key_usage_overview(vault_id, keys)
        if self.app.screen is not self or self._selected_vault_id != vault_id:
            return
        modal = self._delete_keys_modal(keys, overview=overview, overview_problem=problem)

        def chosen(item_ids: list[str] | None) -> None:
            if item_ids:
                self.run_worker(
                    self._review_vault_deletion(vault_id, item_ids),
                    group="vault", exclusive=True,
                )

        self.app.push_screen(modal, callback=chosen)

    async def _key_usage_overview(
        self, vault_id: str, keys: list[dict[str, Any]],
    ) -> tuple[dict[str, Mapping[str, Any]] | None, str]:
        """Read where the listed keys are used; the picker opens even when this fails."""
        service = self._service()
        if service is None:
            return None, tr("the vault service is not available")
        servers = await self._deletion_servers(service, vault_id, notify=False)
        if servers is None:
            return None, tr("your servers are still loading")
        try:
            async with self._busy(tr("Checking where keys are used…")):
                overview = await _invoke(
                    service, "ssh_keys_usage_overview", vault_id=vault_id, items=keys, servers=servers,
                )
            if not isinstance(overview, Mapping):
                raise TypeError("usage overview is not a mapping")  # not-ui: developer error
        except Exception as exc:
            logger.warning("Vault key usage overview failed: %s", loggable_failure(exc))
            return None, self.failure_reason(exc)
        return dict(overview), ""

    def _delete_keys_modal(
        self, keys: list[dict[str, Any]], usages: Mapping[str, Mapping[str, Any]] | None = None,
        failures: Sequence[str] = (), *,
        overview: Mapping[str, Mapping[str, Any]] | None = None, overview_problem: str = "",
    ) -> BulkActionModal:
        reviewing = usages is not None
        marked = None if reviewing else overview

        def label_for(item: Mapping[str, Any]) -> str:
            return self._bulk_key_label(item, copy_state(marked.get(str(item["item_id"]))) if marked is not None else None)

        choices = [(str(item["item_id"]), label_for(item)) for item in keys]
        by_id = {str(item["item_id"]): item for item in keys}
        unchecked = [key for key, usage in (usages or {}).items() if usage.get("unchecked")]
        orders = [SortOrder("fingerprint", tr("Fingerprint"))]
        if any(created_time(item) is not None for item in keys):
            orders.append(SortOrder("created", tr("Oldest first")))
        if marked is not None:
            orders.append(SortOrder("in_use", tr("In use first")))
        rank = {"in_use": 0, "unknown": 1}
        return BulkActionModal(
            tr("Delete vault keys") if reviewing else tr("Select vault keys"),
            tr("Choose SSH keys to review. Saved assignments are checked before the deletion confirmation."),
            choices, action_label=tr("Delete") if reviewing else tr("Review deletion"),
            confirm_text="DELETE" if reviewing else None,
            acknowledgement=(
                tr("Delete even if assignments cannot be checked"),
                "DELETE UNCHECKED",  # not-ui: typed confirmation phrase
            ) if unchecked else None,
            acknowledgement_hint=tr("This may leave servers pointing to a missing vault key. Their authorized_keys files are unchanged."),
            label_builder=lambda key: label_for(by_id[key]),
            description_builder=(lambda: self._bulk_deletion_description(keys, usages, failures)) if reviewing else None,
            selected=list(by_id) if reviewing else (),
            acknowledgement_keys=unchecked,
            sort_orders=orders,
            sort_keys_builder=lambda key: {
                "name": self._key_display_name(key).casefold(),
                "fingerprint": self._bulk_fingerprint(by_id[key]).casefold() if by_id[key].get("public_fingerprint") else None,
                "created": created_time(by_id[key]),
                "in_use": rank.get(copy_state(marked.get(key)), 2) if marked is not None else None,
            },
            preset=None if reviewing else BulkPreset(
                tr("Select duplicate copies"),
                lambda: self._duplicate_copies_choice(keys, overview, overview_problem),
            ),
        )

    def _bulk_fingerprint(self, item: Mapping[str, Any]) -> str:
        return self.scrub_for_display(terminal_safe(item.get("public_fingerprint") or item["item_id"]))

    def _bulk_key_label(self, item: Mapping[str, Any], state: str | None = None) -> str:
        label = f"{self._key_display_name(str(item['item_id']))}  {self._bulk_fingerprint(item)}"
        if state == "in_use":
            note = trc("state of a vault key", "in use")
        elif state == "unknown":
            note = tr("usage not checked")
        else:
            return label
        return f"{label}  {note}"

    def _duplicate_copies_choice(
        self, keys: list[dict[str, Any]], overview: Mapping[str, Mapping[str, Any]] | None, problem: str,
    ) -> tuple[list[str], str]:
        if overview is None:
            if problem:
                return [], tr(
                    "Could not check where keys are used ({reason}), so no copies were selected. "
                    "Select copies yourself: each one is checked again before it is deleted.",
                    reason=problem,
                )
            return [], tr(
                "Could not check where keys are used, so no copies were selected. "
                "Select copies yourself: each one is checked again before it is deleted."
            )
        result = duplicate_copies(keys, overview)
        if not result.fingerprints:
            return [], tr("No key is stored more than once in this vault.")
        count, groups = len(result.selected), result.selected_keys
        if not count:
            lines = [tr("No extra copy can be selected.")]
        elif groups == 1:
            lines = [trn(
                "Selected {count} extra copy of {groups} key. For each key the copy in use stays, else the oldest.",
                "Selected {count} extra copies of {groups} key. For each key the copy in use stays, else the oldest.",
                count=count, groups=groups,
            )]
        else:
            lines = [trn(
                "Selected {count} extra copy of {groups} keys. For each key the copy in use stays, else the oldest.",
                "Selected {count} extra copies of {groups} keys. For each key the copy in use stays, else the oldest.",
                count=count, groups=groups,
            )]
        shown_groups = result.several_in_use[:_MAX_SEVERAL_IN_USE_LINES]
        for group in shown_groups:
            names = trc("between items of a list", ", ").join(self._key_display_name(item_id) for item_id in group)
            lines.append(trn(
                "{names}: {count} copy of the same key is in use, so it stays. "
                "Give their servers one copy before deleting the others.",
                "{names}: {count} copies of the same key are in use, so all of them stay. "
                "Give their servers one copy before deleting the others.",
                count=len(group), names=names,
            ))
        hidden_groups = len(result.several_in_use) - len(shown_groups)
        if hidden_groups > 0:
            lines.append(trn(
                "and {count} more key with several copies in use.",
                "and {count} more keys with several copies in use.",
                count=hidden_groups,
            ))
        if result.unchecked:
            lines.append(trn(
                "{count} copy could not be checked and stay unselected.",
                "{count} copies could not be checked and stay unselected.",
                count=len(result.unchecked),
            ))
        return list(result.selected), "\n".join(lines)

    def _bulk_deletion_description(
        self, keys: list[dict[str, Any]], usages: Mapping[str, Mapping[str, Any]], failures: Sequence[str],
    ) -> str:
        lines = [tr("Delete selected keys from this vault only. Keys installed on hosts stay in authorized_keys.")]
        for item in keys:
            unchecked = usages[str(item["item_id"])].get("unchecked") or []
            if unchecked:
                name = self._key_display_name(str(item["item_id"]))
                servers = trc("between items of a list", ", ").join(
                    self._display_record_name(value) for value in unchecked
                )
                lines.append(tr(
                    "{name}: saved assignments could not be checked for {servers}.", name=name, servers=servers,
                ))
        lines.extend(self.scrub_for_display(line) for line in failures)
        return "\n".join(lines)

    async def _review_vault_deletion(self, vault_id: str, item_ids: list[str]) -> None:
        service = self._service()
        if service is None:
            return
        servers = await self._deletion_servers(service, vault_id)
        if servers is None:
            return
        self._deletion_review_active = True
        try:
            keys, usages, failures = await self._check_deletion_usage(service, vault_id, item_ids, servers)
            if not keys:
                self._deletion_summary(0, failures)
                return
            confirmation = self._delete_keys_modal(keys, usages, failures)
            chosen = await self.app.push_screen_wait(confirmation)
            if chosen is None:
                self._status(tr("Key deletion cancelled. No keys deleted."))
                return
            unchecked = {key: list(usages[key].get("unchecked_targets") or []) for key in chosen
                         if confirmation.acknowledged and usages[key].get("unchecked")}
            await self._delete_vault_keys(vault_id, chosen, unchecked_by_key=unchecked, initial_failures=failures)
        finally:
            self._deletion_review_active = False

    async def _check_deletion_usage(
        self, service: Any, vault_id: str, item_ids: list[str], servers: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], dict[str, dict], list[str]]:
        available, usages, failures = [], {}, []
        by_id = {str(item["item_id"]): item for item in self._items}
        async with self._busy(tr("Checking saved key assignments…"), holds_screen=True):
            try:
                checked = await _invoke(service, "ssh_keys_usage", vault_id=vault_id, item_ids=item_ids, servers=servers)
            except Exception as exc:
                return [], {}, [tr(
                    "Could not review selected keys ({reason}). No keys deleted.", reason=self.failure_reason(exc),
                )]
            for key in item_ids:
                label = self._display_record_name(self._key_names.get(key) or key)
                usage = checked.get(key) or {"error": tr("no usage result was returned")}
                if usage.get("error"):
                    failures.append(tr("{name}: could not check usage ({reason}).", name=label, reason=usage["error"]))
                    continue
                refusal = VaultKeyInUse.from_usage(usage)
                if refusal.in_use:
                    failures.append(f"{label}: {self._key_refusal_text(refusal)}")
                else:
                    usages[key] = dict(usage)
                    available.append(dict(by_id[key]))
        return available, usages, failures

    async def _delete_vault_keys(
        self, vault_id: str, item_ids: list[str], *,
        unchecked_by_key: Mapping[str, Sequence[Sequence[str]]] | None = None, initial_failures: Sequence[str] = (),
    ) -> None:
        service = self._service()
        if service is None:
            return
        servers = await self._deletion_servers(service, vault_id)
        if servers is None:
            return
        failures: list[str] = list(initial_failures)
        async with self._busy(tr("Deleting selected vault keys…"), holds_screen=True) as work:
            results, unconfirmed = await self._run_key_deletion_batch(
                service, vault_id, item_ids, servers, unchecked_by_key, work,
            )
            failures.extend(unconfirmed)
            for result in results:
                if not result.deleted:
                    failures.append(self._key_deletion_failure(result.item_id, result.error))
        await self._load_items()
        self._deletion_summary(sum(result.deleted for result in results), failures)

    async def _run_key_deletion_batch(
        self, service: Any, vault_id: str, item_ids: list[str], servers: list[dict[str, Any]],
        unchecked_by_key: Mapping[str, Sequence[Sequence[str]]] | None, work: _RunningWork,
    ) -> tuple[list[Any], list[str]]:
        reported: list[Any] = []

        def progress(index: int, total: int, result: Any) -> None:
            reported.append(result)
            work.say(tr("Deleting {number}/{total} vault keys…", number=min(index + 1, total), total=total))

        work.say(tr("Deleting {number}/{total} vault keys…", number=1, total=len(item_ids)))
        try:
            results = await _invoke(service, "delete_ssh_keys", vault_id=vault_id, item_ids=item_ids,
                                    servers=servers, unchecked_by_key=unchecked_by_key, on_progress=progress)
            return results, []
        except Exception as exc:
            logger.warning("Vault batch deletion stopped unexpectedly (%s)", type(exc).__name__)
            completed = {result.item_id for result in reported}
            failures = [tr(
                "{name}: deletion not confirmed ({reason}); refresh to check what remains.",
                name=self._key_display_name(key), reason=self.failure_reason(exc),
            ) for key in item_ids if key not in completed]
            if not failures:
                self.app.notify(tr(
                    "Could not finish the deletion ({reason}). Refresh to check its state.",
                    reason=self.failure_reason(exc),
                ), severity="warning", markup=False)
            return reported, failures

    def _deletion_summary(self, deleted: int, failures: Sequence[str]) -> None:
        # The notifications stop after a few failures and point here for the rest.
        for failure in failures:
            logger.warning("Vault key deletion failed: %s", failure)
        summary = tr("Deleted {deleted} vault key(s); {kept} kept.", deleted=deleted, kept=len(failures))
        self.app.notify(summary, severity="warning" if failures else "information", markup=False)
        for failure in failure_details(self.app, failures):
            self.app.notify(self.scrub_for_display(terminal_safe(failure)), severity="warning", markup=False)
        self._status(summary)

    def _key_refusal_text(self, refusal: VaultKeyInUse) -> str:
        return trc("between list items that hold commas", "; ").join(
            [self.failure_reason(refusal), *self._key_usage_lines(refusal)]
        )

    @staticmethod
    def _key_deletion_log(error: BaseException | None) -> str:
        """A log line for a failed key deletion: no key name, item id or server name, only kinds and counts."""
        if isinstance(error, VaultKeyInUse):
            return (
                f"{type(error).__name__} (team servers {len(error.team_servers)}, own servers {len(error.own_servers)}, "  # not-ui: log
                f"unchecked {len(error.unchecked)}, other members' servers {error.other_servers} "
                f"of {error.other_members} member(s))"
            )
        return loggable_failure(error) if error is not None else "unknown"

    def _key_deletion_failure(self, item_id: str, error: Exception) -> str:
        label = self._display_record_name(self._key_names.get(item_id) or item_id, "key")
        if isinstance(error, VaultKeyInUse):
            return f"{label}: {self._key_refusal_text(error)}"
        return f"{label}: {self.failure_reason(error)}"

    def action_exposures(self) -> None:
        if "vault_exposures" in self._forbidden_actions(self._selected_vault())[0]:
            return  # off for this vault
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        if self._refuse_without_access(selected):
            return
        self._selected_vault_id = str(selected.get("vault_id") or "") or None
        self.run_worker(self._load_exposures(self._selected_vault_id or ""), group="vault", exclusive=True)

    async def _load_exposures(self, vault_id: Optional[str] = None) -> None:
        """Load a vault's open exposures (the selected vault when none is given)."""
        vault_id = vault_id or self._selected_vault_id
        service = self._service()
        if service is None or not vault_id:
            return
        try:
            async with self._busy(tr('Loading exposures…')):
                exposures = await _invoke(service, "list_exposures", vault_id=vault_id)
        except Exception as exc:
            self._report_vault_failure(lambda reason: tr("Could not load exposures ({reason}).", reason=reason), exc)
            return
        if not self._load_is_current(vault_id):
            return
        rows = exposures.get("data", exposures) if isinstance(exposures, Mapping) else exposures or []
        self._exposures = [dict(row) for row in rows if isinstance(row, Mapping)]
        self._read_went_through(vault_id)
        self._selected_vault_id = vault_id
        self._table_mode = "exposures"
        self._render_exposures()
        self._status(trn(
            "{count} open exposure for this vault.", "{count} open exposures for this vault.",
            count=len(self._exposures),
        ))

    def _selected_exposure(self) -> Optional[dict[str, Any]]:
        """The highlighted exposure, only while the exposures table is the one shown."""
        if self._table_mode != "exposures":
            return None
        row = self.query_one("#vault_table", DataTable).cursor_row
        return self._exposures[row] if 0 <= row < len(self._exposures) else None

    def action_resolve_exposure(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        exposure = self._selected_exposure()
        if exposure is None or not self._selected_vault_id:
            self.app.notify(tr("Load exposures and select one first."), severity="warning", markup=False)
            return
        def callback(values: Optional[dict[str, str]]) -> None:
            if values:
                self.run_worker(self._resolve_exposure(exposure, values), group="vault", exclusive=True)
        self.app.push_screen(VaultExposureActionModal(rotation=False), callback)

    async def _resolve_exposure(self, exposure: Mapping[str, Any], values: Mapping[str, str]) -> None:
        service = self._service()
        if service is None or not self._selected_vault_id:
            return
        try:
            async with self._busy(tr('Resolving the exposure…')):
                await _invoke(service, "resolve_exposure", vault_id=self._selected_vault_id, exposure_id=str(exposure.get("exposure_id") or ""), resolution=values["resolution"], note=values.get("note"))
        except Exception as exc:
            self.app.notify(tr("Exposure resolution failed ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        how = {value: label for label, value in _EXPOSURE_RESOLUTIONS}[values["resolution"]]
        self._status(tr("Exposure resolved. {how}.", how=how))

    def action_rotate_exposure(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        exposure = self._selected_exposure()
        if exposure is None or not self._selected_vault_id or not exposure.get("item_id"):
            self.app.notify(tr("Select an SSH-key exposure first."), severity="warning", markup=False)
            return
        def callback(values: Optional[dict[str, str]]) -> None:
            if not values:
                return

            def confirmed(accepted: bool) -> None:
                if accepted:
                    self.run_worker(self._rotate_exposure(exposure, values), group="vault", exclusive=True)

            self._push_naming_first(
                NamingConfirmScreen(
                    tr("Rotate exposed SSH key"),
                    tr("A replacement key will be installed and proven on each selected host before the old key is removed."),
                    [self._words(tr("A vault key that is due to be changed is changed first."),
                                 tr("A vault key that is due for rotation is rotated first.")),
                     tr("A host failure leaves the exposure open."),
                     tr("Review the per-host result before resolving the exposure.")],
                    "ROTATE",
                    tr("Rotate key"),
                    severity="warning",
                    consequences_label=tr("Good to know:"),
                ),
                confirmed, self._selected_vault_id or "", only_when_due=True,
            )
        self.app.push_screen(VaultExposureActionModal(rotation=True, service=self._service()), callback)

    async def _rotate_exposure(self, exposure: Mapping[str, Any], values: Mapping[str, str]) -> None:
        service = self._service()
        if service is None or not self._selected_vault_id:
            return
        servers = [server.strip() for server in values["servers"].split(",") if server.strip()]
        try:
            progress = trn(
                "Rotating the SSH key on {count} server: this connects to each one and can take a few minutes…",
                "Rotating the SSH key on {count} servers: this connects to each one and can take a few minutes…",
                count=len(servers),
            )
            async with self._busy(progress, holds_screen=True):
                result = await _invoke(service, "rotate_ssh_key", vault_id=self._selected_vault_id, item_id=str(exposure["item_id"]), team=values["team"], servers=servers)
        except Exception as exc:
            said = self._private_detail(
                tr("SSH-key rotation failed ({reason}).", reason=self.failure_reason(exc)),
                lambda: tr("SSH-key rotation failed. Demo mode hides the details."))
            self.app.notify(
                self.scrub_for_display(self._without_private_detail(said)), severity="error", markup=False)
            return
        outcome = result if isinstance(result, Mapping) else {}
        self._rotation_hosts = [dict(host) for host in outcome.get("hosts") or [] if isinstance(host, Mapping)]
        self._table_mode = "rotation"
        self._render_rotation()
        first = vault_key_rotated_first(outcome)
        first = f"{first} " if first else ""
        if outcome.get("rotated"):
            self._status(self._private_detail(
                self.app_sentence(first) + _rotation_summary(outcome.get("exposures")),
                lambda: tr("The SSH key was rotated. Demo mode hides the details.")))
            return
        retry = "rotate again"  # not-ui: part of an English service sentence
        message = self._private_detail(
            self.app_sentence(first + ssh_rotation_failure(outcome, retry=retry)),
            lambda: tr("The SSH key rotation did not finish. Demo mode hides the details."))
        self._status(message)
        self.app.notify(
            self.scrub_for_display(self._without_private_detail(message)), severity="error", markup=False)

    def action_devices(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        self.run_worker(self._load_devices(), group="vault", exclusive=True)

    def action_add_device(self) -> None:
        if not self._allows_identity_action(*_NEEDS_THIS_DEVICE):
            return
        service = self._service()
        if service is None:
            return
        name = self._device_name or _device_name(service)
        self._device_name = name

        def chosen(choice: Optional[str]) -> None:
            if choice == "start":
                self._add_device_worker = self.run_worker(self._add_device(name), group="vault", exclusive=True)
            elif choice == "recover":
                self.action_recover()

        self.app.push_screen(
            VaultAddDeviceModal(
                name, key_file_missing=self._identity_state == "custody_missing", newer=self._newer_on(),
            ),
            chosen,
        )

    def _stop_add_device(self) -> None:
        self._stopped_adding = True
        worker, self._add_device_worker = self._add_device_worker, None
        if worker is not None:
            worker.cancel()

    async def _add_device(self, name: str) -> None:
        # While it runs, the sentences that quote *name* are about this computer.
        self._adding_this_computer = True
        try:
            await self._add_this_device(name)
        finally:
            self._adding_this_computer = False

    def _own_name_hidden(self, message: str) -> str:
        """A sentence of adding this computer, which demo mode calls "this computer"."""
        if not getattr(self, "_adding_this_computer", False):
            return message
        return _hide_device_name(self.app, message, self._device_name)

    async def _add_this_device(self, name: str) -> None:
        service = self._service()
        if service is None:
            return
        self._stopped_adding = False
        try:
            async with self._busy(tr("Asking to add this computer…"), stop=self._stop_add_device) as work:
                pending = await _invoke(service, "add_device", device_name=name, platform=None)
                identity = pending.get("identity") if isinstance(pending, Mapping) else None
                expires_at = pending.get("expires_at") if isinstance(pending, Mapping) else None
                if not identity or not expires_at:
                    raise RuntimeError("missing pending-device approval state")  # not-ui: developer error
                work.say(tr("Waiting for another device to approve “{name}”…", name=name))
                self._say_who_approves()
                self._status(tr(
                    "On a device where your vault is unlocked, open Vault, choose Devices, select “{name}” "
                    "and choose Approve device. No other device? Choose Stop waiting, then Recover.",
                    name=name,
                ))
                added = await self._wait_for_approval(service, work, identity, expires_at)
        except asyncio.CancelledError:
            # Once the keys are stored only the person's own stop removes them.
            saved = _computer_keys_saved(service)
            removing = self._stopped_adding and saved is not None
            self._set_identity_state(self._identity_state)  # nothing is waited for any more
            said = None if removing and saved == "owed" else saved
            self._say_stopped_adding(said)  # at once: telling the service may take long
            await _cancel_pending_device(service, remove_saved=removing)
            left = _computer_keys_saved(service)
            if left != said:  # too late, or the keys could not be deleted
                self._say_stopped_adding(left)
            raise
        except Exception as exc:
            _log_identity_failure("device registration", exc)  # not-ui: log field
            self._set_identity_state(self._identity_state)
            await _cancel_pending_device(service)
            if self._newer_on() and self._adding_refused(exc):
                return
            reason = self.failure_reason(exc)
            # The status line gives the advice, so the reason in its brackets doesn't.
            cause = cause_words(self.app, exc)
            self._status(tr("This computer was not added ({reason}). Choose Add device to try again, or Recover.", reason=cause))
            self.app.notify(tr("Device registration failed ({reason}).", reason=reason), severity="error", markup=False)
            return
        if added.get("confirmed") is False:  # saved, but not yet a vault device
            self.app.notify(self.app_sentence(str(added.get("next_step"))), severity="warning", markup=False)
        else:
            self.app.notify(tr("This computer is now a vault device."), markup=False)
        for entry in added.get("conflicts") or []:
            self.app.notify(
                tr("Not taken over, {entry}", entry=self.scrub_for_display(str(entry))),
                severity="warning", markup=False)
        await self._load()

    def _say_who_approves(self) -> None:
        """While this computer waits, adding it again is not what helps."""
        if not self._newer_on():
            return
        next_step = self.query_one("#vault_next_step", Static)
        next_step.update(self.scrub_for_display(tr("Next: Approve this computer on a computer that opens your vaults")))
        next_step.add_class("-shown")

    def _say_stopped_adding(self, saved: Optional[str]) -> None:
        """What is left of the computer whose adding was stopped, by what is stored."""
        with contextlib.suppress(NoMatches):
            if saved is None:
                self._status(tr("Stopped waiting: this computer was not added. Choose Add device to try again, or Recover."))
            elif saved == "added":
                self._status(tr("This computer is now a vault device."))
            else:
                self._status(tr(
                    "This computer's keys are saved, but the service has not confirmed the computer yet. "
                    "Restart Servonaut soon.",
                ))

    async def _resolve_conflicts(self, conflicts: Sequence[Any]) -> list[Any]:
        """Ask about each handed-over entry that contradicts what is stored here."""
        if self._newer_on():
            decided = await self._decide_differences(conflicts)
            if decided is not None:
                return decided
        accepted = []
        for conflict in conflicts:
            if not conflict.askable:
                continue
            words = conflict_words(conflict)
            if await self.app.push_screen_wait(ConfirmActionScreen(
                tr("Replace a trusted entry?"),
                literal(self.scrub_for_display(words)),
                [tr("Only replace it if you know why the two computers differ.")],
                "replace",  # not-ui: the word to type
                tr("Replace"),
                severity="warning",
                consequences_label=tr("Good to know:"),
            )):
                accepted.append(conflict)
        return accepted

    async def _wait_for_approval(
        self, service: Any, work: _RunningWork, identity: Mapping[str, Any], expires_at: str,
    ) -> Mapping[str, Any]:
        """Poll until another device approves this one, then save its keys here."""
        attempt = 0
        unreachable = False
        waiting = work.message
        while True:
            approval = await _invoke(service, "poll_pending_device", identity=identity, expires_at=expires_at)
            state = approval.get("state") if isinstance(approval, Mapping) else None
            if unreachable and state != "unreachable":
                work.say(waiting)
            unreachable = state == "unreachable"
            if state in ("revealed", "unreachable") and approval.get("safety_number"):
                self._waiting_number = str(approval.get("safety_number"))
                self._status(tr(
                    "Safety number: {number}. Check that the other device shows "
                    "exactly this number, then approve it there.",
                    number=self._waiting_number,
                ))
                waiting = tr("Waiting for the other device to approve…")
                work.say(waiting)
            if unreachable:
                work.say(tr("The service can't be reached at the moment. Still trying until the request expires…"))
            if state == "approved":
                approved_payload = approval.get("approval") if isinstance(approval, Mapping) else None
                if not isinstance(approved_payload, Mapping):
                    raise RuntimeError("pending-device approval payload is malformed")  # not-ui: developer error
                work.say(tr("Saving this computer's vault keys…"))
                extra: dict[str, Any] = {}
                if getattr(service, "asks_about_pins", False) is True:
                    extra["resolve"] = self._resolve_conflicts
                added = await _invoke(
                    service, "finish_pending_device", approval=approved_payload, identity=identity, **extra)
                return added if isinstance(added, Mapping) else {}
            await asyncio.sleep(max(_approval_poll_delay(service, attempt), approval.get("retry_after") or 0))
            attempt += 1

    async def _load_devices(self) -> None:
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr('Loading devices…')):
                devices = await _invoke(service, "list_devices")
        except Exception as exc:
            self.app.notify(tr("Could not load devices ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        rows = list(devices or [])
        self._devices = [dict(row) for row in rows if isinstance(row, Mapping)]
        # The list names this computer too, so demo mode has to know its name.
        self._device_name = self._device_name or _device_name(service)
        self._table_mode = "devices"
        self._note_waiting_devices(self._devices)
        self._render_devices()
        waiting = {device.get("status") for device in self._devices} & {"pending", AWAITING_RESET}
        if waiting == {AWAITING_RESET}:
            self._status(self._reset_device_sentence())
        else:
            self._status(tr("Device list loaded. To approve a pending device, select it and choose Approve device, then compare its safety number."))
        pending = next((row for row, device in enumerate(self._devices) if device.get("status") == "pending"), None)
        if pending is not None:
            # Select the waiting device and bring Approve device into view.
            self.query_one("#vault_table", DataTable).move_cursor(row=pending)
            approve = self.query_one("#vault_approve", Button)
            approve.focus(scroll_visible=False)
            self.call_after_refresh(self._reveal_summary_action, approve)

    def action_approve(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        table = self.query_one("#vault_table", DataTable)
        row = table.cursor_row
        if self._table_mode != "devices" or not (0 <= row < len(self._devices)):
            self.app.notify(tr("Load devices and select a pending device first."), severity="warning", markup=False)
            return
        device_id = str(self._devices[row].get("device_id") or "")
        if not device_id:
            return

        device = dict(self._devices[row])
        if device.get("status") == AWAITING_RESET:
            self.app.notify(self._reset_device_sentence(), severity="warning", markup=False)
            return

        async def confirm(sas: str) -> bool:
            dialog = None
            if self._newer_on() and getattr(self._service(), "approves_once", False) is True:
                dialog = self._approval_dialog(sas, device)
            return bool(await self.app.push_screen_wait(VaultSasConfirmModal(sas) if dialog is None else dialog))

        self._approve_worker = self.run_worker(self._approve_device(device_id, confirm), group="vault", exclusive=True)

    def _stop_approving(self) -> None:
        worker, self._approve_worker = self._approve_worker, None
        if worker is not None:
            worker.cancel()

    async def _approve_device(self, device_id: str, confirmation: Any) -> None:
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(
                tr("Approving the device: waiting for it to show its safety number…"), stop=self._stop_approving,
            ):
                result = await _invoke(service, "approve_device", device_id=device_id, confirmation=confirmation)
        except asyncio.CancelledError:
            with contextlib.suppress(NoMatches):
                if getattr(service, "approves_once", False) is True:
                    self._status(tr("Stopped approving. The new computer has to ask again: choose Add device on it once more."))
                else:
                    self._status(tr("Stopped approving. The device is still waiting: choose Devices to approve it again."))
            raise
        except Exception as exc:
            await self._approval_failed(service, device_id, exc)
            return
        await self._reread_devices(service, device_id)
        self._status(tr("Device approved: it can open your vaults now."))
        if self._newer_on() and self._say_left_out(result):
            return
        left_out = result.get("pins_left_out") if isinstance(result, Mapping) else None
        if type(left_out) is int and left_out > 0:
            self.app.notify(
                trn(
                    "{count} earlier trusted identity did not fit and was not handed over.",
                    "{count} earlier trusted identities did not fit and were not handed over.",
                    count=left_out,
                ),
                severity="warning", markup=False)

    async def _approval_failed(self, service: Any, device_id: str, exc: Exception) -> None:
        """Say why a device was not approved, and show where it stands now."""
        refused = isinstance(exc, VaultDeviceRejected)  # the person said the numbers differ
        if not refused:
            self.app.notify(tr("Device approval failed ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
        rows = await self._reread_devices(service, device_id, approved=False)
        if refused:
            self._status(tr("The device was not added: its safety number was not confirmed. Nothing was handed over to it."))
        elif rows is not None and not any(
                row.get("device_id") == device_id and row.get("status") == "pending" for row in rows):
            self._status(tr("The device is not waiting for approval any more."))

    async def _reread_devices(
        self, service: Any, device_id: str, *, approved: bool = True,
    ) -> Optional[list[dict[str, Any]]]:
        """Show the devices as they are after an approval or a failed one, cursor on that device.

        Returns the rows read. When the list can't be read, an approval that went
        through still marks its device active; after a failure nothing changes.
        """
        listed_rows: Optional[list[dict[str, Any]]] = None
        try:
            async with self._busy(tr('Loading devices…')):
                listed = await _invoke(service, "list_devices")
            rows = listed_rows = [dict(row) for row in listed or [] if isinstance(row, Mapping)]
        except Exception as exc:  # noqa: BLE001 - what happened is said all the same
            logger.info("Could not read the devices again (%s)", loggable_failure(exc))
            if not approved:
                return None
            rows = [{**row, "status": "active"} if row.get("device_id") == device_id else row
                    for row in self._devices]
        self._note_waiting_devices(rows)
        if self._table_mode != "devices":
            return listed_rows
        self._devices = rows
        self._render_devices()
        at = next((index for index, row in enumerate(rows) if row.get("device_id") == device_id), None)
        if at is not None:
            self.query_one("#vault_table", DataTable).move_cursor(row=at)
        self._sync_facts()
        self._apply_action_state()
        return listed_rows

    def action_recover(self) -> None:
        if not self._allows_identity_action(*_NEEDS_THIS_DEVICE):
            return
        service = self._service()
        if callable(getattr(service, "identity_already_here", None)):
            self.run_worker(self._recover_unless_here(service), group="vault", exclusive=True)
        else:
            self._ask_identity_key()

    async def _recover_unless_here(self, service: Any) -> None:
        """Ask for the key only where another window or command has not saved the identity meanwhile."""
        async with self._busy(tr("Checking your vault…")):
            here = await _invoke(service, "identity_already_here")
        if here is True:
            self.app.notify(tr("Your vault identity is already on this computer."), markup=False)
            await self._load()
        else:
            self._ask_identity_key()

    def _ask_identity_key(self, value: str = "", error: str = "") -> None:
        def callback(recovery_key: Optional[str]) -> None:
            if recovery_key:
                self.run_worker(self._recover(recovery_key), group="vault", exclusive=True)

        prompt = tr("Enter your identity recovery key.")
        self.app.push_screen(VaultSecretPromptModal(
            tr("Recover vault identity"), prompt, printed_key=True, value=value, error=error), callback)

    async def _recover(self, recovery_key: str) -> None:
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr("Restoring your vault identity on this computer…"), holds_screen=True):
                recovered = await _invoke(
                    service, "recover", recovery_key=recovery_key, device_name=None, platform=None)
        except Exception as exc:
            _log_identity_failure("recovery", exc)
            if isinstance(exc, RecoveryKeyMismatchError) or str(exc) in _IDENTITY_KEY_REFUSALS:
                self._ask_identity_key(recovery_key, as_sentence(self.failure_reason(exc)))
                return
            self.app.notify(tr("Vault recovery failed ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            return
        here = isinstance(recovered, Mapping) and recovered.get("already_here") is True
        self.app.notify(tr("Your vault identity is already on this computer.") if here
                        else tr("Your vault identity is restored on this computer."), markup=False)
        await self._load()

    def action_recovery_rotate(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        async def confirm(recovery_key: str) -> bool:
            hint = self._words(
                tr("Cancel keeps your current identity recovery key."), RECOVERY_CANCEL_HINT_ROTATE)
            return bool(await self.app.push_screen_wait(VaultRecoveryConfirmModal(
                recovery_key, cancel_hint=hint, **self._recovery_heading(),
            )))
        def confirmed(accepted: Optional[bool]) -> None:
            if accepted:
                self.run_worker(self._rotate_recovery_key(confirm), group="vault", exclusive=True)
        from servonaut.screens.snapshot_manager import ConfirmModal
        self.app.push_screen(ConfirmModal(
            title=self._words(tr("Replace identity recovery key"), tr("Rotate recovery key")),
            message=self._words(
                tr("Replace your identity recovery key? The old one stops working once you confirm the new one."),
                tr("Replace your recovery key? The old one stops working once you confirm the new one."),
            ),
            danger=True,
        ), confirmed)

    async def _rotate_recovery_key(self, confirmation: Any) -> None:
        service = self._service()
        if service is None:
            return
        shown: list[bool] = []

        async def recorded(recovery_key: str) -> bool:
            shown.append(await confirmation(recovery_key))
            return shown[-1]
        try:
            progress = self._words(tr("Replacing your identity recovery key…"), tr('Replacing your recovery key…'))
            async with self._busy(progress, holds_screen=True):
                await _invoke(service, "rotate_recovery_key", recovery_confirmation=recorded)
        except Exception as exc:
            reason = self.failure_reason(exc)
            self.app.notify(self._words(
                tr("Replacing your identity recovery key failed ({reason}).", reason=reason),
                tr("Recovery-key rotation failed ({reason}).", reason=reason),
            ), severity="error", markup=False)
            if any(shown):
                self._status(replaced_recovery_key_message(exc, newer=self._newer_on()))
            return
        # Never the answer itself: it holds the new key.
        self._status(self._words(
            tr("Your new identity recovery key is in use. The old one no longer works."),
            tr("Your new recovery key is in use. The old recovery key no longer works."),
        ))

    def action_reset(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        self._start_reset("rotate")

    def _start_reset(self, reason: str) -> None:
        if self._own_reset_waits:  # one at a time; the button is hidden meanwhile
            return
        async def confirm_recovery(recovery_key: str) -> bool:
            return bool(await self.app.push_screen_wait(VaultRecoveryConfirmModal(
                recovery_key, cancel_hint=RECOVERY_CANCEL_HINT_RESET, **self._recovery_heading(),
            )))
        self.run_worker(self._ask_reset(confirm_recovery, reason), group="vault", exclusive=True)

    def _reported_devices(self) -> Any:
        """The devices the identity status lists; None when it lists none readably."""
        remote = self._identity_status.get("remote")
        devices = remote.get("devices") if isinstance(remote, Mapping) else None
        if not (isinstance(devices, list) and getattr(self.app, "demo_mode", False)):
            return devices
        learn_devices(self.app, devices)
        return [
            {**device, "name": stand_in(self.app, "device", device.get("name") or "")}
            if isinstance(device, Mapping) else device
            for device in devices
        ]

    async def _ask_reset(self, confirm_recovery: Any, reason: str) -> None:
        """Say what a reset would lose, ask, and only then request it."""
        service = self._service()
        if service is None:
            return
        async with self._busy(tr("Checking what a reset would lose…")):
            impact = await self._reset_impact(service, reason)
        devices = self._reported_devices() if reason == "lost_all_devices" else ()
        newer = self._newer_on()
        words = self._reset_words() if newer else {}
        if await confirm_reset(self.app, impact, self.scrub_text, devices=devices, newer=newer, **words):
            await self._reset_identity(confirm_recovery, reason)

    @staticmethod
    async def _reset_impact(service: Any, reason: Optional[str] = None) -> ResetImpact:
        given = {} if reason is None else {"reason": reason}
        try:
            return await _invoke(service, "reset_impact", **given)
        except Exception as exc:  # noqa: BLE001 - not knowing is said, not hidden
            _log_identity_failure("reset check", exc)  # not-ui: log field
            return ResetImpact(complete=False)

    async def _reset_identity(self, confirmation: Any, reason: str) -> None:
        service = self._service()
        if service is None:
            return
        shown: list[bool] = []

        async def recorded(recovery_key: str) -> bool:
            shown.append(await confirmation(recovery_key))
            return shown[-1]
        try:
            async with self._busy(tr('Requesting a new vault identity…'), holds_screen=True):
                result = await _invoke(service, "reset_identity", reason=reason, recovery_confirmation=recorded)
        except Exception as exc:
            _log_identity_failure("identity reset", exc)  # not-ui: log field
            self.app.notify(tr("Identity reset failed ({reason}).", reason=self.failure_reason(exc)), severity="error", markup=False)
            if any(shown):
                self._status(spent_recovery_key_message(exc, newer=self._newer_on()))
            return
        self._start_reset_wait(service)
        self._show_reset_wait()
        self._apply_action_state()

    def _start_reset_wait(self, service: Any) -> None:
        """Have the app wait for the reset's e-mail; only this process holds the new keys until then."""
        reset_wait.start(
            self.app, service, poll=lambda: _invoke(service, "poll_reset_identity"),
            delay=lambda attempt: _approval_poll_delay(service, attempt))

    @property
    def _own_reset_waits(self) -> bool:
        """Whether a reset asked for here waits for its e-mail."""
        return reset_wait.running(self.app)

    def _email_step(self) -> Optional[str]:
        """The next step while only the e-mail can take the identity further."""
        if self._own_reset_waits or self._reset_asked_here:
            return tr("Next: Confirm the reset in the e-mail")
        if self._reset_waits_elsewhere:
            return tr("Next: Confirm or cancel the reset in the e-mail")
        return None

    def _show_reset_wait(self) -> None:
        request = tr(
            "Identity reset requested. Confirm it through the e-mail. Servonaut saves the new identity then, so "
            "keep it open; you can leave this screen. If you close it, confirm anyway, then choose Recover and "
            "enter your new recovery key.")
        self._standing_status = request  # what another action says is over once it is done
        self._status(request)
        self._next_action = None
        self._name_step_again()
        self._show_busy()

    def reset_wait_changed(self) -> None:
        self._show_busy()

    def reset_wait_ended(self, answer: Mapping[str, Any]) -> None:
        self.run_worker(self._reload_after_reset(answer), group="vault-reset-reload", exclusive=True)

    async def _reload_after_reset(self, answer: Mapping[str, Any]) -> None:
        """Read everything again once no other vault work runs: the reload would cancel it."""
        busy = [worker for worker in self.app.workers
                if worker.node is self and worker.group == "vault" and not worker.is_finished]
        if busy:
            with contextlib.suppress(Exception):  # it failed or was cancelled, and said so itself
                await self.app.workers.wait_for_complete(busy)
        self.run_worker(self._show_after_reset(answer), group="vault", exclusive=True)

    async def _show_after_reset(self, answer: Mapping[str, Any]) -> None:
        await self._load()
        state = answer.get("state")
        said = (tr("Identity reset confirmed.") if state in ("confirmed", "saved_already")
                else reset_wait.outcome_sentence(self.app, answer, on_screen=True))
        if state in reset_wait.NEW_KEY_ENDINGS:
            self._status(said)  # it names the new recovery key; what the load says would name Recover again
        elif said and state != reset_wait.ABANDONED:  # that one is said once, by the app
            self._status(f"{said} {self._status_raw}")

    def action_auto_bind(self) -> None:
        """Review and bind personal-vault keys to the servers named like them."""
        if not self._allows_identity_action("ready"):
            return
        if self._refuse_while_busy():
            return
        from servonaut.screens.vault_auto_bind import VaultAutoBindScreen

        self.app.push_screen(VaultAutoBindScreen())

    def action_bind_key(self) -> None:
        """Bind a key from the selected vault onto a server picked by the user."""
        if not self._allows_identity_action("ready"):
            return
        if self._refuse_while_busy():
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        if self._refuse_without_access(selected):
            return
        service = self._service()
        if service is None:
            self.app.notify(tr("Vault services are unavailable in this session."), severity="warning", markup=False)
            return
        self.run_worker(self._bind_key_flow(dict(selected)), group="vault", exclusive=True)

    def _target_server_label(self, row: Mapping[str, Any]) -> str:
        name = stand_in(self.app, "server", row.get("name") or row.get("id") or trc("unnamed server", "server"))
        host = self.scrub_for_display(
            row.get("public_ip") or row.get("private_ip") or row.get("hostname") or row.get("host") or ""
        )
        return f"{name} ({host})" if host else str(name)

    async def _bind_key_flow(self, selected: dict[str, Any]) -> None:
        service = self._service()
        if service is None:
            return
        vault_id = str(selected.get("vault_id") or "")
        is_team = selected.get("kind") == "team"
        targets: list[dict[str, Any]] = []
        if is_team:
            team_info = selected.get("team") if isinstance(selected.get("team"), Mapping) else {}
            slug = str(team_info.get("slug") or "")
            team_name = str(team_info.get("name") or slug)
            targets = [dict(r) for r in (team_rows(self.app) or []) if r.get("team_slug") == slug]
            if not targets and slug:
                team_svc = getattr(self.app, "team_service", None)
                if team_svc is not None and hasattr(team_svc, "list_shared_servers"):
                    try:
                        from servonaut.services.shared_servers import shared_row

                        async with self._busy(tr("Loading team shared servers…")):
                            shared = await team_svc.list_shared_servers(slug)
                        targets = [
                            shared_row(row, {"slug": slug, "name": team_name})
                            for row in shared or []
                            if isinstance(row, dict)
                        ]
                    except Exception as exc:
                        self.app.notify(
                            tr("Could not load shared servers ({reason}).", reason=self.failure_reason(exc)),
                            severity="error",
                            markup=False,
                        )
                        return
            if not targets:
                self._status(tr("This team has no shared servers yet: share a server on the Teams screen first."))
                return
        else:
            targets = [
                dict(row) for row in (real_fleet_rows(self.app) or [])
                if row.get("is_shared") is not True
            ]
            if not targets:
                self._status(tr("No personal servers available yet: add a custom server or refresh cloud servers first."))
                return

        options = [(self._target_server_label(row), row) for row in targets]
        chosen = await self.app.push_screen_wait(VaultServerTargetModal(
            options, team_mode=is_team, label=self._target_server_label))
        if chosen is None:
            return
        own: Optional[dict[str, Any]] = None
        if is_team:
            target_id = str(chosen.get("instance_id") or "")
            if target_id:
                own = next(
                    (
                        dict(row) for row in (real_fleet_rows(self.app) or [])
                        if row.get("is_shared") is not True and str(row.get("id") or "") == target_id
                    ),
                    None,
                )
        selected_item = self._selected_item()
        preferred_item_id = (
            str(selected_item.get("item_id") or "")
            if isinstance(selected_item, Mapping) and selected_item.get("item_id")
            else None
        )
        from servonaut.screens.server_actions import VaultBindingModal

        values = await self.app.push_screen_wait(
            VaultBindingModal(
                service,
                chosen,
                own_instance=own,
                default_vault_id=vault_id or None,
                default_item_id=preferred_item_id,
            )
        )
        if not values:
            return
        try:
            async with self._busy(tr("Binding vault key…"), holds_screen=True):
                await apply_vault_binding(self.app, service, chosen, values, own=own)
        except Exception as exc:
            self.app.notify(
                tr("Vault key binding failed: {reason}", reason=format_vault_bind_error(exc)),
                severity="error",
                markup=False,
            )
            return
        self.app.notify(tr("Vault key bound."), markup=False)
        self._status(tr("Vault key bound to the selected server."))

    def action_import(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        self._import_into(selected)

    def _import_into(self, selected: Mapping[str, Any]) -> None:
        if self._refuse_without_access(selected):
            return
        vault_id = str(selected.get("vault_id") or "")
        service = self._service()
        if service is None or not vault_id:
            self.app.notify(tr("Vault services are unavailable in this session."), severity="warning", markup=False)
            return
        def imported(summary: Optional[Mapping[str, Any]]) -> None:
            if summary is None:
                return
            self._handle_import_result(vault_id, summary)

        auth = getattr(self.app, "auth_service", None)
        can_break_glass = (
            selected.get("kind") == "team"
            and selected.get("my_role") in {"owner", "admin"}
            and (
                auth is None
                or (
                    bool(getattr(auth, "is_authenticated", False))
                    and bool(auth.has_feature("ssh_ca"))
                )
            )
        )
        self.run_worker(
            self._open_import(
                service, vault_id, terminal_safe(selected.get("name") or tr("Unnamed vault")), can_break_glass,
                imported),
            group="vault", exclusive=True,
        )

    async def _open_import(
        self, service: Any, vault_id: str, vault_name: str, allow_break_glass: bool,
        imported: Callable[[Optional[Mapping[str, Any]]], None],
    ) -> None:
        from servonaut.screens.vault_import_modal import VaultImportModal

        # Who can read the key comes from the verified vault, not from the list row.
        async with self._busy(tr("Checking the vault…")):
            shared = await service.others_can_read(vault_id)
        self.app.push_screen(
            VaultImportModal(
                service,
                vault_id,
                session_service=getattr(self.app, "bw_session_service", None),
                vault_name=vault_name,
                allow_break_glass=allow_break_glass,
                team_vault=shared,
            ),
            imported,
        )

    def _handle_import_result(self, vault_id: str, summary: Mapping[str, Any]) -> None:
        """Refresh signed vault metadata after import before offering a migration."""
        imported = summary.get("imported")
        failed = summary.get("failed")
        imported_count = imported if isinstance(imported, int) and not isinstance(imported, bool) else 0
        failed_count = failed if isinstance(failed, int) and not isinstance(failed, bool) else 0
        duplicates = summary.get("duplicates")
        duplicate_count = duplicates if isinstance(duplicates, int) and not isinstance(duplicates, bool) else 0
        references = summary.get("references")
        safe_references = references if isinstance(references, list) else []
        self._selected_vault_id = vault_id
        self._status(tr(
            "SSH key import complete: {imported} imported, {failed} failed, {skipped} skipped: already in vault.",
            imported=imported_count, failed=failed_count, skipped=duplicate_count,
        ))
        self.run_worker(
            self._refresh_imported_vault_metadata(
                vault_id, imported_count, failed_count, safe_references, duplicate_count,
            ),
            group="vault",
            exclusive=True,
        )

    async def _refresh_imported_vault_metadata(
        self,
        vault_id: str,
        imported_count: int,
        failed_count: int,
        references: list[Any],
        duplicate_count: int = 0,
    ) -> None:
        """Re-read counts and retain the imported vault's selected table row."""
        message = tr(
            "SSH key import complete: {imported} imported, {failed} failed, {skipped} skipped: already in vault.",
            imported=imported_count, failed=failed_count, skipped=duplicate_count,
        )
        service = self._service()
        if service is None:
            return
        try:
            async with self._busy(tr('Refreshing the vault…')):
                vaults = await _invoke(service, "list_vaults")
        except Exception as exc:
            self._status(tr(
                "{summary} Vault metadata could not be refreshed ({reason}).",
                summary=message, reason=self.failure_reason(exc),
            ))
        else:
            self._vaults = [dict(row) for row in vaults or []]
            self._table_mode = "vaults"
            self._render_vaults()
            for row, vault in enumerate(self._vaults):
                if vault.get("vault_id") == vault_id:
                    self.query_one("#vault_table", DataTable).move_cursor(row=row)
                    break
            bindable = sum(
                isinstance(reference, Mapping)
                and reference.get("source") == "ssh"
                and reference.get("type") != "break_glass"
                for reference in references
            )
            if imported_count > 0 and bindable:
                self._status(trn(
                    "{summary} Use Bind to server or Auto-bind keys to attach this key to a server.",
                    "{summary} Use Bind to server or Auto-bind keys to attach these keys to a server.",
                    count=bindable, summary=message,
                ))
                self._next_action = "vault_bind_key"
            else:
                self._status(message)
        if any(
            isinstance(reference, Mapping)
            and reference.get("source") == "bitwarden"
            and reference.get("type") != "break_glass"
            for reference in references
        ):
            await self._offer_imported_bitwarden_binding(vault_id, references)

    async def _offer_imported_bitwarden_binding(self, vault_id: str, references: list[Any]) -> None:
        """Offer a user-selected, proof-backed team migration after import.

        Local SSH imports have no remote Bitwarden reference to migrate.  For
        imported Bitwarden keys this surface never guesses a target from the
        inventory: the user picks the team and shared server, and the facade
        verifies the old reference, native binding, and SSH login before a
        separate explicit request can clear the legacy pointer.
        """
        service = self._service()
        if service is None:
            return
        normalized: list[dict[str, str]] = []
        for reference in references:
            if (
                not isinstance(reference, Mapping)
                or reference.get("source") != "bitwarden"
                or reference.get("type") == "break_glass"
            ):
                continue
            item_id = reference.get("vault_item_id")
            source_ref = reference.get("source_ref")
            if isinstance(item_id, str) and item_id and isinstance(source_ref, str) and source_ref:
                entry = {"vault_item_id": item_id, "source_ref": source_ref}
                for field in ("name", "fingerprint"):
                    value = reference.get(field)
                    if isinstance(value, str) and value:
                        entry[field] = value
                normalized.append(entry)
        if not normalized:
            return
        selected = await self.app.push_screen_wait(VaultImportedReferenceModal(normalized))
        if not selected:
            return
        target = await self.app.push_screen_wait(VaultImportedTeamBindingModal(service))
        if not target:
            return
        team = target["team"]
        server_id = target["server_id"]
        approved = await self.app.push_screen_wait(
            ConfirmActionScreen(
                tr("Bind imported vault key"),
                tr("The selected team server must still point at this imported Bitwarden key."),
                [
                    tr("Create a signed native-vault binding with the server's verified host keys."),
                    tr("Prove a pinned native SSH connection before changing any legacy reference."),
                    tr("Keep the Bitwarden item and its server reference for now."),
                ],
                "BIND",
                tr("Bind and verify"),
                severity="warning",
            )
        )
        if not approved:
            return
        try:
            async with self._busy(tr('Binding the imported key and checking the SSH login…'), holds_screen=True):
                result = await _invoke(
                    service,
                    "bind_imported_bitwarden_ref",
                    vault_id=vault_id,
                    item_id=selected["vault_item_id"],
                    team=team,
                    server_id=server_id,
                    source_ref=selected["source_ref"],
                    login=target["login"] or None,
                    clear_legacy=False,
                )
        except Exception as exc:
            self.app.notify(
                tr(
                    "Native binding was not created; the Bitwarden reference remains ({reason}).",
                    reason=self.failure_reason(exc),
                ),
                severity="error",
                markup=False,
            )
            return
        if not isinstance(result, Mapping) or result.get("verified") is not True:
            self.app.notify(
                tr("Native SSH proof did not succeed; the Bitwarden reference remains available."),
                severity="error",
                markup=False,
            )
            return
        clear = await self.app.push_screen_wait(
            ConfirmActionScreen(
                tr("Clear legacy Bitwarden server reference"),
                tr("The native binding completed a pinned SSH proof. The Bitwarden item itself will not be deleted."),
                [
                    tr("Remove only this team's legacy server reference."),
                    tr("Keep the imported encrypted vault key and the Bitwarden item."),
                ],
                "CLEAR",
                tr("Clear legacy reference"),
                severity="warning",
            )
        )
        if not clear:
            self._status(tr("Native SSH binding verified. The legacy Bitwarden server reference remains by choice."))
            return
        try:
            async with self._busy(tr('Clearing the legacy Bitwarden reference…'), holds_screen=True):
                cleared = await _invoke(
                    service,
                    "bind_imported_bitwarden_ref",
                    vault_id=vault_id,
                    item_id=selected["vault_item_id"],
                    team=team,
                    server_id=server_id,
                    source_ref=selected["source_ref"],
                    login=target["login"] or None,
                    clear_legacy=True,
                )
        except Exception as exc:
            self.app.notify(
                tr("Legacy reference was retained ({reason}).", reason=self.failure_reason(exc)),
                severity="error",
                markup=False,
            )
            return
        if isinstance(cleared, Mapping) and cleared.get("legacy_cleared") is True:
            self._status(tr("Native SSH binding verified and the legacy Bitwarden server reference was cleared."))
        else:
            self.app.notify(
                tr("Legacy Bitwarden reference was retained; review the server before trying again."),
                severity="warning",
                markup=False,
            )

    def action_roster(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        if needs_app_update(selected, self._format_switch()) and self._refuse_without_access(selected):
            return
        self._selected_vault_id = str(selected.get("vault_id") or "") or None
        self.run_worker(self._load_roster(self._selected_vault_id or ""), group="vault", exclusive=True)

    async def _load_roster(self, vault_id: str) -> None:
        service = self._service()
        if service is None or not vault_id:
            return
        try:
            async with self._busy(tr("Loading the vault's members…")):
                vault = await _invoke(service, "get_vault", vault_id=vault_id)
        except Exception as exc:
            self._report_vault_failure(lambda reason: tr("Could not load vault roster ({reason}).", reason=reason), exc)
            return
        if not self._load_is_current(vault_id):
            return
        roster = vault.get("roster", []) if isinstance(vault, Mapping) else []
        self._roster = [dict(member) for member in roster if isinstance(member, Mapping)]
        self._read_went_through(vault_id)
        self._selected_vault_id = vault_id
        self._table_mode = "roster"
        self._render_roster()
        said = (
            tr("Roster loaded.") if self._role_withholds(vault_id, "grant")
            else tr("Roster loaded. Compare safety numbers before approving a changed identity."))
        said = self._roster_status(said) if self._newer_on() else said
        self._status(said if roster else "")
        if self._nobody_can_be_let_in():
            self._waits_looked_at(vault_id)

    def action_grants(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        if (selected.get("kind") == "personal" or needs_app_update(selected, self._format_switch())) \
                and self._refuse_without_access(selected):
            return
        self.run_worker(
            self._process_grants(
                str(selected.get("vault_id") or ""), terminal_safe(selected.get("name") or tr("Unnamed vault"))),
            group="vault", exclusive=True,
        )

    async def _process_grants(self, vault_id: str, vault_name: str = "") -> None:
        service = self._service()
        if service is None:
            return

        async def approve(entry: Mapping[str, Any], safety_number: str, changed: bool) -> bool:
            return bool(await self.app.push_screen_wait(
                VaultMemberApprovalModal(entry, safety_number, changed, vault_name)
            ))

        try:
            asking = self._grant_questions(vault_name) if self._newer_on() else {}
            async with self._busy(tr('Processing access requests…'), holds_screen=True):
                result = await _invoke(service, "process_grants", vault_id=vault_id, approval=approve, **asking)
        except Exception as exc:
            reason = self.failure_reason(exc)
            if isinstance(exc, VaultNoAccessError):  # a sentence of its own, too long for a notice alone
                self._status(reason)
            else:
                reason = tr("Could not process grants ({reason}).", reason=reason)
            self.app.notify(reason, severity="error", markup=False)
            return
        for run in result if isinstance(result, list) else []:
            if isinstance(run, Mapping):
                for key in ("accepted", "skipped", "pending_confirmation"):
                    learn_people(self.app, run.get(key))
        self._status(self._outcome(grant_summary, result))
        if any(isinstance(run, Mapping) and run.get("accepted") for run in (result if isinstance(result, list) else [])):
            await self._read_after_grants(service, vault_id)
        if nothing_left_to_confirm(result):
            self._read_went_through(vault_id)
            self._waits_looked_at(vault_id)

    async def _read_after_grants(self, service: Any, vault_id: str) -> None:
        """Read again what letting somebody in changed; what the run said stays on the screen.

        A read that fails leaves what was shown, and says nothing of its own.
        """
        async with self._busy(tr("Refreshing the vault…")):
            await self._note_after_change(service)
            if self._table_mode == "roster" and self._selected_vault_id == vault_id:
                await self._read_roster_again(service, vault_id)
        if self._table_mode == "vaults":
            self._render_vaults()
        self._sync_facts()
        self._apply_action_state()
        self._apply_roles()

    async def _read_roster_again(self, service: Any, vault_id: str) -> None:
        """The open member list as it is now, with the cursor on the same person."""
        try:
            vault = await _invoke(service, "get_vault", vault_id=vault_id)
        except Exception as exc:  # noqa: BLE001 - the list on screen stays
            logger.debug("Could not read the members again: %s", type(exc).__name__)
            return
        if self._table_mode != "roster" or self._selected_vault_id != vault_id:
            return
        person = (self._selected_row(self._roster) or {}).get("user_id")
        roster = vault.get("roster", []) if isinstance(vault, Mapping) else []
        self._roster = [dict(member) for member in roster if isinstance(member, Mapping)]
        self._render_roster()
        for row, member in enumerate(self._roster):
            if person is not None and member.get("user_id") == person:
                self.query_one("#vault_table", DataTable).move_cursor(row=row)

    def action_rotate(self) -> None:
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        if self._refuse_without_access(selected):
            return
        if self._newer_on() and self._confirm_key_change(selected):
            return
        vault_id = str(selected.get("vault_id") or "")

        def callback(confirmed: bool) -> None:
            if confirmed:
                self.run_worker(self._rotate(vault_id), group="vault", exclusive=True)

        self._push_naming_first(
            NamingConfirmScreen(
                self._words(tr("Change vault key"), tr("Rotate vault key")),
                Content.assemble(
                    literal(tr("Vault: {name}", name=self._vault_label(selected))), "\n",
                    self._words(
                        tr("Everybody with access gets a new key. The old one stops working."),
                        tr("A new vault key version will replace every current grant."),
                    ),
                ),
                [
                    self._words(
                        tr("Members who wait for access may still have none afterwards."),
                        tr("Pending members may remain ungranted until verified."),
                    ),
                    tr("Open exposures remain until their deployed keys are changed."),
                ],
                self._words("CHANGE", "ROTATE"),  # not-ui: the word to type
                self._words(tr("Change vault key"), tr("Rotate")),
                severity="warning",
                consequences_label=tr("Good to know:"),
            ),
            callback, vault_id,
        )

    async def _rotate(self, vault_id: str) -> None:
        service = self._service()
        if service is None:
            return
        if self._newer_on() and await self._change_key(vault_id):
            return
        try:
            progress = self._words(tr("Changing the vault key…"), tr('Rotating the vault key…'))
            async with self._busy(progress, holds_screen=True):
                result = await _invoke(service, "rotate", vault_id=vault_id)
        except Exception as exc:
            # The reason can be long and name a command: it stays on the screen, a notice would cut it.
            reason = self.failure_reason(exc)
            if key_change_of(exc) is KeyChange.SENT:
                self._status(tr("It is not known whether the vault key was changed ({reason}).", reason=reason))
                self.query_one("#vault_status").scroll_visible(immediate=True)
                return
            self._status(reason if isinstance(exc, VaultNoAccessError) else self._words(
                tr("The vault key was not changed ({reason}).", reason=reason),
                tr("Vault rotation failed ({reason}).", reason=reason),
            ))
            self.query_one("#vault_status").scroll_visible(immediate=True)
            self.app.notify(
                self._words(
                    tr("The vault key was not changed. The reason is at the top of this screen."),
                    tr("The vault key was not rotated. The reason is at the top of this screen."),
                ),
                severity="error", markup=False,
            )
            return
        self._status(self._outcome(rotation_summary, result))
