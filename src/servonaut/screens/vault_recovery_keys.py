"""The dialogs of a vault's recovery keys: the label, the new key and the removal."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Static

from servonaut.i18n import tr, trn
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens.vault_first_recipients import NamingConfirmScreen
from servonaut.screens.vault import VaultRecoveryConfirmModal
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.recovery_keys import MAX_LABEL_LENGTH, check_label
from servonaut.utils.markup import literal
from servonaut.utils.vault_demo import keep_typed, sync_prefill
from servonaut.widgets.action_button import action_label
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader

#: Gives a name as it may be shown now, so that a demo toggle redraws it.
Name = Callable[[], str]


async def answer_of(app: Any, dialog: Any) -> Any:
    """Show *dialog* and wait for its answer; work that is stopped closes it unanswered."""
    answered: asyncio.Future[Any] = asyncio.get_running_loop().create_future()

    def close(value: Any) -> None:
        if not answered.done():
            answered.set_result(value)

    try:
        app.push_screen(dialog, close)
        return await answered
    finally:
        if not answered.done() or answered.cancelled():
            dialog.dismiss_when_shown(None)


class VaultRecoveryLabelModal(CloseWhenShownMixin, ButtonKeysMixin, ModalScreen[Optional[str]]):
    """Ask where the new recovery key will be kept; nothing is made yet."""

    DEFAULT_CLASSES = "dialog-screen"
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "press_button('vault_key_label_cancel')", tr("Cancel"), show=False)]

    def __init__(
        self, vault: Name, *, prefill: str = "", cancel: str = "", cancel_hint: str = "",
    ) -> None:
        """*prefill* fills the field in; *cancel* and *cancel_hint* say what leaving means here."""
        super().__init__()
        self._vault = vault
        self._prefill, self._cancel_words, self._cancel_hint = prefill, cancel, cancel_hint

    def _heading_text(self) -> Content:
        return literal(tr("New recovery key for “{vault}”", vault=self._vault()))

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(self._heading_text(), id="vault_key_label_heading"),
            body=DialogBody(
                Static(tr("Give it a label that says where you will keep it. The label is shown whenever Servonaut "
                          "asks about this key.")),
                Static(tr("1 to 100 characters. Nothing is made until the next step.")),
                Input(self._prefill, max_length=MAX_LABEL_LENGTH, id="vault_key_label"),
                *([Static(self._cancel_hint, id="vault_key_label_hint", markup=False)] if self._cancel_hint else []),
            ),
            actions=DialogActions(
                Button(action_label(self._cancel_words or tr("Cancel"), "esc"), id="vault_key_label_cancel"),
                Button(tr("Continue"), id="vault_key_label_continue", disabled=self._checked(self._prefill) is None),
            ),
            id="vault_key_label_modal",
        )

    def on_mount(self) -> None:
        sync_prefill(self.app, self.query_one("#vault_key_label", Input), self._prefill)
        self.query_one("#vault_key_label", Input).focus()

    def _label(self) -> Optional[str]:
        """The typed label, where the service would take it."""
        return self._checked(self.query_one("#vault_key_label", Input).value)

    @staticmethod
    def _checked(typed: str) -> Optional[str]:
        label = typed.strip()
        try:
            check_label(label)
        except VaultUserError:
            return None
        return label

    def on_input_changed(self, event: Input.Changed) -> None:
        # A filled-in label is announced as a change, also while the dialog opens or closes.
        for button in self.query("#vault_key_label_continue").results(Button):
            button.disabled = self._label() is None

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        if self._label() is not None:
            keep_typed(self.app, self._label())
            self.dismiss(self._label())

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        label = self._label() if event.button.id == "vault_key_label_continue" else None
        if label is not None:
            keep_typed(self.app, label)
        self.dismiss(label)

    def refresh_after_demo_toggle(self) -> None:
        self.query_one("#vault_key_label_heading", Static).update(self._heading_text())
        sync_prefill(self.app, self.query_one("#vault_key_label", Input), self._prefill)


class NewRecoveryKeyModal(CloseWhenShownMixin, VaultRecoveryConfirmModal):
    """The new key of a vault, with what to write on its sheet."""

    # What is typed goes into the first field. Enter in an empty field confirms nothing.
    AUTO_FOCUS = "#vault_recovery_confirm_modal Input"

    def __init__(
        self, printed: str, *, vault: Name, label: Name, key: Name, cancel: str = "", cancel_hint: str = "",
    ) -> None:
        self._vault_name, self._label_name, self._key_id = vault, label, key
        super().__init__(
            printed,
            heading=tr("[bold]New vault recovery key: write it down now, it is shown only once.[/bold]"),
            sheet=self._sheet_words(),
            cancel_hint=cancel_hint or tr("Cancel: no key is made. This one is worthless then."),
            cancel=cancel,
            confirm=tr("I have kept it"),
        )

    def _sheet_words(self) -> str:
        return tr("Write on the sheet: {vault} · {label} · {key}, then the key:",
                  vault=self._vault_name(), label=self._label_name(), key=self._key_id())

    def refresh_after_demo_toggle(self) -> None:
        self._sheet = self._sheet_words()
        self.query_one("#vault_recovery_sheet", Static).update(self._sheet)


class RemoveRecoveryKeyScreen(NamingConfirmScreen):
    """Removing a recovery key, confirmed by typing a word."""

    def __init__(self, *, vault: Name, label: Name, key: Name, others: Optional[int]) -> None:
        def described() -> Content:
            lines = [tr("“{label}” ({key}) of “{vault}”.", label=label(), key=key(), vault=vault())]
            if others == 0:
                lines.append(tr("No recovery key will open this vault afterwards."))
            elif others is None:
                lines.append(tr("Another recovery key stays listed."))
            else:
                lines.append(trn(
                    "{count} other recovery key still opens this vault.",
                    "{count} other recovery keys still open this vault.", count=others))
            return literal("\n".join(lines))

        super().__init__(
            tr("Remove recovery key"), described(),
            [tr("make the printed key worthless for good"),
             tr("change the vault key right after: that is what locks the old key out")],
            "REMOVE",  # not-ui: the word to type
            tr("Remove and change vault key"), severity="danger", description_on_demo_toggle=described,
        )
