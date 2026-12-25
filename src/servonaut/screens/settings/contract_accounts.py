"""The accounts section of a provider whose accounts are edited in place.

Such a provider keeps its first account in its config block and more in that
block's ``accounts``. The section adds, edits and removes them in one inline
form and tries the selected one with a connection test that can be cancelled.
A subclass supplies its fields, rules, sentences and check.
"""

from __future__ import annotations

import logging
import re
from typing import Any, List, Optional, Tuple

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.css.query import NoMatches
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, DataTable, Input, LoadingIndicator, Select, Static

from servonaut.i18n import tr
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.settings.accounts import AccountRow, AccountsSection, demo_redaction
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import action_label

logger = logging.getLogger(__name__)

# What the shared section calls the two things demo mode refuses.
_ADDING = "Adding accounts"  # not-ui: a key, the sentences are in refused_in_demo_mode

#: A reason a save is refused: the field it belongs to and the sentence.
FieldProblem = Tuple[str, str]


def split_names(text: str) -> List[str]:
    """Names typed with commas or spaces between them, without repeats."""
    return list(dict.fromkeys(name for name in re.split(r"[,\s]+", text) if name))


class ContractAccountsSection(AccountsSection):
    """Accounts edited in an inline form, with a connection test.

    A subclass sets ``PROVIDER``, declares its own ``BINDINGS`` (the input
    guard reads only the class's own list) and implements the methods below
    that raise ``NotImplementedError``.
    """

    class Saved(Message):
        """The accounts changed and were saved."""

    DEFAULT_CSS = """
    ContractAccountsSection .account-note,
    ContractAccountsSection .account-form,
    ContractAccountsSection .account-test {
        height: auto;
        margin: 1 0 0 0;
        padding: 0 1;
    }
    ContractAccountsSection .account-form,
    ContractAccountsSection .account-test {
        padding: 0 1 1 1;
        border: round $border-blurred;
        background: transparent;
    }
    ContractAccountsSection .account-note,
    ContractAccountsSection .account-form-hint {
        color: $text-muted;
    }
    ContractAccountsSection .account-form-title,
    ContractAccountsSection .account-test-title {
        height: auto;
        color: $text;
        text-style: bold;
        padding: 0 0 1 0;
    }
    ContractAccountsSection .account-form-hint,
    ContractAccountsSection .account-form-error,
    ContractAccountsSection .account-test-text,
    ContractAccountsSection .account-form-actions {
        height: auto;
    }
    ContractAccountsSection .account-form-actions {
        margin: 0;
        border-top: solid $border-blurred;
    }
    ContractAccountsSection .account-form-action {
        width: auto;
        min-width: 10;
        margin: 0 1 0 0;
    }
    ContractAccountsSection .account-form Input,
    ContractAccountsSection .account-form Select {
        width: 1fr;
    }
    ContractAccountsSection .account-test-loading {
        height: 1;
    }
    """

    def __init__(self, *, heading_classes: str = "") -> None:
        super().__init__(heading_classes=heading_classes)
        # The row being edited; None while adding an account.
        self._editing: Optional[AccountRow] = None
        # Raised for every new or dropped test, so a late result is ignored.
        self._test_run = 0
        self._testing = False
        # The accounts as they were before the change being saved.
        self._accounts_before: Optional[List[Any]] = None

    # ------------------------------------------------------------------
    # What a subclass supplies
    # ------------------------------------------------------------------

    def configured(self, config: Any) -> List[Any]:
        """The settings of every account, the first one even when unused."""
        raise NotImplementedError

    def first_is_unused(self, config: Any) -> bool:
        """Whether the first account names nothing to list yet."""
        raise NotImplementedError

    def unused_hint(self) -> str:
        """What to do about an unused first account."""
        raise NotImplementedError

    def field_rows(self) -> ComposeResult:
        """The form's fields below its title."""
        raise NotImplementedError

    def fill_form(self, config: Any, row: Optional[AccountRow]) -> None:
        """Put the account of *row* into the fields; None empties them."""
        raise NotImplementedError

    def form_title(self, label: Optional[str]) -> str:
        """The form's title: adding, or editing the account shown as *label*."""
        raise NotImplementedError

    def first_field(self) -> str:
        """The id of the field that gets the focus."""
        raise NotImplementedError

    def save_account(self, config: Any) -> Optional[FieldProblem]:
        """Save the form into the config, or say what stops it."""
        raise NotImplementedError

    def saved_message(self, label: str) -> str:
        raise NotImplementedError

    def demo_refusal(self, adding: bool) -> str:
        raise NotImplementedError

    async def check_lines(self, settings: Any, config: Any) -> List[str]:
        """Try the account; the sentences that say how it went."""
        raise NotImplementedError

    def forget_unlisted(self, before: List[Any], after: List[Any]) -> None:
        """Drop what is cached about servers no account names any more."""
        raise NotImplementedError

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def _part_id(self, suffix: str) -> str:
        return f"{self.PROVIDER}_{suffix}"

    def action_buttons(self) -> List[Button]:
        p = self.PROVIDER
        return [
            Button(
                action_label(tr("Add account"), "n"), id=f"btn_{p}_account_add",
                variant="primary", classes="accounts-action",
            ),
            Button(
                action_label(tr("Edit"), "e"), id=f"btn_{p}_account_edit",
                classes="accounts-action",
            ),
            Button(
                action_label(tr("Remove"), "d"), id=f"btn_{p}_account_remove",
                variant="error", classes="accounts-action",
            ),
            Button(
                action_label(tr("Test connection"), "t"), id=f"btn_{p}_account_test",
                classes="accounts-action",
            ),
        ]

    def form_rows(self) -> ComposeResult:
        yield Static(self.unused_hint(), id=self._part_id("accounts_hint"), classes="account-note")
        yield self._form()
        yield Vertical(
            Static("", id=self._part_id("test_title"), classes="account-test-title", markup=False),
            LoadingIndicator(id=self._part_id("test_loading"), classes="account-test-loading"),
            Static("", id=self._part_id("test_text"), classes="account-test-text", markup=False),
            Button(
                action_label(tr("Cancel test"), "esc"), id=f"btn_{self.PROVIDER}_test_cancel",
                classes="account-form-action",
            ),
            id=self._part_id("test_result"), classes="account-test",
        )

    def _form(self) -> Widget:
        p = self.PROVIDER
        return Container(
            Static("", id=self._part_id("account_form_title"), classes="account-form-title",
                   markup=False),
            *self.field_rows(),
            Static("", id=self._part_id("account_form_hint"), classes="account-form-hint",
                   markup=False),
            Static("", id=self._part_id("account_form_error"), classes="account-form-error"),
            Horizontal(
                Button(
                    action_label(tr("Save"), "ctrl+s"), id=f"btn_{p}_account_save",
                    variant="primary", classes="account-form-action",
                ),
                Button(
                    action_label(tr("Cancel"), "esc"), id=f"btn_{p}_account_cancel",
                    classes="account-form-action",
                ),
                id=self._part_id("account_form_actions"), classes="account-form-actions",
            ),
            id=self._part_id("account_form"), classes="account-form",
        )

    def on_mount(self) -> None:
        self._part("account_form").display = False
        self._part("test_result").display = False
        super().on_mount()

    def _part(self, suffix: str) -> Widget:
        return self.query_one(f"#{self._part_id(suffix)}")

    # ------------------------------------------------------------------
    # Drawing
    # ------------------------------------------------------------------

    def refresh_accounts(self) -> None:
        super().refresh_accounts()
        config = self.app.config_manager.get()
        self._part("accounts_hint").display = self.first_is_unused(config)

    def refresh_after_demo_toggle(self) -> None:
        """Redraw; the form and a test result name real accounts, so both go."""
        self._close_form()
        self.clear_test()
        super().refresh_after_demo_toggle()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def button_handler(self, button_id: Optional[str]) -> Any:
        p = self.PROVIDER
        return {
            f"btn_{p}_account_test": self._test_selected,
            f"btn_{p}_account_save": self._save_form,
            f"btn_{p}_account_cancel": self.close_open_form,
            f"btn_{p}_test_cancel": self._cancel_test,
        }.get(button_id or "")

    def check_action(self, action: str, parameters: tuple) -> Optional[bool]:
        # From a button or a menu of the open form, a letter would replace the
        # form and lose what was typed.
        letters = (
            ("account_add", ()), ("account_edit", ()), ("account_remove", ()),
            ("press_button", (f"btn_{self.PROVIDER}_account_test",)),
        )
        if (action, parameters) in letters and self._focus_in_form():
            return False
        return super().check_action(action, parameters)

    def _focus_in_form(self) -> bool:
        # No query here: this runs for every key each time the footer refreshes.
        focused = self.screen.focused if self.is_attached else None
        form_id = self._part_id("account_form")
        return focused is not None and any(
            node.id == form_id and node.display for node in focused.ancestors_with_self
        )

    def refused_in_demo_mode(self, what: str) -> bool:
        """As the shared one, with each sentence whole so it can be translated."""
        if demo_redaction(self.app) is None:
            return False
        self.app.notify(
            self.demo_refusal(what == _ADDING), severity="warning", markup=False,
        )
        return True

    def add_account(self) -> None:
        if not self.refused_in_demo_mode(_ADDING):
            self._open_form(None)

    def edit_account(self, row: AccountRow) -> None:
        self._open_form(row)

    def _remove_extra(self, row: AccountRow) -> None:
        self._accounts_before = self.configured(self.app.config_manager.get())
        super()._remove_extra(row)

    def accounts_changed(self, message: str) -> None:
        # An open form or a test result may belong to an account that moved.
        self._close_form()
        self.clear_test()
        before, self._accounts_before = self._accounts_before, None
        if before is not None:
            self.forget_unlisted(before, self.configured(self.app.config_manager.get()))
        super().accounts_changed(message)
        self.post_message(self.Saved())

    def account_at(self, config: Any, row: AccountRow) -> Any:
        """The settings behind a table row."""
        return self.configured(config)[0 if row.index is None else row.index + 1]

    # ------------------------------------------------------------------
    # Connection test
    # ------------------------------------------------------------------

    def _test_selected(self) -> None:
        row = self.selected_row()
        if row is None:
            self.app.notify(tr("Select an account to test"), severity="warning", markup=False)
            return
        config = self.app.config_manager.get()
        self._test_run += 1
        self._testing = True
        label = shown_label(self.app, row.label)
        area = self._part("test_result")
        area.display = True
        self.query_one(f"#{self._part_id('test_title')}", Static).update(
            tr("Connection test: {account}", account=label)
        )
        self.query_one(f"#{self._part_id('test_text')}", Static).update(
            tr("Testing the connection of {account}…", account=label)
        )
        self._show_running(True)
        self.run_worker(
            self._run_test(self.account_at(config, row), config, self._test_run),
            group=self._part_id("test"), exclusive=True, exit_on_error=False,
        )
        self.call_after_refresh(area.scroll_visible, animate=False, immediate=True)

    async def _run_test(self, settings: Any, config: Any, run: int) -> None:
        try:
            lines = await self.check_lines(settings, config)
        except Exception as exc:  # noqa: BLE001 - a test reports, it never crashes
            logger.warning(
                "The %s connection test failed: %s", self.PROVIDER, type(exc).__name__,
            )
            lines = [tr("The connection test could not be run.")]
        if run != self._test_run or not self.is_attached:
            return
        self._testing = False
        self._show_running(False)
        self.query_one(f"#{self._part_id('test_text')}", Static).update("\n".join(lines))
        self.call_after_refresh(
            self._part("test_result").scroll_visible, animate=False, immediate=True,
        )

    def _show_running(self, running: bool) -> None:
        self._part("test_loading").display = running
        cancel = self.query_one(f"#btn_{self.PROVIDER}_test_cancel", Button)
        if not running and self.screen.focused is cancel:
            self.query_one(DataTable).focus()
        cancel.display = running

    def _cancel_test(self) -> None:
        self.clear_test()
        self.query_one(DataTable).focus()

    def clear_test(self) -> None:
        """Drop a shown or running test."""
        self._test_run += 1
        self._testing = False
        try:
            self.workers.cancel_group(self, self._part_id("test"))
            self._part("test_result").display = False
            for suffix in ("test_text", "test_title"):
                self.query_one(f"#{self._part_id(suffix)}", Static).update("")
        except NoMatches:  # not mounted yet (demo toggle during start-up)
            return

    # ------------------------------------------------------------------
    # Form
    # ------------------------------------------------------------------

    def _open_form(self, row: Optional[AccountRow]) -> None:
        config = self.app.config_manager.get()
        self._editing = row
        label = None if row is None else shown_label(self.app, row.label)
        self.query_one(f"#{self._part_id('account_form_title')}", Static).update(
            self.form_title(label)
        )
        self.fill_form(config, row)
        self._set_error("")
        form = self._part("account_form")
        form.display = True
        self.query_one(f"#{self.first_field()}").focus()
        # The form is laid out only now, so focusing could not scroll to it.
        self.call_after_refresh(form.scroll_visible, animate=False, top=True, immediate=True)

    def set_hint(self, text: str) -> None:
        self.query_one(f"#{self._part_id('account_form_hint')}", Static).update(text)

    def close_open_form(self) -> bool:
        """Escape: close the form, else stop a running test; False when neither."""
        if self._part("account_form").display:
            self._close_form()
            self.query_one(DataTable).focus()
            return True
        if self._testing:
            self._cancel_test()
            return True
        return False

    def _close_form(self) -> None:
        """Hide the form and empty it, so no real value lingers off screen."""
        self._editing = None
        try:
            form = self._part("account_form")
        except NoMatches:  # not mounted yet (demo toggle during start-up)
            return
        form.display = False
        for field in form.query(Input):
            field.value = ""
            field.placeholder = ""
        for select in form.query(Select):
            select.value = Select.NULL
        self.query_one(f"#{self._part_id('account_form_title')}", Static).update("")
        self._set_error("")

    def _set_error(self, message: str, field_id: Optional[str] = None) -> None:
        for widget in self.query(".field-error"):
            widget.remove_class("field-error")
        error = self.query_one(f"#{self._part_id('account_form_error')}", Static)
        # Coloured here: the app's own text colour wins over a widget's rule.
        error.update(literal(message, "$text-error"))
        error.display = bool(message)
        if not field_id:
            return
        form = self._part("account_form")
        field = self.query_one(f"#{field_id}")
        row = field
        while row.parent is not form:
            row = row.parent
        # Right below the field: the end of the form may be out of sight.
        form.move_child(error, after=row)
        field.add_class("field-error")
        # One scroll, to the reason: the field just above it comes along.
        field.focus(scroll_visible=False)
        self.call_after_refresh(error.scroll_visible, animate=False, immediate=True)

    def _save_form(self) -> None:
        config = self.app.config_manager.get()
        before = self.configured(config)
        problem = self.save_account(config)
        if problem is not None:
            self._set_error(problem[1], problem[0])
            return
        self._accounts_before = before
        accounts = self.configured(self.app.config_manager.get())
        row = self._editing
        # A new account is the last one.
        position = -1 if row is None else 0 if row.primary else row.index + 1
        label = accounts[position].ref.label
        self.query_one(DataTable).focus()
        self.accounts_changed(self.saved_message(shown_label(self.app, label)))

    def editing_row(self) -> Optional[AccountRow]:
        return self._editing
