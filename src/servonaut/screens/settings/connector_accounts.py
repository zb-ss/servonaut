"""The accounts of one connector: the list, the form, removal and the test.

A test starts the connector in a process of its own with a folder that is
deleted afterwards, so it saves nothing. Every text a connector or its
manifest gives is shown literally, and in demo mode not at all where it could
name an account or an address.
"""

from __future__ import annotations

import asyncio
import logging
import os
import tempfile
import time
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, FrozenSet, List, Optional, Tuple

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.css.query import NoMatches
from textual.widgets import Button, DataTable, Input, LoadingIndicator, Static, Switch

from servonaut.config.accounts import label_problem
from servonaut.config.schema import ConnectorAccount, ConnectorProviderConfig
from servonaut.connectors import accounts as connector_accounts
from servonaut.connectors.launch import LaunchError, build_spec
from servonaut.connectors.limits import limits_from
from servonaut.connectors.manifest import Manifest, ManifestError
from servonaut.connectors.store import Record, StoreError, new_uid, release_problem
from servonaut.i18n import tr, trn
from servonaut.providers.contract import ErrorCode, ProviderError, check_listing
from servonaut.screens._fleet_load import format_ago
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.settings.accounts import (
    AccountRow,
    AccountsSection,
    demo_redaction,
    rebuild_accounts,
    refresh_provider_fleet,
    taken_labels,
)
from servonaut.screens.settings.connector_form import AccountFields, Checked, Problem, check
from servonaut.screens.settings.forms import setting_row
from servonaut.utils.markup import cell, inert_text, literal
from servonaut.widgets.action_button import action_label

if TYPE_CHECKING:
    from servonaut.connectors.market.gate import Verdict

logger = logging.getLogger(__name__)

_TEST_GROUP = "connector_test"
# Below this width of the section the address column is left out.
_ADDRESS_COLUMN_MIN_WIDTH = 70
# Problems of one tested page that are worth a line each.
_TEST_PROBLEMS_SHOWN = 3
_LETTER_ACTIONS = ("account_add", "account_edit", "account_remove", "account_test")


@dataclass(frozen=True)
class TypedForm:
    """What a person changed in an open account form, to put it back.

    ``values`` may hold passwords and tokens, so it is left out of the repr.
    """

    uid: Optional[str]  # None: a new account
    label: str
    values: Dict[str, Any] = field(repr=False)
    secrets: FrozenSet[str] = frozenset()  # keys of ``values`` typed as secrets
    removing: FrozenSet[str] = frozenset()


# What ``restore_form`` could put back.
RESTORED, PARTLY, ACCOUNT_GONE, UNUSABLE = "all", "partly", "gone", "unusable"


def failure_words(code: Optional[ErrorCode]) -> str:
    """A few words for why a connector could not do what was asked."""
    words = {
        ErrorCode.AUTH_FAILED: tr("Sign-in failed"),
        ErrorCode.PERMISSION_DENIED: tr("Not allowed"),
        ErrorCode.RATE_LIMITED: tr("Too many requests"),
        ErrorCode.INVALID_SETTINGS: tr("Check the settings"),
        ErrorCode.PROVIDER_UNAVAILABLE: tr("No answer"),
    }
    return words.get(code, tr("Failed"))


def _error_code(error: Any) -> Optional[ErrorCode]:
    """The code of a listing's error, also when it is wrapped as no answer."""
    for item in (error, getattr(error, "__cause__", None)):
        code = getattr(item, "code", None)
        if isinstance(code, ErrorCode):
            return code
    return None


def _state_words(state: str) -> str:
    """Why an account can't be used, from ``account_state``'s code."""
    words = {
        "switched_off": tr("off"),
        "label_invalid": tr("check the label"),
        "setting_invalid": tr("check the settings"),
    }
    return words.get(state, tr("unavailable"))


def _servers(count: int) -> str:
    return trn("{count} server", "{count} servers", count=count)


def _list_verdict(record: Record) -> Optional["Verdict"]:
    """The signed list's word on an install from it; None for any other."""
    if record.install is None:
        return None
    from servonaut.connectors.market import gate

    return gate.verdict_of(connector_accounts.default_root(), record, int(time.time()))


class ConnectorAccountsSection(AccountsSection):
    """The accounts of one connector family."""

    HEADING = tr("Accounts")

    # Repeats the base keys: the input guard reads only the host class's own list.
    BINDINGS = [
        Binding("n", "account_add", tr("Add"), show=False),
        Binding("e", "account_edit", tr("Edit"), show=False),
        Binding("d", "account_remove", tr("Remove"), show=False),
        Binding("t", "account_test", tr("Test connection"), show=False),
        Binding("ctrl+s", "account_save", tr("Save"), show=False),
    ]

    DEFAULT_CSS = """
    ConnectorAccountsSection .connector-account-fields,
    ConnectorAccountsSection .connector-test,
    ConnectorAccountsSection .connector-form-actions {
        height: auto;
        margin: 1 0 0 0;
        padding: 0 1;
    }
    ConnectorAccountsSection .connector-saved {
        height: auto;
    }
    ConnectorAccountsSection .connector-test-cancel {
        width: auto;
        min-width: 10;
        margin: 1 0 0 0;
    }
    ConnectorAccountsSection .connector-title {
        height: auto;
        text-style: bold;
        padding: 0 0 1 0;
    }
    ConnectorAccountsSection .connector-help,
    ConnectorAccountsSection .connector-warning,
    ConnectorAccountsSection .connector-error,
    ConnectorAccountsSection .connector-test-text {
        height: auto;
    }
    ConnectorAccountsSection .connector-help,
    ConnectorAccountsSection .connector-warning {
        padding: 0 0 0 1;
    }
    ConnectorAccountsSection .connector-account-fields Input,
    ConnectorAccountsSection .connector-account-fields Select {
        width: 1fr;
    }
    ConnectorAccountsSection .connector-form-action {
        width: auto;
        min-width: 10;
        margin: 0 1 0 0;
    }
    ConnectorAccountsSection LoadingIndicator {
        height: 1;
    }
    """

    def __init__(
        self, family: str, title: str, manifest: Optional[Manifest], *,
        can_start: bool, heading_classes: str = "",
    ) -> None:
        """*manifest* None: the connector can't be used; accounts can only be removed.

        *title* is the name shown; *can_start* False also hides Add, Edit and Test.
        """
        self.PROVIDER = f"connector_{family}"
        super().__init__(heading_classes=heading_classes)
        self._family = family
        self._title = title
        self._can_use = manifest is not None and can_start
        self._fields = AccountFields(self.PROVIDER, manifest) if self._can_use else None
        self._address = None if manifest is None else next(
            (s for kind in ("url", "text") for s in manifest.settings if s.kind == kind), None,
        )
        # The uid being edited; None while adding.
        self._editing: Optional[str] = None
        # What the open form held when it was filled.
        self._filled: Optional[TypedForm] = None
        # Raised for every new or dropped test, so a late result is ignored.
        self._test_run = 0
        self._test_began: Optional[float] = None
        self._test_timer: Any = None
        self._focus_before_test: Any = None
        # Listings of this page's own saves that have not ended.
        self._listing = 0
        self._with_address = True

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def _part(self, name: str) -> str:
        return f"{self.PROVIDER}_{name}"

    def _button_id(self, name: str) -> str:
        return f"btn_{self.PROVIDER}_account_{name}"

    @property
    def form_save_id(self) -> str:
        return self._button_id("save")

    def action_buttons(self) -> List[Button]:
        def button(name: str, label: str, key: str, **options: Any) -> Button:
            return Button(
                action_label(label, key), id=self._button_id(name),
                classes="accounts-action", **options,
            )

        remove = button("remove", tr("Remove"), "d", variant="error")
        if not self._can_use:
            return [remove]
        return [
            button("add", tr("Add account"), "n", variant="primary"),
            button("edit", tr("Edit"), "e"),
            button("test", tr("Test connection"), "t"),
            remove,
        ]

    def form_rows(self) -> ComposeResult:
        yield LoadingIndicator(id=self._part("listing"))
        if self._fields is not None:
            yield Container(
                Static("", id=self._part("form_title"), classes="connector-title", markup=False),
                *self._fields.widgets(),
                *self._proxy_rows(),
                Static("", id=self._part("form_error"), classes="connector-error"),
                id=self._part("form"), classes="connector-account-fields",
            )
        yield Vertical(
            Static("", id=self._part("test_title"), classes="connector-title"),
            LoadingIndicator(id=self._part("test_loading")),
            Static("", id=self._part("test_text"), classes="connector-test-text"),
            Button(
                action_label(tr("Cancel"), "esc"), id=self._button_id("test_cancel"),
                classes="connector-test-cancel",
            ),
            id=self._part("test_result"), classes="connector-test",
        )
        if self._fields is not None:
            yield Horizontal(
                *(
                    Button(
                        action_label(label, key) if key else label, id=self._button_id(name),
                        classes="connector-form-action", variant=variant,
                    )
                    for name, label, key, variant in (
                        ("save", tr("Save"), "ctrl+s", "primary"),
                        ("form_test", tr("Test connection"), "", "default"),
                        ("cancel", tr("Cancel"), "esc", "default"),
                    )
                ),
                id=self._part("form_actions"), classes="connector-form-actions",
            )

    def _proxy_rows(self) -> List[Any]:
        row = setting_row(tr("Pass the proxy password"), Switch(value=False, id=self._part("proxy")))
        row.id = self._part("proxy_row")
        hint = Static(
            literal(tr("Your proxy address holds a user name or password. "
                       "The connector gets it only when this is on."), "dim"),
            id=self._part("proxy_help"), classes="connector-help",
        )
        return [row, hint]

    def on_mount(self) -> None:
        for name in ("form", "form_actions"):
            for widget in self.query(f"#{self._part(name)}"):
                widget.display = False
        self.query_one(f"#{self._part('test_result')}").display = False
        self.query_one(f"#{self._part('listing')}").display = False
        self.query_one(f"#{self._button_id('test_cancel')}").display = False
        # This section has no help text, so its line would only be a gap.
        self.query_one(".accounts-help").display = False
        super().on_mount()

    # ------------------------------------------------------------------
    # The table
    # ------------------------------------------------------------------

    def _section(self, config: Any) -> Optional[ConnectorProviderConfig]:
        sections = config.connectors.providers
        return next((item for item in sections if item.family == self._family), None)

    def _accounts(self, config: Any) -> List[ConnectorAccount]:
        section = self._section(config)
        return list(section.accounts) if section is not None else []

    def rows(self, config: Any) -> List[AccountRow]:
        return [
            AccountRow(account.label.strip() or f"#{index + 1}", index)
            for index, account in enumerate(self._accounts(config))
        ]

    def refresh_accounts(self) -> None:
        config = self.app.config_manager.get()
        table = self.query_one(DataTable)
        cursor = table.cursor_row
        table.clear(columns=True)
        address = self._address if self._with_address else None
        headings = [tr("Label")]
        if address is not None:
            headings.append(address.label)
        headings.append(tr("Status"))
        table.add_columns(*(Text(inert_text(heading)) for heading in headings))
        accounts = self._accounts(config)
        self._rows = self.rows(config)
        problems: List[str] = []
        for row, account in zip(self._rows, accounts):
            status, problem = self._status(config, account)
            shown = shown_label(self.app, row.label)
            cells = [shown, status]
            if address is not None:
                cells.insert(1, self._redacted_address(account))
            table.add_row(*(cell(value) for value in cells))
            if problem:
                problems.append(tr("{account}: {problem}", account=shown, problem=problem))
        if 0 < cursor < table.row_count:
            table.move_cursor(row=cursor)
        table.display = bool(self._rows)
        for name in ("edit", "test", "remove"):
            for button in self.query(f"#{self._button_id(name)}"):
                button.display = bool(self._rows)
        lines = self.query_one(f"#{self.PROVIDER}_accounts_problems", Static)
        lines.update(literal("\n".join(f"• {line}" for line in problems)))
        lines.display = bool(problems)

    def _redacted_address(self, account: ConnectorAccount) -> str:
        value = account.settings.get(self._address.key)
        if not isinstance(value, str):
            return ""
        redaction = demo_redaction(self.app)
        return redaction.redact_identifier(value) if redaction and value else value

    def _status(self, config: Any, account: ConnectorAccount) -> Tuple[str, str]:
        """A few words for the table and the sentence listed under it."""
        section = self._section(config)
        if section is not None and not section.enabled:
            return tr("off"), ""
        if not self._can_use:
            return tr("unavailable"), ""
        if self._listing:
            return tr("listing…"), ""
        state = connector_accounts.account_state(config, self._family, account.uid)
        if state != "ready":
            return _state_words(state), self._start_problem(state, account)
        service = self._service(account)
        if service is None:
            return tr("not listed yet"), ""
        return self._listed(service)

    def _start_problem(self, state: str, account: ConnectorAccount) -> str:
        """Which setting is wrong; in demo mode no sentence that names things."""
        if state != "setting_invalid" or demo_redaction(self.app) is not None:
            return ""
        try:
            connector_accounts.spec_for(self._family, account.uid)
        except (LaunchError, StoreError) as exc:
            return str(exc)
        return ""

    def _service(self, account: ConnectorAccount) -> Any:
        inventory = getattr(self.app, "provider_inventory", None)
        fleet = inventory(self._family) if callable(inventory) else None
        label = account.label.strip()
        if fleet is None or not label:
            return None
        binding = fleet.binding(label)
        return None if binding is None else binding.service

    def _listed(self, service: Any) -> Tuple[str, str]:
        error = getattr(service, "last_fetch_exception", None)
        partial = getattr(service, "last_fetch_partial", False) is True
        message = getattr(service, "last_fetch_error", None) or ""
        if demo_redaction(self.app) is not None:
            message = ""
        if error is not None:
            return failure_words(_error_code(error)), message
        if not service.has_cached_instances():
            return (tr("incomplete"), message) if partial else (tr("not listed yet"), "")
        parts = [_servers(len(service.get_cached_instances()))]
        if partial:
            parts.append(tr("incomplete"))
        else:
            listed_at = service.listed_at()
            if listed_at is not None:
                age = datetime.now(listed_at.tzinfo) - listed_at
                parts.append(format_ago(age.total_seconds()))
        return " · ".join(parts), message if partial else ""

    def on_resize(self) -> None:
        with_address = self.size.width >= _ADDRESS_COLUMN_MIN_WIDTH
        if with_address != self._with_address and self.query(DataTable):
            self._with_address = with_address
            self.refresh_accounts()

    def refresh_after_demo_toggle(self) -> None:
        """Redraw; the form and a test result name real things, so both go."""
        was_open = (
            self._fields is not None and bool(self.query(f"#{self._part('form')}"))
            and self._form().display
        )
        lost_focus = was_open and (self.screen.focused is None or self._focus_in_form())
        self._close_form()
        self.clear_test()
        super().refresh_after_demo_toggle()
        if lost_focus:
            self.call_after_refresh(self._focus_accounts)
        if was_open:
            self.app.notify(
                tr("The account form was closed for demo mode. Nothing was saved."),
                severity="warning", markup=False,
            )

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def button_handler(self, button_id: Optional[str]) -> Any:
        if self._fields is not None:
            key = self._fields.key_of_drop_button(button_id or "")
            if key is not None:
                return partial(self._toggle_removal, key)
        return {
            self._button_id("test"): self._test_selected,
            self._button_id("save"): self._save_form,
            self._button_id("form_test"): self._test_form,
            self._button_id("cancel"): self.close_open_form,
            self._button_id("test_cancel"): self.cancel_test,
        }.get(button_id or "")

    def action_account_test(self) -> None:
        self.action_press_button(self._button_id("test"))

    def action_account_save(self) -> None:
        self.action_press_button(self._button_id("save"))

    def check_action(self, action: str, parameters: tuple) -> Optional[bool]:
        # From a button of the open form, a letter would replace the form and
        # lose what was typed.
        if action in _LETTER_ACTIONS and self._focus_in_form():
            return False
        return super().check_action(action, parameters)

    def _focus_in_form(self) -> bool:
        # No query here: this runs for every key each time the footer refreshes.
        focused = self.screen.focused if self.is_attached else None
        parts = (self._part("form"), self._part("form_actions"))
        return focused is not None and any(
            node.id in parts and node.display for node in focused.ancestors_with_self
        )

    def add_account(self) -> None:
        if demo_redaction(self.app) is None:
            self._open_form(None)
            return
        self.app.notify(
            tr("Adding accounts is disabled in demo mode — the form would show the real "
               "account names. Press ctrl+shift+d to turn demo mode off."),
            severity="warning", markup=False,
        )

    def edit_account(self, row: AccountRow) -> None:
        accounts = self._accounts(self.app.config_manager.get())
        if row.index is not None and row.index < len(accounts):
            self._open_form(accounts[row.index])

    def _remove_selected(self) -> None:
        from servonaut.screens.memory import SimpleConfirmModal

        row = self.selected_row()
        accounts = self._accounts(self.app.config_manager.get())
        if row is None or row.index is None or row.index >= len(accounts):
            self.app.notify(tr("Select an account to remove"), severity="warning", markup=False)
            return
        account = accounts[row.index]
        shown = shown_label(self.app, row.label)
        question = tr(
            "Remove the {provider} account {name}?", provider=self._title, name=shown,
        )
        effect = tr(
            "Its servers leave the server list. Nothing changes at {provider}.",
            provider=self._title,
        )

        def _confirmed(confirmed: Optional[bool]) -> None:
            if confirmed:
                self._remove(account, shown)

        self.app.push_screen(SimpleConfirmModal(literal(f"{question}\n\n{effect}")), _confirmed)

    def _remove(self, account: ConnectorAccount, shown: str) -> None:
        # The list may have changed while the question was open.
        config = self._saved_config()
        if config is None:
            return
        accounts = self._accounts(config)
        kept = [a for a in accounts if (a.uid, a.label) != (account.uid, account.label)]
        if len(kept) == len(accounts):
            self.app.notify(tr("That account no longer exists"), severity="error", markup=False)
            self.refresh_accounts()
            return
        before = connector_accounts.account_snapshot(config)
        self._write(config, accounts=kept)
        connector_accounts.forget_unlisted(
            before, connector_accounts.account_snapshot(self.app.config_manager.get()),
        )
        self.accounts_changed(tr(
            "Removed {provider} account '{name}'", provider=self._title, name=shown,
        ))

    # ------------------------------------------------------------------
    # Saving
    # ------------------------------------------------------------------

    def _write(self, config: Any, **changes: Any) -> None:
        """Save this family's section with *changes*; everything else stays."""
        providers = list(config.connectors.providers)
        section = self._section(config)
        if section is None:
            providers.append(ConnectorProviderConfig(family=self._family, **changes))
        else:
            providers[providers.index(section)] = replace(section, **changes)
        self.app.config_manager.update(
            connectors=replace(config.connectors, providers=providers)
        )

    def _saved_config(self) -> Optional[Any]:
        """The config with the connectors as saved; None, said, when they can't be read."""
        manager = self.app.config_manager
        if manager.refresh_connectors():
            return manager.get()
        self.app.notify(
            # TRANSLATORS: {panel} is the title of a settings page
            tr(
                "Could not save {panel} settings: the settings file can't be read.",
                panel=self._title,
            ),
            severity="error",
            markup=False,
        )
        return None

    def set_enabled(self, enabled: bool) -> None:
        """Switch every account of this connector on or off.

        Raises:
            OSError: The settings file can't be read.
        """
        manager = self.app.config_manager
        if not manager.refresh_connectors():
            raise OSError(tr("the settings file can't be read"))
        self._write(manager.get(), enabled=enabled)
        self._list_again()

    def accounts_changed(self, message: str) -> None:
        self._close_form()
        self.clear_test()
        self._list_again()
        self.app.notify(message, severity="information", markup=False)

    def _list_again(self) -> None:
        """Move the app to the saved accounts and list their servers."""
        if rebuild_accounts(self.app):
            self._listing += 1
            refresh_provider_fleet(self.app, self._family, done=self._listed_again)
        self._show_listing()

    def _listed_again(self) -> None:
        self._listing = max(self._listing - 1, 0)
        if self.is_attached and self.query(DataTable):
            self._show_listing()

    def _show_listing(self) -> None:
        self.query_one(f"#{self._part('listing')}").display = bool(self._listing)
        self.refresh_accounts()

    # ------------------------------------------------------------------
    # Form
    # ------------------------------------------------------------------

    def _form(self) -> Container:
        return self.query_one(f"#{self._part('form')}", Container)

    def _open_form(self, account: Optional[ConnectorAccount]) -> None:
        if self._fields is None:
            return
        self.clear_test()
        config = self.app.config_manager.get()
        self._editing = None if account is None else account.uid
        form = self._form()
        self._fields.fill(form, account, "" if account is None else account.label)
        self.query_one(f"#{self._part('proxy')}", Switch).value = (
            account is not None and account.allow_proxy_password
        )
        show_proxy = self._asks_about_proxy(config, account)
        for name in ("proxy_row", "proxy_help"):
            self.query_one(f"#{self._part(name)}").display = show_proxy
        title = (
            tr("Add an account") if account is None
            else tr("Edit the account {label}", label=account.label)
        )
        self.query_one(f"#{self._part('form_title')}", Static).update(title)
        self._set_error("")
        self._filled = self._form_values(form)
        form.display = True
        self.query_one(f"#{self._part('form_actions')}").display = True
        self.query_one(f"#{self._fields.label_id}", Input).focus()
        # The form is laid out only now, so focusing could not scroll to it.
        self.call_after_refresh(form.scroll_visible, animate=False, top=True, immediate=True)

    def _form_values(self, form: Container) -> TypedForm:
        """What the form holds now."""
        label = self.query_one(f"#{self._fields.label_id}", Input).value
        return TypedForm(self._editing, label, self._fields.read(form))

    def typed_form(self) -> Optional[TypedForm]:
        """What the person changed in the open form, None when nothing."""
        if self._fields is None or not self.is_attached or self._filled is None:
            return None
        if not self.query(f"#{self._part('form')}") or not self._form().display:
            return None
        now = self._form_values(self._form())
        values = {
            key: value for key, value in now.values.items()
            if value != self._filled.values.get(key)
        }
        removing = frozenset(self._fields.removing)
        if not values and not removing and now.label == self._filled.label:
            return None
        secrets = frozenset(
            item.key for item in self._fields.manifest.settings if item.kind == "secret"
        )
        return TypedForm(now.uid, now.label, values, secrets & values.keys(), removing)

    def restore_form(self, typed: TypedForm) -> str:
        """Open the form again with what was typed, and say how much fitted."""
        if self._fields is None:
            return UNUSABLE
        config = self.app.config_manager.get()
        account = next((a for a in self._accounts(config) if a.uid == typed.uid), None)
        if typed.uid is not None and account is None:
            return ACCOUNT_GONE
        self._open_form(account)
        form = self._form()
        self.query_one(f"#{self._fields.label_id}", Input).value = typed.label
        settings = {item.key: item for item in self._fields.manifest.settings}
        result = RESTORED
        for key, value in typed.values.items():
            setting = settings.get(key)
            if setting is None or not self._fits(setting, value, key in typed.secrets):
                result = PARTLY
                continue
            form.query_one(f"#{self._fields.field_id(key)}").value = value
        for key in typed.removing:
            setting = settings.get(key)
            if (
                setting is not None and setting.kind == "secret" and not setting.required
                and account is not None and account.settings.get(key)
            ):
                self._fields.set_removing(form, key, True)
            else:
                result = PARTLY
        return result

    @staticmethod
    def _fits(setting: Any, value: Any, was_secret: bool) -> bool:
        """Whether *value* can go back into the field *setting* has now."""
        if was_secret and setting.kind != "secret":
            return False  # it would be shown as plain text
        if isinstance(value, bool) != (setting.kind == "bool"):
            return False
        return setting.kind != "choice" or not value or value in setting.choices

    def start_add(self) -> None:
        """Open the form for a new account, as Add does."""
        if self._can_use:
            self.add_account()

    @staticmethod
    def _asks_about_proxy(config: Any, account: Optional[ConnectorAccount]) -> bool:
        """Whether the proxy password switch means anything on this computer."""
        if account is not None and account.allow_proxy_password:
            return True
        if not limits_from(config).pass_proxy_settings:
            return False
        return any(
            "@" in value for name, value in os.environ.items()
            if name.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
        )

    def close_open_form(self) -> bool:
        """Escape and Cancel: end a running test, else close the form."""
        if self._test_began is not None:
            self.cancel_test()
            return True
        if self._fields is None or not self._form().display:
            return False
        self._close_form()
        self._focus_accounts()
        return True

    def _focus_accounts(self) -> None:
        """The list of accounts, or with none yet the button that adds one."""
        table = self.query_one(DataTable)
        if table.display:
            table.focus()
        else:
            self.query_one(f"#{self._button_id('add')}", Button).focus()

    def _close_form(self) -> None:
        """Hide the form and empty it, so no real name lingers off screen."""
        self._editing = None
        if self._fields is None or not self.query(f"#{self._part('form')}"):
            return
        form = self._form()
        if form.display:
            self.clear_test()
        form.display = False
        self.query_one(f"#{self._part('form_actions')}").display = False
        self._fields.clear(form)
        self.query_one(f"#{self._part('form_title')}", Static).update("")
        self._set_error("")

    def _set_error(self, message: str, field_id: Optional[str] = None) -> None:
        for widget in self.query(".field-error"):
            widget.remove_class("field-error")
        error = self.query_one(f"#{self._part('form_error')}", Static)
        # Coloured here: the app's own text colour wins over a widget's rule.
        error.update(literal(message, "$text-error"))
        error.display = bool(message)
        if field_id:
            field = self.query_one(f"#{field_id}")
            # Right below the field: the end of the form may be out of sight.
            self._form().move_child(error, after=field.parent)
            field.add_class("field-error")
            field.focus(scroll_visible=False)
            self.call_after_refresh(error.scroll_visible, animate=False, immediate=True)

    def on_input_changed(self, event: Input.Changed) -> None:
        if self._fields is not None and event.input.id.startswith(f"{self.PROVIDER}_field_"):
            self._fields.show_warnings(self._form())
            # Typing a new value takes the removal back.
            key = event.input.id[len(f"{self.PROVIDER}_field_"):]
            if key in self._fields.removing and event.input.value.strip():
                self._fields.set_removing(self._form(), key, False)

    def _toggle_removal(self, key: str) -> None:
        self._fields.set_removing(self._form(), key, key not in self._fields.removing)

    def _label_problem(self, config: Any, label: str, index: Optional[int]) -> Optional[str]:
        """Why *label* can't name this account; labels are unique in the whole app."""
        problem = label_problem(label)
        if problem is not None:
            return f"{problem[0].upper()}{problem[1:]}."
        taken = set(taken_labels(config))
        taken.update(
            account.label.strip().lower()
            for section in config.connectors.providers
            for position, account in enumerate(section.accounts)
            if (section.family, position) != (self._family, index)
        )
        if label.lower() in taken:
            return tr("The label {label} is already used by another account.", label=repr(label))
        return None

    def _read_form(self, config: Any) -> Optional[Checked]:
        """The form as an account; None, with the field marked, when it is wrong."""
        accounts = self._accounts(config)
        index = next(
            (i for i, account in enumerate(accounts) if account.uid == self._editing), None,
        ) if self._editing is not None else None
        if self._editing is not None and index is None:
            self.app.notify(tr("That account no longer exists"), severity="error", markup=False)
            self._close_form()
            self.refresh_accounts()
            return None
        base = ConnectorAccount(uid=new_uid()) if index is None else accounts[index]
        base = replace(
            base,
            allow_proxy_password=self.query_one(f"#{self._part('proxy')}", Switch).value,
        )
        form = self._form()
        checked = check(
            self._fields.manifest, base,
            self.query_one(f"#{self._fields.label_id}", Input).value.strip(),
            self._fields.read(form), limits_from(config),
            lambda label: self._label_problem(config, label, index),
            removed=frozenset(self._fields.removing),
        )
        problem: Optional[Problem] = checked.problem
        if problem is not None:
            self._set_error(problem.message, self._fields.field_id(problem.key))
            return None
        self._set_error("")
        return checked

    def _save_form(self) -> None:
        config = self._saved_config()
        if config is None:
            return
        checked = self._read_form(config)
        if checked is None:
            return
        try:
            installed = connector_accounts.connector_store(limits_from(config)).record(self._family)
        except StoreError as exc:
            self._set_error(str(exc))
            return
        if installed is None:  # removed meanwhile, in a terminal or another window
            self._set_error(tr("This connector is not installed any more."))
            return
        account = checked.account
        accounts = self._accounts(config)
        uids = [item.uid for item in accounts]
        if self._editing is None:
            accounts.append(account)
        else:
            accounts[uids.index(self._editing)] = account
        before = connector_accounts.account_snapshot(config)
        self._write(config, accounts=accounts)
        # A new label leaves the old one's cached servers behind.
        connector_accounts.forget_unlisted(
            before, connector_accounts.account_snapshot(self.app.config_manager.get()),
        )
        shown = shown_label(self.app, account.label)
        self.query_one(DataTable).focus()
        self.accounts_changed(tr("Saved the account {label}.", label=shown))
        for warning in checked.warnings:
            self.app.notify(warning, severity="warning", markup=False)

    # ------------------------------------------------------------------
    # Connection test
    # ------------------------------------------------------------------

    def _test_selected(self) -> None:
        row = self.selected_row()
        accounts = self._accounts(self.app.config_manager.get())
        if row is None or row.index is None or row.index >= len(accounts):
            self.app.notify(tr("Select an account to test"), severity="warning", markup=False)
            return
        self._close_form()
        self._start_test(accounts[row.index], shown_label(self.app, row.label))

    def _test_form(self) -> None:
        checked = self._read_form(self.app.config_manager.get())
        if checked is not None:
            self._start_test(checked.account, checked.account.label)

    def _start_test(self, account: ConnectorAccount, shown: str) -> None:
        self.clear_test()
        area = self.query_one(f"#{self._part('test_result')}")
        area.display = True
        self.query_one(f"#{self._part('test_title')}", Static).update(
            literal(tr("Connection test: {account}", account=shown))
        )
        self.query_one(f"#{self._part('test_loading')}").display = True
        cancel = self.query_one(f"#{self._button_id('test_cancel')}", Button)
        cancel.display = True
        # The focused button is about to be disabled; Cancel takes over.
        self._focus_before_test = self.screen.focused
        self._test_began = time.monotonic()
        self._show_elapsed()
        self._test_timer = self.set_interval(1.0, self._show_elapsed)
        self._set_busy(True)
        cancel.focus(scroll_visible=False)
        self.run_worker(
            self._run_test(account, self._test_run), group=_TEST_GROUP,
            exclusive=True, exit_on_error=False,
        )
        self.call_after_refresh(area.scroll_visible, animate=False, immediate=True)

    def _show_elapsed(self) -> None:
        if self._test_began is None:
            return
        self._test_text(tr(
            "Testing the connection… {seconds} s",
            seconds=int(time.monotonic() - self._test_began),
        ))

    def _test_text(self, text: str) -> None:
        self.query_one(f"#{self._part('test_text')}", Static).update(literal(text))

    def _set_busy(self, busy: bool) -> None:
        """Only Cancel stays usable while a test runs."""
        names = ("add", "edit", "test", "remove", "save", "form_test")
        ids = {self._button_id(name) for name in names}
        for button in self.query(Button):
            if button.id in ids:
                button.disabled = busy

    async def _run_test(self, account: ConnectorAccount, run: int) -> None:
        try:
            lines = await self._probe(account)
        except (StoreError, ManifestError, LaunchError) as exc:
            lines = self._failed(ErrorCode.INVALID_SETTINGS, str(exc))
        except ProviderError as exc:
            lines = self._failed(exc.code, exc.message)
        except Exception as exc:  # noqa: BLE001 - a test reports, it never crashes
            logger.warning("A connector test failed: %s", type(exc).__name__)
            lines = [tr("The connection test could not be run.")]
        if run != self._test_run or not self.is_attached:
            return
        self._end_test()
        self._test_text("\n".join(lines))
        area = self.query_one(f"#{self._part('test_result')}")
        self.call_after_refresh(area.scroll_visible, animate=False, immediate=True)

    async def _probe(self, account: ConnectorAccount) -> List[str]:
        """Start the connector once, away from the account's own folder."""
        from servonaut.connectors.host import get_host

        limits = limits_from(self.app.config_manager.get())
        record = connector_accounts.connector_store(limits).record(self._family)
        if record is None:
            raise StoreError(tr("This connector is not installed any more."))
        broken = release_problem(record)
        if broken:  # before a file of it is read
            raise LaunchError("record_outdated", broken)
        manifest = connector_accounts.load_record_manifest(record)
        # An install from the list is started only as the list allows.
        verdict = await asyncio.to_thread(_list_verdict, record)
        # Windows keeps a folder while a process that is just ending still uses it.
        with tempfile.TemporaryDirectory(
            prefix="servonaut-connector-", ignore_cleanup_errors=True,
        ) as home:
            (Path(home) / "tmp").mkdir()
            spec = await asyncio.to_thread(
                partial(
                    build_spec, record, manifest, account, limits, dict(os.environ),
                    Path(home), verdict=verdict,
                ),
            )
            report = await get_host(limits).probe(spec)
        # A notice names the account and the proxy's variable.
        notices = () if demo_redaction(self.app) is not None else spec.notices
        if report.error is not None:
            return [*self._failed(report.error.code, report.error.message), *notices]
        return [*self._succeeded(report.listing), *notices]

    def _failed(self, code: ErrorCode, message: str) -> List[str]:
        words = failure_words(code)
        if demo_redaction(self.app) is not None:
            return [f"✗ {words}."]
        return [tr("✗ {problem}: {message}", problem=words, message=message)]

    def _succeeded(self, listing: Any) -> List[str]:
        if listing is None:
            return [tr("✓ Connected.")]
        checked, _rejected = check_listing(self._family, listing)
        count = len(checked.servers)
        lines = [trn(
            "✓ Connected. {count} server on the first page.",
            "✓ Connected. {count} servers on the first page.",
            count=count,
        )]
        if demo_redaction(self.app) is None:
            lines.extend(p.message for p in checked.problems[:_TEST_PROBLEMS_SHOWN])
        return lines

    def _end_test(self) -> None:
        running = self._test_began is not None
        self._test_began = None
        if self._test_timer is not None:
            self._test_timer.stop()
            self._test_timer = None
        self.query_one(f"#{self._part('test_loading')}").display = False
        cancel = self.query_one(f"#{self._button_id('test_cancel')}", Button)
        had_focus = running and self.screen.focused in (cancel, None)
        cancel.display = False
        self._set_busy(False)
        if had_focus:
            self._give_focus_back()

    def _give_focus_back(self) -> None:
        """Where the focus was before the test, else the table."""
        before = self._focus_before_test
        if before is None or not (before.is_attached and before.display and before.focusable):
            before = self.query_one(DataTable)
        before.focus(scroll_visible=False)

    def cancel_test(self) -> None:
        """Stop a running test; the host ends the connector's process."""
        self._test_run += 1
        self.workers.cancel_group(self, _TEST_GROUP)
        self._end_test()
        self._test_text(tr("The test was cancelled."))

    def clear_test(self) -> None:
        """Drop a shown or running test."""
        self._test_run += 1
        try:
            self.workers.cancel_group(self, _TEST_GROUP)
            self._end_test()
            self.query_one(f"#{self._part('test_result')}").display = False
            self._test_text("")
        except NoMatches:  # not mounted yet (demo toggle during start-up)
            return
