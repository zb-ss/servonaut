"""Google Cloud accounts in the Google Cloud settings panel.

The first account is the ``gcp`` block itself and ``gcp.accounts`` adds more.
Nothing in an account is a secret (a key file is named, never copied), so
every account, the first one too, is edited in one inline form. The selected
account can be tried out with a connection test.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import stat
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, List, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import Button, DataTable, Input, LoadingIndicator, Select, Static

from servonaut.config.accounts import primary_label
from servonaut.config.gcp_accounts import (
    SIGN_IN_KEY_FILE,
    SIGN_IN_MACHINE,
    SSH_USER_RE,
    ZONE_RE,
    GcpAccountSettings,
    configured_gcp_accounts,
    project_problem,
)
from servonaut.config.schema import GCPAccount
from servonaut.i18n import tr, trn
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.settings.accounts import (
    AccountRow,
    AccountsSection,
    demo_redaction,
    label_error,
    shown_text,
)
from servonaut.screens.settings.forms import setting_row
from servonaut.screens.settings.widgets import StringListEditor
from servonaut.services.gcp import auth
from servonaut.services.gcp.check import ConnectionReport, ProjectCheck
from servonaut.services.gcp.errors import GcpReason
from servonaut.utils.markup import literal
from servonaut.widgets.action_button import action_label

logger = logging.getLogger(__name__)

_LOGIN_COMMAND = "gcloud auth application-default login"  # not-ui: a shell command
_RESTRICT_COMMAND = "chmod 600"  # not-ui: a shell command
_CREDENTIALS_ENV = "GOOGLE_APPLICATION_CREDENTIALS"
_TEST_GROUP = "gcp_test"
# What the shared section calls the two things demo mode refuses.
_ADDING = "Adding accounts"  # not-ui: a key, the sentences are in refused_in_demo_mode
# The section's one-letter keys, as ``check_action`` receives them.
_LETTER_ACTIONS = (
    ("account_add", ()),
    ("account_edit", ()),
    ("account_remove", ()),
    ("press_button", ("btn_gcp_account_test",)),
)

# The form's fields, in the order they are shown and checked.
_LABEL = "gcp_account_label"
_SIGN_IN = "gcp_account_sign_in"
_KEY_FILE = "gcp_account_key_file"
_PROJECTS = "gcp_account_projects"
_ZONES = "gcp_account_zones"
_SSH_USER = "gcp_account_ssh_user"


# ---------------------------------------------------------------------------
# Wording a connection test
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Facts:
    """What a sentence about a failed test may name."""

    project: str = ""
    message: str = ""
    permission: str = ""
    kind: str = ""
    command: str = ""


def _login_named_by_environment() -> Optional[str]:
    """The sentence for a machine login the environment names, else None.

    Signing in with gcloud does not repair such a login, and its path is
    never shown.
    """
    if not os.environ.get(_CREDENTIALS_ENV):
        return None
    return tr("The Google login named by GOOGLE_APPLICATION_CREDENTIALS cannot be used.")


def package_missing_sentence(command: str) -> str:
    """Why nothing can sign in; *command* is empty where nothing can be installed."""
    if not command:
        return tr("This version of Servonaut lacks the Google sign-in library.")
    return tr(
        "Google sign-in support is not installed. Install it with {command}, "
        "then restart Servonaut.",
        command=command,
    )


def _permission_sentence(facts: Facts) -> str:
    if not facts.permission:
        return tr("{project}: this login may not list servers.", project=facts.project)
    return tr(
        "{project}: this login may not list servers. It needs the permission {permission}.",
        project=facts.project, permission=facts.permission,
    )


def _rate_limited_sentence(facts: Facts) -> str:
    if not facts.project:
        return tr("Google is limiting requests right now. Wait a minute and test again.")
    return tr(
        "{project}: Google is limiting requests right now. Wait a minute and test again.",
        project=facts.project,
    )


def _own_words(facts: Facts) -> str:
    """Google's (or the client's) own message, behind the project it is about."""
    if not facts.project:
        return facts.message
    return tr("{project}: {message}", project=facts.project, message=facts.message)


_REASON_TEXT: Dict[GcpReason, Callable[[Facts], str]] = {
    GcpReason.SIGN_IN_PACKAGE_MISSING: lambda f: package_missing_sentence(f.command),
    GcpReason.KEY_FILE_MISSING: lambda f: tr(
        "Choose the key file of this account on this device."
    ),
    GcpReason.KEY_FILE_UNREADABLE: lambda f: tr(
        "The key file cannot be read. Check the path and the file's permissions."
    ),
    GcpReason.KEY_FILE_INVALID: lambda f: tr("The key file is not a valid Google key file."),
    GcpReason.KEY_FILE_TYPE: lambda f: tr(
        "This kind of key file ({kind}) is not accepted here. Use a service account key "
        "or a gcloud login file, or sign in with this machine's Google login.",
        kind=f.kind,
    ),
    GcpReason.OTHER_UNIVERSE: lambda f: tr(
        "This login belongs to another Google Cloud universe, which Servonaut does not "
        "support."
    ),
    GcpReason.NO_LOGIN: lambda f: _login_named_by_environment() or tr(
        "No Google login was found on this machine. Run {command} and test again.",
        command=_LOGIN_COMMAND,
    ),
    GcpReason.LOGIN_EXPIRED: lambda f: _login_named_by_environment() or tr(
        "The Google login on this machine has expired or was withdrawn. Run {command} "
        "and test again.",
        command=_LOGIN_COMMAND,
    ),
    GcpReason.KEY_REFUSED: lambda f: tr(
        "Google refused this key. The key or its service account may be deleted or disabled."
    ),
    GcpReason.CLOCK_SKEW: lambda f: tr(
        "The clock of this computer is wrong, so Google refused the sign-in. Set the date "
        "and time, then test again."
    ),
    GcpReason.NO_PROJECTS: lambda f: tr("No project ID is set for this account."),
    GcpReason.API_DISABLED: lambda f: tr(
        "{project}: the Compute Engine API is not enabled. Enable it in the Google Cloud "
        "console under APIs and services, wait a minute and test again.",
        project=f.project,
    ),
    GcpReason.BILLING_DISABLED: lambda f: tr(
        "{project}: billing is not enabled, so Compute Engine cannot be used.",
        project=f.project,
    ),
    GcpReason.PERMISSION_MISSING: _permission_sentence,
    GcpReason.PROJECT_NOT_FOUND: lambda f: tr(
        "{project}: no such project, or this login cannot see it. Check the project ID.",
        project=f.project,
    ),
    GcpReason.SERVER_NOT_FOUND: _own_words,
    GcpReason.RATE_LIMITED: _rate_limited_sentence,
    GcpReason.UNREACHABLE: lambda f: tr(
        "Google Cloud did not answer. Check the network connection and test again."
    ),
    GcpReason.TLS: lambda f: tr(
        "A secure connection to Google Cloud could not be set up. Check the proxy and "
        "certificate settings of this machine."
    ),
    GcpReason.REFUSED: _own_words,
    GcpReason.OTHER: _own_words,
}

# Sentences that do not name the project themselves.
_UNNAMED = frozenset((GcpReason.UNREACHABLE, GcpReason.TLS))


def reason_sentence(reason: GcpReason, facts: Facts) -> str:
    """What the user reads for *reason*."""
    sentence = _REASON_TEXT[reason](facts)
    if reason in _UNNAMED and facts.project:
        return tr("{project}: {message}", project=facts.project, message=sentence)
    return sentence


class _Hiding:
    """The values of a test report as the screen may show them."""

    def __init__(self, app: Any, config: Any) -> None:
        self._app = app
        self._config = config
        self._redaction = demo_redaction(app)

    def identifier(self, value: str) -> str:
        if self._redaction is None or not value:
            return value
        return self._redaction.redact_identifier(value)

    def message(self, text: str) -> str:
        """Google's own words, which may name any project of the account."""
        if self._redaction is None:
            return text
        projects = {
            project
            for account in configured_gcp_accounts(self._config)
            for project in account.project_ids
        }
        for project in sorted(projects, key=len, reverse=True):
            text = text.replace(project, self.identifier(project))
        return shown_text(self._app, self._config, text)


def report_lines(app: Any, config: Any, report: ConnectionReport, command: str = "") -> List[str]:
    """The sentences for a connection report: what failed comes first."""
    hiding = _Hiding(app, config)
    signed_in = report.reason in (None, GcpReason.NO_PROJECTS)
    lines = [_signed_in_line(hiding, report)] if signed_in else []
    if report.reason is not None:
        facts = Facts(
            message=hiding.message(report.message),
            kind=report.detail.get("kind", ""),
            command=command,
        )
        lines.append(reason_sentence(report.reason, facts))
        if report.suggested_project:
            lines.append(tr(
                "This login belongs to the project {project}. Add it to the account to "
                "list its servers.",
                project=hiding.identifier(report.suggested_project),
            ))
    failed = [check for check in report.projects if check.reason is not None]
    lines.extend(_failure_line(hiding, check) for check in failed)
    fine = [check for check in report.projects if check.reason is None]
    if len(report.projects) == 1 and fine:
        lines.append(_count_line(hiding, fine[0]))
        lines.extend(_power_lines(fine))
    elif fine:
        lines.extend(_summary_lines(hiding, fine))
    return lines


def _signed_in_line(hiding: _Hiding, report: ConnectionReport) -> str:
    if report.sign_in_kind != SIGN_IN_KEY_FILE:
        return tr("Signed in with this machine's Google login.")
    if not report.identity:  # a gcloud login file names nobody
        return tr("Signed in with a key file.")
    return tr(
        "Signed in with the key file of {identity}.",
        identity=hiding.identifier(report.identity),
    )


def _failure_line(hiding: _Hiding, check: ProjectCheck) -> str:
    facts = Facts(
        project=(
            hiding.identifier(check.project) if check.entry is None
            else tr("Project entry {number}", number=check.entry)
        ),
        message=hiding.message(check.message),
        permission=check.detail.get("permission", ""),
        kind=check.detail.get("kind", ""),
    )
    return reason_sentence(check.reason or GcpReason.OTHER, facts)


def _count_line(hiding: _Hiding, check: ProjectCheck) -> str:
    return trn(
        "{project}: {count} server.", "{project}: {count} servers.",
        count=check.servers or 0, project=hiding.identifier(check.project),
    )


def _power_lines(fine: List[ProjectCheck]) -> List[str]:
    known = [check.power for check in fine if check.power is not None]
    if not known:
        return []
    if all(known):
        return [tr("Start, stop and reset are allowed.")]
    return [_no_power_sentence()]


def _no_power_sentence() -> str:
    return tr(
        "Start, stop and reset are not allowed for this login. Listing and SSH still work."
    )


def _summary_lines(hiding: _Hiding, fine: List[ProjectCheck]) -> List[str]:
    """One line for the projects that work, after those that limit power actions."""
    limited = [
        " ".join((_count_line(hiding, check), _no_power_sentence()))
        for check in fine if check.power is False
    ]
    summary = trn(
        "{count} project is fine. Servers found: {servers}.",
        "{count} projects are fine. Servers found: {servers}.",
        count=len(fine), servers=sum(check.servers or 0 for check in fine),
    )
    allowed = [] if limited else _power_lines(fine)
    return [*limited, summary, *allowed]


def _open_to_others(path: str) -> bool:
    """Whether other users of this machine can read the file (POSIX only)."""
    if os.name != "posix" or not path:
        return False
    try:
        mode = os.stat(os.path.expanduser(path)).st_mode
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(mode) and bool(mode & (stat.S_IRGRP | stat.S_IROTH))


# ---------------------------------------------------------------------------
# The section
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Draft:
    """What the form holds."""

    label: str
    sign_in: str
    key_file: str
    projects: List[str]
    zones: List[str]
    ssh_user: str


def _split_names(text: str) -> List[str]:
    """Names typed with commas or spaces between them, without repeats."""
    return list(dict.fromkeys(name for name in re.split(r"[,\s]+", text) if name))


def _default_first_label(config: Any) -> str:
    """The label the first account gets when its own is left empty."""
    return primary_label("gcp", replace(config, gcp=replace(config.gcp, label="")))


def _account_at(config: Any, row: AccountRow) -> GcpAccountSettings:
    """The settings behind a table row."""
    position = 0 if row.index is None else row.index + 1
    return configured_gcp_accounts(config)[position]


class GcpAccountsSection(AccountsSection):
    """Google Cloud accounts: the first one and the extra ones."""

    PROVIDER = "gcp"
    HEADING = tr("Accounts")
    HELP = tr(
        "Each account signs in with this machine's Google login or with a key file, "
        "and lists the projects you name."
    )
    COLUMNS = (tr("Label"), tr("Sign-in"), tr("Projects"), tr("SSH user"))

    # Repeats the base keys: the input guard reads only the host class's own list.
    # Ctrl+S here saves the open form, ahead of the screen's panel Save.
    BINDINGS = [
        Binding("n", "account_add", tr("Add"), show=False),
        Binding("e", "account_edit", tr("Edit"), show=False),
        Binding("d", "account_remove", tr("Remove"), show=False),
        Binding("t", "press_button('btn_gcp_account_test')", tr("Test connection"), show=False),
        Binding("ctrl+s", "press_button('btn_gcp_account_save')", tr("Save"), show=False),
    ]

    DEFAULT_CSS = """
    GcpAccountsSection #gcp_accounts_hint,
    GcpAccountsSection #gcp_account_form,
    GcpAccountsSection #gcp_test_result {
        height: auto;
        margin: 1 0 0 0;
        padding: 0 1;
    }
    GcpAccountsSection #gcp_accounts_hint,
    GcpAccountsSection #gcp_account_form_hint {
        color: $text-muted;
    }
    GcpAccountsSection #gcp_account_form_title,
    GcpAccountsSection #gcp_test_title {
        height: auto;
        text-style: bold;
        padding: 0 0 1 0;
    }
    GcpAccountsSection #gcp_account_form_hint,
    GcpAccountsSection #gcp_account_form_error,
    GcpAccountsSection #gcp_test_text {
        height: auto;
    }
    GcpAccountsSection #gcp_account_key_file_row,
    GcpAccountsSection #gcp_account_form_actions {
        height: auto;
    }
    GcpAccountsSection #gcp_account_form_actions {
        margin: 1 0 0 0;
    }
    GcpAccountsSection .gcp-account-form-action {
        width: auto;
        min-width: 10;
        margin: 0 1 0 0;
    }
    GcpAccountsSection #gcp_account_form Input,
    GcpAccountsSection #gcp_account_sign_in,
    GcpAccountsSection #gcp_account_projects {
        width: 1fr;
    }
    GcpAccountsSection #gcp_test_loading {
        height: 1;
    }
    """

    def __init__(self, *, heading_classes: str = "") -> None:
        super().__init__(heading_classes=heading_classes)
        # The row being edited; None while adding an account.
        self._editing: Optional[AccountRow] = None
        # Raised for every new or dropped test, so a late result is ignored.
        self._test_run = 0
        # The accounts as they were before the change being saved.
        self._accounts_before: Optional[List[GcpAccountSettings]] = None

    # ------------------------------------------------------------------
    # Composition
    # ------------------------------------------------------------------

    def action_buttons(self) -> List[Button]:
        buttons = [
            Button(
                action_label(tr("Add account"), "n"), id="btn_gcp_account_add",
                variant="primary", classes="accounts-action",
            ),
            Button(
                action_label(tr("Edit"), "e"), id="btn_gcp_account_edit",
                classes="accounts-action",
            ),
            Button(
                action_label(tr("Remove"), "d"), id="btn_gcp_account_remove",
                variant="error", classes="accounts-action",
            ),
        ]
        if auth.sign_in_available():
            buttons.append(Button(
                action_label(tr("Test connection"), "t"), id="btn_gcp_account_test",
                classes="accounts-action",
            ))
        return buttons

    def form_rows(self) -> ComposeResult:
        yield Static(
            tr("Press Edit on the first account and add its project IDs to list its servers."),
            id="gcp_accounts_hint",
        )
        yield self._form()
        yield Vertical(
            Static("", id="gcp_test_title", markup=False),
            LoadingIndicator(id="gcp_test_loading"),
            Static("", id="gcp_test_text", markup=False),
            id="gcp_test_result",
        )

    def _form(self) -> Widget:
        key_input = Input(placeholder="~/keys/reader.json", id=_KEY_FILE)  # not-ui: a path
        key_row = setting_row(tr("Key file"), key_input)
        key_row.id = "gcp_account_key_file_row"
        return Container(
            Static("", id="gcp_account_form_title", markup=False),
            setting_row(tr("Label"), Input(id=_LABEL)),
            setting_row(
                tr("Sign-in"),
                Select(
                    [
                        (tr("This machine's Google login"), SIGN_IN_MACHINE),
                        (tr("Service account key file"), SIGN_IN_KEY_FILE),
                    ],
                    allow_blank=False,
                    prompt=tr("Choose how to sign in"),
                    id=_SIGN_IN,
                ),
            ),
            key_row,
            setting_row(
                tr("Project IDs"),
                StringListEditor(placeholder="shop-prod-1234", id=_PROJECTS),  # not-ui: an example id
            ),
            setting_row(
                tr("Zones"),
                Input(placeholder=tr("all zones if empty"), id=_ZONES),
            ),
            setting_row(
                tr("SSH user"),
                Input(placeholder=tr("default user if empty"), id=_SSH_USER),
            ),
            Static("", id="gcp_account_form_hint", markup=False),
            Static("", id="gcp_account_form_error"),
            Horizontal(
                Button(
                    action_label(tr("Save"), "ctrl+s"), id="btn_gcp_account_save",
                    variant="primary", classes="gcp-account-form-action",
                ),
                Button(
                    action_label(tr("Cancel"), "esc"), id="btn_gcp_account_cancel",
                    classes="gcp-account-form-action",
                ),
                id="gcp_account_form_actions",
            ),
            id="gcp_account_form",
        )

    def on_mount(self) -> None:
        self.query_one("#gcp_account_form").display = False
        self.query_one("#gcp_test_result").display = False
        super().on_mount()

    # ------------------------------------------------------------------
    # Drawing
    # ------------------------------------------------------------------

    def redacted_cells(self, config: Any, row: AccountRow) -> Tuple[str, ...]:
        account = _account_at(config, row)
        sign_in = tr("Key file") if account.sign_in == SIGN_IN_KEY_FILE else tr("This machine")
        projects = str(len(account.project_ids)) if account.project_ids else tr("none")
        user = account.default_username
        redaction = demo_redaction(self.app)
        if user and redaction is not None:
            user = redaction.redact_username(user)
        return (shown_label(self.app, row.label), sign_in, projects, user or tr("default"))

    def refresh_accounts(self) -> None:
        super().refresh_accounts()
        first = configured_gcp_accounts(self.app.config_manager.get())[0]
        self.query_one("#gcp_accounts_hint").display = not first.project_ids

    def refresh_after_demo_toggle(self) -> None:
        """Redraw; the form and a test result name real accounts, so both go."""
        self._close_form()
        self.clear_test()
        super().refresh_after_demo_toggle()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def button_handler(self, button_id: Optional[str]) -> Any:
        return {
            "btn_gcp_account_test": self._test_selected,
            "btn_gcp_account_save": self._save_form,
            "btn_gcp_account_cancel": self.close_open_form,
        }.get(button_id or "")

    def check_action(self, action: str, parameters: tuple) -> Optional[bool]:
        # From a button or a menu of the open form, a letter would replace the
        # form and lose what was typed.
        if (action, parameters) in _LETTER_ACTIONS and self._focus_in_form():
            return False
        return super().check_action(action, parameters)

    def _focus_in_form(self) -> bool:
        # No query here: this runs for every key each time the footer refreshes.
        focused = self.screen.focused if self.is_attached else None
        return focused is not None and any(
            node.id == "gcp_account_form" and node.display
            for node in focused.ancestors_with_self
        )

    def on_string_list_editor_changed(self, event: StringListEditor.Changed) -> None:
        # After "+ Add" the next project ID is typed where the last one was.
        if event.editor.id == _PROJECTS and self.screen.focused is event.editor.query_one(
            ".list-add", Button
        ):
            event.editor.query_one(".list-new", Input).focus()

    def refused_in_demo_mode(self, what: str) -> bool:
        """As the shared one, with each sentence whole so it can be translated."""
        if demo_redaction(self.app) is None:
            return False
        if what == _ADDING:
            sentence = tr(
                "Adding accounts is disabled in demo mode — the form would show the real "
                "account names. Press ctrl+shift+d to turn demo mode off."
            )
        else:
            sentence = tr(
                "Editing accounts is disabled in demo mode — the form would show the real "
                "account names. Press ctrl+shift+d to turn demo mode off."
            )
        self.app.notify(sentence, severity="warning", markup=False)
        return True

    def add_account(self) -> None:
        if not self.refused_in_demo_mode(_ADDING):
            self._open_form(None)

    def edit_account(self, row: AccountRow) -> None:
        self._open_form(row)

    def primary_removal_hint(self) -> str:
        return tr(
            "The first account is the Google Cloud settings themselves and cannot be "
            "removed. Switch Google Cloud off to stop listing it."
        )

    def _remove_extra(self, row: AccountRow) -> None:
        self._accounts_before = configured_gcp_accounts(self.app.config_manager.get())
        super()._remove_extra(row)

    def accounts_changed(self, message: str) -> None:
        # An open form or a test result may belong to an account that moved.
        self._close_form()
        self.clear_test()
        self._forget_unlisted()
        super().accounts_changed(message)

    def _forget_unlisted(self) -> None:
        """Before the accounts are rebuilt: drop cached servers no account names."""
        before, self._accounts_before = self._accounts_before, None
        if before is None:
            return
        # Imported here: it loads the sign-in code, which drawing does not need.
        from servonaut.services.gcp.accounts import forget_unlisted

        forget_unlisted(before, configured_gcp_accounts(self.app.config_manager.get()))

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
        area = self.query_one("#gcp_test_result")
        area.display = True
        self.query_one("#gcp_test_title", Static).update(
            tr("Connection test: {account}", account=shown_label(self.app, row.label))
        )
        self.query_one("#gcp_test_text", Static).update(
            tr(
                "Testing the connection of {account}…",
                account=shown_label(self.app, row.label),
            )
        )
        self.query_one("#gcp_test_loading").display = True
        self.run_worker(
            self._run_test(_account_at(config, row), config, self._test_run),
            group=_TEST_GROUP,
            exclusive=True,
            exit_on_error=False,
        )
        self.call_after_refresh(area.scroll_visible, animate=False, immediate=True)

    async def _run_test(self, settings: GcpAccountSettings, config: Any, run: int) -> None:
        # Imported here: it loads the HTTP client, which only a test needs.
        from servonaut.services.gcp.accounts import backend_for

        try:
            report = await backend_for(settings, config).check()
            command = ""
            if report.reason is GcpReason.SIGN_IN_PACKAGE_MISSING:
                command = await asyncio.to_thread(auth.install_hint)
            exposed = settings.sign_in == SIGN_IN_KEY_FILE and await asyncio.to_thread(
                _open_to_others, settings.credentials_path
            )
        except Exception as exc:  # noqa: BLE001 - a test reports, it never crashes
            logger.warning("The Google Cloud connection test failed: %s", type(exc).__name__)
            self._show_result(run, [tr("The connection test could not be run.")])
            return
        lines = report_lines(self.app, config, report, command)
        if exposed:
            lines.append(tr(
                "Other users of this machine can read this key file. Restrict it with "
                "{command}.",
                command=_RESTRICT_COMMAND,
            ))
        self._show_result(run, lines)
        self.call_after_refresh(
            self.query_one("#gcp_test_result").scroll_visible, animate=False, immediate=True
        )

    def _show_result(self, run: int, lines: List[str]) -> None:
        if run != self._test_run or not self.is_attached:
            return
        self.query_one("#gcp_test_loading").display = False
        self.query_one("#gcp_test_text", Static).update("\n".join(lines))

    def clear_test(self) -> None:
        """Drop a shown or running test."""
        self._test_run += 1
        try:
            self.workers.cancel_group(self, _TEST_GROUP)
            self.query_one("#gcp_test_result").display = False
            self.query_one("#gcp_test_text", Static).update("")
            self.query_one("#gcp_test_title", Static).update("")
        except NoMatches:  # not mounted yet (demo toggle during start-up)
            return

    # ------------------------------------------------------------------
    # Form
    # ------------------------------------------------------------------

    def _open_form(self, row: Optional[AccountRow]) -> None:
        config = self.app.config_manager.get()
        self._editing = row
        label_input = self.query_one(f"#{_LABEL}", Input)
        if row is None:
            account = None
            title = tr("Add a Google Cloud account")
            label = ""
        else:
            account = _account_at(config, row)
            title = tr(
                "Edit the Google Cloud account {label}",
                label=shown_label(self.app, row.label),
            )
            block = config.gcp if row.primary else config.gcp.accounts[row.index]
            label = block.label.strip()
        label_input.placeholder = (
            _default_first_label(config) if row and row.primary else tr("e.g. staging")
        )
        label_input.value = label
        sign_in = account.sign_in if account else SIGN_IN_MACHINE
        self.query_one(f"#{_SIGN_IN}", Select).value = sign_in
        self.query_one(f"#{_KEY_FILE}", Input).value = account.credentials_path if account else ""
        projects = self.query_one(f"#{_PROJECTS}", StringListEditor)
        projects.set_values(list(account.project_ids) if account else [])
        projects.query_one(".list-new", Input).value = ""
        self.query_one(f"#{_ZONES}", Input).value = ", ".join(account.zones) if account else ""
        self.query_one(f"#{_SSH_USER}", Input).value = account.default_username if account else ""
        self.query_one("#gcp_account_form_title", Static).update(title)
        self._show_sign_in(sign_in)
        self._set_error("")
        form = self.query_one("#gcp_account_form")
        form.display = True
        label_input.focus()
        # The form is laid out only now, so focusing could not scroll to it.
        self.call_after_refresh(form.scroll_visible, animate=False, top=True, immediate=True)

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == _SIGN_IN:
            event.stop()
            self._show_sign_in(str(event.value))

    def _show_sign_in(self, sign_in: str) -> None:
        """The key file row and the hint follow the chosen sign-in."""
        by_file = sign_in == SIGN_IN_KEY_FILE
        self.query_one("#gcp_account_key_file_row").display = by_file
        if by_file:
            hint = tr(
                "The file is only read, never copied or changed. A service account key or "
                "a gcloud login file is accepted."
            )
        else:
            hint = tr(
                "Uses the login made with {command}. Servonaut stores nothing of it.",
                command=_LOGIN_COMMAND,
            )
        if self._editing is not None and self._editing.primary:
            first = tr(
                "The first account. Leave the label empty to show it as {label}.",
                label=_default_first_label(self.app.config_manager.get()),
            )
            hint = "\n".join((first, hint))
        self.query_one("#gcp_account_form_hint", Static).update(hint)

    def close_open_form(self) -> bool:
        """Escape and Cancel: close the form; False when it is not open."""
        if not self.query_one("#gcp_account_form").display:
            return False
        self._close_form()
        self.query_one(DataTable).focus()
        return True

    def _close_form(self) -> None:
        """Hide the form and empty it, so no real name lingers off screen."""
        self._editing = None
        try:
            self.query_one("#gcp_account_form").display = False
        except NoMatches:  # not mounted yet (demo toggle during start-up)
            return
        for field_id in (_LABEL, _KEY_FILE, _ZONES, _SSH_USER):
            self.query_one(f"#{field_id}", Input).value = ""
        projects = self.query_one(f"#{_PROJECTS}", StringListEditor)
        projects.set_values([])
        projects.query_one(".list-new", Input).value = ""
        self.query_one("#gcp_account_form_title", Static).update("")
        self._set_error("")

    def _set_error(self, message: str, field_id: Optional[str] = None) -> None:
        for widget in self.query(".field-error"):
            widget.remove_class("field-error")
        error = self.query_one("#gcp_account_form_error", Static)
        # Coloured here: the app's own text colour wins over a widget's rule.
        error.update(literal(message, "$text-error"))
        error.display = bool(message)
        if field_id:
            field = self.query_one(f"#{field_id}")
            # Right below the field: the end of the form may be out of sight.
            self.query_one("#gcp_account_form").move_child(error, after=field.parent)
            field.add_class("field-error")
            # One scroll, to the reason: the field just above it comes along.
            field.focus(scroll_visible=False)
            self.call_after_refresh(error.scroll_visible, animate=False, immediate=True)

    def _read_form(self) -> _Draft:
        def text(field_id: str) -> str:
            return self.query_one(f"#{field_id}", Input).value.strip()

        editor = self.query_one(f"#{_PROJECTS}", StringListEditor)
        # An id typed but not yet added with "+ Add" counts too.
        pending = editor.query_one(".list-new", Input).value.strip()
        projects = [*editor.get_values(), *([pending] if pending else [])]
        sign_in = str(self.query_one(f"#{_SIGN_IN}", Select).value)
        return _Draft(
            label=text(_LABEL),
            sign_in=sign_in,
            key_file=text(_KEY_FILE) if sign_in == SIGN_IN_KEY_FILE else "",
            projects=list(dict.fromkeys(projects)),
            zones=_split_names(text(_ZONES).lower()),
            ssh_user=text(_SSH_USER),
        )

    def _problem(self, config: Any, draft: _Draft, slot: Optional[int]) -> Optional[Tuple[str, str]]:
        """The first thing that stops a save: the field and the sentence."""
        # An empty label of the first account is always free: the config picks
        # a name no other account holds.
        problem = None if slot is None and not draft.label else label_error(
            config, self.PROVIDER, draft.label, index=slot,
        )
        if problem is not None:
            return _LABEL, problem
        if draft.sign_in == SIGN_IN_KEY_FILE and not draft.key_file:
            return _KEY_FILE, tr("Choose a key file, or sign in with this machine's Google login.")
        if not draft.projects:
            return _PROJECTS, tr("Add at least one project ID.")
        for number, project in enumerate(draft.projects, 1):
            if project_problem(project) is not None:
                return _PROJECTS, tr(
                    "Project entry {number} is not a project ID. Use the ID, such as "
                    "shop-prod-1234, not the project's name or number.",
                    number=number,
                )
        position = 0 if slot is None else slot + 1
        for other, account in enumerate(configured_gcp_accounts(config)):
            shared = [p for p in draft.projects if p in account.project_ids]
            if other != position and shared:
                return _PROJECTS, tr(
                    "The project {project} is already listed by the account {account}.",
                    project=shared[0], account=account.ref.label,
                )
        for zone in draft.zones:
            if not re.fullmatch(ZONE_RE, zone):
                return _ZONES, tr("{zone} is not a zone name, such as europe-west1-b.", zone=zone)
        if draft.ssh_user and not re.fullmatch(SSH_USER_RE, draft.ssh_user):
            return _SSH_USER, tr("{user} is not a valid SSH user name.", user=draft.ssh_user)
        return None

    def _save_form(self) -> None:
        config = self.app.config_manager.get()
        row = self._editing
        primary = row is not None and row.primary
        index = None if row is None else row.index
        # A new account takes the next free position, so it keeps no other
        # account's label.
        slot = None if primary else len(config.gcp.accounts) if index is None else index
        draft = self._read_form()
        problem = self._problem(config, draft, slot)
        if problem is not None:
            self._set_error(problem[1], problem[0])
            return
        values = dict(
            label=draft.label,
            project_ids=draft.projects,
            sign_in=draft.sign_in,
            credentials_path=draft.key_file,
            zones=draft.zones,
            default_username=draft.ssh_user,
        )
        if primary:
            block = replace(config.gcp, **values)
        else:
            accounts = list(config.gcp.accounts)
            if index is None:
                accounts.append(GCPAccount(**values))
            else:
                accounts[index] = replace(accounts[index], **values)
            block = replace(config.gcp, accounts=accounts)
        self._accounts_before = configured_gcp_accounts(config)
        self.app.config_manager.update(gcp=block)
        saved = configured_gcp_accounts(self.app.config_manager.get())[0]
        shown = shown_label(self.app, draft.label or saved.ref.label)
        self.query_one(DataTable).focus()
        message = tr("Saved the Google Cloud account {label}.", label=shown)
        if block.enabled is not True:
            off = tr("Google Cloud is switched off. Switch it on to list its servers.")
            message = " ".join((message, off))
        self.accounts_changed(message)
