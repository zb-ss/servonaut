"""Azure accounts in the Azure settings panel.

The first account is the ``azure`` block itself and ``azure.accounts`` adds
more. A client secret is the only secret: it is written when typed and never
put back into the form; an empty field keeps the saved one.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import Input, Select

from servonaut.config.accounts import primary_label
from servonaut.config.azure_accounts import (
    CLOUDS,
    RESOURCE_GROUP_RE,
    SIGN_IN_CLIENT_SECRET,
    SIGN_IN_MACHINE,
    SSH_USER_RE,
    SUBSCRIPTION_ID_RE,
    TENANT_ID_RE,
    AzureAccountSettings,
    configured_azure_accounts,
    identifying_values,
    listings_overlap,
)
from servonaut.config.schema import AzureAccount
from servonaut.i18n import tr, trn
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.settings.accounts import (
    AccountRow,
    demo_redaction,
    label_error,
    shown_text,
)
from servonaut.screens.settings.contract_accounts import (
    ContractAccountsSection,
    FieldProblem,
    split_names,
)
from servonaut.screens.settings.forms import setting_row
from servonaut.services.azure import auth
from servonaut.services.azure.auth import IdentityKind
from servonaut.services.azure.errors import TENANT_IGNORED_ENV, AzureReason
from servonaut.widgets.secret_input import SecretInput

if TYPE_CHECKING:
    from servonaut.services.azure.check import ConnectionReport, SubscriptionCheck

_LOGIN_COMMAND = "az login"  # not-ui: a shell command

# The form's fields, in the order they are shown and checked.
_LABEL = "azure_account_label"
_SUBSCRIPTIONS = "azure_account_subscriptions"
_GROUPS = "azure_account_groups"
_SIGN_IN = "azure_account_sign_in"
_TENANT = "azure_account_tenant"
_CLIENT_ID = "azure_account_client_id"
_SECRET = "azure_account_secret"
_SSH_USER = "azure_account_ssh_user"

# How much of a subscription ID tells subscriptions apart in a result line.
_SHORT_ID_LENGTH = 8


def package_missing_sentence(command: str) -> str:
    """Why this computer's login cannot be used; *command* is empty where
    nothing can be installed."""
    if not command:
        return tr("This version of Servonaut lacks the Azure sign-in library.")
    return tr(
        "Azure sign-in support is not installed. Install it with {command}, "
        "then restart Servonaut, or use an app registration.",
        command=command,
    )


# ---------------------------------------------------------------------------
# Wording a connection test
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Facts:
    """What a sentence about a failed test may name."""

    detail: str = ""
    message: str = ""
    command: str = ""


def _numbered(facts: Facts, without: str, with_number: Callable[[str], str]) -> str:
    """The sentence with Entra's ``AADSTS`` number, when there is one."""
    return with_number(facts.detail) if facts.detail.isdigit() else without


_REASON_TEXT: Dict[AzureReason, Callable[[Facts], str]] = {
    AzureReason.SIGN_IN_PACKAGE_MISSING: lambda f: package_missing_sentence(f.command),
    AzureReason.NO_MACHINE_LOGIN: lambda f: _numbered(
        f,
        tr(
            "No Azure login was found on this computer. Run {command}, then test again.",
            command=_LOGIN_COMMAND,
        ),
        lambda number: tr(
            "The Azure login on this computer was not accepted (AADSTS{number}). Run "
            "{command}, then test again.",
            number=number, command=_LOGIN_COMMAND,
        ),
    ),
    AzureReason.SIGN_IN_TIMEOUT: lambda f: tr(
        "Azure sign-in did not answer in time. Check the network, then try again."
    ),
    AzureReason.SIGN_IN_REFUSED: lambda f: _numbered(
        f,
        tr("Azure did not accept the login. Sign in again, then test."),
        lambda number: tr(
            "Azure refused the sign-in (AADSTS{number}). Look up the number in "
            "Microsoft's error list.",
            number=number,
        ),
    ),
    AzureReason.INVALID_SECRET: lambda f: tr(
        "Azure refused the client secret. Paste the secret's value, not its ID."
    ),
    AzureReason.EXPIRED_SECRET: lambda f: tr(
        "The client secret has expired. Create a new secret in the app registration "
        "and save it here."
    ),
    AzureReason.SECRET_NOT_READABLE: lambda f: tr(
        "The client secret could not be read. Set the environment variable or fix the "
        "file path."
    ),
    AzureReason.APP_NOT_IN_TENANT: lambda f: tr(
        "This application ID does not exist in this directory. Check the application "
        "(client) ID and the directory (tenant) ID."
    ),
    AzureReason.TENANT_NOT_FOUND: lambda f: tr(
        "Azure does not know this directory (tenant) ID. Check the ID; a government or "
        "China directory needs the matching cloud setting."
    ),
    AzureReason.WRONG_TENANT: lambda f: tr(
        "This login belongs to a different directory than the subscription. Enter the "
        "subscription's directory (tenant) ID, or run {command} --tenant.",
        command=_LOGIN_COMMAND,
    ),
    AzureReason.NO_ROLE: lambda f: tr(
        "This login may not read virtual machines here. Assign the Reader role."
    ),
    AzureReason.NO_SUBSCRIPTION_ACCESS: lambda f: tr(
        "No access to this subscription, or it is not in this directory. Assign the "
        "Reader role."
    ),
    AzureReason.SUBSCRIPTION_NOT_FOUND: lambda f: tr(
        "Azure does not know this subscription. Check the subscription ID."
    ),
    AzureReason.SUBSCRIPTION_DISABLED: lambda f: tr(
        "This subscription is disabled. Re-enable it in the Azure portal."
    ),
    AzureReason.SUBSCRIPTION_WARNED: lambda f: tr(
        "Azure has put a warning on this subscription and made it read-only, so its "
        "servers cannot be started, stopped or restarted. See the subscription in the "
        "Azure portal."
    ),
    AzureReason.SUBSCRIPTION_DELETED: lambda f: tr(
        "This subscription has been deleted. Remove it from the account."
    ),
    AzureReason.SUBSCRIPTION_READ_ONLY: lambda f: tr(
        "Azure has made this subscription read-only (it is disabled, expired or has a "
        "warning), so its servers cannot be started, stopped or restarted. See the "
        "subscription in the Azure portal."
    ),
    AzureReason.PROVIDER_NOT_REGISTERED: lambda f: tr(
        "Resource Graph is not registered in this subscription. Register "
        "Microsoft.ResourceGraph in the subscription."
    ),
    AzureReason.RATE_LIMITED: lambda f: tr(
        "Azure is limiting requests right now. Wait a minute and test again."
    ),
    AzureReason.TLS: lambda f: tr(
        "The secure connection to Azure failed. Check the proxy and the certificates."
    ),
    AzureReason.TIMEOUT: lambda f: tr("Azure did not answer. Check the network."),
    AzureReason.UNREACHABLE: lambda f: tr("Azure did not answer. Check the network."),
    AzureReason.BAD_ANSWER: lambda f: tr(
        "Azure's answer could not be read. Please report this problem."
    ),
}


def reason_sentence(reason: AzureReason, facts: Facts) -> str:
    """What the user reads for *reason*; else the client's own message."""
    worded = _REASON_TEXT.get(reason)
    return worded(facts) if worded else facts.message


_IDENTITY_TEXT: Dict[IdentityKind, str] = {
    IdentityKind.APP_REGISTRATION: tr("Signed in with the app registration."),
    IdentityKind.ENVIRONMENT: tr(
        "Signed in with the Azure credentials in this computer's environment variables."
    ),
    IdentityKind.WORKLOAD_IDENTITY: tr("Signed in with this computer's workload identity."),
    IdentityKind.MANAGED_IDENTITY: tr("Signed in with this computer's managed identity."),
    IdentityKind.SHARED_TOKEN_CACHE: tr(
        "Signed in with a login that another Microsoft program keeps on this computer."
    ),
    IdentityKind.VISUAL_STUDIO_CODE: tr(
        "Signed in with the Azure login of Visual Studio Code."
    ),
    IdentityKind.AZURE_CLI: tr("Signed in with the Azure CLI login (az login)."),
    IdentityKind.POWERSHELL: tr("Signed in with the Azure PowerShell login."),
    IdentityKind.DEVELOPER_CLI: tr("Signed in with the Azure Developer CLI login (azd)."),
    IdentityKind.UNKNOWN: tr("Signed in with this computer's Azure login."),
}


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
        """A service's sentence, which may name anything of the account."""
        if self._redaction is None:
            return text
        values = identifying_values(self._config)
        for value in sorted((*values["ids"], *values["names"]), key=len, reverse=True):
            # Short names would replace parts of ordinary words.
            if len(value) > 2:
                text = text.replace(value, self.identifier(value))
        return shown_text(self._app, self._config, text)

    def short_id(self, subscription: str) -> str:
        return f"{self.identifier(subscription)[:_SHORT_ID_LENGTH]}…"


def _row_name(hiding: _Hiding, check: SubscriptionCheck) -> str:
    if check.entry is None:
        return hiding.short_id(check.subscription_id)
    return tr("Subscription entry {number}", number=check.entry)


def report_lines(
    app: Any, config: Any, settings: AzureAccountSettings, report: ConnectionReport,
    command: str = "",
) -> List[str]:
    """The sentences for a connection report: the sign-in, then each subscription."""
    hiding = _Hiding(app, config)
    lines = [] if report.identity is None else [_IDENTITY_TEXT[report.identity]]
    if report.tenant_ignored:
        lines.append(tr(
            "The directory (tenant) ID of this account has no effect, because {variable} "
            "is set.",
            variable=TENANT_IGNORED_ENV,
        ))
    if report.reason is not None:
        lines.extend(_account_lines(hiding, settings, report, command))
    failed = [check for check in report.subscriptions if check.reason is not None]
    fine = [check for check in report.subscriptions if check.reason is None]
    lines.extend(_failure_line(hiding, check) for check in failed)
    lines.extend(_working_line(hiding, check) for check in fine)
    return lines


def _account_lines(
    hiding: _Hiding, settings: AzureAccountSettings, report: ConnectionReport, command: str,
) -> List[str]:
    """Why nothing, or not everything, could be tried."""
    if report.identity is not None and not settings.subscription_ids:
        lines = [tr("Add a subscription ID to this account.")]
    else:
        facts = Facts(report.detail, hiding.message(report.message), command)
        lines = [reason_sentence(report.reason or AzureReason.OTHER, facts)]
    if report.suggested_subscriptions:
        lines.append(tr(
            "This login sees these subscriptions: {subscriptions}. Add the ones to list.",
            subscriptions=", ".join(
                hiding.identifier(value) for value in report.suggested_subscriptions
            ),
        ))
    return lines


def _failure_line(hiding: _Hiding, check: SubscriptionCheck) -> str:
    facts = Facts(message=hiding.message(check.message))
    return tr(
        "{subscription}  {outcome}", subscription=_row_name(hiding, check),
        outcome=reason_sentence(check.reason or AzureReason.OTHER, facts),
    )


def _working_line(hiding: _Hiding, check: SubscriptionCheck) -> str:
    subscription = _row_name(hiding, check)
    if check.servers is None:
        count = tr("{subscription}  The servers could not be counted.", subscription=subscription)
    else:
        count = trn(
            "{subscription}  {count} server will be listed.",
            "{subscription}  {count} servers will be listed.",
            count=check.servers, subscription=subscription,
        )
    return " ".join((count, _power_sentence(check.power)))


def _power_sentence(power: Optional[bool]) -> str:
    if power is None:
        return tr("Power actions could not be checked.")
    if power:
        return tr("Power actions are allowed.")
    return tr("Power actions are not allowed. Listing and SSH still work.")


# ---------------------------------------------------------------------------
# The section
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Draft:
    """What the form holds; ``secret`` is what will be saved."""

    label: str
    subscriptions: List[str]
    groups: List[str]
    sign_in: str
    tenant: str
    client_id: str
    secret: str = field(repr=False)
    ssh_user: str


def _default_first_label(config: Any) -> str:
    """The label the first account gets when its own is left empty."""
    return primary_label("azure", replace(config, azure=replace(config.azure, label="")))


def _secret_placeholder(saved: str) -> str:
    """What is saved, without saying anything of the value."""
    if not saved:
        return ""
    if saved.startswith("$"):
        return tr("saved (variable); leave empty to keep")
    if saved.startswith("file:"):
        return tr("saved (file); leave empty to keep")
    return tr("saved; leave empty to keep")


class AzureAccountsSection(ContractAccountsSection):
    """Azure accounts: the first one and the extra ones."""

    PROVIDER = "azure"
    HEADING = tr("Accounts")
    HELP = tr(
        "Each account signs in with this computer's Azure login or an app registration, "
        "and lists the subscriptions you name."
    )
    COLUMNS = (tr("Label"), tr("Sign-in"), tr("Subscriptions"), tr("SSH user"))

    # Ctrl+S here saves the open form, ahead of the screen's panel Save.
    BINDINGS = [
        Binding("n", "account_add", tr("Add"), show=False),
        Binding("e", "account_edit", tr("Edit"), show=False),
        Binding("d", "account_remove", tr("Remove"), show=False),
        Binding("t", "press_button('btn_azure_account_test')", tr("Test connection"), show=False),
        Binding("ctrl+s", "press_button('btn_azure_account_save')", tr("Save"), show=False),
    ]

    def configured(self, config: Any) -> List[AzureAccountSettings]:
        return configured_azure_accounts(config)

    def first_is_unused(self, config: Any) -> bool:
        return not configured_azure_accounts(config)[0].subscription_ids

    def unused_hint(self) -> str:
        return tr(
            "Press Test connection on the first account to see the subscriptions of this "
            "computer's Azure login. Then press Edit and add the ones to list."
        )

    def redacted_cells(self, config: Any, row: AccountRow) -> Tuple[str, ...]:
        account = self.account_at(config, row)
        sign_in = (
            tr("App registration") if account.sign_in == SIGN_IN_CLIENT_SECRET
            else tr("This computer")
        )
        count = len(account.subscription_ids)
        user = account.default_username
        redaction = demo_redaction(self.app)
        if user and redaction is not None:
            user = redaction.redact_username(user)
        return (
            shown_label(self.app, row.label), sign_in,
            str(count) if count else tr("none"), user or tr("default"),
        )

    # ------------------------------------------------------------------
    # Form
    # ------------------------------------------------------------------

    def field_rows(self) -> ComposeResult:
        yield setting_row(tr("Label"), Input(id=_LABEL))
        yield setting_row(tr("Subscription IDs"), Input(id=_SUBSCRIPTIONS))
        yield setting_row(tr("Resource groups"), Input(id=_GROUPS))
        yield setting_row(
            tr("Sign in with"),
            Select(
                [
                    (tr("This computer's Azure login"), SIGN_IN_MACHINE),
                    (tr("App registration (client secret)"), SIGN_IN_CLIENT_SECRET),
                ],
                prompt=tr("Choose how to sign in"),
                id=_SIGN_IN,
            ),
        )
        yield setting_row(tr("Directory (tenant) ID"), Input(id=_TENANT))
        yield self._app_row(tr("Application (client) ID"), Input(id=_CLIENT_ID), "client_id")
        yield self._app_row(tr("Client secret"), SecretInput(id=_SECRET), "secret")
        yield setting_row(tr("Default SSH user name"), Input(id=_SSH_USER))

    def _app_row(self, label: str, field: Any, name: str) -> Any:
        row = setting_row(label, field)
        row.id = f"azure_account_{name}_row"
        return row

    def first_field(self) -> str:
        return _LABEL

    def form_title(self, label: Optional[str]) -> str:
        if label is None:
            return tr("Add an Azure account")
        return tr("Edit the Azure account {label}", label=label)

    def fill_form(self, config: Any, row: Optional[AccountRow]) -> None:
        account = None if row is None else self.account_at(config, row)
        block = None
        if row is not None:
            block = config.azure if row.primary else config.azure.accounts[row.index]
        label = self.query_one(f"#{_LABEL}", Input)
        label.placeholder = (
            _default_first_label(config) if row and row.primary else tr("e.g. staging")
        )
        label.value = block.label.strip() if block else ""
        values = {
            _SUBSCRIPTIONS: ", ".join(account.subscription_ids) if account else "",
            _GROUPS: ", ".join(account.resource_groups) if account else "",
            _TENANT: account.tenant_id if account else "",
            _CLIENT_ID: account.client_id if account else "",
            _SSH_USER: account.default_username if account else "",
            _SECRET: "",
        }
        for field_id, value in values.items():
            self.query_one(f"#{field_id}", Input).value = value
        self.query_one(f"#{_GROUPS}", Input).placeholder = tr("all groups if empty")
        self.query_one(f"#{_SSH_USER}", Input).placeholder = tr("default user if empty")
        self.query_one(f"#{_SECRET}", Input).placeholder = _secret_placeholder(
            account.client_secret if account else ""
        )
        # An account nothing was set up for has made no choice yet.
        chosen = account is not None and bool(block.sign_in or account.subscription_ids)
        sign_in = account.sign_in if chosen else Select.NULL
        self.query_one(f"#{_SIGN_IN}", Select).value = sign_in
        self._show_sign_in(sign_in)

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == _SIGN_IN:
            event.stop()
            self._show_sign_in(event.value)

    def _show_sign_in(self, sign_in: Any) -> None:
        """The app registration's fields and the hint follow the chosen sign-in."""
        by_app = sign_in == SIGN_IN_CLIENT_SECRET
        for name in ("client_id", "secret"):
            self.query_one(f"#azure_account_{name}_row").display = by_app
        hints = []
        row = self.editing_row()
        if row is not None and row.primary:
            hints.append(tr(
                "The first account. Leave the label empty to show it as {label}.",
                label=_default_first_label(self.app.config_manager.get()),
            ))
        if by_app:
            hints.append(tr(
                "Paste the secret's value, not its ID. Write $NAME to read it from an "
                "environment variable, or file: and a path to read it from a file. A saved "
                "secret is not shown again."
            ))
        elif sign_in == SIGN_IN_MACHINE:
            hints.append(tr(
                "Uses the login made with {command}, or this computer's own identity. "
                "Servonaut stores nothing of it.",
                command=_LOGIN_COMMAND,
            ))
            if self._saved_secret():
                hints.append(tr("The saved client secret is deleted when you save."))
        self.set_hint("\n".join(hints))

    def _saved_secret(self) -> str:
        """The secret saved for the account in the form."""
        row = self.editing_row()
        if row is None:
            return ""
        azure = self.app.config_manager.get().azure
        return (azure if row.primary else azure.accounts[row.index]).client_secret

    # ------------------------------------------------------------------
    # Saving
    # ------------------------------------------------------------------

    def _read_form(self, saved_secret: str) -> _Draft:
        def text(field_id: str) -> str:
            return self.query_one(f"#{field_id}", Input).value.strip()

        chosen = self.query_one(f"#{_SIGN_IN}", Select).value
        sign_in = "" if chosen == Select.NULL else str(chosen)
        by_app = sign_in == SIGN_IN_CLIENT_SECRET
        return _Draft(
            label=text(_LABEL),
            subscriptions=split_names(text(_SUBSCRIPTIONS).lower()),
            groups=split_names(text(_GROUPS)),
            sign_in=sign_in,
            tenant=text(_TENANT),
            client_id=text(_CLIENT_ID) if by_app else "",
            secret=(text(_SECRET) or saved_secret) if by_app else "",
            ssh_user=text(_SSH_USER),
        )

    def save_account(self, config: Any) -> Optional[FieldProblem]:
        row = self.editing_row()
        primary = row is not None and row.primary
        index = None if row is None else row.index
        # A new account takes the next free position, so it keeps no other
        # account's label.
        slot = None if primary else len(config.azure.accounts) if index is None else index
        block = config.azure if primary else None
        if index is not None:
            block = config.azure.accounts[index]
        draft = self._read_form(block.client_secret if block else "")
        problem = (
            self._scope_problem(config, draft, slot)
            or self._sign_in_problem(config, draft)
            or _ssh_problem(draft)
        )
        if problem is not None:
            return problem
        values = dict(
            label=draft.label, subscription_ids=draft.subscriptions,
            resource_groups=draft.groups, sign_in=draft.sign_in, tenant_id=draft.tenant,
            client_id=draft.client_id, default_username=draft.ssh_user,
        )
        # The secret is passed on its own, so that no dict holds it as plain text.
        if primary:
            updated = replace(config.azure, client_secret=draft.secret, **values)
        else:
            accounts = list(config.azure.accounts)
            if index is None:
                accounts.append(AzureAccount(client_secret=draft.secret, **values))
            else:
                accounts[index] = replace(accounts[index], client_secret=draft.secret, **values)
            updated = replace(config.azure, accounts=accounts)
        self.app.config_manager.update(azure=updated)
        return None

    def _scope_problem(
        self, config: Any, draft: _Draft, slot: Optional[int],
    ) -> Optional[FieldProblem]:
        """What is wrong with the label, the subscriptions or the groups."""
        # An empty label of the first account is always free: the config picks
        # a name no other account holds.
        problem = None if slot is None and not draft.label else label_error(
            config, self.PROVIDER, draft.label, index=slot,
        )
        if problem is not None:
            return _LABEL, problem
        if not draft.subscriptions:
            return _SUBSCRIPTIONS, tr("Add at least one subscription ID.")
        for value in draft.subscriptions:
            if not SUBSCRIPTION_ID_RE.fullmatch(value):
                return _SUBSCRIPTIONS, tr(
                    "{value} is not a subscription ID. Use the ID, such as "
                    "12345678-1234-1234-1234-123456789abc, not the subscription's name.",  # leak-guard:allow, a made-up ID
                    value=value,
                )
        for name in draft.groups:
            if not RESOURCE_GROUP_RE.fullmatch(name):
                return _GROUPS, tr("{name} is not a resource group name.", name=name)
        return _taken_problem(config, draft, 0 if slot is None else slot + 1)

    def _sign_in_problem(self, config: Any, draft: _Draft) -> Optional[FieldProblem]:
        """What would stop the sign-in; the same rules as before any request."""
        if not draft.sign_in:
            return _SIGN_IN, tr("Choose how to sign in.")
        if configured_azure_accounts(config)[0].cloud not in CLOUDS:
            return _SIGN_IN, tr(
                "The Azure cloud in the config file is not known. Set it to public, usgov "
                "or china there."
            )
        by_app = draft.sign_in == SIGN_IN_CLIENT_SECRET
        if by_app and not draft.tenant:
            return _TENANT, tr("An app registration needs a directory (tenant) ID.")
        if draft.tenant and not TENANT_ID_RE.fullmatch(draft.tenant):
            return _TENANT, tr(
                "The directory (tenant) ID is not valid. Copy it from the Azure portal."
            )
        if by_app and not SUBSCRIPTION_ID_RE.fullmatch(draft.client_id):
            return _CLIENT_ID, tr(
                "An app registration needs its application (client) ID. Copy it from the "
                "Azure portal."
            )
        if by_app and not draft.secret:
            return _SECRET, tr("An app registration needs a client secret.")
        return None

    def saved_message(self, label: str) -> str:
        saved = tr("Saved the Azure account {label}.", label=label)
        if self.app.config_manager.get().azure.enabled is True:
            return saved
        return " ".join((saved, tr("Azure is switched off. Switch it on to list its servers.")))

    def demo_refusal(self, adding: bool) -> str:
        if adding:
            return tr(
                "Adding accounts is disabled in demo mode — the form would show the real "
                "account names. Press ctrl+shift+d to turn demo mode off."
            )
        return tr(
            "Editing accounts is disabled in demo mode — the form would show the real "
            "account names. Press ctrl+shift+d to turn demo mode off."
        )

    def primary_removal_hint(self) -> str:
        return tr(
            "The first account is the Azure settings themselves and cannot be removed. "
            "Switch Azure off to stop listing it."
        )

    def forget_unlisted(self, before: List[Any], after: List[Any]) -> None:
        # Imported here: it loads the sign-in code, which drawing does not need.
        from servonaut.services.azure.accounts import forget_unlisted

        forget_unlisted(before, after)

    # ------------------------------------------------------------------
    # Connection test
    # ------------------------------------------------------------------

    async def check_lines(self, settings: AzureAccountSettings, config: Any) -> List[str]:
        # Imported here: they load the API client, which only a test needs.
        from servonaut.services.azure.accounts import limits_from
        from servonaut.services.azure.check import check_account

        report = await check_account(settings, limits_from(config))
        command = ""
        if report.reason is AzureReason.SIGN_IN_PACKAGE_MISSING:
            command = await asyncio.to_thread(auth.install_hint)
        return report_lines(self.app, config, settings, report, command)


def _taken_problem(config: Any, draft: _Draft, position: int) -> Optional[FieldProblem]:
    """A subscription another account would list the same servers of."""
    for other, account in enumerate(configured_azure_accounts(config)):
        shared = [s for s in draft.subscriptions if s in account.subscription_ids]
        if other != position and shared and listings_overlap(
            draft.groups, account.resource_groups,
        ):
            return _SUBSCRIPTIONS, tr(
                "The subscription {subscription} is already listed by the account "
                "{account}. Use one account per subscription, or give each account its "
                "own resource groups.",
                subscription=shared[0], account=account.ref.label,
            )
    return None


def _ssh_problem(draft: _Draft) -> Optional[FieldProblem]:
    if draft.ssh_user and not SSH_USER_RE.fullmatch(draft.ssh_user):
        return _SSH_USER, tr("{user} is not a valid SSH user name.", user=draft.ssh_user)
    return None
