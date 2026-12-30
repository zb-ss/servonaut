"""Provider accounts as the screens use them.

Account-level screens (SSH keys, billing, DNS, IPs, storage, the create
wizards, CloudTrail, CloudWatch, object storage) work on one account
chosen with an ``AccountPicker``; anything done to one server acts in the
account that server belongs to; the managers list every account's servers.

Hosts that never build the account registry (tests, previews), and a
provider the registry has no account for, keep using the app's
single-account service attributes, exactly as these screens did before
extra accounts existed.

Demo mode redacts the rows a screen draws, account label included, so
every account lookup starts from the real record behind a drawn row.

Audit details name the account an action ran in only when the provider
has several accounts, so a single-account user's audit log reads exactly
as before.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from textual.content import Content
from textual.css.query import NoMatches
from textual.widgets import Select

from servonaut.config.accounts import (
    AWS,
    HETZNER,
    AccountRef,
    hetzner_accounts,
    ovh_accounts,
    usable_extra_indexes,
)
from servonaut.screens._demo_resolve import connection_instance
from servonaut.services.accounts.registry import (
    AccountRegistry,
    AWSAccountServices,
    OVHAccountServices,
    UnknownAccountError,
    row_provider,
)
from servonaut.utils.markup import literal

__all__ = [
    "ServerAccountMixin",
    "ServerAuditMixin",
    "UnknownAccountError",
    "account_ref",
    "account_service",
    "account_settings",
    "aws_context",
    "aws_services",
    "cloudtrail_service",
    "cloudwatch_service",
    "fetched_row",
    "inventory",
    "object_storage",
    "object_storage_accounts",
    "ovh_services",
    "provider_accounts",
    "registry_for",
    "row_account",
    "row_ovh_services",
    "row_service",
    "settings_status",
    "show_account_labels",
    "shown_label",
    "with_account",
]

# The app attribute holding each provider's default-account service.
_ALIASES: Dict[str, str] = {
    "aws": "aws_service",
    "hetzner": "hetzner_service",
    "ovh": "ovh_service",
}

# OVHAccountServices field -> the app attribute holding the default one.
_OVH_ALIASES: Dict[str, str] = {
    "billing": "ovh_billing_service",
    "vps": "ovh_vps_service",
    "dedicated": "ovh_dedicated_service",
    "cloud": "ovh_cloud_service",
    "ip": "ovh_ip_service",
    "snapshot": "ovh_snapshot_service",
    "storage": "ovh_storage_service",
    "dns": "ovh_dns_service",
}


def _account_registry(app: Any) -> Optional[AccountRegistry]:
    """The app's account registry, or None on a host that never built one."""
    registry = getattr(app, "accounts", None)
    return registry if isinstance(registry, AccountRegistry) else None


def registry_for(app: Any, provider: str) -> Optional[AccountRegistry]:
    """The app's account registry when it serves *provider*, else None."""
    registry = _account_registry(app)
    if registry is None or not registry.accounts(provider):
        return None
    return registry


def provider_accounts(app: Any, provider: str) -> List[AccountRef]:
    """Usable accounts of *provider*, primary first (empty without a registry)."""
    registry = registry_for(app, provider)
    return registry.accounts(provider) if registry is not None else []


def hetzner_token_problem(app: Any) -> str:
    """Why Hetzner is switched on but its token reference yields nothing, or "".

    "" in demo mode: the reason names a file or variable of this computer.
    """
    from servonaut.services.hetzner_service import token_problem

    if getattr(app, "demo_mode", False) is True:
        return ""

    manager = getattr(app, "config_manager", None)
    hetzner = getattr(manager.get(), "hetzner", None) if manager is not None else None
    if getattr(hetzner, "enabled", False) is not True:
        return ""
    return token_problem(hetzner)


def ovh_credential_problem(app: Any) -> str:
    """Why OVH is switched on but its credentials can't be read, or "" (also in demo mode)."""
    from servonaut.services.ovh_service import credential_problem

    manager = getattr(app, "config_manager", None)
    if manager is None or getattr(app, "demo_mode", False) is True:
        return ""
    ovh = getattr(manager.get(), "ovh", None)
    return credential_problem(ovh) if getattr(ovh, "enabled", False) is True else ""


def settings_status(app: Any, provider: str, status: str) -> Content:
    """*status* for the settings page of *provider*, or why its keys can't be read.

    Storage has keys of its own: without them the rest still works, so their
    reason stands below the status.
    """
    problem = hetzner_token_problem(app) if provider == "hetzner" else ovh_credential_problem(app)
    lines = [literal(problem, "$text-error") if problem else literal(status)]
    if storage := object_storage_problem(app, provider):
        lines.append(literal(storage, "$text-error"))
    return Content("\n").join(lines)


def object_storage_problem(app: Any, provider: str) -> str:
    """Why *provider*'s storage keys can't be read, or "" (also in demo mode)."""
    from servonaut.services.object_storage_factory import storage_problem

    manager = getattr(app, "config_manager", None)
    if manager is None or getattr(app, "demo_mode", False) is True:
        return ""
    return storage_problem(manager.get(), provider)


def inventory(app: Any, provider: str) -> Any:
    """Every account of *provider* as one inventory, or None when unused.

    The inventory refreshes all accounts at once and tags each row with
    its account, so a caller that replaces the provider's slice of the
    fleet always hands over every account's servers.
    """
    if registry_for(app, provider) is not None:
        found = app.provider_inventory(provider)
        if found is not None:
            return found
    return _default_service(app, provider)


def _default_service(app: Any, provider: str) -> Any:
    """The app's default-account service of *provider*; None when it has none."""
    alias = _ALIASES.get(provider)
    return getattr(app, alias, None) if alias else None


def account_ref(app: Any, provider: str, account: Optional[str] = None) -> Optional[AccountRef]:
    """The account named *account* ("" or None = default); None without a registry.

    Raises:
        UnknownAccountError: No usable account of *provider* has that label.
    """
    registry = registry_for(app, provider)
    if registry is None:
        return None
    # The registry's message says why a configured account cannot be used.
    return registry.account(provider, account or None)


def account_service(app: Any, provider: str, account: Optional[str] = None) -> Any:
    """One account's provider service ("" or None = default account).

    Raises:
        UnknownAccountError: No usable account of *provider* has that label.
    """
    registry = registry_for(app, provider)
    if registry is None:
        return _default_service(app, provider)
    ref = account_ref(app, provider, account)
    return registry.service(provider, ref.label)


def row_service(app: Any, row: Dict[str, Any]) -> Any:
    """The provider service of the account a server row belongs to.

    Raises:
        UnknownAccountError: The row's account is gone or cannot connect.
    """
    provider = row_provider(row)
    return account_service(app, provider, row.get("account") or None)


def _alias_ovh_services(app: Any) -> OVHAccountServices:
    return OVHAccountServices(
        ovh=getattr(app, "ovh_service", None),
        **{field: getattr(app, attr, None) for field, attr in _OVH_ALIASES.items()},
    )


def ovh_services(app: Any, account: Optional[str] = None) -> OVHAccountServices:
    """One OVH account's services ("" or None = default account).

    Raises:
        UnknownAccountError: No usable OVH account has that label.
    """
    registry = registry_for(app, "ovh")
    if registry is None:
        return _alias_ovh_services(app)
    ref = account_ref(app, "ovh", account)
    return registry.ovh_services(ref.label)


def row_ovh_services(app: Any, row: Dict[str, Any]) -> OVHAccountServices:
    """The services of the OVH account a server row belongs to.

    Raises:
        UnknownAccountError: The row's account is gone or cannot connect.
    """
    return ovh_services(app, row.get("account") or None)


def account_settings(app: Any, provider: str, account: Optional[str] = None) -> Any:
    """The settings one account runs with.

    The primary account reads the live provider block, as these screens
    always did; an extra account reads its effective settings (its own
    credentials, projects and SSH key on top of the provider defaults).

    Raises:
        UnknownAccountError: No usable account of *provider* has that label.
    """
    live = getattr(app.config_manager.get(), provider)
    ref = account_ref(app, provider, account)
    if ref is None or ref.primary:
        return live
    return registry_for(app, provider).settings(provider, ref.label)


def aws_services(app: Any, account: Optional[str] = None) -> Optional[AWSAccountServices]:
    """One AWS account's services ("" or None = default account).

    None on a host without an account registry, whose single-account
    attributes (``cloudtrail_service``, ...) then stand in.

    Raises:
        UnknownAccountError: No usable AWS account has that label.
    """
    registry = registry_for(app, AWS)
    if registry is None:
        return None
    return registry.aws_services(account_ref(app, AWS, account).label)


def cloudtrail_service(app: Any, account: Optional[str] = None) -> Any:
    """One AWS account's CloudTrail service (see :func:`aws_services`)."""
    services = aws_services(app, account)
    if services is None:
        return getattr(app, "cloudtrail_service", None)
    return services.cloudtrail


def cloudwatch_service(app: Any, account: Optional[str] = None) -> Any:
    """One AWS account's CloudWatch Logs service (see :func:`aws_services`)."""
    services = aws_services(app, account)
    if services is None:
        return getattr(app, "cloudwatch_service", None)
    return services.cloudwatch


def aws_context(app: Any, account: Optional[str] = None) -> Any:
    """One AWS account's credentials; None (the default credential chain)
    on a host without an account registry (see :func:`aws_services`)."""
    services = aws_services(app, account)
    return services.context if services is not None else None


def object_storage_accounts(app: Any, provider: str) -> List[AccountRef]:
    """Accounts of *provider* that can have object storage, primary first.

    Object storage is a product of its own: a Hetzner project or OVH
    account needs S3 keys, not working API credentials, so every usable
    configured account is offered, even when the registry cannot reach
    the provider's API. Empty without a registry.
    """
    registry = _account_registry(app)
    if registry is None:
        return []
    if provider == AWS:
        return registry.accounts(AWS)
    config = registry.config
    configured = (
        hetzner_accounts(config) if provider == HETZNER else ovh_accounts(config)
    )
    usable = set(usable_extra_indexes(config, provider))
    return [
        ref for index, (ref, _settings) in enumerate(configured)
        if ref.primary or index - 1 in usable
    ]


def object_storage(app: Any, provider: str, account: Optional[str] = None) -> Any:
    """One account's object storage service, or None when not configured.

    A host without an account registry keeps the app's own
    ``<provider>_object_storage_service``.

    Raises:
        UnknownAccountError: No account of *provider* has that label.
    """
    registry = _account_registry(app)
    if registry is None:
        return getattr(app, f"{provider}_object_storage_service", None)
    return registry.object_storage(provider, account or None)


class ServerAccountMixin:
    """Per-server screens: act in the account the server belongs to.

    The host screen keeps the server's row, as drawn, in ``_instance``;
    the account is read from the real record behind it.
    """

    _instance: Dict[str, Any]

    def _ovh_service(self, kind: str) -> Any:
        """The server's OVH account's *kind* service (``vps``, ``ip``, ...).

        None when OVH is unavailable; an account that no longer exists is
        also reported to the user.
        """
        row = connection_instance(self.app, self._instance)  # type: ignore[attr-defined]
        try:
            services = row_ovh_services(self.app, row)  # type: ignore[attr-defined]
        except UnknownAccountError as exc:
            self.notify(str(exc), severity="error", markup=False)  # type: ignore[attr-defined]
            return None
        return getattr(services, kind, None)


def fetched_row(shown_rows: List[dict], fetched_rows: List[dict], row: dict) -> dict:
    """The fetched (real) row behind *row*, one of the rows a table draws.

    Provider managers draw demo-mode copies of what they fetched, in the
    same order; the account tag of a copy is a stand-in in demo mode.
    """
    for shown, fetched in zip(shown_rows, fetched_rows):
        if shown is row:
            return fetched
    return row


def shown_label(app: Any, label: str) -> str:
    """An account label as a screen may show it (a stand-in in demo mode)."""
    redaction = getattr(app, "redaction_service", None)
    redact = getattr(redaction, "redact_account_label", None)
    if not label or not getattr(app, "demo_mode", False) or not callable(redact):
        return label
    return redact(label)


def show_account_labels(picker: Any) -> None:
    """Draw *picker*'s accounts as demo mode shows them.

    Only the text changes: each option's value stays the real label, so
    the chosen account and every lookup made with it are unaffected.
    """
    accounts = picker.accounts
    if not accounts or not picker.display:
        return
    try:
        select = picker.query_one(Select)
    except NoMatches:
        return
    app = picker.app
    with select.prevent(Select.Changed):
        select.set_options([(shown_label(app, ref.label), ref.label) for ref in accounts])
        select.value = picker.account
        # The label may have changed while the selected option's value stayed the same.
        select.mutate_reactive(Select.value)


# ---------------------------------------------------------------------------
# Audit details
# ---------------------------------------------------------------------------


def with_account(
    app: Any, provider: str, account: Optional[str], details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """A copy of *details* naming *account* (a real label) when it matters.

    It matters whenever the provider has several configured accounts, usable
    or not: the same rule that makes a server row show ``label/name``.
    """
    recorded = dict(details or {})
    registry = registry_for(app, provider)
    if account and registry is not None and registry.is_multi(provider):
        recorded["account"] = account
    return recorded


def row_account(app: Any, row: Optional[Dict[str, Any]]) -> str:
    """The real account label of a drawn server row ("" when it has none).

    Demo mode draws a stand-in label; the audit log keeps the real one.
    """
    if not isinstance(row, dict):
        return ""
    real = connection_instance(app, row)
    return str((real or {}).get("account") or "")


class ServerAuditMixin:
    """Per-server screens: audit details naming the server's account.

    The host screen keeps the server's row, as drawn, in ``_instance``.
    """

    _instance: Dict[str, Any]

    def _audit_details(self, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """A copy of *details*, naming the server's account when it matters."""
        app = self.app  # type: ignore[attr-defined]
        return with_account(
            app, row_provider(self._instance), row_account(app, self._instance), details,
        )
