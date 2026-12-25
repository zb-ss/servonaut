"""Azure accounts as the config describes them.

The ``azure`` block is the first account and its ``accounts`` list adds more,
as for every other provider. This module reads that shape for everything that
needs it. It does no IO, never raises on a hand-edited value (one of the wrong
type reads as empty) and does not look at ``azure.enabled``.

A client secret is handled here only as written in the config: a literal or a
reference. It is never resolved, shown in a repr or named in a problem text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Pattern, Sequence, Set, Tuple

from servonaut.config import gcp_accounts
from servonaut.config.accounts import AZURE, AccountRef, primary_label

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig

SIGN_IN_MACHINE = "machine"
SIGN_IN_CLIENT_SECRET = "client_secret"
CLOUDS = ("public", "usgov", "china")

SUBSCRIPTION_ID_RE: Pattern[str] = re.compile(
    r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$", re.IGNORECASE,
)
# A directory (tenant) ID or one of its domains; it becomes part of a URL path,
# so dots alone are not one.
TENANT_ID_RE: Pattern[str] = re.compile(r"^(?=.*[A-Za-z0-9])[A-Za-z0-9.-]{1,253}$")
# Azure's rule: it may not end in a dot.
RESOURCE_GROUP_RE: Pattern[str] = re.compile(r"^[-\w.()]{0,89}[-\w()]$")
SSH_USER_RE: Pattern[str] = re.compile(gcp_accounts.SSH_USER_RE)


@dataclass(frozen=True)
class AzureAccountSettings:
    """Effective settings of one Azure account.

    Attributes:
        ref: The account's identity; ``primary`` for the ``azure`` block itself.
        subscription_ids: Subscriptions to list, lower-cased, without repeats.
        resource_groups: Groups to list from; empty means every group.
        sign_in: ``SIGN_IN_MACHINE`` or ``SIGN_IN_CLIENT_SECRET``. An account
            that does not ask for the machine's login never falls back to it.
        tenant_id: Directory (tenant) ID or domain; may be empty.
        client_id: Application (client) ID of the app registration.
        client_secret: The unresolved reference; empty for a machine sign-in.
        default_username: SSH user name; empty uses the app's default.
        cloud: One of ``CLOUDS``, the same for every account; empty when the
            config names an unknown one.

    Nothing is checked here: see the ``*_problem`` functions before using the
    values. :func:`sign_in_problem` comes before any request.
    """

    ref: AccountRef
    subscription_ids: Tuple[str, ...]
    resource_groups: Tuple[str, ...]
    sign_in: str
    tenant_id: str
    client_id: str
    client_secret: str = field(repr=False)
    default_username: str
    cloud: str


def configured_azure_accounts(config: "AppConfig") -> List[AzureAccountSettings]:
    """Every account the config describes, the first one even without subscriptions.

    For the settings screen, which edits the first account before it exists.
    """
    block = config.azure
    cloud = _cloud(block.cloud)
    first = AccountRef(AZURE, primary_label(AZURE, config), True)
    accounts = [_settings(first, block, cloud)]
    extras = block.accounts if isinstance(block.accounts, list) else []
    for extra in extras:
        ref = AccountRef(AZURE, _text(getattr(extra, "label", "")), False)
        accounts.append(_settings(ref, extra, cloud))
    return accounts


def azure_accounts(config: "AppConfig") -> List[AzureAccountSettings]:
    """The accounts that exist, the first one before the extra ones.

    The first account does not exist while it names no subscription: switching
    Azure on alone must not fail a listing at every start.
    """
    return [
        account for account in configured_azure_accounts(config)
        if account.subscription_ids or not account.ref.primary
    ]


def subscription_problem(value: str) -> Optional[str]:
    """Why *value* is not a subscription id, or None when it is one."""
    if isinstance(value, str) and SUBSCRIPTION_ID_RE.fullmatch(value):
        return None
    # The value is not repeated: it may be a secret pasted into the wrong field.
    return (
        "This is not a subscription ID. Use the ID, such as "
        "12345678-1234-1234-1234-123456789abc, not the subscription's name."  # leak-guard:allow, a made-up ID
    )


def resource_group_problem(value: str) -> Optional[str]:
    """Why *value* cannot name a resource group, or None when it can."""
    if isinstance(value, str) and RESOURCE_GROUP_RE.fullmatch(value):
        return None
    return (
        "This is not a resource group name. Use at most 90 letters, digits, "
        "'-', '_', '.', '(' or ')', not ending in '.'."
    )


def sign_in_problem(settings: AzureAccountSettings) -> Optional[str]:
    """Why the account's sign-in settings cannot work, or None.

    Must be checked before any request or sign-in is made for the account,
    with either kind of sign-in: it also refuses an unknown cloud, where a
    guessed one would send a client secret to the wrong login host.

    The texts never repeat a value: a secret pasted into the wrong field must
    not be shown.
    """
    if settings.cloud not in CLOUDS:
        return (
            "The Azure cloud in the config file is not known. Use public, usgov "
            "or china."
        )
    tenant = settings.tenant_id
    if tenant and not TENANT_ID_RE.fullmatch(tenant):
        return "The directory (tenant) ID is not valid. Copy it from the Azure portal."
    if settings.sign_in != SIGN_IN_CLIENT_SECRET:
        return None
    if not tenant:
        return "An app registration needs a directory (tenant) ID. Enter it."
    if not SUBSCRIPTION_ID_RE.fullmatch(settings.client_id):
        return (
            "An app registration needs its application (client) ID. Copy it "
            "from the Azure portal."
        )
    if not settings.client_secret:
        return "An app registration needs a client secret. Enter it."
    return None


def identifying_values(config: "AppConfig") -> Dict[str, Tuple[str, ...]]:
    """The values that tell whose Azure this is, for demo mode to hide.

    Returns:
        ``"ids"``: subscription, tenant and client ids. ``"names"``: resource
        groups, configured labels and SSH user names. No client secret.
    """
    accounts = configured_azure_accounts(config)
    ids: List[str] = []
    names: List[str] = [_text(config.azure.label)]
    names.extend(account.ref.label for account in accounts if not account.ref.primary)
    for account in accounts:
        ids.extend((*account.subscription_ids, account.tenant_id, account.client_id))
        names.extend((*account.resource_groups, account.default_username))
    return {"ids": _unique(ids), "names": _unique(names)}


def _settings(ref: AccountRef, entry: Any, cloud: str) -> AzureAccountSettings:
    secret = _text(getattr(entry, "client_secret", ""))
    sign_in = _sign_in(getattr(entry, "sign_in", ""), secret)
    subscriptions = _strings(getattr(entry, "subscription_ids", None))
    return AzureAccountSettings(
        ref=ref,
        subscription_ids=_unique([value.lower() for value in subscriptions]),
        resource_groups=_resource_groups(getattr(entry, "resource_groups", None)),
        sign_in=sign_in,
        tenant_id=_text(getattr(entry, "tenant_id", "")),
        client_id=_text(getattr(entry, "client_id", "")),
        client_secret=secret if sign_in == SIGN_IN_CLIENT_SECRET else "",
        default_username=_text(getattr(entry, "default_username", "")),
        cloud=cloud,
    )


def _sign_in(value: Any, secret: str) -> str:
    """No choice means the machine's login; an unreadable choice never does.

    Nor does a missing one beside a saved secret: the account belongs to an app
    registration whose choice was lost, and the machine's login may reach more.
    """
    if value == SIGN_IN_MACHINE or (value in (None, "") and not secret):
        return SIGN_IN_MACHINE
    return SIGN_IN_CLIENT_SECRET


def _cloud(value: Any) -> str:
    """No name means the public cloud; an unreadable one never does."""
    if value is not None and not isinstance(value, str):
        return ""
    name = _text(value).lower() or CLOUDS[0]
    return name if name in CLOUDS else ""


def _resource_groups(value: Any) -> Tuple[str, ...]:
    """Azure ignores the case of a group's name; the first spelling is kept."""
    groups: Dict[str, str] = {}
    for name in _strings(value):
        groups.setdefault(name.casefold(), name)
    return tuple(groups.values())


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _strings(value: Any) -> Tuple[str, ...]:
    """The non-empty strings of a list, stripped, without repeats, in order."""
    if not isinstance(value, (list, tuple)):
        return ()
    return _unique([_text(item) for item in value])


def _unique(values: Sequence[str]) -> Tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def group_names(resource_groups: Sequence[str]) -> Set[str]:
    """The usable group names, without case, as Azure compares them."""
    return {
        name.casefold() for name in resource_groups if resource_group_problem(name) is None
    }


def listings_overlap(first: Sequence[str], second: Sequence[str]) -> bool:
    """Whether two accounts naming one subscription could list the same server.

    Takes each account's resource groups; none named means every group.
    """
    if not first or not second:
        return True
    return bool(group_names(first) & group_names(second))
