"""Trying out an account, for the connection test in Settings.

The report carries reason codes and the kind of sign-in, so the screen can word
every outcome itself; the messages are the English sentences for everything
else. A test only reads: it changes nothing in Azure.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Any, List, Mapping, Optional, Sequence, Tuple

import httpx

from servonaut.config.azure_accounts import (
    AzureAccountSettings,
    resource_group_problem,
    subscription_problem,
)
from servonaut.services.azure.auth import IdentityKind, TokenSource
from servonaut.services.azure.backend import (
    GROUP_NOT_FOUND,
    AzureLimits,
    missing_group,
    subscription_refusal,
    visible_subscriptions,
)
from servonaut.services.azure.client import ArmClient, ArmSession
from servonaut.services.azure.errors import (
    TENANT_IGNORED_ENV,
    AzureError,
    AzureReason,
    azure_error,
    tenant_is_ignored,
)
from servonaut.services.azure.query import count_query

POWER_ACTIONS: Tuple[str, ...] = tuple(
    f"Microsoft.Compute/virtualMachines/{name}/action"
    for name in ("start", "deallocate", "restart")
)

# Which way of signing in answered, as the report words it.
IDENTITY_SENTENCES = {
    IdentityKind.APP_REGISTRATION: "Signed in with the app registration.",
    IdentityKind.ENVIRONMENT:
        "Signed in with the Azure credentials in this computer's environment variables.",
    IdentityKind.WORKLOAD_IDENTITY: "Signed in with this computer's workload identity.",
    IdentityKind.MANAGED_IDENTITY: "Signed in with this computer's managed identity.",
    IdentityKind.SHARED_TOKEN_CACHE:
        "Signed in with a login that another Microsoft program keeps on this computer.",
    IdentityKind.VISUAL_STUDIO_CODE: "Signed in with the Azure login of Visual Studio Code.",
    IdentityKind.AZURE_CLI: "Signed in with the Azure CLI login (az login).",
    IdentityKind.POWERSHELL: "Signed in with the Azure PowerShell login.",
    IdentityKind.DEVELOPER_CLI: "Signed in with the Azure Developer CLI login (azd).",
    IdentityKind.UNKNOWN: "Signed in with this computer's Azure login.",
}


@dataclass(frozen=True)
class SubscriptionCheck:
    """One subscription's outcome. ``servers`` and ``power`` are None when unknown.

    ``entry`` is set for an unusable ID: its place in the account, which
    ``subscription_id`` then names instead of the value.
    """

    subscription_id: str
    reason: Optional[AzureReason]
    message: str
    servers: Optional[int]
    power: Optional[bool]
    entry: Optional[int] = None


@dataclass(frozen=True)
class ConnectionReport:
    """The outcome of a connection test.

    Attributes:
        sign_in_kind: ``"machine"`` or ``"client_secret"``.
        reason: Why nothing could be tried, else None.
        message: The sentence for ``reason`` alone; else which sign-in answered.
        subscriptions: One entry per subscription, in the configured order.
        suggested_subscriptions: What the login sees, when none is set.
        detail: The ``AADSTS`` number or Azure's error code, when there is one.
        identity: Which way of signing in answered; None when none did.
        tenant_ignored: The account's directory ID has no effect.
    """

    sign_in_kind: str
    reason: Optional[AzureReason]
    message: str
    subscriptions: Tuple[SubscriptionCheck, ...] = ()
    suggested_subscriptions: Tuple[str, ...] = ()
    detail: str = ""
    identity: Optional[IdentityKind] = None
    tenant_ignored: bool = False


async def check_account(
    settings: AzureAccountSettings, limits: AzureLimits, *,
    tokens: Optional[TokenSource] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> ConnectionReport:
    """Sign in, then ask what each subscription holds and allows. Never raises."""
    tokens = tokens or TokenSource(
        settings, timeout_seconds=limits.sign_in_timeout_seconds,
        request_timeout_seconds=limits.request_timeout_seconds, transport=transport,
    )
    identity: Optional[IdentityKind] = None
    ignored = tenant_is_ignored(settings.sign_in, settings.tenant_id)
    try:
        # The point is to try the sign-in, not to reuse an earlier one.
        tokens.forget()
        identity = await tokens.identity()
        client = ArmClient(settings, limits, tokens, transport=transport)
        checks, suggested, missing = await asyncio.wait_for(
            _check(settings, client, limits), limits.listing_timeout_seconds,
        )
    except AzureError as exc:
        return _failed(settings, exc, identity, ignored)
    except asyncio.TimeoutError:
        return _failed(settings, azure_error(AzureReason.TIMEOUT), identity, ignored)
    except Exception as exc:  # noqa: BLE001 - a test reports, it never crashes
        return ConnectionReport(
            settings.sign_in, AzureReason.OTHER,
            f"The connection test failed ({type(exc).__name__}).",
            identity=identity, tenant_ignored=ignored,
        )
    return _passed(settings, identity, ignored, checks, suggested, missing)


def _passed(
    settings: AzureAccountSettings, identity: IdentityKind, ignored: bool,
    checks: Tuple[SubscriptionCheck, ...], suggested: Tuple[str, ...],
    missing: Optional[AzureError],
) -> ConnectionReport:
    """The report of a test that signed in and could ask."""
    reason, message = None, IDENTITY_SENTENCES[identity]
    if ignored:
        message = (
            f"{message} The directory (tenant) ID of this account has no effect, "
            f"because {TENANT_IGNORED_ENV} is set."
        )
    if not settings.subscription_ids:
        reason = AzureReason.SETTINGS_PROBLEM
        message = "Add a subscription ID to this account."
    elif missing is not None:
        reason, message = missing.reason, missing.message
    return ConnectionReport(
        settings.sign_in, reason, message, checks, suggested,
        identity=identity, tenant_ignored=ignored,
    )


def _failed(
    settings: AzureAccountSettings, error: AzureError,
    identity: Optional[IdentityKind], ignored: bool,
) -> ConnectionReport:
    return ConnectionReport(
        settings.sign_in, error.reason, error.message,
        detail=error.detail, identity=identity, tenant_ignored=ignored,
    )


async def _check(
    settings: AzureAccountSettings, client: ArmClient, limits: AzureLimits,
) -> Tuple[Tuple[SubscriptionCheck, ...], Tuple[str, ...], Optional[AzureError]]:
    deadline = asyncio.get_running_loop().time() + limits.listing_timeout_seconds
    async with client.session() as session:
        visible = await visible_subscriptions(session, deadline=deadline)
        checks = [
            await _check_subscription(
                session, number, value, visible, settings.resource_groups, deadline,
            )
            for number, value in enumerate(settings.subscription_ids, 1)
        ]
        missing = None
        if checks and all(check.reason is None for check in checks):
            groups = [
                name for name in settings.resource_groups
                if resource_group_problem(name) is None
            ]
            missing = await missing_group(
                session, groups, [check.subscription_id for check in checks],
                deadline=deadline,
            )
    suggested: Tuple[str, ...] = ()
    if not settings.subscription_ids:
        suggested = tuple(
            value for value in visible
            if subscription_problem(value) is None
            and subscription_refusal(value, visible) is None
        )
    return tuple(checks), suggested, missing


async def _check_subscription(
    session: ArmSession, number: int, subscription: str,
    visible: Mapping[str, Mapping[str, Any]], groups: Sequence[str], deadline: float,
) -> SubscriptionCheck:
    problem = subscription_problem(subscription)
    if problem is not None:
        # The value is not repeated: it may be a secret pasted into the wrong field.
        return SubscriptionCheck(
            f"Subscription entry {number}", AzureReason.SETTINGS_PROBLEM, problem,
            None, None, entry=number,
        )
    usable = [name for name in groups if resource_group_problem(name) is None]
    if groups and not usable:  # without a filter every group would be counted
        return SubscriptionCheck(
            subscription, AzureReason.SETTINGS_PROBLEM,
            resource_group_problem(groups[0]), None, None,
        )
    refusal = subscription_refusal(subscription, visible)
    if refusal is None:
        try:
            servers = await _count(session, subscription, usable, deadline)
        except AzureError as exc:
            refusal = exc
    if refusal is not None:
        return SubscriptionCheck(subscription, refusal.reason, refusal.message, None, None)
    power = await _power_allowed(session, subscription, usable, deadline)
    return SubscriptionCheck(subscription, None, "", servers, power)


async def _count(
    session: ArmSession, subscription: str, groups: Sequence[str], deadline: float,
) -> Optional[int]:
    """The machines a listing would show."""
    rows = await session.graph_rows(
        count_query(groups), [subscription], deadline=deadline,
    )
    total = rows[0].get("servers") if rows else None
    return total if type(total) is int else None


async def _power_allowed(
    session: ArmSession, subscription: str, groups: Sequence[str], deadline: float,
) -> Optional[bool]:
    """Whether start, stop and restart are all allowed; None when not told.

    With resource groups named, the roles may sit on the groups only, so each
    one the subscription has is asked.
    """
    scope = f"/subscriptions/{subscription}"
    scopes = [f"{scope}/resourceGroups/{name}" for name in groups] or [scope]
    answers = []
    for each in scopes:
        try:
            answers.append(await session.permissions(each, deadline=deadline))
        except AzureError as exc:
            if exc.detail != GROUP_NOT_FOUND:
                return None
    if not answers:
        return None
    return all(
        _allows(granted, action) for granted in answers for action in POWER_ACTIONS
    )


def _allows(granted: List[Mapping[str, Any]], action: str) -> bool:
    """Whether any role entry grants *action* and does not take it back."""
    return any(
        _matches(entry.get("actions"), action)
        and not _matches(entry.get("notActions"), action)
        for entry in granted
    )


def _matches(patterns: Any, action: str) -> bool:
    """Azure's patterns: ``*`` stands for anything, and case does not count."""
    return any(
        re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), action, re.IGNORECASE)
        for pattern in (patterns if isinstance(patterns, list) else [])
        if isinstance(pattern, str)
    )
