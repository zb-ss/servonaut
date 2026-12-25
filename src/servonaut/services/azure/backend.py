"""One Azure account as a provider backend.

A listing covers only the subscriptions the account names. One that the login
cannot read is reported and the listing is incomplete, so that nothing is
saved over the cached servers. A query that got no usable answer fails the
listing as a whole.

A power action is sent once, to a machine whose ``vmId`` was read from that
machine immediately before: a name alone may by now belong to another one.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import httpx

from servonaut.config.azure_accounts import (
    AzureAccountSettings,
    resource_group_problem,
    subscription_problem,
)
from servonaut.providers.contract import (
    ErrorCode,
    ListingProblem,
    PowerAction,
    ServerListing,
    ServerRecord,
)
from servonaut.services.azure.auth import TokenSource
from servonaut.services.azure.client import ArmClient, ArmSession
from servonaut.services.azure.errors import AzureError, AzureReason, azure_error
from servonaut.services.azure.locations import VM_ID_RE, AzureLocationStore, Place
from servonaut.services.azure.mapping import place_of, state_from_statuses, to_record
from servonaut.services.azure.query import list_query, lookup_query

logger = logging.getLogger(__name__)

# The states of a subscription whose machines can be read.
USABLE_SUBSCRIPTION_STATES = ("enabled", "warned")
_ACTIONS = {
    PowerAction.START: "start",
    # Not ``powerOff``: a machine that is only powered off is still billed.
    PowerAction.STOP: "deallocate",
    PowerAction.REBOOT: "restart",
}
# Azure's code for a resource group it does not have.
GROUP_NOT_FOUND = "ResourceGroupNotFound"
# After one of these, a sent action may or may not have been accepted.
_NO_ANSWER = (AzureReason.TIMEOUT, AzureReason.UNREACHABLE)
_OUTCOME_UNKNOWN = (
    "Azure did not answer, so it is not known whether the {action} worked. "
    "Refresh the list and look at the server's state before you do anything else."
)


@dataclass(frozen=True)
class AzureLimits:
    """How long and how hard one account's calls may work."""

    request_timeout_seconds: float
    sign_in_timeout_seconds: float
    operation_wait_seconds: float
    listing_timeout_seconds: float
    state_settle_seconds: float
    page_size: int


def subscription_refusal(
    subscription: str, visible: Mapping[str, Mapping[str, Any]],
) -> Optional[AzureError]:
    """Why the login cannot read *subscription*, or None.

    Args:
        visible: The subscriptions the login sees, by lower-cased id.
    """
    entry = visible.get(subscription)
    if entry is None:
        return azure_error(AzureReason.NO_SUBSCRIPTION_ACCESS, subscription=subscription)
    if str(entry.get("state", "")).lower() not in USABLE_SUBSCRIPTION_STATES:
        return azure_error(AzureReason.SUBSCRIPTION_DISABLED, subscription=subscription)
    return None


async def visible_subscriptions(
    session: ArmSession, *, deadline: Optional[float] = None,
) -> Dict[str, Mapping[str, Any]]:
    """The subscriptions the login sees, by lower-cased id."""
    return {
        str(entry.get("subscriptionId", "")).lower(): entry
        for entry in await session.subscriptions(deadline=deadline)
    }


async def missing_group(
    session: ArmSession, groups: Sequence[str], subscriptions: Sequence[str],
    *, deadline: float,
) -> Optional[AzureError]:
    """The error for the first of *groups* that no subscription has.

    Resource Graph answers "nothing" for a group that does not exist. A group
    counts as missing only when every subscription says so; any other answer,
    a refusal too, leaves it alone.

    Raises:
        AzureError: No answer came in time, which says nothing about the group.
    """
    for group in groups:
        for subscription in subscriptions:
            try:
                await session.permissions(
                    f"/subscriptions/{subscription}/resourceGroups/{group}",
                    deadline=deadline,
                )
            except AzureError as exc:
                if exc.reason in _NO_ANSWER:
                    raise
                if exc.detail == GROUP_NOT_FOUND:
                    continue
            break
        else:
            if subscriptions:
                return _settings_error(
                    f"The resource group {group} does not exist in the subscriptions "
                    "of this Azure account. Correct the name in Settings, Azure, or "
                    "remove it."
                )
    return None


class AzureBackend:
    """The virtual machines of one account (a ``ProviderBackend``)."""

    def __init__(
        self, settings: AzureAccountSettings, limits: AzureLimits, *,
        tokens: Optional[TokenSource] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        locations: Optional[AzureLocationStore] = None,
        held_elsewhere: Optional[Mapping[str, str]] = None,
    ) -> None:
        """Remember how to reach the account; nothing is read or called here.

        Args:
            locations: Where servers were last seen; without one, each action
                searches for its server.
            held_elsewhere: Subscriptions this account must leave to an
                earlier one, with that account's label.
        """
        self._settings = settings
        self._limits = limits
        self._tokens = tokens or TokenSource(
            settings, timeout_seconds=limits.sign_in_timeout_seconds,
            request_timeout_seconds=limits.request_timeout_seconds, transport=transport,
        )
        self._client = ArmClient(settings, limits, self._tokens, transport=transport)
        self._locations = locations
        self._held = dict(held_elsewhere or {})

    # ------------------------------------------------------------------
    # The contract
    # ------------------------------------------------------------------

    async def list_servers(self) -> ServerListing:
        problems = self._setting_problems()
        subscriptions = self._subscriptions()
        query = self._list_query()
        if not subscriptions and self._held:
            return ServerListing((), True, tuple(problems))
        if not subscriptions:
            raise self._no_subscription()
        deadline = asyncio.get_running_loop().time() + self._limits.listing_timeout_seconds
        await self._sign_in()
        async with self._client.session() as session:
            readable, refused = await self._readable(session, subscriptions, deadline)
            problems.extend(
                ListingProblem(subscription, error.code, error.message)
                for subscription, error in refused.items()
            )
            rows = await session.graph_rows(query, readable, deadline=deadline)
            if not refused:  # else the group may be in the refused one
                await self._require_groups(session, rows, readable, deadline)
            servers, places, unnamed = self._records(rows)
            await self._settle(session, servers, places, deadline)
        if self._locations is not None:
            self._locations.replace(places)
        problems.extend(_without_id(unnamed))
        # An incomplete listing is not saved, so what was cached of a refused
        # subscription stays.
        return ServerListing(tuple(servers.values()), not refused, tuple(problems))

    async def server_state(self, native_id: str) -> str:
        await self._sign_in()
        async with self._client.session() as session:
            _place, machine = await self._locate(session, native_id)
        return _state(machine)

    async def power(self, native_id: str, action: PowerAction) -> None:
        """Ask for *action* once; returns when Azure accepted it.

        An operation that is still running after the configured wait is not a
        failure.
        """
        await self._sign_in()
        async with self._client.session() as session:
            place, _machine = await self._locate(session, native_id)
            try:
                operation = await session.vm_action(place, _ACTIONS[action])
                if operation:
                    await session.wait_operation(
                        operation, wait_seconds=self._limits.operation_wait_seconds,
                    )
            except AzureError as exc:
                if exc.reason not in _NO_ANSWER:
                    raise
                raise AzureError(
                    exc.code, _OUTCOME_UNKNOWN.format(action=action.value),
                    reason=exc.reason,
                ) from None
            finally:
                # Also after a failure or no answer: it may have been accepted.
                if self._locations is not None:
                    self._locations.mark_acted(native_id, time.time())

    # ------------------------------------------------------------------
    # What the settings ask for
    # ------------------------------------------------------------------

    def _subscriptions(self) -> Tuple[str, ...]:
        return tuple(
            value for value in self._settings.subscription_ids
            if subscription_problem(value) is None and value not in self._held
        )

    def _setting_problems(self) -> List[ListingProblem]:
        """What the listing leaves out because of the settings."""
        found = [
            ListingProblem(value, ErrorCode.INVALID_SETTINGS, problem)
            for values, check in (
                (self._settings.subscription_ids, subscription_problem),
                (self._settings.resource_groups, resource_group_problem),
            )
            for value in values
            if (problem := check(value)) is not None
        ]
        found.extend(
            ListingProblem(
                value, ErrorCode.CONFLICT,
                f"Subscription {value} is already listed by the account {label}. Use one "
                "account per subscription, or give each account its own resource groups.",
            )
            for value, label in self._held.items()
        )
        return found

    def _list_query(self) -> str:
        """The query for the usable group names.

        Raises:
            AzureError: Groups are named and none of them is usable; without
                the filter every group would be listed.
        """
        named = self._settings.resource_groups
        usable = [name for name in named if resource_group_problem(name) is None]
        if named and not usable:
            raise _settings_error(resource_group_problem(named[0]))
        return list_query(usable)

    def _no_subscription(self) -> AzureError:
        for value in self._settings.subscription_ids:
            problem = subscription_problem(value)
            if problem is not None:
                return _settings_error(problem)
        return _settings_error(
            "No subscription is set for this Azure account. Add a subscription ID "
            "in Settings."
        )

    async def _sign_in(self) -> None:
        try:
            await self._tokens.token()
        except AzureError as exc:
            # The sign-in library's own loggers are silent.
            logger.warning("Azure sign-in failed: %s", exc.reason.value)
            raise

    # ------------------------------------------------------------------
    # Listing
    # ------------------------------------------------------------------

    async def _readable(
        self, session: ArmSession, subscriptions: Sequence[str], deadline: float,
    ) -> Tuple[Tuple[str, ...], Dict[str, AzureError]]:
        """The subscriptions to query, and why each other one is left out.

        Resource Graph answers "nothing" for one the login cannot read, which
        would look like an empty subscription.

        Raises:
            AzureError: None of them can be read.
        """
        visible = await visible_subscriptions(session, deadline=deadline)
        refused = {
            value: error for value in subscriptions
            if (error := subscription_refusal(value, visible)) is not None
        }
        readable = tuple(value for value in subscriptions if value not in refused)
        if not readable:
            raise next(iter(refused.values()))
        return readable, refused

    async def _require_groups(
        self, session: ArmSession, rows: Sequence[Mapping[str, Any]],
        subscriptions: Sequence[str], deadline: float,
    ) -> None:
        """Stop for a named group that does not exist: its servers would vanish.

        Only a group without a server is asked about.
        """
        found = {str(row.get("resourceGroup", "")).lower() for row in rows}
        empty = [
            name for name in self._settings.resource_groups
            if resource_group_problem(name) is None and name.lower() not in found
        ]
        error = await missing_group(session, empty, subscriptions, deadline=deadline)
        if error is not None:
            raise error

    def _records(
        self, rows: Sequence[Mapping[str, Any]],
    ) -> Tuple[Dict[str, ServerRecord], Dict[str, Place], Dict[str, int]]:
        """Servers and their places by ``vmId``; rows without one, counted."""
        servers: Dict[str, ServerRecord] = {}
        places: Dict[str, Place] = {}
        unnamed: Dict[str, int] = {}
        seen = set()
        for row in rows:
            resource = str(row.get("id", "")).lower()
            if resource and resource in seen:
                continue
            seen.add(resource)
            record = to_record(row, default_username=self._settings.default_username)
            if record is None:
                subscription = str(row.get("subscriptionId", "")).lower()
                unnamed[subscription] = unnamed.get(subscription, 0) + 1
                continue
            servers.setdefault(record.id, record)
            place = place_of(row)
            if place is not None:
                places.setdefault(record.id, place)
        return servers, places, unnamed

    async def _settle(
        self, session: ArmSession, servers: Dict[str, ServerRecord],
        places: Mapping[str, Place], deadline: float,
    ) -> None:
        """Read the state of servers just acted on from the machines themselves.

        Resource Graph still shows the old one for a while. A read that fails
        keeps what Resource Graph said.
        """
        if self._locations is None:
            return
        cutoff = time.time() - self._limits.state_settle_seconds
        for vm_id in self._locations.acted_since(cutoff):
            if vm_id not in servers or vm_id not in places:
                continue
            remaining = deadline - asyncio.get_running_loop().time()
            try:
                machine = await asyncio.wait_for(
                    session.vm(places[vm_id]), max(0.0, remaining),
                )
            except (AzureError, asyncio.TimeoutError) as exc:
                logger.debug("A state after an action cannot be read: %s", type(exc).__name__)
                continue
            if _vm_id(machine) == vm_id:
                servers[vm_id] = dataclasses.replace(servers[vm_id], state=_state(machine))

    # ------------------------------------------------------------------
    # One server
    # ------------------------------------------------------------------

    async def _locate(
        self, session: ArmSession, vm_id: str,
    ) -> Tuple[Place, Mapping[str, Any]]:
        """Where the server with this ``vmId`` is now, and the machine there.

        Raises:
            AzureError: No machine of the account has this id.
        """
        if not VM_ID_RE.fullmatch(vm_id):
            raise azure_error(AzureReason.SERVER_NOT_FOUND)
        subscriptions = self._subscriptions()
        if not subscriptions:
            raise self._no_subscription()
        known = self._locations.get(vm_id) if self._locations is not None else None
        if known is not None and known.subscription in subscriptions:
            machine = await _machine(session, known, vm_id)
            if machine is not None:
                return known, machine
        deadline = asyncio.get_running_loop().time() + self._limits.listing_timeout_seconds
        rows = await session.graph_rows(
            lookup_query(vm_id), subscriptions, deadline=deadline,
        )
        for place in filter(None, map(place_of, rows)):
            machine = await _machine(session, place, vm_id)
            if machine is not None:
                if self._locations is not None:
                    self._locations.add(vm_id, place)
                return place, machine
        raise azure_error(AzureReason.SERVER_NOT_FOUND)


async def _machine(
    session: ArmSession, place: Place, vm_id: str,
) -> Optional[Mapping[str, Any]]:
    """The machine at *place* when it is the one with *vm_id*."""
    try:
        machine = await session.vm(place)
    except AzureError as exc:
        if exc.reason is AzureReason.SERVER_NOT_FOUND:
            return None
        raise
    return machine if _vm_id(machine) == vm_id.lower() else None


def _properties(machine: Mapping[str, Any]) -> Mapping[str, Any]:
    properties = machine.get("properties")
    return properties if isinstance(properties, Mapping) else {}


def _vm_id(machine: Mapping[str, Any]) -> str:
    return str(_properties(machine).get("vmId", "")).lower()


def _state(machine: Mapping[str, Any]) -> str:
    view = _properties(machine).get("instanceView")
    return state_from_statuses(view.get("statuses") if isinstance(view, Mapping) else None)


def _without_id(unnamed: Mapping[str, int]) -> List[ListingProblem]:
    """One problem per subscription; it names no machine."""
    problems = []
    for subscription, count in unnamed.items():
        error = azure_error(AzureReason.NO_VM_ID, detail=str(count))
        problems.append(ListingProblem(subscription, error.code, error.message))
    return problems


def _settings_error(message: Optional[str]) -> AzureError:
    return AzureError(
        ErrorCode.INVALID_SETTINGS, message or "", reason=AzureReason.SETTINGS_PROBLEM,
    )
