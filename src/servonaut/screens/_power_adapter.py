"""Start, stop and reboot as the server actions screen runs them, per provider.

:func:`power_adapter` picks the adapter of a server row from its provider's
declared capabilities. An adapter knows the provider's calls, its states and
what the user reads; the screen only drives it.

A provider shipped with the app adds a sentence to a confirmation by
subclassing :class:`ContractPowerAdapter`, overriding
:meth:`PowerAdapter.provider_confirmation` and listing the class in
``BUILTIN_ADAPTERS``. A registered connector has no way to supply that text.
"""

from __future__ import annotations

from typing import Any, Dict, Mapping, Optional, Tuple, Type, Union

from textual.content import Content

from servonaut.i18n import tr
from servonaut.providers import (
    AWS,
    BUILTIN_ONLY,
    ProviderDescriptor,
    descriptor_for,
)
from servonaut.providers.contract import SERVER_STATES, PowerAction
from servonaut.screens._provider_accounts import row_account, with_account
from servonaut.services.hetzner_service import _STATUS_MAP as _HETZNER_STATUS_MAP
from servonaut.utils.markup import literal

POWER_ACTIONS: Tuple[str, ...] = ("start", "stop", "reboot")

POWER_HELP: Dict[str, str] = {
    "start": "Power this server on.",
    "stop": "Gracefully stop this server.",
    "reboot": "Reboot this server.",
}

_ACTION_LABELS: Dict[str, str] = {"start": "Start", "stop": "Stop", "reboot": "Reboot"}

# States considered transitional vs terminal during provider power operations.
_TRANSITIONAL_STATES = frozenset({
    "pending", "starting", "initializing", "stopping", "rebuilding", "migrating", "deleting",
})
_TERMINATED_STATES = frozenset({"terminated", "shutting-down", "deleting"})


def is_terminated_state(state: object) -> bool:
    """Whether a cloud server in *state* is gone, or on its way to be."""
    return str(state or "").strip().lower() in _TERMINATED_STATES


class PowerAdapter:
    """One server's power actions. Subclasses supply the provider's calls."""

    #: States in which Start can act.
    startable_states: Tuple[str, ...] = ("stopped",)
    #: States a server passes through; it is read again until it leaves them.
    moving_states = _TRANSITIONAL_STATES
    #: States of a server that no longer exists.
    terminated_states = _TERMINATED_STATES

    def __init__(self, app: Any, descriptor: ProviderDescriptor) -> None:
        self._app = app
        self.title = descriptor.title
        self.actions: Tuple[str, ...] = tuple(
            action for action in POWER_ACTIONS
            if f"power.{action}" in descriptor.capabilities
        )
        self.reads_state = "state" in descriptor.capabilities

    @property
    def progress_label(self) -> str:
        """The provider as dialogs and notices name it."""
        return self.title

    def card_title(self) -> Union[str, Content]:
        """The power card's heading."""
        return f"[bold]{self.title}[/bold]"

    # -- provider calls ----------------------------------------------------

    async def run(self, action: str, service: Any, row: Mapping[str, Any]) -> None:
        """Ask the provider for *action*; returns once it is accepted."""
        raise NotImplementedError

    def can_read(self, service: Any) -> bool:
        """Whether the server's state can be read after an action."""
        raise NotImplementedError

    async def read_state(self, service: Any, row: Mapping[str, Any]) -> Optional[str]:
        """The provider's own word for the state now, or None."""
        raise NotImplementedError

    def audit(self, action: str, row: Mapping[str, Any], drawn: Dict[str, Any]) -> None:
        """Record an accepted action, where the provider keeps an audit trail."""

    # -- states ------------------------------------------------------------

    def normalize(self, raw: object) -> Optional[str]:
        """*raw* as a fleet state, or None when it says nothing."""
        if not isinstance(raw, str) or not raw.strip():
            return None
        return raw.strip().lower()

    def is_terminated(self, state: object) -> bool:
        return str(state or "").strip().lower() in self.terminated_states

    def settled(self, action: str, state: Optional[str]) -> bool:
        """Whether *state* is where *action* ends."""
        if action == "stop":
            return state in {"stopped", "off"} or self.is_terminated(state)
        return action in ("start", "reboot") and state == "running"

    def reads_on_open(self, state: str) -> bool:
        """Whether a card showing *state* asks the provider for the state now."""
        return state in self.moving_states

    def keep_polling(self, action: str, state: Optional[str]) -> bool:
        if self.settled(action, state):
            return False
        if state in self.moving_states:
            return True
        # A stop or start may report the prior steady state briefly before moving.
        if action == "stop" and state == "running":
            return True
        return action == "start" and state in {"stopped", "off"}

    def button_states(self, state: object) -> Dict[str, Tuple[bool, str]]:
        """Per action: whether it can run in *state*, and its tooltip."""
        current = str(state or "").strip().lower()
        allowed = {
            "start": current in self.startable_states,
            "stop": current == "running",
            "reboot": current == "running",
        }
        if self.is_terminated(current):
            tips = dict.fromkeys(POWER_ACTIONS, "This server is terminated.")
        elif current in self.moving_states:
            busy = "Server is currently {state}.".format(state=current)
            tips = dict.fromkeys(POWER_ACTIONS, busy)
        else:
            needs = {
                "start": "Start needs a stopped server.",
                "stop": "Stop needs a running server.",
                "reboot": "Reboot needs a running server.",
            }
            tips = {
                action: POWER_HELP[action] if allowed[action] else needs[action]
                for action in POWER_ACTIONS
            }
        return {action: (allowed[action], tips[action]) for action in self.actions}

    # -- what the user reads -----------------------------------------------

    def action_label(self, action: str) -> str:
        return _ACTION_LABELS[action]

    def consequence(self, action: str, server: str) -> Optional[str]:
        """The app's sentence on what *action* does, or None to run unasked."""
        if action == "stop":
            return "This server will shut down and drop any active sessions."
        if action == "reboot":
            return "Active sessions will disconnect while the server restarts."
        return None

    def provider_confirmation(self, action: str, server: str) -> Optional[str]:
        """A sentence a provider shipped with the app adds to the question."""
        return None

    def confirmation(self, action: str, server: str) -> Optional[str]:
        """What to ask before *action*, or None to run without asking."""
        sentences = (
            self.consequence(action, server),
            self.provider_confirmation(action, server),
        )
        return "\n\n".join(filter(None, sentences)) or None

    def unavailable_message(self, server: str) -> str:
        return "{provider} service is unavailable for {server}.".format(
            provider=self.progress_label, server=server,
        )

    def in_progress_message(self, action: str, server: str) -> str:
        if action == "start":
            return "Starting {server}…".format(server=server)
        if action == "stop":
            return "Stopping {server}…".format(server=server)
        return "Rebooting {server}…".format(server=server)

    def done_message(self, action: str, server: str) -> str:
        if action == "start":
            return "Started {server}.".format(server=server)
        if action == "stop":
            return "Stopped {server}.".format(server=server)
        return "Reboot sent to {server}.".format(server=server)

    def failed_message(self, action: str, server: str, reason: str) -> str:
        if action == "start":
            return "Could not start {server}: {reason}".format(server=server, reason=reason)
        if action == "stop":
            return "Could not stop {server}: {reason}".format(server=server, reason=reason)
        return "Could not reboot {server}: {reason}".format(server=server, reason=reason)

    def accepted_message(self, action: str, server: str) -> str:
        """The notice when the outcome cannot be read."""
        if action == "start":
            return (
                "Start for {server} is still in progress; "
                "the instance list will update on refresh."
            ).format(server=server)
        if action == "stop":
            return (
                "Stop for {server} is still in progress; "
                "the instance list will update on refresh."
            ).format(server=server)
        return (
            "Reboot for {server} is still in progress; "
            "the instance list will update on refresh."
        ).format(server=server)

    def unsettled_message(self, action: str, server: str, state: str) -> str:
        """The notice when the wait ended while the server read *state*."""
        if action == "start":
            return (
                "Start for {server} is still in progress ({state}); "
                "the instance list will update on refresh."
            ).format(server=server, state=state)
        if action == "stop":
            return (
                "Stop for {server} is still in progress ({state}); "
                "the instance list will update on refresh."
            ).format(server=server, state=state)
        return (
            "Reboot for {server} is still in progress ({state}); "
            "the instance list will update on refresh."
        ).format(server=server, state=state)


class _ServiceAdapter(PowerAdapter):
    """A provider whose service has one method per action and a state reader."""

    methods: Dict[str, str] = {}
    reader = ""

    def _arguments(self, row: Mapping[str, Any]) -> Tuple[str, ...]:
        return (str(row.get("id") or ""),)

    async def run(self, action: str, service: Any, row: Mapping[str, Any]) -> None:
        await getattr(service, self.methods[action])(*self._arguments(row))

    def can_read(self, service: Any) -> bool:
        return callable(getattr(service, self.reader, None))

    async def read_state(self, service: Any, row: Mapping[str, Any]) -> Optional[str]:
        result = getattr(service, self.reader)(*self._arguments(row))
        if not hasattr(result, "__await__"):
            return None
        return await result


class EC2PowerAdapter(_ServiceAdapter):
    methods = {
        "start": "start_instance",
        "stop": "stop_instance",
        "reboot": "reboot_instance",
    }
    reader = "get_instance_state"

    @property
    def progress_label(self) -> str:
        return "AWS EC2"

    def _arguments(self, row: Mapping[str, Any]) -> Tuple[str, ...]:
        return (str(row.get("id") or ""), str(row.get("region") or ""))

    def audit(self, action: str, row: Mapping[str, Any], drawn: Dict[str, Any]) -> None:
        aws_audit = getattr(self._app, "aws_audit", None)
        if aws_audit is None:
            return
        aws_audit.log_action(
            action=self.methods[action],
            target=str(row.get("id") or ""),
            details=with_account(
                self._app,
                AWS,
                row_account(self._app, drawn),
                {"region": str(row.get("region") or "")},
            ),
            confirmed=True,
        )


class HetznerPowerAdapter(_ServiceAdapter):
    methods = {"start": "power_on", "stop": "shutdown", "reboot": "reboot"}
    reader = "fetch_server_status"
    startable_states = ("stopped", "off")

    @property
    def progress_label(self) -> str:
        return "Hetzner Cloud"

    def normalize(self, raw: object) -> Optional[str]:
        cleaned = super().normalize(raw)
        return None if cleaned is None else _HETZNER_STATUS_MAP.get(cleaned, cleaned)


class ContractPowerAdapter(PowerAdapter):
    """A provider that implements the contract, through its cached listing."""

    # The contract's words: shutting-down is still on its way, not gone.
    moving_states = frozenset(("pending", "shutting-down"))
    terminated_states = frozenset(("terminated",))

    def card_title(self) -> Content:
        # A title from outside the app is never read as markup.
        return literal(self.title, "bold")

    async def run(self, action: str, service: Any, row: Mapping[str, Any]) -> None:
        await service.power(row, PowerAction(action))

    def can_read(self, service: Any) -> bool:
        return self.reads_state

    async def read_state(self, service: Any, row: Mapping[str, Any]) -> Optional[str]:
        return await service.server_state(row)

    def normalize(self, raw: object) -> Optional[str]:
        # "unknown" means the provider could not say, so it is read again.
        return raw if raw in SERVER_STATES and raw != "unknown" else None

    def reads_on_open(self, state: str) -> bool:
        return state == "unknown" or super().reads_on_open(state)

    def button_states(self, state: object) -> Dict[str, Tuple[bool, str]]:
        # A state nobody reported rules nothing out: the provider decides.
        if str(state or "").strip().lower() == "unknown":
            unreported = "The provider did not report the state of this server."
            return dict.fromkeys(self.actions, (True, unreported))
        return super().button_states(state)

    def consequence(self, action: str, server: str) -> Optional[str]:
        # A provider added at run time is always asked about, a start included.
        if action == "start":
            return "This server will be powered on."
        return super().consequence(action, server)

    def accepted_message(self, action: str, server: str) -> str:
        if self.reads_state:
            return super().accepted_message(action, server)
        # Without the state capability nothing was waited for.
        if action == "start":
            return "Start sent to {server}.".format(server=server)
        if action == "stop":
            return "Stop sent to {server}.".format(server=server)
        return "Reboot sent to {server}.".format(server=server)


class GcpPowerAdapter(ContractPowerAdapter):
    """Google Cloud, whose stop and reset do more than their names say."""

    def provider_confirmation(self, action: str, server: str) -> Optional[str]:
        if action == "stop":
            return tr(
                "If this server has a temporary public IP address, Google Cloud "
                "releases it now and assigns a different one at the next start. "
                "A reserved address stays."
            )
        if action == "reboot":
            return tr(
                "Google Cloud resets the server like a power cycle. The operating "
                "system is not shut down first, so unsaved data in memory is lost."
            )
        return None


_BUILT_IN: Dict[str, Type[PowerAdapter]] = {
    AWS: EC2PowerAdapter,
    "hetzner": HetznerPowerAdapter,
}

#: Adapters of the contract providers shipped with the app, by family. Only the
#: names a connector cannot register are looked up here.
BUILTIN_ADAPTERS: Dict[str, Type[ContractPowerAdapter]] = {"gcp": GcpPowerAdapter}


def power_adapter(app: Any, row: Mapping[str, Any]) -> Optional[PowerAdapter]:
    """The adapter that can power *row*'s server, or None when none can."""
    descriptor = descriptor_for(row)
    if descriptor is None:
        return None
    adapter_class: Optional[Type[PowerAdapter]]
    if descriptor.legacy:
        adapter_class = _BUILT_IN.get(descriptor.id)
    elif descriptor.id in BUILTIN_ONLY:
        adapter_class = BUILTIN_ADAPTERS.get(descriptor.id, ContractPowerAdapter)
    else:
        adapter_class = ContractPowerAdapter
    if adapter_class is None:
        return None
    adapter = adapter_class(app, descriptor)
    return adapter if adapter.actions else None
