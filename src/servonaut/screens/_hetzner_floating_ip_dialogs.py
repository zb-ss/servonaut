"""Forms and exact review for project-scoped Floating IP operations."""

from __future__ import annotations

from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Label, Select, Static

from servonaut.screens._provider_accounts import shown_label
from servonaut.utils.hetzner_floating_ip_actions import ALLOCATION_BILLING_WARNING, EARLIER_ALLOCATION_WARNING
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import (
    DIALOG_VERTICAL_BREAKPOINTS,
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)
from servonaut.widgets.safe_header import SafeHeader


GUEST_SETUP = "Configure the Floating IP separately inside the destination server's operating system."
OPERATIONS = {
    "allocate": "Allocate",
    "assign": "Assign",
    "unassign": "Unassign",
    "move": "Move",
    "protect": "Change deletion protection",
    "release": "Release",
}


def shown(app: Any, value: object, kind: str = "name") -> str:
    if value is None or value == "":
        return "Unknown"
    text = single_line_text(str(value))
    if not app.demo_mode:
        return text
    redact = app.redaction_service
    if redact is None:
        return "Hidden"
    if kind == "address":
        return redact.redact_ipv6_address(text) if ":" in text else redact.redact_ip(text)
    if kind == "id":
        return redact.redact_identifier(text)
    return redact.redact_name(text)


def family_label(family: str) -> str:
    return {"ipv4": "IPv4", "ipv6": "IPv6"}.get(family, "Unknown")


def project_line(app: Any, account: str) -> str:
    return f"Project · {shown_label(app, account) if account else 'Default'}"


def server_label(app: Any, server: dict | None, server_id: int | None = None) -> str:
    if server is not None:
        return f"{shown(app, server['name'])} (ID {shown(app, server['id'], 'id')})"
    if server_id is not None:
        return f"Server ID {shown(app, server_id, 'id')}"
    return "Unassigned"


def address_lines(app: Any, address: dict, servers: dict[int, dict] | None = None) -> list[str]:
    server_id = address["server_id"]
    assignment = (
        server_label(app, (servers or {}).get(server_id), server_id)
        if address["assignment_known"] else "Unknown"
    )
    protection = {True: "Enabled", False: "Disabled"}.get(address["delete_protected"], "Unknown")
    return [
        f"Name · {shown(app, address['name'])}",
        f"ID · {shown(app, address['id'], 'id')}",
        f"Address · {shown(app, address['address'], 'address')}",
        f"Family · {family_label(address['family'])}",
        f"Home location · {shown(app, address['home_location'])}",
        f"Network zone · {shown(app, address['network_zone'])}",
        f"Current assignment · {assignment}",
        f"Deletion protection · {protection}",
        *(["Hetzner has blocked this address."] if address.get("blocked") else []),
    ]


def target_problem(address: dict, target: dict) -> str:
    if target["id"] == address["server_id"]:
        return "This is the current server."
    zone = address["network_zone"]
    if not zone or target["network_zone"] != zone:
        return "The server must be in the Floating IP's network zone."
    family = address["family"]
    primary = {"ipv4": "has_primary_ipv4", "ipv6": "has_primary_ipv6"}.get(family)
    if primary is None or target[primary] is not True:
        return f"The server needs a matching Primary {family_label(family)} address."
    return ""


def _target_lines(app: Any, target: dict, family: str) -> list[str]:
    key = {"ipv4": "has_primary_ipv4", "ipv6": "has_primary_ipv6"}.get(family, "")
    primary = "Present" if target.get(key) is True else "Unavailable"
    return [
        f"Target · {server_label(app, target)}",
        f"Target network zone · {shown(app, target['network_zone'])}",
        f"Matching Primary {family_label(family)} · {primary}",
    ]


def review_lines(app: Any, account: str, preview: dict, *, move_step: int = 0) -> list[str]:
    operation, arguments = preview["operation"], preview["arguments"]
    before, target = preview.get("before"), preview.get("target_server")
    lines = [project_line(app, account)]
    if before:
        current = preview.get("current_server")
        servers = {current["id"]: current} if current else None
        lines.extend(address_lines(app, before, servers))
    if target and before:
        lines.extend(_target_lines(app, target, before["family"]))
    if operation == "allocate":
        lines.extend(_allocation_lines(app, arguments, preview.get("network_zone"), preview.get("pricing")))
        if preview.get("earlier_allocation_uncertain"):
            lines.append(EARLIER_ALLOCATION_WARNING)
        else:
            lines.append(ALLOCATION_BILLING_WARNING)
    elif operation == "move" or move_step == 1:
        lines.append("Step 1 of 2. Unassign the address and interrupt traffic to its current server.")
        lines.append("Review the new assignment separately after Hetzner confirms the address is unassigned.")
    elif operation == "assign":
        if move_step == 2:
            lines.append("Step 2 of 2. Assign the confirmed unassigned address to this destination.")
        lines.append(GUEST_SETUP)
    elif operation == "unassign":
        lines.append("Unassigning interrupts traffic to the current server. The address stays allocated and billed.")
    elif operation == "protect":
        state = "Enable" if arguments["delete"] else "Disable"
        lines.append(f"{state} deletion protection.")
    elif operation == "release":
        lines.append("Release this unassigned address permanently. Hetzner may reuse it.")
    if preview.get("marker") and not app.demo_mode:
        lines.extend(("", f"Recovery marker · {shown(app, preview['marker'], 'id')}"))
    return lines


def _allocation_lines(app: Any, arguments: dict, network_zone: str | None, pricing: dict | None) -> list[str]:
    lines = [
        "Provider · Hetzner Cloud",
        f"Name · {shown(app, arguments['name'])}",
        f"Family · {family_label(arguments['family'])}",
        f"Home location · {shown(app, arguments['home_location'])}",
        f"Network zone · {shown(app, network_zone)}",
        "The address starts unassigned. Hetzner bills it while allocated.",
    ]
    if pricing and pricing.get("currency") and pricing.get("monthly_net") is not None:
        currency = shown(app, pricing["currency"])
        net = shown(app, pricing["monthly_net"])
        gross = f"{shown(app, pricing['monthly_gross'])} {currency} gross" if pricing.get("monthly_gross") else "Gross unavailable"
        lines.append(f"Monthly estimate · {net} {currency} net · {gross}")
    else:
        lines.append("Monthly estimate unavailable.")
    return lines


class _FloatingIPDialog(ModalScreen):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("ctrl+e,ctrl+shift+d", "demo", show=False, priority=True),
    ]

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def refresh_after_demo_toggle(self) -> None:
        if self.is_current:
            self.action_cancel()


class FloatingIPChoices(_FloatingIPDialog):
    """Offer only operations possible for the latest verified address state."""

    DEFAULT_CSS = """
    FloatingIPChoices DialogBody Button { width: 1fr; margin-bottom: 1; }
    """

    def __init__(self, account: str, address: dict) -> None:
        super().__init__()
        self._account = account
        self._address = address

    def compose(self) -> ComposeResult:
        address = self._address
        known, assigned = address["assignment_known"], address["server_id"] is not None
        protected = address["delete_protected"]
        assignable = known and address.get("blocked") is False
        release_help = ""
        if protected is True:
            release_help = "Disable deletion protection before releasing this address."
        elif assigned:
            release_help = "Unassign this address before releasing it."
        elif not known or protected is not False:
            release_help = "Refresh until assignment and deletion protection are known."
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static("Manage Floating IP"),
            body=DialogBody(
                Static(literal("\n".join([project_line(self.app, self._account), *address_lines(self.app, address)]))),
                Button("Assign", id="floating-ip-assign", disabled=not assignable or assigned),
                Button("Unassign", id="floating-ip-unassign", disabled=not known or not assigned),
                Button("Move", id="floating-ip-move", disabled=not assignable or not assigned),
                Button("Disable protection" if protected else "Enable protection",
                       id="floating-ip-protect", disabled=protected is None),
                Button("Release", id="floating-ip-release", variant="error",
                       disabled=not known or assigned or protected is not False),
                Static(release_help),
            ),
            actions=DialogActions(Button("Cancel", id="floating-ip-cancel")),
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        operation = str(event.button.id).removeprefix("floating-ip-")
        if operation == "cancel":
            self.action_cancel()
        elif operation in OPERATIONS and not event.button.disabled:
            self.dismiss(operation)


class FloatingIPForm(_FloatingIPDialog):
    """Collect allocation settings or a validated assignment destination."""

    DEFAULT_CSS = """
    FloatingIPForm Select, FloatingIPForm Input { width: 1fr; margin-bottom: 1; }
    """

    def __init__(self, account: str, operation: str, options: list[dict], address: dict | None = None) -> None:
        super().__init__()
        self._account = account
        self._operation = operation
        self._options = {row["id"]: row for row in options}
        self._address = address

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"{OPERATIONS[self._operation]} Floating IP"),
            body=DialogBody(
                Static(literal(project_line(self.app, self._account))),
                *self._fields(),
                Static("", id="floating-ip-form-detail"),
            ),
            actions=DialogActions(
                Button("Cancel", id="floating-ip-cancel"),
                Button("Review", id="floating-ip-review", variant="primary", disabled=True),
            ),
        )
        yield Footer()

    def _fields(self) -> tuple:
        if self._address is not None:
            options = [(literal(server_label(self.app, row)), identifier) for identifier, row in self._options.items()]
            return (
                Static(literal("\n".join(address_lines(self.app, self._address)))),
                Label("Destination server"),
                Select(options, id="floating-ip-destination"),
            )
        locations = [
            (literal(f"{shown(self.app, row['name'])} ({shown(self.app, row['network_zone'])})"), identifier)
            for identifier, row in self._options.items()
        ]
        return (
            Label("Name"), Input(id="floating-ip-name"),
            Label("Address family"), Select([("IPv4", "ipv4"), ("IPv6", "ipv6")], id="floating-ip-family"),
            Label("Home location"), Select(locations, id="floating-ip-location"),
        )

    def _arguments(self) -> dict | None:
        if self._address is not None:
            server_id = self.query_one("#floating-ip-destination", Select).value
            target = self._options.get(server_id)
            if target is None or target_problem(self._address, target):
                return None
            return {"floating_ip_id": self._address["id"], "server_id": server_id}
        name = self.query_one("#floating-ip-name", Input).value.strip()
        family = self.query_one("#floating-ip-family", Select).value
        location = self._options.get(self.query_one("#floating-ip-location", Select).value)
        if name and family in {"ipv4", "ipv6"} and location is not None:
            return {"name": name, "family": family, "home_location": location["name"]}
        return None

    def _update_form(self) -> None:
        if not self.is_attached or not self.is_current:
            return
        detail = ""
        if self._address is not None:
            server_id = self.query_one("#floating-ip-destination", Select).value
            if target := self._options.get(server_id):
                lines = _target_lines(self.app, target, self._address["family"])
                detail = "\n".join([*lines, target_problem(self._address, target)])
        self.query_one("#floating-ip-form-detail", Static).update(literal(detail))
        self.query_one("#floating-ip-review", Button).disabled = self._arguments() is None

    def on_input_changed(self, event: Input.Changed) -> None:
        self._update_form()

    def on_select_changed(self, event: Select.Changed) -> None:
        self._update_form()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "floating-ip-cancel":
            self.action_cancel()
        elif event.button.id == "floating-ip-review" and (arguments := self._arguments()) is not None:
            self.dismiss(arguments)


class FloatingIPReview(_FloatingIPDialog):
    """Bind a typed approval to one exact change and reviewed state."""

    def __init__(self, account: str, preview: dict, *, move_step: int = 0, changed: bool = False) -> None:
        super().__init__()
        self._account = account
        self._preview = preview
        self._move_step = move_step
        self._changed = changed
        self._verb = "unassign" if move_step == 1 else preview["operation"]

    def compose(self) -> ComposeResult:
        operation = OPERATIONS[self._verb]
        summary = review_lines(self.app, self._account, self._preview, move_step=self._move_step)
        if self._changed:
            summary.insert(0, "Hetzner returned a change. Review the updated details before approving again.")
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(f"Review {operation.lower()}"),
            body=DialogBody(Static(literal("\n".join(summary)), id="floating-ip-review-summary")),
            status=Vertical(
                Label(f'Type "{self._verb}" to confirm.', id="floating-ip-review-instructions"),
                Input(id="floating-ip-confirm-text"),
            ),
            actions=DialogActions(
                Button("Cancel", id="floating-ip-cancel"),
                Button(operation, variant="warning" if self._verb != "release" else "error",
                       id="floating-ip-confirm", disabled=True),
            ),
        )
        yield Footer()

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#floating-ip-confirm", Button).disabled = event.value != self._verb

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "floating-ip-cancel":
            self.action_cancel()
        elif event.button.id == "floating-ip-confirm" and not event.button.disabled:
            self.dismiss(True)


class FloatingIPPending(_FloatingIPDialog):
    DEFAULT_CSS = "FloatingIPPending Select { width: 1fr; }"

    def __init__(self, account: str, choices: list[Content]) -> None:
        super().__init__()
        self._account = account
        self._choices = choices

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static("Pending Floating IP operations"),
            body=DialogBody(
                Static(literal(project_line(self.app, self._account))),
                Select([(label, index) for index, label in enumerate(self._choices)], allow_blank=False,
                       id="floating-ip-pending-choice"),
            ),
            actions=DialogActions(
                Button("Cancel", id="floating-ip-cancel"),
                Button("Acknowledge", id="floating-ip-acknowledge", disabled=self.app.demo_mode),
                Button("Check status", id="floating-ip-check-status", variant="primary"),
            ),
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "floating-ip-cancel":
            self.action_cancel()
        elif event.button.id == "floating-ip-check-status":
            self.dismiss(self.query_one("#floating-ip-pending-choice", Select).value)
        elif event.button.id == "floating-ip-acknowledge" and not self.app.demo_mode:
            self.dismiss(("acknowledge", self.query_one("#floating-ip-pending-choice", Select).value))
