"""Input and exact-target review dialogs for the Hetzner network workspace."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Label, Select, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS
from servonaut.widgets.safe_header import SafeHeader

if TYPE_CHECKING:
    from textual.app import App
    from textual.content import Content


OPERATION_LABELS = {
    "create": tr("Create network"),
    "add_subnet": tr("Add subnet"),
    "delete_subnet": tr("Remove subnet"),
    "add_route": tr("Add route"),
    "delete_route": tr("Remove route"),
    "attach": tr("Attach server"),
    "detach": tr("Detach server"),
    "delete": tr("Delete network"),
}

_CONFIRMATION_WORDS = {
    "create": "create", "add_subnet": "add", "delete_subnet": "remove",
    "add_route": "add", "delete_route": "remove", "attach": "attach",
    "detach": "detach", "delete": "delete",
}

_DEMO_BINDINGS = [
    Binding("ctrl+e", "app.toggle_demo", tr("Demo mode"), priority=True),
    Binding("ctrl+shift+d", "app.toggle_demo", tr("Demo mode"), show=False, priority=True),
]


def redact_network_value(app: App, value: object, *, identifier: bool = False) -> str:
    if value in (None, ""):
        return tr("Unknown")
    text = single_line_text(str(value))
    redaction = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and redaction is not None:
        if identifier:
            return redaction.redact_identifier(text)
        return redaction.redact_name(text)
    return text


def redact_network_address(app: App, value: object) -> str:
    if value in (None, ""):
        return tr("Unknown")
    text = single_line_text(str(value))
    redaction = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and redaction is not None:
        address, separator, prefix = text.partition("/")
        shown = redaction.redact_text(address)
        if shown == address:
            shown = redaction.redact_identifier(address)
        return f"{shown}{separator}{prefix}"
    return text


def redact_network_target(app: App, account: str, network: dict) -> str:
    project = shown_label(app, account) or tr("Default")
    name = redact_network_value(app, network.get("name"))
    ip_range = redact_network_address(app, network.get("ip_range"))
    if network.get("id") is not None:
        identifier = redact_network_value(app, network["id"], identifier=True)
        target = tr("Project {project} · network {name} (ID {identifier})", project=project, name=name, identifier=identifier)
    else:
        target = tr("Project {project} · network {name}", project=project, name=name)
    range_line = tr("Range: {range}", range=ip_range)
    return f"{target}\n{range_line}"


def redact_network_member(app: App, member: dict) -> str:
    member_id = redact_network_value(app, member.get("id"), identifier=True)
    member_type = single_line_text(str(member.get("type") or trc("network member type", "member")))
    address = redact_network_address(app, member.get("ip"))
    status = single_line_text(str(member.get("status") or trc("network member status", "unknown")))
    text = f"{member_type} {member_id} · {address} · {status}"
    if member.get("subnet"):
        subnet_field = tr("subnet {range}", range=redact_network_address(app, member["subnet"]))
        text += f" · {subnet_field}"
    if aliases := member.get("alias_ips"):
        separator = trc("between items of a list", ", ")
        alias_field = tr("aliases {addresses}", addresses=separator.join(redact_network_address(app, ip) for ip in aliases))
        text += f" · {alias_field}"
    return text


def redact_network_subnet(app: App, subnet: dict) -> str:
    ip_range = redact_network_address(app, subnet["ip_range"])
    text = f"{ip_range} · {subnet['network_zone']} · {subnet['type']}"
    if subnet.get("gateway"):
        gateway_field = tr("gateway {address}", address=redact_network_address(app, subnet["gateway"]))
        text += f" · {gateway_field}"
    if subnet.get("vswitch_id") is not None:
        switch_id = redact_network_value(app, subnet["vswitch_id"], identifier=True)
        switch_field = tr("vSwitch {identifier}", identifier=switch_id)
        text += f" · {switch_field}"
    return text


class _NetworkDialog(ModalScreen):
    BINDINGS = [Binding("escape", "back", tr("Back")), *_DEMO_BINDINGS]
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def action_back(self) -> None:
        self.dismiss(None)

    def _frame(self, title: str, body: DialogBody, actions: DialogActions) -> ComposeResult:
        yield SafeHeader()
        yield DialogFrame(heading=Static(title), body=body, actions=actions)
        yield Footer()


class HetznerNetworkActionsModal(_NetworkDialog):
    def __init__(self, account: str, network: dict) -> None:
        super().__init__()
        self._account = account
        self._network = network

    def compose(self) -> ComposeResult:
        disabled = {
            "delete_subnet": not self._network["subnets"],
            "delete_route": not self._network["routes"],
            "detach": not any(member["type"] == "server" for member in self._network["members"]),
            "delete": bool(self._network.get("delete_protected")),
        }
        buttons = [
            Button(label, id=f"btn_hetzner_network_{operation}", disabled=disabled.get(operation, False),
                   variant="error" if operation == "delete" else "default")
            for operation, label in OPERATION_LABELS.items() if operation != "create"
        ]
        yield from self._frame(
            tr("Network actions"),
            DialogBody(Static(id="hetzner_network_action_target"), *buttons),
            DialogActions(Button(tr("Back"), id="btn_hetzner_network_action_back")),
        )

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        target = redact_network_target(self.app, self._account, self._network)
        self.query_one("#hetzner_network_action_target", Static).update(literal(target))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_network_action_back":
            self.action_back()
        else:
            operation = (event.button.id or "").removeprefix("btn_hetzner_network_")
            if operation in OPERATION_LABELS:
                self.dismiss(operation)


class HetznerNetworkForm(_NetworkDialog):
    def __init__(
        self, account: str, operation: str, network: dict | None, choices: list[dict],
    ) -> None:
        super().__init__()
        self._account = account
        self._operation = operation
        self._network = network
        self._choices = choices
        self._fields: list[str] = []
        self._select_fields: dict[str, list[dict]] = {}

    def compose(self) -> ComposeResult:
        fields = list(self._compose_fields())
        no_choices = any(not choices and not self._optional_select(field)
                         for field, choices in self._select_fields.items())
        yield from self._frame(
            OPERATION_LABELS[self._operation],
            DialogBody(
                Static(id="hetzner_network_form_target"),
                *fields,
                Static(
                    tr("No eligible choices in this project.") if no_choices else "",
                    id="hetzner_network_form_status", markup=False,
                ),
            ),
            DialogActions(
                Button(tr("Cancel"), id="btn_hetzner_network_form_cancel"),
                Button(tr("Review"), id="btn_hetzner_network_review", variant="primary", disabled=no_choices),
            ),
        )

    def _input(self, label: str, field: str, placeholder: str = "") -> tuple[Label, Input]:
        self._fields.append(field)
        return Label(label), Input(
            placeholder=placeholder, id=f"hetzner_network_{field}",
            password=getattr(self.app, "demo_mode", False),
        )

    def _select(self, label: str, field: str, choices: list[dict] | None = None) -> tuple[Label, Select]:
        self._select_fields[field] = self._choices if choices is None else choices
        prompt = tr("Provider default") if self._optional_select(field) else tr("Choose an option")
        return Label(label), Select(self._options(field), prompt=prompt, id=f"hetzner_network_{field}")

    def _optional_select(self, field: str) -> bool:
        return self._operation == "attach" and field == "ip_range"

    def _compose_fields(self) -> ComposeResult:
        if self._operation == "create":
            yield from self._input(tr("Network name"), "name")
            yield from self._input(tr("Network range (CIDR)"), "ip_range")
        elif self._operation == "add_subnet":
            yield from self._input(tr("Subnet range (CIDR)"), "ip_range")
            yield from self._select(tr("Network zone"), "network_zone")
            yield Static(tr("Cloud subnets must be inside the network range and in the server's network zone."))
        elif self._operation == "delete_subnet":
            yield from self._select(tr("Subnet"), "ip_range")
        elif self._operation == "add_route":
            yield from self._input(tr("Destination (CIDR)"), "destination")
            yield from self._input(tr("Gateway (private IP)"), "gateway")
        elif self._operation == "delete_route":
            yield from self._select(tr("Route"), "destination")
        else:
            yield from self._select(tr("Server"), "server_id")
            if self._operation == "attach":
                yield from self._input(tr("Private IP (optional)"), "ip", tr("Automatic"))
                subnets = [
                    subnet for subnet in (self._network or {}).get("subnets", [])
                    if subnet["type"] in {"cloud", "server"}
                ]
                yield from self._select(tr("Subnet for automatic IP (optional)"), "ip_range", subnets)
                yield Static(tr("The private IP or selected subnet must be in the server's network zone."))

    def _options(self, field: str) -> list[tuple[Content, int]]:
        return [
            (literal(self._choice_label(field, choice)), index)
            for index, choice in enumerate(self._select_fields[field])
        ]

    def _choice_label(self, field: str, choice: dict) -> str:
        if self._operation == "add_subnet":
            locations = ", ".join(choice["locations"])
            return f"{choice['network_zone']} · {locations}"
        if self._operation == "delete_subnet" or self._optional_select(field):
            address = redact_network_address(self.app, choice["ip_range"])
            return f"{address} · {choice['network_zone']} · {choice['type']}"
        if self._operation == "delete_route":
            destination = redact_network_address(self.app, choice["destination"])
            gateway = redact_network_address(self.app, choice["gateway"])
            return tr("{destination} via {gateway}", destination=destination, gateway=gateway)
        if self._operation == "detach":
            return redact_network_member(self.app, choice)
        name = redact_network_value(self.app, choice.get("name"))
        server_id = redact_network_value(self.app, choice["id"], identifier=True)
        location = choice.get("region")
        shown = tr("{name} (ID {id})", name=name, id=server_id)
        return f"{shown} · {location}" if location else shown

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        project = shown_label(self.app, self._account) or tr("Default")
        target = (
            redact_network_target(self.app, self._account, self._network)
            if self._network is not None else tr("Project {project}", project=project)
        )
        self.query_one("#hetzner_network_form_target", Static).update(literal(target))
        for field in self._fields:
            self.query_one(f"#hetzner_network_{field}", Input).password = getattr(self.app, "demo_mode", False)
        for field in self._select_fields:
            picker = self.query_one(f"#hetzner_network_{field}", Select)
            selection = picker.value
            with picker.prevent(Select.Changed):
                picker.set_options(self._options(field))
                picker.value = selection

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_network_form_cancel":
            self.action_back()
        elif event.button.id == "btn_hetzner_network_review":
            arguments = self._arguments()
            if arguments is not None:
                self.dismiss(arguments)

    def _arguments(self) -> dict[str, Any] | None:
        arguments: dict[str, Any] = {
            field: self.query_one(f"#hetzner_network_{field}", Input).value.strip()
            for field in self._fields
        }
        status = self.query_one("#hetzner_network_form_status", Static)
        if any(not value for field, value in arguments.items() if field != "ip"):
            status.update(tr("Complete the required fields."))
            return None
        for field, choices in self._select_fields.items():
            selected = self.query_one(f"#hetzner_network_{field}", Select).value
            if selected is Select.NULL:
                if self._optional_select(field):
                    continue
                status.update(tr("Choose an item before continuing."))
                return None
            choice = choices[selected]
            if field == "server_id":
                arguments[field] = int(choice["id"])
            else:
                arguments[field] = choice[field]
                if self._operation == "delete_route":
                    arguments["gateway"] = choice["gateway"]
        if self._operation == "attach":
            arguments["ip"] = arguments["ip"] or None
            if arguments["ip"] is not None and "ip_range" in arguments:
                status.update(tr("Choose a subnet for automatic allocation or enter an explicit private IP."))
                return None
        return arguments


class HetznerNetworkStatusModal(_NetworkDialog):
    def __init__(self, account: str, receipts: list[dict]) -> None:
        super().__init__()
        self._account = account
        self._receipts = receipts

    def compose(self) -> ComposeResult:
        yield from self._frame(
            tr("Pending network operations"),
            DialogBody(
                Static(id="hetzner_network_pending_project"),
                *(Button(id=f"btn_hetzner_network_receipt_{index}") for index in range(len(self._receipts))),
            ),
            DialogActions(Button(tr("Back"), id="btn_hetzner_network_status_back")),
        )

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        project = shown_label(self.app, self._account) or tr("Default")
        for index, receipt in enumerate(self._receipts):
            label = OPERATION_LABELS[receipt["operation"]]
            if receipt.get("network_id") is not None:
                network_id = redact_network_value(self.app, receipt["network_id"], identifier=True)
                network_field = tr("network {identifier}", identifier=network_id)
                label += f" · {network_field}"
            self.query_one(f"#btn_hetzner_network_receipt_{index}", Button).label = literal(label)
        self.query_one("#hetzner_network_pending_project", Static).update(literal(tr("Project {project}", project=project)))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        if button_id == "btn_hetzner_network_status_back":
            self.action_back()
        elif button_id.startswith("btn_hetzner_network_receipt_"):
            self.dismiss(int(button_id.rsplit("_", 1)[-1]))


class HetznerNetworkConfirmation(ConfirmActionScreen):
    BINDINGS = _DEMO_BINDINGS

    def __init__(self, account: str, preview: dict) -> None:
        operation = preview["operation"]
        label = OPERATION_LABELS[operation]
        self._account = account
        self._preview = preview
        consequences = {
            "delete": tr("Hetzner removes the network, subnets and routes. Member disconnection can continue in the background."),
            "detach": tr("The server loses this network's private connection."),
            "attach": tr("The requested private IP is assigned to this network membership."),
        }
        super().__init__(
            label, "", [consequences.get(operation, tr("Change the selected project's network configuration."))],
            _CONFIRMATION_WORDS[operation], label, "danger" if operation == "delete" else "warning",
        )

    def on_mount(self) -> None:
        super().on_mount()
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        description = redact_network_review(self.app, self._account, self._preview)
        self.query_one("#modal_description", Static).update(literal(description))


def redact_network_review(app: App, account: str, preview: dict) -> str:
    operation = preview["operation"]
    network = preview["network"]
    args = preview["arguments"]
    rows = [redact_network_target(app, account, network)]
    if operation == "delete":
        members = network["members"]
        rows.append(trn("Affected members ({count})", "Affected members ({count})", count=len(members)))
        rows.extend(redact_network_member(app, member) for member in members)
        if not members:
            rows.append(tr("No members."))
        switches = [subnet for subnet in network["subnets"] if subnet.get("vswitch_id") is not None]
        if switches:
            rows.append(tr("Linked vSwitch subnets"))
            rows.extend(redact_network_subnet(app, subnet) for subnet in switches)
    if operation in {"add_subnet", "delete_subnet"}:
        rows.append(tr("Subnet: {range}", range=redact_network_address(app, args["ip_range"])))
        if args.get("network_zone"):
            rows.append(tr("Network zone: {zone} · type {type}", zone=args["network_zone"], type="cloud"))
    if operation in {"add_route", "delete_route"}:
        rows.append(tr("Destination: {address}", address=redact_network_address(app, args["destination"])))
        rows.append(tr("Gateway: {address}", address=redact_network_address(app, args["gateway"])))
    if operation in {"attach", "detach"}:
        server = preview["server"]
        name = redact_network_value(app, server.get("name"))
        identifier = redact_network_value(app, server["id"], identifier=True)
        rows.append(tr("Server: {name} (ID {identifier})", name=name, identifier=identifier))
        if zone := server.get("network_zone"):
            rows.append(tr("Server network zone: {zone}", zone=zone))
        if operation == "attach":
            address = redact_network_address(app, args["ip"]) if args.get("ip") else tr("Automatic")
            rows.append(tr("Private IP: {address}", address=address))
            if subnet := args.get("ip_range"):
                rows.append(tr("Subnet: {range}", range=redact_network_address(app, subnet)))
        elif member := next((item for item in network["members"] if
                             item["type"] == "server" and item["id"] == server["id"]), None):
            rows.append(redact_network_member(app, member))
    return "\n".join(rows)
