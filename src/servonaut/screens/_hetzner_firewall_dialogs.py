"""Project-bound review and editors shared by the native and desktop firewall UI."""

from __future__ import annotations

import json
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Label, Select, Static, TextArea

from servonaut.i18n import tr, trc
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.services.hetzner_firewall_rules import firewall_arguments
from servonaut.utils.hetzner_firewall_actions import servers_losing_firewall
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS
from servonaut.widgets.safe_header import SafeHeader


ACTIONS = {
    "create": (tr("Create firewall"), "create"),
    "set_rules": (tr("Replace rules"), "replace"),
    "apply": (tr("Apply firewall"), "apply"),
    "remove": (tr("Remove assignment"), "remove"),
    "delete": (tr("Delete firewall"), "delete"),
}
_ACTION_STATUS = {
    "running": trc("provider action status", "running"),
    "success": trc("provider action status", "success"),
    "error": trc("provider action status", "error"),
}

_DEMO_BINDINGS = [
    Binding("ctrl+e,ctrl+shift+d", "demo", show=False, priority=True),
]

_EMPTY_INBOUND = tr(
    "No inbound rules. This firewall will allow no new inbound connections. "
    "Other assigned firewalls can still allow traffic."
)


def shown(app: Any, value: object, *, identifier: bool = False) -> str:
    if value is None or value == "":
        return "—"
    text = single_line_text(str(value))
    if not app.demo_mode:
        return text
    redact = app.redaction_service
    if redact is None:
        return tr("Hidden")
    return redact.redact_identifier(text) if identifier else redact.redact_name(text)


def server_label(app: Any, server: dict) -> str:
    return tr("{name} (ID {id})", name=shown(app, server.get("name")), id=shown(app, server["id"], identifier=True))


def assignment_label(app: Any, assignment: dict) -> str:
    if assignment["type"] == "server":
        return tr("Direct server ID {id}", id=shown(app, assignment["server_id"], identifier=True))
    return tr("Label selector {selector}", selector=shown(app, assignment["selector"]))


def _rule_heading(rule: dict) -> str:
    protocol, port = rule["protocol"], rule.get("port")
    if rule["direction"] == "in":
        if port:
            return tr("Inbound · {protocol} · port {port}", protocol=protocol, port=port)
        return tr("Inbound · {protocol}", protocol=protocol)
    if port:
        return tr("Outbound · {protocol} · port {port}", protocol=protocol, port=port)
    return tr("Outbound · {protocol}", protocol=protocol)


def _rule_lines(app: Any, rule: dict) -> list[str]:
    lines = [_rule_heading(rule)]
    separator = trc("between items of a list", ", ")
    sources, destinations = (
        separator.join(shown(app, value) for value in rule[field]) or "—"
        for field in ("source_ips", "destination_ips")
    )
    lines.append(f"  {tr('Sources · {addresses}', addresses=sources)}")
    lines.append(f"  {tr('Destinations · {addresses}', addresses=destinations)}")
    if rule.get("description"):
        lines.append(f"  {tr('Description · {description}', description=shown(app, rule['description']))}")
    return lines


def firewall_lines(app: Any, firewall: dict | None) -> list[str]:
    if firewall is None:
        return [tr("Firewall absent")]
    identity = tr("{name} · ID {id}", name=shown(app, firewall.get("name")),
                  id=shown(app, firewall.get("id"), identifier=True))
    rules = firewall["rules"]
    assignments = firewall["assignments"]
    separator = trc("between items of a list", ", ")
    lines = [identity, tr("Rules · {total}", total=len(rules))]
    for rule in rules:
        lines.extend(_rule_lines(app, rule))
    lines.append(tr("Assignments · {total}", total=len(assignments)))
    for assignment in assignments:
        members = separator.join(shown(app, member, identifier=True) for member in assignment["effective_server_ids"])
        matching = tr("Matching server IDs · {ids}", ids=members) if members else tr("Matching server IDs · None")
        lines.extend((assignment_label(app, assignment), f"  {matching}"))
    servers = firewall.get("effective_servers")
    if servers is not None:
        effective = separator.join(server_label(app, server) for server in servers)
    else:
        effective = separator.join(shown(app, member, identifier=True) for member in firewall["effective_server_ids"])
    lines.append(
        tr("Effective servers · {servers}", servers=effective) if effective else tr("Effective servers · None")
    )
    if firewall.get("no_inbound_rules"):
        lines.append(_EMPTY_INBOUND)
    return lines


def action_lines(app: Any, actions: list[dict]) -> list[str]:
    priorities = {"error": 0, "success": 1}
    lines = []
    for action in sorted(actions, key=lambda action: priorities.get(action["status"], 2)):
        line = tr("ID {id} · {command} · {status}", id=shown(app, action["id"], identifier=True),
                  command=action["command"], status=_ACTION_STATUS.get(action["status"], action["status"]))
        lines.append(f"  {line}")
        servers = trc("between items of a list", ", ").join(
            shown(app, item, identifier=True) for item in action.get("server_ids", [])
        )
        if servers:
            lines.append(f"  {tr('Affected server IDs · {ids}', ids=servers)}")
    return lines


def _preview_text(app: Any, account: str, preview: dict, previous_actions: list[dict]) -> str:
    project = shown_label(app, account) if account else tr("Default")
    lines = [tr("Project · {project}", project=project)]
    if previous_actions:
        lines.append(tr("Previous partial result"))
        lines.extend(action_lines(app, previous_actions))
        lines.extend(("", tr("New review of the current firewall")))
    resource = preview["arguments"].get("resource")
    if resource is not None:
        lines.append(tr("Selected assignment · {assignment}", assignment=assignment_label(app, resource)))
    changes = preview["changes"]
    affected = preview["affected_servers"]
    lines.append(tr("Affected servers · {total}", total=len(affected)))
    lines.append(tr("Rules added · {added}  Rules removed · {removed}",
                    added=len(changes["added"]), removed=len(changes["removed"])))
    if preview["after"] is not None and preview["after"]["no_inbound_rules"]:
        lines.append(_EMPTY_INBOUND)
    if losing_firewall := servers_losing_firewall(preview):
        lines.extend(("", tr("Removing this firewall may expose new ports if no other firewall protects these servers.")))
        lines.extend(server_label(app, server) for server in losing_firewall)
    lines.extend(("", tr("Before")))
    lines.extend(firewall_lines(app, preview["before"]))
    lines.extend(("", tr("After")))
    lines.extend(firewall_lines(app, preview["after"]))
    if affected:
        lines.extend(("", tr("Affected server details")))
        lines.extend(server_label(app, server) for server in affected)
    return "\n".join(lines)


class HetznerFirewallConfirmation(ConfirmActionScreen):
    """Display the entire project-scoped review, including retained rules and assignments."""

    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = _DEMO_BINDINGS

    def __init__(self, account: str, preview: dict, *, changed: bool = False, previous_actions: list[dict] | None = None) -> None:
        self._account = account
        self._preview = preview
        self._previous_actions = previous_actions or []
        title, word = ACTIONS[preview["operation"]]
        super().__init__(
            tr("Firewall changed · review again") if changed else title, "",
            [tr("Apply the reviewed configuration in the displayed project.")],
            word, title, severity="danger" if preview["operation"] == "delete" else "warning",
        )

    def compose(self) -> ComposeResult:
        self._description = self._review_content()
        yield from super().compose()

    def _review_content(self) -> Content:
        return literal(_preview_text(self.app, self._account, self._preview, self._previous_actions))

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def refresh_after_demo_toggle(self) -> None:
        for description in self.query("#modal_description").results(Static):
            description.update(self._review_content())


class HetznerFirewallForm(ModalScreen[dict | None]):
    """Collect the desired configuration and let the service validate the review."""

    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "cancel", tr("Cancel")), *_DEMO_BINDINGS]
    DEFAULT_CSS = """
    HetznerFirewallForm TextArea { height: 1fr; min-height: 6; }
    HetznerFirewallForm Select { width: 1fr; }
    HetznerFirewallForm .firewall-form-fields { height: auto; }
    HetznerFirewallForm .firewall-rules-fields { height: 1fr; min-height: 13; }
    """

    def __init__(
        self, operation: str, account: str, firewall: dict | None = None, *,
        servers: list[dict] | None = None,
    ) -> None:
        super().__init__(classes="dialog-screen")
        self._operation = operation
        self._account = account
        self._firewall = firewall
        self._servers = servers or []
        self._rule_draft = json.dumps(firewall["rules"] if firewall else [], indent=2)
        self._hide_rules = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(ACTIONS[self._operation][0]),
            body=DialogBody(Static(self._scope_text(), id="hetzner_firewall_form_scope"), self._fields()),
            status=Static(id="hetzner_firewall_form_status"),
            actions=DialogActions(
                Button(tr("Cancel"), id="btn_hetzner_firewall_cancel"),
                Button(tr("Review"), id="btn_hetzner_firewall_review", variant="primary"),
            ),
            size="large",
        )
        yield Footer()

    def _scope_text(self) -> Content:
        account = shown_label(self.app, self._account) if self._account else tr("Default")
        if self._firewall is None:
            return literal(tr("Project · {project}", project=account))
        return literal(tr("Project · {project} · {name} · ID {id}", project=account,
                          name=shown(self.app, self._firewall["name"]),
                          id=shown(self.app, self._firewall["id"], identifier=True)))

    def _fields(self) -> Vertical:
        if self._operation in {"create", "set_rules"}:
            self._hide_rules = self.app.demo_mode
            name = (
                Label(tr("Name")), Input(id="hetzner_firewall_name", password=self.app.demo_mode),
            ) if self._operation == "create" else ()
            return Vertical(
                *name, Label(tr("Full rule list (JSON)")),
                # TRANSLATORS: direction, protocol, port, source_ips and destination_ips are JSON field names.
                Static(tr("Use [] for no rules. Rule fields include direction, protocol, port, source_ips and destination_ips.")),
                TextArea(self._visible_rules(), id="hetzner_firewall_rules", read_only=self._hide_rules),
                classes="firewall-rules-fields",
            )
        if self._operation == "apply":
            return Vertical(
                Label(tr("Assignment type")),
                Select([(tr("Direct server"), "server"), (tr("Label selector"), "label_selector")],
                       value="server", allow_blank=False, id="hetzner_firewall_resource_type"),
                Label(tr("Server"), id="hetzner_firewall_server_label"),
                Select(self._server_options(), id="hetzner_firewall_server", prompt=tr("Pick a server")),
                Label(tr("Label selector"), id="hetzner_firewall_selector_label"),
                Input(id="hetzner_firewall_selector", password=self.app.demo_mode),
                classes="firewall-form-fields",
            )
        return Vertical(
            Label(tr("Exact assignment")),
            Select(self._assignment_options(), id="hetzner_firewall_assignment", prompt=tr("Pick an assignment")),
            classes="firewall-form-fields",
        )

    def _server_options(self) -> list[tuple[Content, int]]:
        return [(literal(server_label(self.app, server)), server["id"]) for server in self._servers]

    def _assignment_options(self) -> list[tuple[Content, int]]:
        if self._firewall is None:
            return []
        return [(literal(assignment_label(self.app, assignment)), index)
                for index, assignment in enumerate(self._firewall["assignments"])]

    def _visible_rules(self) -> str:
        return tr("Rule editor hidden in demo mode. Turn off demo mode to edit.") if self._hide_rules else self._rule_draft

    def on_mount(self) -> None:
        self._render_assignment_fields()
        for selector in ("#hetzner_firewall_name", "#hetzner_firewall_rules", "#hetzner_firewall_resource_type",
                         "#hetzner_firewall_assignment"):
            fields = list(self.query(selector))
            if fields:
                fields[0].focus()
                break

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "hetzner_firewall_resource_type":
            self._render_assignment_fields()

    def _render_assignment_fields(self) -> None:
        switches = list(self.query("#hetzner_firewall_resource_type").results(Select))
        if not switches:
            return
        direct = switches[0].value != "label_selector"
        for field in self.query("#hetzner_firewall_server, #hetzner_firewall_server_label"):
            field.display = direct
        for field in self.query("#hetzner_firewall_selector, #hetzner_firewall_selector_label"):
            field.display = not direct

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_firewall_cancel":
            self.action_cancel()
        elif event.button.id == "btn_hetzner_firewall_review":
            try:
                arguments = firewall_arguments(self._operation, self._arguments())
            except ValueError as exc:
                self.query_one("#hetzner_firewall_form_status", Static).update(literal(str(exc), "$text-error"))
                return
            self.dismiss(arguments)

    def _arguments(self) -> dict:
        arguments = {} if self._firewall is None else {"firewall_id": self._firewall["id"]}
        if self._operation in {"create", "set_rules"}:
            arguments["rules"] = self._parse_rules()
            if self._operation == "create":
                name = self.query_one("#hetzner_firewall_name", Input).value.strip()
                if not name:
                    raise ValueError(tr("Enter a firewall name."))
                arguments["name"] = name
        else:
            arguments["resource"] = self._resource()
        return arguments

    def _parse_rules(self) -> list[dict]:
        text = self._rule_draft if self._hide_rules else self.query_one(TextArea).text
        try:
            rules = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise ValueError(tr("Enter a valid JSON array of firewall rules.")) from exc
        if not isinstance(rules, list) or any(not isinstance(rule, dict) for rule in rules):
            raise ValueError(tr("Enter a JSON array containing rule objects."))
        return rules

    def _resource(self) -> dict:
        if self._operation == "remove" and self._firewall is not None:
            index = self.query_one("#hetzner_firewall_assignment", Select).value
            if index is Select.NULL:
                raise ValueError(tr("Choose an existing assignment to remove."))
            assignment = self._firewall["assignments"][index]
            keys = ("type", "server_id") if assignment["type"] == "server" else ("type", "selector")
            return {key: assignment[key] for key in keys}
        if self.query_one("#hetzner_firewall_resource_type", Select).value == "label_selector":
            selector = self.query_one("#hetzner_firewall_selector", Input).value.strip()
            if not selector:
                raise ValueError(tr("Enter a label selector."))
            return {"type": "label_selector", "selector": selector}
        server_id = self.query_one("#hetzner_firewall_server", Select).value
        if server_id is Select.NULL:
            raise ValueError(tr("Choose a server in this project."))
        return {"type": "server", "server_id": server_id}

    def refresh_after_demo_toggle(self) -> None:
        for scope in self.query("#hetzner_firewall_form_scope").results(Static):
            scope.update(self._scope_text())
        for field in self.query(Input).results(Input):
            field.password = self.app.demo_mode
        for editor in self.query(TextArea).results(TextArea):
            if self._hide_rules == self.app.demo_mode:
                continue
            if not self._hide_rules:
                self._rule_draft = editor.text
            self._hide_rules = self.app.demo_mode
            editor.load_text(self._visible_rules())
            editor.read_only = self._hide_rules
            editor.history.clear()
        for selector, options in (("#hetzner_firewall_server", self._server_options()),
                                  ("#hetzner_firewall_assignment", self._assignment_options())):
            for picker in self.query(selector).results(Select):
                selected = picker.value
                picker.set_options(options)
                picker.value = selected
