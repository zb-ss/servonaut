"""Editors and typed reviews for project-scoped Cloud Load Balancers."""

from __future__ import annotations

import json
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Footer, Input, Label, Select, Static, TextArea

from servonaut.i18n import tr, trc
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.services.hetzner_load_balancer_api import action_arguments
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox


ACTION_LABELS = {
    "create": tr("Create load balancer"), "delete": tr("Delete load balancer"),
    "add_service": tr("Add listener"), "update_service": tr("Edit listener and health check"),
    "delete_service": tr("Delete listener"),
    "add_target": tr("Add target"), "remove_target": tr("Remove target"),
    "attach_network": tr("Attach private network"), "detach_network": tr("Detach private network"),
}
_SELECT_PROMPTS = {
    "type": tr("Select a type in this project."),
    "location": tr("Select a location in this project."),
    "listener": tr("Select a listener in this project."),
    "target": tr("Select a target in this project."),
    "network": tr("Select a network in this project."),
}

_DEMO_KEYS = [Binding("ctrl+e,ctrl+shift+d", "demo", show=False, priority=True)]
_PUBLIC_TEXT = {"location", "network_zone", "protocol", "algorithm", "type", "status", "load_balancer_type", "currency"}


def shown(app: Any, value: object, *, identifier: bool = False) -> str:
    text = single_line_text(str(value))
    if not app.demo_mode:
        return text
    redactor = app.redaction_service
    if redactor is None:
        return tr("Hidden")
    return redactor.redact_identifier(text) if identifier else redactor.redact_name(text)


def _visible(app: Any, value: Any, field: str = "") -> Any:
    if isinstance(value, dict):
        return {key: _visible(app, entry, key) for key, entry in value.items()}
    if isinstance(value, list):
        return [_visible(app, entry, field) for entry in value]
    if value is None:
        return None
    if field == "id" or field.endswith(("_id", "_ids")) or field in {"certificates", "networks", "target"}:
        return shown(app, value, identifier=True) if app.demo_mode else value
    if app.demo_mode and isinstance(value, str) and field not in _PUBLIC_TEXT:
        return shown(app, value)
    return value


def visible_json(app: Any, value: Any) -> str:
    return json.dumps(_visible(app, value), indent=2, ensure_ascii=False)


def load_balancer_text(app: Any, balancer: dict | None) -> str:
    if balancer is None:
        return tr("Load balancer absent.")
    protection = {True: tr("Enabled"), False: tr("Disabled"), None: tr("Unknown")}
    lines = [tr("{name} · ID {id}", name=shown(app, balancer["name"]), id=shown(app, balancer["id"], identifier=True)),
             tr("Location · {location}  Type · {type}",
                location=balancer["location"], type=balancer["load_balancer_type"]),
             tr("Delete protection · {state}", state=protection[balancer.get("delete_protected")])]
    for heading, key in ((tr("Listeners and health checks"), "services"), (tr("Targets and observed health"), "targets"),
                         (tr("Private networks"), "private_networks")):
        lines.extend(("", heading, visible_json(app, balancer[key]) if balancer.get(key) else trc("empty list", "None")))
    return "\n".join(lines)


def _price_text(price: dict | None) -> str:
    quote = price or {}
    currency = quote.get("currency")
    monthly, hourly = quote.get("monthly_price_gross"), quote.get("hourly_price_gross")
    month = (
        tr("Monthly price · {amount} {currency} gross", amount=monthly, currency=currency)
        if currency and monthly is not None else tr("Monthly price · Unavailable")
    )
    hour = (
        tr("Hourly price · {amount} {currency} gross", amount=hourly, currency=currency)
        if currency and hourly is not None else tr("Hourly price · Unavailable")
    )
    return f"{month}\n{hour}"


class HetznerLoadBalancerConfirmation(ConfirmActionScreen):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = _DEMO_KEYS

    def __init__(self, account: str, review: dict) -> None:
        self._account = account
        self._review = review
        operation = review["operation"]
        super().__init__(ACTION_LABELS[operation], "", [tr("Submit the reviewed change to the displayed project.")],
                         operation.split("_", 1)[0], ACTION_LABELS[operation],
                         severity="danger" if operation.startswith("delete") else "warning")

    def compose(self) -> ComposeResult:
        self._description = self._review_text()
        yield from super().compose()

    def _review_text(self) -> Content:
        review = self._review
        balancer = review["load_balancer"]
        project = shown_label(self.app, self._account) if self._account else tr("Default")
        subject = f"{shown(self.app, balancer['name'])} · {balancer['location']} · {balancer['load_balancer_type']}"
        if balancer.get("id") is not None:
            subject = tr("{name} · {location} · {type} · ID {id}", name=shown(self.app, balancer["name"]),
                         location=balancer["location"], type=balancer["load_balancer_type"],
                         id=shown(self.app, balancer["id"], identifier=True))
        lines = [tr("Project · {project}", project=project), subject, review["impact"]]
        if review["operation"] == "create":
            lines.append(_price_text(review.get("price")))
        elif review["operation"] == "delete":
            lines.extend(("", tr("Configuration to remove"), load_balancer_text(self.app, balancer)))
        elif "listener_before" in review:
            for label, key in ((tr("Current listener"), "listener_before"), (tr("Proposed listener"), "listener_after"),
                               (tr("Selected certificates"), "certificates")):
                value = review[key]
                lines.extend(("", label, visible_json(self.app, value) if value else trc("empty list", "None")))
        else:
            lines.extend(("", tr("Reviewed change"), visible_json(self.app, review["arguments"])))
            for label, key in ((tr("Server"), "server"), (tr("Private network"), "network"),
                               (tr("Shared private network memberships"), "shared_networks")):
                if review.get(key):
                    lines.extend(("", label, visible_json(self.app, review[key])))
        if warning := review.get("repeat_warning"):
            lines.insert(2, warning)
        return literal("\n".join(lines))

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def refresh_after_demo_toggle(self) -> None:
        for description in self.query("#modal_description").results(Static):
            description.update(self._review_text())


class HetznerLoadBalancerForm(ModalScreen[dict | None]):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "cancel", tr("Cancel")), *_DEMO_KEYS]
    DEFAULT_CSS = """
    HetznerLoadBalancerForm Select, HetznerLoadBalancerForm Input { width: 1fr; }
    HetznerLoadBalancerForm TextArea { height: 9; }
    HetznerLoadBalancerForm .load-balancer-fields { height: auto; }
    """

    def __init__(self, account: str, operation: str, balancer: dict | None = None, *, options: dict | None = None) -> None:
        super().__init__(classes="dialog-screen")
        self._account = account
        self._operation = operation
        self._balancer = balancer or {}
        self._options = options or {}
        self._draft = json.dumps({"protocol": "http", "listen_port": 80, "destination_port": 8080}, indent=2) if operation == "add_service" else "{}"
        self._hide_editor = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(ACTION_LABELS[self._operation]),
            body=DialogBody(Static(self._scope_text(), id="hetzner_load_balancer_form_scope"), self._fields()),
            status=Static(id="hetzner_load_balancer_form_status"),
            actions=DialogActions(Button(tr("Cancel"), id="btn_hetzner_load_balancer_cancel"),
                                  Button(tr("Review"), id="btn_hetzner_load_balancer_review", variant="primary")),
            size="large",
        )
        yield Footer()

    def _scope_text(self) -> Content:
        project = shown_label(self.app, self._account) if self._account else tr("Default")
        if self._balancer:
            return literal(tr("Project · {project} · {name}", project=project,
                              name=shown(self.app, self._balancer["name"])))
        return literal(tr("Project · {project}", project=project))

    def _fields(self) -> Vertical:
        operation = self._operation
        if operation == "create":
            fields = (
                Label(tr("Name")), Input(id="hetzner_load_balancer_name", password=self.app.demo_mode),
                Label(tr("Type")), Select(self._names("types"), prompt=tr("Select"), id="hetzner_load_balancer_type"),
                Label(tr("Location")), Select(self._names("locations"), prompt=tr("Select"), id="hetzner_load_balancer_location"),
            )
        elif operation.endswith("_service"):
            fields = self._listener_fields(operation)
        elif operation == "add_target":
            fields = (Label(tr("Server ID or name")),
                      Input(id="hetzner_load_balancer_server", password=self.app.demo_mode),
                      TickBox(tr("Use private IP"), id="hetzner_load_balancer_private"))
        elif operation == "remove_target":
            fields = (Label(tr("Direct server target")),
                      Select(self._target_options(), prompt=tr("Select"), id="hetzner_load_balancer_target"))
        else:
            fields = (Label(tr("Private network")),
                      Select(self._network_options(), prompt=tr("Select"), id="hetzner_load_balancer_network"))
            if operation == "attach_network":
                fields += (Label(tr("Private IPv4 (optional)")),
                           Input(id="hetzner_load_balancer_ip", password=self.app.demo_mode))
        return Vertical(*fields, classes="load-balancer-fields")

    def _listener_fields(self, operation: str) -> tuple:
        fields = ()
        if operation != "add_service":
            fields = (Label(tr("Existing listener")), Select(
                [(f"{row['protocol'].upper()} · {row['listen_port']}", row["listen_port"]) for row in self._balancer["services"]],
                prompt=tr("Select"), id="hetzner_load_balancer_listener",
            ))
        if operation == "delete_service":
            return fields
        self._hide_editor = self.app.demo_mode
        return (*fields, Label(tr("Existing HTTPS certificate (optional)")),
                Select(self._certificate_options(), prompt=tr("Select"), id="hetzner_load_balancer_certificate"),
                Label(tr("Listener and health-check settings (JSON)")),
                # TRANSLATORS: health_check is a JSON field name.
                Static(tr("For an edit, enter the fields to change. Use health_check for health settings.")),
                TextArea(self._editor_text(), id="hetzner_load_balancer_service", read_only=self._hide_editor))

    def _names(self, key: str) -> list[tuple[str, str]]:
        return [(row["name"], row["name"]) for row in self._options.get(key, [])]

    def _certificate_options(self) -> list[tuple[Content, int]]:
        return [(literal(tr("{name} · ID {id}", name=shown(self.app, row["name"]),
                            id=shown(self.app, row["id"], identifier=True))), row["id"])
                for row in self._options.get("certificates", [])]

    def _network_options(self) -> list[tuple[Content, int]]:
        attached = {row["network_id"] for row in self._balancer.get("private_networks", [])}
        networks = self._options.get("networks", [])
        eligible = [row for row in networks if (row["id"] in attached) == (self._operation == "detach_network")]
        return [(literal(tr("{name} · ID {id}", name=shown(self.app, row["name"]),
                            id=shown(self.app, row["id"], identifier=True))), row["id"])
                for row in eligible]

    def _target_options(self) -> list[tuple[Content, int]]:
        names = self._options.get("target_servers", {})
        options = []
        for row in self._balancer.get("targets", []):
            if row.get("type") == "server":
                identifier = row["server_id"]
                name = names.get(identifier)
                label = shown(self.app, name) if name else tr("Server name unavailable")
                shown_id = shown(self.app, identifier, identifier=True)
                options.append((literal(tr("{name} · ID {id}", name=label, id=shown_id)), identifier))
        return options

    def _editor_text(self) -> str:
        return tr("Listener editor hidden in demo mode. Turn off demo mode to edit.") if self._hide_editor else self._draft

    def on_mount(self) -> None:
        fields = list(self.query("Input, Select, TextArea"))
        if fields:
            fields[0].focus()

    def action_cancel(self) -> None:
        self.dismiss(None)

    def action_demo(self) -> None:
        self.app.action_toggle_demo()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_load_balancer_cancel":
            self.action_cancel()
        elif event.button.id == "btn_hetzner_load_balancer_review":
            try:
                result = self._arguments()
            except (ValueError, RecursionError) as exc:
                invalid_json = isinstance(exc, (json.JSONDecodeError, RecursionError))
                message = tr("Enter a valid JSON object for the listener.") if invalid_json else str(exc)
                self.query_one("#hetzner_load_balancer_form_status", Static).update(literal(message, "$text-error"))
                return
            self.dismiss(result)

    def _selected(self, selector: str) -> Any:
        value = self.query_one(f"#hetzner_load_balancer_{selector}", Select).value
        if value is Select.NULL:
            raise ValueError(_SELECT_PROMPTS[selector])
        return value

    def _input(self, field: str) -> str:
        return self.query_one(f"#hetzner_load_balancer_{field}", Input).value.strip()

    def _arguments(self) -> dict:
        operation = self._operation
        if operation == "create":
            return action_arguments(operation, {"name": self._input("name"), "load_balancer_type": self._selected("type"),
                                                "location": self._selected("location")})
        result = {"load_balancer_id": self._balancer["id"]}
        if operation.endswith("_service"):
            if operation != "add_service":
                result["listen_port"] = self._selected("listener")
            if operation != "delete_service":
                result["service"] = self._listener_json()
        elif operation == "add_target":
            server = self._input("server")
            if not server:
                raise ValueError(tr("Enter a server name or ID."))
            return {**result, "server": server,
                    "use_private_ip": self.query_one("#hetzner_load_balancer_private", Checkbox).value}
        elif operation == "remove_target":
            result["server_id"] = self._selected("target")
        else:
            result["network_id"] = self._selected("network")
            if operation == "attach_network":
                result["ip"] = self._input("ip") or None
        return action_arguments(operation, result)

    def _listener_json(self) -> dict:
        value = json.loads(self._draft if self._hide_editor else self.query_one(TextArea).text)
        if not isinstance(value, dict):
            raise ValueError(tr("Enter a JSON object for the listener."))
        certificate = self.query_one("#hetzner_load_balancer_certificate", Select).value
        if certificate is not Select.NULL:
            options = value.get("http", {})
            if not isinstance(options, dict):
                raise ValueError(tr("HTTP listener settings must be a JSON object."))
            value["http"] = {**options, "certificates": [certificate]}
        return value

    def refresh_after_demo_toggle(self) -> None:
        for scope in self.query("#hetzner_load_balancer_form_scope").results(Static):
            scope.update(self._scope_text())
        for field in self.query(Input).results(Input):
            field.password = self.app.demo_mode
        for editor in self.query(TextArea).results(TextArea):
            if self._hide_editor == self.app.demo_mode:
                continue
            if not self._hide_editor:
                self._draft = editor.text
            self._hide_editor = self.app.demo_mode
            editor.load_text(self._editor_text())
            editor.read_only = self._hide_editor
            editor.history.clear()
        targets = self._target_options()
        for field, options in (("certificate", self._certificate_options()), ("network", self._network_options()), ("target", targets)):
            for picker in self.query(f"#hetzner_load_balancer_{field}").results(Select):
                selection = picker.value
                picker.set_options(options)
                picker.value = selection
