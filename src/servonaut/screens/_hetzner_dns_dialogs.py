"""Input, complete diff and confirmation for DNS changes."""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static

from servonaut.i18n import tr
from servonaut.services.hetzner_dns_rules import DNS_RECORD_TYPES, dns_arguments
from servonaut.utils.hetzner_dns import DNS_ACTION_LABELS
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS


_ACTION_NAMES = {
    "create_zone": tr("Create primary zone"),
    "set_zone_ttl": tr("Change zone TTL"),
    "protect_zone": tr("Change zone deletion protection"),
    "delete_zone": tr("Delete zone"),
    "create_rrset": tr("Create record set"),
    "set_records": tr("Replace all values"),
    "add_record": tr("Add value"),
    "edit_record": tr("Edit one value"),
    "remove_record": tr("Remove one value"),
    "set_rrset_ttl": tr("Change record-set TTL"),
    "protect_rrset": tr("Change record-set protection"),
    "delete_rrset": tr("Delete record set"),
}


def action_name(operation: str) -> str:
    """The words on screen for one DNS operation."""
    return _ACTION_NAMES.get(operation) or DNS_ACTION_LABELS.get(operation) or tr("DNS change")


def redact_dns(app: Any, value: object, *, identifier: bool = False) -> str:
    if value is None:
        return tr("Unknown")
    redaction = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False):
        if redaction is None:
            return tr("Hidden")
        text = str(value)
        return redaction.redact_identifier(text) if identifier else redaction.redact_name(text)
    return single_line_text(str(value))


def ttl_description(row: dict) -> str:
    if row["ttl"] is None and "effective_ttl" in row:
        effective = row["effective_ttl"]
        return tr("Inherits zone TTL") if effective is None else tr("Inherits zone TTL ({seconds}s)", seconds=effective)
    return tr("Provider default") if row["ttl"] is None else tr("{seconds}s", seconds=row["ttl"])


def values_description(app: Any, records: list[dict]) -> list[str]:
    lines = []
    for record in records:
        value = redact_dns(app, record["value"])
        comment = record.get("comment")
        lines.append(f"{value}  ·  {redact_dns(app, comment)}" if comment is not None else value)
    return lines


class _DNSDialog(ModalScreen):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [
        Binding("escape", "back", tr("Cancel")),
        Binding("ctrl+e", "app.toggle_demo", tr("Demo mode"), priority=True),
        Binding("ctrl+shift+d", "app.toggle_demo", tr("Demo mode"), show=False, priority=True),
    ]

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def action_back(self) -> None:
        self.dismiss(None)


class DNSChoiceDialog(_DNSDialog):
    def __init__(self, title: str, labels: Callable[[], list[tuple[str, Any]]], *, allow_acknowledgement: bool = False) -> None:
        super().__init__()
        self._title = title
        self._labels = labels
        self._allow_acknowledgement = allow_acknowledgement

    def compose(self) -> ComposeResult:
        yield DialogFrame(
            heading=Static(self._title), body=DialogBody(Select(
                [(literal(label), value) for label, value in self._labels()], id="hetzner_dns_choice",
                prompt=tr("Select an option"),
            )), actions=DialogActions(
                Button(tr("Cancel"), id="btn_hetzner_dns_cancel"),
                *([Button(tr("Acknowledge…"), id="btn_hetzner_dns_acknowledge", disabled=True)]
                  if self._allow_acknowledgement else []),
                Button(tr("Check status") if self._allow_acknowledgement else tr("Continue"),
                       id="btn_hetzner_dns_continue", variant="primary", disabled=True),
            ),
        )

    def on_select_changed(self, event: Select.Changed) -> None:
        self.query_one("#btn_hetzner_dns_continue", Button).disabled = event.value is Select.NULL
        self._sync_acknowledgement(event.value)

    def _sync_acknowledgement(self, selected: Any) -> None:
        if self._allow_acknowledgement:
            self.query_one("#btn_hetzner_dns_acknowledge", Button).disabled = (
                selected is Select.NULL or getattr(self.app, "demo_mode", False)
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_dns_cancel":
            self.action_back()
        elif event.button.id == "btn_hetzner_dns_acknowledge" and not event.button.disabled:
            selected = self.query_one(Select).value
            if type(selected) is int:
                self.dismiss((selected, "acknowledge"))
        elif event.button.id == "btn_hetzner_dns_continue":
            selected = self.query_one(Select).value
            if selected is not Select.NULL:
                self.dismiss(selected)

    def refresh_after_demo_toggle(self) -> None:
        select = self.query_one(Select)
        selected = select.value
        with select.prevent(Select.Changed):
            select.set_options([(literal(label), value) for label, value in self._labels()])
            select.value = selected
        self._sync_acknowledgement(selected)


class DNSActionForm(_DNSDialog):
    def __init__(self, operation: str, zone: dict | None, rrset: dict | None, record: dict | None = None) -> None:
        super().__init__()
        self.operation, self.zone, self.rrset, self.record = operation, zone, rrset, record

    def compose(self) -> ComposeResult:
        yield DialogFrame(
            heading=Static(action_name(self.operation)), body=DialogBody(
                *self._fields(), Static(id="hetzner_dns_form_error"),
            ), actions=DialogActions(
                Button(tr("Cancel"), id="btn_hetzner_dns_cancel"),
                Button(tr("Review"), id="btn_hetzner_dns_form_review", variant="warning"),
            ),
        )

    def _fields(self) -> list:
        operation = self.operation
        form = []
        if operation == "create_zone":
            form.extend((Label(tr("Zone name")),
                         Input(placeholder="example.net", id="hetzner_dns_form_name")))  # not-ui: example domain
        if operation == "create_rrset":
            form.extend((
                Label(tr("Relative name (@ for the apex)")), Input(value="@", id="hetzner_dns_form_name"),
                Label(tr("Record type")), Select([(kind, kind) for kind in sorted(DNS_RECORD_TYPES)],
                                             value="A", allow_blank=False, id="hetzner_dns_form_type"),
            ))
        if operation in {"create_zone", "set_zone_ttl", "create_rrset", "set_rrset_ttl"}:
            target = self.rrset if operation == "set_rrset_ttl" else self.zone if operation == "set_zone_ttl" else None
            ttl = str(target["ttl"]) if target and target["ttl"] is not None else ""
            label = tr("TTL in seconds") if operation == "set_zone_ttl" else tr("TTL in seconds (blank uses the default)")
            form.extend((Label(label), Input(value=ttl, type="integer", id="hetzner_dns_form_ttl")))
        if operation in {"create_rrset", "set_records"}:
            records = json.dumps(self.rrset["records"]) if self.rrset else '[{"value":""}]'
            form.extend((Label(tr("JSON array of values and optional comments")),
                         Input(value=records, id="hetzner_dns_form_records")))
        if operation in {"add_record", "edit_record"}:
            record = self.record or {}
            form.extend((Label(tr("Value")), Input(value=record.get("value", ""), id="hetzner_dns_form_value"),
                         Label(tr("Comment (optional)")),
                         Input(value=record.get("comment") or "", id="hetzner_dns_form_comment")))
        return form

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        for widget in self.query(Input):
            if widget.id != "hetzner_dns_form_ttl":
                widget.password = getattr(self.app, "demo_mode", False)
        if getattr(self.app, "demo_mode", False):
            self.query_one("#hetzner_dns_form_error", Static).update("")

    def _text(self, field: str) -> str:
        return self.query_one(f"#hetzner_dns_form_{field}", Input).value

    def _arguments(self) -> dict:
        operation = self.operation
        args = base_arguments(operation, self.zone, self.rrset, self.record)
        if operation in {"create_zone", "create_rrset"}:
            args["name"] = self._text("name")
        if operation == "create_rrset":
            args["record_type"] = self.query_one("#hetzner_dns_form_type", Select).value
        if operation in {"create_zone", "set_zone_ttl", "create_rrset", "set_rrset_ttl"}:
            ttl = self._text("ttl")
            try:
                args["ttl"] = int(ttl) if ttl.strip() else None
            except ValueError:
                raise ValueError(tr("Enter the DNS TTL as a whole number of seconds.")) from None
        if operation in {"create_rrset", "set_records"}:
            args["records"] = json.loads(self._text("records"))
        if operation in {"add_record", "edit_record"}:
            args["record"] = {"value": self._text("value"), "comment": self._text("comment") or None}
        return dns_arguments(operation, args)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_dns_cancel":
            self.action_back()
        elif event.button.id == "btn_hetzner_dns_form_review":
            try:
                arguments = self._arguments()
            except ValueError as exc:
                if getattr(self.app, "demo_mode", False):
                    message = tr("Enter valid DNS record fields.")
                elif isinstance(exc, json.JSONDecodeError):
                    message = tr("Enter a valid JSON array. Check character {position}.", position=exc.pos + 1)
                else:
                    message = single_line_text(str(exc))
                self.query_one("#hetzner_dns_form_error", Static).update(
                    literal(message, "$text-error"),
                )
            else:
                self.dismiss(arguments)


def base_arguments(operation: str, zone: dict | None, rrset: dict | None, record: dict | None = None) -> dict:
    args = {"zone": zone["id"]} if zone is not None else {}
    if rrset is not None and operation not in {"create_rrset", "set_zone_ttl", "protect_zone", "delete_zone"}:
        args["name"], args["record_type"] = rrset["name"], rrset["record_type"]
    if operation == "protect_zone":
        args["delete"] = zone["delete_protected"] is not True
    if operation == "protect_rrset":
        args["change"] = rrset["change_protected"] is not True
    if operation == "edit_record":
        args["old_value"] = record["value"]
    if operation == "remove_record":
        args["value"] = record["value"]
    return args


class DNSReviewDialog(_DNSDialog):
    def __init__(self, account: str, preview: dict) -> None:
        super().__init__()
        self.account, self.preview = account, preview
        self.phrase = "delete" if preview["operation"].startswith("delete_") else "apply"

    def compose(self) -> ComposeResult:
        yield DialogFrame(
            heading=Static(action_name(self.preview["operation"])), body=DialogBody(
                Static(id="hetzner_dns_review_content"),
                Label(tr("Type {word} to confirm", word=self.phrase)), Input(id="hetzner_dns_confirmation"),
            ), actions=DialogActions(
                Button(tr("Cancel"), id="btn_hetzner_dns_cancel"),
                Button(tr("Confirm"), id="btn_hetzner_dns_confirm", variant="error", disabled=True),
            ),
        )

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        content = dns_review_text(self.app, self.account, self.preview)
        self.query_one("#hetzner_dns_review_content", Static).update(literal(content))

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#btn_hetzner_dns_confirm", Button).disabled = event.value != self.phrase

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_dns_cancel":
            self.action_back()
        elif event.button.id == "btn_hetzner_dns_confirm" and self.query_one(Input).value == self.phrase:
            self.dismiss(True)


def dns_review_text(app: Any, account: str, preview: dict) -> str:
    from servonaut.screens._provider_accounts import shown_label

    zone = preview["zone"] or preview["after"]
    target = f"{shown_label(app, account) or tr('Default')}/dns/zone/"
    target += f"{redact_dns(app, zone['id'], identifier=True)}/" if zone.get("id") is not None else "new/"  # not-ui: resource path
    target += redact_dns(app, zone["name"])
    if "record_type" in preview["arguments"]:
        args = preview["arguments"]
        target += f"/rrset/{redact_dns(app, args['name'])}/{args['record_type']}"
    lines = [target]
    if warning := preview.get("repeat_warning"):
        lines.append(warning)
    for label, row in ((tr("Before"), preview["before"]), (tr("After"), preview["after"])):
        lines.append(label)
        if row is None:
            lines.append(f"  {tr('Absent')}")
            continue
        lines.append(f"  {tr('TTL {ttl}', ttl=ttl_description(row))}")
        if protected := row.get("change_protected", row.get("delete_protected")):
            lines.append(f"  {tr('Protected')}")
        elif protected is False:
            lines.append(f"  {tr('Protection off')}")
        lines.extend(f"  {line}" for line in values_description(app, row.get("records", [])))
    for label, changes in ((tr("Removed"), "removed"), (tr("Added"), "added")):
        if preview["changes"][changes]:
            lines.append(label)
            lines.extend(f"  {line}" for line in values_description(app, preview["changes"][changes]))
    if "affected_rrsets" in preview:
        lines.append(tr("Deleting this zone removes its record sets and stops this zone serving DNS."))
        for row in preview["affected_rrsets"]:
            lines.append(f"  {redact_dns(app, row['name'])} {row['record_type']}")
            lines.extend(f"    {line}" for line in values_description(app, row["records"]))
    return "\n".join(lines)
