"""Storage Box forms and destructive reviews, with a separate secret entry."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static

from servonaut.screens._provider_accounts import shown_label
from servonaut.services.hetzner_storage_box_api import BOX_ACCESS_FIELDS, PLAN_FIELDS, SUBACCOUNT_ACCESS_FIELDS
from servonaut.services.hetzner_storage_box_review import box_arguments, check_password
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS

BOX_LABELS = {
    "create": "Provision Storage Box", "resize": "Resize", "access": "Change access settings",
    "protect": "Change deletion protection", "delete": "Delete Storage Box", "password_reset": "Reset Box password",
    "snapshot_create": "Take snapshot", "snapshot_delete": "Delete snapshot", "snapshot_rollback": "Roll back snapshot",
    "snapshot_schedule": "Snapshot schedule", "subaccount_create": "Create subaccount", "subaccount_edit": "Edit subaccount",
    "subaccount_delete": "Delete subaccount", "subaccount_home": "Change home directory",
    "subaccount_access": "Change access settings", "subaccount_password_reset": "Reset subaccount password",
}

_ACCESS_LABELS = {
    "reachable_externally": "External reachability", "samba_enabled": "Samba", "ssh_enabled": "SSH",
    "webdav_enabled": "WebDAV", "zfs_enabled": "ZFS snapshots", "readonly": "Read-only access",
}
_SCHEDULE_LABELS = {
    "max_snapshots": "Snapshots to retain", "minute": "UTC minute (0–59)", "hour": "UTC hour (0–23)",
    "day_of_week": "Day of week (1–7, optional)", "day_of_month": "Day of month (1–31, optional)",
}
_DESTRUCTIVE = {"delete": "delete", "snapshot_delete": "delete", "subaccount_delete": "delete", "snapshot_rollback": "rollback"}


def redact_box(app: Any, value: object, *, identifier: bool = False) -> str:
    if value is None or value == "":
        return "Unknown"
    redactor = getattr(app, "redaction_service", None)
    text = str(value)
    if getattr(app, "demo_mode", False):
        if redactor is None:
            return "Hidden"
        text = redactor.redact_identifier(text) if identifier else redactor.redact_name(text)
    return single_line_text(text)


def capacity_label(value: int | None) -> str:
    if value is None:
        return "Unknown"
    for unit, size in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6), ("KB", 10**3)):
        if value >= size:
            return f"{value / size:.3g} {unit}"
    return f"{value} B"


def snapshot_label(app: Any, snapshot: dict) -> str:
    name = redact_box(app, snapshot["name"])
    identity = redact_box(app, snapshot["id"], identifier=True)
    created = single_line_text(snapshot.get("created") or "Unknown time")
    return f"{name} · {identity} · {created}"


def access_descriptions(settings: dict) -> list[str]:
    states = {True: "On", False: "Off", None: "Unknown"}
    return [f"{_ACCESS_LABELS[key]} {states[value]}" for key, value in settings.items()]


def schedule_description(plan: dict | None) -> str:
    if plan is None:
        return "Off"
    hour, minute = plan.get("hour"), plan.get("minute")
    time = "Unknown time" if hour is None or minute is None else f"{hour:02d}:{minute:02d} UTC"
    days = []
    if plan.get("day_of_week") is not None:
        days.append(f"day of week {plan['day_of_week']}")
    if plan.get("day_of_month") is not None:
        days.append(f"day of month {plan['day_of_month']}")
    time = f"{time}, {', '.join(days)}" if days else time
    count = plan.get("max_snapshots")
    return f"{time} · Retain {count if count is not None else 'Unknown'} snapshots"


class _BoxDialog(ModalScreen):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "back", "Cancel"),
                Binding("ctrl+e", "app.toggle_demo", "Demo mode", priority=True),
                Binding("ctrl+shift+d", "app.toggle_demo", "Demo mode", show=False, priority=True)]

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def action_back(self) -> None:
        self.dismiss(None)


class BoxChoiceDialog(_BoxDialog):
    def __init__(self, title: str, options: Callable[[], list[tuple[str, Any]]]) -> None:
        super().__init__()
        self.title, self.options = title, options

    def compose(self) -> ComposeResult:
        yield DialogFrame(
            heading=Static(self.title), body=DialogBody(Select(
                [(literal(label), value) for label, value in self.options()], id="box_choice_select", prompt="Select an option",
            )), actions=DialogActions(
                Button("Cancel", id="btn_box_cancel"), Button("Continue", id="btn_box_continue", disabled=True, variant="primary"),
            ),
        )

    def refresh_after_demo_toggle(self) -> None:
        select = self.query_one(Select)
        value = select.value
        options = self.options()
        with select.prevent(Select.Changed):
            select.set_options([(literal(label), key) for label, key in options])
            select.value = value if any(key == value for _, key in options) else Select.NULL
        self.query_one("#btn_box_continue", Button).disabled = select.value is Select.NULL

    def on_select_changed(self, event: Select.Changed) -> None:
        self.query_one("#btn_box_continue", Button).disabled = event.value is Select.NULL

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_box_cancel":
            self.action_back()
        elif event.button.id == "btn_box_continue":
            selected = self.query_one(Select).value
            if selected is not Select.NULL:
                self.dismiss(selected)


class BoxActionForm(_BoxDialog):
    def __init__(self, operation: str, base: dict, box: dict | None, subaccount: dict | None, types: list[dict]) -> None:
        super().__init__()
        self.operation, self.base, self.box, self.subaccount, self.types = operation, base, box, subaccount, types

    def compose(self) -> ComposeResult:
        yield DialogFrame(
            heading=Static(BOX_LABELS[self.operation]), body=DialogBody(*self._fields(), Static(id="box_form_error")),
            actions=DialogActions(Button("Cancel", id="btn_box_cancel"), Button("Review", id="btn_box_form_review", variant="warning")),
        )

    def _fields(self) -> list:
        op = self.operation
        fields = []
        mask_details = getattr(self.app, "demo_mode", False)
        if op in {"create", "subaccount_create", "subaccount_edit"}:
            fields.extend((Label("Name" if op == "create" else "Name (optional)"), Input(
                value=(self.subaccount or {}).get("name") or "", id="box_form_name", password=mask_details,
            )))
        if op in {"create", "resize"}:
            options = [(literal(f"{row['name']} · {capacity_label(row['capacity_bytes'])}"), row["id"]) for row in self.types]
            fields.extend((Label("Storage Box type"), Select(options, id="box_form_type", prompt="Select a type")))
        if op == "create":
            manual_location = Input(placeholder="Hetzner location code", id="box_form_location_code")
            manual_location.display = False
            fields.extend((Label("Location"), Select([], id="box_form_location", prompt="Select a type first", disabled=True), manual_location))
        if op in {"snapshot_create", "subaccount_create", "subaccount_edit"}:
            fields.extend((Label("Description (optional)"), Input(value=(self.subaccount or {}).get("description") or "", id="box_form_description", password=mask_details)))
        if op in {"subaccount_create", "subaccount_home"}:
            fields.extend((Label("Home directory"), Input(value=(self.subaccount or {}).get("home_directory") or "", id="box_form_home", password=mask_details)))
        if op in {"access", "subaccount_access"}:
            current = (self.subaccount or self.box)["access_settings"]
            keys = SUBACCOUNT_ACCESS_FIELDS if self.subaccount else BOX_ACCESS_FIELDS
            for key in sorted(keys):
                label = access_descriptions({key: current.get(key)})[0]
                fields.extend((Label(label), Select([("On", "on"), ("Off", "off")], prompt="Leave unchanged", id=f"box_access_{key}")))
        if op == "snapshot_schedule":
            plan = self.box["snapshot_plan"] or {}
            fields.extend((Label("Automatic snapshots"), Select([("On", "on"), ("Off", "off")],
                          allow_blank=False, value="on" if plan else "off", id="box_form_schedule")))
            for key in PLAN_FIELDS:
                value = plan.get(key)
                fields.extend((Label(_SCHEDULE_LABELS[key]), Input(value=str(value) if value is not None else "", type="integer", id=f"box_plan_{key}")))
        return fields

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        for field in self.query(Input):
            field.password = field.id in {"box_form_name", "box_form_description", "box_form_home"} and getattr(self.app, "demo_mode", False)

    def on_select_changed(self, event: Select.Changed) -> None:
        if self.operation != "create" or event.select.id != "box_form_type" or event.value is Select.NULL:
            return
        selected = next(row for row in self.types if row["id"] == event.value)
        locations = sorted({row["location"] for row in selected["prices"]})
        menu = self.query_one("#box_form_location", Select)
        menu.set_options([(location, location) for location in locations])
        menu.disabled = not locations
        menu.display = bool(locations)
        self.query_one("#box_form_location_code", Input).display = not locations

    def _input(self, key: str) -> str:
        return self.query_one(f"#box_form_{key}", Input).value

    def _arguments(self) -> dict:
        op = self.operation
        args = dict(self.base)
        if op in {"create", "subaccount_create", "subaccount_edit"} and (name := self._input("name")):
            args["name"] = name
        if op in {"create", "resize"}:
            args["type_id"] = self.query_one("#box_form_type", Select).value
        if op == "create":
            menu = self.query_one("#box_form_location", Select)
            args["location"] = menu.value if menu.display else self._input("location_code").strip()
        if op in {"snapshot_create", "subaccount_create", "subaccount_edit"}:
            args["description"] = self._input("description")
        if op in {"subaccount_create", "subaccount_home"}:
            args["home_directory"] = self._input("home")
        if op in {"access", "subaccount_access"}:
            args["access_settings"] = {
                widget.id.removeprefix("box_access_"): widget.value == "on"
                for widget in self.query(Select) if widget.value is not Select.NULL
            }
        if op == "snapshot_schedule":
            args["schedule"] = None
            if self.query_one("#box_form_schedule", Select).value == "on":
                args["schedule"] = {key: int(value) for key in PLAN_FIELDS
                                    if (value := self.query_one(f"#box_plan_{key}", Input).value)}
        return box_arguments(op, args)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_box_cancel":
            self.action_back()
        elif event.button.id == "btn_box_form_review":
            try:
                args = self._arguments()
            except ValueError:
                self.query_one("#box_form_error", Static).update("Check the required fields, access settings and schedule values.")
            else:
                self.dismiss(args)


class _BoxPasswordInput(Input):
    """Keep clipboard actions and value-bearing messages out of password entry."""

    def _watch_value(self, value: str) -> None:
        with self.prevent(Input.Changed):
            super()._watch_value(value)

    def action_copy(self) -> None:
        pass

    def action_cut(self) -> None:
        self.delete_selection()

    async def action_submit(self) -> None:
        pass


class BoxPasswordDialog(_BoxDialog):
    def __init__(self, operation: str) -> None:
        super().__init__()
        self.operation = operation
        self._field = _BoxPasswordInput(password=True, id="box_secret_input")

    def compose(self) -> ComposeResult:
        yield DialogFrame(
            heading=Static("Enter the Storage Box password"), body=DialogBody(
                self._field, Static(id="box_secret_error"),
            ), actions=DialogActions(Button("Cancel", id="btn_box_cancel"), Button("Submit approved change", id="btn_box_secret_submit", variant="warning")),
        )

    def on_unmount(self) -> None:
        self._field.value = ""

    def action_back(self) -> None:
        self._field.value = ""
        super().action_back()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_box_cancel":
            self.action_back()
        elif event.button.id == "btn_box_secret_submit":
            field = self._field
            try:
                check_password(self.operation, field.value)
            except ValueError as error:
                self.query_one("#box_secret_error", Static).update(literal(str(error)))
            else:
                value = field.value
                field.value = ""
                self.dismiss(value)


class BoxReviewDialog(_BoxDialog):
    def __init__(self, account: str, preview: dict) -> None:
        super().__init__()
        self.account, self.preview = account, preview
        self.phrase = _DESTRUCTIVE.get(preview["operation"], "apply")
        price_status = (preview.get("pricing") or {}).get("price_status")
        self._price_unavailable = preview["operation"] in {"create", "resize"} and price_status != "known"

    def compose(self) -> ComposeResult:
        heading = Static(BOX_LABELS[self.preview["operation"]])
        content = Static(id="box_review_content")
        if self._price_unavailable:
            yield DialogFrame(
                heading=heading,
                body=DialogBody(content, Label("The new monthly price is unavailable. Refresh pricing and request a new review.")),
                actions=DialogActions(Button("Close", id="btn_box_cancel")),
            )
            return
        yield DialogFrame(
            heading=heading,
            body=DialogBody(
                content, Label(f"Type {self.phrase} to confirm"), Input(id="box_review_phrase"),
            ), actions=DialogActions(Button("Cancel", id="btn_box_cancel"), Button("Confirm", id="btn_box_confirm", variant="error", disabled=True)),
        )

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        content = box_review_text(self.app, self.account, self.preview)
        self.query_one("#box_review_content", Static).update(literal(content))

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#btn_box_confirm", Button).disabled = event.value != self.phrase

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_box_cancel":
            self.action_back()
        elif event.button.id == "btn_box_confirm" and not self._price_unavailable and self.query_one(Input).value == self.phrase:
            self.dismiss(True)


def box_review_text(app: Any, account: str, preview: dict) -> str:
    args, box = preview["arguments"], preview["box"]
    project = shown_label(app, account) or "Default"
    if box is None:
        lines = [f"{project}/storage-box/new/{redact_box(app, args['name'])}"]
    else:
        lines = [f"{project}/storage-box/{redact_box(app, box['id'], identifier=True)} · {redact_box(app, box['name'])}"]
    if snapshot := preview["snapshot"]:
        lines.append(f"Snapshot {snapshot_label(app, snapshot)}")
    if subaccount := preview["subaccount"]:
        lines.append(f"Subaccount {redact_box(app, subaccount['id'], identifier=True)} · {redact_box(app, subaccount['name'])}")
    if pricing := preview["pricing"]:
        if box is not None:
            lines.append(f"Current capacity {capacity_label(box['capacity_bytes'])}")
        lines.extend(_pricing_lines(pricing))
    if impact := preview["impact"]:
        lines.extend(_impact_lines(app, impact))
    if "schedule" in args:
        lines.append(f"New schedule {schedule_description(args['schedule'])}")
    if "access_settings" in args:
        settings = args["access_settings"]
        before = (subaccount or box or {}).get("access_settings", {})
        states = {True: "On", False: "Off", None: "Unknown"}
        for key, value in settings.items():
            lines.append(f"{_ACCESS_LABELS[key]} {states[before.get(key)]} → {states[value]}")
    if "delete" in args:
        lines.append("Enable deletion protection" if args["delete"] else "Disable deletion protection")
    for label, field in (("Name", "name"), ("Description", "description"), ("Home directory", "home_directory")):
        if field in args and not (field == "name" and box is None):
            lines.append(f"{label} {redact_box(app, args[field]) if args[field] else 'Clear'}")
    lines.append(f"Recovery reference {redact_box(app, preview['marker'], identifier=True)}")
    if warning := preview.get("recovery_warning"):
        lines.append(warning)
    return "\n".join(lines)


def _pricing_lines(pricing: dict) -> list[str]:
    lines = [f"{pricing['type']} · {capacity_label(pricing['capacity_bytes'])} · {pricing['location']}"]
    rates = pricing.get("rates") or {}
    monthly, hourly = (rates.get(key) or {} for key in ("price_monthly", "price_hourly"))
    currency = pricing.get("currency") or "project currency"
    for label, entry in (("Monthly", monthly), ("Hourly", hourly)):
        total = entry.get("gross")
        lines.append(f"{label} gross {total} ({currency})" if total is not None else f"{label} price unknown")
    if (setup := (rates.get("setup_fee") or {}).get("gross")) is not None:
        lines.append(f"Setup gross {setup} ({currency})")
    if (change := pricing.get("monthly_gross_change")) is not None:
        lines.append(f"Monthly gross change {change} ({currency})")
    return lines


def _impact_lines(app: Any, impact: dict) -> list[str]:
    lines = [impact[key] for key in ("data", "retention") if key in impact]
    if "previous_schedule" in impact:
        lines.append(f"Previous schedule {schedule_description(impact['previous_schedule'])}")
    for key, title in (("newer_snapshots", "Newer snapshots removed"), ("snapshots", "Snapshots removed"), ("subaccounts", "Subaccounts removed")):
        if key not in impact:
            continue
        rows = impact[key]
        lines.append(title if rows else f"{title} · None")
        if key == "subaccounts":
            lines.extend(f"  {redact_box(app, row['id'], identifier=True)} · {redact_box(app, row['name'])}" for row in rows)
        else:
            lines.extend(f"  {snapshot_label(app, row)}" for row in rows)
    return lines
