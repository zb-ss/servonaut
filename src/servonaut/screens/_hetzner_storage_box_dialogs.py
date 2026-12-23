"""Storage Box forms and destructive reviews, with a separate secret entry."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from textual.app import ComposeResult
from textual.binding import Binding
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, Select, Static

from servonaut.i18n import tr, trc, trn
from servonaut.screens._provider_accounts import shown_label
from servonaut.services.hetzner_storage_box_api import BOX_ACCESS_FIELDS, PLAN_FIELDS, SUBACCOUNT_ACCESS_FIELDS
from servonaut.services.hetzner_storage_box_review import box_arguments, check_password
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS

BOX_LABELS = {
    "create": tr("Provision Storage Box"), "resize": tr("Resize"), "access": tr("Change access settings"),
    "protect": tr("Change deletion protection"), "delete": tr("Delete Storage Box"), "password_reset": tr("Reset Box password"),
    "snapshot_create": tr("Take snapshot"), "snapshot_delete": tr("Delete snapshot"), "snapshot_rollback": tr("Roll back snapshot"),
    "snapshot_schedule": tr("Snapshot schedule"), "subaccount_create": tr("Create subaccount"), "subaccount_edit": tr("Edit subaccount"),
    "subaccount_delete": tr("Delete subaccount"), "subaccount_home": tr("Change home directory"),
    "subaccount_access": tr("Change access settings"), "subaccount_password_reset": tr("Reset subaccount password"),
}

_ACCESS_LABELS = {
    "reachable_externally": tr("External reachability"), "samba_enabled": "Samba", "ssh_enabled": "SSH",  # not-ui: protocol names
    "webdav_enabled": "WebDAV", "zfs_enabled": tr("ZFS snapshots"), "readonly": tr("Read-only access"),  # not-ui: protocol name
}
_ACCESS_STATES = {
    "reachable_externally": {
        True: tr("External reachability On"), False: tr("External reachability Off"),
        None: tr("External reachability Unknown"),
    },
    "samba_enabled": {True: tr("Samba On"), False: tr("Samba Off"), None: tr("Samba Unknown")},
    "ssh_enabled": {True: tr("SSH On"), False: tr("SSH Off"), None: tr("SSH Unknown")},
    "webdav_enabled": {True: tr("WebDAV On"), False: tr("WebDAV Off"), None: tr("WebDAV Unknown")},
    "zfs_enabled": {True: tr("ZFS snapshots On"), False: tr("ZFS snapshots Off"), None: tr("ZFS snapshots Unknown")},
    "readonly": {True: tr("Read-only access On"), False: tr("Read-only access Off"), None: tr("Read-only access Unknown")},
}
_SCHEDULE_LABELS = {
    "max_snapshots": tr("Snapshots to retain"), "minute": tr("UTC minute (0–59)"), "hour": tr("UTC hour (0–23)"),
    "day_of_week": tr("Day of week (1–7, optional)"), "day_of_month": tr("Day of month (1–31, optional)"),
}
_DESTRUCTIVE = {"delete": "delete", "snapshot_delete": "delete", "subaccount_delete": "delete", "snapshot_rollback": "rollback"}
_STATE_WORDS = {True: trc("setting state", "On"), False: trc("setting state", "Off"), None: tr("Unknown")}


def redact_box(app: Any, value: object, *, identifier: bool = False) -> str:
    if value is None or value == "":
        return tr("Unknown")
    redactor = getattr(app, "redaction_service", None)
    text = str(value)
    if getattr(app, "demo_mode", False):
        if redactor is None:
            return tr("Hidden")
        text = redactor.redact_identifier(text) if identifier else redactor.redact_name(text)
    return single_line_text(text)


def capacity_label(value: int | None) -> str:
    if value is None:
        return tr("Unknown")
    for unit, size in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6), ("KB", 10**3)):
        if value >= size:
            return f"{value / size:.3g} {unit}"
    return f"{value} B"


def snapshot_label(app: Any, snapshot: dict) -> str:
    name = redact_box(app, snapshot["name"])
    identity = redact_box(app, snapshot["id"], identifier=True)
    created = single_line_text(snapshot.get("created") or tr("Unknown time"))
    return f"{name} · {identity} · {created}"


def access_descriptions(settings: dict) -> list[str]:
    return [_ACCESS_STATES[key][value] for key, value in settings.items()]


def schedule_description(plan: dict | None) -> str:
    if plan is None:
        return trc("setting state", "Off")
    hour, minute = plan.get("hour"), plan.get("minute")
    if hour is None or minute is None:
        time = tr("Unknown time")
    else:
        time = tr("{time} UTC", time=f"{hour:02d}:{minute:02d}")
    days = []
    if plan.get("day_of_week") is not None:
        days.append(tr("day of week {day}", day=plan["day_of_week"]))
    if plan.get("day_of_month") is not None:
        days.append(tr("day of month {day}", day=plan["day_of_month"]))
    time = trc("between items of a list", ", ").join([time, *days])
    count = plan.get("max_snapshots")
    if count is None:
        retain = tr("Retain Unknown snapshots")
    else:
        retain = trn("Retain {count} snapshot", "Retain {count} snapshots", count=count)
    return f"{time} · {retain}"


class _BoxDialog(ModalScreen):
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS
    BINDINGS = [Binding("escape", "back", tr("Cancel")),
                Binding("ctrl+e", "app.toggle_demo", tr("Demo mode"), priority=True),
                Binding("ctrl+shift+d", "app.toggle_demo", tr("Demo mode"), show=False, priority=True)]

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
                [(literal(label), value) for label, value in self.options()], id="box_choice_select", prompt=tr("Select an option"),
            )), actions=DialogActions(
                Button(tr("Cancel"), id="btn_box_cancel"), Button(tr("Continue"), id="btn_box_continue", disabled=True, variant="primary"),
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
            actions=DialogActions(Button(tr("Cancel"), id="btn_box_cancel"), Button(tr("Review"), id="btn_box_form_review", variant="warning")),
        )

    def _fields(self) -> list:
        op = self.operation
        fields = []
        mask_details = getattr(self.app, "demo_mode", False)
        if op in {"create", "subaccount_create", "subaccount_edit"}:
            fields.extend((Label(tr("Name") if op == "create" else tr("Name (optional)")), Input(
                value=(self.subaccount or {}).get("name") or "", id="box_form_name", password=mask_details,
            )))
        if op in {"create", "resize"}:
            options = [(literal(f"{row['name']} · {capacity_label(row['capacity_bytes'])}"), row["id"]) for row in self.types]
            fields.extend((Label(tr("Storage Box type")), Select(options, id="box_form_type", prompt=tr("Select a type"))))
        if op == "create":
            manual_location = Input(placeholder=tr("Hetzner location code"), id="box_form_location_code")
            manual_location.display = False
            fields.extend((Label(tr("Location")), Select([], id="box_form_location", prompt=tr("Select a type first"), disabled=True), manual_location))
        if op in {"snapshot_create", "subaccount_create", "subaccount_edit"}:
            fields.extend((Label(tr("Description (optional)")), Input(value=(self.subaccount or {}).get("description") or "", id="box_form_description", password=mask_details)))
        if op in {"subaccount_create", "subaccount_home"}:
            fields.extend((Label(tr("Home directory")), Input(value=(self.subaccount or {}).get("home_directory") or "", id="box_form_home", password=mask_details)))
        if op in {"access", "subaccount_access"}:
            current = (self.subaccount or self.box)["access_settings"]
            keys = SUBACCOUNT_ACCESS_FIELDS if self.subaccount else BOX_ACCESS_FIELDS
            for key in sorted(keys):
                label = access_descriptions({key: current.get(key)})[0]
                choices = [(_STATE_WORDS[True], "on"), (_STATE_WORDS[False], "off")]
                fields.extend((Label(label), Select(choices, prompt=tr("Leave unchanged"), id=f"box_access_{key}")))
        if op == "snapshot_schedule":
            plan = self.box["snapshot_plan"] or {}
            fields.extend((Label(tr("Automatic snapshots")), Select([(_STATE_WORDS[True], "on"), (_STATE_WORDS[False], "off")],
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
                self.query_one("#box_form_error", Static).update(tr("Check the required fields, access settings and schedule values."))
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
            heading=Static(tr("Enter the Storage Box password")), body=DialogBody(
                self._field, Static(id="box_secret_error"),
            ), actions=DialogActions(Button(tr("Cancel"), id="btn_box_cancel"), Button(tr("Submit approved change"), id="btn_box_secret_submit", variant="warning")),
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
                body=DialogBody(content, Label(tr("The new monthly price is unavailable. Refresh pricing and request a new review."))),
                actions=DialogActions(Button(tr("Close"), id="btn_box_cancel")),
            )
            return
        yield DialogFrame(
            heading=heading,
            body=DialogBody(
                content, Label(tr("Type {word} to confirm", word=self.phrase)), Input(id="box_review_phrase"),
            ), actions=DialogActions(Button(tr("Cancel"), id="btn_box_cancel"), Button(tr("Confirm"), id="btn_box_confirm", variant="error", disabled=True)),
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
    project = shown_label(app, account) or tr("Default")
    if box is None:
        lines = [f"{project}/storage-box/new/{redact_box(app, args['name'])}"]
    else:
        lines = [f"{project}/storage-box/{redact_box(app, box['id'], identifier=True)} · {redact_box(app, box['name'])}"]
    if snapshot := preview["snapshot"]:
        lines.append(tr("Snapshot {snapshot}", snapshot=snapshot_label(app, snapshot)))
    if subaccount := preview["subaccount"]:
        lines.append(tr("Subaccount {identifier} · {name}", identifier=redact_box(app, subaccount["id"], identifier=True),
                        name=redact_box(app, subaccount["name"])))
    if pricing := preview["pricing"]:
        if box is not None:
            lines.append(tr("Current capacity {capacity}", capacity=capacity_label(box["capacity_bytes"])))
        lines.extend(_pricing_lines(pricing))
    if impact := preview["impact"]:
        lines.extend(_impact_lines(app, impact))
    if "schedule" in args:
        lines.append(tr("New schedule {schedule}", schedule=schedule_description(args["schedule"])))
    if "access_settings" in args:
        settings = args["access_settings"]
        before = (subaccount or box or {}).get("access_settings", {})
        for key, value in settings.items():
            lines.append(tr(
                "{setting} {before} → {after}",
                setting=_ACCESS_LABELS[key], before=_STATE_WORDS[before.get(key)], after=_STATE_WORDS[value],
            ))
    if "delete" in args:
        lines.append(tr("Enable deletion protection") if args["delete"] else tr("Disable deletion protection"))
    fields = (
        ("name", lambda value: tr("Name {value}", value=value), tr("Name Clear")),
        ("description", lambda value: tr("Description {value}", value=value), tr("Description Clear")),
        ("home_directory", lambda value: tr("Home directory {value}", value=value), tr("Home directory Clear")),
    )
    for field, changed, cleared in fields:
        if field in args and not (field == "name" and box is None):
            lines.append(changed(redact_box(app, args[field])) if args[field] else cleared)
    lines.append(tr("Recovery reference {reference}", reference=redact_box(app, preview["marker"], identifier=True)))
    if warning := preview.get("recovery_warning"):
        lines.append(warning)
    return "\n".join(lines)


def _pricing_lines(pricing: dict) -> list[str]:
    lines = [f"{pricing['type']} · {capacity_label(pricing['capacity_bytes'])} · {pricing['location']}"]
    rates = pricing.get("rates") or {}
    monthly, hourly = (rates.get(key) or {} for key in ("price_monthly", "price_hourly"))
    currency = pricing.get("currency") or tr("project currency")
    if (total := monthly.get("gross")) is not None:
        lines.append(tr("Monthly gross {amount} ({currency})", amount=total, currency=currency))
    else:
        lines.append(tr("Monthly price unknown"))
    if (total := hourly.get("gross")) is not None:
        lines.append(tr("Hourly gross {amount} ({currency})", amount=total, currency=currency))
    else:
        lines.append(tr("Hourly price unknown"))
    if (setup := (rates.get("setup_fee") or {}).get("gross")) is not None:
        lines.append(tr("Setup gross {amount} ({currency})", amount=setup, currency=currency))
    if (change := pricing.get("monthly_gross_change")) is not None:
        lines.append(tr("Monthly gross change {amount} ({currency})", amount=change, currency=currency))
    return lines


def _impact_lines(app: Any, impact: dict) -> list[str]:
    lines = [impact[key] for key in ("data", "retention") if key in impact]
    if "previous_schedule" in impact:
        lines.append(tr("Previous schedule {schedule}", schedule=schedule_description(impact["previous_schedule"])))
    sections = (
        ("newer_snapshots", tr("Newer snapshots removed"), tr("Newer snapshots removed · None")),
        ("snapshots", tr("Snapshots removed"), tr("Snapshots removed · None")),
        ("subaccounts", tr("Subaccounts removed"), tr("Subaccounts removed · None")),
    )
    for key, title, empty in sections:
        if key not in impact:
            continue
        rows = impact[key]
        lines.append(title if rows else empty)
        if key == "subaccounts":
            lines.extend(f"  {redact_box(app, row['id'], identifier=True)} · {redact_box(app, row['name'])}" for row in rows)
        else:
            lines.extend(f"  {snapshot_label(app, row)}" for row in rows)
    return lines
