"""Project-qualified forms and review dialogs for Hetzner block volumes."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Footer, Input, Label, Select, Static

from servonaut.i18n import tr, trc
from servonaut.screens._hetzner_image_write import redact_resource
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.markup import literal
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS
from servonaut.widgets.safe_header import SafeHeader


VOLUME_LABELS = {
    "create": tr("Create volume"), "attach": tr("Attach to a server"), "detach": tr("Detach from the server"),
    "grow": tr("Grow allocation"), "rename": tr("Rename volume"), "protect": tr("Protect from deletion"),
    "unprotect": tr("Remove deletion protection"), "delete": tr("Delete volume"),
}


def volume_operation_label(receipt: dict) -> str:
    operation = receipt["operation"]
    if operation == "protect" and receipt.get("arguments", {}).get("delete") is False:
        operation = "unprotect"
    return VOLUME_LABELS[operation]


def volume_identity(app, volume: dict) -> str:
    name = redact_resource(app, volume.get("name"))
    identifier = redact_resource(app, volume.get("id"), identifier=True)
    return tr("{name} (ID {id})", name=name, id=identifier)


def attachment_text(app, volume: dict) -> str:
    if volume.get("attachment_known") is not True:
        return tr("Attachment unknown")
    assignee = volume.get("assignee")
    if assignee is None:
        return tr("Detached")
    identifier = redact_resource(app, assignee.get("id"), identifier=True)
    if assignee.get("type") == "server":
        return tr("Server ID {id}", id=identifier)
    return tr("Resource ID {id}", id=identifier)


def volume_action_reason(volume: dict, operation: str) -> str:
    if volume.get("status") != "available":
        return tr("Wait until the volume is available.")
    if operation in {"attach", "detach", "delete"} and volume.get("attachment_known") is not True:
        return tr("Refresh the volume to verify its attachment.")
    assignee = volume.get("assignee")
    protected = volume.get("delete_protected")
    if operation == "grow" and type(volume.get("size")) is not int:
        return tr("Refresh the volume to verify its current allocation.")
    if operation in {"protect", "unprotect"} and type(protected) is not bool:
        return tr("Refresh the volume to verify its deletion protection.")
    if operation == "attach" and assignee:
        return tr("Detach the current attachment before attaching to another server.")
    if operation == "detach" and not assignee:
        return tr("The volume is already detached.")
    if operation == "detach" and assignee.get("type") != "server":
        return tr("The current attachment is not a server.")
    if operation == "delete" and (assignee or protected is not False):
        return tr("Detach the volume and turn off deletion protection before deleting it.")
    return ""


class _VolumeDialog(ModalScreen):
    BINDINGS = [
        Binding("escape", "back", tr("Back")),
        Binding("ctrl+e", "app.toggle_demo", tr("Demo mode"), show=False, priority=True),
        Binding("ctrl+shift+d", "app.toggle_demo", tr("Demo mode"), show=False, priority=True),
    ]
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def action_back(self) -> None:
        self.dismiss(None)


class HetznerVolumeActions(_VolumeDialog):
    def __init__(self, account: str, volume: dict) -> None:
        super().__init__()
        self._account, self._volume = account, volume

    def compose(self) -> ComposeResult:
        protection = "unprotect" if self._volume.get("delete_protected") else "protect"
        actions = []
        for operation in ("attach", "detach", "grow", "rename", protection, "delete"):
            reason = volume_action_reason(self._volume, operation)
            actions.append(Button(
                VOLUME_LABELS[operation], id=f"btn_hetzner_volume_{operation}",
                disabled=bool(reason), tooltip=reason or None,
                variant="error" if operation == "delete" else "default",
            ))
            if reason and operation in {"attach", "delete"}:
                actions.append(Static(reason, markup=False))
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Volume actions")),
            body=DialogBody(Static(id="hetzner_volume_action_scope"), *actions),
            actions=DialogActions(Button(tr("Back"), id="btn_hetzner_volume_form_back")),
        )
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        scope = self.query("#hetzner_volume_action_scope")
        if scope:
            project = shown_label(self.app, self._account) or tr("Default")
            volume = volume_identity(self.app, self._volume)
            scope.first(Static).update(literal(tr("Project {project} · {volume}", project=project, volume=volume)))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id or ""
        if button == "btn_hetzner_volume_form_back":
            self.action_back()
        elif not event.button.disabled:
            operation = button.removeprefix("btn_hetzner_volume_")
            if operation in VOLUME_LABELS:
                self.dismiss(operation)


class HetznerVolumeForm(_VolumeDialog):
    def __init__(self, account: str, operation: str, volume: dict | None, locations: list[dict]) -> None:
        super().__init__()
        self._account, self._operation, self._volume = account, operation, volume
        self._locations = locations

    def compose(self) -> ComposeResult:
        fields = [Static(id="hetzner_volume_form_scope")]
        if self._operation in {"create", "rename"}:
            fields.extend([Label(tr("Volume name")), Input(id="hetzner_volume_name")])
        if self._operation in {"create", "grow"}:
            fields.extend([Label(tr("Allocated size (GB)")), Input(id="hetzner_volume_size")])
        if self._operation == "create":
            fields.extend([Label(tr("Location")), Select(
                [(literal(row["name"]), row["name"]) for row in self._locations],
                prompt=tr("Choose a location"), id="hetzner_volume_location",
            )])
        if self._operation == "attach":
            fields.extend([Label(tr("Server name or ID in this project")), Input(id="hetzner_volume_server")])
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(VOLUME_LABELS[self._operation]), body=DialogBody(*fields),
            status=Static(id="hetzner_volume_form_error", classes="dialog-emphasis", markup=False),
            actions=DialogActions(
                Button(tr("Back"), id="btn_hetzner_volume_form_back"),
                Button(tr("Review"), id="btn_hetzner_volume_review", variant="primary"),
            ),
        )
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        scope = self.query("#hetzner_volume_form_scope")
        if scope:
            project = shown_label(self.app, self._account) or tr("Default")
            details = tr("Project {project}", project=project)
            if self._volume:
                size = self._volume.get("size", trc("volume size", "Unknown"))
                allocation = tr("{size} GB", size=size)
                details += f" · {volume_identity(self.app, self._volume)} · {allocation}"
            scope.first(Static).update(literal(details))
        for widget in self.query(Input):
            widget.password = bool(getattr(self.app, "demo_mode", False))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_volume_form_back":
            self.action_back()
            return
        if event.button.id != "btn_hetzner_volume_review":
            return
        try:
            fields = self._fields()
        except ValueError as exc:
            self.query_one("#hetzner_volume_form_error", Static).update(str(exc))
        else:
            self.dismiss(fields)

    def _fields(self) -> dict:
        fields = {}
        if self._operation in {"create", "rename"}:
            name = self.query_one("#hetzner_volume_name", Input).value.strip()
            if not name:
                raise ValueError(tr("Enter a volume name."))
            fields["name"] = name
        if self._operation in {"create", "grow"}:
            text = self.query_one("#hetzner_volume_size", Input).value.strip()
            if not text.isascii() or not text.isdecimal():
                raise ValueError(tr("Enter a positive whole number of GB."))
            try:
                fields["size"] = int(text)
            except ValueError:
                raise ValueError(tr("Enter a positive whole number of GB.")) from None
            if fields["size"] <= 0:
                raise ValueError(tr("Enter a positive whole number of GB."))
            if self._volume and fields["size"] <= self._volume["size"]:
                raise ValueError(tr("Volumes cannot shrink. Enter a larger allocation."))
        if self._operation == "create":
            location = self.query_one("#hetzner_volume_location", Select).value
            if not isinstance(location, str):
                raise ValueError(tr("Choose a location in this project."))
            fields["location"] = location
        if self._operation == "attach":
            server = self.query_one("#hetzner_volume_server", Input).value.strip()
            if not server:
                raise ValueError(tr("Enter a server name or ID."))
            fields["server"] = server
        return fields


class HetznerVolumePending(_VolumeDialog):
    def __init__(self, account: str, receipts: list[dict]) -> None:
        super().__init__()
        self._account, self._receipts = account, receipts

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Pending volume operations")),
            body=DialogBody(
                Static(id="hetzner_volume_pending_scope"),
                *(button for index, receipt in enumerate(self._receipts) for button in self._receipt_buttons(index, receipt)),
            ),
            actions=DialogActions(Button(tr("Back"), id="btn_hetzner_volume_form_back")),
        )
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    @staticmethod
    def _receipt_buttons(index: int, receipt: dict) -> list[Button]:
        buttons = [Button(id=f"btn_hetzner_volume_pending_{index}")]
        if receipt["status"] in {"unknown", "pending"}:
            buttons.append(Button(tr("Review local acknowledgement"), id=f"btn_hetzner_volume_acknowledge_{index}"))
        return buttons

    def refresh_after_demo_toggle(self) -> None:
        scope = self.query("#hetzner_volume_pending_scope")
        if not scope:
            return
        project = shown_label(self.app, self._account) or tr("Default")
        scope.first(Static).update(literal(tr("Project {project} · select an operation to check.", project=project)))
        for index, receipt in enumerate(self._receipts):
            operation = receipt["operation"]
            target = redact_resource(self.app, receipt["target"], identifier=operation != "create")
            self.query_one(f"#btn_hetzner_volume_pending_{index}", Button).label = literal(
                f"{volume_operation_label(receipt)} · {target}"
            )
            acknowledge = self.query(f"#btn_hetzner_volume_acknowledge_{index}")
            if acknowledge:
                acknowledge.first(Button).display = not self.app.demo_mode

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id or ""
        if button == "btn_hetzner_volume_form_back":
            self.action_back()
        elif button.startswith("btn_hetzner_volume_pending_"):
            index = int(button.removeprefix("btn_hetzner_volume_pending_"))
            self.dismiss(self._receipts[index])
        elif button.startswith("btn_hetzner_volume_acknowledge_") and not self.app.demo_mode:
            index = int(button.removeprefix("btn_hetzner_volume_acknowledge_"))
            self.dismiss({**self._receipts[index], "review_acknowledgement": True})


class HetznerVolumeConfirmation(ConfirmActionScreen):
    def __init__(self, account: str, operation: str, preview: dict) -> None:
        self._account, self._operation, self._preview = account, operation, preview
        consequences = {
            "create": tr("Billing starts for the reviewed allocation."),
            "attach": tr("The existing volume filesystem is preserved."),
            "detach": tr("Unmount the volume safely in the guest before detaching it."),
            "grow": tr("The allocation cannot shrink. Grow the filesystem separately inside the guest."),
            "rename": tr("Only the volume name changes."),
            "protect": tr("Deletion is refused while protection is on."),
            "unprotect": tr("This volume can be deleted once other deletion requirements are met."),
            "delete": tr("All data on the detached volume is permanently deleted."),
        }
        super().__init__(
            title=VOLUME_LABELS[operation], description=literal(""), consequences=[consequences[operation]],
            confirm_text=operation, action_label=VOLUME_LABELS[operation],
            severity="danger" if operation == "delete" else "warning",
            description_on_demo_toggle=self._description_content,
        )

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def _description_content(self) -> Content:
        project = shown_label(self.app, self._account) or tr("Default")
        args = self._preview["arguments"]
        volume = self._preview.get("volume")
        target = (volume_identity(self.app, volume) if volume else redact_resource(self.app, args.get("name")))
        lines = [tr("Project {project} · {volume}", project=project, volume=target)]
        location = (volume.get("location") if volume else None) or args.get("location")
        if location:
            lines.append(tr("Location {location}.", location=location))
        if server := self._preview.get("server"):
            lines.append(tr("Attach to server {server} in {location}.",
                            server=volume_identity(self.app, server), location=server["location"]))
        elif self._operation == "detach" and volume:
            lines.append(tr("Current attachment · {attachment}.", attachment=attachment_text(self.app, volume)))
        if self._operation == "rename":
            lines.append(tr("New name {name}.", name=redact_resource(self.app, args["name"])))
        if self._operation in {"create", "grow"}:
            if volume:
                lines.append(tr("Billed allocation {old} GB → {size} GB.", old=volume["size"], size=args["size"]))
            else:
                lines.append(tr("Billed allocation {size} GB.", size=args["size"]))
            if self._operation == "grow":
                lines.append(tr("Additional allocation {size} GB.", size=args["size"] - volume["size"]))
            lines.extend(self._quote_lines())
        if marker := self._preview.get("marker"):
            identifier = redact_resource(self.app, marker, identifier=True)
            lines.append(tr("Recovery reference {reference}.", reference=identifier))
        if warning := self._preview.get("recovery_warning"):
            lines.append(warning)
        return literal("\n".join(lines))

    def _quote_lines(self) -> list[str]:
        quote = self._preview.get("pricing") or {}
        currency = quote.get("currency")
        total = quote.get("estimated_monthly_total_gross")
        increase = quote.get("estimated_monthly_increase_gross")
        rate = quote.get("monthly_price_per_gb_gross")
        lines = [
            tr("Estimated additional monthly cost {amount} {currency} gross.", amount=increase, currency=currency)
            if currency and increase is not None else tr("Estimated additional monthly cost unavailable."),
            tr("Estimated monthly total for this volume {amount} {currency} gross.", amount=total, currency=currency)
            if currency and total is not None else tr("Estimated monthly total for this volume unavailable."),
        ]
        if currency and rate is not None:
            lines.append(tr("Project rate {amount} {currency} per GB monthly gross.", amount=rate, currency=currency))
        return lines
