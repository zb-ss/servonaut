"""Exact-target actions for Hetzner snapshots and backups."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, Checkbox, Footer, Input, Label, Select, Static, TextArea

from servonaut.i18n import tr
from servonaut.screens._hetzner_image_write import (
    ImageWrite,
    check_image_write,
    confirm_image_write,
    image_writes,
    redact_recovery_reference,
    redact_resource,
    redact_write_result,
    scrub_image_error,
)
from servonaut.screens._provider_accounts import shown_label
from servonaut.utils.markup import literal
from servonaut.widgets.dialogs import DialogActions, DialogBody, DialogFrame, DialogNotificationSpace
from servonaut.widgets.dialogs.frame import DIALOG_VERTICAL_BREAKPOINTS
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.tick_boxes import TickBox

if TYPE_CHECKING:
    from textual.content import Content

    from servonaut.services.hetzner_service import HetznerService


class _ImageDialog(ModalScreen):
    BINDINGS = [Binding("escape", "back", tr("Back"))]
    VERTICAL_BREAKPOINTS = DIALOG_VERTICAL_BREAKPOINTS

    def __init__(self) -> None:
        super().__init__(classes="dialog-screen")

    def action_back(self) -> None:
        self.dismiss(None)


def available_image_action(image: dict, operation: str) -> bool:
    """Identify eligible operations on the issuer's fresh metadata."""
    if image.get("status") != "available":
        return False
    if operation in {"clone", "rebuild"}:
        return bool(image.get("architecture"))
    if operation == "protect":
        return image.get("type") == "snapshot"
    if operation == "convert":
        return image.get("type") == "backup"
    if operation == "delete":
        return image.get("delete_protected") is not True
    return operation == "update"


_OPERATIONS = {
    "btn_hetzner_images_launch": ("clone", tr("Launch server")),
    "btn_hetzner_images_edit": ("update", tr("Edit description and labels")),
    "btn_hetzner_images_protection": ("protect", tr("Change deletion protection")),
    "btn_hetzner_images_convert": ("convert", tr("Convert backup to snapshot")),
    "btn_hetzner_images_rebuild": ("rebuild", tr("Rebuild existing server")),
    "btn_hetzner_images_delete": ("delete", tr("Delete image")),
}


class HetznerImageActionsModal(_ImageDialog):
    """Choose what to do with the selected image."""

    def __init__(self, account: str, image: dict) -> None:
        super().__init__()
        self._account = account
        self._image = image

    def compose(self) -> ComposeResult:
        buttons = [
            Button(label, id=button_id, variant="error" if operation in {"delete", "rebuild"} else "default",
                   disabled=not available_image_action(self._image, operation))
            for button_id, (operation, label) in _OPERATIONS.items()
        ]
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Image actions")),
            body=DialogBody(Static(id="hetzner_image_action_target"), *buttons),
            actions=DialogActions(Button(tr("Back"), id="btn_hetzner_images_actions_back")),
        )
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        project = shown_label(self.app, self._account) or tr("Default")
        identifier = redact_resource(self.app, self._image["id"], identifier=True)
        title = tr("Project {project} · {type} {image}", project=project, type=self._image["type"], image=identifier)
        self.query_one("#hetzner_image_action_target", Static).update(literal(title))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "btn_hetzner_images_actions_back":
            self.action_back()
        elif button_id in _OPERATIONS:
            operation = _OPERATIONS[button_id][0]
            if available_image_action(self._image, operation):
                self.dismiss(operation)


class HetznerImageReceiptsModal(_ImageDialog):
    """Select a status check or start a typed acknowledgement review."""

    BINDINGS = [
        Binding("ctrl+e", "app.toggle_demo", tr("Demo mode"), priority=True),
        Binding("ctrl+shift+d", "app.toggle_demo", tr("Demo mode"), show=False, priority=True),
    ]

    def __init__(self, account: str, writes: list[ImageWrite]) -> None:
        super().__init__()
        self._account = account
        self._writes = writes

    def compose(self) -> ComposeResult:
        entries = []
        for index, write in enumerate(self._writes):
            if write.result.get("credential_verified") is False and not write.saved_id_check_available:
                entries.append(Static(id=f"hetzner_receipt_unverified_{index}"))
            else:
                entries.append(Button(id=f"btn_hetzner_receipt_{index}"))
            if write.saved_id_check_available:
                # On its own line: inside the button label it is clipped by the dialog width.
                entries.append(Static(
                    tr("Not yet checked with the current token. Check its status before a release."),
                    id=f"hetzner_receipt_unchecked_{index}",
                ))
            if write.result.get("marker"):
                entries.append(Static(id=f"hetzner_receipt_reference_{index}"))
            if write.acknowledgement_target is not None:
                entries.append(Button(tr("Acknowledge unknown"), id=f"btn_hetzner_acknowledge_{index}"))
            if write.release_target is not None:
                entries.append(Button(tr("Release hold"), id=f"btn_hetzner_release_{index}"))
        yield SafeHeader()
        yield DialogFrame(
            heading=Static(tr("Pending image operations")),
            body=DialogBody(Static(id="hetzner_image_pending_project"), *entries),
            actions=DialogActions(Button(tr("Back"), id="btn_hetzner_receipts_back")),
        )
        yield Footer()

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        project = shown_label(self.app, self._account) or tr("Default")
        for index, write in enumerate(self._writes):
            if write.result.get("credential_verified") is False and not write.saved_id_check_available:
                self.query_one(f"#hetzner_receipt_unverified_{index}", Static).update(
                    literal(tr("{target} · can't verify with the current token", target=self._target_label(write))),
                )
            else:
                button = self.query_one(f"#btn_hetzner_receipt_{index}", Button)
                button.label = literal(self._target_label(write))
            if write.release_target is not None:
                release = self.query_one(f"#btn_hetzner_release_{index}", Button)
                release.display = not getattr(self.app, "demo_mode", False)
            if write.acknowledgement_target is not None:
                ack = self.query_one(f"#btn_hetzner_acknowledge_{index}", Button)
                ack.display = not getattr(self.app, "demo_mode", False)
            if marker := write.result.get("marker"):
                self.query_one(f"#hetzner_receipt_reference_{index}", Static).update(
                    literal(redact_recovery_reference(self.app, marker)),
                )
        self.query_one("#hetzner_image_pending_project", Static).update(literal(tr("Project {project}", project=project)))

    def _target_label(self, write: ImageWrite) -> str:
        if write.operation == "create":
            server_id = redact_resource(self.app, write.arguments["server_id"], identifier=True)
            return tr("Create snapshot · server {server}", server=server_id)
        if write.operation == "grouped_server_create":
            return tr("Grouped launch · {name}", name=redact_resource(self.app, write.arguments["name"]))
        image_id = redact_resource(self.app, write.arguments.get("image_id"), identifier=True)
        if write.operation == "clone":
            name = redact_resource(self.app, write.arguments["name"])
            return tr("Launch · image {image} · {name}", image=image_id, name=name)
        if write.operation == "rebuild":
            server_id = redact_resource(self.app, write.arguments["server_id"], identifier=True)
            return tr("Rebuild · image {image} · server {server}", image=image_id, server=server_id)
        return {
            "update": lambda image: tr("Edit metadata · image {image}", image=image),
            "protect": lambda image: tr("Change protection · image {image}", image=image),
            "delete": lambda image: tr("Delete · image {image}", image=image),
            "convert": lambda image: tr("Convert backup · image {image}", image=image),
        }[write.operation](image_id)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        if button_id == "btn_hetzner_receipts_back":
            self.action_back()
        elif button_id.startswith("btn_hetzner_receipt_"):
            self.dismiss(int(button_id.rsplit("_", 1)[1]))
        elif button_id.startswith("btn_hetzner_release_"):
            self.dismiss((int(button_id.rsplit("_", 1)[1]), "release"))
        elif button_id.startswith("btn_hetzner_acknowledge_"):
            self.dismiss((int(button_id.rsplit("_", 1)[1]), True))


class HetznerRebuildTargetModal(_ImageDialog):
    """Choose the existing server in the image's project."""

    BINDINGS = [
        Binding("ctrl+e", "app.toggle_demo", tr("Demo mode"), priority=True),
        Binding("ctrl+shift+d", "app.toggle_demo", tr("Demo mode"), show=False, priority=True),
    ]

    def __init__(self, account: str, image: dict, servers: list[dict]) -> None:
        super().__init__()
        self._account = account
        self._image = image
        self._servers = [
            (int(raw_id), server.get("name"))
            for server in servers if (raw_id := str(server.get("id", ""))).isascii()
            and raw_id.isdecimal() and int(raw_id) > 0
        ]

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogFrame(
            heading=Static(tr("Choose rebuild target")),
            body=DialogBody(
                Static(id="hetzner_rebuild_source"),
                Label(tr("Existing server")),
                Select(
                    self.redact_options(), prompt=tr("Select a server"),
                    id="hetzner_rebuild_server_select", disabled=not self._servers,
                ),
                Static(tr("The selected server's primary disk will be replaced.") if self._servers
                       else tr("No existing servers in this project.")),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="btn_hetzner_rebuild_cancel"),
                Button(tr("Review rebuild"), id="btn_hetzner_rebuild_review", variant="warning", disabled=True),
            ),
        )
        yield Footer()

    def redact_options(self) -> list[tuple[Content, int]]:
        return [
            (literal(tr(
                "{name} (ID {id})",
                name=redact_resource(self.app, name),
                id=redact_resource(self.app, server_id, identifier=True),
            )), server_id)
            for server_id, name in self._servers
        ]

    def on_mount(self) -> None:
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        project = shown_label(self.app, self._account) or tr("Default")
        image_id = redact_resource(self.app, self._image["id"], identifier=True)
        self.query_one("#hetzner_rebuild_source", Static).update(
            literal(tr("Project {project} · {type} {image}", project=project, type=self._image["type"], image=image_id)),
        )
        select = self.query_one(Select)
        selected = select.value
        with select.prevent(Select.Changed):
            select.set_options(self.redact_options())
            select.value = selected

    def on_select_changed(self, event: Select.Changed) -> None:
        self.query_one("#btn_hetzner_rebuild_review", Button).disabled = event.value is Select.NULL

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_rebuild_cancel":
            self.action_back()
        elif event.button.id == "btn_hetzner_rebuild_review":
            selected = self.query_one(Select).value
            if type(selected) is int:
                self.dismiss(selected)


class HetznerImageMetadataModal(_ImageDialog):
    """Collect a description and replacement user labels without changing the image."""

    def __init__(self, image: dict) -> None:
        super().__init__()
        self._image = image

    def compose(self) -> ComposeResult:
        original = "" if self.app.demo_mode else self._image.get("description") or ""
        labels = {} if self.app.demo_mode else self._image.get("labels") or {}
        yield SafeHeader()
        yield DialogFrame(
            heading=Static(tr("Edit image metadata")),
            body=DialogBody(
                TickBox(tr("Change description"), id="hetzner_image_change_description"),
                Input(original, id="hetzner_image_description"),
                TickBox(tr("Replace all user labels"), id="hetzner_image_change_labels"),
                Label(tr("One key=value per line. Leave blank to clear user labels.")),
                TextArea("\n".join(f"{key}={value}" for key, value in labels.items()),
                         id="hetzner_image_labels"),
            ),
            actions=DialogActions(
                Button(tr("Cancel"), id="btn_hetzner_image_edit_cancel"),
                Button(tr("Review changes"), variant="primary", id="btn_hetzner_image_edit_review"),
            ),
        )
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_image_edit_cancel":
            self.action_back()
        elif event.button.id == "btn_hetzner_image_edit_review":
            self._review()

    def refresh_after_demo_toggle(self) -> None:
        if self.app.demo_mode:
            self.query_one("#hetzner_image_description", Input).value = ""
            self.query_one("#hetzner_image_labels", TextArea).load_text("")
            self.query_one("#hetzner_image_change_description", Checkbox).value = False
            self.query_one("#hetzner_image_change_labels", Checkbox).value = False

    def _review(self) -> None:
        changes: dict = {}
        if self.query_one("#hetzner_image_change_description", Checkbox).value:
            changes["description"] = self.query_one("#hetzner_image_description", Input).value
        if self.query_one("#hetzner_image_change_labels", Checkbox).value:
            text = self.query_one("#hetzner_image_labels", TextArea).text
            labels: dict[str, str] = {}
            for line in filter(str.strip, text.splitlines()):
                key, separator, value = line.partition("=")
                key = key.strip()
                if not key or not separator or key in labels:
                    self.notify(tr("Enter one unique label key=value per line."), severity="warning")
                    return
                labels[key] = value.strip()
            changes["labels"] = labels
        if not changes:
            self.notify(tr("Choose which metadata fields to change."), severity="warning")
            return
        self.dismiss(changes)


class HetznerSnapshotCreateModal(_ImageDialog):
    """Review and submit one billed disk snapshot of the selected server."""

    def __init__(
        self, account: str, server_id: int, server_name: str, service: HetznerService,
        is_current: Callable[[], bool],
    ) -> None:
        super().__init__()
        self._account = account
        self._server_id = server_id
        self._server_name = server_name
        self._service = service
        self._is_current = is_current
        self._busy = False
        self._last_write: ImageWrite | None = None

    @property
    def _key(self) -> tuple[str, str, int]:
        return self._account, "server", self._server_id

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(tr("Create server snapshot")),
            body=DialogBody(
                Static(id="hetzner_snapshot_source"),
                Static(tr("Snapshots incur storage charges and exclude attached volumes.")),
                Label(tr("Snapshot description")),
                Input(id="hetzner_snapshot_description"),
                Static("", id="hetzner_snapshot_status"),
            ),
            actions=DialogActions(
                Button(tr("Close"), id="btn_hetzner_snapshot_close"),
                Button(tr("Check status"), id="btn_hetzner_snapshot_check", disabled=True),
                Button(tr("Review snapshot"), variant="primary", id="btn_hetzner_snapshot_review"),
            ),
        )
        yield Footer()

    def on_mount(self) -> None:
        self._sync_buttons()
        self._last_write = image_writes(self.app).get(self._key)
        self.refresh_after_demo_toggle()

    def refresh_after_demo_toggle(self) -> None:
        project = shown_label(self.app, self._account) or tr("Default")
        server = redact_resource(self.app, self._server_name)
        identifier = redact_resource(self.app, self._server_id, identifier=True)
        self.query_one("#hetzner_snapshot_source", Static).update(
            literal(tr("Project {project} · {server} (ID {id})", project=project, server=server, id=identifier)),
        )
        if self._last_write is not None:
            self.query_one("#hetzner_snapshot_status", Static).update(
                literal(redact_write_result(self.app, self._last_write)),
            )

    def action_back(self) -> None:
        if not self._busy:
            super().action_back()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_hetzner_snapshot_close":
            self.action_back()
        elif not self._busy and event.button.id in {"btn_hetzner_snapshot_review", "btn_hetzner_snapshot_check"}:
            self._busy = True
            self._sync_buttons()
            self.run_worker(self._submit_or_check(event.button.id.endswith("check")))

    def _sync_buttons(self) -> None:
        pending = self._key in image_writes(self.app)
        for suffix, disabled in (("review", pending), ("check", not pending), ("close", False)):
            self.query_one(f"#btn_hetzner_snapshot_{suffix}", Button).disabled = self._busy or disabled

    async def _submit_or_check(self, check: bool) -> None:
        status = self.query_one("#hetzner_snapshot_status", Static)
        writes = image_writes(self.app)
        try:
            if not self._is_current():
                raise ValueError(tr("The selected project changed. Reopen the snapshot form."))
            if check:
                previous = writes[self._key]
                if previous.service is not self._service:
                    raise ValueError(tr("The project service changed. Reconcile using the original project."))
                status.update(tr("Checking snapshot status…"))
                write = await check_image_write(previous)
            else:
                status.update(tr("Preparing snapshot review…"))
                description = self.query_one("#hetzner_snapshot_description", Input).value.strip()
                write = await confirm_image_write(
                    self, self._service, self._account, "create",
                    {"server_id": self._server_id, "description": description}, self._is_current,
                )
            if write is None:
                status.update(tr("Snapshot cancelled."))
                return
            if not check and write.result.get("status") in {"pending", "success"} and self._is_current():
                status.update(tr("Waiting for snapshot…"))
                writes[self._key] = replace(write, result={**write.result, "status": "pending"})
                identifiers = {key: write.result.get(key) for key in ("action_id", "image_id", "marker")}
                result = await self._service.wait_for_snapshot(
                    self._server_id, initial=write.result, **identifiers,
                )
                write = replace(write, result=result)
            if write.unresolved:
                writes[self._key] = write
            else:
                writes.pop(self._key, None)
            self._last_write = write
            status.update(literal(redact_write_result(self.app, write)))
        except Exception as exc:  # noqa: BLE001 — modal API boundary
            status.update(literal(scrub_image_error(self.app, exc), "$text-error"))
        finally:
            self._busy = False
            if self.is_attached:
                try:
                    self._sync_buttons()
                except NoMatches:
                    # The app can close while this worker waits on the confirmation.
                    pass
