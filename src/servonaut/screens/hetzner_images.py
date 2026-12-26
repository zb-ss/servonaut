"""Browse and inspect snapshots and backups in one Hetzner Cloud project."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TYPE_CHECKING

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Select, Static

from servonaut.config.accounts import HETZNER
from servonaut.i18n import tr, trc, trn
from servonaut.screens._compact_actions import sync_compact_buttons
from servonaut.screens._hetzner_recovery_acknowledgement import (
    acknowledge_cloud_receipt,
    release_cloud_receipt,
)
from servonaut.screens._hetzner_image_write import (
    ImageWrite,
    check_image_write,
    confirm_image_write,
    image_writes,
    redact_resource,
    redact_write_result,
    scrub_image_error,
)
from servonaut.screens._provider_accounts import (
    UnknownAccountError,
    account_service,
    provider_accounts,
    registry_for,
    show_account_labels,
)
from servonaut.screens.hetzner_image_dialogs import (
    HetznerImageActionsModal,
    HetznerImageMetadataModal,
    HetznerImageReceiptsModal,
    HetznerRebuildTargetModal,
    available_image_action,
)
from servonaut.services.hetzner_service import HetznerError, HetznerImageNotFoundError
from servonaut.utils.markup import cell, literal, single_line_text
from servonaut.widgets.account_picker import AccountPicker
from servonaut.widgets.action_button import ActionButton, ActionRow
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen

if TYPE_CHECKING:
    from servonaut.app import ServonautApp
    from servonaut.services.hetzner_service import HetznerService


logger = logging.getLogger(__name__)

_DETAIL_PROMPT = tr("Select an image to inspect.")
_PROJECT_UNAVAILABLE = tr("Hetzner project unavailable. Check Settings → Hetzner.")
_UNKNOWN = tr("Unknown")


def _value(value: object) -> str:
    return _UNKNOWN if value is None or value == "" else str(value)


class HetznerImagesScreen(WorkspaceScreen):
    """Show one project's inventory and look up details by image ID."""

    AUTO_FOCUS = "#hetzner_images_table"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 104
    VERTICAL_BREAKPOINTS = [(0, "-short"), (32, "-tall")]

    BINDINGS = [
        Binding("escape", "back", tr("Back")),
        Binding("f5", "refresh", tr("Refresh")),
    ]

    @property
    def app(self) -> ServonautApp:  # type: ignore[override]
        return super().app  # type: ignore[return-value]

    def __init__(self, account: str | None = None) -> None:
        super().__init__()
        self._account = account or ""
        self._request = 0
        self._images: list[dict] = []
        self._detail_id: int | None = None
        self._detail: dict | None = None
        self._detail_status = _DETAIL_PROMPT
        self._status_write: ImageWrite | None = None
        self._managing = False
        self._fleet_changed = False

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("Hetzner images"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="hetzner_images_workspace", classes="workspace-content provider-inspect provider-inspect-rows"):
                yield Static(tr("Hetzner images"), classes="screen-title")
                yield AccountPicker(
                    provider_accounts(self.app, HETZNER),
                    value=self._account,
                    label=tr("Project"),
                    id="hetzner_images_project",
                    always_show=True,
                )
                yield ActionRow(
                    ActionButton(tr("Refresh"), "f5", id="btn_hetzner_images_refresh"),
                    ActionButton(
                        tr("Inspect"), "enter", role="primary",
                        id="btn_hetzner_images_inspect", disabled=True,
                    ),
                    ActionButton(tr("Actions"), id="btn_hetzner_images_manage", disabled=True),
                    ActionButton(
                        tr("Pending operations"), short=trc("short button label", "Pending"), id="btn_hetzner_images_pending",
                        tooltip=tr("Check an interrupted or pending image operation."),
                    ),
                    ActionButton(tr("Back"), "esc", id="btn_hetzner_images_back"),
                    id="hetzner_images_actions", classes="provider-inspect-copy",
                )
                yield Static("", id="hetzner_images_status", classes="provider-inspect-copy")
                with Horizontal(id="hetzner_images_body", classes="provider-inspect-body"):
                    table = RedrawnTable(
                        id="hetzner_images_table", classes="provider-inspect-list", zebra_stripes=True, cursor_type="row",
                    )
                    table.border_title = tr("Snapshots and backups")
                    yield table
                    detail_panel = VerticalScroll(
                        Static(_DETAIL_PROMPT, id="hetzner_images_detail", classes="provider-inspect-copy"),
                        id="hetzner_images_detail_panel", classes="provider-inspect-panel",
                    )
                    detail_panel.border_title = tr("Image details")
                    yield detail_panel
        yield Footer()

    def on_mount(self) -> None:
        if self.is_being_dismantled():
            return
        table = self.query_one("#hetzner_images_table", DataTable)
        table.add_columns(tr("ID"), tr("Type"), tr("Description"))
        picker = self.query_one(AccountPicker)
        self._account = picker.account
        show_account_labels(picker)
        self.action_refresh()

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        sync_compact_buttons(self)

    def on_account_picker_changed(self, event: AccountPicker.Changed) -> None:
        if event.account == event.picker.account:
            self._account = event.account
            self.action_refresh()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        handler = {
            "btn_hetzner_images_refresh": self.action_refresh,
            "btn_hetzner_images_inspect": self.action_inspect,
            "btn_hetzner_images_manage": self.action_manage,
            "btn_hetzner_images_pending": self.action_pending,
            "btn_hetzner_images_back": self.action_back,
        }.get(event.button.id)
        if handler is not None:
            handler()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        self.action_inspect()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        selected = self._selected_image_id()
        if self._detail_id is not None and self._detail_id != selected:
            self._reset_detail()
        self._sync_manage_button()

    def action_back(self) -> None:
        if not self._managing:
            self.dismiss(self._fleet_changed)

    def action_refresh(self, *, result: ImageWrite | None = None) -> None:
        self._request += 1
        self._images = []
        self._reset_detail()
        self._render_table()
        service = self._project_service()
        if service is None:
            self._set_status(_PROJECT_UNAVAILABLE, error=True)
            return
        if result is None:
            self._set_status(tr("Loading images…"))
        else:
            self._show_write_status(result)
        self.run_worker(
            self._load_images(service, self._request),
            name="hetzner_images_list", group="hetzner_images_read", exclusive=True,
        )

    def action_inspect(self) -> None:
        image_id = self._selected_image_id()
        if image_id is None or not self._selection_is_current():
            return
        self._request += 1
        self._detail_id = image_id
        self._detail = None
        self.query_one("#hetzner_images_detail_panel", VerticalScroll).scroll_home(animate=False)
        service = self._project_service()
        if service is None:
            self._detail_status = _PROJECT_UNAVAILABLE
            self._render_detail()
            return
        self._detail_status = tr("Loading image…")
        self._render_detail()
        self.run_worker(
            self._load_detail(service, self._request, image_id),
            name="hetzner_images_inspect", group="hetzner_images_read", exclusive=True,
        )

    def _project_service(self) -> HetznerService | None:
        if self._account and registry_for(self.app, HETZNER) is None:
            # The selected project can disappear after the screen opened.
            return None
        try:
            return account_service(self.app, HETZNER, self._account)
        except UnknownAccountError:
            return None

    def action_manage(self) -> None:
        if self._managing or not self._selection_is_current():
            return
        image_id = self._selected_image_id()
        service = self._project_service()
        if image_id is None or service is None:
            return
        pending = self._pending_write(image_id)
        self._managing = True
        self._sync_manage_button()
        self.run_worker(self._manage_image(service, self._account, image_id, pending))

    def _project_receipts(self) -> dict[tuple[str, str, int], ImageWrite]:
        service = self._project_service()
        return {
            key: write for key, write in image_writes(self.app).items()
            if key[0] == self._account and write.service is service
        }

    def _pending_write(self, image_id: int | None) -> tuple[tuple[str, str, int], ImageWrite] | None:
        return next((
            (key, write) for key, write in self._project_receipts().items()
            if key[1] in {"image", "clone"} and key[2] == image_id
        ), None)

    def _sync_manage_button(self) -> None:
        button = self.query_one("#btn_hetzner_images_manage", ActionButton)
        pending = self._pending_write(self._selected_image_id()) is not None
        words = tr("Check status") if pending else tr("Actions")
        label_changed = button.words != words
        if label_changed:
            button.set_text(words, short=trc("verb", "Check") if pending else words)
        button.disabled = self._managing or not self._images
        receipts = self.query_one("#btn_hetzner_images_pending", ActionButton)
        receipts.disabled = self._managing
        if label_changed:
            self.query_one("#hetzner_images_actions", ActionRow).request_fit()

    def action_pending(self) -> None:
        if self._managing or not self._selection_is_current():
            return
        service = self._project_service()
        if service is None:
            self._set_status(_PROJECT_UNAVAILABLE, error=True)
            return
        self._managing = True
        self._sync_manage_button()
        self.run_worker(self._choose_receipt(self._account, service))

    async def _choose_receipt(self, account: str, service: HetznerService) -> None:
        request = self._request

        def is_current() -> bool:
            return self._request == request and self._same_project(account, service)

        button = self.query_one("#btn_hetzner_images_pending", ActionButton)
        try:
            button.set_text(tr("Loading…"), short=tr("Loading…"))
            choices = await self._receipt_choices(service, is_current)
            if not is_current():
                return
            if not choices:
                self._set_status(tr("No pending operations in this project."))
                return
            selected = await self.app.push_screen_wait(
                HetznerImageReceiptsModal(account, [write for _, write in choices]),
            )
            if selected is not None and is_current():
                if isinstance(selected, tuple):
                    key, previous = choices[selected[0]]
                    releasing = selected[1] == "release"
                    target = previous.release_target if releasing else previous.acknowledgement_target
                    if target is None:
                        return
                    self._set_status(
                        tr("Preparing release review…") if releasing else tr("Preparing acknowledgement…")
                    )
                    handler = release_cloud_receipt if releasing else acknowledge_cloud_receipt
                    result = await handler(self, service, *target, is_current)
                    if result is None:
                        if is_current():
                            self._show_write_status(previous)
                        return
                    write = ImageWrite(previous.operation, previous.arguments, result, service)
                else:
                    key, previous = choices[selected]
                    self._set_status(tr("Checking image status…"))
                    write = await check_image_write(previous)
                self._record_write(key, write, is_current())
        except Exception as exc:  # noqa: BLE001 — screen API boundary
            if is_current():
                self._set_status(scrub_image_error(self.app, exc), error=True)
        finally:
            self._managing = False
            if self.is_attached and not self.is_being_dismantled():
                button.set_text(tr("Pending operations"), short=trc("short button label", "Pending"))
                self._sync_manage_button()
                self.query_one("#hetzner_images_actions", ActionRow).request_fit()

    async def _receipt_choices(
        self, service: HetznerService, is_current: Callable[[], bool],
    ) -> list[tuple[tuple[str, str, int] | None, ImageWrite]]:
        session = self._project_receipts()
        try:
            saved = await service.list_pending_image_actions()
        except HetznerError:
            if not session:
                raise
            if is_current():
                self._set_status(
                    tr("Could not load saved operations. Operations from this session are available."),
                    error=True,
                )
            saved = []
        markers = {write.result.get("marker") for write in session.values()}
        restored = [
            (None, ImageWrite.from_recovery(service, receipt))
            for receipt in saved if receipt["marker"] not in markers
        ]
        return [*session.items(), *restored]

    def _same_project(self, account: str, service: HetznerService) -> bool:
        return (
            self.is_attached and self._account == account and self._selection_is_current()
            and self._project_service() is service
        )

    async def _manage_image(
        self, service: HetznerService, account: str, image_id: int,
        pending: tuple[tuple[str, str, int], ImageWrite] | None,
    ) -> None:
        request = self._request

        def same_project() -> bool:
            return self._same_project(account, service)

        def is_current() -> bool:
            return same_project() and self._request == request and (
                pending is not None or self._selected_image_id() == image_id
            )

        key = pending[0] if pending is not None else (account, "image", image_id)
        try:
            if pending is not None:
                previous = pending[1]
                if previous.service is not service:
                    raise ValueError(tr("The project service changed. Reconcile using the original project."))
                self._set_status(tr("Checking image status…"))
                write = await check_image_write(previous)
            else:
                self._set_status(tr("Loading image actions…"))
                write = await self._review_image_action(service, account, image_id, is_current)
            if write is not None:
                if write.operation == "rebuild":
                    key = (account, "rebuild", write.arguments["server_id"])
                self._record_write(key, write, same_project())
            elif same_project() and self._request == request:
                self._set_status(trn("{count} image.", "{count} images.", count=len(self._images)))
        except Exception as exc:  # noqa: BLE001 — screen API boundary
            if is_current():
                self._set_status(scrub_image_error(self.app, exc), error=True)
        finally:
            self._managing = False
            if self.is_attached and not self.is_being_dismantled():
                self._sync_manage_button()

    async def _review_image_action(
        self, service: HetznerService, account: str, image_id: int, is_current: Callable[[], bool],
    ) -> ImageWrite | None:
        image = await service.get_server_image(image_id)
        if not is_current():
            return None
        operation = await self.app.push_screen_wait(HetznerImageActionsModal(account, image))
        if operation is None or not is_current() or not available_image_action(image, operation):
            return None
        if operation == "clone":
            from servonaut.screens.hetzner_create import HetznerCreateScreen

            self.app.push_screen(
                HetznerCreateScreen(account, source_image=image), callback=self._launch_closed,
            )
            return None
        arguments = {"image_id": image_id}
        if operation == "rebuild":
            self._set_status(tr("Loading rebuild target servers…"))
            servers = await service.fetch_instances()
            if not is_current():
                return None
            server_id = await self.app.push_screen_wait(HetznerRebuildTargetModal(account, image, servers))
            if server_id is None or not is_current():
                return None
            arguments["server_id"] = server_id
            self._set_status(tr("Checking rebuild compatibility…"))
        elif operation == "update":
            changes = await self.app.push_screen_wait(HetznerImageMetadataModal(image))
            if changes is None or not is_current():
                return None
            arguments = {**arguments, **changes}
        elif operation == "protect":
            arguments["delete"] = not image.get("delete_protected", False)
        return await confirm_image_write(self, service, account, operation, arguments, is_current)

    def _launch_closed(self, created: bool | None) -> None:
        if created:
            self._fleet_changed = True
        if self.is_attached:
            self._sync_manage_button()

    def _record_write(self, key: tuple[str, str, int] | None, write: ImageWrite, is_current: bool) -> None:
        if key is not None:
            writes = image_writes(self.app)
            if write.unresolved:
                writes[key] = write
            else:
                writes.pop(key, None)
        if (
            write.operation == "clone" and write.result.get("status") == "success"
            or write.operation == "rebuild" and write.result.get("status") in {"success", "pending", "unknown"}
        ):
            self._fleet_changed = True
        if not is_current:
            return
        if write.result.get("status") != "success":
            self._show_write_status(write)
        elif write.operation in {"create", "clone", "rebuild"}:
            self.action_refresh(result=write)
        else:
            self.notify(redact_write_result(self.app, write), markup=False)
            self.action_refresh()

    def _show_write_status(self, write: ImageWrite) -> None:
        self._set_status(redact_write_result(self.app, write), error=write.result.get("status") == "failed")
        self._status_write = write

    def _selection_is_current(self) -> bool:
        value = self.query_one("#hetzner_images_project_select", Select).value
        return value == self._account or (value is Select.NULL and not self._account)

    def _is_current(self, request: int) -> bool:
        return self.is_attached and request == self._request and self._selection_is_current()

    async def _load_images(self, service: HetznerService, request: int) -> None:
        try:
            images = await service.list_server_images()
        except Exception as exc:  # noqa: BLE001 — optional SDK and transport failures
            logger.debug("Hetzner image list failed (%s)", type(exc).__name__)
            if self._is_current(request):
                message = tr("Could not load images. Press {key} to retry.", key="F5")
                if self._status_write is None:
                    self._set_status(message, error=True)
                else:
                    self.notify(message, severity="error", markup=False)
            return
        if not self._is_current(request):
            return
        self._images = images
        self._render_table()
        if self._status_write is not None:
            return
        if images:
            self._set_status(trn("{count} image.", "{count} images.", count=len(images)))
        else:
            self._set_status(tr("No snapshots or backups in this project."))

    async def _load_detail(self, service: HetznerService, request: int, image_id: int) -> None:
        try:
            image = await service.get_server_image(image_id)
            status = ""
        except HetznerImageNotFoundError:
            image, status = None, tr("Image not found in this project.")
        except Exception as exc:  # noqa: BLE001 — optional SDK and transport failures
            logger.debug("Hetzner image inspection failed (%s)", type(exc).__name__)
            image, status = None, tr("Could not load image details. Inspect the image to retry.")
        if self._is_current(request) and self._detail_id == image_id:
            self._detail = image
            self._detail_status = status
            self._render_detail()

    def _selected_image_id(self) -> int | None:
        index = self.query_one("#hetzner_images_table", DataTable).cursor_row
        return self._images[index]["id"] if 0 <= index < len(self._images) else None

    def _reset_detail(self) -> None:
        self._detail_id = None
        self._detail = None
        self._detail_status = _DETAIL_PROMPT
        self._render_detail()

    def refresh_after_demo_toggle(self) -> None:
        """Keep the selected project and image while redrawing their display values."""
        show_account_labels(self.query_one(AccountPicker))
        self._render_table()
        self._render_detail()
        if self._status_write is not None:
            self._show_write_status(self._status_write)

    def _render_table(self) -> None:
        table = self.query_one("#hetzner_images_table", DataTable)
        selected = self._selected_image_id()
        table.clear()
        for raw in self._images:
            image = self.redact_image(raw)
            table.add_row(
                cell(image["id"]),
                cell(_value(image["type"])),
                cell(single_line_text(_value(image["description"]))),
                key=str(raw["id"]),
            )
        if selected is not None:
            table.move_cursor(row=table.get_row_index(str(selected)), scroll=False)
        self.query_one("#btn_hetzner_images_inspect", Button).disabled = not self._images
        self._sync_manage_button()

    def _render_detail(self) -> None:
        detail = self.query_one("#hetzner_images_detail", Static)
        if self._detail is None:
            detail.update(self._detail_status)
            return
        image = self.redact_image(self._detail)
        size = image["image_size"]
        protection = image["delete_protected"]
        if protection is not None:
            protection = tr("Yes") if protection else tr("No")
        fields = [
            (tr("ID"), image["id"]), (tr("Type"), image["type"]),
            (tr("Description"), image["description"]), (tr("Architecture"), image["architecture"]),
            (tr("Status"), image["status"]), (tr("Size"), None if size is None else tr("{size} GB", size=size)),
            (tr("Source server ID"), image["source_server_id"]),
            (tr("Source server name"), image["source_server_name"]),
            (tr("Deletion protected"), protection),
        ]
        if (labels := image.get("labels")) is not None:
            shown_labels = trc("between items of a list", ", ").join(
                f"{redact_resource(self.app, key)}={redact_resource(self.app, value) if value else ''}"
                for key, value in sorted(labels.items())
            )
            fields.append((tr("Labels"), shown_labels or trc("empty list", "None")))
        detail.update(literal("\n".join(f"{label}: {_value(value)}" for label, value in fields)))

    def redact_image(self, image: dict) -> dict:
        redaction = self.app.redaction_service
        if not self.app.demo_mode or redaction is None:
            return image
        shown = dict(image)
        for key in ("id", "source_server_id"):
            if image[key] is not None:
                shown[key] = redaction.redact_identifier(str(image[key]))
        for key in ("description", "source_server_name"):
            if image[key]:
                shown[key] = redaction.redact_name(image[key])
        return shown

    def _set_status(self, message: str, *, error: bool = False) -> None:
        self._status_write = None
        status = self.query_one("#hetzner_images_status", Static)
        status.update(literal(message, "$text-error" if error else "dim"))
