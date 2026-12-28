"""Account-scoped inventory and reset workspace for Robot dedicated servers."""

from __future__ import annotations

from collections.abc import Callable
from ipaddress import ip_network

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Footer, Label, LoadingIndicator, Select, Static

from servonaut.config.accounts import HETZNER_ROBOT
from servonaut.i18n import tr, trc, trn
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.power_confirm import PowerActionConfirmModal
from servonaut.services.accounts.fleet import tag_rows
from servonaut.services.accounts.registry import UnknownAccountError, row_provider
from servonaut.services.hetzner_robot_api import RobotError, RobotRateLimited
from servonaut.services.hetzner_robot_service import HetznerRobotService, reset_confirmation
from servonaut.services.redaction_service import RedactionService
from servonaut.utils.markup import literal, single_line_text
from servonaut.widgets.redrawn_table import RedrawnTable
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen


def _redact_address(redaction: RedactionService, value: str) -> str:
    """Redact a validated Robot address or CIDR, including short IPv6 forms."""
    address, sep, prefix = value.partition("/")
    shown = redaction.redact_ipv6_address(address) if ":" in address else redaction.redact_ip(address)
    return str(ip_network(f"{shown}/{prefix}", strict=False)) if sep else shown


class RobotResetConfirmModal(CloseWhenShownMixin, PowerActionConfirmModal):
    def refresh_after_demo_toggle(self) -> None:
        if self.app.demo_mode:
            self.dismiss_when_shown(False)


class RobotTypedConfirmModal(ConfirmActionScreen):
    """Close a live-only confirmation if its target becomes sensitive."""

    def refresh_after_demo_toggle(self) -> None:
        if self.app.demo_mode:
            self.dismiss_when_shown(False)


class HetznerRobotScreen(WorkspaceScreen):
    """Inspect dedicated servers, open their SSH actions, and review resets."""

    BINDINGS = [Binding("escape", "back", tr("Back")), Binding("f5", "refresh", tr("Refresh"))]
    AUTO_FOCUS = "#robot_account"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 110

    DEFAULT_CSS = """
    HetznerRobotScreen .robot-content { height: 1fr; padding: 0 1; }
    HetznerRobotScreen #robot_account { max-width: 56; }
    HetznerRobotScreen #robot_table { height: auto; max-height: 10; min-height: 3; }
    HetznerRobotScreen #robot_status { height: auto; color: $text-muted; }
    HetznerRobotScreen #robot_details { height: auto; margin: 1 0; }
    HetznerRobotScreen #robot_loading { height: 1; display: none; }
    HetznerRobotScreen .robot-actions { height: auto; }
    HetznerRobotScreen .robot-actions Button { width: auto; min-width: 0; margin: 0 1 0 0; }
    """

    def __init__(self) -> None:
        super().__init__()
        self._account = ""
        self._service: HetznerRobotService | None = None
        self._rows: dict[int, dict] = {}
        self._detail: dict | None = None
        self._capabilities: dict | None = None
        self._receipt: dict | None = None
        self._generation = 0
        self._status_message: tuple[str, str | None] = ("", None)
        self._busy = ""
        self._pending_numbers: set[int] = set()

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls("Hetzner Robot")  # not-ui: product name
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(classes="workspace-content"):
                with VerticalScroll(classes="robot-content"):
                    yield Static(tr("Robot dedicated servers"), classes="screen-title")
                    yield Label(tr("Robot account"), id="robot_account_label")
                    options = self._account_options()
                    yield Select(
                        options, allow_blank=not options, prompt=tr("Select a Robot account"), id="robot_account",
                    )
                    yield RedrawnTable(id="robot_table", cursor_type="row", zebra_stripes=True)
                    with Horizontal(classes="robot-actions"):
                        yield Button(tr("Refresh"), id="robot_refresh")
                        yield Button(tr("Details"), id="robot_show", disabled=True)
                        yield Button(tr("Open server"), id="robot_open", disabled=True)
                    yield Static(tr("Select a server to view its details."), id="robot_details", markup=False)
                    with Horizontal(classes="robot-actions"):
                        yield Button(tr("Software reset"), id="robot_software", variant="warning", disabled=True)
                        yield Button(tr("Hardware reset"), id="robot_hardware", variant="error", disabled=True)
                    with Horizontal(classes="robot-actions"):
                        yield Button(tr("Reset receipt"), id="robot_receipt", disabled=True)
                        yield Button(tr("Acknowledge reset"), id="robot_acknowledge", disabled=True)
                yield LoadingIndicator(id="robot_loading")
                yield Static("", id="robot_status", markup=False)
        yield Footer()

    async def on_mount(self) -> None:
        await super().on_mount()
        options = self._account_options()
        if options and not self.is_being_dismantled():
            self.query_one("#robot_account", Select).value = options[0][1]

    def _account_options(self) -> list[tuple[Text, str]]:
        accounts = self.app.accounts.configured_accounts(HETZNER_ROBOT)
        return [(Text(shown_label(self.app, account.label)), account.label) for account in accounts]

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id != "robot_account" or not isinstance(event.value, str):
            return
        if event.value == self._account or self._busy == "reset":
            return
        self._account = event.value
        self.action_refresh()

    def navigation_hold_reason(self) -> str | None:
        return tr("Finish the active Robot review or wait for its receipt.") if self._busy == "reset" else None

    def action_back(self) -> None:
        if not self.navigation_hold_reason():
            self.app.pop_screen()

    def action_refresh(self) -> None:
        if self._busy == "reset" or not self._account:
            return
        self._generation += 1
        self._rows.clear()
        self._pending_numbers.clear()
        self._clear_detail()
        self._draw_rows()
        try:
            self._service = self.app.accounts.service(HETZNER_ROBOT, self._account)
        except UnknownAccountError:
            self._service = None
            self._set_busy("")
            self._status(tr("Robot account unavailable. Check its web-service login in Settings → Hetzner."))
            return
        self._set_busy("inventory")
        self._status(tr("Loading Robot inventory…"))
        self.run_worker(
            self._load_inventory(self._service, self._generation),
            group="robot-read", exclusive=True, exit_on_error=False,
        )

    async def _load_inventory(self, service: HetznerRobotService, generation: int) -> None:
        try:
            rows = await service.list_servers_for_fleet()
        except RobotError as exc:
            if self._current(generation):
                self._status_error(tr("Robot inventory unavailable."), exc)
        else:
            if self._current(generation):
                self._rows = {row["server_number"]: row for row in rows}
                self._draw_rows()
                count = trn("{count} dedicated server", "{count} dedicated servers", count=len(rows))
                self._status(count if rows else tr("No dedicated servers in this Robot account."))
                try:
                    pending = await service.list_pending_resets()
                except RobotError as exc:
                    if self._current(generation):
                        self._status_error(tr("Reset recovery unavailable."), exc, prefix=True)
                else:
                    if self._current(generation) and pending:
                        self._pending_numbers = {receipt["server_number"] for receipt in pending}
                        unresolved = trn(
                            "{count} unresolved reset", "{count} unresolved resets", count=len(pending)
                        )
                        self._status(f"{count} · {unresolved}")
        finally:
            if self._current(generation):
                self._set_busy("")

    def _current(self, generation: int) -> bool:
        return self.is_attached and self._generation == generation

    def _status(self, summary: str, *, detail: str | None = None) -> None:
        self._status_message = (summary, detail)
        self._draw_status()

    def _status_error(self, summary: str, error: Exception, *, prefix: bool = False) -> None:
        detail = f"{summary} {error}" if prefix else str(error)
        if isinstance(error, RobotRateLimited):
            summary = tr("Robot rate limit reached.")
        self._status(summary, detail=detail)

    def _draw_status(self) -> None:
        summary, detail = self._status_message
        # Free-form errors and saved receipt details can include opaque identifiers.
        if self.app.demo_mode or detail is None:
            text = summary
        else:
            text = single_line_text(detail)
        self.query_one("#robot_status", Static).update(text)

    def _set_busy(self, busy: str) -> None:
        self._busy = busy
        self.query_one("#robot_loading", LoadingIndicator).display = bool(busy)
        self.query_one("#robot_account", Select).disabled = busy == "reset"
        self.query_one("#robot_table", DataTable).disabled = busy == "reset"
        self.query_one("#robot_refresh", Button).disabled = bool(busy)
        self._sync_actions()

    def _selected(self) -> dict | None:
        table = self.query_one("#robot_table", DataTable)
        numbers = tuple(self._rows)
        return self._rows[numbers[table.cursor_row]] if 0 <= table.cursor_row < len(numbers) else None

    def _draw_rows(self) -> None:
        table = self.query_one("#robot_table", DataTable)
        selected = table.cursor_row
        table.clear(columns=True)
        table.add_columns(
            tr("Server"), tr("Number"),
            "IPv4",  # not-ui: protocol name
            tr("Product"), tr("Datacenter"), tr("Provisioning"), tr("Runtime"),
        )
        keys = (
            "name", "server_number", "primary_ipv4", "product", "datacenter", "provisioning_status", "runtime_state",
        )
        for row in self._rows.values():
            view = self.redact_row(row)
            table.add_row(*(Text(str(view[field] or "—")) for field in keys))
        if 0 <= selected < table.row_count:
            table.move_cursor(row=selected)

    def redact_row(self, row: dict) -> dict:
        clean = {key: single_line_text(value) if isinstance(value, str) else value for key, value in row.items()}
        redaction = self.app.redaction_service if self.app.demo_mode else None
        if redaction is not None:
            ipv6 = clean["ipv6_network"]
            clean.update(
                name=redaction.redact_name(clean["name"]),
                server_number=redaction.redact_instance_id(str(clean["server_number"])),
                primary_ipv4=redaction.redact_ip(clean["primary_ipv4"]) if clean["primary_ipv4"] else None,
                ipv6_network=_redact_address(redaction, ipv6) if ipv6 else None,
                ips=[_redact_address(redaction, address) for address in clean["ips"]],
                subnets=[_redact_address(redaction, network) for network in clean["subnets"]],
                datacenter=redaction.redact_name(clean["datacenter"]),
                product=redaction.redact_name(clean["product"]),
                provisioning_status=(
                    clean["provisioning_status"] if clean["provisioning_status"] in {"ready", "in process"} else "unknown"
                ),
            )
        return clean

    def _clear_detail(self) -> None:
        self._detail = self._capabilities = self._receipt = None
        self._draw_detail()

    def _draw_detail(self) -> None:
        target = self.query_one("#robot_details", Static)
        if self._detail is None:
            target.update(tr("Select a server and open Details to inspect the network and reset methods."))
            return
        row = self.redact_row(self._detail)
        capability = self._capabilities
        separator = trc("between items of a list", ", ")
        if not capability:
            methods = tr("Reset methods Unavailable")
        elif offered := separator.join(capability["methods"]):
            methods = tr("Reset methods {methods}", methods=offered)
        else:
            methods = tr("Reset methods None offered")
        state = capability["runtime_state"] if capability else row["runtime_state"]
        lines = [
            f"{row['name']} · {shown_label(self.app, self._account)} / {row['server_number']}",
            f"{row['product']} · {row['datacenter']}",
            tr(
                "Provisioning {provisioning} · Runtime {runtime}",
                provisioning=row["provisioning_status"],
                runtime=state,
            ),
            tr(
                "IPv4 {ipv4} · IPv6 network {ipv6}",
                ipv4=row["primary_ipv4"] or "—",
                ipv6=row["ipv6_network"] or "—",
            ),
            tr(
                "Addresses {addresses} · Subnets {subnets}",
                addresses=separator.join(row["ips"]) or "—",
                subnets=separator.join(row["subnets"]) or "—",
            ),
            methods,
        ]
        if (receipt := self._receipt) is not None:
            if self.app.demo_mode:
                lines.append(self._receipt_summary(receipt))
                lines.append(tr("Recovery marker (hidden in demo mode)"))
            else:
                detail = single_line_text(receipt["detail"])
                lines.append(self._receipt_line(receipt["status"], detail))
                lines.append(tr("Recovery marker {marker}", marker=receipt["marker"]))
                if receipt.get("disposition"):
                    lines.append(tr("Acknowledged locally. The provider outcome remains unknown."))
        elif self._detail["server_number"] in self._pending_numbers:
            lines.append(tr("A reset outcome is unresolved. Open the receipt to recover its marker."))
        target.update("\n".join(lines))

    @staticmethod
    def _receipt_line(status: str, detail: str) -> str:
        """The receipt's outcome beside the detail saved with it."""
        if status == "accepted":
            return tr("Reset accepted · {detail}", detail=detail)
        if status == "unknown":
            return tr("Reset unknown · {detail}", detail=detail)
        if status == "failed":
            return tr("Reset failed · {detail}", detail=detail)
        return tr("Reset {status} · {detail}", status=status, detail=detail)

    def _sync_actions(self) -> None:
        row = self._selected()
        selected = bool(row) and not self._busy
        can_open = selected and not self.app.demo_mode
        methods = []
        if self._detail and row and self._detail["server_number"] == row["server_number"]:
            methods = self._capabilities["methods"] if self._capabilities else []
        if row and row["server_number"] in self._pending_numbers:
            methods = []
        self.query_one("#robot_show", Button).disabled = not selected
        address_available = bool(row and (row["primary_ipv4"] or row["ips"]))
        self.query_one("#robot_open", Button).disabled = not can_open or not address_available
        self.query_one("#robot_receipt", Button).disabled = not selected
        receipt = self._receipt
        self.query_one("#robot_acknowledge", Button).disabled = not (
            can_open and receipt is not None and receipt.get("server_number") == row["server_number"]
            and receipt["status"] == "unknown" and not receipt.get("disposition")
        )
        for method in ("software", "hardware"):
            self.query_one(f"#robot_{method}", Button).disabled = not can_open or method not in methods

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        row = self._selected()
        if self._detail is not None and (row is None or self._detail["server_number"] != row["server_number"]):
            self._clear_detail()
        self._sync_actions()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self._show_details()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        actions = {
            "robot_refresh": self.action_refresh, "robot_show": self._show_details,
            "robot_open": self._open_server, "robot_receipt": self._show_receipt,
            "robot_acknowledge": self._start_acknowledgement,
            "robot_software": lambda: self._start_reset("software"),
            "robot_hardware": lambda: self._start_reset("hardware"),
        }
        if action := actions.get(event.button.id):
            event.stop()
            action()

    def _show_details(self, *, receipt: bool = False) -> None:
        row, service = self._selected(), self._service
        if self._busy or row is None or service is None:
            return
        self._clear_detail()
        self._set_busy("detail")
        self._status(tr("Loading Robot reset receipt…") if receipt else tr("Loading Robot server details…"))
        self.run_worker(
            self._load_detail(service, row, self._generation, receipt=receipt),
            group="robot-read", exclusive=True, exit_on_error=False,
        )

    def _show_receipt(self) -> None:
        self._show_details(receipt=True)

    async def _load_detail(
        self, service: HetznerRobotService, row: dict, generation: int, *, receipt: bool,
    ) -> None:
        number = row["server_number"]
        try:
            detail = row if receipt else await service.get_server(number)
            if not self._can_show(generation, number):
                return
            self._detail = detail
            self._draw_detail()
            if receipt:
                result = await service.get_reset_status(number)
            else:
                result = await service.get_reset_capabilities(number)
            if not self._can_show(generation, number):
                return
            self._detail = detail
            if receipt:
                self._receipt = result
            else:
                self._capabilities = result
            self._status("")
            self._draw_detail()
        except RobotError as exc:
            if self._can_show(generation, number):
                summary = tr("Reset receipt unavailable.") if receipt else tr("Robot server details unavailable.")
                self._status_error(summary, exc)
        finally:
            if self._current(generation):
                if not self._can_show(generation, number):
                    self._status("")
                self._set_busy("")

    def _can_show(self, generation: int, number: int) -> bool:
        return self._current(generation) and (self._selected() or {}).get("server_number") == number

    def _open_server(self) -> None:
        if self._busy or self.app.demo_mode or self._service is None:
            return
        if (row := self._selected()) and (row["primary_ipv4"] or row["ips"]):
            from servonaut.screens.server_actions import ServerActionsScreen

            registry = self.app.accounts
            try:
                ref = registry.account(HETZNER_ROBOT, self._service.account)
                current = registry.service(HETZNER_ROBOT, ref.label)
            except UnknownAccountError:
                current = None
            if current is not self._service:
                self._status(tr("Robot account changed. Refresh before opening the server."))
                return
            try:
                fresh = self._service.fleet_row(row)
            except RobotError as exc:
                self._status_error(tr("Robot server unavailable. Refresh before opening it."), exc)
                return
            target = tag_rows([fresh], ref, qualified=registry.is_multi(HETZNER_ROBOT))[0]
            # Server Actions holds a fleet row so demo mode can redact the exact
            # same record in place, including servers newly found in Robot.
            robot_rows = [
                existing for existing in self.app.instances
                if row_provider(existing) == HETZNER_ROBOT and existing.get("id") != target["id"]
            ]
            fleet = self.app.replace_instances(HETZNER_ROBOT, [*robot_rows, target])
            live = next(existing for existing in fleet if existing.get("id") == target["id"])
            self.app.push_screen(ServerActionsScreen(live))

    def _start_reset(self, method: str) -> None:
        row, service = self._selected(), self._service
        if (
            self._busy or self.app.demo_mode or service is None or row is None
            or self._capabilities is None or method not in self._capabilities["methods"]
            or self.query_one(f"#robot_{method}", Button).disabled
        ):
            return
        self._set_busy("reset")
        self._status(
            tr("Preparing software reset review…") if method == "software"
            else tr("Preparing hardware reset review…")
        )
        self.run_worker(
            self._reset(service, row["server_number"], method),
            group="robot-reset", exit_on_error=False,
        )

    @staticmethod
    def _reset_confirmation(review: dict) -> ConfirmActionScreen | RobotResetConfirmModal:
        target = review["server"]
        name = single_line_text(target["name"])
        number, account, method = review["server_number"], review["account"], review["method"]
        ip = target["primary_ipv4"] or next(iter(target["ips"]), tr("no public address"))
        description = f"{name} · {account}/{number} · {ip}"
        if method == "hardware":
            consequences = [tr("Interrupt power to this dedicated server"), tr("Risk losing unsaved data")]
            if review.get("prior_reset_may_have_happened"):
                consequences.append(tr("A previous reset with an unknown outcome may already have happened."))
            return RobotTypedConfirmModal(
                tr("Hardware reset"), literal(description),
                consequences,
                reset_confirmation(account, number, method), tr("Reset once"),
                description_on_demo_toggle=lambda: literal(tr("Hardware reset cancelled.")),
            )
        if review.get("prior_reset_may_have_happened"):
            consequence = tr(
                "A software reset restarts the server and interrupts its services. "
                "A previous reset with an unknown outcome may already have happened."
            )
        else:
            consequence = tr("A software reset restarts the server and interrupts its services.")
        return RobotResetConfirmModal(
            action="Software reset",  # not-ui: action id for the confirm dialog
            provider="Hetzner Robot",  # not-ui: product name
            server_name=description,
            consequence=consequence,
        )

    def _current_robot_access(self, service: HetznerRobotService) -> Callable[[], None]:
        manager = self.app.config_manager
        access = manager.read_current_robot_access()
        if access is None:
            raise RobotError(tr("Robot settings changed. Refresh and review the target again."))

        def require_current() -> None:
            saved = manager.read_current_robot_access()
            if saved is None or saved.revision != access.revision:
                raise RobotError("Robot settings changed. Refresh and review the target again.")  # not-ui: saved in the reset receipt
            try:
                current = self.app.accounts.service(HETZNER_ROBOT, service.account)
            except UnknownAccountError:
                current = None
            if current is not service:
                raise RobotError("Robot account changed. Refresh and review the target again.")  # not-ui: saved in the reset receipt

        return require_current

    async def _reset(self, service: HetznerRobotService, number: int, method: str) -> None:
        try:
            require_current = self._current_robot_access(service)
            review = await service.prepare_reset(number, method)
            if not self.is_attached or self.app.screen is not self or self.app.demo_mode:
                return
            confirmed = await self.app.push_screen_wait(self._reset_confirmation(review))
            if not confirmed or self.app.demo_mode or not self.is_attached:
                self._status(tr("Reset cancelled."))
                return
            require_current()
            self._status(
                tr("Submitting software reset…") if method == "software" else tr("Submitting hardware reset…")
            )
            receipt = await service.apply_reset(
                number, method, expected=review, require_current=require_current,
            )
            if self.is_attached:
                self._show_result(receipt)
        except (RobotError, UnknownAccountError) as exc:
            if self.is_attached:
                self._status_error(tr("Robot reset could not proceed."), exc)
        finally:
            if self.is_attached:
                self._set_busy("")

    def _start_acknowledgement(self) -> None:
        service, receipt = self._service, self._receipt
        button = self.query_one("#robot_acknowledge", Button)
        if self._busy or self.app.demo_mode or button.disabled or service is None or receipt is None:
            return
        self._set_busy("reset")
        self._status(tr("Checking the original Robot receipt…"))
        self.run_worker(
            self._acknowledge(service, receipt), group="robot-reset", exit_on_error=False,
        )

    async def _acknowledge(self, service: HetznerRobotService, receipt: dict) -> None:
        number, marker = receipt["server_number"], receipt["marker"]
        try:
            require_current = self._current_robot_access(service)
            review = await service.prepare_reset_acknowledgement(number, marker, require_current=require_current)
            if not self.is_attached or self.app.screen is not self or self.app.demo_mode:
                return
            target = review["confirmation_target"]
            name = single_line_text(review["server_name"])
            address = review["server_address"] or tr("no public address")
            warning = tr(
                "Unknown {operation}. Verify the outcome independently. "
                "The earlier reset may already have happened.",
                operation=review["operation"],
            )
            confirmed = await self.app.push_screen_wait(RobotTypedConfirmModal(
                tr("Acknowledge unknown reset"),
                literal(f"{name} · {service.account}/{number} · {address}\n{warning}"),
                [tr("Record the acknowledgement on this receipt"), tr("Keep the provider outcome unknown")],
                target, tr("Acknowledge locally"), severity="warning",
                description_on_demo_toggle=lambda: literal(tr("Acknowledgement cancelled.")),
            ))
            if not confirmed or self.app.demo_mode or not self.is_attached:
                self._status(tr("Acknowledgement cancelled."))
                return
            result = await service.acknowledge_reset(
                number, marker, expected=review, confirmation=target, surface="tui",
                require_current=require_current,
            )
            if self.is_attached:
                self._show_result(result)
        except RobotError as exc:
            if self.is_attached:
                self._status_error(tr("Robot acknowledgement could not proceed."), exc)
        finally:
            if self.is_attached:
                self._set_busy("")

    @staticmethod
    def _receipt_summary(receipt: dict) -> str:
        if receipt["status"] == "accepted":
            return tr("Reset accepted. Robot acknowledged the request.")
        if receipt["status"] == "unknown":
            if receipt.get("disposition"):
                return tr("Acknowledged locally. The provider outcome remains unknown.")
            return tr("Reset unknown. Verify the outcome independently before acting.")
        if receipt["status"] == "failed":
            if receipt.get("reason") == "rate_limited":
                return tr("Reset failed. Robot rate limit reached.")
            return tr("Reset failed.")
        return tr("Reset receipt unavailable.")

    def _show_result(self, receipt: dict) -> None:
        self._receipt = receipt
        if receipt["status"] == "unknown":
            if receipt.get("disposition"):
                self._pending_numbers.discard(receipt["server_number"])
            else:
                self._pending_numbers.add(receipt["server_number"])
        self._status(
            self._receipt_summary(receipt), detail=None if receipt.get("disposition") else receipt["detail"],
        )
        self._draw_detail()
        if receipt.get("disposition"):
            status = self.query_one("#robot_status", Static)
            status.call_after_refresh(status.scroll_visible, animate=False, immediate=True)

    def refresh_after_demo_toggle(self) -> None:
        picker = self.query_one("#robot_account", Select)
        with picker.prevent(Select.Changed):
            picker.set_options(self._account_options())
            if self._account:
                picker.value = self._account
        self._draw_rows()
        self._draw_detail()
        self._draw_status()
        self._sync_actions()
