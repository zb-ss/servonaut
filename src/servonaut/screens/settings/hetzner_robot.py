"""Local Robot web-service login and test connection under Hetzner settings."""

from __future__ import annotations

from dataclasses import replace

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Button, Footer, Input, LoadingIndicator, Static

from servonaut.config.accounts import HETZNER_ROBOT, PROVIDERS
from servonaut.config.schema import HetznerRobotAccount
from servonaut.config.secrets import is_secret_ref
from servonaut.i18n import tr, trn
from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens.settings.accounts import AccountRow, AccountsSection, label_error
from servonaut.screens.settings.forms import setting_row
from servonaut.services.hetzner_robot_api import RobotError
from servonaut.services.hetzner_robot_service import HetznerRobotService
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen


class RobotAccountsSection(AccountsSection):
    """List accounts without displaying login values or references."""

    PROVIDER = HETZNER_ROBOT
    NOUN = "Robot account"  # not-ui: key of the account sentences
    HEADING = tr("Robot dedicated servers")
    HELP = tr("Use a separate Robot web-service login for each account. Edit the primary account or add another.")

    def add_account(self) -> None:
        if not self.refused_in_demo_mode(
            tr(
                "Adding a Robot account is disabled in demo mode — the form would show the real "
                "account names. Press ctrl+shift+d to turn demo mode off."
            )
        ):
            self._edit(None)

    def edit_account(self, row: AccountRow) -> None:
        self._edit(row)

    def _edit(self, row: AccountRow | None) -> None:
        focused = self.screen.focused

        def restore_focus() -> None:
            if focused is not None and focused.is_attached and focused.focusable:
                focused.focus()

        def saved(result: HetznerRobotAccount | None) -> None:
            self.call_after_refresh(restore_focus)
            if result is None:
                return
            block = self.app.config_manager.get().hetzner_robot
            if row is not None and row.primary:
                block = replace(
                    block, label=result.label, username=result.username, password=result.password,
                    default_username=result.default_username, default_local_ssh_key=result.default_local_ssh_key,
                )
            else:
                accounts = list(block.accounts)
                if row is None:
                    accounts.append(result)
                elif row.index is not None and row.index < len(accounts) and accounts[row.index].label == row.label:
                    accounts[row.index] = result
                else:
                    self.notify(tr("The Robot account changed. Reopen the account and try again."), severity="warning")
                    return
                block = replace(block, accounts=accounts)
            try:
                self.app.config_manager.update(hetzner_robot=block)
            except (OSError, ValueError):
                self.notify(tr("Could not save the Robot account."), severity="error")
                return
            self.accounts_changed(tr("Robot account saved."))

        self.app.push_screen(RobotAccountScreen(row), saved)


class RobotAccountScreen(CloseWhenShownMixin, WorkspaceScreen):
    """Edit Robot login references without populating the inputs with saved secrets."""

    BINDINGS = [Binding("escape", "cancel", tr("Cancel"))]
    AUTO_FOCUS = "#robot_label, #robot_settings_cancel"
    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 56
    CONTENT_NARROW_WIDTH = 96

    DEFAULT_CSS = """
    RobotAccountScreen .robot-settings-content { height: 1fr; padding: 0 1; }
    RobotAccountScreen .robot-settings-note, RobotAccountScreen .robot-settings-status { height: auto; }
    RobotAccountScreen .setting_row { height: 3; align: left middle; }
    RobotAccountScreen .setting_row .label { width: 20; }
    RobotAccountScreen .setting_row Input { width: 1fr; }
    RobotAccountScreen .robot-settings-actions { height: auto; }
    RobotAccountScreen .robot-settings-actions Button { width: auto; min-width: 0; margin: 0 1 0 0; }
    RobotAccountScreen LoadingIndicator { height: 1; display: none; }
    """

    def __init__(self, row: AccountRow | None) -> None:
        super().__init__()
        self._row = row
        self._testing = False

    def compose(self) -> ComposeResult:
        try:
            current = self._current()
        except RobotError:
            current = None
        yield SafeHeader()
        yield WorkspaceControls(tr("Robot web-service login"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with VerticalScroll(classes="workspace-content robot-settings-content"):
                if current is None:
                    yield Static(
                        tr("The Robot account changed. Go back and reopen it."),
                        classes="robot-settings-note", markup=False,
                    )
                else:
                    yield from self._form(current)
                with Horizontal(classes="robot-settings-actions"):
                    yield Button(tr("Cancel"), id="robot_settings_cancel")
                    if current is not None:
                        yield Button(tr("Test connection"), id="robot_test_connection")
                        yield Button(tr("Save account"), id="robot_save_account", variant="primary")
        yield Footer()

    @staticmethod
    def _form(current: HetznerRobotAccount) -> ComposeResult:
        yield Static(
            tr("Use $VARIABLE or file:/path references. Leave a login field blank to keep its saved reference."),
            classes="robot-settings-note", markup=False,
        )
        yield setting_row(tr("Account label"), Input(current.label, id="robot_label"))
        yield setting_row(tr("Username reference"), Input(id="robot_username", password=True))
        yield setting_row(tr("Password reference"), Input(id="robot_password", password=True))
        yield setting_row(tr("SSH username"), Input(current.default_username, id="robot_ssh_username"))
        yield setting_row(tr("Local SSH key path"), Input(current.default_local_ssh_key, id="robot_ssh_key"))
        yield LoadingIndicator(id="robot_settings_loading")
        yield Static("", id="robot_settings_status", classes="robot-settings-status", markup=False)

    def _current(self) -> HetznerRobotAccount:
        block = self.app.config_manager.get().hetzner_robot
        if self._row is None:
            return HetznerRobotAccount()
        if self._row.primary:
            return block
        index = self._row.index
        if index is None or index >= len(block.accounts) or block.accounts[index].label != self._row.label:
            raise RobotError(tr("The Robot account changed. Reopen it to continue."))
        return block.accounts[index]

    def _values(self) -> HetznerRobotAccount:
        if self.app.demo_mode:
            raise RobotError(tr("Turn off demo mode to edit the Robot login."))
        current = self._current()
        label = self._value("robot_label")
        config = self.app.config_manager.get()
        index = len(config.hetzner_robot.accounts) if self._row is None else self._row.index
        if label.lower() in PROVIDERS:
            raise RobotError(tr("Choose a label other than a provider name."))
        if error := label_error(config, HETZNER_ROBOT, label, index=index):
            raise RobotError(error)
        username = self._value("robot_username")
        password = self._value("robot_password") or current.password
        if username and not is_secret_ref(username):
            raise RobotError(tr("Enter an environment variable or file reference for the username."))
        if not (username or current.username) or not is_secret_ref(password):
            raise RobotError(tr("Set the Robot username and a protected password reference."))
        return HetznerRobotAccount(
            label, username or current.username, password,
            self._value("robot_ssh_key"), self._value("robot_ssh_username"),
        )

    def _value(self, field_id: str) -> str:
        return self.query_one(f"#{field_id}", Input).value.strip()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button = event.button.id
        if button == "robot_settings_cancel":
            event.stop()
            self.action_cancel()
        elif button in {"robot_test_connection", "robot_save_account"} and not self._testing:
            event.stop()
            self._submit(button == "robot_test_connection")

    def _submit(self, testing: bool) -> None:
        try:
            values = self._values()
        except RobotError as exc:
            self._status(str(exc))
            return
        if not testing:
            self.dismiss(values)
            return
        self._set_testing(True)
        self._status(tr("Testing Robot connection…"))
        self.run_worker(self._test(values), group="robot-settings-test", exit_on_error=False)

    async def _test(self, values: HetznerRobotAccount) -> None:
        block = self.app.config_manager.get().hetzner_robot
        try:
            result = await HetznerRobotService(replace(
                block, enabled=True, label=values.label, username=values.username, password=values.password,
            )).test_connection()
            self._status(
                trn(
                    "Robot connection succeeded. {count} dedicated server.",
                    "Robot connection succeeded. {count} dedicated servers.",
                    count=result['server_count'],
                )
            )
        except RobotError as exc:
            self._status(str(exc))
        finally:
            if self.is_attached:
                self._set_testing(False)

    def _status(self, message: str) -> None:
        if self.is_attached:
            self.query_one("#robot_settings_status", Static).update(message)

    def _set_testing(self, testing: bool) -> None:
        self._testing = testing
        self.query_one(LoadingIndicator).display = testing
        for control in self.query(Input):
            control.disabled = testing
        for selector in ("#robot_test_connection", "#robot_save_account"):
            self.query_one(selector, Button).disabled = testing

    def action_cancel(self) -> None:
        self.dismiss(None)

    def refresh_after_demo_toggle(self) -> None:
        if self.app.demo_mode:
            for field in self.query(Input):
                field.value = ""
            self.dismiss_when_shown(None)
