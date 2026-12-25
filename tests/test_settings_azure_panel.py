"""The Azure settings panel: the switch, the accounts and the test.

Each test mounts the real panel over a real ConfigManager in a temp directory
and drives it as a user would. The sign-in library is reported as installed
(or not) by patching, and a connection test is answered by a stand-in, so
nothing here reaches Azure.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, List, Optional
from unittest.mock import MagicMock

import pytest
from textual.app import App
from textual.widgets import Button, DataTable, Input, Select, Static, Switch

from servonaut.config.azure_accounts import configured_azure_accounts
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, AzureAccount, AzureConfig
from servonaut.screens.settings import azure_accounts as azure_settings
from servonaut.screens.settings.accounts import label_error, shown_text
from servonaut.screens.settings.azure_accounts import Facts, reason_sentence, report_lines
from servonaut.screens.settings.panels.azure import AzurePanel
from servonaut.services.azure import accounts as azure_service_accounts
from servonaut.services.azure import auth
from servonaut.services.azure import check as azure_check
from servonaut.services.azure.auth import IdentityKind
from servonaut.services.azure.client import ArmClient
from servonaut.services.azure.check import (
    IDENTITY_SENTENCES,
    ConnectionReport,
    SubscriptionCheck,
)
from servonaut.services.azure.errors import AzureReason
from servonaut.services.redaction_service import RedactionService
from servonaut.styles import CSS_FILES
from tests._async_bounds import wait_until
from tests.azure_api_fakes import FakeArm, FakeTokens, answer

SIZES = [(160, 50), (100, 30)]
SUB = "11111111-2222-3333-4444-555555555555"  # leak-guard:allow, a made-up ID
OTHER_SUB = "66666666-7777-8888-9999-000000000000"  # leak-guard:allow, a made-up ID
TENANT = "aaaaaaaa-1111-2222-3333-444444444444"  # leak-guard:allow, a made-up ID
CLIENT = "bbbbbbbb-1111-2222-3333-444444444444"  # leak-guard:allow, a made-up ID
SECRET = "made-up-secret-value"


@pytest.fixture(autouse=True)
def _library_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "sign_in_available", lambda: True)


@pytest.fixture(autouse=True)
def _forgotten(monkeypatch: pytest.MonkeyPatch) -> list:
    """What the panel asked to forget; no cache file is touched."""
    calls: list = []
    monkeypatch.setattr(
        azure_service_accounts, "forget_unlisted",
        lambda before, after: calls.append((before, after)),
    )
    return calls


def _app_account(**changes: Any) -> dict:
    values = dict(
        subscription_ids=[SUB], sign_in="client_secret", tenant_id=TENANT,
        client_id=CLIENT, client_secret=SECRET,
    )
    values.update(changes)
    return values


class Host(App):
    CSS_PATH = CSS_FILES

    def __init__(self, manager: ConfigManager, *, demo: bool = False) -> None:
        super().__init__()
        self.config_manager = manager
        self.accounts = MagicMock()
        self.accounts.unavailable = {}
        self.instances: list = []
        self._instances_pristine: list = []
        self.demo_mode = demo
        self.redaction_service = RedactionService()
        self.auth_service = MagicMock(is_authenticated=False)
        self.notes: List[str] = []
        self.panel: Optional[AzurePanel] = None

    def rebuild_accounts(self) -> None:
        pass

    def provider_inventory(self, provider: str) -> None:
        return None

    def notify(self, message: str, **kwargs: Any) -> None:
        self.notes.append(str(message))

    def on_mount(self) -> None:
        self.panel = AzurePanel()
        self.mount(self.panel)


def _manager(tmp_path: Path, azure: Optional[AzureConfig] = None) -> ConfigManager:
    manager = ConfigManager(config_path=tmp_path / "config.json")
    manager.save(AppConfig(azure=azure or AzureConfig()))
    manager.load()
    return manager


def _configured(tmp_path: Path, **changes: Any) -> ConfigManager:
    values: dict = dict(
        enabled=True, **_app_account(),
        accounts=[AzureAccount(label="lab", subscription_ids=[OTHER_SUB])],
    )
    values.update(changes)
    return _manager(tmp_path, AzureConfig(**values))


def _text(app: App, selector: str) -> str:
    return str(app.query_one(selector, Static).render())


def _value(app: App, field: str) -> str:
    return app.query_one(f"#azure_account_{field}", Input).value


async def _press(app: App, pilot: Any, button: str) -> None:
    app.query_one(f"#{button}", Button).press()
    await pilot.pause()


async def _edit(app: App, pilot: Any, row: int) -> None:
    app.query_one(DataTable).move_cursor(row=row)
    await _press(app, pilot, "btn_azure_account_edit")


def _fill(app: App, **fields: str) -> None:
    for name, value in fields.items():
        app.query_one(f"#azure_account_{name}", Input).value = value


def _shown(app: App, name: str) -> bool:
    return app.query_one(f"#azure_account_{name}_row").display


# --- The accounts ------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_table_lists_every_account(tmp_path: Path) -> None:
    app = Host(_configured(tmp_path))
    async with app.run_test(size=(160, 50)):
        table = app.query_one(DataTable)
        rows = [[str(cell) for cell in table.get_row_at(i)] for i in range(table.row_count)]

        assert rows == [
            ["azure", "primary", "App registration", "1", "default"],
            ["lab", "active", "This computer", "1", "default"],
        ]
        assert not app.query_one("#azure_accounts_hint").display
        assert SECRET not in str(rows)


@pytest.mark.asyncio
async def test_a_new_account_asks_how_to_sign_in_first(tmp_path: Path) -> None:
    app = Host(_manager(tmp_path))
    async with app.run_test(size=(160, 50)) as pilot:
        assert app.query_one("#azure_accounts_hint").display
        await _press(app, pilot, "btn_azure_account_add")

        assert app.query_one("#azure_account_sign_in", Select).value == Select.NULL
        assert not _shown(app, "client_id") and not _shown(app, "secret")

        app.query_one("#azure_account_sign_in", Select).value = "client_secret"
        await pilot.pause()
        assert _shown(app, "client_id") and _shown(app, "secret")
        assert "not shown again" in _text(app, "#azure_account_form_hint")

        app.query_one("#azure_account_sign_in", Select).value = "machine"
        await pilot.pause()
        assert not _shown(app, "client_id") and not _shown(app, "secret")
        assert "az login" in _text(app, "#azure_account_form_hint")


@pytest.mark.asyncio
async def test_adding_an_app_registration(tmp_path: Path) -> None:
    manager = _configured(tmp_path, accounts=[])
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await _press(app, pilot, "btn_azure_account_add")
        app.query_one("#azure_account_sign_in", Select).value = "client_secret"
        _fill(
            app, label="staging", subscriptions=f"{OTHER_SUB.upper()}, {OTHER_SUB}",
            groups="rg-a rg(b)", tenant="contoso.example", client_id=CLIENT,
            secret="$AZ_SECRET", ssh_user="deploy",
        )
        await pilot.press("ctrl+s")
        await pilot.pause()

        [added] = manager.get().azure.accounts
        assert added == AzureAccount(
            label="staging", subscription_ids=[OTHER_SUB], resource_groups=["rg-a", "rg(b)"],
            sign_in="client_secret", tenant_id="contoso.example", client_id=CLIENT,
            client_secret="$AZ_SECRET", default_username="deploy",
        )
        assert not app.query_one("#azure_account_form").display
        assert "Saved the Azure account staging." in app.notes


@pytest.mark.asyncio
async def test_a_saved_secret_is_not_shown_and_is_kept_when_left_empty(tmp_path: Path) -> None:
    manager = _configured(tmp_path)
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)

        field = app.query_one("#azure_account_secret", Input)
        assert (field.value, field.password) == ("", True)
        assert field.placeholder == "saved; leave empty to keep"
        _fill(app, ssh_user="ops")
        await _press(app, pilot, "btn_azure_account_save")

        assert manager.get().azure.client_secret == SECRET
        assert manager.get().azure.default_username == "ops"

        await _edit(app, pilot, 0)
        _fill(app, secret="another-made-up-value")
        await _press(app, pilot, "btn_azure_account_save")
        assert manager.get().azure.client_secret == "another-made-up-value"


@pytest.mark.asyncio
async def test_the_machine_login_drops_the_app_registration(tmp_path: Path) -> None:
    manager = _configured(tmp_path)
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)
        app.query_one("#azure_account_sign_in", Select).value = "machine"
        await pilot.pause()
        await _press(app, pilot, "btn_azure_account_save")

        block = manager.get().azure
        assert (block.sign_in, block.client_id, block.client_secret) == ("machine", "", "")


@pytest.mark.asyncio
async def test_settings_the_form_does_not_show_are_kept(tmp_path: Path) -> None:
    manager = _configured(tmp_path, cloud="usgov", page_size=7)
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)
        await _press(app, pilot, "btn_azure_account_save")

        assert (manager.get().azure.cloud, manager.get().azure.page_size) == ("usgov", 7)


@pytest.mark.parametrize("mine,theirs,saved", [
    ("rg-a", ["rg-b"], True),
    ("rg-a", ["RG-A", "rg-b"], False),
    ("", ["rg-b"], False),
    ("rg-a", [], False),
])
@pytest.mark.asyncio
async def test_one_subscription_needs_resource_groups_of_each_accounts_own(
    tmp_path: Path, mine, theirs, saved,
) -> None:
    manager = _configured(tmp_path, accounts=[AzureAccount(
        label="lab", subscription_ids=[OTHER_SUB], resource_groups=theirs,
    )])
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)
        _fill(app, subscriptions=OTHER_SUB, groups=mine)
        await _press(app, pilot, "btn_azure_account_save")

        assert (manager.get().azure.subscription_ids == [OTHER_SUB]) is saved
        if not saved:
            assert "already listed by the account lab. Use one account" in _text(
                app, "#azure_account_form_error",
            )


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.asyncio
async def test_saving_while_azure_is_off_says_so(tmp_path: Path, enabled) -> None:
    app = Host(_configured(tmp_path, enabled=enabled))
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)
        await _press(app, pilot, "btn_azure_account_save")

        [note] = [note for note in app.notes if note.startswith("Saved the Azure account")]
        assert ("switched off. Switch it on to list its servers." in note) is not enabled


@pytest.mark.asyncio
async def test_the_hint_says_that_the_saved_secret_will_be_deleted(tmp_path: Path) -> None:
    app = Host(_configured(tmp_path))
    async with app.run_test(size=(160, 50)) as pilot:
        for row, warned in ((0, True), (1, False)):
            await _edit(app, pilot, row)
            app.query_one("#azure_account_sign_in", Select).value = "machine"
            await pilot.pause()
            hint = _text(app, "#azure_account_form_hint")
            assert ("saved client secret is deleted" in hint) is warned


@pytest.mark.parametrize("fields,field,reason", [
    ({"subscriptions": ""}, "subscriptions", "Add at least one subscription ID."),
    ({"subscriptions": "my-subscription"}, "subscriptions", "my-subscription is not a"),
    ({"groups": "rg."}, "groups", "rg. is not a resource group name."),
    ({"label": "lab"}, "label", "already used"),
    ({"tenant": ""}, "tenant", "needs a directory (tenant) ID"),
    ({"tenant": "a/b"}, "tenant", "is not valid"),
    ({"client_id": "app"}, "client_id", "application (client) ID"),
    ({"ssh_user": "two words"}, "ssh_user", "not a valid SSH user name"),
])
@pytest.mark.parametrize("size", SIZES)
@pytest.mark.asyncio
async def test_a_refused_save_says_why_under_the_field(
    tmp_path: Path, size, fields, field, reason,
) -> None:
    manager = _configured(tmp_path)
    before = manager.get().azure
    app = Host(manager)
    async with app.run_test(size=size) as pilot:
        await _edit(app, pilot, 0)
        _fill(app, **fields)
        await _press(app, pilot, "btn_azure_account_save")

        error = app.query_one("#azure_account_form_error", Static)
        control = app.query_one(f"#azure_account_{field}")
        assert reason in str(error.render())
        assert app.focused is control and control.has_class("field-error")
        await wait_until(lambda: error.region.height > 0 and app.screen.region.contains_region(
            error.region
        ))
        assert error.region.y >= control.region.bottom
        assert manager.get().azure == before


@pytest.mark.parametrize("change,field,reason", [
    ("sign_in", "sign_in", "Choose how to sign in."),
    ("secret", "secret", "needs a client secret"),
])
@pytest.mark.asyncio
async def test_a_new_account_is_refused_without_a_choice_or_a_secret(
    tmp_path: Path, change, field, reason,
) -> None:
    manager = _manager(tmp_path)
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await _press(app, pilot, "btn_azure_account_add")
        if change != "sign_in":
            app.query_one("#azure_account_sign_in", Select).value = "client_secret"
        _fill(app, label="new", subscriptions=SUB, tenant=TENANT, client_id=CLIENT)
        await _press(app, pilot, "btn_azure_account_save")

        assert reason in _text(app, "#azure_account_form_error")
        assert app.query_one(f"#azure_account_{field}").has_class("field-error")
        assert manager.get().azure.accounts == []


@pytest.mark.asyncio
async def test_an_unknown_cloud_stops_a_save_and_is_kept(tmp_path: Path) -> None:
    manager = _configured(tmp_path, cloud="chnia")
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)
        await _press(app, pilot, "btn_azure_account_save")

        assert "cloud in the config file is not known" in _text(app, "#azure_account_form_error")
        assert app.query_one("#azure_account_sign_in").has_class("field-error")
        assert manager.get().azure.cloud == "chnia"


@pytest.mark.asyncio
async def test_escape_closes_the_form_and_empties_it(tmp_path: Path) -> None:
    app = Host(_configured(tmp_path))
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)

        assert app.panel.close_open_form()
        await pilot.pause()

        assert not app.query_one("#azure_account_form").display
        assert _value(app, "subscriptions") == "" and _value(app, "client_id") == ""
        assert not app.panel.close_open_form()


@pytest.mark.asyncio
async def test_letters_do_not_replace_an_open_form(tmp_path: Path) -> None:
    app = Host(_configured(tmp_path))
    async with app.run_test(size=(160, 50)) as pilot:
        await _edit(app, pilot, 0)
        _fill(app, label="typed")
        app.query_one("#btn_azure_account_cancel", Button).focus()

        await pilot.press("n", "e", "d", "t")
        await pilot.pause()

        assert _value(app, "label") == "typed"
        assert not app.query_one("#azure_test_result").display


@pytest.mark.asyncio
async def test_removing_an_account_forgets_its_servers(tmp_path: Path, _forgotten) -> None:
    manager = _configured(tmp_path)
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        app.query_one(DataTable).move_cursor(row=1)
        await _press(app, pilot, "btn_azure_account_remove")
        await pilot.press("y")
        await wait_until(lambda: bool(_forgotten))

        before, after = _forgotten[-1]
        assert [a.ref.label for a in before] == ["azure", "lab"]
        assert [a.ref.label for a in after] == ["azure"]
        assert manager.get().azure.accounts == []


def test_an_azure_label_is_taken_only_while_azure_is_on(tmp_path: Path) -> None:
    on = _configured(tmp_path).get()
    off = AppConfig(azure=AzureConfig(accounts=on.azure.accounts))

    assert "Azure" in (label_error(on, "aws", "lab") or "")
    assert label_error(off, "aws", "lab") is None


def test_an_azure_label_is_hidden_in_demo_mode(tmp_path: Path) -> None:
    app = MagicMock(demo_mode=True, redaction_service=RedactionService())

    assert "lab" not in shown_text(app, _configured(tmp_path).get(), "Account lab failed")


# --- The switch and the library ----------------------------------------------


@pytest.mark.asyncio
async def test_the_panel_save_writes_only_the_switch(tmp_path: Path) -> None:
    manager = _configured(tmp_path)
    app = Host(manager)
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await pilot.pause()  # the baseline is taken again after the first frames
        app.query_one("#azure_enabled", Switch).value = False
        await pilot.pause()
        assert app.panel.is_dirty()

        app.panel.persist()

        assert manager.get().azure.enabled is False
        assert manager.get().azure.client_secret == SECRET


@pytest.mark.parametrize("sign_in,warned", [("machine", True), ("client_secret", False)])
@pytest.mark.asyncio
async def test_the_library_warning_is_only_for_the_computers_login(
    tmp_path: Path, monkeypatch, sign_in, warned,
) -> None:
    monkeypatch.setattr(auth, "sign_in_available", lambda: False)
    monkeypatch.setattr(auth, "install_hint", lambda: "pip install 'servonaut[azure]'")
    app = Host(_manager(tmp_path, AzureConfig(**_app_account(sign_in=sign_in))))
    async with app.run_test(size=(160, 50)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()

        warning = app.query_one("#azure_package_warning", Static)
        assert warning.display is warned
        assert not app.query_one("#azure_package_loading").display
        assert ("servonaut[azure]" in str(warning.render())) is warned
        assert app.query_one("#btn_azure_account_test")


@pytest.mark.asyncio
async def test_saving_an_account_updates_the_library_warning(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(auth, "sign_in_available", lambda: False)
    monkeypatch.setattr(auth, "install_hint", lambda: "")
    app = Host(_configured(tmp_path, accounts=[]))
    async with app.run_test(size=(160, 50)) as pilot:
        assert not app.query_one("#azure_package_warning").display
        await _edit(app, pilot, 0)
        app.query_one("#azure_account_sign_in", Select).value = "machine"
        await pilot.pause()
        await _press(app, pilot, "btn_azure_account_save")
        await wait_until(lambda: app.query_one("#azure_package_warning").display)


# --- The connection test -----------------------------------------------------


def _report(*checks: SubscriptionCheck, **changes: Any) -> ConnectionReport:
    values: dict = dict(
        sign_in_kind="client_secret", reason=None, message="", subscriptions=checks,
        identity=IdentityKind.APP_REGISTRATION,
    )
    values.update(changes)
    return ConnectionReport(**values)


def _ok(subscription: str = SUB, servers: Optional[int] = 3, power=True) -> SubscriptionCheck:
    return SubscriptionCheck(subscription, None, "", servers, power)


def _answer(monkeypatch, report: ConnectionReport, gate: Optional[asyncio.Event] = None) -> list:
    asked: list = []

    async def check_account(settings: Any, limits: Any) -> ConnectionReport:
        asked.append(settings.ref.label)
        if gate is not None:
            await gate.wait()
        return report

    monkeypatch.setattr(azure_check, "check_account", check_account)
    return asked


def _lines(report: ConnectionReport, *, app: Any = None, config: Any = None, **account: Any):
    config = config or AppConfig(azure=AzureConfig(enabled=True, **_app_account(**account)))
    app = app or MagicMock(demo_mode=False)
    return report_lines(app, config, configured_azure_accounts(config)[0], report)


def test_each_subscription_has_one_line_the_failed_first() -> None:
    failed = SubscriptionCheck(
        OTHER_SUB, AzureReason.NO_SUBSCRIPTION_ACCESS, "words", None, None,
    )

    assert _lines(_report(_ok(), failed, _ok(servers=1, power=False), _ok(servers=None, power=None))) == [
        "Signed in with the app registration.",
        "66666666…  No access to this subscription, or it is not in this directory. "
        "Assign the Reader role.",
        "11111111…  3 servers will be listed. Power actions are allowed.",
        "11111111…  1 server will be listed. Power actions are not allowed. Listing and "
        "SSH still work.",
        "11111111…  The servers could not be counted. Power actions could not be checked.",
    ]


def test_a_missing_resource_group_is_named_above_the_subscriptions() -> None:
    message = "The resource group rg-gone does not exist in the subscriptions."
    report = _report(_ok(), reason=AzureReason.SETTINGS_PROBLEM, message=message)

    assert _lines(report, resource_groups=["rg-gone"])[1:] == [
        message, "11111111…  3 servers will be listed. Power actions are allowed.",
    ]


def test_an_ignored_directory_is_named() -> None:
    lines = _lines(_report(_ok(), tenant_ignored=True))

    assert "AZURE_IDENTITY_DISABLE_MULTITENANTAUTH" in lines[1]


def test_a_login_without_subscriptions_names_what_it_sees() -> None:
    report = _report(
        reason=AzureReason.SETTINGS_PROBLEM, message="x", suggested_subscriptions=(OTHER_SUB,),
    )

    lines = _lines(report, subscription_ids=[])

    assert lines[1] == "Add a subscription ID to this account."
    assert OTHER_SUB in lines[2]


@pytest.mark.parametrize("reason", list(AzureReason))
def test_every_reason_has_a_sentence(reason) -> None:
    assert reason_sentence(reason, Facts(message="the client's words"))


@pytest.mark.parametrize("reason", [AzureReason.SIGN_IN_REFUSED, AzureReason.NO_MACHINE_LOGIN])
def test_entras_number_is_kept(reason) -> None:
    assert "AADSTS50034" in reason_sentence(reason, Facts(detail="50034"))
    assert "AADSTS" not in reason_sentence(reason, Facts(detail="SomeCode"))


def test_every_identity_is_worded_as_the_check_words_it() -> None:
    assert azure_settings._IDENTITY_TEXT == IDENTITY_SENTENCES


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.asyncio
async def test_a_test_shows_that_it_runs_then_its_result(tmp_path, monkeypatch, size) -> None:
    gate = asyncio.Event()
    asked = _answer(monkeypatch, _report(_ok()), gate)
    app = Host(_configured(tmp_path))
    async with app.run_test(size=size) as pilot:
        app.query_one(DataTable).focus()
        await pilot.press("t")
        await wait_until(lambda: asked == ["azure"])

        assert app.query_one("#azure_test_loading").display
        assert app.query_one("#btn_azure_test_cancel").display
        assert "Testing the connection of azure" in _text(app, "#azure_test_text")

        gate.set()
        await app.workers.wait_for_complete()
        await pilot.pause()

        assert "3 servers will be listed" in _text(app, "#azure_test_text")
        assert not app.query_one("#azure_test_loading").display
        assert not app.query_one("#btn_azure_test_cancel").display


@pytest.mark.parametrize("cancel", ["button", "escape"])
@pytest.mark.asyncio
async def test_a_running_test_can_be_cancelled(tmp_path, monkeypatch, cancel) -> None:
    asked = _answer(monkeypatch, _report(_ok()), asyncio.Event())
    app = Host(_configured(tmp_path))
    async with app.run_test(size=(100, 30)) as pilot:
        await _press(app, pilot, "btn_azure_account_test")
        await wait_until(lambda: bool(asked))

        if cancel == "button":
            await _press(app, pilot, "btn_azure_test_cancel")
        else:
            assert app.panel.close_open_form()
        await wait_until(lambda: not [w for w in app.workers if w.is_running])
        await pilot.pause()

        assert not app.query_one("#azure_test_result").display
        assert app.focused is app.query_one(DataTable)


@pytest.mark.asyncio
async def test_a_test_that_breaks_says_so(tmp_path, monkeypatch) -> None:
    async def broken(settings: Any, limits: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(azure_check, "check_account", broken)
    app = Host(_configured(tmp_path))
    async with app.run_test(size=(160, 50)) as pilot:
        await _press(app, pilot, "btn_azure_account_test")
        await app.workers.wait_for_complete()
        await pilot.pause()

        assert _text(app, "#azure_test_text") == "The connection test could not be run."


# --- Demo mode ---------------------------------------------------------------


def _private_values() -> tuple:
    return (SUB, OTHER_SUB, TENANT, CLIENT, "acme-rg", "acmedeploy", "acmelab")


def _private(tmp_path: Path) -> ConfigManager:
    return _configured(
        tmp_path, resource_groups=["acme-rg"], default_username="acmedeploy",
        accounts=[AzureAccount(label="acmelab", subscription_ids=[OTHER_SUB])],
    )


@pytest.mark.asyncio
async def test_demo_mode_hides_the_accounts_and_refuses_the_form(tmp_path: Path) -> None:
    app = Host(_private(tmp_path), demo=True)
    async with app.run_test(size=(160, 50)) as pilot:
        table = app.query_one(DataTable)
        shown = str([[str(c) for c in table.get_row_at(i)] for i in range(table.row_count)])
        assert not [value for value in _private_values() if value in shown]

        await _edit(app, pilot, 0)
        await _press(app, pilot, "btn_azure_account_add")

        assert not app.query_one("#azure_account_form").display
        assert len([note for note in app.notes if "demo mode" in note]) == 2


def test_demo_mode_hides_the_values_of_a_report(tmp_path: Path) -> None:
    config = _private(tmp_path).get()
    app = MagicMock(demo_mode=True, redaction_service=RedactionService())
    failed = SubscriptionCheck(
        SUB, AzureReason.OTHER, f"Failed for {SUB} in acme-rg of acmelab.", None, None,
    )
    report = _report(
        failed, _ok(OTHER_SUB), reason=AzureReason.OTHER,
        message=f"{TENANT} {CLIENT} acmedeploy", suggested_subscriptions=(OTHER_SUB,),
    )

    shown = "\n".join(_lines(report, app=app, config=config))

    assert not [value for value in _private_values() if value in shown]
    assert SUB[:8] not in shown


@pytest.mark.asyncio
async def test_turning_demo_mode_on_drops_the_form_and_the_result(tmp_path, monkeypatch) -> None:
    _answer(monkeypatch, _report(_ok()))
    app = Host(_private(tmp_path))
    async with app.run_test(size=(160, 50)) as pilot:
        await _press(app, pilot, "btn_azure_account_test")
        await _edit(app, pilot, 0)

        app.demo_mode = True
        app.panel.refresh_after_demo_toggle()
        await pilot.pause()

        assert not app.query_one("#azure_account_form").display
        assert not app.query_one("#azure_test_result").display
        assert _value(app, "subscriptions") == ""


class _MachineLogin(FakeTokens):
    async def identity(self) -> IdentityKind:
        return IdentityKind.AZURE_CLI


@pytest.mark.asyncio
async def test_an_account_never_set_up_can_be_tested_to_see_its_subscriptions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    arm = FakeArm(answer(200, {"value": [{"subscriptionId": SUB, "state": "Enabled"}]}))
    monkeypatch.setattr(azure_check, "TokenSource", lambda *args, **kwargs: _MachineLogin())
    monkeypatch.setattr(
        azure_check, "ArmClient",
        lambda *args, **kwargs: ArmClient(*args, transport=arm.transport),
    )
    app = Host(_manager(tmp_path, AzureConfig(enabled=True)))
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(lambda: app.query("#azure_accounts_hint"))
        assert "Test connection on the first account" in _text(app, "#azure_accounts_hint")
        app.query_one(DataTable).focus()
        await pilot.press("t")
        await wait_until(lambda: SUB in _text(app, "#azure_test_text"))

        assert "This login sees these subscriptions" in _text(app, "#azure_test_text")


def test_a_rejected_value_is_named_by_its_place_in_the_result() -> None:
    row = SubscriptionCheck(
        "Subscription entry 2", AzureReason.SETTINGS_PROBLEM, "Not an ID.", None, None,
        entry=2,
    )

    lines = report_lines(
        MagicMock(demo_mode=True, redaction_service=RedactionService()), AppConfig(),
        configured_azure_accounts(AppConfig())[0], _report(row),
    )

    assert any(line.startswith("Subscription entry 2  ") for line in lines)


def test_the_secret_typed_into_the_form_is_in_no_repr() -> None:
    draft = azure_settings._Draft(
        "ops", [], [], "client_secret", "example.onmicrosoft.com", "app", "made-up-value", "",
    )

    assert "made-up-value" not in repr(draft)
