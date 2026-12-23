"""Power actions that interrupt a server ask yes/no first, in every manager.

Runs the AWS, OVH and Hetzner manager screens inside a real Textual app so
the confirmation goes through ``push_screen_wait`` in a worker, exactly as
the user sees it. The notice after each power action names the server the
way its row does, whether the action went through or failed.
"""

from __future__ import annotations

from typing import Callable
from unittest.mock import AsyncMock, MagicMock

import pytest
from textual.app import App
from textual.content import Content
from textual.widgets import Button, DataTable, Static

from servonaut.screens import aws_manager, hetzner_manager, ovh_manager, server_actions
from servonaut.screens.aws_manager import AWSManagerScreen
from servonaut.screens.hetzner_manager import HetznerManagerScreen
from servonaut.screens.ovh_manager import OVHManagerScreen
from servonaut.screens.power_confirm import (
    _PROGRESS,
    _WORDING,
    PowerActionConfirmModal,
    PowerActionText,
    confirm_and_run_power_action,
)


class ManagerHost(App):
    demo_mode = False
    redaction_service = None
    aws_audit = None
    ovh_audit = None
    ovh_service = None
    hetzner_service = None
    aws_service = None


async def _wait_for(pilot, predicate: Callable[[], bool], what: str) -> None:
    for _ in range(1500):
        if predicate():
            return
        await pilot.pause(0.01)
    raise AssertionError(f"timed out waiting for {what}")


def _hetzner_service(state: str = "running") -> MagicMock:
    svc = MagicMock()
    svc.fetch_instances_cached = AsyncMock(return_value=[{
        "id": "42", "name": "web-[b]1[/b]", "type": "cx22", "state": state,
        "public_ip": "9.9.9.9", "region": "fsn1", "is_hetzner": True,
    }])
    for method in ("power_on", "power_off", "shutdown", "reboot"):
        setattr(svc, method, AsyncMock(return_value=True))
    return svc


def _aws_service(state: str = "running") -> MagicMock:
    svc = MagicMock()
    svc.fetch_instances_cached = AsyncMock(return_value=[{
        "id": "i-0abc", "name": "app-1", "type": "t3.micro", "state": state,
        "public_ip": "9.9.9.9", "region": "eu-west-1",
    }])
    for method in ("start_instance", "stop_instance", "reboot_instance"):
        setattr(svc, method, AsyncMock(return_value=True))
    return svc


def _ovh_service(state: str = "running") -> MagicMock:
    svc = MagicMock()
    svc.fetch_instances_cached = AsyncMock(return_value=[{
        "id": "vps-1.example", "name": "mail-1", "type": "vps", "state": state,
        "provider_type": "vps", "public_ip": "9.9.9.9", "region": "GRA", "is_ovh": True,
    }])
    for method in ("start_instance", "stop_instance", "reboot_instance"):
        setattr(svc, method, AsyncMock(return_value=True))
    return svc


async def _wait_until_composed(pilot, screen, what: str) -> None:
    """A pushed screen joins the stack before it is composed; it is ready for
    queries once it holds the focus."""
    await _wait_for(pilot, lambda: screen.focused is not None, what)


async def _open(app: ManagerHost, pilot, screen, table_id: str) -> None:
    await app.push_screen(screen)
    await _wait_for(
        pilot, lambda: screen.query_one(f"#{table_id}", DataTable).row_count == 1, "the row",
    )
    screen.query_one(f"#{table_id}", DataTable).focus()
    await pilot.pause()


async def _press_and_get_modal(app, pilot, screen, button_id: str) -> PowerActionConfirmModal:
    button = screen.query_one(f"#{button_id}", Button)
    await _wait_for(pilot, lambda: not button.disabled, f"{button_id} enabled")
    button.press()
    await _wait_for(pilot, lambda: isinstance(app.screen, PowerActionConfirmModal), "the question")
    modal = app.screen
    await _wait_until_composed(pilot, modal, "the question's focus")
    return modal


@pytest.mark.asyncio
async def test_hetzner_power_off_asks_and_enter_means_no() -> None:
    app = ManagerHost()
    app.hetzner_service = _hetzner_service()
    async with app.run_test(size=(160, 48)) as pilot:
        screen = HetznerManagerScreen()
        await _open(app, pilot, screen, "hetzner_mgr_table")
        modal = await _press_and_get_modal(app, pilot, screen, "btn_hetzner_mgr_power_off")

        assert app.focused.id == "btn_power_confirm_no"
        # The server name is provider data: shown literally, never as markup.
        assert modal.message.plain.startswith("Power off web-[b]1[/b] (Hetzner Cloud)?")
        assert [(s.start, s.end, str(s.style)) for s in modal.message.spans] == [(10, 22, "bold")]
        message = str(modal.query_one("#power_confirm_message", Static).content)
        assert "unsaved data can be lost" in message

        await pilot.press("enter")
        await _wait_for(pilot, lambda: app.screen is screen, "the manager")
        await pilot.pause(0.05)
        app.hetzner_service.power_off.assert_not_awaited()


@pytest.mark.parametrize(
    "button_id, method",
    [
        ("btn_hetzner_mgr_power_off", "power_off"),
        ("btn_hetzner_mgr_shutdown", "shutdown"),
        ("btn_hetzner_mgr_reboot", "reboot"),
    ],
)
@pytest.mark.asyncio
async def test_hetzner_disruptive_actions_run_after_yes(button_id: str, method: str) -> None:
    app = ManagerHost()
    app.hetzner_service = _hetzner_service()
    async with app.run_test(size=(160, 48)) as pilot:
        screen = HetznerManagerScreen()
        await _open(app, pilot, screen, "hetzner_mgr_table")
        modal = await _press_and_get_modal(app, pilot, screen, button_id)
        getattr(app.hetzner_service, method).assert_not_awaited()

        modal.query_one("#btn_power_confirm_yes", Button).press()
        await _wait_for(
            pilot, lambda: getattr(app.hetzner_service, method).await_count == 1, method,
        )
        getattr(app.hetzner_service, method).assert_awaited_once_with("42")


@pytest.mark.asyncio
async def test_hetzner_start_does_not_ask() -> None:
    app = ManagerHost()
    app.hetzner_service = _hetzner_service(state="off")
    async with app.run_test(size=(160, 48)) as pilot:
        screen = HetznerManagerScreen()
        await _open(app, pilot, screen, "hetzner_mgr_table")
        button = screen.query_one("#btn_hetzner_mgr_power_on", Button)
        await _wait_for(pilot, lambda: not button.disabled, "start enabled")
        button.press()
        await _wait_for(pilot, lambda: app.hetzner_service.power_on.await_count == 1, "start")
        assert not isinstance(app.screen, PowerActionConfirmModal)


@pytest.mark.parametrize(
    "button_id, method",
    [("btn_aws_mgr_stop", "stop_instance"), ("btn_aws_mgr_reboot", "reboot_instance")],
)
@pytest.mark.asyncio
async def test_aws_stop_and_reboot_ask_first(button_id: str, method: str) -> None:
    app = ManagerHost()
    app.aws_service = _aws_service()
    async with app.run_test(size=(160, 48)) as pilot:
        screen = AWSManagerScreen()
        await _open(app, pilot, screen, "aws_mgr_table")
        modal = await _press_and_get_modal(app, pilot, screen, button_id)
        assert "app-1" in modal.message.plain and "AWS EC2, eu-west-1" in modal.message.plain

        await pilot.press("escape")
        await _wait_for(pilot, lambda: app.screen is screen, "the manager")
        getattr(app.aws_service, method).assert_not_awaited()

        modal = await _press_and_get_modal(app, pilot, screen, button_id)
        modal.query_one("#btn_power_confirm_yes", Button).press()
        await _wait_for(pilot, lambda: getattr(app.aws_service, method).await_count == 1, method)
        getattr(app.aws_service, method).assert_awaited_once_with("i-0abc", "eu-west-1")


@pytest.mark.parametrize(
    "button_id, method",
    [("btn_ovh_mgr_stop", "stop_instance"), ("btn_ovh_mgr_reboot", "reboot_instance")],
)
@pytest.mark.asyncio
async def test_ovh_stop_and_reboot_ask_first(button_id: str, method: str) -> None:
    app = ManagerHost()
    app.ovh_service = _ovh_service()
    async with app.run_test(size=(160, 48)) as pilot:
        screen = OVHManagerScreen()
        await _open(app, pilot, screen, "ovh_mgr_table")
        modal = await _press_and_get_modal(app, pilot, screen, button_id)
        assert "mail-1" in modal.message.plain and "OVHcloud VPS" in modal.message.plain

        modal.query_one("#btn_power_confirm_yes", Button).press()
        await _wait_for(pilot, lambda: getattr(app.ovh_service, method).await_count == 1, method)
        getattr(app.ovh_service, method).assert_awaited_once_with("vps-1.example", "vps")


@pytest.mark.asyncio
async def test_hetzner_manager_lists_a_server_created_from_it() -> None:
    from textual.widgets import Input

    from servonaut.config.schema import AppConfig
    from servonaut.screens.confirm_action import ConfirmActionScreen
    from servonaut.screens.hetzner_create import HetznerCreateScreen
    from servonaut.services.hetzner_service import HetznerServerLaunchReview

    app = ManagerHost()
    app.config_manager = MagicMock()
    app.config_manager.get.return_value = AppConfig()
    app.instances = []
    svc = _hetzner_service()
    before = list(svc.fetch_instances_cached.return_value)
    after = before + [{
        "id": "43", "name": "web-2", "type": "cx22", "state": "running",
        "public_ip": "9.9.9.8", "region": "fsn1", "is_hetzner": True,
    }]
    svc.list_server_types = AsyncMock(return_value=[
        {"name": "cx22", "cores": 2, "memory_gb": 4, "disk_gb": 40,
         "architecture": "x86", "monthly_price_gross": "4.00"},
    ])
    svc.list_images = AsyncMock(return_value=[{"name": "debian-12", "architecture": "x86"}])
    svc.list_locations = AsyncMock(return_value=[{"name": "fsn1"}])
    svc.list_ssh_keys = AsyncMock(return_value=[{"id": 1, "name": "deploy", "fingerprint": "f"}])
    svc.get_server_launch_review = AsyncMock(return_value=HetznerServerLaunchReview((1, 1, 1), (None, None), None, None))

    async def create_server(**_kwargs):
        svc.fetch_instances_cached.return_value = after
        return after[-1]

    svc.create_server = AsyncMock(side_effect=create_server)
    app.hetzner_service = svc

    def names(screen) -> list[str]:
        table = screen.query_one("#hetzner_mgr_table", DataTable)
        return [str(table.get_row_at(i)[1]) for i in range(table.row_count)]

    async with app.run_test(size=(160, 48)) as pilot:
        manager = HetznerManagerScreen()
        await _open(app, pilot, manager, "hetzner_mgr_table")
        manager.query_one("#btn_hetzner_mgr_new", Button).press()
        await _wait_for(pilot, lambda: isinstance(app.screen, HetznerCreateScreen), "the wizard")
        wizard = app.screen
        await _wait_until_composed(pilot, wizard, "the wizard's focus")
        await _wait_for(
            pilot,
            lambda: wizard.query_one("#hetzner_keys_table", DataTable).row_count == 1,
            "the wizard's tables",
        )
        wizard.query_one("#hetzner_input_name", Input).value = "web-2"
        wizard.query_one("#btn_hetzner_create_submit", Button).press()
        await _wait_for(pilot, lambda: isinstance(app.screen, ConfirmActionScreen), "confirm")
        confirm = app.screen
        await _wait_until_composed(pilot, confirm, "the confirmation's focus")
        confirm.query_one("#confirm_input", Input).value = "create"
        button = confirm.query_one("#btn_confirm", Button)
        await _wait_for(pilot, lambda: not button.disabled, "the confirm button")
        button.press()

        await _wait_for(pilot, lambda: app.screen is manager, "back on the manager")
        await _wait_for(pilot, lambda: "web-2" in names(manager), "the new server listed")
        svc.create_server.assert_awaited_once()


async def _run_shared_flow(*, answer: bool, prompt) -> tuple[MagicMock, AsyncMock, list, MagicMock]:
    app = MagicMock()
    app.push_screen_wait = AsyncMock(return_value=answer)
    run = AsyncMock()
    statuses: list = []
    declined = MagicMock()
    await confirm_and_run_power_action(
        app, prompt=prompt, server_name="web-[b]1[/b]", provider="Hetzner Cloud",
        in_progress_verb="Rebooting", set_status=statuses.append, run=run,
        on_declined=declined,
    )
    return app, run, statuses, declined


@pytest.mark.parametrize("wording", ["{server} {0}", "}{server}", "{ok} {server}", "{server} {"])
def test_a_faulty_translation_still_names_the_server(wording: str) -> None:
    """The action was already sent: its notice must not raise."""
    text = PowerActionText("Rebooting", wording, wording)

    assert text.done_message("web-{1}") == wording.replace("{server}", "web-{1}")
    assert text.failed_message("web-1", "no answer") == wording.replace("{server}", "web-1") + ": no answer"


@pytest.mark.asyncio
async def test_shared_flow_runs_after_yes_and_escapes_the_status() -> None:
    app, run, statuses, declined = await _run_shared_flow(
        answer=True, prompt=("Reboot", "It restarts."),
    )
    app.push_screen_wait.assert_awaited_once()
    run.assert_awaited_once_with()
    assert [status.plain for status in statuses] == ["Rebooting web-[b]1[/b]…"]
    declined.assert_not_called()


@pytest.mark.asyncio
async def test_shared_flow_reports_a_no_and_runs_nothing() -> None:
    _, run, statuses, declined = await _run_shared_flow(
        answer=False, prompt=("Reboot", "It restarts."),
    )
    run.assert_not_awaited()
    assert statuses == []
    declined.assert_called_once_with()


@pytest.mark.asyncio
async def test_shared_flow_without_a_prompt_does_not_ask() -> None:
    app, run, _, _ = await _run_shared_flow(answer=False, prompt=None)
    app.push_screen_wait.assert_not_awaited()
    run.assert_awaited_once_with()


REAL_EC2_ID = "i-0123456789abcdef0"
REAL_HETZNER_ID = "4242"


def _demo_host() -> ManagerHost:
    from servonaut.services.redaction_service import RedactionService

    app = ManagerHost()
    app.demo_mode = True
    app.redaction_service = RedactionService()
    return app


def _screen_text(app, screen, status_id: str) -> str:
    """Everything a viewer could read: status line and notifications."""
    status = str(screen.query_one(f"#{status_id}", Static).content)
    return status + "".join(n.message for n in app._notifications)


@pytest.mark.asyncio
async def test_demo_mode_names_an_unnamed_ec2_instance_by_its_shown_id() -> None:
    app = _demo_host()
    app.aws_service = _aws_service()
    app.aws_service.fetch_instances_cached.return_value = [{
        "id": REAL_EC2_ID, "name": "", "type": "t3.micro", "state": "running",
        "public_ip": "9.9.9.9", "region": "eu-west-1",
    }]
    async with app.run_test(size=(160, 48)) as pilot:
        screen = AWSManagerScreen()
        await _open(app, pilot, screen, "aws_mgr_table")
        shown_id = screen._instances[0]["id"]
        assert shown_id != REAL_EC2_ID

        modal = await _press_and_get_modal(app, pilot, screen, "btn_aws_mgr_stop")
        assert f"Stop {shown_id} " in modal.message.plain
        assert REAL_EC2_ID not in modal.message.plain

        modal.query_one("#btn_power_confirm_yes", Button).press()
        await _wait_for(pilot, lambda: app.aws_service.stop_instance.await_count == 1, "stop")
        app.aws_service.stop_instance.assert_awaited_once_with(REAL_EC2_ID, "eu-west-1")
        await _wait_for(pilot, lambda: app._notifications, "the result notice")
        assert shown_id in _screen_text(app, screen, "aws_mgr_status")
        assert REAL_EC2_ID not in _screen_text(app, screen, "aws_mgr_status")


@pytest.mark.asyncio
async def test_demo_mode_terminate_names_an_unnamed_ec2_instance_by_its_shown_id() -> None:
    from textual.widgets import Input

    from servonaut.screens.confirm_action import ConfirmActionScreen

    app = _demo_host()
    app.aws_service = _aws_service()
    app.aws_service.fetch_instances_cached.return_value = [{
        "id": REAL_EC2_ID, "name": "", "type": "t3.micro", "state": "running",
        "public_ip": "9.9.9.9", "region": "eu-west-1",
    }]
    app.aws_service.terminate_instance = AsyncMock(return_value=True)
    async with app.run_test(size=(160, 48)) as pilot:
        screen = AWSManagerScreen()
        await _open(app, pilot, screen, "aws_mgr_table")
        shown_id = screen._instances[0]["id"]

        screen.query_one("#btn_aws_mgr_terminate", Button).press()
        await _wait_for(pilot, lambda: isinstance(app.screen, ConfirmActionScreen), "confirm")
        confirm = app.screen
        assert shown_id in confirm._description.plain
        assert REAL_EC2_ID not in confirm._description.plain
        await _wait_until_composed(pilot, confirm, "the confirmation's focus")
        confirm.query_one("#confirm_input", Input).value = "terminate"
        button = confirm.query_one("#btn_confirm", Button)
        await _wait_for(pilot, lambda: not button.disabled, "the confirm button")
        button.press()

        await _wait_for(
            pilot, lambda: app.aws_service.terminate_instance.await_count == 1, "terminate",
        )
        app.aws_service.terminate_instance.assert_awaited_once_with(REAL_EC2_ID, "eu-west-1")
        await _wait_for(pilot, lambda: app._notifications, "the result notice")
        assert REAL_EC2_ID not in _screen_text(app, screen, "aws_mgr_status")


@pytest.mark.asyncio
async def test_demo_mode_names_an_unnamed_hetzner_server_by_its_shown_id() -> None:
    app = _demo_host()
    app.hetzner_service = _hetzner_service()
    app.hetzner_service.fetch_instances_cached.return_value = [{
        "id": REAL_HETZNER_ID, "name": "", "type": "cx22", "state": "running",
        "public_ip": "9.9.9.9", "region": "fsn1", "is_hetzner": True,
    }]
    async with app.run_test(size=(160, 48)) as pilot:
        screen = HetznerManagerScreen()
        await _open(app, pilot, screen, "hetzner_mgr_table")
        shown_id = screen._instances[0]["id"]
        assert shown_id != REAL_HETZNER_ID

        modal = await _press_and_get_modal(app, pilot, screen, "btn_hetzner_mgr_reboot")
        assert f"Reboot {shown_id} " in modal.message.plain

        modal.query_one("#btn_power_confirm_yes", Button).press()
        await _wait_for(pilot, lambda: app.hetzner_service.reboot.await_count == 1, "reboot")
        app.hetzner_service.reboot.assert_awaited_once_with(REAL_HETZNER_ID)
        await _wait_for(pilot, lambda: app._notifications, "the result notice")
        assert shown_id in _screen_text(app, screen, "hetzner_mgr_status")
        assert REAL_HETZNER_ID not in _screen_text(app, screen, "hetzner_mgr_status")


@pytest.mark.parametrize(
    "button_id, method",
    [("btn_ovh_mgr_stop", "stop_instance"), ("btn_ovh_mgr_reboot", "reboot_instance")],
)
@pytest.mark.asyncio
async def test_ovh_declined_power_action_is_audited(button_id: str, method: str) -> None:
    app = ManagerHost()
    app.ovh_service = _ovh_service()
    app.ovh_audit = MagicMock()
    async with app.run_test(size=(160, 48)) as pilot:
        screen = OVHManagerScreen()
        await _open(app, pilot, screen, "ovh_mgr_table")
        await _press_and_get_modal(app, pilot, screen, button_id)

        await pilot.press("enter")  # "No" has the focus
        await _wait_for(pilot, lambda: app.screen is screen, "the manager")
        await _wait_for(pilot, lambda: app.ovh_audit.log_action.called, "the audit row")

        getattr(app.ovh_service, method).assert_not_awaited()
        app.ovh_audit.log_action.assert_called_once_with(
            action=method,
            target="vps-1.example",
            details={"provider_type": "vps", "success": False},
            confirmed=False,
        )


# ---------------------------------------------------------------------------
# The notice after a power action names the server, as its row does
# ---------------------------------------------------------------------------

# provider -> (screen class, table id, app attribute, service factory)
_MANAGERS = {
    "hetzner": (HetznerManagerScreen, "hetzner_mgr_table", "hetzner_service", _hetzner_service),
    "aws": (AWSManagerScreen, "aws_mgr_table", "aws_service", _aws_service),
    "ovh": (OVHManagerScreen, "ovh_mgr_table", "ovh_service", _ovh_service),
}

# (provider, button, service method, row state, asks first, notice)
_POWER_NOTICES = [
    ("hetzner", "btn_hetzner_mgr_power_on", "power_on", "off", False, "Start sent to web-[b]1[/b]."),
    ("hetzner", "btn_hetzner_mgr_shutdown", "shutdown", "running", True,
     "Shutdown sent to web-[b]1[/b]."),
    ("hetzner", "btn_hetzner_mgr_power_off", "power_off", "running", True,
     "Power off sent to web-[b]1[/b]."),
    ("hetzner", "btn_hetzner_mgr_reboot", "reboot", "running", True,
     "Reboot sent to web-[b]1[/b]."),
    ("aws", "btn_aws_mgr_start", "start_instance", "stopped", False, "Start sent to app-1."),
    ("aws", "btn_aws_mgr_stop", "stop_instance", "running", True, "Stop sent to app-1."),
    ("aws", "btn_aws_mgr_reboot", "reboot_instance", "running", True, "Reboot sent to app-1."),
    ("ovh", "btn_ovh_mgr_start", "start_instance", "stopped", False, "Start sent to mail-1."),
    ("ovh", "btn_ovh_mgr_stop", "stop_instance", "running", True, "Stop sent to mail-1."),
    ("ovh", "btn_ovh_mgr_reboot", "reboot_instance", "running", True, "Reboot sent to mail-1."),
]


async def _run_power_action(
    app: ManagerHost, pilot, provider: str, button_id: str, *, asks: bool,
):
    """Open *provider*'s manager, run one power action, return (screen, notices)."""
    screen_cls, table_id, _, _ = _MANAGERS[provider]
    screen = screen_cls()
    await _open(app, pilot, screen, table_id)
    if asks:
        modal = await _press_and_get_modal(app, pilot, screen, button_id)
        modal.query_one("#btn_power_confirm_yes", Button).press()
    else:
        button = screen.query_one(f"#{button_id}", Button)
        await _wait_for(pilot, lambda: not button.disabled, f"{button_id} enabled")
        button.press()
    await _wait_for(pilot, lambda: app._notifications, "the result notice")
    return screen, list(app._notifications)


def _status_plain(screen, provider: str) -> str:
    status_id = _MANAGERS[provider][1].replace("_table", "_status")
    content = screen.query_one(f"#{status_id}", Static).content
    return content.plain if isinstance(content, Content) else Content.from_markup(str(content)).plain


@pytest.mark.parametrize("provider, button_id, method, state, asks, expected", _POWER_NOTICES)
@pytest.mark.asyncio
async def test_power_action_notice_names_the_server(
    provider: str, button_id: str, method: str, state: str, asks: bool, expected: str,
) -> None:
    _, _, service_attr, make_service = _MANAGERS[provider]
    app = ManagerHost()
    setattr(app, service_attr, make_service(state))
    async with app.run_test(size=(160, 48)) as pilot:
        _, notices = await _run_power_action(app, pilot, provider, button_id, asks=asks)

    getattr(getattr(app, service_attr), method).assert_awaited_once()
    assert [(n.message, n.severity, n.markup) for n in notices] == [
        (expected, "information", False),
    ]


# (provider, button, service method, notice); the provider refuses with "server is locked"
_FAILED_NOTICES = [
    ("hetzner", "btn_hetzner_mgr_reboot", "reboot",
     "Could not reboot web-[b]1[/b]: server is locked"),
    ("aws", "btn_aws_mgr_stop", "stop_instance", "Could not stop app-1: server is locked"),
    ("ovh", "btn_ovh_mgr_reboot", "reboot_instance", "Could not reboot mail-1: server is locked"),
]


@pytest.mark.parametrize("provider, button_id, method, expected", _FAILED_NOTICES)
@pytest.mark.asyncio
async def test_failed_power_action_names_the_server(
    provider: str, button_id: str, method: str, expected: str,
) -> None:
    _, _, service_attr, make_service = _MANAGERS[provider]
    svc = make_service("running")
    getattr(svc, method).side_effect = RuntimeError("server is locked")
    app = ManagerHost()
    setattr(app, service_attr, svc)
    async with app.run_test(size=(160, 48)) as pilot:
        screen, notices = await _run_power_action(app, pilot, provider, button_id, asks=True)
        status = _status_plain(screen, provider)

    assert [(n.message, n.severity, n.markup) for n in notices] == [(expected, "error", False)]
    # The status line says the same; the name is shown literally, not as markup.
    assert status == expected


# (provider, button, row state, asks first, notice before the server's name)
_DEMO_NOTICES = [
    ("hetzner", "btn_hetzner_mgr_shutdown", "running", True, "Shutdown sent to "),
    ("aws", "btn_aws_mgr_start", "stopped", False, "Start sent to "),
    ("ovh", "btn_ovh_mgr_reboot", "running", True, "Reboot sent to "),
]


@pytest.mark.parametrize("provider, button_id, state, asks, prefix", _DEMO_NOTICES)
@pytest.mark.asyncio
async def test_demo_mode_notice_names_the_server_as_its_row_shows_it(
    provider: str, button_id: str, state: str, asks: bool, prefix: str,
) -> None:
    _, _, service_attr, make_service = _MANAGERS[provider]
    svc = make_service(state)
    real = dict(svc.fetch_instances_cached.return_value[0], name="web-2")
    svc.fetch_instances_cached.return_value = [real]
    app = _demo_host()
    setattr(app, service_attr, svc)
    async with app.run_test(size=(160, 48)) as pilot:
        screen, notices = await _run_power_action(app, pilot, provider, button_id, asks=asks)
        shown = screen._instances[0]["name"]

    assert shown and shown != "web-2"
    assert [n.message for n in notices] == [f"{prefix}{shown}."]


class _ModalHost(App):
    def __init__(self) -> None:
        super().__init__()
        self.results: list = []

    def on_mount(self) -> None:
        self.push_screen(
            PowerActionConfirmModal(
                action="Reboot", server_name="web-1", provider="AWS EC2", consequence="It restarts.",
            ),
            self.results.append,
        )


@pytest.mark.asyncio
async def test_y_confirms_and_the_label_shows_the_key() -> None:
    from servonaut.widgets.action_button import label_words

    app = _ModalHost()
    async with app.run_test() as pilot:
        await pilot.pause()
        yes = app.screen.query_one("#btn_power_confirm_yes", Button)
        assert label_words(yes) == "Reboot" and "y" in yes.label.plain
        assert app.focused.id == "btn_power_confirm_no"
        await pilot.press("y")
        await pilot.pause()
    assert app.results == [True]


@pytest.mark.asyncio
async def test_enter_on_the_default_focus_cancels() -> None:
    app = _ModalHost()
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
    assert app.results == [False]


def test_every_power_action_of_the_managers_has_its_own_words() -> None:
    """An action missing from the tables would show its English name in every language."""
    for manager in (aws_manager, hetzner_manager, ovh_manager):
        assert {action for action, _ in manager._CONFIRM_POWER.values()} <= set(_WORDING)
        assert {text.in_progress for text in manager._POWER_TEXT.values()} <= set(_PROGRESS)
    asked = [spec for spec in server_actions._POWER_ACTION_SPECS.values() if spec["confirm"]]
    assert {spec["action"] for spec in asked} <= set(_WORDING)
