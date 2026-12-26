"""A screen that closes itself from background work never closes what covers it."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from textual.screen import ModalScreen, Screen
from textual.widgets import Select

from servonaut.screens._close_when_shown import CloseWhenShownMixin
from servonaut.screens._hetzner_floating_ip_dialogs import FloatingIPForm
from servonaut.screens._hetzner_receipt_acknowledgement import HetznerReceiptAcknowledgement
from servonaut.screens._hetzner_recovery_acknowledgement import (
    acknowledge_cloud_receipt,
    release_cloud_receipt,
)
from servonaut.screens._ssh_key_sources import VaultPublicKeyPickerModal
from servonaut.screens.aws_create import AWSCreateScreen
from servonaut.screens.bw_key_import import BwKeyImportModal
from servonaut.screens.bw_unlock_modal import BwUnlockModal
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.console import ConsoleScreen
from servonaut.screens.hetzner_create import HetznerCreateScreen
from servonaut.screens.hetzner_robot import HetznerRobotScreen
from servonaut.screens.hetzner_setup import HetznerSetupScreen
from servonaut.screens.memory_consent_modal import MemoryInjectionConsentModal
from servonaut.screens.memory_share import ShareInstanceScreen, _ShareAction
from servonaut.screens.ovh_cloud_create import OVHCloudCreateScreen
from servonaut.screens.ovh_setup import OVHSetupScreen
from servonaut.screens.settings.hetzner_robot import RobotAccountScreen
from servonaut.screens.ssh_ref_editor import SshRefEditorModal
from servonaut.screens.tool_confirm_modal import ToolConfirmModal
from servonaut.screens.vault_import_modal import VaultImportModal
from servonaut.services.bw_key_import import ScannedKey
from servonaut.services.bw_session_service import BwAuthState
from tests._async_bounds import wait_until
from tests.test_console_screen import SERVER, Factory, Host, open_console
from tests.test_workspace_cloud_managers import _CloudApp

Drive = Callable[[Screen], Awaitable[None]]


class _App(_CloudApp):
    """The real app and styles over an empty screen."""

    def __init__(self) -> None:
        super().__init__(Screen)

    def on_mount(self, event) -> None:
        event.prevent_default()
        self.push_screen(Screen())


class _Closing(CloseWhenShownMixin, ModalScreen):
    pass


async def _cover(app) -> tuple[ToolConfirmModal, list]:
    """Open an agent's question over whatever is shown."""
    answers: list = []
    dialog = ToolConfirmModal("run_command", {"command": "uptime"}, requester="Agent")
    app.push_screen(dialog, answers.append)
    await wait_until(lambda: app.screen is dialog and dialog.is_mounted)
    return dialog, answers


async def _closes_once_uncovered(app, screen, results: list, drive: Drive) -> None:
    below = app.screen_stack[:-1]
    dialog, answers = await _cover(app)
    await drive(screen)
    assert app.screen_stack == [*below, screen, dialog]
    assert results == [] and answers == []
    dialog.action_approve()
    await wait_until(lambda: app.screen_stack == below and bool(answers))
    assert answers == [True]


async def _delivered(app, results: list, count: int) -> None:
    """Result callbacks run a tick after the screen is gone."""
    await wait_until(lambda: len(results) >= count)
    await wait_until(lambda: app.screen_stack[-1].is_mounted)


async def _two_rounds(app, make: Callable[[], Screen], drive: Drive, expected: list) -> None:
    for _ in range(2):
        screen, results = make(), []
        app.push_screen(screen, results.append)
        await wait_until(lambda: app.screen is screen and screen.is_mounted)
        await _closes_once_uncovered(app, screen, results, drive)
        await _delivered(app, results, len(expected))
        assert results == expected


@pytest.mark.asyncio
async def test_on_top_it_closes_at_once_and_only_once() -> None:
    app = _App()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen, results = _Closing(), []
        app.push_screen(screen, results.append)
        await pilot.pause()
        depth = len(app.screen_stack)
        screen.dismiss_when_shown("done")
        screen.dismiss_when_shown("again")
        await pilot.pause()
        assert results == ["done"]
        assert len(app.screen_stack) == depth - 1


@pytest.mark.asyncio
async def test_asked_twice_under_a_dialog_it_still_closes_once() -> None:
    app = _App()
    async with app.run_test() as pilot:
        await pilot.pause()

        async def twice(screen) -> None:
            screen.dismiss_when_shown("done")
            screen.dismiss_when_shown("done")

        await _two_rounds(app, _Closing, twice, ["done"])


@pytest.mark.asyncio
async def test_a_screen_removed_while_waiting_closes_nothing_later() -> None:
    app = _App()
    async with app.run_test() as pilot:
        await pilot.pause()
        screen, results = _Closing(), []
        app.push_screen(screen, results.append)
        await pilot.pause()
        dialog, _ = await _cover(app)
        screen.dismiss_when_shown("late")
        app.pop_screen()
        app.pop_screen()
        other = ModalScreen()
        app.push_screen(other)
        await pilot.pause()
        assert app.screen is other and results == []
        assert dialog not in app.screen_stack and screen not in app.screen_stack


@pytest.mark.asyncio
async def test_the_app_can_quit_while_a_screen_waits() -> None:
    app = _App()
    results: list = []
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = _Closing()
        app.push_screen(screen, results.append)
        await pilot.pause()
        await _cover(app)
        screen.dismiss_when_shown("late")
        app.exit()
    assert results == []


def _fields(values: dict):
    """A ``query_one`` that answers the wizard's lookups with *values*."""

    def query_one(selector, *_):
        found = MagicMock()
        found.value = values.get(selector, "")
        found.cursor_row = 0
        found.account = ""  # the account picker
        found.disabled = False
        return found

    return query_one


async def _create_on_aws(screen) -> None:
    screen._regions = ["us-east-1"]
    screen._amis = [{"image_id": "ami-example", "name": "Linux"}]
    screen._instance_types = [{"instance_type": "small"}]
    screen._key_pairs = [{"key_name": "example-key"}]
    screen._subnets = [{"subnet_id": "subnet-example", "vpc_id": "vpc-example"}]
    screen._security_groups = [{"group_id": "sg-example", "vpc_id": "vpc-example"}]
    screen._refresh_instances_after_create = AsyncMock()
    app = screen.app
    app.aws_service.run_instances = AsyncMock(return_value=[{"id": "i-example"}])
    with patch.object(app, "push_screen_wait", AsyncMock(return_value=True)), patch.object(
        screen, "query_one", _fields({"#aws_input_name": "web-1"}),
    ):
        await screen._on_create()


async def _create_on_hetzner(screen) -> None:
    screen._server_types = [{"name": "small"}]
    screen._images = [{"id": 1, "name": "Linux"}]
    screen._locations = [{"name": "local"}]
    screen._ssh_keys = [{"id": 1, "name": "example-key"}]
    screen._refresh_instances_after_create = AsyncMock()
    app = screen.app
    app.hetzner_service.create_server = AsyncMock(return_value={"id": 7, "name": "web-1"})
    with patch.object(app, "push_screen_wait", AsyncMock(return_value=True)), patch.object(
        screen, "query_one",
        _fields({"#hetzner_input_name": "web-1", "#hetzner_create_placement_group": Select.NULL}),
    ):
        await screen._on_create()


async def _create_on_ovh(screen) -> None:
    screen._flavors = [{"id": "flavor-1", "name": "small"}]
    screen._images = [{"id": "image-1", "name": "Linux"}]
    screen._ssh_keys = [{"id": "key-1", "name": "example-key"}]
    screen._refresh_instances_after_create = AsyncMock()
    app = screen.app
    service = SimpleNamespace(create_instance=AsyncMock(return_value={"id": "server-1"}))
    values = {"#input_name": "web-1", "#input_region": "REGION1", "#input_project": "project-1"}
    with patch.object(app, "push_screen_wait", AsyncMock(return_value=True)), patch.object(
        screen, "query_one", _fields(values),
    ), patch.object(screen, "_cloud_service", MagicMock(return_value=service), create=True):
        app.ovh_cloud_service = service
        await screen._on_create()


@pytest.mark.asyncio
@pytest.mark.parametrize(("screen_type", "drive"), [
    (AWSCreateScreen, _create_on_aws),
    (HetznerCreateScreen, _create_on_hetzner),
    (OVHCloudCreateScreen, _create_on_ovh),
], ids=["aws", "hetzner", "ovh"])
async def test_a_create_wizard_closes_once_uncovered(screen_type, drive, monkeypatch) -> None:
    monkeypatch.setattr(screen_type, "on_mount", lambda self: None)
    app = _App()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await _two_rounds(app, screen_type, drive, [True])


@pytest.mark.asyncio
async def test_a_launch_from_an_image_closes_once_uncovered(monkeypatch) -> None:
    monkeypatch.setattr(HetznerCreateScreen, "on_mount", lambda self: None)
    app = _App()

    async def apply(screen) -> None:
        screen._refresh_instances_after_create = AsyncMock()
        write = SimpleNamespace(unresolved=False, result={"status": "success"})
        with patch(
            "servonaut.screens.hetzner_create.redact_write_result", return_value="Launched.",
        ):
            await screen._apply_clone_result(write)

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await _two_rounds(
            app,
            lambda: HetznerCreateScreen(source_image={"id": 1, "name": "snap", "status": "available"}),
            apply,
            [True],
        )


def _bitwarden(state: BwAuthState) -> MagicMock:
    return MagicMock(status=AsyncMock(return_value=state), unlock=AsyncMock())


@pytest.mark.asyncio
async def test_bitwarden_unlock_closes_once_uncovered() -> None:
    app = _App()

    async def unlock(screen) -> None:
        await wait_until(lambda: bool(screen.query("#bw_master_pw")))
        screen.query_one("#bw_master_pw").value = "example"
        await screen._do_unlock()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        make = lambda: BwUnlockModal(session_service=_bitwarden(BwAuthState.LOCKED))  # noqa: E731
        await _two_rounds(app, make, unlock, [True])


@pytest.mark.asyncio
async def test_an_already_unlocked_vault_closes_once_uncovered(monkeypatch) -> None:
    load = BwUnlockModal._load_state
    monkeypatch.setattr(BwUnlockModal, "on_mount", lambda self: None)
    app = _App()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        make = lambda: BwUnlockModal(session_service=_bitwarden(BwAuthState.UNLOCKED))  # noqa: E731
        await _two_rounds(app, make, load, [True])


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["_do_save", "_do_delete"])
async def test_the_ssh_reference_editor_closes_once_uncovered(action, monkeypatch) -> None:
    monkeypatch.setattr(SshRefEditorModal, "on_mount", lambda self: None)
    app = _App()
    instance = {"id": "i-123", "name": "web-1", "provider": "aws"}

    async def run(screen) -> None:
        screen.query_one("#item_id").value = "item-1"
        await getattr(screen, action)()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        app.bw_ssh_config_service = MagicMock(
            put_personal_instance_ref=AsyncMock(return_value={}),
            delete_personal_instance_ref=AsyncMock(return_value=True),
        )
        await _two_rounds(app, lambda: SshRefEditorModal(instance), run, [True])


@pytest.mark.asyncio
async def test_the_bitwarden_key_import_closes_once_uncovered(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(BwKeyImportModal, "on_mount", lambda self: None)
    app = _App()
    service = MagicMock(
        ensure_servonaut_folder=AsyncMock(return_value="folder-1"), sync_now=AsyncMock(),
    )

    async def import_keys(screen) -> None:
        screen._existing_ok = True
        screen._selected_indices = lambda: [0]
        screen._keys = []
        await screen._do_import()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        counts = {"imported": 0, "skipped": 0, "duplicates": 0, "failed": 0}
        make = lambda: BwKeyImportModal(tmp_path, session_service=service)  # noqa: E731
        await _two_rounds(app, make, import_keys, [counts])


@pytest.mark.asyncio
async def test_the_vault_key_import_closes_once_uncovered(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(VaultImportModal, "on_mount", lambda self: None)
    app = _App()
    service = MagicMock(stored_keys=AsyncMock(return_value={}), import_keys=AsyncMock(
        return_value={"item_id": "item-1", "name": "key", "public_fingerprint": "SHA256:local"},
    ))
    finished: list = []

    async def import_keys(screen) -> None:
        screen._source = "ssh"
        screen._existing_ok = True
        screen._local_keys = [
            ScannedKey(path=tmp_path / "id_ed25519", filename="id_ed25519", encrypted=False),
        ]
        screen._local_private_key = AsyncMock(return_value=bytearray(b"fixture"))
        screen._picker = lambda: SimpleNamespace(selected=[0])
        await screen._import_selected()
        finished.append(screen)

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        for _ in range(2):
            screen, results = VaultImportModal(service, "vault-1", tmp_path), []
            app.push_screen(screen, results.append)
            await wait_until(lambda: app.screen is screen and screen.is_mounted)
            await _closes_once_uncovered(app, screen, results, import_keys)
            await _delivered(app, results, 1)
            assert [result["imported"] for result in results] == [1]
        assert len(finished) == 2


@pytest.mark.asyncio
async def test_the_vault_public_key_picker_closes_once_uncovered(monkeypatch) -> None:
    monkeypatch.setattr(VaultPublicKeyPickerModal, "on_mount", lambda self: None)
    app = _App()
    picked = {"name": "key", "public_key": "ssh-ed25519 AAAA fixture"}

    async def fetch(screen) -> None:
        screen._service = lambda: MagicMock(get_ssh_public_key=AsyncMock(return_value=picked))
        await screen._fetch_and_dismiss("vault-1", "item-1").wait()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await _two_rounds(app, VaultPublicKeyPickerModal, fetch, [picked])


@pytest.mark.asyncio
@pytest.mark.parametrize(("screen_type", "setup", "install"), [
    (HetznerSetupScreen, "_ensure_hetzner_ready", "_install_hcloud_if_needed"),
    (OVHSetupScreen, "_ensure_ovh_ready", "_install_ovh_if_needed"),
], ids=["hetzner", "ovh"])
async def test_a_provider_setup_leaves_once_uncovered(screen_type, setup, install) -> None:
    app = _App()

    async def finish(screen) -> None:
        setattr(screen, install, AsyncMock(return_value=False))
        await getattr(screen, setup)()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        # Left with pop_screen, which runs no result callback.
        await _two_rounds(app, screen_type, finish, [])


@pytest.mark.asyncio
async def test_sharing_a_server_leaves_once_uncovered(monkeypatch) -> None:
    monkeypatch.setattr(ShareInstanceScreen, "on_mount", lambda self: None)
    app = _App()

    async def share(screen) -> None:
        await screen._do_share(_ShareAction("team-1", "i-123", "member", None))

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        app.team_memory_service = MagicMock(
            list_team_member_keys=AsyncMock(return_value=[]),
            share_instance=AsyncMock(return_value=SimpleNamespace(pending_recipients=[])),
        )
        instance = {"id": "i-123", "name": "web-1", "provider": "aws"}
        await _two_rounds(app, lambda: ShareInstanceScreen(instance), share, [])


@pytest.mark.asyncio
async def test_the_console_keeps_the_escape_and_leaves_once_uncovered() -> None:
    app = Host(Factory(lambda c: {"ended": False}))
    async with app.run_test(size=(160, 50)) as pilot:
        for again in (False, True):
            if again:
                app.push_screen(ConsoleScreen(dict(SERVER), stream_factory=app.factory))
            screen = await open_console(app, pilot)
            await _closes_once_uncovered(app, screen, [], lambda shown: shown._leave())


@pytest.mark.asyncio
@pytest.mark.parametrize("ask_provider", [release_cloud_receipt, acknowledge_cloud_receipt])
async def test_a_receipt_question_dropped_by_demo_mode_closes_once_uncovered(ask_provider) -> None:
    app = _App()
    review = {"confirmation_target": "release", "release": {}}
    service = SimpleNamespace(
        prepare_cloud_recovery_release=AsyncMock(return_value=review),
        prepare_cloud_recovery_acknowledgement=AsyncMock(return_value=review),
        release_cloud_recovery=AsyncMock(),
        acknowledge_cloud_recovery=AsyncMock(),
    )
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        for _ in range(2):
            app.demo_mode = False
            outcome: list = []

            async def ask() -> None:
                outcome.append(await ask_provider(
                    app.screen, service, "clone", "web-1", "marker", lambda: True,
                ))

            app.run_worker(ask())
            await wait_until(
                lambda: isinstance(app.screen, ConfirmActionScreen) and app.screen.is_mounted,
            )

            async def switch_demo_on(shown) -> None:
                app.demo_mode = True
                shown.refresh_after_demo_toggle()

            await _closes_once_uncovered(app, app.screen, outcome, switch_demo_on)
            await _delivered(app, outcome, 1)
            assert outcome == [None]
        service.release_cloud_recovery.assert_not_awaited()
        service.acknowledge_cloud_recovery.assert_not_awaited()


@pytest.mark.asyncio
async def test_an_expired_consent_question_closes_at_once() -> None:
    app = _App()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        for _ in range(2):
            below, results = app.screen_stack[:], []
            dialog = MemoryInjectionConsentModal()
            app.push_screen(dialog, results.append)
            await wait_until(lambda: app.screen is dialog and dialog.is_mounted)
            dialog.expire()
            await _delivered(app, results, 1)
            assert results == [None] and app.screen_stack == below


@pytest.mark.asyncio
async def test_an_expired_consent_question_closes_once_uncovered() -> None:
    app = _App()

    async def expire(dialog) -> None:
        dialog.expire()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await _two_rounds(app, MemoryInjectionConsentModal, expire, [None])


_RECEIPT = {
    "account": "", "operation": "clone", "target": "web-1", "marker": "marker",
    "confirmation_target": "release",
}


def _robot_question(method: str) -> Screen:
    server = {"name": "db-1", "primary_ipv4": "10.0.0.7", "ips": []}
    return HetznerRobotScreen._reset_confirmation(
        {"server": server, "server_number": 7, "account": "main", "method": method},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "make, closed_with",
    [
        (lambda: FloatingIPForm("", "allocate", []), None),
        (lambda: HetznerReceiptAcknowledgement(_RECEIPT), False),
        (lambda: _robot_question("software"), False),
        (lambda: _robot_question("hardware"), False),
        (lambda: RobotAccountScreen(None), None),
    ],
    ids=["floating-ip", "receipt", "robot-software-reset", "robot-hardware-reset", "robot-account"],
)
async def test_demo_mode_closes_a_covered_screen_once_it_is_uncovered(make, closed_with) -> None:
    app = _App()

    async def switch_demo_on(screen) -> None:
        app.demo_mode = True
        screen.refresh_after_demo_toggle()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        for _ in range(2):
            app.demo_mode = False
            screen, results = make(), []
            app.push_screen(screen, results.append)
            await wait_until(lambda: app.screen is screen and screen.is_mounted)
            await _closes_once_uncovered(app, screen, results, switch_demo_on)
            await _delivered(app, results, 1)
            assert results == [closed_with]


async def _update_from_the_sidebar(app) -> MagicMock:
    """The update worker on an installation that is managed in Settings."""
    with patch("servonaut.updates.layout.UpdateLayout.detect", return_value=object()), \
            patch.object(app, "open_settings_screen") as open_settings:
        await app._do_update()
    return open_settings


@pytest.mark.asyncio
async def test_the_update_worker_leaves_a_question_on_screen() -> None:
    app = _App()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        dialog, answers = await _cover(app)
        with patch.object(app, "notify") as notify:
            open_settings = await _update_from_the_sidebar(app)
        open_settings.assert_not_called()
        notify.assert_called_once()
        assert app.screen is dialog and answers == []


@pytest.mark.asyncio
async def test_the_update_worker_opens_settings_when_nothing_is_asked() -> None:
    app = _App()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        open_settings = await _update_from_the_sidebar(app)
        open_settings.assert_called_once_with("updates")
