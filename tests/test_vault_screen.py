"""Small structural tests for the vault TUI surface."""
from __future__ import annotations

import asyncio
import logging
from html import unescape
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from types import SimpleNamespace
from textual.app import App, ComposeResult
from textual.containers import VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, DataTable, Select, Static

from servonaut.screens.ca import CaScreen
from servonaut.screens.vault import (
    VaultImportedReferenceModal,
    VaultPendingDeviceModal,
    VaultRecoveryConfirmModal,
    VaultScreen,
    show_pending_device,
)
from servonaut.services.api_client import APIError, ClientUpdateRequiredError, FeatureDisabledError
from servonaut.services.vault.errors import SSH_CA_SWITCHED_OFF
from servonaut.styles import CSS_FILES
from servonaut.services.vault.reset_impact import ResetImpact
from servonaut.widgets.action_button import ActionButton
from tests.format2_position import SWITCHED_ON
from tests._async_bounds import wait_for_layout, wait_until

def test_vault_screen_exposes_safe_metadata_actions() -> None:
    actions = {binding.action for binding in VaultScreen.BINDINGS}

    assert {"back", "refresh", "reveal", "exposures"}.issubset(actions)


def test_vault_screen_rotates_exposures_with_per_host_results() -> None:
    source = Path("src/servonaut/screens/vault.py").read_text()

    assert '"rotate_ssh_key"' in source
    assert 'table.add_columns(tr("Server"), tr("Status"), tr("Detail"))' in source
    assert '"ROTATE"' in source


def test_vault_screen_uses_verified_device_callbacks_and_reset_polling() -> None:
    source = Path("src/servonaut/screens/vault.py").read_text()

    assert "async def show_pending_device" in source
    assert "VaultPendingDeviceModal(device)" in source
    assert '"drain_device_pending_events"' in source
    assert '"poll_reset_identity"' in source
    assert '"approval_poll_delay"' in source


class _VaultStatusService:
    def __init__(self, *, remote_identity, local_identity=None, unlock=False, unlock_error=False) -> None:
        self._status = {"remote": {"identity": remote_identity}, "local_identity": local_identity}
        self._unlock = unlock
        self._unlock_error = unlock_error
        self.list_calls = 0
        self.device_calls = 0

    async def status(self):
        return self._status

    def unlock_existing_identity(self):
        if self._unlock_error:
            raise RuntimeError("custody detail must not render")
        return self._unlock

    async def list_vaults(self):
        self.list_calls += 1
        return []

    async def list_devices(self):
        self.device_calls += 1
        return []


class _VaultHost(App):
    def __init__(self, service) -> None:
        self.vault_command_service = service
        self.vault_available = True
        super().__init__()

    def on_mount(self) -> None:
        self.push_screen(VaultScreen())


class _StyledVaultHost(_VaultHost):
    """Load product styles so compact-layout geometry is tested as users see it."""

    CSS_PATH = CSS_FILES


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["status", "list_vaults"])
async def test_proxy_426_keeps_ordinary_vault_screen_error(proxy_426, endpoint) -> None:
    service = _VaultStatusService(remote_identity={}, local_identity="local")
    setattr(service, endpoint, AsyncMock(side_effect=proxy_426))
    app = _VaultHost(service)

    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        await wait_until(lambda: "HTTP 426" in screen._status_raw)
        assert screen._identity_state == "unverified"
        assert screen._status_raw.startswith("Could not ")
        assert "Update Servonaut" not in screen._status_raw


@pytest.mark.asyncio
@pytest.mark.parametrize("endpoint", ["status", "list_vaults"])
async def test_vault_version_refusal_explains_why_keyboard_actions_are_disabled(endpoint) -> None:
    service = _VaultStatusService(remote_identity={}, local_identity="local")
    setattr(service, endpoint, AsyncMock(side_effect=ClientUpdateRequiredError(
        details={"minimum_version": "99.0.0"},
    )))
    app = _StyledVaultHost(service)
    app.notify = Mock()

    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "update_required" and not screen._busy_work)
        assert "Update to 99.0.0" in screen._status_raw
        assert screen.has_class("-update-required")
        assert not screen.query_one("#vault_workspace").display
        await pilot.press("d", "i", "g", "e", "v")
        assert [call.args[0] for call in app.notify.call_args_list] == [
            "Update Servonaut to use this Vault action.",
        ] * 5


@pytest.mark.asyncio
async def test_vault_status_expands_when_visible_status_becomes_multiline() -> None:
    app = _StyledVaultHost(_VaultStatusService(remote_identity=None))

    async with app.run_test(size=(80, 24)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "first_user" and not screen._busy_work)
        status = screen.query_one("#vault_status", Static)
        screen._status("Checking Vault…")
        await pilot.pause()
        short_height = status.region.height

        screen._status("Update Servonaut to regain access to the Vault. " * 3 + "Last instruction")
        await pilot.pause()
        assert status.region.height > short_height
        assert "Last" in unescape(app.export_screenshot(simplify=True))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("size", "remote_identity", "expected", "enabled"),
    [
        ((160, 50), None, "No vault identity exists yet", {"vault_setup"}),
        ((70, 30), {"identity_id": "remote-only"}, "Your vault identity is not on this computer", {"vault_recover", "vault_add_device"}),
    ],
)
async def test_status_first_vault_flow_only_enables_safe_next_action(
    size, remote_identity, expected, enabled,
) -> None:
    service = _VaultStatusService(remote_identity=remote_identity)
    app = _VaultHost(service)

    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, VaultScreen)
        assert expected in str(screen.query_one("#vault_status", Static).render())
        assert service.list_calls == 0
        screen.action_devices()
        await pilot.pause()
        assert service.device_calls == 0
        action_ids = set(VaultScreen._READY_ACTIONS) | {"vault_setup", "vault_recover", "vault_add_device"}
        for button_id in action_ids:
            assert screen.query_one(f"#{button_id}", Button).disabled is (button_id not in enabled)


@pytest.mark.asyncio
async def test_locked_or_foreign_custody_does_not_become_a_first_user() -> None:
    service = _VaultStatusService(remote_identity=None, unlock_error=True)
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, VaultScreen)
        status = str(screen.query_one("#vault_status", Static).render())
        assert "could not be unlocked" in status
        assert "custody detail" not in status
        assert service.list_calls == 0
        for button_id in set(VaultScreen._READY_ACTIONS) | {"vault_setup", "vault_recover", "vault_add_device"}:
            assert screen.query_one(f"#{button_id}", Button).disabled


@pytest.mark.asyncio
async def test_a_vault_unlocked_by_the_refresh_is_not_described_as_locked() -> None:
    class _LockedAtFirst(_VaultStatusService):
        def unlock_existing_identity(self):
            self._status = {**self._status, "local_identity": "local-fingerprint"}
            return True

    service = _LockedAtFirst(remote_identity={"identity_id": "remote", "trust_status": "confirmed"})
    app = _VaultHost(service)
    async with app.run_test() as pilot:
        await wait_until(lambda: service.list_calls and "fingerprint" in app.screen._status_raw)
        await app.workers.wait_for_complete()

        text = app.screen._status_raw
        assert "local-fingerprint" in text
        assert "another device" not in text and "not enrolled" not in text


@pytest.mark.asyncio
async def test_unlocked_local_identity_is_the_only_state_that_reads_vaults() -> None:
    service = _VaultStatusService(remote_identity={"identity_id": "remote"}, local_identity="local-fingerprint")
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, VaultScreen)
        assert "Identity fingerprint: local-fingerprint" in str(screen.query_one("#vault_status", Static).render())
        assert service.list_calls == 1
        assert not screen.query_one("#vault_items", Button).disabled
        assert screen.query_one("#vault_setup", Button).disabled
        assert screen.query_one("#vault_recover", Button).disabled


@pytest.mark.asyncio
async def test_narrow_vault_keeps_metadata_visible_and_scrolls_clear_actions() -> None:
    class DelayedService(_VaultStatusService):
        def __init__(self) -> None:
            super().__init__(remote_identity={"identity_id": "remote"}, local_identity="local-fingerprint")
            self.metadata_requested = asyncio.Event()
            self.release_metadata = asyncio.Event()

        async def list_vaults(self):
            self.metadata_requested.set()
            await self.release_metadata.wait()
            return [{
                "name": "Narrow metadata vault",
                "kind": "personal",
                "vault_id": "vault-narrow",
                "counts": {"items": 1, "open_exposures": 0},
            }]

    service = DelayedService()
    app = _StyledVaultHost(service)

    async with app.run_test(size=(100, 30)) as pilot:
        await asyncio.wait_for(service.metadata_requested.wait(), timeout=10)
        service.release_metadata.set()
        table = app.screen.query_one("#vault_table", DataTable)
        await wait_until(lambda: (
            table.row_count == 1 and table.display
            and table.region.width > 0 and table.region.height > 0
            and not app.screen._busy_work
        ))

        screen = app.screen
        assert isinstance(screen, VaultScreen)
        assert screen.has_class("-content-narrow") and screen.has_class("-short")
        assert table.region.height >= 7
        await pilot.pause()
        screenshot = unescape(app.export_screenshot(simplify=True))
        assert "Name" in screenshot
        assert all(fragment in screenshot for fragment in ("Narrow", "metadata", "vault"))

        action_scroll = screen.query_one("#vault_action_scroll", VerticalScroll)
        assert action_scroll.region.height <= 10
        assert screen.query_one("#vault_rotate_exposure", ActionButton).words == "Rotate exposed SSH key"
        assert screen.query_one("#vault_rotate", ActionButton).words == (
            "Change vault key" if SWITCHED_ON else "Rotate vault key")

        first = screen.query_one("#vault_refresh", Button)
        last = screen.query_one("#vault_rotate", Button)
        first.focus()
        for _ in range(len(screen.focus_chain) + 1):
            if last.has_focus:
                break
            await pilot.press("tab")
        assert last.has_focus
        await wait_until(lambda: action_scroll.region.contains_region(last.region))
        assert action_scroll.scroll_y > 0
        # The screen maps widgets to cells on its next refresh after the scroll,
        # so on a busy machine the scroll container is still what sits there.
        await wait_until(lambda: app.get_widget_at(*last.content_region.center)[0] is last)


@pytest.mark.asyncio
async def test_import_refreshes_selected_vault_counts_before_bitwarden_binding_offer() -> None:
    class DelayedImportService(_VaultStatusService):
        def __init__(self) -> None:
            super().__init__(remote_identity={"identity_id": "remote"}, local_identity="local-fingerprint")
            self.refresh_requested = asyncio.Event()
            self.release_refresh = asyncio.Event()

        async def others_can_read(self, vault_id):
            return True

        async def list_vaults(self):
            self.list_calls += 1
            if self.list_calls == 1:
                return [
                    {"name": "Other vault", "kind": "personal", "vault_id": "vault-other", "counts": {"items": 0, "open_exposures": 0}},
                    {"name": "Imported vault", "kind": "team", "vault_id": "vault-imported", "counts": {"items": 0, "open_exposures": 0}},
                ]
            self.refresh_requested.set()
            await self.release_refresh.wait()
            return [
                {"name": "Other vault", "kind": "personal", "vault_id": "vault-other", "counts": {"items": 0, "open_exposures": 0}},
                {"name": "Imported vault", "kind": "team", "vault_id": "vault-imported", "counts": {"items": 2, "open_exposures": 0}},
            ]

    service = DelayedImportService()
    app = _StyledVaultHost(service)

    async with app.run_test(size=(100, 30)) as pilot:
        table = app.screen.query_one("#vault_table", DataTable)
        await wait_until(lambda: table.row_count == 2)
        table.move_cursor(row=1)
        screen = app.screen
        assert isinstance(screen, VaultScreen)
        offered = AsyncMock()
        screen._offer_imported_bitwarden_binding = offered
        modal_callback = {}
        app.push_screen = lambda _modal, callback: modal_callback.setdefault("imported", callback)
        screen.action_import()
        await wait_until(lambda: "imported" in modal_callback and not screen._busy_work)
        modal_callback["imported"]({
            "imported": 2,
            "failed": 0,
            "references": [{"source": "bitwarden", "vault_item_id": "item-1", "source_ref": "bw-1"}],
        })
        await asyncio.wait_for(service.refresh_requested.wait(), timeout=10)
        service.release_refresh.set()
        await wait_until(lambda: table.cursor_row == 1 and offered.await_count == 1)

        assert screen._selected_vault_id == "vault-imported"
        assert "2 imported, 0 failed" in str(screen.query_one("#vault_status", Static).render())
        assert "2" in str(table.get_row_at(1))
        offered.assert_awaited_once_with("vault-imported", [{"source": "bitwarden", "vault_item_id": "item-1", "source_ref": "bw-1"}])


@pytest.mark.asyncio
async def test_setup_result_is_purposeful_metadata_not_raw_identity_payload() -> None:
    class Service(_OnboardingService):
        def __init__(self) -> None:
            super().__init__(trust="pending_confirmation")
            self.enrolled = False

        async def status(self):
            if not self.enrolled:
                return {"remote": {"identity": None}, "local_identity": None}
            return await super().status()

        async def setup(self, **_kwargs):
            self.enrolled = True
            return {"identity": {"identity_id": "not-for-status", "sig_public_key": "public-data"},
                    "confirmation": {"state": "pending_confirmation"}}

    app = _VaultHost(Service())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        assert isinstance(screen, VaultScreen)
        await wait_until(lambda: "No vault identity exists yet" in _status_text(screen))
        await screen._setup(lambda _key: True)
        status = _status_text(screen)
        # Setup goes straight on to the next step instead of asking for a refresh.
        assert status.startswith("Check your e-mail.")
        assert "not-for-status" not in status
        # The vault actions wait for the confirmed identity instead of being refused.
        assert screen._identity_state == "confirming"
        assert screen.query_one("#vault_items", Button).disabled


@pytest.mark.asyncio
async def test_a_failed_setup_is_logged_with_its_cause(caplog) -> None:
    """The toast names only the error type; the log keeps the cause."""
    class Service(_VaultStatusService):
        async def setup(self, **_kwargs):
            raise ValueError("invalid device platform")

    app = _VaultHost(Service(remote_identity=None))
    async with app.run_test(size=(160, 50)):
        screen = app.screen
        assert isinstance(screen, VaultScreen)
        await wait_until(lambda: "No vault identity exists yet" in _status_text(screen))
        with caplog.at_level(logging.WARNING, logger="servonaut.screens.vault"):
            await screen._setup(lambda _key: True)

    [record] = [record for record in caplog.records if record.name == "servonaut.screens.vault"]
    assert record.getMessage() == "Vault setup failed"
    assert record.exc_info is not None
    assert str(record.exc_info[1]) == "invalid device platform"

@pytest.mark.asyncio
async def test_demo_toggle_redraws_cached_vault_metadata_without_fetching_again() -> None:
    class Redactor:
        def scrub_stream(self, _text: str) -> str:
            return "redacted"

    service = _VaultStatusService(remote_identity={"identity_id": "remote"}, local_identity="local")
    service.list_vaults = AsyncMock(return_value=[{"name": "private-vault-name", "kind": "personal", "vault_id": "vault-private", "counts": {}}])
    app = _VaultHost(service)
    app.demo_mode = False
    app.redaction_service = Redactor()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, VaultScreen)
        assert "private-vault-name" in str(screen.query_one("#vault_table", DataTable).get_row_at(0))
        app.demo_mode = True
        screen.refresh_after_demo_toggle()
        assert "private-vault-name" not in str(screen.query_one("#vault_table", DataTable).get_row_at(0))
        assert "redacted" in str(screen.query_one("#vault_table", DataTable).get_row_at(0))
        assert service.list_vaults.await_count == 1


@pytest.mark.asyncio
async def test_demo_mode_redacts_ca_status_and_repaints_cached_value() -> None:
    class Redactor:
        def scrub_stream(self, _text: str) -> str:
            return "redacted CA status"

    class Service:
        async def ca_status(self, *, team: str):
            assert team == "private-team"
            return {"enabled": True, "user_ca_fingerprint": "SHA256:private-ca-host"}

    class Host(App):
        demo_mode = True
        redaction_service = Redactor()
        vault_command_service = Service()

        def on_mount(self) -> None:
            self.push_screen(CaScreen())

    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, CaScreen)
        await screen._load("private-team")
        rendered = str(screen.query_one("#ca_status", Static).render())
        assert "private-ca-host" not in rendered
        assert "redacted CA status" in rendered
        app.demo_mode = False
        screen.refresh_after_demo_toggle()
        assert "private-ca-host" in str(screen.query_one("#ca_status", Static).render())


_CA_ACTIONS = ("#ca_audit", "#ca_enroll", "#ca_krl", "#ca_break_glass_scan")


class _SwitchableCaService:
    """CA calls answered the way a service without SSH certificates answers, for the teams in ``switched_off``."""

    def __init__(self) -> None:
        self.switched_off = {"ops"}
        self.audits = 0

    def _refuse(self, team: str) -> None:
        if team in self.switched_off:
            raise FeatureDisabledError(
                code="feature_disabled", message="server text", status=503, details={"feature": "ssh_ca"},
            )

    async def team_choices(self):
        return [{"slug": "ops", "label": "Ops (ops)"}, {"slug": "platform", "label": "Platform (platform)"}]

    async def shared_server_choices(self, *, team: str):
        return [{"server_id": f"{team}-web", "label": "web-1"}]

    async def ca_status(self, *, team: str):
        self._refuse(team)
        return {"enabled": True, "user_ca_fingerprint": f"SHA256:{team}-user-ca"}

    async def ca_audit(self, *, team: str):
        self.audits += 1
        self._refuse(team)
        return {"ok": True}


class _CaHost(App):
    CSS_PATH = CSS_FILES

    def __init__(self, service: _SwitchableCaService) -> None:
        super().__init__()
        self.vault_command_service = service
        self.notes: list[tuple[str, dict]] = []

    def notify(self, message: str, **kwargs) -> None:
        self.notes.append((message, kwargs))

    def on_mount(self) -> None:
        self.push_screen(CaScreen())


def _ca_actions_disabled(screen: Screen) -> list[bool]:
    return [screen.query_one(selector, Button).disabled for selector in _CA_ACTIONS]


async def _ca_team_picker(screen: Screen) -> Select:
    """The CA screen's team picker once its teams have loaded."""
    team = screen.query_one("#ca_team", Select)
    await wait_until(lambda: not team.disabled)
    return team


async def _ca_team_options_loaded(pilot, screen: Screen) -> None:
    """Wait until the chosen team's server and break-glass pickers are filled and the layout settles."""
    pickers = [screen.query_one(selector, Select) for selector in ("#ca_server", "#ca_break_glass")]
    await wait_until(lambda: not any("Loading" in picker.prompt for picker in pickers))
    await pilot.pause()  # a guidance line may have moved the buttons


async def _ca_click(pilot, selector: str) -> None:
    """Reveal and hit the actual styled CA action before waiting for its result."""
    button = pilot.app.screen.query_one(selector, Button)
    await wait_until(lambda: not button.has_class("-active"))
    button.scroll_visible(animate=False, immediate=True)
    await pilot.pause()
    assert button.region.width > 0 and button.region.height > 0
    assert pilot.app.screen.region.contains_region(button.region)
    assert pilot.app.get_widget_at(*button.region.center)[0] is button
    assert await pilot.click(
        button, offset=(button.region.width // 2, button.region.height // 2),
    )


@pytest.mark.asyncio
async def test_switched_off_certificates_are_explained_and_hold_back_ca_actions() -> None:
    service = _SwitchableCaService()
    app = _CaHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        assert isinstance(screen, CaScreen)
        status = screen.query_one("#ca_status", Static)
        (await _ca_team_picker(screen)).value = "ops"  # choosing a team loads its CA status
        await wait_until(lambda: "switched off" in str(status.render()))
        await _ca_team_options_loaded(pilot, screen)

        assert str(status.render()) == SSH_CA_SWITCHED_OFF
        assert "Could not load" not in str(status.render())
        assert _ca_actions_disabled(screen) == [True, True, True, True]
        assert screen.query_one("#ca_refresh", Button).disabled is False
        assert app.notes == []

        await _ca_click(pilot, "#ca_audit")
        await pilot.pause()
        assert service.audits == 0

        service.switched_off.clear()
        await _ca_click(pilot, "#ca_refresh")
        await wait_until(lambda: "SSH certificates are on" in str(status.render()))
        await _ca_team_options_loaded(pilot, screen)
        assert _ca_actions_disabled(screen) == [False, False, False, False]


@pytest.mark.asyncio
async def test_another_team_offers_the_ca_actions_again() -> None:
    app = _CaHost(_SwitchableCaService())
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        status = screen.query_one("#ca_status", Static)
        team = await _ca_team_picker(screen)
        team.value = "ops"
        await wait_until(lambda: _ca_actions_disabled(screen) == [True, True, True, True])

        team.value = "platform"
        await wait_until(lambda: "SHA256:platform-user-ca" in str(status.render()))
        await _ca_team_options_loaded(pilot, screen)
        assert _ca_actions_disabled(screen) == [False, False, False, False]


@pytest.mark.asyncio
async def test_an_action_that_meets_switched_off_certificates_informs_instead_of_failing() -> None:
    service = _SwitchableCaService()
    app = _CaHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        status = screen.query_one("#ca_status", Static)
        (await _ca_team_picker(screen)).value = "platform"
        await wait_until(lambda: "SHA256:platform-user-ca" in str(status.render()))
        await _ca_team_options_loaded(pilot, screen)
        service.switched_off.add("platform")  # switched off after the status was read
        await _ca_click(pilot, "#ca_audit")
        await wait_until(lambda: bool(app.notes))

        assert service.audits == 1
        assert app.notes == [(SSH_CA_SWITCHED_OFF, {"severity": "information", "markup": False})]
        assert str(screen.query_one("#ca_status", Static).render()) == SSH_CA_SWITCHED_OFF
        assert _ca_actions_disabled(screen) == [True, True, True, True]


@pytest.mark.asyncio
async def test_other_ca_action_failures_still_notify_an_error() -> None:
    class Service(_SwitchableCaService):
        async def ca_audit(self, *, team: str):
            raise APIError(code="ssh_ca_unavailable", message="server text", status=503)

    service = Service()
    service.switched_off.clear()
    app = _CaHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        (await _ca_team_picker(screen)).value = "ops"
        await wait_until(lambda: "SSH certificates are on" in str(screen.query_one("#ca_status", Static).render()))
        await _ca_team_options_loaded(pilot, screen)
        await screen._audit("ops")

        [(message, kwargs)] = app.notes
        assert message.startswith("CA audit failed (the Servonaut service cannot issue SSH certificates")
        assert kwargs == {"severity": "error", "markup": False}
        assert _ca_actions_disabled(screen) == [False, False, False, False]


async def _click_once_laid_out(pilot, selector: str) -> None:
    """Click a button on a dialog that was just pushed, once it has its place.

    Before the first layout the button has no region, and a click there lands
    on the top-left corner: the header's command-palette icon.
    """

    def laid_out() -> bool:
        buttons = pilot.app.screen.query(selector)
        return bool(buttons) and buttons.first().region.area > 0

    await wait_until(laid_out)
    await pilot.click(selector)


@pytest.mark.asyncio
async def test_pending_device_modal_is_presented_while_fleet_is_active() -> None:
    class FleetScreen(Screen):
        def compose(self) -> ComposeResult:
            yield Static("Fleet", id="fleet_label")

    class Host(App):
        def on_mount(self) -> None:
            self.push_screen(FleetScreen())

    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, FleetScreen)
        presenter = asyncio.create_task(
            show_pending_device(
                app,
                object(),
                {"device_id": "device-1", "name": "New laptop", "platform": "linux"},
            )
        )
        await pilot.pause()
        assert isinstance(app.screen, VaultPendingDeviceModal)
        await _click_once_laid_out(pilot, "#vault_pending_device_later")
        await presenter
        assert isinstance(app.screen, FleetScreen)


@pytest.mark.asyncio
async def test_imported_bitwarden_reference_requires_explicit_tui_selection() -> None:
    reference = {"vault_item_id": "vault-item-1", "source_ref": "bitwarden-item-1"}

    class Host(App):
        selected = None

        def on_mount(self) -> None:
            self.run_worker(self.choose())

        async def choose(self) -> None:
            self.selected = await self.push_screen_wait(VaultImportedReferenceModal([reference]))

    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, VaultImportedReferenceModal)
        await _click_once_laid_out(pilot, "#vault_import_bind_continue")
        await pilot.pause()
        assert app.selected == reference


def test_ca_screen_exposes_refresh() -> None:
    actions = {binding.action for binding in CaScreen.BINDINGS}

    assert {"back", "refresh"}.issubset(actions)


def test_native_server_action_passes_public_identity_file() -> None:
    source = Path("src/servonaut/screens/server_actions.py").read_text()

    assert 'identity_file=getattr(resolved, "identity_file", None)' in source
    assert 'not getattr(resolved, "identity_file", None)' in source
    assert '"servonaut_vault": "Servonaut Vault"' in source


def test_recovery_modal_challenges_only_secret_groups(monkeypatch) -> None:
    candidate_indices: list[int] = []

    def sample(_self, population, _count):
        candidate_indices.extend(population)
        return [1, 2]

    monkeypatch.setattr("servonaut.screens.vault.secrets.SystemRandom.sample", sample)

    modal = VaultRecoveryConfirmModal("SVRK1-ABCDE-FGHIJ")

    assert candidate_indices == [1, 2]
    assert modal._checks == [1, 2]


def test_recovery_modal_requires_two_secret_groups() -> None:
    assert VaultRecoveryConfirmModal("SVRK1-ABCDE")._checks == []


def test_rotation_summary_says_what_happened_to_the_exposure() -> None:
    from servonaut.screens.vault import _rotation_summary

    assert _rotation_summary({"resolved": ["e-1"], "needs_owner": False, "failed": []}).endswith(
        "1 exposure resolved as rotated."
    )
    assert "Ask an owner or admin to resolve the exposure." in _rotation_summary(
        {"resolved": [], "needs_owner": True, "failed": []}
    )
    assert "could not be marked resolved (HTTP 500)" in _rotation_summary(
        {"resolved": [], "needs_owner": False, "failed": [{"exposure_id": "e-1", "reason": "HTTP 500"}]}
    )
    assert _rotation_summary(None) == "SSH key rotation completed on all selected hosts."


@pytest.mark.asyncio
async def test_exposure_table_notes_a_key_replaced_in_the_vault() -> None:
    class Service(_VaultStatusService):
        async def list_exposures(self, *, vault_id):
            return {"data": [
                {"exposure_id": "e-1", "item_id": "i", "subject": {"user_id": 77, "display_name": "Sam Roe"}, "reason": "member_removed", "key_replaced": True},
                {"exposure_id": "e-2", "item_id": "j", "subject": {"user_id": 77, "display_name": "Sam Roe"}, "reason": "member_removed", "key_replaced": False},
            ]}

    service = Service(remote_identity={"identity_id": "remote"}, local_identity="local-fingerprint")
    app = _VaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: "Identity fingerprint" in str(screen.query_one("#vault_status", Static).render()))
        screen._selected_vault_id = "vault-1"
        await screen._load_exposures()
        table = screen.query_one("#vault_table", DataTable)
        rows = [table.get_row_at(index) for index in range(table.row_count)]

    assert rows[0][2] == "Key replaced in vault; old key may still be on servers"
    assert rows[1][2] == ""


class _OnboardingService:
    """A signed-in user with a local identity, for the onboarding steps."""

    def __init__(self, *, trust="confirmed", vaults=None, can_create_personal=True, options=None, confirm_state="confirmed"):
        self.trust = trust
        self.vaults = list(vaults or [])
        self.can_create = can_create_personal
        self.options = list(options if options is not None else [{"team": None, "label": "Personal vault"}])
        self.confirm_state = confirm_state
        self.created: list[dict] = []
        self.item_calls = 0

    async def status(self):
        return {"remote": {"identity": {"identity_id": "i", "trust_status": self.trust}},
                "local_identity": "local-fingerprint", "fingerprint": "local-fingerprint"}

    async def list_vaults(self):
        return list(self.vaults)

    def can_create_personal_vault(self):
        return self.can_create

    async def reset_impact(self, reason=None):
        return ResetImpact()

    async def confirm_identity(self):
        if self.confirm_state == "confirmed":
            self.trust = "confirmed"
        return {"confirmation": {"state": self.confirm_state, "expires_at": None}}

    async def creatable_vaults(self, *, vaults):
        return list(self.options)

    async def create_vault(self, *, team, name, grant_policy):
        self.created.append({"team": team, "name": name, "grant_policy": grant_policy})
        self.vaults.append({"vault_id": "v-new", "kind": "personal", "name": "Personal", "my_role": "owner",
                            "my_grant": {"version": 1}, "counts": {"items": 0, "open_exposures": 0}})
        return self.vaults[-1]

    async def list_items(self, **_kwargs):
        self.item_calls += 1
        return {"data": []}


def _status_text(screen) -> str:
    return str(screen.query_one("#vault_status", Static).render())


class _WaitingHost(_VaultHost):
    """A signed-in member whose identity waits for its e-mailed link."""

    def __init__(self, service, *, check_seconds: float = 30.0) -> None:
        super().__init__(service)
        self.auth_service = SimpleNamespace(
            account_email="member@example.com", is_authenticated=True, has_feature=lambda _name: False,
        )
        vault = SimpleNamespace(identity_confirmation_check_seconds=check_seconds)
        self.config_manager = SimpleNamespace(get=lambda: SimpleNamespace(vault=vault))
        self.toasts: list[str] = []

    def notify(self, message, *args, **kwargs) -> None:
        self.toasts.append(str(message))


def _shown_actions(screen) -> set[str]:
    return {button.id for button in screen.query("#vault_actions Button") if not button.disabled}


class _CountingService(_OnboardingService):
    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.status_calls = 0
        self.list_calls = 0

    async def status(self):
        self.status_calls += 1
        return await super().status()

    async def list_vaults(self):
        self.list_calls += 1
        return await super().list_vaults()


@pytest.mark.asyncio
async def test_an_identity_waiting_for_its_link_says_check_your_e_mail_and_hides_the_vault_actions() -> None:
    service = _CountingService(trust="pending_confirmation")
    app = _WaitingHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)
        text = _status_text(screen)
        assert text.startswith("Check your e-mail.\nWe e-mailed a link to member@example.com. "
                               "Open it to confirm this computer's vault identity.\n")
        assert "Servonaut checks again by itself every 30 seconds and when you come back to it." in text
        assert "Send a new link confirms at once instead." in text
        assert text.endswith("Vault actions open once your identity is confirmed.")
        assert str(screen.query_one("#vault_identity_state", Static).render()) == "Waiting for e-mail"
        # Only the two waiting steps can act; every other vault action stays out of sight.
        assert _shown_actions(screen) == {"vault_check_link", "vault_confirm_identity"}
        assert screen.has_class("-identity-pending")
        assert screen.query_one("#vault_check_link", Button).has_class("-next-action")
        assert service.list_calls == 0

        await pilot.press("c")  # Create vault's key does nothing while the identity waits
        await pilot.pause()
        assert app.screen is screen


@pytest.mark.asyncio
async def test_the_footer_offers_no_vault_record_keys_until_the_identity_is_confirmed() -> None:
    service = _CountingService(trust="pending_confirmation")
    app = _WaitingHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)
        for action in ("vaults", "items", "reveal", "exposures", "devices", "roster", "grants"):
            assert screen.check_action(action, ()) is False, action
        footer_keys = {key for key, active in app.active_bindings.items() if active.binding.show and active.enabled}
        assert not footer_keys & {"v", "e", "d", "g"}
        await pilot.press("g")
        await pilot.pause()
        assert not app.toasts  # nothing refuses: the key is simply not offered

        service.trust = "confirmed"
        screen.query_one("#vault_check_link", Button).press()
        await wait_until(lambda: screen._identity_state == "ready" and not screen._busy_work)
        assert screen.check_action("grants", ()) is True


@pytest.mark.asyncio
async def test_demo_mode_hides_the_address_the_link_was_e_mailed_to() -> None:
    from servonaut.services.redaction_service import RedactionService

    app = _WaitingHost(_CountingService(trust="pending_confirmation"))
    app.demo_mode = True
    app.redaction_service = RedactionService()

    async with app.run_test(size=(160, 50)):
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)
        shown = str(screen.query_one("#vault_status", Static).render())
        assert "Check your e-mail." in shown
        assert "member@example.com" not in shown


@pytest.mark.asyncio
async def test_the_waiting_screen_notices_the_opened_link_by_itself() -> None:
    service = _CountingService(trust="pending_confirmation")
    app = _WaitingHost(service, check_seconds=0.1)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)
        service.trust = "confirmed"  # the person opens the e-mailed link

        await wait_until(lambda: screen._identity_state == "ready" and not screen._busy_work, timeout=10)
        assert "Your vault identity is confirmed." in app.toasts
        assert "Create your personal vault" in _status_text(screen)
        assert screen._link_timer is None


@pytest.mark.asyncio
async def test_coming_back_to_the_terminal_checks_for_the_opened_link() -> None:
    service = _CountingService(trust="pending_confirmation")
    app = _WaitingHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)
        before = service.status_calls
        service.trust = "confirmed"
        app.app_focus = False
        app.app_focus = True

        await wait_until(lambda: screen._identity_state == "ready" and not screen._busy_work, timeout=10)
        assert service.status_calls > before


@pytest.mark.asyncio
async def test_check_now_looks_again_and_keeps_waiting_until_the_link_is_opened() -> None:
    service = _CountingService(trust="pending_confirmation")
    app = _WaitingHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)
        before = service.status_calls

        screen.query_one("#vault_check_link", Button).press()

        await wait_until(lambda: service.status_calls > before and not screen._busy_work)
        await pilot.pause()
        assert screen._identity_state == "confirming"
        assert "Check your e-mail." in _status_text(screen)


@pytest.mark.asyncio
async def test_send_a_new_link_confirms_at_once_after_a_recent_two_factor_sign_in() -> None:
    service = _OnboardingService(trust="pending_confirmation")
    app = _WaitingHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)

        screen.query_one("#vault_confirm_identity", Button).press()

        await wait_until(lambda: "Create your personal vault" in _status_text(screen))
        assert "Your vault identity is confirmed." in app.toasts


@pytest.mark.asyncio
async def test_send_a_new_link_says_a_link_is_on_its_way_and_keeps_waiting() -> None:
    service = _OnboardingService(trust="pending_confirmation", confirm_state="email_sent")
    app = _WaitingHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "confirming" and not screen._busy_work)

        await pilot.press("f")

        await wait_until(lambda: "We e-mailed you a new link. Open it: Servonaut notices by itself." in app.toasts)
        assert screen._identity_state == "confirming"
        assert "Check your e-mail." in _status_text(screen)


@pytest.mark.asyncio
async def test_a_confirmed_identity_offers_no_confirm_step() -> None:
    app = _WaitingHost(_OnboardingService(trust="confirmed"))

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "ready" and not screen._busy_work)
        assert screen.query_one("#vault_confirm_identity", Button).disabled
        assert screen.query_one("#vault_check_link", Button).disabled
        assert screen._link_timer is None


@pytest.mark.asyncio
async def test_create_vault_offers_the_personal_vault_and_creates_it() -> None:
    from servonaut.screens.vault import VaultCreateModal

    service = _OnboardingService()
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: "Create your personal vault" in _status_text(screen))

        screen.query_one("#vault_create", Button).press()
        # The modal focuses its picker once its widgets are mounted; press, not
        # click, because a click aimed while it lays out can land elsewhere.
        await wait_until(lambda: isinstance(app.screen, VaultCreateModal) and app.screen.focused is not None
                         and app.screen.focused.id == "vault_create_target")
        app.screen.query_one("#vault_create_confirm", Button).press()

        await wait_until(lambda: service.created == [{"team": None, "name": None, "grant_policy": "auto"}])
        await wait_until(lambda: app.screen is screen and screen.query_one("#vault_table", DataTable).row_count == 1)
        assert "Create your personal vault" not in _status_text(screen)


@pytest.mark.asyncio
async def test_create_vault_with_nothing_to_create_explains_why() -> None:
    service = _OnboardingService(options=[], vaults=[{"vault_id": "v", "kind": "personal", "my_grant": {"version": 1}}])
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: "Identity fingerprint" in _status_text(screen))

        screen.query_one("#vault_create", Button).press()

        await wait_until(lambda: "There is no vault to create" in _status_text(screen))
        assert service.created == []


@pytest.mark.asyncio
async def test_member_without_a_grant_is_told_access_is_pending_instead_of_a_refusal() -> None:
    vault_row = {"vault_id": "team-v", "kind": "team", "name": "Ops", "my_role": "member", "my_grant": None,
                 "counts": {"items": 2, "open_exposures": 0}}
    service = _OnboardingService(vaults=[vault_row])
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: "Waiting for access to your team's vault" in _status_text(screen))
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)

        await pilot.click("#vault_items")
        await pilot.pause()

        assert "Waiting for access to your team's vault" in _status_text(screen)
        assert service.item_calls == 0


@pytest.mark.asyncio
async def test_pressing_setup_twice_keeps_one_setup_and_one_recovery_dialog() -> None:
    from servonaut.screens.vault import VaultRecoveryConfirmModal

    class Service(_VaultStatusService):
        def __init__(self) -> None:
            super().__init__(remote_identity=None)
            self.setup_calls = 0
            self.outcomes: list[bool] = []

        async def setup(self, *, device_name, platform, recovery_confirmation):
            self.setup_calls += 1
            confirmed = await recovery_confirmation("SVRK1-AAAAA-BBBBB-CCCCC")
            self.outcomes.append(confirmed)
            if not confirmed:
                raise RuntimeError("recovery key was not confirmed")
            return {"confirmation": {"state": "confirmed"}}

    service = Service()
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: "No vault identity exists yet" in _status_text(screen))
        setup = screen.query_one("#vault_setup", Button)

        setup.press()
        setup.press()
        await wait_until(lambda: isinstance(app.screen, VaultRecoveryConfirmModal))
        await pilot.pause()

        assert service.setup_calls == 1
        assert sum(isinstance(item, VaultRecoveryConfirmModal) for item in app.screen_stack) == 1
        app.screen.dismiss(False)
        await wait_until(lambda: service.outcomes == [False])
        # Once that setup has finished, Setup works again.
        await wait_until(lambda: not screen._setup_running)
        setup.press()
        await wait_until(lambda: service.setup_calls == 2)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_recovery_key_breaks_only_between_groups(size) -> None:
    from servonaut.screens.vault import VaultRecoveryConfirmModal
    from servonaut.services.vault.crypto import format_recovery_key
    key = format_recovery_key(bytes(range(32)))

    class Host(App):
        CSS_PATH = CSS_FILES

        def on_mount(self) -> None:
            self.push_screen(VaultRecoveryConfirmModal(key))

    app = Host()
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultRecoveryConfirmModal))
        await pilot.pause()
        shown = app.screen.query_one("#vault_recovery_key", Static)
        rows = ["".join(segment.text for segment in line) for line in shown.render_lines(shown.region.reset_offset)]
        text_rows = [row.strip("│ ") for row in rows if any(character.isalnum() for character in row)]
        groups = key.split("-")
        assert "".join(text_rows) == key
        for row in text_rows:
            # Every visual line holds whole groups only.
            assert all(part in groups for part in row.strip("-").split("-")), row


@pytest.mark.asyncio
async def test_ca_confirmation_names_the_job_and_each_user_ca_role_without_terminal_controls() -> None:
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from servonaut.screens.ca import CaEnrollmentConfirmModal
    from servonaut.services.vault.crypto import openssh_fingerprint

    def line() -> str:
        return Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()

    active, upcoming = line(), line()
    fingerprint = lambda key: openssh_fingerprint(base64.b64decode(key.split()[1]))  # noqa: E731
    summary = {
        "kind": "refresh",
        "user_ca_roles": {fingerprint(active): "active (pinned)", fingerprint(upcoming): "next (new)"},
        "params": {"server": {"hostname": "web-1\x1b]0;x\x07.example.test"}, "user_ca_public_keys": [active, upcoming],
                   "host_ca_public_key": line(), "principals_by_login": {"deploy": ["svn:s:deploy"]}},
    }

    class Host(App):
        def on_mount(self) -> None:
            self.push_screen(CaEnrollmentConfirmModal(summary))

    app = Host()
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        text = "\n".join(str(widget.render()) for widget in app.screen.query(Static))
        assert "Confirm SSH CA refresh" in text and "Job: refresh" in text
        assert f"{fingerprint(active)} (active (pinned))" in text
        assert f"{fingerprint(upcoming)} (next (new))" in text
        assert "\x1b" not in text and "\x07" not in text


class _GrantsService(_OnboardingService):
    """An owner's team vault with one member whose changed identity needs an approval."""

    def __init__(self) -> None:
        super().__init__(vaults=[{
            "vault_id": "team-v", "kind": "team", "name": "Ops", "my_role": "owner",
            "my_grant": {"version": 1}, "counts": {"items": 1, "open_exposures": 0},
        }])
        self.decisions: list[bool] = []

    async def process_grants(self, *, vault_id=None, interactive=False, approval=None, key_change=None):
        assert approval is not None, "the Vault screen must ask about members who need an approval"
        entry = {"user_id": 8, "display_name": "Member Two", "email": "member@example.com",
                 "role": "member", "status": "identity_changed"}
        decided = await approval(entry, "12345 67890 13579", True)
        self.decisions.append(decided)
        if decided:
            return [{"accepted": [{"recipient_user_id": 8}], "skipped": [], "pending_confirmation": []}]
        return [{"accepted": [], "skipped": [], "pending_confirmation": [
            {"user_id": 8, "identity_id": "x", "safety_number": "12345 67890 13579", "identity_changed": True},
        ]}]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("button, approved, summary", [
    ("#vault_member_approve", True, "Granted access to 1 member."),
    ("#vault_member_skip", False, "1 member still needs approval before getting access (1 with a changed vault identity)."),
])
async def test_grants_ask_about_a_member_with_a_changed_identity(size, button, approved, summary) -> None:
    # Regression: Grants always declined, so such a member never got access.
    from servonaut.screens.vault import VaultMemberApprovalModal

    service = _GrantsService()
    app = _StyledVaultHost(service)

    async with app.run_test(size=size) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        screen.action_grants()
        await wait_until(lambda: isinstance(app.screen, VaultMemberApprovalModal))
        modal = app.screen
        await wait_until(lambda: bool(modal.query("#vault_member_skip")) and app.focused is not None)
        await wait_for_layout(modal)
        text = " ".join(str(widget.render()) for widget in modal.query(Static))
        assert "Member Two <member@example.com> (member) is waiting for access to this vault." in text
        assert "Their vault identity changed since this computer last saw it." in text
        assert "12345 67890 13579" in text
        # Skip is the default: Enter never approves by accident.
        assert app.focused is modal.query_one("#vault_member_skip", Button)
        approve = modal.query_one("#vault_member_approve", Button)
        assert approve.region.bottom <= size[1] and approve.region.right <= size[0]
        await pilot.click(button)
        await wait_until(lambda: service.decisions == [approved])
        await wait_until(lambda: summary in _status_text(screen))


_IDENTITY_SAS = "12345 67890 13579"


class _IdentityService(_OnboardingService):
    """A member's vault that stays closed until one vault identity is approved."""

    def __init__(self, *, retired: bool, blocks_vault: bool = True) -> None:
        super().__init__(vaults=[{
            "vault_id": "team-v", "kind": "team", "name": "Ops", "my_role": "member",
            "my_grant": {"version": 1}, "counts": {"items": 1, "open_exposures": 0},
        }])
        self.retired = retired
        self.blocks_vault = blocks_vault
        self.decisions: list[bool] = []

    async def process_grants(self, *, vault_id=None, interactive=False, approval=None, key_change=None):
        from servonaut.services.vault.display import IdentityApprovalRequest

        request = IdentityApprovalRequest(
            {"user_id": 8, "display_name": "Member Two", "email": "member@example.com"},
            retired=self.retired, blocks_vault=self.blocks_vault,
        )
        decided = await approval(request, _IDENTITY_SAS, True)
        self.decisions.append(decided)
        entry = {"user_id": 8, "identity_id": "x", "safety_number": _IDENTITY_SAS,
                 "retired": self.retired, "blocks_vault": self.blocks_vault}
        vault = {"vault_id": "team-v", "name": "Ops"}
        empty = {"accepted": [], "skipped": [], "pending_confirmation": [], "vault": vault}
        if decided:
            return [{**empty, "identity_approvals": {"approved": [entry], "pending": []}, "vault_blocked": False}]
        return [{**empty, "identity_approvals": {"approved": [], "pending": [entry]},
                 "vault_blocked": self.blocks_vault}]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("retired, title, wording", [
    (False, "Approve a changed vault identity?", "has a changed vault identity that needs your approval."),
    (True, "Approve an earlier vault identity?", "was never approved on this computer."),
])
@pytest.mark.parametrize("button, approved, summary", [
    ("#vault_member_approve", True, "Approved 1 vault identity."),
    ("#vault_member_skip", False, "cannot be opened on this computer until a vault identity is approved."),
])
async def test_grants_ask_about_a_vault_identity(size, retired, title, wording, button, approved, summary) -> None:
    from servonaut.screens.vault import VaultMemberApprovalModal

    service = _IdentityService(retired=retired)
    app = _StyledVaultHost(service)

    async with app.run_test(size=size) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        screen.action_grants()
        await wait_until(lambda: isinstance(app.screen, VaultMemberApprovalModal))
        modal = app.screen
        await wait_until(lambda: bool(modal.query("#vault_member_skip")) and app.focused is not None)
        await wait_for_layout(modal)
        text = " ".join(str(widget.render()) for widget in modal.query(Static))
        heading = " ".join(str(w.render()) for w in modal.query("DialogFrame Static"))
        assert title in heading
        assert wording in text
        assert "this vault cannot be opened on this computer" in text
        assert _IDENTITY_SAS in text
        assert app.focused is modal.query_one("#vault_member_skip", Button)
        approve = modal.query_one("#vault_member_approve", Button)
        assert approve.region.bottom <= size[1] and approve.region.right <= size[0]
        await pilot.click(button)
        await wait_until(lambda: service.decisions == [approved])
        await wait_until(lambda: summary in _status_text(screen))


@pytest.mark.asyncio
async def test_escape_skips_a_vault_identity_and_demo_mode_hides_its_number() -> None:
    from servonaut.screens.vault import VaultMemberApprovalModal
    from servonaut.services.redaction_service import RedactionService

    service = _IdentityService(retired=False)
    app = _StyledVaultHost(service)
    app.demo_mode = True
    app.redaction_service = RedactionService()

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        screen.action_grants()
        await wait_until(lambda: isinstance(app.screen, VaultMemberApprovalModal))
        modal = app.screen
        await wait_until(lambda: bool(modal.query("#vault_member_skip")))
        text = " ".join(str(widget.render()) for widget in modal.query(Static))
        assert "member@example.com" not in text
        assert _IDENTITY_SAS not in text
        assert not modal.query_one("#vault_member_approve", Button).display
        await pilot.press("escape")
        await wait_until(lambda: service.decisions == [False])


class _ClosedVaultService(_OnboardingService):
    """Every read of the selected vault fails the way a vault waiting for an identity approval does."""

    def __init__(self, failure: Exception) -> None:
        super().__init__(vaults=[{
            "vault_id": "team-v", "kind": "team", "name": "Ops", "my_role": "member",
            "my_grant": {"version": 1}, "counts": {"items": 1, "open_exposures": 0},
        }])
        self.failure = failure

    async def list_items(self, **_kwargs):
        raise self.failure

    async def get_vault(self, **_kwargs):
        raise self.failure

    async def list_exposures(self, **_kwargs):
        raise self.failure


_CLOSED_STATUS = (
    "This vault cannot be opened on this computer until a vault identity is approved. "
    "Choose Process grants (g) to compare its safety number."
)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("action", ["action_roster"])  # get_vault verifies; item and exposure listings never raise this
async def test_reading_a_closed_vault_says_to_process_grants(size, action) -> None:
    from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded

    app = _StyledVaultHost(_ClosedVaultService(VaultIdentityApprovalNeeded("team-v", ())))
    notices: list[tuple] = []
    async with app.run_test(size=size, notifications=True) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        original = app.notify
        app.notify = lambda *a, **k: (notices.append((a, k)), original(*a, **k))[1]
        getattr(screen, action)()
        await wait_until(lambda: _CLOSED_STATUS in _status_text(screen))
        assert any(k.get("severity") == "warning" and a[0] == _CLOSED_STATUS for a, k in notices)


class _ClosedVaultMetadataService(_ClosedVaultService):
    """As the real service: item metadata lists without the vault key, reading key names opens the vault."""

    async def list_items(self, **_kwargs):
        return {"data": [{"item_id": "item-1", "type": "ssh_key", "revision": 1}]}

    async def ssh_key_choices(self, **_kwargs):
        raise self.failure


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
async def test_items_of_a_closed_vault_are_not_listed_as_unnamed_keys(size) -> None:
    from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded

    app = _StyledVaultHost(_ClosedVaultMetadataService(VaultIdentityApprovalNeeded("team-v", ())))
    async with app.run_test(size=size, notifications=True):
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        screen.action_items()
        await wait_until(lambda: _CLOSED_STATUS in _status_text(screen))
        assert screen._table_mode != "items"
        assert "could not be read" not in _status_text(screen)


@pytest.mark.asyncio
async def test_other_read_failures_keep_their_toast() -> None:
    from servonaut.services.vault.errors import VaultUserError

    app = _StyledVaultHost(_ClosedVaultService(VaultUserError("the vault service is down")))
    notices: list[tuple] = []
    async with app.run_test(size=(160, 50), notifications=True) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        original = app.notify
        app.notify = lambda *a, **k: (notices.append((a, k)), original(*a, **k))[1]
        screen.action_items()
        await wait_until(lambda: bool(notices))
        assert notices[-1][0][0] == "Could not load item metadata (the vault service is down)."
        assert notices[-1][1]["severity"] == "error"
        assert _CLOSED_STATUS not in _status_text(screen)


@pytest.mark.asyncio
async def test_escape_skips_a_member_waiting_for_approval() -> None:
    from servonaut.screens.vault import VaultMemberApprovalModal

    service = _GrantsService()
    app = _StyledVaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        screen.action_grants()
        await wait_until(lambda: isinstance(app.screen, VaultMemberApprovalModal))
        await pilot.press("escape")
        await wait_until(lambda: service.decisions == [False])


@pytest.mark.asyncio
async def test_demo_mode_hides_the_waiting_members_name_and_address() -> None:
    from servonaut.screens.vault import VaultMemberApprovalModal
    from servonaut.services.redaction_service import RedactionService

    service = _GrantsService()
    app = _StyledVaultHost(service)
    app.demo_mode = True
    app.redaction_service = RedactionService()

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        screen.action_grants()
        await wait_until(lambda: isinstance(app.screen, VaultMemberApprovalModal))
        modal = app.screen
        await wait_until(lambda: bool(modal.query("#vault_member_skip")))
        text = " ".join(str(widget.render()) for widget in modal.query(Static))
        assert "member@example.com" not in text
        assert "12345 67890 13579" not in text  # nobody is approved from a number that can't be seen
        assert not modal.query_one("#vault_member_approve", Button).display
        await pilot.press("escape")
        await wait_until(lambda: service.decisions == [False])


@pytest.mark.asyncio
async def test_bound_vault_actions_show_their_key_and_headings_are_sentence_case() -> None:
    from servonaut.widgets.action_button import ActionButton
    from tests.test_vault_workspace_views import _Service

    app = _StyledVaultHost(_Service(local=True))
    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        screen = app.screen
        bound = {b.action: b.key for b in screen.BINDINGS}
        buttons = {
            "refresh": "vault_refresh", "reveal": "vault_reveal", "grants": "vault_grants",
            "vaults": "vault_vaults", "items": "vault_items", "devices": "vault_devices",
            "roster": "vault_roster", "exposures": "vault_exposures",
        }
        for action, button_id in buttons.items():
            label = screen.query_one(f"#{button_id}", ActionButton).label.plain
            assert label.endswith(f"\u2590{bound[action]}\u258c"), button_id
        for heading in screen.query(".vault_group_heading"):
            text = heading.render().plain
            assert text[0].isupper() and text[1:] == text[1:].lower(), text


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30), (80, 24)])
async def test_recovery_modal_shows_cancel_hint_and_escape_is_cancel(size) -> None:
    from servonaut.screens.vault import VaultRecoveryConfirmModal
    from servonaut.services.vault.crypto import format_recovery_key
    from servonaut.widgets.dialogs.frame import DialogBody

    key = format_recovery_key(bytes(range(32)))
    hint = "Cancel to set up later."

    results: list[bool] = []

    class Host(App):
        CSS_PATH = CSS_FILES

        def on_mount(self) -> None:
            self.push_screen(VaultRecoveryConfirmModal(key, cancel_hint=hint), results.append)

    app = Host()
    async with app.run_test(size=size) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultRecoveryConfirmModal))
        await pilot.pause()
        modal = app.screen
        shown = modal.query_one("#vault_recovery_cancel_hint", Static)
        assert str(shown.render()) == hint
        # The hint says how to leave, so it must not sit in the scrolling body
        # where a short terminal hides it.
        assert not any(isinstance(node, DialogBody) for node in shown.ancestors)
        assert shown.region.height and app.screen.region.contains_region(shown.region)
        buttons = modal.query_one("#vault_recovery_cancel").region
        assert shown.region.y < buttons.bottom and shown.region.bottom > buttons.y
        frame = modal.query_one("#vault_recovery_confirm_modal").region
        for button_id in ("#vault_recovery_cancel", "#vault_recovery_confirm"):
            region = modal.query_one(button_id).region
            assert region.width and app.screen.region.contains_region(region)
            # At 24 rows the frame's own height clips its footer; that is not
            # part of this test.
            if size[1] >= 30:
                assert frame.contains_region(region)
        # Escape runs the Cancel button's own path, so the hint's promise holds.
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is not modal
        assert results == [False] and modal.was_cancelled


@pytest.mark.asyncio
async def test_recovery_modal_does_not_quit_while_the_vault_screen_holds_navigation() -> None:
    """Ctrl+Q goes through the app's navigation-hold guard, not Textual's bare quit."""
    from servonaut.app import ServonautApp
    from servonaut.screens.vault import VaultRecoveryConfirmModal
    from textual.screen import Screen

    class HeldScreen(Screen):
        def navigation_hold_reason(self) -> str:
            return "Wait for the vault changes to finish before leaving."

    class Host(App):
        _navigation_hold_reason = ServonautApp._navigation_hold_reason
        _refuse_navigation = ServonautApp._refuse_navigation

        def check_action(self, action, parameters):
            if action == "quit" and self._navigation_hold_reason():
                return False
            return super().check_action(action, parameters)

        async def action_quit(self) -> None:
            if self._refuse_navigation():
                return
            await super().action_quit()

        def on_mount(self) -> None:
            self.push_screen(HeldScreen())
            self.push_screen(VaultRecoveryConfirmModal("SVRK1-AAAA-BBBB-CCCC"))

    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultRecoveryConfirmModal))
        await pilot.press("ctrl+q")
        await pilot.pause()
        assert not app._exit
        assert isinstance(app.screen, VaultRecoveryConfirmModal)


@pytest.mark.asyncio
async def test_recovery_modal_without_hint_adds_no_hint_line() -> None:
    from servonaut.screens.vault import VaultRecoveryConfirmModal

    class Host(App):
        def on_mount(self) -> None:
            self.push_screen(VaultRecoveryConfirmModal("SVRK1-AAAA-BBBB-CCCC"))

    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_until(lambda: isinstance(app.screen, VaultRecoveryConfirmModal))
        assert not app.screen.query("#vault_recovery_cancel_hint")


@pytest.mark.asyncio
async def test_c_opens_the_create_dialog_like_the_button() -> None:
    from servonaut.screens.vault import VaultCreateModal

    service = _OnboardingService()
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: "Create your personal vault" in _status_text(screen))
        assert not screen.query_one("#vault_create", Button).disabled

        await pilot.press("c")

        await wait_until(lambda: isinstance(app.screen, VaultCreateModal))
        await pilot.press("escape")
        await wait_until(lambda: app.screen is screen)
        assert service.created == []


@pytest.mark.asyncio
async def test_a_key_does_nothing_while_its_button_is_disabled() -> None:
    from servonaut.screens.vault import VaultCreateModal

    app = _VaultHost(_VaultStatusService(remote_identity=None))

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "first_user" and not screen._busy_work)
        assert screen.query_one("#vault_create", Button).disabled

        await pilot.press("c", "x", "R", "X", "D")
        await pilot.pause()

        assert app.screen is screen and not isinstance(app.screen, VaultCreateModal)
        # The footer lists only keys that can act: Create is held back, Setup is not.
        assert screen.check_action("press_button", ("vault_create",)) is False
        assert screen.check_action("press_button", ("vault_setup",)) is True


@pytest.mark.asyncio
async def test_f_sends_a_new_link_like_the_button() -> None:
    service = _OnboardingService(trust="pending_confirmation")
    app = _VaultHost(service)

    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: "Check your e-mail." in _status_text(screen))

        await pilot.press("f")

        await wait_until(lambda: "Create your personal vault" in _status_text(screen))


@pytest.mark.asyncio
async def test_x_opens_the_delete_confirm_and_deletes_nothing_before_it() -> None:
    from servonaut.screens.confirm_action import ConfirmActionScreen
    from tests.test_vault_key_names_tui import _Host as _KeysHost, _Service as _KeysService, _loaded

    service = _KeysService()
    app = _KeysHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _loaded(app, pilot)

        await pilot.press("x")

        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen))
        assert app.screen.query_one("#btn_confirm", Button).disabled
        assert service.delete_calls == []
        await pilot.press("escape")
        await wait_until(lambda: app.screen is screen)
        assert service.delete_calls == []


@pytest.mark.asyncio
async def test_opening_vault_rechecks_the_plan_and_teams(monkeypatch) -> None:
    """A plan or team changed elsewhere since the last check shows without a restart."""
    recheck = AsyncMock(return_value=False)
    monkeypatch.setattr("servonaut.screens.vault.refresh_account", recheck)
    app = _VaultHost(_VaultStatusService(remote_identity={}))

    async with app.run_test() as pilot:
        await wait_until(lambda: recheck.await_count == 1)
        recheck.assert_awaited_once_with(app, manual=False)
        await pilot.pause()


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(160, 50), (100, 30)])
@pytest.mark.parametrize("waiting", [True, False], ids=["identities wait", "nobody to approve"])
async def test_an_unfinished_recovery_says_how_to_finish_it(size, waiting) -> None:
    from servonaut.services.vault.team_vault_client import (
        VaultIdentityApprovalNeeded, VaultRecoveryUnfinished,
    )

    pending = [SimpleNamespace(seen_for=None, registered_again=False, retired=False)] if waiting else []
    failure = VaultRecoveryUnfinished("team-v", VaultIdentityApprovalNeeded("team-v", pending))
    app = _StyledVaultHost(_ClosedVaultService(failure))
    async with app.run_test(size=size, notifications=True) as pilot:
        screen = app.screen
        await wait_until(lambda: screen.query_one("#vault_table", DataTable).row_count == 1)
        screen.action_roster()
        finish = ("Choose Recover this vault to finish." if SWITCHED_ON
                  else "`servonaut vault escrow recover --vault team-v`")
        await wait_until(lambda: finish in _status_text(screen))

        said = _status_text(screen)
        assert said.startswith(_CLOSED_STATUS) is waiting
        assert ("Process grants" in said) is waiting
