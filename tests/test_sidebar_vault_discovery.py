"""Vault navigation follows discovery on sidebars that are already mounted.

Discovery answers after the first screen is on display. The sidebars already
mounted, on top of the stack or below it, must show the Vault entries then,
without the user having to switch screens first.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from textual.app import App, ComposeResult
from textual.reactive import reactive
from textual.screen import Screen
from textual.widgets import Button

from servonaut.widgets.sidebar import Sidebar
from tests._async_bounds import wait_until

pytestmark = pytest.mark.usefixtures("navigation_open")

VAULT_NAV_IDS = ("nav_vault", "nav_ca")


class _SidebarScreen(Screen):
    def compose(self) -> ComposeResult:
        yield Sidebar()


class _Host(App):
    vault_available = reactive(False)
    vault_update_required = reactive(False)

    def __init__(
        self,
        *,
        is_authenticated: bool = True,
        features: set[str] | None = None,
        ssh_ca_feature: bool = True,
        teams: list[dict] | None = None,
    ) -> None:
        super().__init__()
        if features is None:
            features = {"personal_vault"}
            if ssh_ca_feature:
                features.add("ssh_ca")
        self._teams = list(teams or [])
        self.auth_service = SimpleNamespace(
            is_authenticated=is_authenticated,
            has_feature=lambda feature: is_authenticated and feature in features,
            teams=self._teams,
        )

    def on_mount(self) -> None:
        self.push_screen(_SidebarScreen())


def _patch_teams_http(rows: list[dict]):
    response = SimpleNamespace(status_code=200, headers={}, json=lambda: rows)
    client = MagicMock(spec=httpx.AsyncClient)
    client.get = AsyncMock(return_value=response)
    cm = MagicMock(spec=httpx.AsyncClient)
    cm.__aenter__ = AsyncMock(return_value=client)
    cm.__aexit__ = AsyncMock(return_value=False)
    return patch("servonaut.services.auth_service.httpx.AsyncClient", return_value=cm)


def _vault_nav_shown(screen: Screen) -> list[bool]:
    return [screen.query_one(f"#{nav_id}", Button).display for nav_id in VAULT_NAV_IDS]


def _vault_sync_matrix(screen: Screen) -> dict[str, bool]:
    from servonaut.widgets.sidebar_section import SidebarSection

    return {
        "section_vault_sync": screen.query_one("#section_vault_sync", SidebarSection).display,
        "nav_vault": screen.query_one("#nav_vault", Button).display,
        "nav_memory_sync": screen.query_one("#nav_memory_sync", Button).display,
        "nav_sync_config": screen.query_one("#nav_sync_config", Button).display,
        "nav_ca": screen.query_one("#nav_ca", Button).display,
    }


@pytest.mark.asyncio
async def test_open_sidebar_shows_vault_once_discovery_finishes() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: bool(app.screen.query("#nav_vault")) and _vault_nav_shown(app.screen) == [False, False])

        app.vault_available = True
        await wait_until(lambda: _vault_nav_shown(app.screen) == [True, True])

        app.vault_available = False
        await wait_until(lambda: _vault_nav_shown(app.screen) == [False, False])


@pytest.mark.asyncio
async def test_sidebar_below_the_top_screen_follows_discovery_too() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: bool(app.screen.query("#nav_vault")))
        below = app.screen
        await app.push_screen(_SidebarScreen())
        await wait_until(lambda: app.screen is not below and bool(app.screen.query("#nav_vault")))

        app.vault_available = True
        await wait_until(lambda: _vault_nav_shown(app.screen) == [True, True])
        app.pop_screen()
        await wait_until(lambda: app.screen is below)
        assert _vault_nav_shown(below) == [True, True]


@pytest.mark.asyncio
async def test_update_required_keeps_vault_without_announcing_ca_discovery() -> None:
    app = _Host()
    async with app.run_test(size=(100, 30)):
        app.vault_update_required = True
        await wait_until(lambda: _vault_nav_shown(app.screen) == [True, False])

        app.vault_update_required = False
        await wait_until(lambda: _vault_nav_shown(app.screen) == [False, False])


@pytest.mark.asyncio
async def test_sidebar_composed_after_discovery_starts_with_vault_shown() -> None:
    app = _Host()
    app.vault_available = True
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: _vault_nav_shown(app.screen) == [True, True])


@pytest.mark.asyncio
async def test_ca_nav_stays_hidden_when_vault_ready_without_ssh_ca_feature() -> None:
    app = _Host(ssh_ca_feature=False)
    app.vault_available = True
    async with app.run_test(size=(100, 30)):
        await wait_until(lambda: _vault_nav_shown(app.screen) == [True, False])


@pytest.mark.asyncio
async def test_vault_sync_section_entitlement_matrix_and_post_boot_team_arrival() -> None:
    from servonaut.app import ServonautApp
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import AppConfig
    from servonaut.screens.key_management import KeyManagementScreen
    from servonaut.services.auth_service import AuthService, AuthToken
    from servonaut.services.ssh_service import SSHService
    from servonaut.services.vault.command_service import VaultCommandService

    # 1. Signed out -> all Vault & sync routes hidden and section hidden.
    signed_out = _Host(is_authenticated=False, features=set(), ssh_ca_feature=False)
    signed_out.vault_available = True
    async with signed_out.run_test(size=(100, 30)):
        await wait_until(lambda: bool(signed_out.screen.query("#section_vault_sync")))
        assert _vault_sync_matrix(signed_out.screen) == {
            "section_vault_sync": False,
            "nav_vault": False,
            "nav_memory_sync": False,
            "nav_sync_config": False,
            "nav_ca": False,
        }

    # 2. Free user (real AuthService + ServonautApp): hidden until teams arrive or existing vault discovered,
    #    and cleared by the real on_user_logout() path.
    app = ServonautApp()
    app.vault_available = True
    token = AuthToken(access_token="tok", refresh_token="ref", expires_at=9999999999.0, plan="free")
    auth = AuthService.__new__(AuthService)
    auth._token = token
    auth._refresh_grant_revoked = False
    auth._ended_file_signature = None
    auth._sign_in_ended_listeners = []
    auth._save_token = MagicMock(spec=AuthService._save_token)
    auth.on_teams_updated = app._refresh_navigation_and_tab_gates
    app.auth_service = auth
    app.ssh_service = MagicMock(spec=SSHService)
    app.ssh_service.list_available_keys = MagicMock(spec=SSHService.list_available_keys, return_value=[])
    vault_svc = MagicMock(spec=VaultCommandService)
    vault_svc.has_existing_identity = False
    app.vault_command_service = vault_svc
    app.config_manager = MagicMock(spec=ConfigManager)
    app.config_manager.get = MagicMock(spec=ConfigManager.get, return_value=AppConfig())

    async def _on_mount_push(_event) -> None:
        return None

    with (
        patch.object(ServonautApp, "on_mount", _on_mount_push),
        patch.object(ServonautApp, "on_unmount", _on_mount_push),
    ):
        async with app.run_test(size=(100, 30)):
            await app.push_screen(_SidebarScreen())
            await wait_until(lambda: bool(app.screen.query("#section_vault_sync")))
            assert _vault_sync_matrix(app.screen) == {
                "section_vault_sync": False,
                "nav_vault": False,
                "nav_memory_sync": False,
                "nav_sync_config": False,
                "nav_ca": False,
            }

            # Free user invited to a team: real _fetch_teams -> on_teams_updated reveals Vault.
            with _patch_teams_http([{"slug": "team-1", "name": "Ops", "role": "member"}]):
                teams = await auth.list_teams(force_refresh=True)
            assert teams == [{"slug": "team-1", "name": "Ops", "role": "member"}]
            await wait_until(lambda: _vault_sync_matrix(app.screen)["nav_vault"] is True)
            assert _vault_sync_matrix(app.screen) == {
                "section_vault_sync": True,
                "nav_vault": True,
                "nav_memory_sync": False,
                "nav_sync_config": False,
                "nav_ca": False,
            }

            # Real on_user_logout clears auth, resets existing-identity state, and hides the section.
            with patch.object(auth, "logout", MagicMock(spec=AuthService.logout)):
                token.access_token = ""
                token.teams_cached = []
                app.on_user_logout()
            await wait_until(lambda: _vault_sync_matrix(app.screen)["section_vault_sync"] is False)
            assert vault_svc.has_existing_identity is False

            # Downgraded Free user with an existing vault keeps nav_vault and KeyManagement CTA,
            # while a fresh Free user stays gated.
            token.access_token = "tok"
            app.vault_available = True
            vault_svc.has_existing_identity = True
            app._refresh_navigation_and_tab_gates()
            await wait_until(lambda: _vault_sync_matrix(app.screen)["nav_vault"] is True)
            km = KeyManagementScreen()
            await app.push_screen(km)
            await wait_until(lambda: bool(km.query("#keys_vault_hint")))
            assert km.query_one("#keys_vault_hint").display is True
            assert km.query_one("#btn_keys_open_vault", Button).visible is True

            vault_svc.has_existing_identity = False
            app._refresh_navigation_and_tab_gates()
            km.on_screen_resume()
            await wait_until(lambda: km.query_one("#keys_vault_hint").display is False)
            with patch.object(app, "switch_screen") as switch_mock:
                km.on_button_pressed(Button.Pressed(km.query_one("#btn_keys_open_vault", Button)))
                switch_mock.assert_not_called()

    # 3. Solo -> Vault + Memory Sync + Config sync visible, SSH CA hidden.
    solo_app = _Host(
        is_authenticated=True,
        features={"personal_vault", "memory_sync", "config_sync"},
        ssh_ca_feature=False,
    )
    async with solo_app.run_test(size=(100, 30)):
        await wait_until(lambda: bool(solo_app.screen.query("#nav_memory_sync")))
        assert _vault_sync_matrix(solo_app.screen) == {
            "section_vault_sync": True,
            "nav_vault": False,
            "nav_memory_sync": True,
            "nav_sync_config": True,
            "nav_ca": False,
        }
        solo_app.vault_available = True
        await wait_until(lambda: _vault_sync_matrix(solo_app.screen)["nav_vault"] is True)

    # 4. Teams -> Vault + Memory Sync + Config sync + SSH certificates visible.
    teams_app = _Host(
        is_authenticated=True,
        features={"personal_vault", "team_vault", "memory_sync", "config_sync", "ssh_ca"},
        ssh_ca_feature=True,
    )
    teams_app.vault_available = True
    async with teams_app.run_test(size=(100, 30)):
        await wait_until(lambda: _vault_sync_matrix(teams_app.screen)["nav_ca"] is True)
        assert _vault_sync_matrix(teams_app.screen) == {
            "section_vault_sync": True,
            "nav_vault": True,
            "nav_memory_sync": True,
            "nav_sync_config": True,
            "nav_ca": True,
        }


@pytest.mark.asyncio
async def test_startup_and_mid_session_login_fetch_teams_and_guard_listener() -> None:
    from servonaut.app import ServonautApp
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import AppConfig
    from servonaut.services.auth_service import AuthService, AuthToken
    from servonaut.services.relay_manager import RelayManager, RelayState
    from servonaut.services.ssh_service import SSHService
    from servonaut.widgets.sidebar import is_nav_route_visible

    app = ServonautApp()
    app.vault_available = True
    token = AuthToken(
        access_token="tok",
        refresh_token="ref",
        expires_at=9999999999.0,
        plan="free",
    )
    auth = AuthService.__new__(AuthService)
    auth._token = token
    auth._refresh_grant_revoked = False
    auth._ended_file_signature = None
    auth._sign_in_ended_listeners = []
    auth._save_token = MagicMock(spec=AuthService._save_token)
    auth.on_teams_updated = None

    refreshes: list[bool] = []
    app.auth_service = auth
    app.config_manager = MagicMock(spec=ConfigManager)
    app.config_manager.get = MagicMock(spec=ConfigManager.get, return_value=AppConfig())
    app.ssh_service = MagicMock(spec=SSHService)
    app.ssh_service.list_available_keys = MagicMock(spec=SSHService.list_available_keys, return_value=[])
    app._refresh_navigation_and_tab_gates = lambda: refreshes.append(True)  # type: ignore[method-assign]

    async def fake_fetch_entitlements():
        token.entitlements = {"plan": "free", "features": {}}
        return token.entitlements

    async def fake_list_teams(*, force_refresh: bool = False):
        token.teams_cached = [{"slug": "team-1", "role": "member"}]
        if auth.on_teams_updated is not None:
            auth.on_teams_updated()
        return token.teams_cached

    auth.fetch_entitlements = fake_fetch_entitlements  # type: ignore[method-assign]
    auth.list_teams = fake_list_teams  # type: ignore[method-assign]
    auth.on_teams_updated = app._refresh_navigation_and_tab_gates

    assert is_nav_route_visible(app, "nav_vault") is False
    await app._refresh_entitlements_on_start()
    assert refreshes
    assert is_nav_route_visible(app, "nav_vault") is True

    # Mid-session login runs teams_login_refresh through the real worker manager alongside
    # relay_login_start without cancelling it.
    token.teams_cached = []
    refreshes.clear()
    assert is_nav_route_visible(app, "nav_vault") is False
    relay_mgr = MagicMock(spec=RelayManager)
    relay_mgr.start = AsyncMock(return_value=SimpleNamespace(state=RelayState.CONNECTING))

    async def _noop_mount(*_args) -> None:
        return None

    with (
        patch.object(ServonautApp, "on_mount", _noop_mount),
        patch.object(ServonautApp, "on_unmount", _noop_mount),
        patch.object(app, "_init_relay_manager", side_effect=lambda: setattr(app, "relay_manager", relay_mgr)),
    ):
        async with app.run_test(size=(100, 30)):
            app.on_user_login_success()
            await wait_until(
                lambda: is_nav_route_visible(app, "nav_vault") is True and relay_mgr.start.await_count == 1
            )
    assert refreshes

    # Failing on_teams_updated callback never escapes _fetch_teams / list_teams.
    def _boom() -> None:
        raise RuntimeError("ui listener failure")

    auth.on_teams_updated = _boom
    with _patch_teams_http([{"slug": "team-2", "role": "owner"}]):
        fetched = await auth._fetch_teams(retry_after_refresh=False)
    assert fetched == [{"slug": "team-2", "role": "owner"}]

    # Token swap mid-request must not overwrite the new session's teams_cached.
    new_token = AuthToken(
        access_token="tok-new",
        refresh_token="ref-new",
        expires_at=9999999999.0,
        plan="free",
    )
    auth._token = token
    auth._save_token.reset_mock()
    swapping_client = MagicMock(spec=httpx.AsyncClient)

    async def _swap_on_get(*_args, **_kwargs):
        auth._token = new_token
        return SimpleNamespace(status_code=200, headers={}, json=lambda: [{"slug": "stale-team"}])

    swapping_client.get = AsyncMock(side_effect=_swap_on_get)
    swapping_cm = MagicMock(spec=httpx.AsyncClient)
    swapping_cm.__aenter__ = AsyncMock(return_value=swapping_client)
    swapping_cm.__aexit__ = AsyncMock(return_value=False)
    with patch("servonaut.services.auth_service.httpx.AsyncClient", return_value=swapping_cm):
        stale_result = await auth._fetch_teams(retry_after_refresh=False)
    assert stale_result == [{"slug": "stale-team"}]
    assert new_token.teams_cached == []
    auth._save_token.assert_not_called()
