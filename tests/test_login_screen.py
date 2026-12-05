"""Tests for LoginScreen."""

from __future__ import annotations

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from rich.cells import cell_len
from textual.app import App
from textual.pilot import Pilot
from textual.widgets import Button, Static

from servonaut.styles import CSS_FILES
from servonaut.screens.login import LoginScreen

from tests._async_bounds import wait_until
from tests._native_actions import click_action


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _login_layout_applied(screen: LoginScreen) -> bool:
    root = screen.query_one("#login_container")
    state = screen.query_one("#logged_out_container")
    target = screen.query_one("#btn_login", Button)
    if (screen._layout_required or not target.is_mounted or target.disabled
            or not state.display or not state.children or target.parent is None):
        return False
    if root.region.width <= 0:
        return False
    narrow = root.region.width < screen.CONTENT_NARROW_WIDTH
    if screen.has_class("-content-narrow") != narrow:
        return False
    if getattr(state.styles.layout, "name", None) != ("vertical" if narrow else "horizontal"):
        return False
    features, sign_in = state.children[0], target.parent
    if narrow:
        aligned = (features.region.width == sign_in.region.width == state.content_region.width
                   and features.region.x == sign_in.region.x
                   and sign_in.region.y >= features.region.bottom)
    else:
        aligned = features.region.y == sign_in.region.y and features.region.right <= sign_in.region.x
    required_scroll = max(0, target.region.bottom - root.scrollable_content_region.bottom + root.scroll_y)
    return (aligned and target.region.width == sign_in.content_region.width > 0
            and target.region.x == sign_in.content_region.x
            and root.max_scroll_y >= required_scroll)


def _assert_login_action_painted(pilot: Pilot, target: Button) -> None:
    app, screen = pilot.app, pilot.app.screen
    root = screen.query_one("#login_container")
    assert app.focused is target
    assert screen.region.contains_region(target.region)
    assert root.scrollable_content_region.contains_region(target.region)
    region = target.content_region
    strips = screen._compositor.render_strips()
    label = target.label.plain
    for y in range(region.y, region.bottom):
        row = strips[y].crop(region.x, region.right).text
        offset = row.find(label)
        if offset < 0:
            continue
        start = region.x + cell_len(row[:offset])
        for x in range(start, start + cell_len(label)):
            hit = app.get_widget_at(x, y)[0]
            assert hit is target or target in hit.ancestors
        return
    pytest.fail("Complete native Login label is not painted")


async def _click_ready_login(pilot: Pilot) -> None:
    screen = pilot.app.screen
    assert isinstance(screen, LoginScreen)
    await wait_until(lambda: _login_layout_applied(screen))
    refreshed = asyncio.Event()
    screen.call_after_refresh(refreshed.set)
    await wait_until(refreshed.is_set)
    await wait_until(lambda: _login_layout_applied(screen))
    assert _login_layout_applied(screen)
    target = screen.query_one("#btn_login", Button)
    native_click = pilot.click

    async def checked_click(widget=None, *args, **kwargs):
        assert widget is target
        _assert_login_action_painted(pilot, target)
        return await native_click(widget, *args, **kwargs)

    with patch.object(pilot, "click", checked_click):
        await click_action(pilot, "#btn_login")


_FLOW = {
    "device_code": "dev-code-abc",
    "user_code": "ABCD-1234",
    "verification_uri": "https://servonaut.dev/activate",
    "verification_uri_complete": "https://servonaut.dev/activate?user_code=ABCD-1234",
    "interval": 5,
    "expires_in": 600,
}


async def _pending_poll(*args, **kwargs):
    """Authorization stays pending, as it does while the browser step runs."""
    await asyncio.Event().wait()


def _browser_here(monkeypatch, *, window: bool, starts: bool = True) -> list[str]:
    """Whether a browser window can show here, and whether one starts; the pages opened."""
    import webbrowser

    opened: list[str] = []
    monkeypatch.setattr("servonaut.screens.login.browser_window_available", lambda: window)
    monkeypatch.setattr(webbrowser, "open", lambda url, *a, **k: opened.append(url) or starts)
    return opened


def _plain(screen: LoginScreen, selector: str) -> str:
    return screen.query_one(selector, Static).render().plain


def _make_auth_service(*, authenticated: bool = False, plan: str = "free") -> MagicMock:
    """Return a mock AuthService."""
    svc = MagicMock()
    svc.is_authenticated = authenticated
    svc.plan = plan
    # _token is None by default so _show_logged_in_state falls back to entitlements;
    # tests that need a real token should set svc._token explicitly.
    svc._token = None
    svc._get_cached_entitlements = MagicMock(
        return_value={
            "email": "test@example.com",
            "plan": plan,
            "features": {
                "config_sync": True,
                "premium_ai": False,
            },
        }
        if authenticated
        else None
    )
    svc.start_device_flow = AsyncMock(
        return_value={
            "device_code": "dev-code-abc",
            "user_code": "ABCD-1234",
            "verification_uri": "https://servonaut.dev/activate",
            "interval": 5,
        }
    )
    svc.poll_for_token = AsyncMock(return_value=True)
    svc.logout = AsyncMock()
    svc.fetch_entitlements = AsyncMock(return_value=None)
    return svc


class _WrapperApp(App):
    """Minimal host app to mount LoginScreen for testing."""

    CSS_PATH = CSS_FILES

    def __init__(self, auth_service=None, config_sync_service=None) -> None:
        super().__init__()
        self.auth_service = auth_service
        self.config_sync_service = config_sync_service
        # Tracks whether LoginScreen triggered the relay-start hook.
        self.login_success_calls = 0

    def on_mount(self) -> None:
        self.push_screen(LoginScreen())

    def on_user_login_success(self) -> None:
        self.login_success_calls += 1


# ---------------------------------------------------------------------------
# Logged-out state
# ---------------------------------------------------------------------------


class TestLoginScreenLoggedOut:
    @pytest.mark.asyncio
    async def test_login_button_visible_when_logged_out(self):
        auth = _make_auth_service(authenticated=False)
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            btn = app.screen.query_one("#btn_login", Button)
            assert btn.display is True

    @pytest.mark.asyncio
    async def test_logout_button_hidden_when_logged_out(self):
        auth = _make_auth_service(authenticated=False)
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            # The logged-in container (which holds btn_logout) is hidden.
            assert app.screen.query_one("#logged_in_container").display is False

    @pytest.mark.asyncio
    async def test_account_info_hidden_when_logged_out(self):
        auth = _make_auth_service(authenticated=False)
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            # The logged-in container (which holds account_info) is hidden.
            assert app.screen.query_one("#logged_in_container").display is False


# ---------------------------------------------------------------------------
# Logged-in state
# ---------------------------------------------------------------------------


class TestLoginScreenLoggedIn:
    @pytest.mark.asyncio
    async def test_account_info_visible_when_logged_in(self):
        auth = _make_auth_service(authenticated=True, plan="solo")
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            info = app.screen.query_one("#account_info", Static)
            assert info.display is True

    @pytest.mark.asyncio
    async def test_plan_info_shown(self):
        auth = _make_auth_service(authenticated=True, plan="solo")
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            plan = app.screen.query_one("#plan_info", Static)
            assert plan.display is True
            assert "Solo" in str(plan.content)

    @pytest.mark.asyncio
    async def test_login_button_hidden_when_logged_in(self):
        auth = _make_auth_service(authenticated=True, plan="solo")
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            # The logged-out container (which holds btn_login) is hidden.
            assert app.screen.query_one("#logged_out_container").display is False

    @pytest.mark.asyncio
    async def test_logout_button_visible_when_logged_in(self):
        auth = _make_auth_service(authenticated=True, plan="solo")
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            btn = app.screen.query_one("#btn_logout", Button)
            assert btn.display is True


# ---------------------------------------------------------------------------
# Device flow UI
# ---------------------------------------------------------------------------


class TestLoginScreenDeviceFlow:
    @pytest.mark.asyncio
    async def test_device_flow_sections_hidden_by_default(self):
        auth = _make_auth_service(authenticated=False)
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            # The device-flow container (which holds all device_* widgets) is hidden.
            assert app.screen.query_one("#device_flow_container").display is False

    @pytest.mark.asyncio
    async def test_device_flow_shows_code_and_url(self, monkeypatch):
        """Without a browser window here, the address leads and the code is there to type."""
        opened = _browser_here(monkeypatch, window=False)
        auth = _make_auth_service(authenticated=False)
        auth.poll_for_token = AsyncMock(side_effect=_pending_poll)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await click_action(pilot, "#btn_login")
            await wait_until(lambda: auth.poll_for_token.await_count == 1)
            screen = app.screen

            assert opened == []
            assert _plain(screen, "#device_lead") == (
                "Could not open a browser on this computer. "
                "Open https://servonaut.dev/activate on any device and type the code."
            )
            assert _plain(screen, "#device_code") == "Code: ABCD-1234"
            assert screen.query_one("#device_code").display is True
            assert screen.query_one("#btn_copy_code").display is True
            # Nothing would open, so neither the button nor its key is offered.
            assert screen.query_one("#btn_open_browser").display is False
            await pilot.press("b")
            await pilot.pause()
            assert opened == []


class TestLoginScreenOpensTheBrowser:
    """Login opens the browser on the page with the code filled in, and waits as long as the code lasts."""

    @pytest.mark.asyncio
    async def test_login_opens_the_page_with_the_code_filled_in(self, monkeypatch):
        opened = _browser_here(monkeypatch, window=True)
        auth = _make_auth_service(authenticated=False)
        auth.start_device_flow = AsyncMock(return_value=dict(_FLOW))
        auth.poll_for_token = AsyncMock(side_effect=_pending_poll)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await wait_until(lambda: auth.poll_for_token.await_count == 1)
            screen = app.screen

            assert opened == [_FLOW["verification_uri_complete"]]
            assert _plain(screen, "#device_lead") == (
                "Your browser opened servonaut.dev with this code already filled in. "
                "Sign in or create your account there, then approve this sign-in."
            )
            assert _plain(screen, "#device_url") == (
                "On another device? Open https://servonaut.dev/activate there and type the code."
            )
            assert screen.query_one("#btn_open_browser").display is True
            assert auth.poll_for_token.await_args.kwargs["max_wait_seconds"] == 600

    @pytest.mark.asyncio
    async def test_a_browser_that_does_not_start_is_said_plainly(self, monkeypatch):
        opened = _browser_here(monkeypatch, window=True, starts=False)
        auth = _make_auth_service(authenticated=False)
        auth.start_device_flow = AsyncMock(return_value=dict(_FLOW))
        auth.poll_for_token = AsyncMock(side_effect=_pending_poll)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await wait_until(lambda: auth.poll_for_token.await_count == 1)

            assert opened == [_FLOW["verification_uri_complete"]]
            assert _plain(app.screen, "#device_lead").startswith("Could not open a browser on this computer.")
            assert app.screen.query_one("#btn_open_browser").display is False

    @pytest.mark.asyncio
    async def test_b_opens_the_page_again(self, monkeypatch):
        opened = _browser_here(monkeypatch, window=True)
        auth = _make_auth_service(authenticated=False)
        auth.start_device_flow = AsyncMock(return_value=dict(_FLOW))
        auth.poll_for_token = AsyncMock(side_effect=_pending_poll)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True, notifications=True) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await wait_until(lambda: auth.poll_for_token.await_count == 1)
            await pilot.press("b")
            await wait_until(lambda: len(opened) == 2)

            assert opened == [_FLOW["verification_uri_complete"]] * 2
            assert "Opened the sign-in page in your browser." in [n.message for n in app._notifications]

    @pytest.mark.asyncio
    async def test_y_copies_the_code(self, monkeypatch):
        from servonaut.utils.platform_utils import CopyOutcome

        _browser_here(monkeypatch, window=False)
        copied: list[str] = []
        monkeypatch.setattr(
            "servonaut.screens.login.copy_text",
            lambda app, text: copied.append(text) or CopyOutcome.COPIED,
        )
        auth = _make_auth_service(authenticated=False)
        auth.poll_for_token = AsyncMock(side_effect=_pending_poll)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True, notifications=True) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await wait_until(lambda: auth.poll_for_token.await_count == 1)
            await pilot.press("y")
            await wait_until(lambda: copied == ["ABCD-1234"])
            await wait_until(lambda: "Code copied." in [n.message for n in app._notifications])

    @pytest.mark.asyncio
    async def test_the_code_counts_down(self, monkeypatch):
        from servonaut.widgets.busy_indicator import BusyIndicator

        _browser_here(monkeypatch, window=False)
        auth = _make_auth_service(authenticated=False)
        auth.start_device_flow = AsyncMock(return_value=dict(_FLOW))
        auth.poll_for_token = AsyncMock(side_effect=_pending_poll)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            screen = app.screen
            now = [1000.0]
            screen._clock = lambda: now[0]
            await pilot.press("l")
            await wait_until(lambda: auth.poll_for_token.await_count == 1)
            busy = screen.query_one("#account_authorization_busy", BusyIndicator)
            assert busy.message == "Waiting for approval. The code is valid for 10:00 more."

            now[0] += 61
            screen._show_time_left()
            assert busy.message == "Waiting for approval. The code is valid for 8:59 more."

    @pytest.mark.asyncio
    async def test_cancel_stops_waiting_for_approval(self, monkeypatch):
        """An approval in the browser after Cancel must not sign anyone in."""
        _browser_here(monkeypatch, window=False)
        cancelled = asyncio.Event()

        async def poll(*args, **kwargs):
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise

        auth = _make_auth_service(authenticated=False)
        auth.poll_for_token = AsyncMock(side_effect=poll)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            screen = app.screen
            await pilot.press("l")
            await wait_until(lambda: auth.poll_for_token.await_count == 1)
            await pilot.press("c")
            await wait_until(cancelled.is_set)

            assert not screen._polling and screen._countdown is None
            assert screen.query_one("#logged_out_container").display is True
            assert screen.query_one("#device_flow_container").display is False

    @pytest.mark.asyncio
    async def test_a_flow_without_a_code_is_refused(self, monkeypatch):
        _browser_here(monkeypatch, window=True)
        auth = _make_auth_service(authenticated=False)
        auth.start_device_flow = AsyncMock(return_value={
            "device_code": "dev-code-abc", "verification_uri": "https://servonaut.dev/activate",
        })
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True, notifications=True) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await wait_until(lambda: app.screen.query_one("#logged_out_container").display)
            await wait_until(lambda: any(
                n.message == "Login failed: the server did not send a sign-in code." for n in app._notifications
            ))
            auth.poll_for_token.assert_not_awaited()


class TestLoginScreenClientKind:
    """Sign-in tells the server which client asks: the terminal TUI or the desktop window."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("client_kind", [None, "desktop"])
    async def test_device_flow_names_the_client(self, client_kind):
        auth = _make_auth_service(authenticated=False)
        app = _WrapperApp(auth_service=auth)
        if client_kind is not None:
            app.client_kind = client_kind
        expected = client_kind or "tui"

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await click_action(pilot, "#btn_login")
            for _ in range(50):
                if auth.poll_for_token.await_count:
                    break
                await pilot.pause()

        auth.start_device_flow.assert_awaited_once_with(client_kind=expected)
        # The flow gives no lifetime, so the wait is the 5 minutes RFC 8628 servers use.
        auth.poll_for_token.assert_awaited_once_with(
            "dev-code-abc", interval=5, max_wait_seconds=300, client_kind=expected
        )


# ---------------------------------------------------------------------------
# Successful auth → UI update
# ---------------------------------------------------------------------------


class TestLoginScreenAuthSuccess:
    @pytest.mark.asyncio
    async def test_successful_auth_shows_logged_in_state(self):
        auth = _make_auth_service(authenticated=False)

        # After poll succeeds, mark as authenticated so _show_logged_in_state works
        async def _poll_and_authenticate(device_code, interval=5, max_wait_seconds=120, *, client_kind):
            auth.is_authenticated = True
            auth._get_cached_entitlements.return_value = {
                "email": "user@example.com",
                "plan": "solo",
                "features": {"config_sync": True},
            }
            auth.plan = "solo"
            return True

        auth.poll_for_token = _poll_and_authenticate
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await click_action(pilot, "#btn_login")
            # Wait for device flow + poll worker to complete
            for _ in range(10):
                await pilot.pause()

            account_info = app.screen.query_one("#account_info", Static)
            assert account_info.display is True
            assert "user@example.com" in str(account_info.content)


# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------


class TestLoginScreenLogout:
    @pytest.mark.asyncio
    async def test_logout_calls_service_and_shows_logged_out_state(self):
        auth = _make_auth_service(authenticated=True, plan="solo")
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            # Trigger logout
            await click_action(pilot, "#btn_logout")
            await wait_until(lambda: app.screen.query("#btn_confirm_yes"))
            app.screen.query_one("#btn_confirm_yes", Button).press()
            for _ in range(5):
                await pilot.pause()

            auth.logout.assert_called_once()
            btn_login = app.screen.query_one("#btn_login", Button)
            assert btn_login.display is True


# ---------------------------------------------------------------------------
# auth_service is None
# ---------------------------------------------------------------------------


class TestLoginScreenNoAuthService:
    @pytest.mark.asyncio
    async def test_shows_unavailable_notice_when_auth_service_is_none(self):
        app = _WrapperApp(auth_service=None)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            notice = app.screen.query_one("#no_httpx_notice", Static)
            assert notice.display is True

    @pytest.mark.asyncio
    async def test_login_button_hidden_when_auth_service_is_none(self):
        app = _WrapperApp(auth_service=None)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            # The logged-out container (which holds btn_login) is hidden when
            # the "httpx not installed" notice is shown instead.
            assert app.screen.query_one("#logged_out_container").display is False

    @pytest.mark.asyncio
    async def test_back_button_visible_when_auth_service_is_none(self):
        app = _WrapperApp(auth_service=None)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            btn = app.screen.query_one("#btn_back", Button)
            assert btn.display is True


# ---------------------------------------------------------------------------
# Relay auto-start hook
# ---------------------------------------------------------------------------


class TestLoginTriggersRelayHook:
    """After a successful device flow, the login screen must call
    ``app.on_user_login_success`` so the TUI can start the in-process relay.
    """

    @pytest.mark.asyncio
    async def test_hook_called_exactly_once_on_success(self):
        auth = _make_auth_service(authenticated=False)

        async def _poll_and_authenticate(device_code, interval=5, max_wait_seconds=120, *, client_kind):
            auth.is_authenticated = True
            auth._get_cached_entitlements.return_value = {
                "email": "user@example.com",
                "plan": "solo",
                "features": {},
            }
            auth.plan = "solo"
            return True

        auth.poll_for_token = _poll_and_authenticate
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await click_action(pilot, "#btn_login")
            for _ in range(10):
                await pilot.pause()

        assert app.login_success_calls == 1

    @pytest.mark.asyncio
    async def test_hook_not_called_on_failed_login(self):
        """A timed-out / rejected device flow must not trigger the relay hook."""
        auth = _make_auth_service(authenticated=False)
        auth.poll_for_token = AsyncMock(return_value=False)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            screen = app.screen
            with patch.object(app, "notify", wraps=app.notify) as notify:
                await _click_ready_login(pilot)
                await wait_until(lambda: (
                    auth.poll_for_token.await_count == 1 and not screen._polling
                    and any(call.args and call.args[0] == (
                        "Sign-in was not completed: it was denied, or the code expired. "
                        "Log in again for a new code.")
                            and call.kwargs.get("severity") == "warning"
                            for call in notify.call_args_list)
                ))
                auth.start_device_flow.assert_awaited_once_with(client_kind="tui")
                auth.poll_for_token.assert_awaited_once_with(
                    "dev-code-abc", interval=5, max_wait_seconds=300, client_kind="tui",
                )
                assert auth.is_authenticated is False
                assert app.screen is screen
                assert screen.query_one("#logged_out_container").display
                assert not screen.query_one("#device_flow_container").display
                assert not screen.query_one("#logged_in_container").display

        assert app.login_success_calls == 0


def test_every_feature_the_plan_map_names_has_a_label():
    """A feature without a label shows its raw slug (``personal_vault``) on the Account screen."""
    from servonaut.screens.login import _ADMIN_ONLY_FEATURES, _FEATURE_LABELS, _UNRELEASED_FEATURES
    from servonaut.services.auth_service import AuthService

    named = {feature for plan in AuthService._PLAN_FEATURES.values() for feature in plan}
    named |= set(AuthService._KNOWN_BOOL_FEATURES)
    shown = named - _UNRELEASED_FEATURES - _ADMIN_ONLY_FEATURES
    assert sorted(shown - set(_FEATURE_LABELS)) == []


# ---------------------------------------------------------------------------
# Keys that press the buttons
# ---------------------------------------------------------------------------


class TestLoginScreenButtonKeys:
    @pytest.mark.asyncio
    async def test_l_starts_the_sign_in_like_the_click(self):
        auth = _make_auth_service(authenticated=False)
        # Keep the authorization pending, as a real browser step is, so the
        # device-flow section stays on screen to be checked.
        async def pending_poll(*args, **kwargs):
            await asyncio.Event().wait()

        auth.poll_for_token = AsyncMock(side_effect=pending_poll)
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.press("l")
            await wait_until(lambda: auth.start_device_flow.await_count == 1)
            await wait_until(lambda: auth.poll_for_token.await_count == 1)
            assert app.screen.query_one("#device_flow_container").display is True

    @pytest.mark.asyncio
    async def test_x_opens_the_typed_confirm_and_keeps_the_session(self):
        from servonaut.screens.confirm_action import ConfirmActionScreen

        auth = _make_auth_service(authenticated=True, plan="solo")
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            screen = app.screen
            await pilot.press("x")
            await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen))
            auth.sign_out_locally.assert_not_called()
            await pilot.press("escape")
            await wait_until(lambda: app.screen is screen)
            auth.sign_out_locally.assert_not_called()

    @pytest.mark.asyncio
    async def test_keys_for_buttons_that_are_hidden_do_nothing(self):
        from servonaut.screens.confirm_action import ConfirmActionScreen

        auth = _make_auth_service(authenticated=False)
        app = _WrapperApp(auth_service=auth)
        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await pilot.press("x", "c")  # sign-out and cancel-login are hidden when signed out
            await pilot.pause()
            assert not isinstance(app.screen, ConfirmActionScreen)
            assert app.screen.query_one("#btn_login", Button).display is True


# ---------------------------------------------------------------------------
# A plan or team changed elsewhere shows without a restart
# ---------------------------------------------------------------------------


def _signed_in_free_account(*, checked_ago: float) -> MagicMock:
    """A Free session last checked *checked_ago* seconds ago; the next read says Solo."""
    from servonaut.services.plan_coverage import PlanCoverage

    auth = _make_auth_service(authenticated=True, plan="free")
    auth.validate_token = AsyncMock(return_value=True)
    auth.entitlements_fetched_at = time.time() - checked_ago
    auth.plan_coverage = PlanCoverage(own_plan="free")
    auth.cached_teams = []
    auth.has_feature = MagicMock(return_value=False)
    auth.get_plan_features = MagicMock(return_value={})

    async def read_solo():
        auth.plan = "solo"
        auth.plan_coverage = PlanCoverage(own_plan="solo")
        auth.entitlements_fetched_at = time.time()
        return {"plan": "solo"}

    auth.fetch_entitlements = AsyncMock(side_effect=read_solo)
    auth.list_teams_or_none = AsyncMock(return_value=[])
    return auth


class TestLoginScreenAccountRefresh:
    @pytest.mark.asyncio
    async def test_opening_account_reads_a_plan_bought_elsewhere(self):
        auth = _signed_in_free_account(checked_ago=600)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True, notifications=True) as pilot:
            await pilot.pause()
            screen = app.screen
            await wait_until(lambda: auth.fetch_entitlements.await_count == 1)
            await wait_until(lambda: "Solo" in _plain(screen, "#plan_info"))
            await wait_until(lambda: "Your plan is now Solo." in [n.message for n in app._notifications])
            auth.list_teams_or_none.assert_awaited_once_with(force_refresh=True)

    @pytest.mark.asyncio
    async def test_opening_account_within_a_minute_of_the_last_check_reads_nothing(self):
        auth = _signed_in_free_account(checked_ago=5)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            await wait_until(lambda: auth.validate_token.await_count == 1)
            for _ in range(3):
                await pilot.pause()
            auth.fetch_entitlements.assert_not_awaited()
            assert "Free" in _plain(app.screen, "#plan_info")

    @pytest.mark.asyncio
    async def test_r_reads_the_plan_and_teams_now(self):
        auth = _signed_in_free_account(checked_ago=5)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True, notifications=True) as pilot:
            await pilot.pause()
            screen = app.screen
            await wait_until(lambda: auth.validate_token.await_count == 1)
            assert screen.query_one("#btn_refresh_account", Button).display is True
            await pilot.press("r")
            await wait_until(lambda: auth.fetch_entitlements.await_count == 1)
            await wait_until(lambda: "Solo" in _plain(screen, "#plan_info"))
            await wait_until(lambda: not screen.query_one("#btn_refresh_account", Button).disabled)

    @pytest.mark.asyncio
    async def test_refresh_is_not_offered_when_signed_out(self):
        auth = _make_auth_service(authenticated=False)
        app = _WrapperApp(auth_service=auth)

        async with app.run_test(headless=True) as pilot:
            await pilot.pause()
            assert app.screen.query_one("#btn_refresh_account", Button).display is False
            await pilot.press("r")
            await pilot.pause()
            auth.fetch_entitlements.assert_not_awaited()
