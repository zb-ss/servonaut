"""The "Revoke SSH certificate" dialog lists the team's certificates to pick from."""
from __future__ import annotations

import asyncio
from typing import Any

import pytest
from textual.app import App
from textual.widgets import Button, Input, OptionList, Static

from servonaut.screens.ca import CaRevokeConfirmModal, CaRevokeModal, CaScreen
from servonaut.services.api_client import APIError
from servonaut.services.redaction_service import RedactionService
from servonaut.styles import CSS_FILES
from servonaut.widgets.busy_indicator import BusyIndicator
from tests._async_bounds import wait_until

SIZES = [(160, 50), (100, 30)]
_NO_CHOICE = "Enter a positive certificate serial integer."


def _entry(serial: int, member: str | None, *logins: str, user_id: int = 7) -> dict[str, Any]:
    return {
        "serial": serial, "cert_type": "user", "user_id": user_id, "key_id": f"u:{user_id}",
        "member": member, "logins": list(logins), "principals": list(logins),
        "valid_before": "2026-12-05T09:12:00Z", "state": "active",
    }


_ENTRIES = [
    _entry(57, "alice@example.com", "deploy on web-1", "deploy on app-1"),
    _entry(56, "bob@example.com", "root on db-1"),
    _entry(41, None, "deploy on web-1", user_id=7),
]


class _Listing:
    """``ca_certificates`` as the dialog's loader: answers, fails or waits."""

    def __init__(self, entries: list[dict[str, Any]] | None = None, *, error: Exception | None = None,
                 gate: asyncio.Event | None = None) -> None:
        self.entries = _ENTRIES if entries is None else entries
        self.error = error
        self.gate = gate

    async def __call__(self) -> dict[str, Any]:
        if self.gate is not None:
            await self.gate.wait()
        if self.error is not None:
            raise self.error
        return {"team": "ops", "include_all": False, "certificates": self.entries}


class _Host(App):
    CSS_PATH = CSS_FILES

    def __init__(self, loader: Any) -> None:
        super().__init__()
        self.loader = loader
        self.dismissed: list[object] = []
        self.notes: list[tuple[str, dict]] = []

    def on_mount(self) -> None:
        self.push_screen(CaRevokeModal(self.loader), callback=self.dismissed.append)

    def notify(self, message: str, **kwargs: Any) -> None:
        self.notes.append((str(message), kwargs))


def _text(app: App, selector: str) -> str:
    return str(app.screen.query_one(selector, Static).render())


def _rows(app: App) -> list[str]:
    option_list = app.screen.query_one("#ca_revoke_list", OptionList)
    return [str(option.prompt) for option in option_list.options]


def _review_label(app: App) -> str:
    return str(app.screen.query_one("#ca_revoke_confirm", Button).label)


async def _listed(app: App, count: int = 3) -> None:
    await wait_until(
        lambda: isinstance(app.screen, CaRevokeModal)
        and bool(app.screen.query("#ca_revoke_list"))
        and len(app.screen.query_one("#ca_revoke_list", OptionList).options) == count
    )


async def _message(app: App, start: str) -> str:
    await wait_until(
        lambda: isinstance(app.screen, CaRevokeModal)
        and bool(app.screen.query("#ca_revoke_message"))
        and _text(app, "#ca_revoke_message").startswith(start)
    )
    return _text(app, "#ca_revoke_message")


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_certificates_are_listed_with_the_first_one_picked(size: tuple[int, int]) -> None:
    app = _Host(_Listing())
    async with app.run_test(size=size) as pilot:
        await _listed(app)
        columns = _text(app, "#ca_revoke_columns")
        assert columns.split() == ["Serial", "Member", "Logins", "Valid", "until"]
        first, second, third = _rows(app)
        for part in ("#57", "alice@example.com", "deploy on web-1", "2026-12-05 09:12 UTC"):
            assert part in first
        assert "#56" in second and "bob@example.com" in second
        assert "#41" in third and "member 7" in third
        assert _text(app, "#ca_revoke_count") == "3 of 3"
        option_list = app.screen.query_one("#ca_revoke_list", OptionList)
        assert option_list.highlighted == 0
        assert _review_label(app) == "Review revoke of #57…"
        assert app.focused is app.screen.query_one("#ca_revoke_filter", Input)
        # Every row is one line, fully inside the list, with the expiry never cut.
        await wait_until(lambda: option_list.virtual_size.height == 3)
        assert all(row.rstrip().endswith("UTC") for row in _rows(app))
        assert all(len(row) <= option_list.scrollable_content_region.width - 2 for row in _rows(app))
        await pilot.press("escape")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [None]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_review_button_shows_its_whole_label_as_the_choice_changes(
    size: tuple[int, int],
) -> None:
    """The button grows with its label, so the serial it names is never cut off."""
    app = _Host(_Listing())
    async with app.run_test(size=size) as pilot:
        await _listed(app)
        button = app.screen.query_one("#ca_revoke_confirm", Button)

        def shows(label: str) -> bool:
            return str(button.label) == label and button.content_region.width >= len(label)

        await wait_until(lambda: shows("Review revoke of #57…"))
        app.screen.query_one("#ca_revoke_serial", Input).value = "123456"
        await wait_until(lambda: shows("Review revoke of #123456…"))
        await pilot.press("escape")
        await wait_until(lambda: bool(app.dismissed))


@pytest.mark.asyncio
async def test_arrows_move_the_pick_and_enter_reviews_it() -> None:
    app = _Host(_Listing())
    async with app.run_test(size=(160, 50)) as pilot:
        await _listed(app)
        await pilot.press("down")
        await wait_until(lambda: _review_label(app) == "Review revoke of #56…")
        await pilot.press("down", "down")  # the last row is the end of the list
        await wait_until(lambda: _review_label(app) == "Review revoke of #41…")
        await pilot.press("up")
        await wait_until(lambda: _review_label(app) == "Review revoke of #56…")
        app.screen.query_one("#ca_revoke_note", Input).value = "Lost laptop"
        await pilot.press("enter")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(56, "Lost laptop")]


@pytest.mark.asyncio
async def test_a_click_picks_without_reviewing_and_enter_on_the_list_reviews() -> None:
    app = _Host(_Listing())
    async with app.run_test(size=(160, 50)) as pilot:
        await _listed(app)
        option_list = app.screen.query_one("#ca_revoke_list", OptionList)
        await wait_until(lambda: option_list.region.height == 3)
        await pilot.click("#ca_revoke_list", offset=(4, 2))
        await wait_until(lambda: _review_label(app) == "Review revoke of #41…")
        assert app.dismissed == []
        option_list.focus()
        await pilot.press("enter")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(41, None)]


@pytest.mark.asyncio
async def test_a_typed_serial_wins_over_the_picked_row() -> None:
    app = _Host(_Listing())
    async with app.run_test(size=(160, 50)) as pilot:
        await _listed(app)
        serial = app.screen.query_one("#ca_revoke_serial", Input)
        serial.focus()
        await pilot.press("9", "9")
        await wait_until(lambda: _review_label(app) == "Review revoke of #99…")
        serial.value = "abc"
        await wait_until(lambda: _review_label(app) == "Review…")
        await pilot.press("enter")
        await wait_until(lambda: bool(app.notes))
        assert app.notes[-1] == (_NO_CHOICE, {"severity": "warning", "markup": False})
        assert app.dismissed == []
        serial.value = ""
        await wait_until(lambda: _review_label(app) == "Review revoke of #57…")
        serial.value = "12"
        await wait_until(lambda: _review_label(app) == "Review revoke of #12…")
        await pilot.press("enter")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(12, None)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "serials"),
    [
        ("BOB@", ["#56"]),
        ("db-1", ["#56"]),
        ("deploy web-1", ["#57", "#41"]),
        ("#41", ["#41"]),
        ("member 7", ["#41"]),
    ],
)
async def test_the_filter_narrows_the_rows_and_the_count(query: str, serials: list[str]) -> None:
    app = _Host(_Listing())
    async with app.run_test(size=(160, 50)) as pilot:
        await _listed(app)
        app.screen.query_one("#ca_revoke_filter", Input).value = query
        await _listed(app, len(serials))
        assert [row.split()[0] for row in _rows(app)] == serials
        assert _text(app, "#ca_revoke_count") == f"{len(serials)} of 3"
        assert _review_label(app) == f"Review revoke of {serials[0]}…"
        await pilot.press("enter")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(int(serials[0][1:]), None)]


@pytest.mark.asyncio
async def test_a_filter_matching_nothing_leaves_nothing_to_review() -> None:
    app = _Host(_Listing())
    async with app.run_test(size=(160, 50)) as pilot:
        await _listed(app)
        await pilot.press("z", "z", "z")
        await _message(app, "No certificate matches the filter.")
        assert _text(app, "#ca_revoke_count") == "0 of 3"
        assert _review_label(app) == "Review…"
        await pilot.press("down", "enter")
        await wait_until(lambda: bool(app.notes))
        assert app.notes[-1][0] == _NO_CHOICE
        assert app.dismissed == []
        app.screen.query_one("#ca_revoke_filter", Input).value = ""
        await _listed(app)
        assert _review_label(app) == "Review revoke of #57…"


@pytest.mark.asyncio
async def test_a_loading_indicator_shows_until_the_list_arrives() -> None:
    gate = asyncio.Event()
    app = _Host(_Listing(gate=gate))
    async with app.run_test(size=(100, 30)) as pilot:
        await wait_until(
            lambda: isinstance(app.screen, CaRevokeModal)
            and bool(app.screen.query("#ca_revoke_loading"))
            and app.screen.query_one("#ca_revoke_loading", BusyIndicator).is_active
        )
        indicator = app.screen.query_one("#ca_revoke_loading", BusyIndicator)
        assert indicator.message == "Loading the team's certificates…"
        assert indicator.display
        assert _review_label(app) == "Review…"
        await pilot.press("b", "o", "b")  # typed while loading: applied to the list
        gate.set()
        await _listed(app, 1)
        assert not indicator.is_active and not indicator.display
        assert _text(app, "#ca_revoke_count") == "1 of 3"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("loader", "reason"),
    [
        (_Listing(error=APIError(code="", message="no", status=503)), "the Servonaut service had a problem"),
        (None, "not available in this session"),
    ],
)
async def test_a_list_that_cannot_load_says_so_and_the_serial_still_works(loader: Any, reason: str) -> None:
    app = _Host(loader)
    async with app.run_test(size=(100, 30)) as pilot:
        message = await _message(app, "Couldn't load")
        assert message.startswith("Couldn't load the team's certificates (" + reason)
        assert message.endswith("). Type the serial number instead.")
        serial = app.screen.query_one("#ca_revoke_serial", Input)
        await wait_until(lambda: app.focused is serial)
        assert not app.screen.query_one("#ca_revoke_filter_row").display
        assert not app.screen.query_one("#ca_revoke_list", OptionList).display
        assert not app.screen.query_one("#ca_revoke_loading", BusyIndicator).display
        await pilot.press("4", "2", "enter")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(42, None)]


@pytest.mark.asyncio
async def test_a_team_with_nothing_to_revoke_says_so() -> None:
    app = _Host(_Listing([]))
    async with app.run_test(size=(100, 30)) as pilot:
        message = await _message(app, "No certificate in this team")
        assert message == (
            "No certificate in this team can still be revoked. Expired and revoked ones open nothing."
        )
        assert not app.screen.query_one("#ca_revoke_filter_row").display
        assert not app.screen.query_one("#ca_revoke_list", OptionList).display
        serial = app.screen.query_one("#ca_revoke_serial", Input)
        await wait_until(lambda: app.focused is serial)
        await pilot.press("enter")
        await wait_until(lambda: bool(app.notes))
        assert app.dismissed == []
        await pilot.press("8", "enter")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(8, None)]


@pytest.mark.asyncio
async def test_a_long_list_scrolls_with_the_pick_at_100x30() -> None:
    entries = [_entry(200 - index, f"user{index}@example.com", "deploy on web-1") for index in range(40)]
    app = _Host(_Listing(entries))
    async with app.run_test(size=(100, 30)) as pilot:
        await _listed(app, 40)
        option_list = app.screen.query_one("#ca_revoke_list", OptionList)
        await wait_until(lambda: option_list.max_scroll_y > 0)
        assert option_list.region.height >= 5
        for selector in ("#ca_revoke_serial", "#ca_revoke_note", "#ca_revoke_confirm"):
            widget = app.screen.query_one(selector)
            assert widget.region.height == 3 and app.screen.size.region.contains_region(widget.region)
        await pilot.press(*["down"] * 20)
        await wait_until(lambda: option_list.highlighted == 20 and option_list.scroll_y > 0)
        assert _review_label(app) == "Review revoke of #180…"


@pytest.mark.asyncio
async def test_service_text_is_inert_and_scrubbed_in_demo_mode() -> None:
    entries = [_entry(5, "[bold]eve\x1b[31m@example.com", "deploy on 9.9.9.9")]
    app = _Host(_Listing(entries))
    async with app.run_test(size=(160, 50)) as pilot:
        await _listed(app, 1)
        assert "[bold]eve[31m@example.com" in _rows(app)[0]
        app.redaction_service = RedactionService()
        app.demo_mode = True
        app.screen.refresh_after_demo_toggle()
        assert "9.9.9.9" not in _rows(app)[0]
        await pilot.press("enter")
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(5, None)]


@pytest.mark.asyncio
async def test_redrawing_the_rows_keeps_a_pick_whose_message_is_still_queued() -> None:
    app = _Host(_Listing())
    async with app.run_test(size=(160, 50)) as pilot:
        await _listed(app)
        screen = app.screen
        screen.action_pick(1)
        screen.refresh_after_demo_toggle()  # a redraw before the highlight message lands
        assert screen.query_one("#ca_revoke_list", OptionList).highlighted == 1
        screen.query_one("#ca_revoke_confirm", Button).press()
        await wait_until(lambda: bool(app.dismissed))
    assert app.dismissed == [(56, None)]


class _ScreenService:
    """The CA screen's service with one team and a certificate list."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def team_choices(self) -> list[dict[str, str]]:
        return [{"slug": "ops", "label": "Ops (ops)"}]

    async def shared_server_choices(self, *, team: str) -> list[dict[str, str]]:
        return [{"server_id": "srv-web", "label": "web-1"}]

    async def vault_choices(self, *, team: str | None = None) -> list[dict[str, str]]:
        return []

    async def ca_status(self, *, team: str) -> dict[str, Any]:
        return {"enabled": True, "user_ca_fingerprint": "SHA256:ops-ca", "krl_version": 3}

    async def ca_certificates(self, *, team: str, include_all: bool = False) -> dict[str, Any]:
        self.calls.append(("ca_certificates", {"team": team, "include_all": include_all}))
        return {"team": team, "include_all": include_all, "certificates": _ENTRIES}

    async def ca_certificate_summary(self, *, team: str, serial: int) -> dict[str, Any]:
        return {"serial": serial, "key_id": "bob@example.com", "principals": ["root"], "user_id": 8}

    async def ca_revoke(self, *, team: str, serial: int, note: str | None = None) -> dict[str, Any]:
        self.calls.append(("ca_revoke", {"team": team, "serial": serial, "note": note}))
        return {"serial": serial, "krl_version": 4}


@pytest.mark.asyncio
async def test_the_ca_screen_revokes_the_certificate_picked_from_the_team_list() -> None:
    service = _ScreenService()

    class _ScreenHost(App):
        CSS_PATH = CSS_FILES

        def __init__(self) -> None:
            super().__init__()
            self.vault_command_service = service

        def on_mount(self) -> None:
            self.push_screen(CaScreen())

    app = _ScreenHost()
    async with app.run_test(size=(160, 50)) as pilot:
        await wait_until(
            lambda: isinstance(app.screen, CaScreen)
            and bool(app.screen.query("#ca_revoke"))
            and not app.screen.query_one("#ca_revoke", Button).disabled
        )
        app.screen.query_one("#ca_revoke", Button).press()
        await _listed(app)
        await pilot.press("down", "enter")
        await wait_until(
            lambda: isinstance(app.screen, CaRevokeConfirmModal) and bool(app.screen.query("#ca_revoke_final_confirm"))
        )
        assert "#56" in _text(app, "#ca_revoke_final_summary")
        app.screen.query_one("#ca_revoke_final_confirm", Button).press()
        await wait_until(lambda: any(name == "ca_revoke" for name, _ in service.calls))
    assert service.calls == [
        ("ca_certificates", {"team": "ops", "include_all": False}),
        ("ca_revoke", {"team": "ops", "serial": 56, "note": None}),
    ]
