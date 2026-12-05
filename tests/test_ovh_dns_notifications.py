"""DNS notifications hide account identifiers without changing API targets."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import pytest
import pytest_asyncio
from textual.app import App
from textual.widgets import Button, Input, Static

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.ovh_dns import OVHDNSScreen
from servonaut.services.redaction_service import RedactionService


@pytest.mark.parametrize("is_demo", [False, True])
@pytest.mark.parametrize("method,args,service_method", [
    ("_create_record", ("TXT", "demo", '"example"', 300), "create_record"),
    ("_update_record", (89123, "demo", '"updated"', 300), "update_record"),
    ("_delete_record", (89123,), "delete_record"),
    ("_do_refresh_zone", (), "refresh_zone"),
])
def test_dns_notice_preserves_raw_service_target(
    is_demo: bool, method: str, args: tuple, service_method: str,
) -> None:
    screen = OVHDNSScreen()
    service = SimpleNamespace(**{name: AsyncMock() for name in (
        "create_record", "update_record", "delete_record", "refresh_zone",
    )})
    app = SimpleNamespace(demo_mode=is_demo, redaction_service=RedactionService())
    zone = "private-zone.example"
    with (
        patch.object(OVHDNSScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_get_dns_service", return_value=service),
        patch.object(screen, "_load_records", new_callable=AsyncMock),
        patch.object(screen, "notify") as notify,
    ):
        asyncio.run(getattr(screen, method)(zone, *args))
    assert getattr(service, service_method).await_args.args[0] == zone
    message = notify.call_args.args[0]
    assert (zone not in message) is is_demo
    if method == "_update_record":
        assert ("89123" not in message) is is_demo


@pytest.mark.parametrize("is_demo", [False, True])
def test_dns_provider_error_hides_unmapped_identifiers(is_demo: bool) -> None:
    screen = OVHDNSScreen()
    service = SimpleNamespace(create_record=AsyncMock(side_effect=RuntimeError("private-zone.example")))
    app = SimpleNamespace(demo_mode=is_demo, redaction_service=RedactionService())
    with (
        patch.object(OVHDNSScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_get_dns_service", return_value=service),
        patch.object(screen, "notify") as notify,
    ):
        asyncio.run(screen._create_record("private-zone.example", "TXT", "demo", '"example"', 300))
    assert ("private-zone.example" not in notify.call_args.args[0]) is is_demo


@pytest.mark.parametrize("is_demo", [False, True])
@pytest.mark.parametrize("field_type,target", [
    ("TXT", '"verification=private-zone.example"'),
    ("MX", "10 mail.private-zone.example"),
    ("CNAME", "mail.private-zone.example."),
])
def test_record_edit_keeps_masked_values_out_of_api(
    is_demo: bool, field_type: str, target: str,
) -> None:
    screen = OVHDNSScreen()
    screen._selected_zone = "private-zone.example"
    record = {"id": 89123, "fieldType": field_type, "subDomain": "private-label",
              "target": target, "ttl": 300}
    inputs = {key: MagicMock() for key in ("#input_type", "#input_subdomain", "#input_target",
                                          "#input_ttl", "#record_form")}
    app = SimpleNamespace(demo_mode=is_demo, redaction_service=RedactionService())
    with (
        patch.object(OVHDNSScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "query_one", side_effect=lambda key, *args: inputs[key]),
        patch.object(screen, "_hide_form"),
        patch.object(screen, "_update_record", new_callable=AsyncMock) as update,
        patch.object(screen, "run_worker", side_effect=lambda coro, **kwargs: coro.close()),
    ):
        screen._show_edit_form(record)
        assert ("private-zone.example" not in inputs["#input_target"].value) is is_demo
        screen._action_save()
        assert update.call_args.args == ("private-zone.example", 89123, "private-label", target, 300)
        inputs["#input_target"].value = '"new value"'
        screen._action_save()
        assert update.call_args.args[3] == '"new value"'


@pytest.mark.asyncio
@pytest.mark.parametrize("target,is_demo,confirmed", [
    ("A[/b]C", False, True),
    ("X[red]Y", False, False),
    ("A[/b]C", True, True),
    ("X[red]Y", True, False),
])
async def test_record_delete_renders_literal_values_and_preserves_targets(
    target: str, is_demo: bool, confirmed: bool,
) -> None:
    screen = OVHDNSScreen()
    zone = "private-zone.example"
    screen._selected_zone = zone
    record = {"id": 89123, "fieldType": "TXT", "subDomain": "label[red]one",
              "target": target, "ttl": 300}
    service = SimpleNamespace(delete_record=AsyncMock(), refresh_zone=AsyncMock())
    app = SimpleNamespace(
        demo_mode=is_demo, redaction_service=RedactionService(),
        ovh_audit=MagicMock(), push_screen_wait=AsyncMock(),
    )
    pending = []

    async def interact_with_confirmation(modal: ConfirmActionScreen) -> bool:
        host = App()
        dismissed = []
        async with host.run_test() as pilot:
            await host.push_screen(modal, dismissed.append)
            await pilot.pause()
            expected_target = "Hidden" if is_demo else target
            expected_subdomain = screen._display_subdomain(record["subDomain"])
            description = modal.query_one("#modal_description", Static).render()
            assert description.plain == (
                f"Permanently delete TXT record {expected_subdomain} "
                f"pointing to {expected_target}."
            )
            assert any(
                str(span.style) == "bold"
                and description.plain[span.start:span.end] == expected_target
                for span in description.spans
            )
            prompt = modal.query_one("#confirm_prompt", Static).render()
            assert prompt.plain == f'Type "{expected_target}" to confirm:'
            field = modal.query_one("#confirm_input", Input)
            button = modal.query_one("#btn_confirm", Button)
            assert field.placeholder == expected_target
            field.value = expected_target.lower()
            await pilot.pause()
            assert button.disabled
            field.value = expected_target
            await pilot.pause()
            assert not button.disabled
            if confirmed:
                button.press()
            else:
                await pilot.press("escape")
            await pilot.pause()
        assert dismissed == [confirmed]
        return dismissed[0]

    app.push_screen_wait.side_effect = interact_with_confirmation
    with (
        patch.object(OVHDNSScreen, "app", new_callable=PropertyMock, return_value=app),
        patch.object(screen, "_get_selected_record", return_value=record),
        patch.object(screen, "_get_dns_service", return_value=service),
        patch.object(screen, "_load_records", new_callable=AsyncMock),
        patch.object(screen, "notify"),
        patch.object(screen, "run_worker", side_effect=lambda coro, **kwargs: pending.append(coro)),
    ):
        screen._action_delete()
        await pending[0]
    if confirmed:
        service.delete_record.assert_awaited_once_with(zone, record["id"])
        service.refresh_zone.assert_awaited_once_with(zone)
        app.ovh_audit.log_action.assert_called_once_with(
            "dns_delete_record", zone, {"record_id": record["id"], "target": target},
            confirmed=True,
        )
    else:
        service.delete_record.assert_not_awaited()
        service.refresh_zone.assert_not_awaited()
        app.ovh_audit.log_action.assert_not_called()


# ---------------------------------------------------------------------------
# Keys that press the screen's buttons
# ---------------------------------------------------------------------------


class _KeyHost(App):
    demo_mode = False
    redaction_service = None

    def on_mount(self) -> None:
        self.push_screen(OVHDNSScreen())


@pytest_asyncio.fixture
async def dns_screen():
    """The DNS screen on a bare host, with its sidebar and loaders stubbed out."""
    from servonaut.styles import CSS_FILES

    _KeyHost.CSS_PATH = CSS_FILES
    app = _KeyHost()
    with (
        patch.object(OVHDNSScreen, "workspace_sidebar", new=lambda self: Static(id="sidebar")),
        patch.object(OVHDNSScreen, "_load_domains", new=AsyncMock()),
        patch.object(OVHDNSScreen, "_load_rdns", new=AsyncMock()),
    ):
        async with app.run_test(size=(166, 47)) as pilot:
            await pilot.pause()
            yield app, pilot


@pytest.mark.asyncio
async def test_n_opens_the_record_form_like_the_click_and_types_n_in_a_field(dns_screen) -> None:
    app, pilot = dns_screen
    screen = app.screen
    screen._selected_zone = "example.net"
    form = screen.query_one("#record_form")
    assert not form.display
    await pilot.press("n")
    await pilot.pause()
    assert form.display
    assert app.focused is screen.query_one("#input_type", Input)
    await pilot.press("n")
    await pilot.pause()
    assert screen.query_one("#input_type", Input).value == "n"
    assert form.display


@pytest.mark.asyncio
async def test_d_opens_the_typed_confirm_and_deletes_nothing_before_it(dns_screen) -> None:
    from textual.widgets import DataTable

    app, pilot = dns_screen
    screen = app.screen
    service = SimpleNamespace(delete_record=AsyncMock())
    screen._selected_zone = "example.net"
    screen._records = [{"id": 7, "fieldType": "A", "subDomain": "www", "target": "192.0.2.1", "ttl": 300}]
    table = screen.query_one("#records_table", DataTable)
    table.add_columns("Type")
    table.add_row("A")
    screen.set_focus(table)
    with patch.object(screen, "_get_dns_service", return_value=service):
        await pilot.press("d")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmActionScreen)
        assert app.screen.query_one("#btn_confirm", Button).disabled
        service.delete_record.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_key_does_nothing_while_its_button_is_hidden(dns_screen) -> None:
    app, pilot = dns_screen
    screen = app.screen
    screen._selected_zone = "example.net"
    screen.query_one("#dns_actions").display = False
    await pilot.press("n")
    await pilot.pause()
    assert not screen.query_one("#record_form").display


@pytest.mark.asyncio
async def test_the_keys_show_on_their_buttons(dns_screen) -> None:
    from servonaut.widgets.action_button import label_words

    app, _pilot = dns_screen
    screen = app.screen
    for button_id, words in (("btn_add", "Add record"), ("btn_rdns_delete", "Delete rDNS")):
        button = screen.query_one(f"#{button_id}", Button)
        assert label_words(button) == words
        assert "▐" in button.label.plain
