"""The server page, findings, logs and sign-in in another language, and names drawn as typed."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from textual.widgets import Input, OptionList, Static

from servonaut.screens import (
    _fleet_filter, _power_adapter, findings, instance_list, log_picker, login, memory_drift, power_confirm,
)
from servonaut.screens.bug_report import BugReportScreen
from servonaut.screens.login import LoginScreen
from servonaut.services.bug_report_service import BugReportReceipt
from servonaut.services.findings_service import FINDING_SEVERITIES, FINDING_STATUSES
from servonaut.services.plan_labels import FEATURE_LABELS
from servonaut.services.shared_servers import shared_row
from servonaut.widgets import fleet_values, instance_table
from tests._async_bounds import wait_until
from tests.test_basic_dialogs import BasicDialogHost
from tests.test_log_dialogs_presentation import INSTANCE, _service


def test_every_severity_and_state_of_a_finding_has_words() -> None:
    assert set(findings._SEVERITY_WORDS) == set(FINDING_SEVERITIES)
    assert set(findings._STATUS_WORDS) == set(FINDING_STATUSES)
    assert set(findings._MARKED) <= set(FINDING_STATUSES)


def test_every_severity_of_a_drift_has_words() -> None:
    assert set(memory_drift._SEVERITY_WORDS) == {"high", "medium", "low"}


@pytest.mark.parametrize("action", _power_adapter.POWER_ACTIONS)
def test_every_power_action_has_its_own_question(action: str) -> None:
    """Otherwise the word of the button would be put into a sentence about any action."""
    assert _power_adapter._CONFIRM_IDS[action] in power_confirm._WORDING


def test_the_words_for_starting_a_server_are_unchanged() -> None:
    button, title, question = power_confirm._WORDING["Start"]
    assert (button, title) == ("Start", "Start server")
    assert question == "Start [bold]${server}[/bold] (${provider})?"


def test_the_words_of_the_state_filter_are_not_used_for_a_provider() -> None:
    assert {group for group, _value in instance_list._CHIP_COUNTS} == {"state", "provider"}
    assert ("provider", "other") not in instance_list._CHIP_COUNTS


def test_a_shared_server_is_found_by_the_word_its_row_shows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(instance_table, "_SHARED", "geteilt")
    fields = instance_table._search_fields({"name": "web-1"}, ("ops",))
    assert {"shared", "geteilt", "ops"} <= set(fields)


@pytest.mark.asyncio
async def test_the_rows_for_own_paths_are_found_by_their_translated_words(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log_picker, "_ADD_WORDS", log_picker._ADD_WORDS | {"eintragen"})
    monkeypatch.setattr(log_picker, "_MANAGE_WORDS", log_picker._MANAGE_WORDS | {"suchen"})
    picker = log_picker.LogPickerModal(
        available_logs=["/var/log/syslog"], discovered_logs=[], instance=dict(INSTANCE), log_viewer_service=_service(),
    )

    def rows() -> set[str]:
        options = picker.query_one("#log_picker_list", OptionList).options
        return {option.id for option in options if (option.id or "").startswith("action:")}

    app = BasicDialogHost()
    async with app.run_test(size=(100, 30)) as pilot:
        app.push_screen(picker)
        await wait_until(lambda: bool(picker.query("#log_picker_search")))
        await pilot.pause()
        for query, expected in (
            ("eintragen", {"action:add_path"}),
            ("suchen", {"action:manage_paths"}),
            ("a", set()),
            ("st", set()),
            ("custom", {"action:add_path", "action:manage_paths"}),
        ):
            picker.query_one("#log_picker_search", Input).value = query
            await wait_until(lambda: rows() == expected)


class _AccountHost(BasicDialogHost):
    auth_service = None
    config_sync_service = None


@pytest.mark.asyncio
async def test_the_install_command_on_the_sign_in_page_is_complete() -> None:
    app = _AccountHost()
    async with app.run_test(size=(100, 30)) as pilot:
        app.push_screen(LoginScreen())
        await wait_until(lambda: bool(app.screen.query("#no_httpx_notice")))
        await pilot.pause()
        notice = app.screen.query_one("#no_httpx_notice", Static)
        assert "pip install 'servonaut[pro]'" in str(notice.content if notice.visual is None else notice.visual)


@pytest.mark.asyncio
@pytest.mark.parametrize("channel", ["backend", "github"])
async def test_the_receipt_of_a_report_shows_its_address_as_sent(
    channel: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("servonaut.screens.bug_report.webbrowser", MagicMock())
    receipt = BugReportReceipt(
        channel=channel, url="https://example.invalid/new?labels[]=bug&x=[b]", submitted_at_iso="",
        report_id="report-[1]",
    )
    row = MagicMock(spec=Static)
    screen = BugReportScreen()
    monkeypatch.setattr(screen, "query_one", MagicMock(return_value=row))
    monkeypatch.setattr(screen, "query", MagicMock())
    monkeypatch.setattr(BugReportScreen, "app", MagicMock())
    screen._show_receipt(receipt)
    shown = "\n".join(Static(call.args[0]).visual.plain for call in row.update.call_args_list)
    assert receipt.url in shown
    assert (receipt.report_id in shown) == (channel == "backend")


def test_the_sign_in_page_names_every_feature_as_the_other_messages_do() -> None:
    """The page has its own list so that the names can be translated."""
    assert login._FEATURE_LABELS == FEATURE_LABELS


def test_a_team_server_is_labelled_and_found_in_the_language_of_the_app(monkeypatch: pytest.MonkeyPatch) -> None:
    row = shared_row({"id": "srv-1", "name": "build-1", "hostname": "build.example.com"}, {"slug": "ops", "name": "Ops"})
    # In English the labels are the ones the row itself carries.
    assert _fleet_filter.provider_label(row) == row["provider"] == "Team Ops"
    assert _fleet_filter.state_label(row) == row["state"] == "shared"

    monkeypatch.setattr(_fleet_filter, "tr", lambda text, **values: f"<{text.format(**values)}>")
    monkeypatch.setattr(_fleet_filter, "trc", lambda _context, text: f"<{text}>")
    values = fleet_values.instance_values(row)
    assert (values["provider"], values["state"]) == ("<Team Ops>", "<shared>")
    assert "<team ops>" in instance_table._search_fields(row)
    # A label of its own says something the team name does not, so it stays.
    assert _fleet_filter.provider_label({**row, "provider": "Shared"}) == "Shared"


def test_the_state_a_provider_reports_is_shown_as_it_is() -> None:
    assert _fleet_filter.state_label({"state": "shared"}) == "shared"
    assert _fleet_filter.state_label({"state": "running"}) == "running"
    assert _fleet_filter.state_label({"state": None}) == ""
