"""The upgrade screen's name field, and what the Vault screen keeps between two actions."""
from __future__ import annotations

from functools import partial
from types import SimpleNamespace

import pytest

from servonaut.screens import vault as vault_screen
from servonaut.screens._vault_upgrade_part import UpgradePart as VaultUpgradePart
from servonaut.screens.vault_upgrade import VaultUpgradeScreen


class _Button:
    def __init__(self, disabled: bool) -> None:
        self.disabled, self.focused = disabled, False

    def focus(self) -> None:
        self.focused = True


@pytest.mark.parametrize("disabled", [False, True], ids=["name matches", "not yet"])
def test_enter_in_the_name_field_moves_to_the_button_and_upgrades_nothing(disabled) -> None:
    button = _Button(disabled)

    VaultUpgradeScreen._name_submitted(SimpleNamespace(query_one=lambda *args: button, _numbers_unread=lambda: False))

    assert button.focused is not disabled


@pytest.mark.parametrize(("newer", "shown"), [(True, "The key of “Ops” was replaced."),
                                              (False, 'The key of "Ops" was replaced.')], ids=["newer", "older"])
def test_the_headline_uses_one_kind_of_quotes(newer, shown) -> None:
    said = []
    screen = SimpleNamespace(
        scrub_for_display=str, _newer_on=lambda: newer, _learn_records=lambda: None, app=SimpleNamespace(demo_mode=False),
        query_one=lambda *args: SimpleNamespace(update=lambda content: said.append(str(content))))
    screen._without_private_detail = partial(vault_screen.VaultScreen._without_private_detail, screen)

    vault_screen.VaultScreen._status(screen, 'The key of "Ops" was replaced.')

    assert said == [shown]


@pytest.mark.asyncio
@pytest.mark.parametrize(("changes", "newer", "kept"),
                         [(True, True, "standing"), (False, True, "old failure"), (True, False, "old failure")],
                         ids=["an action", "a read", "the older format"])
async def test_a_new_action_clears_what_the_one_before_said(changes, newer, kept) -> None:
    screen = SimpleNamespace(
        _busy_work=[], _standing_status="standing", _status_raw="old failure", focused=None, _stop_waiting=None,
        _show_busy=lambda: None, _restore_focus=lambda: None, _newer_on=lambda: newer,
        call_after_refresh=lambda callback: None, _details_to_top=None)
    screen._status = lambda message: setattr(screen, "_status_raw", message)

    async with vault_screen.VaultScreen._busy(screen, "Working…", holds_screen=changes):
        assert screen._status_raw == kept


@pytest.mark.parametrize(("on_next", "moved"), [(True, False), (False, True)],
                         ids=["the next step's button", "another button"])
def test_after_an_action_the_next_step_keeps_the_focus(on_next, moved) -> None:
    actions, table, scrolled = object(), _Button(False), []
    button = SimpleNamespace(ancestors=[actions])
    parts = {"#vault_actions": actions, "#vault_table": table,
             "#vault_action_scroll": SimpleNamespace(scroll_home=lambda **kwargs: scrolled.append(True))}
    screen = SimpleNamespace(focused=button, _focused_next=button if on_next else None,
                             query_one=lambda selector, *args: parts[selector])

    vault_screen.VaultScreen._details_to_top(screen)

    assert table.focused is moved and scrolled == [True]


@pytest.mark.parametrize(("newer", "scrolled"), [(True, [True]), (False, [])], ids=["newer", "older"])
def test_another_record_chosen_in_the_list_shows_its_details_from_the_top(newer, scrolled) -> None:
    moved: list[bool] = []
    table = SimpleNamespace(cursor_row=0)
    shelf = SimpleNamespace(scroll_home=lambda **kwargs: moved.append(True))
    screen = SimpleNamespace(
        _facts_timer=None, _newer_on=lambda: newer, _table_mode="vaults", _selected_vault_id="one",
        _details_record=None, focused=table, _sync_facts=lambda: None, _apply_action_state=lambda: None,
        query_one=lambda selector, *args: table if selector == "#vault_table" else shelf)

    vault_screen.VaultScreen._repaint_facts(screen)
    vault_screen.VaultScreen._repaint_facts(screen)  # the same record again: a redraw
    assert moved == []
    table.cursor_row, screen._selected_vault_id = 1, "two"
    vault_screen.VaultScreen._repaint_facts(screen)

    assert moved == scrolled


@pytest.mark.asyncio
async def test_back_from_an_upgrade_the_details_are_at_their_top() -> None:
    done: list[str] = []

    async def load() -> None:
        done.append("read")

    screen = SimpleNamespace(_load=load, _details_to_top=lambda: done.append("top"),
                             call_after_refresh=lambda callback: callback())

    await VaultUpgradePart._reload_after_upgrade(screen, None)

    assert done == ["read", "top"]
