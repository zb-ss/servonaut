"""Journey: the Connectors page against the pretend marketplace.

The user finds a connector, installs it, is told how to add an account, sees a
block appear, takes an update that may do more and removes the connector. The
app runs in this process; the registry, the package index and the installer are
the same pretend ones the command journeys use.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from textual.widgets import Button, Input, OptionList

from e2e.harness import market_hook
from e2e.harness.fake_providers import contract
from e2e.harness.fake_registry import connector
from e2e.harness.marketplace import STAND_IN, Marketplace
from e2e.journeys.tui.test_multi_account_settings import (
    _activate,
    _fleet,
    _focus,
    _loaded_accounts,
    _open_settings_panel,
    _type_into,
)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

_WAIT = 60.0


@pytest.fixture
def market(journey, e2e_ctx, seed, monkeypatch):
    from servonaut.config.schema import ConnectorsConfig
    from servonaut.connectors import trust_root
    from servonaut.connectors.market import service

    place = Marketplace(journey.ctx.root / "tui-market")
    place.arm(journey.child_env(e2e_ctx.sandbox))
    place.start()
    for name, value in place.child_env().items():
        monkeypatch.setenv(name, value)
    # What the harness does to a child process, done to this one and undone after.
    monkeypatch.setattr(trust_root, "RECOVERY_KEYS", trust_root.RECOVERY_KEYS)
    market_hook._trust(trust_root, place.registry.recovery_keys)
    monkeypatch.setattr(service.ConnectorMarket, "__init__", service.ConnectorMarket.__init__)
    market_hook._stand_in(service, str(place.control), str(STAND_IN))
    seed.config(connectors=ConnectorsConfig(package_index_url=place.index_url))
    yield place
    place.stop()


def _installed(e2e_ctx) -> list:
    path = e2e_ctx.sandbox.home / ".servonaut" / "connectors" / "installed.json"
    try:
        stored = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    records = stored["connectors"]
    return list(records.values()) if isinstance(records, dict) else records


def _versions(e2e_ctx) -> list:
    return [record["version"] for record in _installed(e2e_ctx)]


async def _answer_yes(t) -> None:
    await t.wait_for_screen("ConnectorAskScreen", timeout=_WAIT)
    await t.wait_until(lambda: t.focused_id() == "connectors_ask_cancel", desc="Cancel to have focus")
    await t.click("#connectors_ask_yes")
    screen = await t.wait_for_screen("ConnectorProgressScreen", timeout=_WAIT)
    await t.wait_until(lambda: not screen._at_work, desc="the work to end", timeout=_WAIT)


async def test_find_install_block_update_and_remove(tui, market, e2e_ctx):
    async with tui() as t:
        await t.nav("nav_connectors")
        await t.wait_for_screen("ConnectorsScreen")
        await t.wait_for_text(connector.TITLE, timeout=_WAIT)

        await t.press("slash")
        await t.type("journey")
        listing = t.on_screen("#connectors_list", OptionList)
        await t.wait_until(lambda: listing.option_count == 1, desc="one match")
        await t.press("enter")
        await t.press("i")
        await _answer_yes(t)
        await t.wait_for_text(f"Installed {connector.TITLE} {connector.OLD}.", timeout=_WAIT)
        await t.wait_for_text("It lists no servers until it has an account.")
        assert _versions(e2e_ctx) == [connector.OLD]
        await t.press("escape")

        market.registry.switch("block")
        await t.wait_for_screen("ConnectorsScreen")
        t.on_screen("#connectors_search", Input).value = ""
        await t.press("r")
        await t.wait_for_text("blocked · stopped", timeout=_WAIT)
        await t.wait_until(
            lambda: str(t.nav_button("nav_connectors").label) == "Connectors 1",
            desc="the sidebar to count it",
        )

        market.registry.switch("new-version")
        await t.wait_for_screen("ConnectorsScreen")
        await t.press("r")
        await t.wait_for_text(f"update to {connector.NEW}", timeout=_WAIT)
        await t.press("u")
        await t.wait_for_screen("ConnectorAskScreen", timeout=_WAIT)
        body = t.on_screen("#connectors_ask_scroll")
        await t.wait_for_text(connector.NEW_ADDRESS, screen_only=True)
        body.scroll_end(animate=False)
        await _answer_yes(t)
        await t.wait_for_text(f"Updated {connector.TITLE} to {connector.NEW}.", timeout=_WAIT)
        assert _versions(e2e_ctx) == [connector.NEW]
        await t.press("escape")
        await t.wait_for_screen("ConnectorsScreen")
        await t.wait_until(
            lambda: str(t.nav_button("nav_connectors").label) == "Connectors",
            desc="nothing to need attention",
        )

        await t.press("d")
        await t.wait_for_screen("ConfirmActionScreen")
        t.on_screen("#confirm_input", Input).value = connector.FAMILY
        await t.wait_until(
            lambda: not t.on_screen("#btn_confirm", Button).disabled, desc="Remove to be offered",
        )
        await t.click("#btn_confirm")
        await t.wait_until(lambda: _installed(e2e_ctx) == [], desc="it to be removed", timeout=_WAIT)


async def test_install_add_an_account_use_it_turn_off_and_remove(
    tui, market, e2e_ctx, providers
):
    contract.seed_fleet(providers.contract, ssh_port=22)
    account = providers.contract.get(contract.PRIMARY_ACCOUNT)
    token = e2e_ctx.sandbox.home / "journey.token"
    token.write_text(account.token, encoding="utf-8")
    page = f"connector_{connector.FAMILY}"

    async with tui() as t:
        await t.nav("nav_connectors")
        await t.wait_for_screen("ConnectorsScreen")
        await t.wait_for_text(connector.TITLE, timeout=_WAIT)
        await t.press("slash")
        await t.type("journey")
        listing = t.on_screen("#connectors_list", OptionList)
        await t.wait_until(lambda: listing.option_count == 1, desc="one match")
        await t.press("enter")
        await t.press("i")
        await _answer_yes(t)

        # The next step is offered: the connector's settings, with the form open.
        await t.wait_until(
            lambda: t.focused_id() == "connectors_progress_add_account", desc="the next step"
        )
        await t.press("enter")
        await t.wait_for_screen("SettingsScreen")
        await t.wait_until(
            lambda: t.find(f"#{page}_form") and t.on_screen(f"#{page}_form").display,
            desc="the form", timeout=_WAIT,
        )
        await _type_into(t, f"#{page}_account_label", "lab")
        await _type_into(t, f"#{page}_field_api_url", providers.contract_url)
        await _type_into(t, f"#{page}_field_token", f"file:{token}")
        await _activate(t, f"#btn_{page}_account_form_test")
        await t.wait_for_text("Connected. 1 server on the first page.", timeout=_WAIT)
        await _activate(t, f"#btn_{page}_account_save")
        await t.wait_for_toast("Saved the account lab.")
        assert list(await _loaded_accounts(t, page)) == ["lab"]
        await _fleet(t, contains={"web-1"})

        await _open_settings_panel(t, page)
        await _focus(t, f"#{page}_enabled")
        await t.press("space")
        await t.press("ctrl+s")
        await t.wait_for_toast(f"{connector.TITLE} is switched off.")
        await t.nav("nav_list")
        await t.wait_for_screen("InstanceListScreen")
        await t.wait_until(
            lambda: "web-1" not in str(t.table_rows("InstanceTable")), desc="its server gone"
        )

        await t.nav("nav_connectors")
        await t.wait_for_screen("ConnectorsScreen")
        await t.wait_for_text(connector.TITLE, timeout=_WAIT)
        await t.press("d")
        await t.wait_for_screen("ConfirmActionScreen")
        await t.wait_for_text("lab", screen_only=True)
        t.on_screen("#confirm_input", Input).value = connector.FAMILY
        await t.wait_until(
            lambda: not t.on_screen("#btn_confirm", Button).disabled, desc="Remove to be offered",
        )
        await t.click("#btn_confirm")
        await t.wait_until(lambda: _installed(e2e_ctx) == [], desc="it to be removed", timeout=_WAIT)


async def test_hostile_text_in_the_list_is_shown_as_text(tui, market, monkeypatch):
    markup = "[b]Loud[/b] [@click=app.quit]press[/]"
    long = "Long " + "n" * 59  # as long as a title may be
    other = market.registry._other

    def entry(name: str, title: str) -> dict:
        made = other()
        return {**made, "id": f"acme/{name}", "family": name, "title": title}

    hostile = [
        entry("loud", markup),
        entry("longname", long),
        entry("control", "Bad\x1b[2J\x07name"),
        entry("endless", "e" * 5000),
    ]
    entries = iter(hostile)
    first = next(entries)
    real_publish = market.registry._publish
    real_sign = market.registry._signing.sign

    def sign(payload: dict, **named):
        payload["connectors"] += list(entries)
        return real_sign(payload, **named)

    monkeypatch.setattr(market.registry, "_other", lambda: first)
    monkeypatch.setattr(market.registry._signing, "sign", sign)
    market.registry._sequence += 1
    real_publish()

    async with tui() as t:
        await t.nav("nav_connectors")
        await t.wait_for_screen("ConnectorsScreen")
        listing = t.on_screen("#connectors_list", OptionList)
        # The two that break the rules for a text are left out; the rest stays.
        await t.wait_until(lambda: listing.option_count == 3, desc="the list", timeout=_WAIT)
        await t.wait_for_text("[b]Loud[/b]", screen_only=True)
        for index in range(listing.option_count):
            listing.highlighted = index
            await t.settle()
        drawn = t.rendered_text(screen_only=True)
        assert "\x1b" not in drawn and "\x07" not in drawn and "Bad" not in drawn
        listing.highlighted = [
            listing.get_option_at_index(i).id for i in range(listing.option_count)
        ].index("acme/loud")
        await t.settle()
        await t.press("enter")
        await t.wait_for_screen("ConnectorDetailsScreen")
        await t.wait_for_text(markup, screen_only=True)
        await t.press("escape")
        await t.wait_for_screen("ConnectorsScreen")


async def _listed(t) -> None:
    await t.nav("nav_list")
    await t.wait_for_screen("InstanceListScreen")


async def _find(t) -> None:
    await t.nav("nav_connectors")
    await t.wait_for_screen("ConnectorsScreen")
    await t.wait_for_text(connector.TITLE, timeout=_WAIT)
    await t.press("slash")
    await t.type("journey")
    listing = t.on_screen("#connectors_list", OptionList)
    await t.wait_until(lambda: listing.option_count == 1, desc="one match")
    await t.press("enter")


@pytest.mark.timeout(240)  # two commands and a whole install in one app
async def test_a_block_and_a_removal_from_a_terminal_are_followed(
    tui, market, e2e_ctx, providers, cli,
):
    contract.seed_fleet(providers.contract, ssh_port=22)
    token = e2e_ctx.sandbox.home / "journey.token"
    token.write_text(providers.contract.get(contract.PRIMARY_ACCOUNT).token)
    page = f"connector_{connector.FAMILY}"
    stopped = f"{connector.TITLE} stopped: this version was blocked."
    async with tui() as t:
        await _find(t)
        await t.press("i")
        await _answer_yes(t)
        await t.press("enter")
        await t.wait_for_screen("SettingsScreen")
        await t.wait_until(
            lambda: t.find(f"#{page}_form") and t.on_screen(f"#{page}_form").display,
            desc="the account form", timeout=_WAIT,
        )
        await _type_into(t, f"#{page}_account_label", "lab")
        await _type_into(t, f"#{page}_field_api_url", providers.contract_url)
        await _type_into(t, f"#{page}_field_token", f"file:{token}")
        await t.press("ctrl+s")
        await _listed(t)
        await t.wait_for_text("web-1", timeout=_WAIT)

        async def account(*args: str) -> None:
            done = await asyncio.to_thread(
                cli, e2e_ctx.sandbox, "connector", "account", *args,
            )
            assert done.returncode == 0, done.stderr

        def listed() -> int:
            return sum(row.get("provider") == connector.FAMILY for row in t.app.instances)

        # ``account add`` only asks at a terminal: write what it would.
        saved = e2e_ctx.sandbox.home / ".servonaut" / "config.json"
        data = json.loads(saved.read_text(encoding="utf-8"))
        accounts = data["connectors"]["providers"][0]["accounts"]
        other = e2e_ctx.sandbox.home / "second.token"
        other.write_text(providers.contract.get(contract.SECOND_ACCOUNT).token)
        accounts.append({
            **accounts[0], "uid": "b" * 32, "label": "second",
            "secrets": {"token": f"file:{other}"},
        })
        saved.write_text(json.dumps(data), encoding="utf-8")
        await t.press("r")
        await t.wait_until(
            lambda: listed() == 2, desc="the new account's server", timeout=_WAIT,
        )
        await account("remove", connector.FAMILY, "second", "--yes")
        await t.press("r")
        await t.wait_until(
            lambda: listed() == 1,
            desc="the removed account's server to go", timeout=_WAIT,
        )

        market.registry.switch("block")
        await _find(t)
        await t.press("r")
        await t.wait_for_text("blocked", timeout=_WAIT)
        await _listed(t)
        await t.wait_for_text(stopped, timeout=_WAIT)
        await t.settle()
        assert "stale:" not in t.rendered_text()

        await _find(t)
        await t.press("enter")
        await t.wait_for_screen("ConnectorDetailsScreen")
        done = await asyncio.to_thread(
            cli, e2e_ctx.sandbox, "connector", "remove", connector.FAMILY, "--yes",
        )
        assert done.returncode == 0, done.stderr
        await t.press("d")
        await t.wait_for_screen("ConnectorsScreen")
        await t.wait_until(
            lambda: any("is not installed any more" in m for _, m in t.toasts()),
            desc="the sentence",
        )
        await t.wait_until(
            lambda: all(row.get("provider") != connector.FAMILY for row in t.app.instances),
            desc="its servers to leave the list", timeout=_WAIT,
        )
        await _listed(t)
        await t.settle()
        assert stopped not in t.rendered_text()
        assert not any("refresh error" in message for _, message in t.toasts())
