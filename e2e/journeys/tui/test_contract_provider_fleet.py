"""Journey: servers of a provider added through the provider contract, in the TUI.

``examplecloud`` is a fake provider registered at run time, with two accounts
that each hold a server named ``web-1``; the ``lab`` one is the loopback SSH
server, known only by its host name, user and port. Both are listed under
their account and the provider's chip narrows the table to them. SSH and the
Console reach the lab server with the provider's hints, and Reboot asks first,
then restarts that account's server only. When the provider then stops
answering, a restarted app still shows the cached servers and says so. A
server id repeated by the second account is reported, and an incomplete
listing leaves the cache file untouched.
"""

from __future__ import annotations

import threading

import pytest

from e2e.harness import console_screen as cs
from e2e.harness import fleet, remote_fleet
from e2e.harness.fake_providers import contract

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd, pytest.mark.asyncio]

MAIN = f"{contract.PRIMARY_ACCOUNT}/web-1"
LAB = f"{contract.SECOND_ACCOUNT}/web-1"
ROWS = {fleet.APP_1.name, MAIN, LAB}
FELL_BACK = r"^ExampleCloud refresh failed: .*Showing cached instances\.$"


def _seed(seed, sshd, moto) -> None:
    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    sshd.install_client_key(seed.home, remote_fleet.WEB_1_KEY)
    seed.config(
        aws=seed.aws_config(regions=[fleet.APP_1.region]),
        instance_keys={f"examplecloud-{contract.LAB_WEB_1_ID}": remote_fleet.WEB_1_KEY_PATH},
        # The shortest wait between two state reads after a power action.
        power_poll_interval_seconds=0.2,
    )


def _names(t) -> set[str]:
    return {row[1] for row in t.table_rows("InstanceTable")}


async def _wait_for_fleet(t) -> None:
    await t.wait_until(lambda: _names(t) == ROWS, desc="AWS and both accounts' servers")


def _listings(providers) -> list:
    return providers.requests("contract", method="GET", path="/servers")


async def test_list_filter_connect_and_reboot_then_the_provider_stops_answering(
    tui, seed, moto, providers, sshd, journey, contract_provider
):
    from servonaut.screens.instance_list import FleetChip

    _seed(seed, sshd, moto)
    lab = contract_provider.get(contract.SECOND_ACCOUNT)

    async with tui() as t:
        await _wait_for_fleet(t)
        await t.wait_for_text(MAIN, LAB, "ExampleCloud")

        chip = next(
            c for c in t.find(FleetChip) if (c.group, c.value) == ("provider", "examplecloud")
        )
        await t.click(chip)
        await t.wait_until(lambda: _names(t) == {MAIN, LAB}, desc="only ExampleCloud's servers")
        await t.focus_instance_table()
        await t.press("x")
        await _wait_for_fleet(t)

        # SSH: the host name, user and port the provider suggests.
        await t.select_instance(LAB)
        await t.press("s")
        # The toast names the server without its account, for every provider.
        await t.wait_for_toast("SSH session launched for web-1")
        await t.wait_until(
            lambda: sshd.target.sessions("shell"), desc="a shell on the SSH server"
        )
        argv = journey.shims.calls("ssh")[-1].argv
        assert argv[-1] == "deploy@localhost"
        assert argv[argv.index("-p") + 1] == str(sshd.target.port)
        logins = sshd.target.sessions("auth")
        assert logins and all(a["accepted"] and a["user"] == "deploy" for a in logins)

        # The Console opens on the same server.
        await cs.open_run(t, LAB)
        line = await cs.run_and_wait(t, "hostname")
        assert line.startswith("✓ exit 0"), line
        assert "web-1" in cs.pane(t).lines
        assert "hostname" in sshd.target.commands()[-1]

        await t.nav("nav_list")
        await t.wait_for_screen("InstanceListScreen")
        await _wait_for_fleet(t)
        await t.select_instance(LAB)
        await t.press("enter")
        await t.wait_for_screen("ServerActionsScreen")
        await t.wait_for_text("ExampleCloud")
        await t.wait_until(
            lambda: t.on_screen("#btn_power_reboot").disabled is False, desc="Reboot enabled"
        )

        await t.click("#btn_power_reboot")
        await t.wait_for_screen("PowerActionConfirmModal")
        await t.wait_until(lambda: t.focused_id() == "btn_power_confirm_no", desc="No focused")
        await t.wait_for_text(f"Reboot {LAB} (ExampleCloud)?", screen_only=True)
        assert providers.mutations() == []
        await t.click("#btn_power_confirm_yes")
        await t.wait_for_toast(rf"^Reboot sent to {LAB}\.$")

    assert [(e["account"], e["api_path"]) for e in providers.mutations("contract")] == [
        (contract.SECOND_ACCOUNT, f"/servers/{contract.LAB_WEB_1_ID}/actions/reboot")
    ]
    # Read until it left "pending".
    reads = providers.requests(
        "contract", method="GET", path=f"/servers/{contract.LAB_WEB_1_ID}"
    )
    assert len(reads) >= 2 and lab.pending_reads[contract.LAB_WEB_1_ID] == 0

    # Restarted app, right after the reboot, with a provider that stops answering:
    # the listing is held until the cached rows have been seen.
    release = threading.Event()
    for account in contract_provider.all():
        account.hold = release
        account.fail = True
    answered = len(_listings(providers))

    async with tui() as t:
        await _wait_for_fleet(t)
        await t.wait_for_text(MAIN, LAB)
        assert len(_listings(providers)) == answered, "the rows came from the cache"

        release.set()
        # Nobody asked for this refresh: the line says it, no notice does.
        await t.wait_for_text("ExampleCloud · not refreshed:")
        assert f"{contract.SECOND_ACCOUNT}: " in _note(t), _note(t)
        assert not any("refresh failed" in text for _, text in t.toasts())
        await t.settle()
        assert _names(t) == ROWS

        # A refresh the user asks for ends the same way.
        warned = len(t.toasts())
        await t.focus_instance_table()
        await t.press("r")
        await t.wait_until(
            lambda: any(
                text.startswith("ExampleCloud refresh failed") for _, text in t.toasts()[warned:]
            ),
            desc="the failed refresh reported",
        )
        await t.settle()
        assert _names(t) == ROWS
        await t.wait_for_text(MAIN, LAB)


def _note(t):
    """The full sentence behind the line's Details, or nothing."""
    return " ".join(note.full for note in t.app.lasting_notes.all())


async def test_repeated_ids_are_reported_and_an_incomplete_listing_is_not_cached(
    tui, seed, moto, providers, sshd, contract_provider
):
    _seed(seed, sshd, moto)
    lab = contract_provider.get(contract.SECOND_ACCOUNT)
    lab_cache = seed.data_dir / f"examplecloud_cache.{contract.SECOND_ACCOUNT}.json"

    async with tui() as t:
        await _wait_for_fleet(t)

        lab.repeats_others = True
        await t.focus_instance_table()
        await t.press("r")
        # A state that lasts: the line above the list says it, no notice does.
        await t.wait_for_text("ExampleCloud · incomplete (")
        repeated = (
            f"({contract.SECOND_ACCOUNT}). 1 server has the same id as a server of "
            f"{contract.PRIMARY_ACCOUNT} and is not listed"
        )
        await t.wait_until(lambda: repeated in _note(t), desc="the repeated id on the line")
        await t.settle()
        assert _names(t) == ROWS

        lab.repeats_others = False
        lab.incomplete = True
        saved = lab_cache.read_bytes()
        await t.press("r")
        unread = f"({contract.SECOND_ACCOUNT}). {contract.INCOMPLETE_REASON}"
        await t.wait_until(lambda: unread in _note(t), desc="the unread part on the line")
        await t.settle()
        assert _names(t) == ROWS
        assert lab_cache.read_bytes() == saved
