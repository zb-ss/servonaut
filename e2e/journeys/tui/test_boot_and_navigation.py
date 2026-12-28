"""Journey: start the TUI and move around it.

Covers first launch with an empty home, launch with a seeded fleet, a tour of
every sidebar destination a signed-out user can reach (at a roomy and a
small terminal size), the entries hidden until sign-in, the command palette,
the help screen, returning to the root screen and quitting.
"""

from __future__ import annotations

import logging
import time

import boto3
import pytest

from e2e.harness import fleet
from e2e.harness.pilot import DEFAULT_SIZE, SMALL_SIZE

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

# Where each sidebar entry leads. Built from what a user sees, not from the
# sidebar's own lookup table, so a mismatch between the two is caught.
DESTINATIONS = {
    "nav_list": "InstanceListScreen",
    "nav_custom_servers": "CustomServersScreen",
    "nav_keys": "KeyManagementScreen",
    "nav_memory": "FleetMemoryScreen",
    "nav_secrets": "SecretsScreen",
    "nav_findings": "FindingsScreen",
    "nav_agent_activity": "AgentActivityScreen",
    "nav_settings": "SettingsScreen",
    "nav_aws_manage": "AWSManagerScreen",
    "nav_aws_s3": "ObjectStorageScreen",
    "nav_cloudwatch": "CloudWatchBrowserScreen",
    "nav_ip_ban": "IPBanScreen",
    "nav_cloudtrail": "CloudTrailBrowserScreen",
    "nav_login": "LoginScreen",
    "nav_bug_report": "BugReportScreen",
}

# The tour runs in legs, each in its own session. Every screen switch builds
# and styles a whole screen with its sidebar, which costs seconds of CPU on a
# busy machine; one session through every destination could outlast the
# journey's time limit there. Each leg still moves from screen to screen.
TOUR_LEGS = {
    "fleet": ("nav_list", "nav_custom_servers", "nav_keys", "nav_memory", "nav_secrets"),
    "account": (
        "nav_findings", "nav_agent_activity", "nav_settings", "nav_login", "nav_bug_report",
    ),
    "aws": ("nav_aws_manage", "nav_aws_s3", "nav_cloudwatch", "nav_ip_ban", "nav_cloudtrail"),
}
assert {nav for leg in TOUR_LEGS.values() for nav in leg} == set(DESTINATIONS)
# Hidden from a signed-out user: they need an account (and a plan) first.
HIDDEN_WHEN_SIGNED_OUT = ("nav_teams", "nav_vault", "nav_ca")
# Provider sections stay hidden until that provider is configured.
HIDDEN_WITHOUT_PROVIDERS = (
    "nav_ovh_manage",
    "nav_ovh_dns",
    "nav_ovh_s3",
    "nav_hetzner_manage",
    "nav_hetzner_s3",
)


def _seed_fleet(seed) -> None:
    seed.config()
    seed.cache(fleet.cache_rows(), fresh=True)


async def test_first_launch_with_an_empty_home(tui, seed, fake_cloud):
    async with tui() as t:
        # First launch writes a config with the relay pointed at the API the
        # app was started against.
        await t.wait_until(lambda: seed.config_path.is_file(), desc="config created")
        assert seed.read_config()["relay"]["base_url"] == fake_cloud.url
        # No cache and no reachable AWS: the fleet stays empty, the failure
        # is reported, and the app keeps running.
        await t.wait_for_text("AWS · could not be listed:")
        assert t.table_rows("InstanceTable") == []
        # The line says it; a start sends no notice for it.
        assert not any("AWS refresh failed" in message for _, message in t.toasts())
        assert t.screen_name() == "InstanceListScreen"
        # The update check asked the (fake) package index and found nothing newer.
        await t.wait_until(
            lambda: fake_cloud.requests("/pypi/servonaut/json"), desc="update check request"
        )
        await t.settle()
        assert not t.nav_reachable("nav_update")
        assert not any("Update available" in message for _, message in t.toasts())


async def test_seeded_home_shows_the_fleet_at_once(tui, seed):
    _seed_fleet(seed)
    async with tui() as t:
        rows = await t.wait_until(lambda: t.table_rows("InstanceTable"), desc="fleet rows")
        names = [row[1] for row in rows]
        assert names == [host.name for host in fleet.AWS_FLEET]
        await t.wait_for_text(*names, fleet.EDGE_1.public_ip)
        # A fresh cache means no background refresh was needed.
        await t.settle()
        assert not any("Refreshing" in message for _, message in t.toasts())


@pytest.mark.parametrize("leg", TOUR_LEGS)
@pytest.mark.parametrize("size", [DEFAULT_SIZE, SMALL_SIZE], ids=["160x50", "80x24"])
async def test_sidebar_tour_reaches_every_destination(tui, seed, size, leg):
    _seed_fleet(seed)
    async with tui(size=size) as t:
        if size == SMALL_SIZE:
            # Below about 110 columns the navigation starts hidden: the user
            # opens it with the "Show navigation" control.
            assert not t.nav_reachable("nav_list")
            await t.click(t.on_screen("#workspace_navigation"))
            await t.wait_until(lambda: t.nav_reachable("nav_list"), desc="navigation shown")
        for nav_id in HIDDEN_WHEN_SIGNED_OUT + HIDDEN_WITHOUT_PROVIDERS:
            assert not t.nav_reachable(nav_id), f"{nav_id} should be hidden"

        for nav_id in TOUR_LEGS[leg]:
            screen_name = DESTINATIONS[nav_id]
            await t.nav(nav_id)
            if nav_id == "nav_bug_report":
                # Reporting a bug starts with a consent prompt; declining it
                # closes the report again.
                await t.wait_for_screen("BugReportConsentModal")
                await t.press("escape")
                await t.wait_for_toast("Bug report cancelled")
                await t.wait_until(
                    lambda: "BugReportScreen" not in t.stack_names(), desc="report closed"
                )
            else:
                await t.wait_for_screen(screen_name)
                await t.settle()
            # Every full screen keeps the sidebar, so the tour can go on.
            assert t.nav_reachable("nav_list"), f"no way back from {screen_name}"

        await t.nav("nav_list")
        await t.wait_for_screen("InstanceListScreen")


async def test_palette_reaches_screens_and_respects_sign_in_gates(tui, seed):
    _seed_fleet(seed)
    async with tui() as t:
        await t.palette("Go to Custom servers")
        await t.wait_for_screen("CustomServersScreen")

        # Gated destinations stay out of the command palette when signed out.
        for hidden_query in ("Go to Teams", "Go to Config sync", "Go to BW SSH vault"):
            await t.press("ctrl+p")
            await t.wait_for_screen("CommandPalette")
            await t.type(hidden_query)
            from textual.command import CommandList

            command_list = t.on_screen(CommandList)
            await t.wait_until(
                lambda: command_list.option_count == 1
                and "No matches found" in str(command_list.get_option_at_index(0).prompt),
                desc=f"{hidden_query!r} hidden while signed out",
            )
            await t.press("escape")
            await t.wait_until(
                lambda: t.screen_name() != "CommandPalette", desc="palette closed"
            )
        assert t.screen_name() == "CustomServersScreen"

        # Adaptive screens stay reachable and offer sign-in cleanly.
        await t.palette("Go to Secrets")
        await t.wait_for_screen("SecretsScreen")


async def test_help_back_to_root_and_quit(tui, seed):
    _seed_fleet(seed)
    async with tui() as t:
        # Single-key shortcuts act on the fleet table, which has focus at
        # start-up; make sure of it before using them.
        await t.focus_instance_table()
        await t.press("question_mark")
        await t.wait_for_screen("HelpScreen")
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")

        # Leaving a top-level screen returns to the fleet, never to nothing.
        await t.palette("Go to Local SSH keys")
        await t.wait_for_screen("KeyManagementScreen")
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")

        await t.focus_instance_table()
        await t.press("q")
        await t.wait_until(lambda: t.app.return_code is not None, desc="app exit")
        assert t.app.return_code == 0


async def test_double_clicking_the_highlighted_row_opens_the_server_once(tui, seed):
    _seed_fleet(seed)
    async with tui() as t:
        await t.wait_until(lambda: t.table_rows("InstanceTable"), desc="fleet rows")
        table = t.on_screen("InstanceTable")
        # Arrow keys leave a row highlighted; the user then double-clicks it.
        table.focus()
        await t.press("down")
        await t.wait_until(lambda: table.cursor_row == 1, desc="second row highlighted")
        header = table.header_height if table.show_header else 0
        y = table.gutter.top + header + table.ordered_rows[0].height - int(table.scroll_offset.y)
        assert await t.pilot.click(table, offset=(table.gutter.left + 1, y), times=2)

        await t.wait_for_screen("ServerActionsScreen")
        await t.settle()
        stack = [type(screen).__name__ for screen in t.app.screen_stack]
        assert stack.count("ServerActionsScreen") == 1, stack
        # One Back returns to the list: there is no second copy underneath.
        await t.press("escape")
        await t.wait_for_screen("InstanceListScreen")


async def test_a_frozen_interface_logs_where_it_was_stuck(tui, seed, monkeypatch, caplog):
    monkeypatch.setenv("SERVONAUT_UI_STALL_SECONDS", "2")
    _seed_fleet(seed)
    async with tui() as t:
        await t.wait_until(lambda: t.table_rows("InstanceTable"), desc="fleet rows")
        caplog.set_level(logging.WARNING, logger="servonaut.utils.ui_stall_watchdog")

        def blocking_work() -> None:
            time.sleep(3)  # work that blocks the event loop

        t.app.call_later(blocking_work)

        def messages() -> list[str]:
            return [record.getMessage() for record in caplog.records if record.name == "servonaut.utils.ui_stall_watchdog"]

        def stall_logged() -> bool:
            # Any other long render may be logged too; this stall names the work.
            logged = messages()
            stalls = [index for index, m in enumerate(logged) if "busy in:" in m and "in blocking_work" in m]
            return bool(stalls) and any("responding again" in m for m in logged[stalls[0]:])

        await t.wait_until(stall_logged, desc="the stall and its end logged")


async def test_a_home_without_aws_credentials_says_nothing_about_aws(tui, seed, monkeypatch):
    """A Hetzner- or OVH-only user, or a new teammate, has no AWS credentials at all.

    Nothing was ever listed and nothing can be, so the fleet stays empty without
    an "AWS refresh failed" warning or a "no EC2 instances" note on every start.
    """
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(seed.home / "no-aws" / "credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(seed.home / "no-aws" / "config"))
    # boto3's process-wide session keeps the credentials an earlier journey
    # found; a freshly started app has none.
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    seed.config()
    async with tui() as t:
        aws = t.app.provider_inventory("aws").bindings[0].service
        await t.wait_until(lambda: aws.last_fetch_exception is not None, desc="the AWS refresh")
        await t.settle()
        assert t.table_rows("InstanceTable") == []
        assert not [message for _, message in t.toasts() if "AWS" in message or "EC2" in message]
        assert t.app.lasting_notes.all() == []
        assert aws.credentials_missing
