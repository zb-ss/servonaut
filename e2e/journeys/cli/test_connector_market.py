"""Journeys: the marketplace commands, as a person runs them.

A pretend registry signs a list for one connector (the journeys' own, written
with the MCP SDK), a pretend package index holds its requirements and a
stand-in does the installer's work. Questions are answered on a terminal.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness.fake_providers import contract
from e2e.harness.fake_registry import BLOCK_REASON, WARNING_REASON, connector
from e2e.harness.market_world import MarketWorld
from e2e.harness.processes import belongs_to_sandbox

pytestmark = [pytest.mark.e2e_pr]

FAMILY = connector.FAMILY
QUESTION = f"Install {connector.TITLE}? [y/N] "
UPDATE_QUESTION = f"Update {connector.TITLE} to {connector.NEW}? [y/N] "


@pytest.fixture
def world(journey, fake_cloud, providers, cli, servonaut_cmd):
    place = MarketWorld.open(journey, fake_cloud, providers, cli, servonaut_cmd)
    yield place
    place.close()


def test_search_and_info(world):
    found = world.run("search")
    assert found.returncode == 0, found.describe()
    assert f"{connector.CONNECTOR_ID}" in found.stdout and "Reviewed" in found.stdout
    assert "needs Servonaut 99.0.0 or newer" in found.stdout
    assert "2 connectors match." in found.stdout

    none = world.run("search", "nothing-like-this")
    assert 'No connector matches "nothing-like-this". The list has 2 connectors' in none.stdout

    info = world.run("info", FAMILY)
    assert info.returncode == 0, info.describe()
    for line in (
        "What it can do:", "list_snapshots (reads only)", "hard_restart (changes things)",
        "the address you enter as API address", "Token (secret, required)",
        "It runs as you.",
    ):
        assert line in info.stdout, line
    missing = world.run("info", "nightbox-of-nobody")
    assert missing.returncode == 1 and "The list has no connector named" in missing.stderr
    assert world.installed_record() is None


def test_install_add_an_account_and_its_servers_are_listed(world):
    refused = world.run("install", FAMILY)
    assert refused.returncode == 1 and "needs a person" in refused.stderr
    assert world.market.registry.requests == [], "asked a server before refusing"

    with world.talk("install", FAMILY) as app:
        app.expect(QUESTION)
        assert "This is the first connector on this computer" in app.text
        assert world.installed_record() is None, "installed before the yes"
        app.send("y")
        assert app.finish() == 0, app.text
    for line in ("Installing its packages… done", f"Installed {connector.TITLE} 1.0.0.",
                 f"servonaut connector account add {FAMILY}"):
        assert line in app.text, app.text
    assert "simple/acme-units/" in " ".join(world.market.index.paths)

    added = world.add_account()
    assert "Added the account lab" in added
    listed = json.loads(world.run("list", "--json").stdout)
    (item,) = listed["connectors"]
    assert (item["family"], item["version"], item["origin"], item["label"], item["verdict"]) == (
        FAMILY, "1.0.0", "index", "reviewed", "listed",
    )
    assert [(a["label"], a["state"]) for a in item["accounts"]] == [("lab", "ready")]
    plain = world.run("list").stdout
    assert "(unreviewed)" not in plain and "account lab: ready" in plain

    assert world.servers() >= {"web-1"}

    verified = world.run("verify", FAMILY)
    assert verified.returncode == 0 and "are as they were installed" in verified.stdout
    again = world.run("update", "--check")
    assert "Every connector from the list is up to date." in again.stdout


def test_a_no_leaves_nothing_behind(world):
    with world.talk("install", FAMILY) as app:
        app.expect(QUESTION)
        app.send("")
        assert app.finish() == 1
    assert "Nothing was changed." in app.text
    assert world.installed_record() is None
    assert world.left_over() == {"index"}
    assert world.market.installer_calls() == []
    assert not [path for path in world.market.registry.requests if "/packages/" in path]


def test_an_update_that_may_do_more_is_asked_about(world):
    world.install()
    world.add_account()
    world.market.registry.switch("new-version")

    check = world.run("update", "--check")
    assert check.returncode == 0 and f"{FAMILY}: 1.0.0 -> 1.1.0" in check.stdout

    with world.talk("update") as app:
        app.expect(UPDATE_QUESTION)
        app.send("n")
        assert app.finish() == 1
    assert world.installed_record()["version"] == "1.0.0"

    with world.talk("update", FAMILY) as app:
        app.expect(UPDATE_QUESTION)
        for line in (
            connector.NOTES,
            f"+ contacts a new address: {connector.NEW_ADDRESS}",
            "+ new extra tool for AI agents: delete_snapshot (changes things)",
            "+ new setting: Region (text, optional)",
            "Your account (lab) and its saved settings are passed to the new version.",
            "1.0.0 stays in use until 1.1.0 is installed and has started.",
        ):
            assert line in app.text, f"{line!r} not in:\n{app.text}"
        app.send("y")
        assert app.finish() == 0, app.text
    assert "Starting it once… done" in app.text and "Updated Journey Cloud to 1.1.0." in app.text
    assert world.installed_record()["version"] == "1.1.0"
    assert len(world.releases()) == 1, "the old release stayed"
    assert world.servers() >= {"web-1"}


def test_a_block_stops_it_and_its_servers_stay_as_last_seen(world):
    world.install()
    world.add_account()
    before = world.servers()
    calls = len(world.providers.requests("contract"))
    world.market.registry.switch("block")

    check = world.run("update", "--check")
    assert f"{connector.TITLE} 1.0.0 is blocked and has been stopped" in check.stdout
    assert "up to date" not in check.stdout
    listed = world.run("list")
    assert f"{connector.TITLE} 1.0.0 ({connector.CONNECTOR_ID}) was blocked on" in listed.stdout
    assert f"Reason given by the Servonaut registry: {BLOCK_REASON}" in listed.stdout
    assert "Accounts: lab." in listed.stdout and "account lab: blocked" in listed.stdout
    (item,) = json.loads(world.run("list", "--json").stdout)["connectors"]
    assert item["verdict"] == "blocked"

    # The saved rows are still within their time, and the reader is told all the same.
    text = world.listing()
    assert world.shown(text) == before, text
    assert "Warning: the Journey Cloud inventory could not be refreshed" in text, text
    assert "was blocked on" in text, text
    with world.talk() as app:  # the server list of the app itself
        app.expect("Journey Cloud stopped: this version was blocked.")
        app.expect("web-1")
        app.press(b"\x11")
        app.finish()
        assert "Journey Cloud · " not in app.text, app.text  # said once, by the line
    refused = world.ask("server_reboot", identifier="lab/web-1")
    assert "was blocked on" in refused and BLOCK_REASON in refused, refused
    assert len(world.providers.requests("contract")) == calls, "the connector still ran"

    with world.talk("install", FAMILY, "--reinstall") as app:
        assert app.finish() == 1
    assert "is blocked and can't be installed" in app.text


def test_a_warning_is_said_and_it_keeps_running(world):
    world.install()
    world.add_account()
    world.market.registry.switch("warn")
    world.run("update", "--check")

    listed = world.run("list")
    assert f"warning about {connector.TITLE} 1.0.0: {WARNING_REASON}. It keeps running." in listed.stdout
    assert "account lab: ready" in listed.stdout
    text = world.listing()
    assert "web-1" in world.shown(text), text


def test_after_the_signing_key_is_replaced_an_unlisted_connector_stops(world):
    world.install()
    world.add_account()
    world.servers()
    world.market.registry.switch("revoke-key")
    world.run("update", "--check")

    listed = world.run("list")
    assert "has been stopped" in listed.stdout and "account lab: not listed" in listed.stdout
    (item,) = json.loads(world.run("list", "--json").stdout)["connectors"]
    assert item["verdict"] == "not_listed", item
    text = world.listing()
    assert "web-1" in world.shown(text) and "is not in Servonaut's list" in text, text
    refused = world.ask("server_reboot", identifier="lab/web-1")
    assert "is not in Servonaut's list of reviewed connectors any more" in refused, refused
    assert world.providers.mutations("contract") == []


@pytest.mark.parametrize("fault, says", [
    ("wrong-signature", "has a signature that does not match. It was not used."),
    ("expired", "has run out. This computer says it is"),
    ("offline", "Could not reach"),
])
def test_a_list_that_cannot_be_used_changes_nothing(world, fault, says):
    world.install()
    record = world.installed_record()
    world.market.registry.switch("new-version")  # never to be seen
    world.market.registry.switch(fault)

    with world.talk("update", FAMILY) as app:
        app.finish()
    assert says in app.text and "stays in use; it is valid until" in app.text, app.text
    if fault == "offline":
        assert "Check your internet connection and try again." in app.text
        assert "Disconnected" not in app.text, app.text
    assert connector.NEW not in app.text
    assert world.installed_record() == record

    searched = world.run("search")
    assert says in searched.stderr and searched.returncode == 0
    assert connector.CONNECTOR_ID in searched.stdout


@pytest.mark.parametrize("fault, says", [
    ("wrong-signature", "has a signature that does not match"),
    ("offline", "Could not reach"),
])
def test_without_any_list_nothing_is_installed(world, fault, says):
    world.market.registry.switch(fault)
    with world.talk("install", FAMILY) as app:
        assert app.finish() == 1
    assert says in app.text and "no list of connectors that Servonaut can use" in app.text
    assert "Nothing can be installed or updated without a current list" in app.text
    assert world.installed_record() is None


def test_a_changed_package_is_refused(world):
    world.install()
    record, releases = world.installed_record(), world.releases()
    world.market.registry.switch("new-version")
    world.market.registry.switch("changed-package")

    with world.talk("update", FAMILY) as app:
        app.expect(UPDATE_QUESTION)
        app.send("y")
        assert app.finish() == 1
    assert "is not the listed one: its checksum does not match. Nothing was installed." in app.text
    assert (world.installed_record(), world.releases()) == (record, releases)
    assert world.left_over("staging") == set()


def test_an_installer_that_fails_leaves_the_old_version(world):
    world.install()
    record = world.installed_record()
    world.market.registry.switch("new-version")
    world.market.installer("fail")

    with world.talk("update", FAMILY) as app:
        app.expect(UPDATE_QUESTION)
        app.send("y")
        assert app.finish() == 1
    assert "Installing its packages… failed" in app.text
    assert "could not be installed: one of its packages could not be fetched" in app.text
    assert world.installed_record() == record and world.left_over("staging") == set()


def test_verify_sees_a_changed_file_and_a_reinstall_repairs_it(world):
    world.install()
    (release,) = world.releases()
    (code,) = release.glob(f"venv/lib/*/site-packages/{connector.MODULE}/__init__.py")
    code.write_text(code.read_text() + "# changed\n")

    found = world.run("verify", FAMILY)
    assert found.returncode == 1 and "have changed since they were installed" in found.stdout
    assert f"servonaut connector install {connector.CONNECTOR_ID} --reinstall" in found.stdout
    # The stand-in installer leaves no shared Python, so there is nothing to compare.
    assert "shares with other connectors could not be checked" in found.stdout

    with world.talk("install", connector.CONNECTOR_ID, "--reinstall") as app:
        app.expect("again? [y/N] ")
        app.send("y")
        assert app.finish() == 0, app.text
    assert world.run("verify", FAMILY).returncode == 0


def test_remove_leaves_no_file_of_the_connector(world):
    world.install()
    world.add_account()
    world.servers()

    removed = world.run("remove", FAMILY, "--yes")
    assert removed.returncode == 0 and f"Removed {FAMILY}." in removed.stdout, removed.describe()
    assert world.releases() == []
    for name in ("releases", "staging", "homes"):
        files = [path for path in (world.data / name).rglob("*") if path.is_file()]
        assert [path.name for path in files if path.name != ".gate"] == [], name  # a lock
    assert "tools" in world.left_over()
    assert world.installed_record() is None
    assert world.config()["connectors"]["providers"] == []
    assert "No connector is added." in world.run("list").stdout
    assert world.shown(world.listing()) == set()


def test_the_app_killed_while_the_installer_hangs_is_cleaned_up_at_the_next_start(world):
    world.market.installer("hang")
    with world.talk("install", FAMILY) as app:
        app.expect(QUESTION)
        app.send("y")
        app.expect("Installing its packages…")
        app.read_until(lambda _text: bool(world.market.hanging), "the installer to hang")
        installer = world.market.hanging
        app.kill()
    world.wait_until(
        lambda: not [pid for pid in installer if belongs_to_sandbox(pid, world.root)],
        "the installer and its child to end with the app",
    )
    assert world.left_over("staging"), "nothing was left to clean up"
    assert world.installed_record() is None and world.releases() == []

    world.market.installer("ok")
    with world.talk() as app:  # the app itself
        app.read_until(lambda _text: not world.left_over("staging"), "the leftovers to go")
        app.press(b"\x11")
        app.finish()
    assert world.left_over("staging") == set()
    world.install()


def test_ctrl_c_during_an_install_changes_nothing(world):
    world.market.installer("hang")
    with world.talk("install", FAMILY) as app:
        app.expect(QUESTION)
        app.send("y")
        app.read_until(lambda _text: bool(world.market.hanging), "the installer to hang")
        installer = world.market.hanging
        app.press(b"\x03")
        assert app.finish() == 1
    assert "Stopped. Nothing was changed." in app.text, app.text
    assert "failed" not in app.text
    assert not [pid for pid in installer if belongs_to_sandbox(pid, world.root)]
    assert world.installed_record() is None and world.left_over("staging") == set()


def test_a_second_command_during_an_install_is_turned_away(world):
    world.market.installer("hang")
    with world.talk("install", FAMILY) as first:
        first.expect(QUESTION)
        first.send("y")
        first.read_until(lambda _text: bool(world.market.hanging), "the installer to hang")
        with world.talk("install", FAMILY) as second:
            second.expect(QUESTION)
            second.send("y")
            assert second.finish() == 1
        assert "Another Servonaut is installing or removing a connector right now." in second.text
        world.market.installer("ok")
        assert first.finish() == 0, first.text
    assert world.installed_record()["version"] == "1.0.0"
