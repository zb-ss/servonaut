"""Recovery keys of a newer vault with real commands at a real terminal.

The newer format is off in the app as released, so each child turns it on for
itself before the command line starts; nothing in the app can do that.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sys
import time

import pytest
from aiohttp import web

from e2e.harness.processes import released_app_on_purpose, require_armed, run_cli
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)

pytestmark = [pytest.mark.e2e_pr]

_NEWER_APP = (
    "import servonaut.services.format2_switch as switch; switch.FORMAT2_READY = True; "
    "from servonaut.main import main; main()"
)


@pytest.fixture
def servonaut_cmd() -> list[str]:
    return [sys.executable, "-c", _NEWER_APP]


def _at_terminal(journey, home, servonaut_cmd, *args, yes: bool = True, paper: str = "", no_to: str = ""):
    """Run one command on a pty: yes to each question, the asked groups of a shown recovery key.

    *paper* is typed where the printed recovery key is asked for.  A question shown
    after the words of *no_to* is answered with no.
    """
    process, master = _start_on_pty(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base, size=(250, 50))
    screen = _PlainText()
    asked = groups = 0
    printed: list[str] = []
    typed: list[str] = []

    def waiting(text: str) -> bool:
        return (text.count("[y/N]") > asked or text.count("Re-enter recovery group") > groups
                or text.count("[Recovery key]:") > len(printed)
                or text.count("Vault recovery key (starts with SVTR):") > len(typed))

    try:
        while _read_until(master, screen, waiting, time.monotonic() + 40, "the next question"):
            text = screen.text
            if text.count("Re-enter recovery group") > groups:
                number = int(text.split("Re-enter recovery group ")[groups + 1].split(":")[0])
                words = next(word for word in reversed(text.split()) if word.startswith("SVTR") and "-" in word).split("-")
                os.write(master, (words[number - 1] + "\n").encode("ascii"))
                groups += 1
            elif text.count("Vault recovery key (starts with SVTR):") > len(typed):
                os.write(master, (paper + "\n").encode("ascii"))
                typed.append("typed")
            elif text.count("[Recovery key]:") > len(printed):
                os.write(master, b"\n")
                printed.append("named")
            else:
                os.write(master, b"n\n" if not yes or (no_to and no_to in text) else b"y\n")
                asked += 1
        returncode = process.wait(timeout=40)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.children.append(f"$ {' '.join(args)}\n[exit {returncode}]\n--- pty ---\n{screen.text}")
    journey.take_escapes()  # getpass opens the pty of the test as /dev/tty
    return returncode, screen.text


def test_a_recovery_key_is_offered_after_an_upgrade_and_finished_by_a_grant_run(
    journey, fake_cloud, cli, account_home, servonaut_cmd, monkeypatch,
):
    _configure_test_custody(journey)
    home = account_home("newer-recovery-cli")
    vault = fake_cloud.vault
    vault.set_format2(publish_keys=True, upgrades=True)
    setup, _key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    with released_app_on_purpose():
        # A vault from before the newer format: made by the app as released.
        created = run_cli(
            [sys.executable, "-m", "servonaut.main"], "vault", "create", "--name", "mine", "--json",
            env=journey.child_env(home), cwd=home.base, armed_log=journey.armed_log, log=journey.children)
        assert created.returncode == 0, created.describe()
        (vault_id,) = vault._vaults
        released = [sys.executable, "-m", "servonaut.main"]
        code, old = _at_terminal(journey, home, released, "vault", "escrow", "setup", "--vault", vault_id, "--label", "old")
        assert code == 0, old

    code, upgraded = _at_terminal(journey, home, servonaut_cmd, "vault", "upgrade", "--vault", vault_id)

    assert code == 0, upgraded
    assert "Make a new vault recovery key now?" in upgraded and "is registered" in upgraded, upgraded
    assert 'Recovery keys that open this vault now: "Recovery key".' in upgraded, upgraded

    # The service takes the second key and fails the grant once: a grant run finishes it.
    answered = vault._format2_grants
    failed: list[bool] = []

    def once(*args, **kwargs):
        if failed:
            return answered(*args, **kwargs)
        failed.append(True)
        return web.json_response({"error": {"code": "server_error", "message": "later"}}, status=500)

    monkeypatch.setattr(vault, "_format2_grants", once)
    code, made = _at_terminal(
        journey, home, servonaut_cmd, "vault", "escrow", "setup", "--vault", vault_id,
        "--label", "safe", "--json")

    assert failed and code != 0, made
    answer = json.loads(made[made.index("{"):made.rindex("}") + 1])
    assert answer["can_open_vault"] is False and "SVTR2-" not in json.dumps(answer), made

    code, processed = _at_terminal(
        journey, home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id, "--json")

    assert code == 0, processed
    (result,) = json.loads(processed[processed.index("["):processed.rindex("]") + 1])
    assert result["recovery_keys_granted"] == 1, processed
    records = [vault._recovery_records[key] for key in vault._live_recovery_keys(vault_id)]
    # The key from before the upgrade is gone; the two made since both have the vault key.
    assert sorted(record["label"] for record in records) == ["Recovery key", "safe"]
    assert all(record["_grant"] is not None for record in records)


def test_the_printed_key_brings_a_lost_vault_back_and_changes_its_key(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    _configure_test_custody(journey)
    home = account_home("newer-recovery-use")
    vault = fake_cloud.vault
    vault.set_format2(publish_keys=True, upgrades=True)
    setup, _key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    # A vault from before the newer format: made by the app as released.
    with released_app_on_purpose():
        created = run_cli(
            [sys.executable, "-m", "servonaut.main"], "vault", "create", "--name", "mine", "--json",
            env=journey.child_env(home), cwd=home.base, armed_log=journey.armed_log, log=journey.children)
    assert created.returncode == 0, created.describe()
    (vault_id,) = vault._vaults
    code, upgraded = _at_terminal(journey, home, servonaut_cmd, "vault", "upgrade", "--vault", vault_id)
    assert code == 0, upgraded
    code, made = _at_terminal(
        journey, home, servonaut_cmd, "vault", "escrow", "setup", "--vault", vault_id, "--label", "safe")
    assert code == 0, made
    paper = next(word for word in made.split() if word.startswith("SVTR2-"))
    # The access to the vault is lost; the printed key is what is left.
    vault._vaults[vault_id]["grants"].clear()

    code, recovered = _at_terminal(
        journey, home, servonaut_cmd, "vault", "escrow", "recover", "--vault", vault_id, paper=paper)

    assert code == 0, recovered
    assert "The vault key is changed right after the recovery." in recovered, recovered
    assert "Recovered, and the vault key was changed." in recovered, recovered
    assert 'Recovery keys that open this vault now: "safe".' in recovered, recovered
    assert paper not in recovered
    assert vault._vaults[vault_id]["current_version"] == 3
    shown = cli(home, "vault", "status")
    assert paper not in shown.stdout + shown.stderr


_GIVER_QUESTION = "Go on with the recovery?"


_MEMBER = 4243


def _add_member(journey, fake_cloud, home, servonaut_cmd, vault_id):
    """A second person joins the team and is given the vault key by the owner."""
    from e2e.journeys.vault.test_start_over_newer_cli import TEAM_SLUG

    vault = fake_cloud.vault
    vault.seed_identity(_MEMBER)
    vault.seed_keys_record(_MEMBER)
    fake_cloud.account.join_team(TEAM_SLUG, user_id=_MEMBER, role="member", email="member@example.com")
    code, granted = _at_terminal(journey, home, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id)
    assert code == 0, granted
    assert vault._vaults[vault_id]["grants"].get(_MEMBER), granted


def _new_identity_on_a_new_computer(
    journey, fake_cloud, cli, account_home, servonaut_cmd, *, tagged=True, member=False,
):
    """A team vault with one item and a printed key; its owner then starts again elsewhere.

    Without *tagged*, the service holds no proof of which identity made the key.
    """
    from e2e.journeys.vault.test_start_over_newer_cli import TEAM_ID, TEAM_SLUG, _import_key, _reset_identity

    _configure_test_custody(journey)
    fake_cloud.configure(plan="teams", mcp_connections=0)
    fake_cloud.account.configure(teams=[])
    fake_cloud.account.create_team(
        name="Example team", slug=TEAM_SLUG, team_id=TEAM_ID, owner_user_id=fake_cloud.entitlements()["user_id"])
    fake_cloud.vault.set_format2(publish_keys=True, upgrades=True)
    before = account_home("newer-recovery-before")
    setup, _key = _setup_with_recovery_confirmation(journey, before, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    created = cli(before, "vault", "create", "--team", TEAM_SLUG, "--name", "Team vault", "--json")
    assert created.returncode == 0, created.describe()
    vault_id = json.loads(created.stdout)["vault_id"]
    _import_key(cli, before, vault_id)
    code, made = _at_terminal(
        journey, before, servonaut_cmd, "vault", "escrow", "setup", "--vault", vault_id, "--label", "safe")
    assert code == 0, made
    journey.take_escapes()  # getpass opens the pty of the test as /dev/tty
    paper = next(word for word in made.split() if word.startswith("SVTR2-"))
    if member:
        _add_member(journey, fake_cloud, before, servonaut_cmd, vault_id)
    if not tagged:
        for record in fake_cloud.vault._recovery_records.values():
            record["_owner_tags"] = []

    here = account_home("newer-recovery-here")
    _reset_identity(journey, fake_cloud, here, servonaut_cmd)
    return here, vault_id, paper


def _sent_to_recovery_keys(fake_cloud):
    return [
        request["path"].rsplit("/", 1)[1] for request in fake_cloud.requests(method="POST")
        if "/escrow/" in request["path"]]


def test_an_owner_with_a_new_identity_on_a_new_computer_gets_back_in_with_the_printed_key(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    here, vault_id, paper = _new_identity_on_a_new_computer(
        journey, fake_cloud, cli, account_home, servonaut_cmd, member=True)
    version = fake_cloud.vault._vaults[vault_id]["current_version"]

    code, recovered = _at_terminal(
        journey, here, servonaut_cmd, "vault", "escrow", "recover", "--vault", vault_id, paper=paper)

    assert code == 0, recovered
    said = " ".join(recovered.split())
    # The printed key vouches for the identity that is gone, so nothing is asked about it.
    assert _GIVER_QUESTION not in said and "incomplete record" not in said, recovered
    assert "An earlier vault identity of yours was recognised by this recovery key (" in said, recovered
    assert "This computer has not confirmed 1 of the members" in said, recovered
    assert "Recovered, and the vault key was changed." in said, recovered
    assert fake_cloud.vault._vaults[vault_id]["current_version"] == version + 1
    listed = cli(here, "vault", "list")
    assert listed.returncode == 0 and "Team vault" in listed.stdout, listed.describe()
    items = cli(here, "vault", "items", "--vault", vault_id, "--json")
    assert items.returncode == 0, items.describe()
    assert json.loads(items.stdout), items.describe()


def test_an_owner_who_says_no_to_who_gave_the_vault_key_changes_nothing(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    here, vault_id, paper = _new_identity_on_a_new_computer(
        journey, fake_cloud, cli, account_home, servonaut_cmd, tagged=False)
    version = fake_cloud.vault._vaults[vault_id]["current_version"]
    sent = len(_sent_to_recovery_keys(fake_cloud))

    code, said = _at_terminal(
        journey, here, servonaut_cmd, "vault", "escrow", "recover", "--vault", vault_id, paper=paper,
        no_to=_GIVER_QUESTION)

    assert code != 0 and _GIVER_QUESTION in said, said
    assert "incomplete record of this recovery key" in " ".join(said.split()), said
    assert "Nothing was recovered and nothing was changed." in " ".join(said.split()), said
    assert _sent_to_recovery_keys(fake_cloud)[sent:] == ["recovery-challenge"]
    assert fake_cloud.vault._vaults[vault_id]["current_version"] == version


def test_a_recovery_whose_key_change_failed_is_finished_on_the_other_computer(
    journey, fake_cloud, cli, account_home, servonaut_cmd, monkeypatch,
):
    here, vault_id, paper = _new_identity_on_a_new_computer(
        journey, fake_cloud, cli, account_home, servonaut_cmd, tagged=False)
    # The owner's other computer: the same sign-in and identity, and it has recovered nothing.
    other = account_home("newer-recovery-other")
    shutil.copytree(here.base, other.base, dirs_exist_ok=True, symlinks=True)
    vault = fake_cloud.vault
    change = vault._format2_rotate
    failed: list[bool] = []

    def once(*args, **kwargs):
        if failed:
            return change(*args, **kwargs)
        failed.append(True)
        return web.json_response({"error": {"code": "server_error", "message": "later"}}, status=500)

    monkeypatch.setattr(vault, "_format2_rotate", once)
    code, recovered = _at_terminal(
        journey, here, servonaut_cmd, "vault", "escrow", "recover", "--vault", vault_id, paper=paper)
    assert failed and code != 0, recovered
    version = vault._vaults[vault_id]["current_version"]
    sent = len(_sent_to_recovery_keys(fake_cloud))

    code, told = _at_terminal(journey, other, servonaut_cmd, "vault", "rotate", "--vault", vault_id)

    said = " ".join(told.split())
    assert code != 0 and f"servonaut vault escrow recover --vault {vault_id}" in said, told
    # The maker's identity can still be approved, so that step comes first and the recovery after it.
    assert said.index("Process grants") < said.index("The service shows this vault as recovered"), told

    code, finished = _at_terminal(
        journey, other, servonaut_cmd, "vault", "escrow", "recover", "--vault", vault_id, paper=paper)

    assert code == 0, finished
    assert _GIVER_QUESTION in finished and "Recovered, and the vault key was changed." in finished, finished
    # Nothing was recovered a second time: the key change was all that was left.
    assert _sent_to_recovery_keys(fake_cloud)[sent:] == []
    assert vault._vaults[vault_id]["current_version"] == version + 1
    items = cli(other, "vault", "items", "--vault", vault_id, "--json")
    assert items.returncode == 0 and json.loads(items.stdout), items.describe()
