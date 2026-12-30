"""Starting over with a personal vault of the newer format, after every device was lost.

The vault is made by the newer app itself, so the chain the next computer
checks is a real one. The last test is the app that does not read the format.
"""

from __future__ import annotations

import json
import os
import re
import signal
import sys
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from e2e.harness.processes import released_app_on_purpose, require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.harness.vault_custody import seed_unopenable_personal_vault
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
from e2e.journeys.vault.test_newer_recovery_cli import _NEWER_APP, _at_terminal as _answering_yes
from e2e.journeys.vault.test_start_over_cli import _at_terminal, _discards, _listed

pytestmark = [pytest.mark.e2e_pr]

TEAM_SLUG = "example-team"
TEAM_ID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"  # leak-guard:allow, the fake service's team

_ASK = "Type y or n:"
_PHRASE_PROMPT = "to continue, or press Enter to stop:"
_PHRASE = "START OVER"
#: A shown identity recovery key; the advice before a reset names only how one starts.
_SHOWN_KEY = re.compile(r"SVRK1(?:-[0-9A-Z]{5}){11}")


@pytest.fixture
def servonaut_cmd() -> list[str]:
    return [sys.executable, "-c", _NEWER_APP]


def _reset_identity(journey, fake_cloud, home, servonaut_cmd):
    """Every device is lost: reset the identity and confirm it while the command waits."""
    process, master = _start_on_pty(
        [*servonaut_cmd, "vault", "reset-identity", "--reason", "lost_all_devices", "--yes"],
        env=journey.child_env(home), cwd=home.base, size=(250, 50))
    screen = _PlainText()

    def wait(seen, what):
        assert _read_until(master, screen, seen, time.monotonic() + 40, what), screen.text

    try:
        wait(lambda text: _SHOWN_KEY.search(text) is not None, "the new recovery key")
        groups = _SHOWN_KEY.search(screen.text).group().split("-")
        for asked in range(2):
            wait(lambda text, seen=asked: text.count("Re-enter recovery group") > seen, "a group prompt")
            number = int(screen.text.split("Re-enter recovery group ")[asked + 1].split(":")[0])
            os.write(master, (groups[number - 1] + "\n").encode("ascii"))
        wait(lambda text: "Leave this command running" in text, "the e-mail note")
        fake_cloud.vault.confirm_reset(fake_cloud.entitlements()["user_id"])
        _read_until(master, screen, lambda _text: False, time.monotonic() + 60, "the reset to finish")
        assert process.wait(timeout=40) == 0, screen.text
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.take_escapes()  # getpass opens the pty of the test as /dev/tty


def _lost_computer(journey, fake_cloud, cli, account_home, servonaut_cmd, here=None):
    """A newer vault with one printed key, made on a computer that is gone; returns the next one."""
    _configure_test_custody(journey)
    fake_cloud.vault.set_capabilities(["discard_vault"])
    fake_cloud.vault.set_format2(publish_keys=True, upgrades=True)
    gone = account_home("start-over-newer-gone")
    setup, _key = _setup_with_recovery_confirmation(journey, gone, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    created = cli(gone, "vault", "create", "--name", "mine", "--json")
    assert created.returncode == 0, created.describe()
    (vault_id,) = fake_cloud.vault._vaults
    assert fake_cloud.vault._vault_format(fake_cloud.vault._vaults[vault_id]) == 2
    code, made = _answering_yes(
        journey, gone, servonaut_cmd, "vault", "escrow", "setup", "--vault", vault_id, "--label", "safe")
    assert code == 0, made

    here = here or account_home("start-over-newer-here")
    _reset_identity(journey, fake_cloud, here, servonaut_cmd)
    return here, vault_id


def _import_key(cli, home, vault_id):
    path = home.base / "key.pem"
    path.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
    os.chmod(path, 0o600)
    imported = cli(home, "vault", "import", "ssh", "--vault", vault_id, "--path", str(path), "--json")
    assert imported.returncode == 0, imported.describe()


def test_it_is_removed_after_each_key_is_answered_for(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    home, vault_id = _lost_computer(journey, fake_cloud, cli, account_home, servonaut_cmd)

    # What this computer cannot do with the closed vault is said as that, not sent to support.
    for args in (("escrow", "list"), ("escrow", "setup", "--label", "new"), ("rotate", "--yes"), ("upgrade",),
                 ("escrow", "remove", "--key", "abcd1234"),
                 ("items",)):
        said = cli(home, "vault", *args, "--vault", vault_id)
        text = " ".join((said.stdout + said.stderr).split())
        assert said.returncode != 0 and "contact support" not in text and "identity reset" in text, said.describe()
        # Said of the closed vault, before anything about making a recovery key.
        assert "with this key" not in text and "[y/N]" not in text, said.describe()

    dry = cli(home, "vault", "start-over", "--dry-run", "--json")
    assert dry.returncode == 0, dry.describe()
    assert json.loads(dry.stdout)["checked"] is False and _discards(fake_cloud) == []

    kept, text = _at_terminal(
        journey, home, servonaut_cmd, "vault", "start-over", answers=[(_ASK, "y")])
    assert kept == 5 and "Keep the printed key and the vault" in text, text
    assert _discards(fake_cloud) == []

    code, text = _at_terminal(
        journey, home, servonaut_cmd, "vault", "start-over",
        answers=[('printed key "safe"?', "n"), ("any other printed recovery key", "n"), (_PHRASE_PROMPT, _PHRASE)])

    assert code == 0, text
    assert "SVTR2-" in text and "escrow recover" not in text and len(_discards(fake_cloud)) == 1, text
    [vault] = _listed(cli, home)
    assert vault["vault_id"] != vault_id and vault["my_grant"]
    _import_key(cli, home, vault["vault_id"])
    refused = cli(home, "vault", "items", "--vault", vault_id)
    assert refused.returncode != 0 and "removed" in refused.stdout + refused.stderr, refused.describe()


def test_a_lost_answer_is_finished_by_the_next_run(journey, fake_cloud, cli, account_home, servonaut_cmd):
    home, vault_id = _lost_computer(journey, fake_cloud, cli, account_home, servonaut_cmd)
    fake_cloud.vault.lose_discard_answer_once(then_unreadable=True)

    code, text = _at_terminal(
        journey, home, servonaut_cmd, "vault", "start-over",
        answers=[('printed key "safe"?', "n"), ("any other printed recovery key", "n"), (_PHRASE_PROMPT, _PHRASE)])
    assert code == 1 and "could not tell whether your vault was removed" in text, text
    assert vault_id not in fake_cloud.vault._vaults

    code, text = _at_terminal(journey, home, servonaut_cmd, "vault", "start-over")

    assert code == 0 and "already removed" in text and "Created your new personal vault" in text, text
    assert len(_discards(fake_cloud)) == 1
    [vault] = _listed(cli, home)
    assert vault["vault_id"] != vault_id
    again = cli(home, "vault", "start-over", "--dry-run")
    assert again.returncode != 0 and "removed" not in again.stdout, again.describe()
    assert len(_discards(fake_cloud)) == 1


def test_the_app_that_does_not_read_it_says_to_update(
    journey, fake_cloud, account_home,
):
    released = [sys.executable, "-m", "servonaut.main"]
    _configure_test_custody(journey)
    fake_cloud.vault.set_capabilities(["discard_vault"])
    home = account_home("start-over-newer-old-app")
    with released_app_on_purpose():
        setup, _key = _setup_with_recovery_confirmation(journey, home, released)
        assert setup.returncode == 0, setup.text
        _assert_only_getpass_tty_access(journey)
        seeded = seed_unopenable_personal_vault(fake_cloud)
        fake_cloud.vault.set_newer_format(seeded["vault_id"])

        for extra in (("--dry-run",), ()):
            code, shown = _at_terminal(journey, home, released, "vault", "start-over", *extra)
            text = " ".join(shown.split())
            assert code != 0 and "uses the new vault format" in text, shown
            assert "pdate Servonaut" in text and _PHRASE not in text, shown

    assert _discards(fake_cloud) == [] and seeded["vault_id"] in fake_cloud.vault._vaults


@pytest.mark.parametrize("label", ["safe", None], ids=["with a recovery key", "without one"])
def test_the_reset_warning_counts_a_recovery_key_that_still_opens_after_the_reset(
    journey, fake_cloud, cli, account_home, servonaut_cmd, label,
):
    _configure_test_custody(journey)
    fake_cloud.configure(plan="teams", mcp_connections=0)
    fake_cloud.account.configure(teams=[])
    fake_cloud.account.create_team(
        name="Example team", slug=TEAM_SLUG, team_id=TEAM_ID, owner_user_id=fake_cloud.entitlements()["user_id"])
    vault = fake_cloud.vault
    vault.set_format2(publish_keys=True, upgrades=True)
    home = account_home("newer-reset-warning")
    setup, _key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    created = cli(home, "vault", "create", "--team", TEAM_SLUG, "--name", "Team vault", "--json")
    assert created.returncode == 0, created.describe()
    vault_id = json.loads(created.stdout)["vault_id"]
    if label is None:
        refused = cli(home, "vault", "reset-identity", "--reason", "rotate", "--yes")
        assert refused.returncode == 5 and "You are the only one who can open" in refused.stderr, refused.describe()
        return
    code, made = _answering_yes(
        journey, home, servonaut_cmd, "vault", "escrow", "setup", "--vault", vault_id, "--label", label)
    assert code == 0, made
    journey.take_escapes()  # getpass opens the pty of the test as /dev/tty
    paper = next(word for word in made.split() if word.startswith("SVTR2-"))

    # Nothing is at stake, so --yes is enough and no vault is asked about by name.
    _reset_identity(journey, fake_cloud, home, servonaut_cmd)

    code, recovered = _answering_yes(
        journey, home, servonaut_cmd, "vault", "escrow", "recover", "--vault", vault_id, paper=paper)
    assert code == 0 and "Recovered, and the vault key was changed." in recovered, recovered
