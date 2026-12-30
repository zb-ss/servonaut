"""``servonaut vault start-over`` as a person runs it: real child commands, a real terminal."""

from __future__ import annotations

import base64
import json
import os
import signal
import time

import pytest

from e2e.harness.processes import require_armed
from e2e.harness.terminal import _PlainText, _read_until, _start_on_pty
from e2e.harness.vault_custody import seed_unopenable_personal_vault
from e2e.journeys.vault.test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _setup_with_recovery_confirmation,
)
from servonaut.services.vault.personal_targets import custom_binding_id

pytestmark = [pytest.mark.e2e_pr]

_NAME_PROMPT = "to continue, or press Enter to stop:"
_NAME = "Personal vault"  # what the seeded vault is called
_CTRL_C = "\x03"


def _computer(journey, fake_cloud, account_home, servonaut_cmd):
    """A signed-in computer with a vault identity, and a personal vault nothing can open."""
    _configure_test_custody(journey)
    fake_cloud.vault.set_capabilities(["discard_vault"])
    home = account_home("start-over-cli")
    setup, recovery_key = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    seeded = seed_unopenable_personal_vault(
        fake_cloud, servers=(("custom", custom_binding_id("web-1")),))
    return home, seeded, recovery_key


def _at_terminal(journey, home, servonaut_cmd, *args, answers=()):
    """Run a command on a pseudo-terminal, typing each answer when its prompt shows."""
    process, master = _start_on_pty(
        [*servonaut_cmd, *args], env=journey.child_env(home), cwd=home.base, size=(200, 50))
    screen = _PlainText()
    try:
        for prompt, answer in answers:
            if not _read_until(
                master, screen, lambda text, wanted=prompt: wanted in text, time.monotonic() + 30, prompt,
            ):
                raise AssertionError(f"the command ended before asking {prompt!r}:\n{screen.text}")
            os.write(master, answer.encode() if answer == _CTRL_C else f"{answer}\n".encode())
        _read_until(master, screen, lambda _text: False, time.monotonic() + 30, "the command to end")
        returncode = process.wait(timeout=30)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    require_armed(journey.armed_log, pid=process.pid)
    journey.children.append(f"$ {' '.join(args)}\n[exit {returncode}]\n--- pty ---\n{screen.text}")
    return returncode, screen.text


def _write_marker(path, user_id):
    """What this computer remembers of a Memory Sync key that is kept in the vault."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "v": 1, "user_id": user_id, "custody": "vault", "fingerprint": "ab" * 32,
        "public_key": "public", "checked_at": "2026-01-01T00:00:00+00:00",
    }))


def _discards(fake_cloud):
    return [r for r in fake_cloud.requests(method="POST") if r["path"].endswith("/discard")]


def _listed(cli, home):
    result = cli(home, "vault", "list", "--json")
    assert result.returncode == 0, result.describe()
    return json.loads(result.stdout)


def test_review_without_a_terminal_then_remove_at_one(journey, fake_cloud, cli, account_home, servonaut_cmd):
    home, seeded, _key = _computer(journey, fake_cloud, account_home, servonaut_cmd)

    status = cli(home, "vault", "status")
    assert "servonaut vault start-over" in status.stdout, status.describe()

    dry = cli(home, "vault", "start-over", "--dry-run", "--json")
    assert dry.returncode == 0, dry.describe()
    review = json.loads(dry.stdout)
    assert review["vault_id"] == seeded["vault_id"] and review["would_remove"]["items"] == 3
    refused = cli(home, "vault", "start-over", "--json")
    assert refused.returncode == 1 and json.loads(refused.stdout)["code"] == "needs_terminal"
    assert _discards(fake_cloud) == [] and seeded["vault_id"] in fake_cloud.vault._vaults

    for answer in ("", _CTRL_C):
        stopped, text = _at_terminal(
            journey, home, servonaut_cmd, "vault", "start-over", answers=[(_NAME_PROMPT, answer)])
        assert stopped == 5 and "Nothing was removed" in text and "Traceback" not in text, text
    assert _discards(fake_cloud) == []

    marker = home.home / ".servonaut" / "memory" / "key_custody.json"
    _write_marker(marker, seeded["user_id"])
    returncode, text = _at_terminal(
        journey, home, servonaut_cmd, "vault", "start-over", answers=[(_NAME_PROMPT, _NAME)])

    assert returncode == 0, text
    assert not marker.exists()  # the service said that the memory key went
    assert "Removed your personal vault: 3 items" in text and "Created your new personal vault" in text
    assert len(_discards(fake_cloud)) == 1
    [vault] = _listed(cli, home)
    assert vault["vault_id"] != seeded["vault_id"] and vault["my_grant"]


def test_a_lost_answer_is_finished_by_the_next_run_and_seen_elsewhere(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    home, seeded, recovery_key = _computer(journey, fake_cloud, account_home, servonaut_cmd)
    marker = home.home / ".servonaut" / "memory" / "key_custody.json"
    _write_marker(marker, seeded["user_id"])
    fake_cloud.vault.lose_discard_answer_once(then_unreadable=True)

    returncode, text = _at_terminal(
        journey, home, servonaut_cmd, "vault", "start-over", answers=[(_NAME_PROMPT, _NAME)])

    assert returncode == 1 and "could not tell whether your vault was removed" in text, text
    assert seeded["vault_id"] not in fake_cloud.vault._vaults and marker.exists()

    returncode, text = _at_terminal(journey, home, servonaut_cmd, "vault", "start-over")

    assert returncode == 0 and "already removed. Finishing on this computer." in text, text
    assert "Created your new personal vault" in text
    # The answer with the counts was lost, so nothing says which key the marker
    # names: it stays, and Memory Sync asks the service at its next look.
    assert len(_discards(fake_cloud)) == 1 and marker.exists()
    [vault] = _listed(cli, home)

    other = account_home("start-over-cli-other")
    env = journey.child_env(other)
    process, master = _start_on_pty(
        [*servonaut_cmd, "vault", "recover", "--device-name", "second", "--platform", "linux"],
        env=env, cwd=other.base, size=(200, 50))
    screen = _PlainText()
    try:
        _read_until(master, screen, lambda t: "recovery key (starts with" in t, time.monotonic() + 30, "the key prompt")
        os.write(master, f"{recovery_key}\n".encode())
        _read_until(master, screen, lambda _t: False, time.monotonic() + 30, "recovery to end")
        assert process.wait(timeout=30) == 0, screen.text
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        os.close(master)
    _assert_only_getpass_tty_access(journey)
    assert [row["vault_id"] for row in _listed(cli, other)] == [vault["vault_id"]]
    elsewhere = cli(other, "vault", "start-over", "--dry-run")
    assert elsewhere.returncode == 1 and "There is nothing to start over." in elsewhere.stderr, elsewhere.describe()


def test_a_dry_run_that_finds_the_vault_gone_says_what_to_do(journey, fake_cloud, cli, account_home, servonaut_cmd):
    home, seeded, _key = _computer(journey, fake_cloud, account_home, servonaut_cmd)
    fake_cloud.vault.lose_discard_answer_once(then_unreadable=True)
    returncode, text = _at_terminal(
        journey, home, servonaut_cmd, "vault", "start-over", answers=[(_NAME_PROMPT, _NAME)])
    assert returncode == 1 and "could not tell whether your vault was removed" in text, text

    dry = cli(home, "vault", "start-over", "--dry-run")

    assert dry.returncode == 0, dry.describe()
    assert "still to be finished" in dry.stdout and "Nothing was changed." in dry.stdout, dry.describe()
    returncode, text = _at_terminal(journey, home, servonaut_cmd, "vault", "start-over")
    assert returncode == 0 and "already removed. Finishing on this computer." in text, text
    for said in ("Set up Memory Sync", "Config sync"):
        assert said in text, text
    assert len(_discards(fake_cloud)) == 1 and seeded["vault_id"] not in fake_cloud.vault._vaults


def test_a_dry_run_by_name_after_a_lost_answer(journey, fake_cloud, cli, account_home, servonaut_cmd):
    home, _seeded, _key = _computer(journey, fake_cloud, account_home, servonaut_cmd)
    fake_cloud.vault.lose_discard_answer_once(then_unreadable=True)
    returncode, text = _at_terminal(
        journey, home, servonaut_cmd, "vault", "start-over", answers=[(_NAME_PROMPT, _NAME)])
    assert returncode == 1 and "could not tell whether your vault was removed" in text, text

    dry = cli(home, "vault", "start-over", "--dry-run", "--vault", _NAME)

    assert dry.returncode == 0 and "still to be finished" in dry.stdout, dry.describe()
    assert "Nothing was removed" not in dry.stdout + dry.stderr, dry.describe()


def test_a_computer_without_an_identity_is_told_what_helps(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    """Every device is gone: the account has an identity and a vault, this computer has neither."""
    fake_cloud.vault.name_last_holders(True)
    _first, seeded, _key = _computer(journey, fake_cloud, account_home, servonaut_cmd)
    other = account_home("start-over-cli-new-computer")

    for args in (("--dry-run",), ("--dry-run", "--vault", _NAME), ("--dry-run", "--vault", seeded["vault_id"])):
        refused = cli(other, "vault", "start-over", *args, "--json")
        assert refused.returncode == 1, refused.describe()
        assert json.loads(refused.stdout)["code"] == "no_local_identity", refused.describe()
        assert "servonaut vault reset-identity --reason lost_all_devices" in refused.stderr, refused.describe()
        assert "try again" not in refused.stderr, refused.describe()

    returncode, text = _at_terminal(
        journey, other, servonaut_cmd, "vault", "reset-identity", "--reason", "lost_all_devices",
        answers=[("Reset your vault identity? [y/N]", "")])

    assert returncode == 5, text
    assert "Could not check all your team vaults" not in text, text
    assert "Your personal vault" in text, text
    assert _discards(fake_cloud) == []
    assert [r for r in fake_cloud.requests(method="POST") if r["path"].endswith("/identity/reset")] == []
