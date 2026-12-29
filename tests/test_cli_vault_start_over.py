"""``servonaut vault start-over``, and what the command line says about a vault recovery key."""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import os
import signal
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.services.format2_switch import release_switch
from servonaut.cli import prompting, vault, vault_start_over
from servonaut.services.memory import key_custody
from servonaut.services.vault import onboarding
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.errors import (
    PERSONAL_RECOVERY_KEY_NOT_YET,
    EarlierRemovalFinished,
    StartOverRefused,
    VaultUserError,
)
from servonaut.services.vault.start_over import (
    RemovalCounts,
    StartOverConfirmation,
    StartOverResult,
    StartOverReview,
)

VAULT_ID = "5a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
NEW_ID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
USER = 7
ESC = "\x1b[31m"


def review(**changes):
    fields = dict(
        vault_id=VAULT_ID, vault_name="Personal", confirm_word="Personal", version=1, record_hash="hash",
        give_up=(), mfa_required=False,
        would_remove=RemovalCounts(7, 1, 2, 5, True),
        items_by_type={"ssh_key": 4, "secret": 1, "memory_key": 1, "config_sync_key": 1},
        ssh_key_fingerprints=("SHA256:abc",), servers=("web-1",), can_create_new_vault=True,
        servers_may_be_incomplete=False, recovery_key_labels=(), earlier_request_unanswered=None,
    )
    return StartOverReview(**{**fields, **changes})


def removed(**changes):
    fields = dict(vault_id=VAULT_ID, outcome="removed", removed=RemovalCounts(7, 1, 2, 5, True),
                  new_vault="created", new_vault_id=NEW_ID)
    return StartOverResult(**{**fields, **changes})


class Service:
    """The command service as the command uses it."""

    def __init__(self, **review_changes):
        self.auth = SimpleNamespace(account_email="you@example.com", user_id=USER)
        self.api = MagicMock()
        self.is_unlocked = False
        self.listeners = []
        self.confirmations = []
        self.finish_pending_start_over = AsyncMock(return_value=None)
        self.personal_vault_row = AsyncMock(return_value={"vault_id": VAULT_ID})
        self.resolve_vault_id = AsyncMock(return_value=VAULT_ID)
        self.start_over_review = AsyncMock(return_value=review(**review_changes))
        self.create_vault_after_start_over = AsyncMock(
            side_effect=lambda result: replace(result, **self.second))
        # What the removal returns, and what becomes of the new vault made after it.
        self.outcome = removed(new_vault="not_asked", new_vault_id=None)
        self.second = {"new_vault": "created", "new_vault_id": NEW_ID}

    async def start_over(self, confirmation):
        self.confirmations.append(confirmation)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        for listener in self.listeners:
            listener(USER, True)
        return self.outcome

    def add_vault_removed_listener(self, listener):
        self.listeners.append(listener)

    def can_create_personal_vault(self):
        return True

    def device_signer(self):
        raise AssertionError("not needed")

    async def has_remote_identity(self):
        return True


@pytest.fixture(autouse=True)
def marker(tmp_path, monkeypatch):
    path = tmp_path / "memory" / "custody.json"
    monkeypatch.setattr(key_custody, "DEFAULT_MARKER_PATH", path)
    monkeypatch.setattr(vault_start_over, "_inventory", lambda: [])
    return path


def parse(*argv):
    parser = argparse.ArgumentParser()
    vault.add_vault_parser(parser.add_subparsers(dest="subcommand"))
    return parser.parse_args(["vault", *argv])


def run(service, monkeypatch, capsys, *argv, typed="", terminal=True):
    monkeypatch.setattr(vault_start_over, "_at_terminal", lambda: terminal)
    monkeypatch.setattr(vault_start_over, "_output_is_shown", lambda _args: True)
    monkeypatch.setattr("sys.stdin", io.StringIO(typed))
    vault.set_vault_service_factory(lambda: service)
    try:
        status = vault.handle_vault_command(parse("start-over", *argv))
    finally:
        vault.set_vault_service_factory(None)
    output = capsys.readouterr()
    return status, output.out, output.err


def one_object(out):
    assert out.count("\n") == 1, out
    return json.loads(out)


# -- the way through --------------------------------------------------------------


def test_typing_the_name_removes_and_reports_the_services_counts(monkeypatch, capsys):
    service = Service()
    status, out, _err = run(service, monkeypatch, capsys, typed="Personal\n")

    assert status == 0
    [confirmation] = service.confirmations
    shown = service.start_over_review.return_value
    assert confirmation == StartOverConfirmation(
        VAULT_ID, 1, "hash", shown.would_remove, shown.items_by_type, shown.ssh_key_fingerprints,
        (), (), "Personal", False, False)
    service.create_vault_after_start_over.assert_awaited_once()
    for text in (
        "Signed in as you@example.com", "Items (7): lost", "SHA256:abc", "web-1", "(5): removed",
        "Removed your personal vault: 7 items, 1 server key choices, 5 config snapshots, 2 exposure",
        "vault import ssh", "Set up Memory Sync", "On web-1: remove the old public keys",
    ):
        assert text in out, text
    assert out.index("Items (7)") < out.index("Your servers") < out.index("Can anything")
    service.personal_vault_row.assert_awaited_once()


def test_there_is_no_yes_flag(capsys):
    with pytest.raises(SystemExit):
        parse("start-over", "--yes")


def test_a_named_vault_is_resolved_and_no_create_is_passed_on(monkeypatch, capsys):
    service = Service()
    service.outcome = removed(new_vault="not_asked", new_vault_id=None)
    status, out, _err = run(
        service, monkeypatch, capsys, "--vault", "Personal", "--no-create", typed="Personal\n")

    assert status == 0 and service.confirmations[0].create_new_vault is False
    service.resolve_vault_id.assert_awaited_once_with("Personal")
    assert "no new vault is created (--no-create)" in out and "vault create --name Personal" in out


@pytest.mark.parametrize("typed", ["\n", "", "Personal"])
def test_enter_or_the_end_of_input_stops(monkeypatch, capsys, typed):
    service = Service()
    status, _out, err = run(service, monkeypatch, capsys, typed=typed if typed != "Personal" else "")
    assert status == 5 and service.confirmations == [] and "Nothing was removed" in err


def test_ctrl_c_stops(monkeypatch, capsys):
    service = Service()
    stdin = MagicMock()
    stdin.readline.side_effect = KeyboardInterrupt
    monkeypatch.setattr(vault_start_over, "_at_terminal", lambda: True)
    monkeypatch.setattr("sys.stdin", stdin)
    vault.set_vault_service_factory(lambda: service)
    try:
        status = vault.handle_vault_command(parse("start-over", "--json"))
    finally:
        vault.set_vault_service_factory(None)
    output = capsys.readouterr()
    assert status == 5 and service.confirmations == []
    assert one_object(output.out) == {"outcome": "stopped"} and "Nothing was removed" in output.err


def test_ctrl_c_right_after_the_question_shows_stops(monkeypatch, capsys):
    """The keypress counts from the moment the prompt is visible, not a moment later."""
    service = Service()

    def print_then_press(text, **options):
        print(text, **options)
        if "Enter to stop" in text:
            os.kill(os.getpid(), signal.SIGINT)

    monkeypatch.setattr(prompting, "print", print_then_press, raising=False)
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        status, _out, err = run(service, monkeypatch, capsys, typed="Personal\n")
    finally:
        signal.signal(signal.SIGINT, before)
    assert status == 5 and service.confirmations == [] and "Nothing was removed" in err


@pytest.mark.parametrize("typed", ["\n", "lost\n", "yes\n"])
def test_only_the_word_lost_gives_up_the_recovery_key(monkeypatch, capsys, typed):
    service = Service(give_up=("recovery_key",))
    status, _out, err = run(service, monkeypatch, capsys, typed=typed + "Personal\n")
    assert status == 5 and service.confirmations == [] and "Keep the recovery key" in err


def test_lost_then_the_name_states_it(monkeypatch, capsys):
    service = Service(give_up=("recovery_key",))
    status, _out, _err = run(service, monkeypatch, capsys, typed="LOST\nPersonal\n")
    assert status == 0 and service.confirmations[0].gives_up is True


def test_a_missing_second_factor_is_said_before_anything_is_typed(monkeypatch, capsys):
    service = Service(give_up=("recovery_key",), mfa_required=True)
    status, _out, err = run(service, monkeypatch, capsys, typed="LOST\nPersonal\n")
    assert status == 1 and service.confirmations == []
    assert "servonaut login" in err and "Type " not in err


def test_the_odd_name_is_replaced_by_a_fixed_phrase(monkeypatch, capsys):
    service = Service(vault_name=f"{ESC}evil", confirm_word="START OVER", servers=(f"{ESC}web",))
    status, out, err = run(service, monkeypatch, capsys, typed="START OVER\n")
    assert status == 0 and "Type START OVER to continue" in err
    assert ESC not in out + err


def test_unread_server_names_are_not_shown_as_none(monkeypatch, capsys):
    service = Service(servers=None)
    _status, out, _err = run(service, monkeypatch, capsys, typed="Personal\n")
    assert "their names could not be read" in out
    assert "On your servers: remove the old public keys" in out


def test_a_lost_answer_says_the_numbers_are_unknown(monkeypatch, capsys):
    service = Service()
    service.outcome = removed(removed=None, new_vault="not_asked", new_vault_id=None)
    service.second = {"new_vault": "failed", "new_vault_error": "boom"}
    status, out, _err = run(service, monkeypatch, capsys, typed="Personal\n")
    assert status == 0 and "is unknown" in out and "7 items," not in out
    assert "not created yet (boom)" in out and "vault create --name Personal" in out


def test_an_identity_reported_meanwhile_is_not_answered_with_the_create_command(monkeypatch, capsys):
    service = Service()
    service.second = {"new_vault": "identity_reported", "new_vault_error": "see `servonaut vault status`"}
    status, out, _err = run(service, monkeypatch, capsys, typed="Personal\n")
    assert status == 0 and "new one was not made: see `servonaut vault status`." in out
    assert "vault create" not in out and "try again" not in out


def test_a_plan_without_a_personal_vault_is_said_before_and_after(monkeypatch, capsys):
    service = Service(can_create_new_vault=False)
    service.second = {"new_vault": "not_in_plan"}
    status, out, _err = run(service, monkeypatch, capsys, typed="Personal\n")
    assert status == 0 and out.count("does not include a personal vault") == 2


# -- without a terminal, and the dry run ------------------------------------------------


@pytest.mark.parametrize("argv", [(), ("--json",), ("--vault", VAULT_ID)])
def test_without_a_terminal_nothing_is_even_asked_of_the_service(monkeypatch, capsys, argv):
    factory = MagicMock()
    monkeypatch.setattr(vault_start_over, "_at_terminal", lambda: False)
    vault.set_vault_service_factory(factory)
    try:
        status = vault.handle_vault_command(parse("start-over", *argv))
    finally:
        vault.set_vault_service_factory(None)
    output = capsys.readouterr()
    assert status == 1 and "needs a person at a terminal" in output.err
    factory.assert_not_called()
    if "--json" in argv:
        assert one_object(output.out)["code"] == "needs_terminal"


@pytest.mark.parametrize("stdin, stderr, expected", [
    (True, True, True), (False, True, False), (True, False, False),
])
def test_a_terminal_means_input_and_error_stream(monkeypatch, stdin, stderr, expected):
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: stdin))
    monkeypatch.setattr("sys.stderr", SimpleNamespace(isatty=lambda: stderr))
    assert vault_start_over._at_terminal() is expected


def test_dry_run_only_reads(monkeypatch, capsys, marker):
    service = Service(give_up=("recovery_key",), mfa_required=True)
    status, out, err = run(service, monkeypatch, capsys, "--dry-run", "--json", terminal=False)

    assert status == 0 and service.confirmations == []
    assert one_object(out) == json.loads(json.dumps(service.start_over_review.return_value.to_dict()))
    assert "dry run" in err and "servonaut login" in err
    service.finish_pending_start_over.assert_awaited_once()
    assert len(service.listeners) == 1


# -- the machine-readable shapes -----------------------------------------------------


def test_json_keeps_questions_on_the_error_stream(monkeypatch, capsys):
    service = Service()
    status, out, err = run(service, monkeypatch, capsys, "--json", typed="Personal\n")
    assert status == 0 and one_object(out) == json.loads(json.dumps(removed().to_dict()))
    assert "Type the vault's name" in err and "Items (7)" in err


@pytest.mark.parametrize("code", ["version_conflict", "concurrent_change", "identity_compromised"])
def test_json_refusal_is_one_object(monkeypatch, capsys, code):
    service = Service()
    service.outcome = StartOverRefused(code, from_service=True)
    status, out, _err = run(service, monkeypatch, capsys, "--json", typed="Personal\n")
    body = one_object(out)
    assert status == 1 and (body["outcome"], body["code"]) == ("refused", code)
    assert body["message"].startswith("Nothing was removed:")


@pytest.mark.parametrize("failure, code", [
    (ConnectionError("secret words"), "outcome_unknown"), (asyncio.CancelledError(), "outcome_unknown"),
])
def test_a_failure_never_prints_exception_text(monkeypatch, capsys, failure, code):
    service = Service()
    service.outcome = failure
    status, out, err = run(service, monkeypatch, capsys, "--json", typed="Personal\n")
    assert status == 1 and one_object(out)["code"] == code and "secret words" not in out + err


def test_interrupted_while_only_reading_is_a_stop(monkeypatch, capsys):
    service = Service()
    service.start_over_review.side_effect = asyncio.CancelledError()
    status, out, _err = run(service, monkeypatch, capsys, "--json")
    assert status == 5 and one_object(out) == {"outcome": "stopped"}


def test_not_signed_in_is_one_object_too(monkeypatch, capsys):
    def factory():
        raise VaultUserError("Sign in with servonaut login before using the vault")

    monkeypatch.setattr(vault_start_over, "_at_terminal", lambda: True)
    vault.set_vault_service_factory(factory)
    try:
        status = vault.handle_vault_command(parse("start-over", "--json"))
    finally:
        vault.set_vault_service_factory(None)
    assert status == 1 and "servonaut login" in one_object(capsys.readouterr().out)["message"]


@pytest.mark.parametrize("refusal, says", [
    (StartOverRefused("vault_still_openable"), "There is nothing to start over."),
    (StartOverRefused("vault_still_openable", from_service=True), "the Servonaut service says"),
    (StartOverRefused("not_personal"), "A team vault cannot be removed this way."),
    (StartOverRefused("state_unknown"), "does not say whether anything else"),
    (StartOverRefused("capability_missing"), "cannot remove a vault yet"),
])
def test_why_it_is_not_offered(monkeypatch, capsys, refusal, says):
    service = Service()
    service.start_over_review.side_effect = refusal
    status, _out, err = run(service, monkeypatch, capsys, typed="Personal\n")
    assert status == 1 and says in err and service.confirmations == []


def test_without_a_personal_vault(monkeypatch, capsys):
    service = Service()
    service.personal_vault_row.return_value = None
    status, _out, err = run(service, monkeypatch, capsys)
    assert status == 1 and "You have no personal vault" in err


# -- an earlier removal --------------------------------------------------------------


@pytest.mark.parametrize("argv, creates", [
    ((), True), (("--no-create",), False), (("--vault", "Personal"), True),
])
def test_an_earlier_removal_is_finished_first(monkeypatch, capsys, argv, creates):
    service = Service()
    service.finish_pending_start_over.return_value = removed(
        outcome="already_removed", removed=None, new_vault="not_asked", new_vault_id=None)
    status, out, _err = run(service, monkeypatch, capsys, *argv)

    assert status == 0 and "already removed. Finishing on this computer." in out
    assert service.create_vault_after_start_over.await_count == int(creates)
    assert ("Created your new personal vault" in out) is creates
    service.start_over_review.assert_not_awaited()
    assert len(service.listeners) == 1


# -- Memory Sync on this computer ------------------------------------------------------


def test_the_memory_sync_marker_of_the_removed_vault_goes(monkeypatch, capsys, marker):
    service = Service()
    custody = vault_start_over._memory_custody(service)
    custody._write_marker(key_custody.CustodyMarker(
        USER, key_custody.CUSTODY_VAULT, "ab" * 32, "public", "2026-01-01T00:00:00+00:00"))
    assert custody.marker_says_vault(USER)

    status, _out, _err = run(service, monkeypatch, capsys, typed="Personal\n")

    assert status == 0 and not marker.exists()


# -- where the command is named -------------------------------------------------------


def _row(state="locked_out", capabilities=("discard_vault",)):
    return {"vault_id": VAULT_ID, "kind": "personal", "my_grant": None, "capabilities": list(capabilities),
            "access_recovery": {"state": state, "escrow_ids": []}}


READY = {"local_identity": True, "remote": {"identity": {"trust_status": "confirmed"}}}


@pytest.mark.parametrize("row, command", [
    (_row(), "servonaut vault start-over"),
    (_row("escrow"), "servonaut vault start-over"),
    (_row(capabilities=()), None),
    (_row("escrow", capabilities=()), None),
    (_row("something_new"), None),
])
def test_status_names_the_command_only_when_it_can_act(row, command):
    step = onboarding.next_step(READY, [row])
    assert step.command == command
    assert ("start over" in step.message.lower()) is (command is not None)


# -- the vault's own recovery key ------------------------------------------------------


def _escrow_service(*, shared: bool, refusal=None):
    return SimpleNamespace(
        others_can_read=AsyncMock(return_value=shared), waits_for_update=AsyncMock(return_value=False),
        refuse_closed_vault=AsyncMock(return_value=None),
        setup_escrow=AsyncMock(return_value={"escrow_id": "e"}),
        escrow_recovery_refusal=AsyncMock(return_value=refusal),
        recover_escrow=AsyncMock(return_value={"success": True}),
        resolve_vault_id=AsyncMock(return_value=VAULT_ID),
    )


def escrow(service, monkeypatch, capsys, *argv, typed="", terminal=True):
    stdin = io.StringIO(typed)
    stdin.isatty = lambda: terminal
    monkeypatch.setattr("sys.stdin", stdin)
    vault.set_vault_service_factory(lambda: service)
    try:
        status = vault.handle_vault_command(parse("escrow", *argv, "--vault", VAULT_ID))
    finally:
        vault.set_vault_service_factory(None)
    return status, capsys.readouterr().err


@pytest.mark.parametrize("shared, typed, terminal, said, made", [
    (False, "y\n", True, True, True), (False, "\n", True, True, False),
    (False, "", False, True, True), (True, "", True, False, True),
])
def test_setting_up_a_recovery_key_says_its_limit_first(
    monkeypatch, capsys, shared, typed, terminal, said, made,
):
    service = _escrow_service(shared=shared)
    status, err = escrow(
        service, monkeypatch, capsys, "setup", "--label", "paper", typed=typed, terminal=terminal)
    limit = ("can't open your personal vault after an identity reset yet" if release_switch().ready
             else "cannot yet open a personal vault with it")
    assert (limit in err) is said
    assert service.setup_escrow.await_count == int(made) and status == (0 if made else 5)


@pytest.mark.parametrize("shared", [False, True], ids=["read", "not read"])
def test_a_closed_vault_is_refused_before_the_limit_is_asked_about(monkeypatch, capsys, shared):
    service = _escrow_service(shared=shared)
    service.refuse_closed_vault.side_effect = VaultUserError("closed, in words")

    status, err = escrow(service, monkeypatch, capsys, "setup", "--label", "paper", typed="y\n")

    assert status == 1 and "closed, in words" in err and "[y/N]" not in err
    assert "cannot yet open a personal vault" not in err
    service.setup_escrow.assert_not_awaited()


def test_a_recovery_that_cannot_work_never_asks_for_the_key(monkeypatch, capsys):
    service = _escrow_service(shared=False, refusal=PERSONAL_RECOVERY_KEY_NOT_YET)
    ask = MagicMock()
    monkeypatch.setattr(vault, "_read_secret", ask)
    status, err = escrow(service, monkeypatch, capsys, "recover", "--yes")
    assert status == 1 and PERSONAL_RECOVERY_KEY_NOT_YET in err
    assert not PERSONAL_RECOVERY_KEY_NOT_YET.startswith("Nothing was removed")
    ask.assert_not_called()
    service.recover_escrow.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind, creator, refused", [
    ("personal", "earlier", True), ("personal", "mine", False), ("team", "earlier", False),
])
async def test_which_recovery_is_refused(kind, creator, refused):
    service = VaultCommandService.__new__(VaultCommandService)
    row = {"kind": kind, "versions": [{"creator_identity_id": creator}], "escrow": [{"revoked_at": None}]}
    service.vaults = SimpleNamespace(fetch_vault=AsyncMock(return_value=row), get_vault=AsyncMock(
        side_effect=AssertionError("verified read")))
    service.items = SimpleNamespace(is_own_personal_vault=lambda _vault: True)
    service.store = SimpleNamespace(identity=SimpleNamespace(identity_id="mine"))

    assert (await service.escrow_recovery_refusal(VAULT_ID) is not None) is refused
    if refused:
        with pytest.raises(VaultUserError, match="cannot yet open a personal vault with its recovery key"):
            await service.recover_escrow(vault_id=VAULT_ID, escrow_key="SVTR1-anything")


# -- an earlier request, and what else the review names ----------------------------------


@pytest.mark.parametrize("argv, created", [((), 1), (("--dry-run",), 0), (("--no-create",), 0)])
def test_a_review_that_finds_the_vault_gone_says_so_and_offers_the_new_one(monkeypatch, capsys, argv, created):
    service = Service()
    service.start_over_review.side_effect = EarlierRemovalFinished(removed(
        outcome="already_removed", removed=None, new_vault="not_asked", new_vault_id=None))
    status, out, _err = run(service, monkeypatch, capsys, *argv)

    assert status == 0 and "already removed" in out and service.confirmations == []
    assert service.create_vault_after_start_over.await_count == created
    assert ("Created your new personal vault" if created else "vault create --name Personal") in out
    assert "Set up Memory Sync" in out and "Config sync" in out


@pytest.mark.parametrize("typed, status, says", [
    ("Personal\n", 0, "may still be carried out"), ("\n", 5, "Nothing new was sent"),
])
def test_an_open_request_is_shown_with_its_time_before_the_question(monkeypatch, capsys, typed, status, says):
    sent_at = 1_700_000_000
    service = Service(earlier_request_unanswered=sent_at)
    got, out, err = run(service, monkeypatch, capsys, typed=typed)
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(sent_at))
    assert got == status and f"sent on {when} and got no answer" in out and says in out + err
    assert "Nothing was removed" not in out + err


def test_no_message_says_nothing_was_removed_while_a_request_is_open(monkeypatch, capsys):
    service = Service(earlier_request_unanswered=1_700_000_000, give_up=("recovery_key",), mfa_required=True)
    status, out, err = run(service, monkeypatch, capsys)
    assert status == 1 and "may still be carried out" in err and "Nothing was removed" not in out + err

    service = Service()
    service.start_over_review.side_effect = StartOverRefused(
        "state_unknown", earlier_request_unanswered=True)
    status, _out, err = run(service, monkeypatch, capsys)
    assert status == 1 and "may still be carried out" in err


@pytest.mark.parametrize("give_up, says, prompt", [
    (("recovery_key",), ("its own recovery key", "SVTR1-"), "if you no longer have that key"),
    (("recovered",), ("cannot open it yet", "holds a recovered key"), "give that key up"),
    (("recovery_key", "recovered"), ("SVTR1-", "cannot open it yet"), "give up both"),
])
def test_every_reason_is_named_and_given_up_with_one_word(monkeypatch, capsys, give_up, says, prompt):
    service = Service(give_up=give_up, recovery_key_labels=("Office safe", ""))
    status, out, err = run(service, monkeypatch, capsys, typed="LOST\nPersonal\n")
    assert status == 0 and service.confirmations[0].gives_up is True
    sent = service.confirmations[0]
    assert (sent.give_up, sent.recovery_key_labels) == (give_up, ("Office safe", ""))
    assert all(text in out for text in says) and prompt in err
    assert "Recovery keys of this vault: Office safe, (no label)" in out


def test_a_recovered_key_needs_no_second_factor(monkeypatch, capsys):
    service = Service(give_up=("recovered",), mfa_required=True)
    status, _out, _err = run(service, monkeypatch, capsys, typed="LOST\nPersonal\n")
    assert status == 0


def test_a_server_list_that_may_be_short_is_said(monkeypatch, capsys):
    service = Service(servers_may_be_incomplete=True, would_remove=RemovalCounts(7, 3, 2, 5, True))
    _status, out, _err = run(service, monkeypatch, capsys, typed="Personal\n")
    assert "may be incomplete: the service counts 3, 1 are listed" in out


def test_a_failure_before_the_request_is_not_an_unknown_outcome(monkeypatch, capsys):
    service = Service()
    service.start_over_review.side_effect = ConnectionError("secret words")
    status, out, err = run(service, monkeypatch, capsys, "--json")
    assert status == 1 and one_object(out)["code"] == "could_not_check" and "secret words" not in out + err


def test_a_dry_run_finishes_an_earlier_removal_although_no_vault_is_left(monkeypatch, capsys):
    service = Service()
    service.finish_pending_start_over.return_value = removed(
        outcome="already_removed", removed=None, new_vault="not_asked", new_vault_id=None)
    service.personal_vault_row.return_value = None
    status, out, _err = run(service, monkeypatch, capsys, "--dry-run")

    assert status == 0 and "vault create --name Personal" in out
    service.create_vault_after_start_over.assert_not_awaited()


def test_ctrl_c_while_the_request_is_out_does_not_say_what_happened(monkeypatch, capsys):
    """A real interrupt, handled the way the command's event loop handles it."""
    service = Service()

    async def interrupted(_confirmation):
        os.kill(os.getpid(), signal.SIGINT)
        await asyncio.sleep(30)

    service.start_over = interrupted
    # A test run started in the background ignores the signal; a terminal does not.
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        status, out, err = run(service, monkeypatch, capsys, "--json", typed="Personal\n")
    finally:
        signal.signal(signal.SIGINT, before)
    assert status == 1 and one_object(out)["code"] == "outcome_unknown"
    assert "could not tell whether your vault was removed" in err and "Nothing was removed" not in err


# -- what the person sees, and what may be said once the vault is gone --------------------


class _Terminal(io.StringIO):
    def isatty(self):
        return True


@pytest.mark.parametrize("argv, refused", [((), True), (("--json",), False), (("--dry-run",), False)])
def test_nobody_confirms_a_removal_they_were_not_shown(monkeypatch, capsys, argv, refused):
    service = Service()
    monkeypatch.setattr(vault_start_over, "_at_terminal", lambda: True)
    monkeypatch.setattr("sys.stdin", io.StringIO("Personal\n"))
    vault.set_vault_service_factory(lambda: service)
    try:
        status = vault.handle_vault_command(parse("start-over", *argv))
    finally:
        vault.set_vault_service_factory(None)
    err = capsys.readouterr().err
    assert (status == 1 and "does not go to your terminal" in err) is refused
    assert bool(service.start_over_review.await_count) is not refused


@pytest.mark.parametrize("out, err, at_terminal", [(True, True, True), (False, True, True), (True, False, False)])
def test_what_counts_as_a_terminal(monkeypatch, out, err, at_terminal):
    monkeypatch.setattr("sys.stdin", _Terminal())
    monkeypatch.setattr("sys.stderr", _Terminal() if err else io.StringIO())
    monkeypatch.setattr("sys.stdout", _Terminal() if out else io.StringIO())
    assert vault_start_over._at_terminal() is at_terminal
    assert vault_start_over._output_is_shown(parse("start-over")) is out


def test_a_dry_run_that_names_the_vault_after_a_lost_answer(monkeypatch, capsys):
    service = Service()
    service.finish_pending_start_over.return_value = removed(
        outcome="already_removed", removed=None, new_vault="not_asked", new_vault_id=None)
    service.resolve_vault_id.side_effect = VaultUserError("no vault has that name")
    status, out, err = run(service, monkeypatch, capsys, "--dry-run", "--vault", "Personal")
    assert status == 0 and "already removed" in out and "Nothing was removed" not in out + err


def test_no_error_stream_leaves_one_object_on_standard_output(monkeypatch, capsys):
    service = Service()
    monkeypatch.setattr(vault_start_over, "_at_terminal", lambda: False)
    monkeypatch.setattr("sys.stderr", None)
    vault.set_vault_service_factory(lambda: service)
    try:
        assert vault.handle_vault_command(parse("start-over", "--dry-run", "--json")) == 0
    finally:
        vault.set_vault_service_factory(None)
    assert one_object(capsys.readouterr().out)["vault_id"] == VAULT_ID


async def _interrupted(_result):
    raise asyncio.CancelledError()


async def _broken(_result):
    raise ConnectionError("secret words")


@pytest.mark.parametrize("fails, why", [(_interrupted, "interrupted"), (_broken, "ConnectionError")])
@pytest.mark.parametrize("earlier", [False, True])
def test_once_the_vault_is_gone_that_is_what_is_said(monkeypatch, capsys, fails, why, earlier):
    service = Service()
    if earlier:
        service.finish_pending_start_over.return_value = removed(
            outcome="already_removed", removed=None, new_vault="not_asked", new_vault_id=None)
    service.create_vault_after_start_over = fails
    status, out, err = run(service, monkeypatch, capsys, "--json", typed="Personal\n")

    answer = one_object(out)
    assert status == 0 and answer["new_vault"] == "failed" and answer["vault_id"] == VAULT_ID
    assert "Your vault was removed. The new one was not made yet" in err and "vault create --name" in err
    for untrue in ("could not tell", "Nothing was removed", "secret words"):
        assert untrue not in out + err


def test_a_report_that_cannot_be_printed_does_not_make_the_removal_unknown(monkeypatch, capsys):
    def broken(*_args):
        raise BrokenPipeError()

    monkeypatch.setattr(vault_start_over._Command, "_report_old_keys", broken)
    status, out, err = run(Service(), monkeypatch, capsys, "--json", typed="Personal\n")
    answer = one_object(out)
    assert status == 0 and answer["outcome"] == "removed" and "could not tell" not in err
    # The new vault had not been started yet, and the person hears that it is missing.
    assert answer["new_vault"] == "failed" and "The new one was not made yet" in err


def test_a_failure_after_the_removal_names_no_new_vault_that_was_not_wanted(monkeypatch, capsys):
    monkeypatch.setattr(vault_start_over._Command, "_report_old_keys", MagicMock(side_effect=BrokenPipeError()))
    status, out, err = run(Service(), monkeypatch, capsys, "--json", "--no-create", typed="Personal\n")
    assert status == 0 and one_object(out)["new_vault"] == "not_asked" and "new one" not in err


def test_a_finishing_run_names_the_old_keys_and_the_help_says_it_makes_the_vault(monkeypatch, capsys):
    service = Service()
    service.finish_pending_start_over.return_value = removed(
        outcome="already_removed", removed=None, new_vault="not_asked", new_vault_id=None)
    _status, out, _err = run(service, monkeypatch, capsys)
    assert "Public keys of the old vault may still be on your servers" in out
    with pytest.raises(SystemExit):
        parse("start-over", "--help")
    assert "finishes an earlier removal creates the new vault" in " ".join(capsys.readouterr().out.split())


def test_an_interrupt_that_also_leaves_the_loop_keeps_the_answer(monkeypatch, capsys):
    """What Python 3.10 does on Ctrl+C: KeyboardInterrupt comes out of the loop."""
    service = Service()

    def interrupt():
        raise KeyboardInterrupt

    async def removing(_confirmation):
        asyncio.get_running_loop().call_soon(interrupt)
        await asyncio.sleep(30)

    service.start_over = removing
    try:
        status, out, err = run(service, monkeypatch, capsys, "--json", typed="Personal\n")
    except KeyboardInterrupt:
        pytest.fail("the interrupt left the command")
    assert status == 1 and one_object(out)["code"] == "outcome_unknown"
    assert "Traceback" not in err


def test_an_interrupt_inside_the_run_is_handled_too(monkeypatch, capsys):
    service = Service()
    service.start_over_review.side_effect = KeyboardInterrupt
    status, out, _err = run(service, monkeypatch, capsys, "--json")
    assert status == 5 and one_object(out)["outcome"] == "stopped"


def test_the_second_factor_is_renewed_with_a_command_that_does_something():
    sources = Path(vault_start_over.__file__).parents[1]
    for name in ("cli/vault_start_over.py", "services/vault/errors.py"):
        assert "`servonaut login`" not in (sources / name).read_text()
    assert "`servonaut login`" not in (sources / "cli/vault.py").read_text()
    for name in ("cli/vault_start_over.py", "cli/vault.py"):
        assert "a later version will" not in (sources / name).read_text()


@pytest.mark.parametrize("grant_listed, short", [(True, True), (False, False)])
def test_a_vault_is_said_to_open_only_with_a_grant(monkeypatch, capsys, grant_listed, short):
    service = Service()
    service.start_over_review.side_effect = StartOverRefused("vault_still_openable", opens_here=grant_listed)
    _status, _out, err = run(service, monkeypatch, capsys)
    assert ("There is nothing to start over" in err) is short
    assert ("contact support" in err) is not short


@pytest.mark.asyncio
@pytest.mark.parametrize("escrow_list, says", [
    ([], "no recovery key in use"), ([{"revoked_at": "2026-01-01T00:00:00Z"}], "no recovery key in use"),
    (5, "Keep the vault"),
])
async def test_a_recovery_says_only_what_is_known(escrow_list, says):
    service = VaultCommandService.__new__(VaultCommandService)
    row = {"kind": "personal", "versions": [{"creator_identity_id": "earlier"}], "escrow": escrow_list}
    service.vaults = SimpleNamespace(fetch_vault=AsyncMock(return_value=row))
    service.items = SimpleNamespace(is_own_personal_vault=lambda _vault: True)
    service.store = SimpleNamespace(identity=SimpleNamespace(identity_id="mine"))
    message = await service.escrow_recovery_refusal(VAULT_ID)
    assert says in message and "delete" not in message and "give up" not in message


@pytest.mark.parametrize("interrupt", [asyncio.CancelledError, KeyboardInterrupt])
def test_an_interrupt_while_closing_does_not_replace_the_answer(monkeypatch, capsys, interrupt):
    service = Service()
    service.close = AsyncMock(side_effect=interrupt)
    try:
        status, out, err = run(service, monkeypatch, capsys, "--json", typed="Personal\n")
    except KeyboardInterrupt:
        pytest.fail("the interrupt left the command")
    assert status == 0 and one_object(out)["outcome"] == "removed"
    assert "Nothing was removed" not in err


@pytest.mark.parametrize("closed", [False, True], ids=["open", "closed"])
def test_a_personal_vault_made_meanwhile_is_named_instead_of_a_create_command(monkeypatch, capsys, closed):
    service = Service()
    service.finish_pending_start_over.return_value = removed(
        outcome="already_removed", removed=None, new_vault="not_asked", new_vault_id=None)
    service.second = {"new_vault": "exists", "new_vault_id": NEW_ID, "new_vault_name": "Made elsewhere",
                      "new_vault_closed": closed}

    status, out, _err = run(service, monkeypatch, capsys)

    assert status == 0 and 'You already have a new personal vault: "Made elsewhere".' in out
    assert "vault create" not in out and "was not created" not in out
    assert (f"vault import ssh --vault {NEW_ID}" in out) is not closed
    assert ("servonaut vault status" in out) is closed
