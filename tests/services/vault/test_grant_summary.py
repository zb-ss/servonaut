"""grant_summary: what a grant-processing run did, in words."""
from __future__ import annotations

from servonaut.services.vault.display import grant_summary


def _run(accepted=0, skipped=0, pending=()):
    return {
        "accepted": [{"recipient_user_id": n} for n in range(accepted)],
        "skipped": [{"recipient_user_id": n} for n in range(skipped)],
        "pending_confirmation": [{"user_id": n, "identity_changed": changed} for n, changed in enumerate(pending)],
    }


def test_nothing_to_do():
    assert grant_summary([]) == "No one is waiting for access."
    assert grant_summary([_run()]) == "No one is waiting for access."
    assert grant_summary(None) == "No one is waiting for access."


def test_counts_add_up_across_vaults():
    assert grant_summary([_run(accepted=1), _run(accepted=2)]) == "Granted access to 3 members."


def test_pending_members_and_changed_identities():
    assert grant_summary([_run(pending=(False,))]) == "1 member still needs approval before getting access."
    assert grant_summary([_run(accepted=1, pending=(True, False))]) == (
        "Granted access to 1 member. "
        "2 members still need approval before getting access (1 with a changed vault identity)."
    )


def test_skipped_grants():
    assert grant_summary([_run(skipped=1)]) == "1 grant was not applied."
    assert grant_summary([_run(accepted=2, skipped=2)]) == "Granted access to 2 members. 2 grants were not applied."


# --- identity approvals -------------------------------------------------------------------------------------

import pytest

from servonaut.services.vault.display import (
    IdentityApprovalRequest,
    approval_question,
    approval_title,
    member_approval_lines,
)
from servonaut.services.vault.errors import loggable_failure, vault_failure_reason
from servonaut.services.vault.team_vault_client import VaultIdentityApprovalNeeded, VaultItemSignerNotApproved


def _identity_entry(user_id=2, retired=False, blocks=False):
    return {"user_id": user_id, "identity_id": f"id-{user_id}", "safety_number": "12345", "retired": retired, "blocks_vault": blocks}


def _identity_run(approved=(), pending=(), blocked=False, **extra):
    return {
        **_run(), "vault": {"kind": "team", "team_name": "Example team"},
        "identity_approvals": {"approved": list(approved), "pending": list(pending)},
        "vault_blocked": blocked, **extra,
    }


def test_approved_identities_are_counted_and_no_one_is_waiting_is_not_said():
    assert grant_summary([_identity_run(approved=[_identity_entry()])]) == "Approved 1 vault identity."
    assert grant_summary([_identity_run(approved=[_identity_entry(2), _identity_entry(3)])]) == "Approved 2 vault identities."


def test_a_blocked_vault_and_waiting_identities_are_said():
    blocked = _identity_run(pending=[_identity_entry(blocks=True)], blocked=True)
    waiting = _identity_run(pending=[_identity_entry(2), _identity_entry(3, retired=True)])

    assert grant_summary([blocked]) == "Example team's vault cannot be opened on this computer until a vault identity is approved."
    assert grant_summary([waiting]) == (
        "2 vault identities still need your approval; what they signed stays untrusted on this computer."
    )
    assert "still needs your approval; what it signed" in grant_summary([_identity_run(pending=[_identity_entry()])])


def test_identity_sentences_come_with_member_sentences_and_a_run_without_the_keys_says_nothing_extra():
    summary = grant_summary([{**_identity_run(approved=[_identity_entry()]), **_run(accepted=1)}])

    assert summary == "Granted access to 1 member. Approved 1 vault identity."
    assert grant_summary([_run()]) == "No one is waiting for access."


def test_control_characters_in_a_vault_name_never_reach_the_summary():
    run = _identity_run(blocked=True)
    run["vault"] = {"kind": "team", "team_name": "Ex\x1b[31mample"}

    assert "\x1b" not in grant_summary([run])


def test_a_service_supplied_blocked_flag_that_is_not_true_does_not_block():
    assert grant_summary([_identity_run(blocked="yes")]) == "No one is waiting for access."


def test_request_wording_for_a_changed_identity_that_blocks_the_vault():
    request = IdentityApprovalRequest(user_id=2, display_name="Sam", email="sam@example.com", retired=False, blocks_vault=True)
    lines = member_approval_lines(request, "12345", True)

    assert lines[0] == "Sam <sam@example.com> has a changed vault identity that needs your approval."
    assert lines[1].startswith("Until you approve it, this vault cannot be opened on this computer")
    assert "Their vault identity changed" in lines[2]
    assert lines[3] == "Safety number: 12345"
    assert lines[4] == "Approve only if they confirm exactly this safety number over a channel you trust."
    assert approval_title(request, True) == "Approve a changed vault identity?"
    assert approval_question(request) == "Approve this identity? [y/N] "


def test_request_wording_for_an_earlier_identity_without_a_roster_entry():
    request = IdentityApprovalRequest(user_id=9, retired=True, blocks_vault=False)
    lines = member_approval_lines(request, "12345", True)

    assert lines[0] == "An earlier vault identity of a former member (user 9) was never approved on this computer."
    assert lines[1] == "Until you approve it, items saved with it cannot be read on this computer."
    assert "servonaut vault verify-member" in lines[2]
    assert lines[3] == "Approving it also trusts vault versions and grants made with it."
    assert lines[4] == "Safety number: 12345"
    assert lines[5].startswith("Approve only if someone you trust confirms")
    assert approval_title(request, True) == "Approve an earlier vault identity?"


def test_plain_roster_entries_keep_their_wording_even_when_they_claim_to_be_a_request():
    entry = {"user_id": 2, "display_name": "Sam", "status": "granted", "retired": True, "blocks_vault": True}

    assert member_approval_lines(entry, "12345", True)[0] == "Sam has a changed vault identity that needs your approval."
    assert approval_title(entry, True) == "Changed identity: approve vault access?"
    assert approval_title(entry, False) == "Approve vault access?"
    assert approval_question(entry) == "Approve this member? [y/N] "


@pytest.mark.parametrize("exc", [
    VaultIdentityApprovalNeeded("22222222-2222-4222-8222-222222222222", ()),
    VaultItemSignerNotApproved(),
])
def test_the_new_errors_show_their_fixed_text_and_log_only_the_class(exc):
    assert vault_failure_reason(exc) == str(exc)
    assert "grants process" in str(exc)
    assert loggable_failure(exc) == type(exc).__name__


def _team_run(**counts):
    return {**_run(), "vault": {"kind": "team", "team_name": "Example team"}, "access_counts": counts}


def test_a_run_that_made_no_grants_does_not_contradict_itself_about_who_is_waiting():
    run = {**_team_run(granted=2, awaiting_grant=1), "grants_processed": False, "vault_blocked": False,
           "identity_approvals": {"approved": [], "pending": []}}

    assert grant_summary([run]) == "No one is waiting for access."
    # A run that did process grants keeps master's text.
    assert grant_summary([{**run, "grants_processed": True}]) == (
        "No one is waiting for access. In Example team's vault: 2 have access, 1 is waiting for access."
    )


def test_a_blocked_vault_sentence_never_changes_the_letters_of_a_team_name():
    run = {**_team_run(), "vault": {"kind": "team", "team_name": "iOS team"}, "vault_blocked": True,
           "grants_processed": False}
    assert grant_summary([run]) == "iOS team's vault cannot be opened on this computer until a vault identity is approved."
    unnamed = {**_run(), "vault": {"name": "Ops"}, "vault_blocked": True}
    assert grant_summary([unnamed]).startswith('The vault "Ops" cannot be opened')


_REPORTED_LINE = "The Servonaut service lists this vault identity as reported lost or stolen."


def test_an_approval_prompt_says_that_the_identity_was_reported():
    for retired in (True, False):
        request = IdentityApprovalRequest(user_id=2, display_name="Sam", retired=retired, reported=True)
        assert member_approval_lines(request, "12345", True)[1] == _REPORTED_LINE
        assert _REPORTED_LINE not in member_approval_lines(
            IdentityApprovalRequest(user_id=2, retired=retired, trust_status="compromised"), "12345", True)

    row = {"user_id": 2, "name": "Sam", "status": "identity_changed", "identity": {"trust_status": "compromised"}}
    assert member_approval_lines(row, "12345", True)[1] == _REPORTED_LINE
    assert _REPORTED_LINE not in member_approval_lines({**row, "identity": {}}, "12345", True)
