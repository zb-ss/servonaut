"""Automatic grants say who got access, and Process grants says where everyone stands."""
import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.services.vault.background import poll_vault
from servonaut.services.vault.display import access_standing, grant_summary, granted_access_lines
from servonaut.services.vault.grant_processor import describe_run

_TEAM_VAULT = {
    "vault_id": "v-1", "kind": "team", "name": "Team vault",
    "team": {"id": 1, "slug": "example-team", "name": "Example team"},
    "roster": [
        {"user_id": 1, "display_name": "Owner", "email": "owner@example.com", "status": "granted"},
        {"user_id": 2, "display_name": "Team member", "email": "member@example.com", "status": "awaiting_grant"},
        {"user_id": 3, "email": "dev@example.com", "status": "awaiting_confirmation"},
        {"user_id": 4, "email": "ops@example.com", "status": "not_eligible"},
    ],
}


def _granted(*user_ids: int) -> dict:
    accepted = [{"recipient_user_id": user_id, "recipient_identity_id": f"id-{user_id}"} for user_id in user_ids]
    return describe_run({"accepted": accepted, "skipped": [], "pending_confirmation": []}, _TEAM_VAULT)


def test_a_grant_names_the_member_and_the_team_vault() -> None:
    assert granted_access_lines([_granted(2)]) == [
        "Team member <member@example.com> now has access to Example team's vault."
    ]


def test_several_grants_in_one_run_share_one_sentence() -> None:
    assert granted_access_lines([_granted(2, 3)]) == [
        "Team member <member@example.com> and dev@example.com now have access to Example team's vault."
    ]


def test_a_run_that_granted_no_one_says_nothing() -> None:
    assert granted_access_lines([_granted()]) == []
    assert granted_access_lines(None) == []


def test_process_grants_with_no_one_waiting_says_where_everyone_stands() -> None:
    assert grant_summary([_granted()]) == (
        "No one is waiting for access. In Example team's vault: 1 has access, "
        "1 is waiting for e-mail confirmation, 1 is waiting for access, 1 is a viewer."
    )


def test_the_standing_counts_this_run_s_grants_as_access() -> None:
    assert grant_summary([_granted(2)]) == (
        "Granted access to 1 member. In Example team's vault: 2 have access, "
        "1 is waiting for e-mail confirmation, 1 is a viewer."
    )


def test_a_personal_vault_has_no_standing_to_report() -> None:
    personal = describe_run(
        {"accepted": [], "skipped": [], "pending_confirmation": []},
        {"vault_id": "v-2", "kind": "personal", "name": "Personal", "team": None,
         "roster": [{"user_id": 1, "status": "granted"}]},
    )
    assert access_standing(personal) == ""
    assert grant_summary([personal]) == "No one is waiting for access."


def test_unknown_statuses_are_counted_not_dropped() -> None:
    run = describe_run({"accepted": []}, {**_TEAM_VAULT, "roster": [{"user_id": 9, "status": "something_new"}]})
    assert access_standing(run) == "In Example team's vault: 1 has another status."


def test_a_vault_without_a_team_name_is_named_by_its_own_name() -> None:
    run = describe_run({"accepted": []}, {**_TEAM_VAULT, "team": None})
    assert access_standing(run).startswith('In the vault "Team vault": ')


def test_polling_hands_each_run_s_results_to_the_app() -> None:
    results = [_granted(2)]
    seen: list = []
    calls = {"n": 0}

    async def process_grants(*, interactive):
        calls["n"] += 1
        if calls["n"] > 1:
            raise asyncio.CancelledError
        return results

    service = SimpleNamespace(
        unlock_existing_identity=MagicMock(return_value=True),
        process_grants=process_grants,
        poll_interval_seconds=0,
    )
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(poll_vault(service, discovered=True, on_results=seen.append))
    assert seen == [results]


def test_the_app_announces_automatic_grants_in_a_toast() -> None:
    from servonaut.app import ServonautApp

    host = SimpleNamespace(notify=MagicMock(), demo_mode=False)
    ServonautApp._announce_vault_grants(host, [_granted(2), _granted()])

    host.notify.assert_called_once_with(
        "Team member <member@example.com> now has access to Example team's vault.",
        title="Access granted", timeout=10, markup=False,
    )


def test_the_grant_toast_is_scrubbed_in_demo_mode() -> None:
    from servonaut.app import ServonautApp

    redactor = SimpleNamespace(scrub_stream=lambda text: text.replace("member@example.com", "<email>"))
    host = SimpleNamespace(notify=MagicMock(), demo_mode=True, redaction_service=redactor)
    ServonautApp._announce_vault_grants(host, [_granted(2)])

    assert "member@example.com" not in host.notify.call_args.args[0]


_BLOCKED = "A team vault needs you to approve a vault identity. Open Vault and choose Process grants."


def _blocked_run(vault_id: str = "v1") -> dict:
    return {"accepted": [], "skipped": [], "pending_confirmation": [], "vault_blocked": True,
            "vault": {"vault_id": vault_id}}


def test_a_closed_vault_is_announced_once_per_vault_per_session() -> None:
    from servonaut.app import ServonautApp

    host = SimpleNamespace(notify=MagicMock(), demo_mode=False, _announced_blocked_vaults=set())
    ServonautApp._announce_vault_grants(host, [_blocked_run("v1"), _blocked_run("v2")])
    ServonautApp._announce_vault_grants(host, [_blocked_run("v1")])

    assert host.notify.call_count == 2
    host.notify.assert_called_with(_BLOCKED, title="Vault", severity="warning", timeout=10, markup=False)


def test_runs_without_grants_or_a_closed_vault_make_no_toast() -> None:
    from servonaut.app import ServonautApp

    host = SimpleNamespace(notify=MagicMock(), demo_mode=False, _announced_blocked_vaults=set())
    quiet = {"accepted": [], "skipped": [], "pending_confirmation": [], "vault_blocked": False,
             "vault": {"vault_id": "v1"}}
    ServonautApp._announce_vault_grants(host, [quiet, {"accepted": []}])
    host.notify.assert_not_called()


def test_the_app_says_who_is_listed_no_more_after_an_automatic_key_change() -> None:
    from servonaut.app import ServonautApp

    host = SimpleNamespace(notify=MagicMock(), demo_mode=False)
    run = {"vault": {"kind": "team", "name": "Ops"}, "granted_members": [],
           "no_longer_listed": [{"user_id": 3, "display_name": "Milo", "email": "milo@example.com"}]}
    ServonautApp._announce_vault_grants(host, [run])

    host.notify.assert_called_once_with(
        'In the vault "Ops": Had access when this computer last read the vault, is no longer listed and gets '
        "no new key: Milo <milo@example.com>.",
        title="Vault", timeout=10, markup=False,
    )
