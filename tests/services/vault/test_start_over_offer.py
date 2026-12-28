"""Starting over is offered only for a personal vault the service says nothing can open."""
from __future__ import annotations

from typing import Any

import pytest

from servonaut.services.vault.start_over import (
    AccessRecovery,
    holder_names,
    holders_need_support,
    offer,
    parse_access_recovery,
    vault_state,
)

_ESCROW_ID = "3f1c2b4a-1d2e-4f50-8a9b-0c1d2e3f4a5b"  # synthetic fixture  leak-guard:allow


def _status(*, trust: str = "confirmed", local: str | None = "fp", pending: object = None) -> dict[str, Any]:
    return {"remote": {"identity": {"trust_status": trust}, "pending_reset": pending}, "local_identity": local}


def _vault(state: object = "locked_out", **changes: Any) -> dict[str, Any]:
    recovery = None if state is None else {"state": state}
    return {"kind": "personal", "my_grant": None, "access_recovery": recovery,
            "capabilities": ["discard_vault"], **changes}


@pytest.mark.parametrize(("vault", "status", "kind", "reason"), [
    (_vault(), _status(), "start_over", None),
    (_vault("escrow"), _status(), "needs_lost_statement", None),
    (_vault(None, my_grant={"version": 1}), _status(), "not_offered", "has_grant"),
    (_vault(my_grant={"version": 1}), _status(), "start_over", None),
    (_vault("escrow", my_grant={"version": 1}), _status(), "needs_lost_statement", None),
    (_vault("sealed_elsewhere", my_grant={"version": 1}), _status(), "not_offered", "state_unknown"),
    (_vault(None), _status(), "not_offered", "state_unknown"),
    (_vault("sealed_elsewhere"), _status(), "not_offered", "state_unknown"),
    (_vault("held_by_member"), _status(), "not_offered", "state_unknown"),
    (_vault("another_admin"), _status(), "not_offered", "state_unknown"),
    (_vault("owner_escrow"), _status(), "not_offered", "state_unknown"),
    (_vault(capabilities=["duplicate_item"]), _status(), "not_offered", "capability_missing"),
    (_vault(capabilities=None), _status(), "not_offered", "capability_missing"),
    (_vault(), _status(trust="pending_confirmation"), "not_offered", "identity_not_ready"),
    (_vault(), _status(trust="compromised"), "not_offered", "identity_not_ready"),
    (_vault(), _status(local=None), "not_offered", "identity_not_ready"),
    (_vault(), {}, "not_offered", "identity_not_ready"),
    (_vault(), _status(pending={"expires_at": "later"}), "not_offered", "reset_pending"),
    (_vault(kind="team"), _status(), "not_offered", "not_personal"),
])
def test_the_offer_follows_the_vault_and_the_identity(
    vault: dict[str, Any], status: dict[str, Any], kind: str, reason: str | None
) -> None:
    result = offer(vault, status)

    assert (result.kind, result.reason) == (kind, reason)


def test_access_recovery_is_read_with_its_ids() -> None:
    value = {"state": "held_by_member", "escrow_ids": [_ESCROW_ID], "member_user_ids": [4, 9]}

    assert parse_access_recovery(value) == AccessRecovery("held_by_member", (_ESCROW_ID,), (4, 9))


@pytest.mark.parametrize("value", [
    None, "locked_out", {}, {"state": "open"}, {"state": ["locked_out"]},
    {"state": "escrow", "escrow_ids": ["not-an-id"]},
    {"state": "escrow", "escrow_ids": "abc"},
    {"state": "held_by_member", "member_user_ids": [0]},
    {"state": "held_by_member", "member_user_ids": [True]},
    {"state": "held_by_member", "member_user_ids": ["4"]},
])
def test_anything_unknown_or_malformed_counts_as_missing(value: object) -> None:
    assert parse_access_recovery(value) is None


@pytest.mark.parametrize(("vault", "state"), [
    (_vault(None, my_grant={"version": 1}), "open"),
    (_vault(my_grant={"version": 1}), "cannot_open"),
    (_vault("escrow", my_grant={"version": 1}), "recovery_key"),
    (_vault("locked_out", kind="team", my_role="owner", my_grant={"version": 1}), "open"),
    (_vault(), "cannot_open"),
    (_vault(None), "cannot_open"),
    (_vault("escrow"), "recovery_key"),
    (_vault("held_by_member", kind="team", my_role="owner"), "held_by_member"),
    (_vault("locked_out", kind="team", my_role="owner"), "cannot_open"),
    (_vault("escrow", kind="team", my_role="owner"), "recovery_key"),
    (_vault(None, kind="team", my_role="owner"), "waiting"),
    (_vault("held_by_member", kind="team", my_role="admin"), "held_by_member"),
    (_vault("owner_escrow", kind="team", my_role="admin"), "recovery_key"),
    (_vault("owner_escrow", kind="team", my_role="owner"), "waiting"),
    (_vault("another_admin", kind="team", my_role="admin"), "waiting"),
    (_vault("held_by_member", kind="team", my_role="member"), "waiting"),
    (_vault(None, kind="team", my_role="viewer"), "no_access"),
])
def test_the_state_word_of_a_vault(vault: dict[str, Any], state: str) -> None:
    assert vault_state(vault) == state


def test_holders_are_named_from_the_roster() -> None:
    vault = _vault("held_by_member", kind="team")
    vault["access_recovery"]["member_user_ids"] = [1, 2, 3, 4]
    vault["roster"] = [
        {"user_id": 1, "display_name": "Dana Example", "email": "dana@example.com"},
        {"user_id": 2, "name": "Lee Example"},
        {"user_id": 3, "display_name": " ", "email": "kim@example.com"},
    ]

    assert holder_names(vault) == ["Dana Example", "Lee Example", "kim@example.com", None]


def _held(*statuses: str | None) -> dict[str, Any]:
    vault = _vault("held_by_member", kind="team", my_role="owner")
    vault["access_recovery"]["member_user_ids"] = list(range(1, len(statuses) + 1))
    vault["roster"] = [
        {"user_id": number, "display_name": f"Member {number}", "status": status}
        for number, status in enumerate(statuses, start=1)
    ]
    return vault


@pytest.mark.parametrize(("statuses", "needed", "names"), [
    (("identity_compromised",), True, ["Member 1"]),
    (("identity_compromised", "identity_compromised"), True, ["Member 1", "Member 2"]),
    (("identity_compromised", "active"), False, ["Member 2"]),
    (("active",), False, ["Member 1"]),
    ((), False, []),
])
def test_support_is_needed_only_when_every_key_holder_needs_it(
    statuses: tuple[str, ...], needed: bool, names: list[str]
) -> None:
    vault = _held(*statuses)

    assert holders_need_support(vault) is needed
    assert holder_names(vault) == names


def test_a_roster_entry_with_an_odd_id_is_ignored() -> None:
    vault = _held("active")
    vault["roster"].append({"user_id": [2], "display_name": "Odd"})

    assert holder_names(vault) == ["Member 1"]
