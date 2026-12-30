"""The stand-in answers with the fields the service documents."""
from __future__ import annotations

from typing import Any

import pytest

from e2e.harness.vault_custody import signed_call

pytestmark = pytest.mark.e2e_pr

_TEXT, _NUMBER, _FLAG, _OBJECT, _LIST = (str,), (int,), (bool,), (dict,), (list,)
_EMPTY = (type(None),)

_EXPOSURE_ROW = {
    "exposure_id": _TEXT, "item_id": _TEXT, "item_type": _TEXT, "public_fingerprint": _TEXT,
    "current_public_fingerprint": _TEXT + _EMPTY, "reason": _TEXT, "subject": _OBJECT,
    "subject_fetched": _FLAG, "subject_last_fetched_at": _TEXT + _EMPTY, "bound_servers": _LIST,
    "opened_at": _TEXT, "resolved_at": _TEXT + _EMPTY, "resolved_by_user_id": _NUMBER + _EMPTY,
    "resolution": _TEXT + _EMPTY, "resolution_note": _TEXT + _EMPTY, "key_replaced": _FLAG,
}
_EXPOSURE_SUBJECT = {"user_id": _NUMBER, "display_name": _TEXT}
_ROTATION_REASON = {"reason": _TEXT, "subject_user_id": _NUMBER, "at": _TEXT}
_VAULT_ROW = {
    "vault_id": _TEXT, "kind": _TEXT, "scope": _TEXT, "team": _OBJECT + _EMPTY,
    "owner_user_id": _NUMBER + _EMPTY, "name": _TEXT, "grant_policy": _TEXT, "current_version": _NUMBER,
    "rotation": _OBJECT, "created_at": _TEXT, "updated_at": _TEXT, "my_grant": _OBJECT + _EMPTY,
    "my_grant_version": _NUMBER + _EMPTY, "my_role": _TEXT, "permissions": _OBJECT, "counts": _OBJECT,
    "poll_after_seconds": _NUMBER, "access_recovery": _OBJECT + _EMPTY, "escrow": _LIST,
}
_ROSTER_ROW = {
    "user_id": _NUMBER, "display_name": _TEXT, "email": _TEXT + _EMPTY, "role": _TEXT,
    "identity": _OBJECT + _EMPTY, "status": _TEXT, "grant": _OBJECT + _EMPTY, "approval": _OBJECT + _EMPTY,
    "previous_identity_fingerprint": _TEXT + _EMPTY, "waiting_since": _TEXT + _EMPTY,
}
_ROSTER_GRANT = {"version": _NUMBER, "granter_identity_id": _TEXT, "created_at": _TEXT}


def _assert_row(row: dict[str, Any], expected: dict[str, tuple[type, ...]]) -> None:
    assert sorted(row) == sorted(expected)
    wrong = {name: type(value).__name__ for name, value in row.items() if type(value) not in expected[name]}
    assert not wrong


def test_vault_answers_hold_the_documented_fields(fake_cloud) -> None:
    vault = fake_cloud.vault
    owner_id = fake_cloud.entitlements()["user_id"]
    owner = vault.seed_identity(owner_id)
    vault.seed_identity(owner_id + 1)
    vault_id = vault.seed_team(owner_id, owner_id + 1)["vault_id"]
    vault.require_rotation(vault_id)
    vault.open_exposure(vault_id, "33333333-3333-4333-8333-333333333333", public_fingerprint="SHA256:example")

    def get(path: str) -> Any:
        response = signed_call(fake_cloud, owner, "GET", path)
        assert response.status_code == 200, response.text
        return response.json()

    [exposure] = get(f"/api/v1/vaults/{vault_id}/exposures")["data"]
    _assert_row(exposure, _EXPOSURE_ROW)
    _assert_row(exposure["subject"], _EXPOSURE_SUBJECT)

    [row] = get("/api/v1/vaults")["data"]
    _assert_row(row, _VAULT_ROW)
    [reason] = row["rotation"]["reasons"]
    _assert_row(reason, _ROTATION_REASON)

    roster = get(f"/api/v1/vaults/{vault_id}")["roster"]
    assert len(roster) == 2
    for entry in roster:
        _assert_row(entry, _ROSTER_ROW)
        _assert_row(entry["grant"], _ROSTER_GRANT)
