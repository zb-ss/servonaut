"""People-facing role and member-status wording."""
from __future__ import annotations

import pytest

from servonaut.services.vault.display import member_status_label, role_label


@pytest.mark.parametrize("raw, label", [
    ("owner", "Owner"), ("admin", "Admin"), ("member", "Member"), ("viewer", "Viewer"),
    ("Admin", "Admin"), ("billing_manager", "Billing manager"), ("", ""), (None, ""),
])
def test_role_label(raw: object, label: str) -> None:
    assert role_label(raw) == label


@pytest.mark.parametrize("raw, label", [
    ("awaiting_identity", "Needs Vault setup"),
    ("awaiting_confirmation", "Waiting for e-mail confirmation"),
    ("awaiting_grant", "Waiting for access"),
    ("granted", "Has access"),
    ("not_eligible", "No vault access (viewer)"),
    ("some_new_state", "Some new state"),
    ("odd\x1b[31m_state", "Odd[31m state"),
    (None, ""),
])
def test_member_status_label(raw: object, label: str) -> None:
    assert member_status_label(raw) == label


def test_device_status_label() -> None:
    from servonaut.services.vault.display import device_status_label

    assert [device_status_label(raw) for raw in ("pending", "active", "revoked", "lost_key", None)] == [
        "Waiting for approval", "Active", "Revoked", "Lost key", ""]
