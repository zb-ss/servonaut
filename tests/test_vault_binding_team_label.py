"""The binding dialog names a shared server's team by its display name."""
from __future__ import annotations

from unittest.mock import MagicMock

from servonaut.screens.server_actions import VaultBindingModal


def _modal(**row: object) -> VaultBindingModal:
    instance = {"id": "i-1", "name": "web-1", "is_shared": True, "team_slug": "example-team", **row}
    return VaultBindingModal(MagicMock(), instance)


def test_scope_text_uses_the_team_display_name() -> None:
    modal = _modal(team_name="Example team")
    assert modal._scope_text() == "Shared server in team Example team: everyone in the team uses this key."
    assert modal._team == "example-team"  # API calls keep using the slug


def test_scope_text_falls_back_to_the_slug_without_a_name() -> None:
    assert "team example-team:" in _modal()._scope_text()
