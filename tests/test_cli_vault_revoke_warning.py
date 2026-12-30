"""`servonaut vault devices revoke` says what a report does before it asks."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import vault
from tests.test_cli_vault import _parser

_DEVICE = "4f1d2c3b-5a6e-4f70-8b9c-0d1e2f3a4b5c"  # leak-guard:allow, an invented id
_FACTS = ("reports your vault identity", "needs a reset", "can't change a vault key", "count as exposed")


def _listed(status: str) -> AsyncMock:
    return AsyncMock(return_value=[{"device_id": _DEVICE, "name": "old laptop", "status": status}])


@pytest.mark.parametrize(("reason", "listed", "warns"), [
    ("lost", _listed("active"), True),
    ("compromised", _listed("active"), True),
    ("retired", _listed("active"), False),
    ("lost", _listed("pending"), False),
    ("lost", _listed("awaiting_reset"), False),
    ("lost", AsyncMock(side_effect=RuntimeError("unreadable")), True),
    ("lost", AsyncMock(return_value=[]), True),
], ids=["lost", "compromised", "retired", "pending", "of a reset", "unreadable", "not listed"])
def test_the_facts_come_before_the_question(reason, listed, warns, monkeypatch, capsys) -> None:
    asked: list[tuple[str, str]] = []

    def read_line(prompt: str) -> str:
        asked.append((prompt, capsys.readouterr().err))
        return "n"

    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(vault, "read_line", read_line)
    service = SimpleNamespace(list_devices=listed, revoke_device=AsyncMock())
    vault.set_vault_service_factory(lambda: service)
    try:
        vault.handle_vault_command(_parser().parse_args(["vault", "devices", "revoke", _DEVICE, "--reason", reason]))
    finally:
        vault.set_vault_service_factory(None)

    prompt, before = asked[0]
    named = listed.side_effect is None and listed.return_value
    shown = '"old laptop" (4f1d2c3b)' if named else _DEVICE
    assert f"Revoke device {shown} as {reason}" in prompt
    for fact in _FACTS:
        assert (fact in before) is warns
    service.revoke_device.assert_not_awaited()
