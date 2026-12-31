"""Before a reset: a team vault that only plain members keep open afterwards is said."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.screens._vault_reset import description_lines
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import reset_impact
from tests.services.vault.test_reset_impact import ME, OTHER, _entry, _vault
from tests.test_vault_reset_and_start_over_messages import _MINE, _THEIRS, _key, _with_identity


def _team(role: str, *, key: bool = False) -> dict[str, Any]:
    held = _vault(escrow=[_key(_MINE)] if key else [])
    held["roster"] = [{**_entry(ME), "role": "owner"}, {**_entry(OTHER), "role": role}]
    held["my_role"] = "owner"
    return held


async def _impact(held: dict[str, Any], *, ready: bool = True) -> reset_impact.ResetImpact:
    service = _with_identity(held)
    service.vaults._switch = Format2Switch(ready, usable=lambda: True)
    # Nothing here is remembered of the vault: it is read as the older one it is.
    service.vaults._state = SimpleNamespace(load=lambda: {})
    return await reset_impact.assess(service, "rotate")


def _said(impact: reset_impact.ResetImpact) -> str:
    return "\n".join(description_lines(impact, None, str, True))


@pytest.mark.asyncio
@pytest.mark.parametrize(("key", "way"), [(False, "make one of them an admin."),
                                          (True, "make one of them an admin, or use its vault recovery key.")])
async def test_a_vault_left_to_plain_members_gets_one_line(key, way) -> None:
    impact = await _impact(_team("member", key=key))

    assert impact.team_vaults == () and [vault.recovery_key for vault in impact.members_only] == [key]
    assert f"after the reset only members can open it. To get back in, {way}" in _said(impact)
    command = "\n".join(cli_vault._reset_warning(impact))
    assert f"only members can open it. To get back in, {way}" in command


@pytest.mark.asyncio
@pytest.mark.parametrize(("role", "ready"), [("admin", True), ("member", False)],
                         ids=["an admin keeps it", "older format"])
async def test_nothing_is_added_otherwise(role, ready) -> None:
    impact = await _impact(_team(role), ready=ready)

    assert impact.members_only == () and "only members" not in _said(impact)


@pytest.mark.asyncio
async def test_a_second_read_that_fails_only_leaves_the_line_out(monkeypatch) -> None:
    async def judged(*args, **kwargs):
        return None  # the vault is judged as fine

    async def unreadable(*args, **kwargs):
        raise ConnectionError()

    monkeypatch.setattr(reset_impact, "_reads_newer", lambda vault, service: True)
    monkeypatch.setattr(reset_impact, "_worked_out_newer", judged)
    monkeypatch.setattr(reset_impact.recovery_setup, "read_case", unreadable)
    monkeypatch.setattr(reset_impact, "_is_unread", lambda vault, service: False)

    impact = await _impact(_team("member"))

    assert impact.unchecked == () and impact.members_only == () and impact.complete
