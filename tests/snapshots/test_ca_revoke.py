"""Screenshot tests: picking the SSH certificate to revoke.

The dialog is drawn over the real app with the seeded screenshot state and a
fixed certificate list, at both terminal sizes (see ``test_screens.py``).
"""

from __future__ import annotations

from typing import Any

import pytest
from textual.widgets import OptionList

from servonaut.screens.ca import CaRevokeModal

from . import _harness


def _entry(serial: int, member: str | None, *logins: str) -> dict:
    return {
        "serial": serial, "cert_type": "user", "user_id": 7, "key_id": "u:7",
        "member": member, "logins": list(logins), "principals": list(logins),
        "valid_before": "2026-03-02T17:30:00Z", "state": "active",
    }


_ENTRIES = [
    _entry(57, "alice@example.com", "deploy on web-1", "deploy on app-1"),
    _entry(56, "bob@example.com", "root on db-1"),
    _entry(52, "carol.longer-name@example.com", "deploy on web-1", "deploy on app-1", "root on bastion-1",
           "backup on db-1"),
    _entry(41, None, "deploy on web-1"),
]


async def _listing() -> dict:
    return {"team": "ops-team", "include_all": False, "certificates": _ENTRIES}


@pytest.mark.parametrize("size", list(_harness.SIZES))
def test_pick_a_certificate_to_revoke(screen_snapshot: Any, size: str) -> None:
    """Every column of the list, the first row picked and named on the button."""

    async def scenario(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        pilot.app.push_screen(CaRevokeModal(_listing))
        screen = await _harness.wait_for_screen(pilot, "CaRevokeModal")
        certificates = screen.query_one("#ca_revoke_list", OptionList)
        await _harness.wait_until(
            pilot, lambda: certificates.region.height == len(_ENTRIES), "the certificate list",
        )
        await pilot.pause()
        _harness.freeze_cursors(pilot.app)

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], scenario)
