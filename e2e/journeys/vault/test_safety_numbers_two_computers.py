"""Journey: two people compare safety numbers that cover the published keys.

Real CLI child processes, one home per person, against the hermetic FakeCloud:
what a member reads out is what the owner is shown, a yes approves those keys,
an app without the newer format shows the second number, and keys the service
swaps for others give the owner a number the member never saw.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import pytest

from e2e.harness.fake_cloud.routes_vault_format2 import signed_keys_record
from e2e.harness.processes import released_app_on_purpose, run_cli
from e2e.journeys.vault.test_identity_approval import ADMIN_ID, MEMBER_ID, OWNER_ID, on_terminal, start_team
from servonaut.services.vault.identity_store import IdentityStore
from tests.format2_position import only_on

pytestmark = [pytest.mark.e2e_pr, only_on("the numbers that cover the published keys")]

_GROUPS = r"((?:\d{5} ){11}\d{5})"
_FIRST = re.compile(r"(?<!Your s)Safety number(?: of [^:\n]+)?: " + _GROUPS)
_OWN = re.compile(r"Your safety number: " + _GROUPS)
_OLDER = re.compile(r"Older Servonaut apps show: " + _GROUPS)


def _one(pattern: re.Pattern[str], text: str) -> str:
    found = pattern.findall(text)
    assert len(found) == 1, text
    return found[0]


def _own_numbers(cli: Any, home: Any) -> tuple[str, str]:
    status = cli(home, "vault", "status")
    assert status.returncode == 0, status.describe()
    return _one(_OWN, status.stdout), _one(_OLDER, status.stdout)


def _stored_about(home: Any, user_id: int) -> dict[str, dict[str, Any]]:
    """What the computer keeps as pinned for one person."""
    state = json.loads((Path(home.home) / ".servonaut" / "vault" / "state.json").read_text("utf-8"))
    return {
        name: {key: value for key, value in entries.items() if key.split(":")[0] == str(user_id)}
        for name, entries in state.items() if name.endswith("_pins") and isinstance(entries, dict)
    }


def _wait_for_approval(cloud: Any, vault_id: str, *user_ids: int) -> None:
    """The vault asks for an approval before a member is given its key."""
    vault = cloud._vaults[vault_id]
    vault["grant_policy"] = "approval"
    for user_id in user_ids:
        cloud.add_waiting_member(vault_id, user_id, approved_by=OWNER_ID)
        vault["roster"][-1].update(status="awaiting_approval", grant_status="awaiting_approval")
        vault["approval_records"].pop(user_id)


def _publish_other_keys(cloud: Any, home: Any, user_id: int) -> None:
    """The service lists another keys record, validly signed by the same identity."""
    store = IdentityStore(
        Path(home.home) / ".servonaut" / "vault" / "vault_keys.json",
        environment_key=base64.b64encode(b"\0" * 32).decode("ascii"))
    identity = store.load()
    listed = cloud._identities[user_id]
    cloud._keys_records[listed["identity_id"]] = signed_keys_record(
        listed["identity_id"], user_id, bytes(identity.signing_seed), os.urandom(32),
        bytes.fromhex(listed["fingerprint"]))


@pytest.mark.asyncio
async def test_what_a_member_reads_out_is_what_the_owner_approves(journey, fake_cloud, cli, servonaut_cmd):
    fake_cloud.vault.set_format2(publish_keys=True)
    cast = await start_team(
        journey, fake_cloud, cli, servonaut_cmd,
        invited={MEMBER_ID: ("member@example.com", "member"), ADMIN_ID: ("other@example.com", "member")},
    )
    cloud, vault_id = cast.cloud, cast.vault_id
    member = cast.join("m", MEMBER_ID)
    other = cast.join("n", ADMIN_ID)
    _wait_for_approval(cloud, vault_id, MEMBER_ID, ADMIN_ID)

    number, older = _own_numbers(cli, member)
    other_number, other_older = _own_numbers(cli, other)
    assert number != older

    # An app without the newer format shows one number: the second one of the others.
    with released_app_on_purpose():
        released = run_cli(
            [sys.executable, "-m", "servonaut.main"], "vault", "status", env=journey.child_env(member),
            cwd=member.base, armed_log=journey.armed_log, log=journey.children)
    assert released.returncode == 0, released.describe()
    assert _one(_OWN, released.stdout) == older and "Older Servonaut" not in released.stdout

    # Swapped before the owner's computer ever read it: from then on it is pinned there.
    _publish_other_keys(cloud, other, ADMIN_ID)
    verified = cli(cast.owner, "vault", "verify-member", str(MEMBER_ID))
    assert verified.returncode == 0, verified.describe()
    assert (_one(_FIRST, verified.stdout), _one(_OLDER, verified.stdout)) == (number, older), verified.stdout

    before = _stored_about(cast.owner, ADMIN_ID)
    asked = on_terminal(
        journey, cast.owner, servonaut_cmd, "vault", "grants", "process", "--vault", vault_id,
        answer=lambda block: "y" if number in block else "n")
    assert asked.returncode == 0, asked.text
    shown = {(_one(_FIRST, block), _one(_OLDER, block)): typed for block, typed in asked.prompts}
    assert shown.pop((number, older)) == "y", asked.text
    # For the other person the number is one they never saw; their older one is unchanged.
    [((swapped, swapped_older), typed)] = shown.items()
    assert typed == "n" and swapped != other_number and swapped_older == other_older, asked.text

    approvals = cloud._vaults[vault_id]["approvals"]
    published = cloud._keys_records[cloud._identities[MEMBER_ID]["identity_id"]]["keys_fingerprint"]
    assert (approvals[MEMBER_ID]["format"], approvals[MEMBER_ID]["keys_fingerprint"]) == (2, published)
    assert ADMIN_ID not in approvals
    assert _stored_about(cast.owner, ADMIN_ID) == before  # the no stored nothing about them
    assert str(MEMBER_ID) in cast.pins(cast.owner)
