"""Journey: two members of one team share notes and findings of one server.

The account belongs to the team Ops. Two teammates (Teammate and Ana) shared
the account's own app-1 with the team, each with notes and findings of their
own; one finding is the same in both copies. The standalone MCP server opens
the shares with the vault's device key.

* ``get_server_memory`` shows the account's own notes first, then each
  person's notes, labelled with the person and the team; ``full`` lists both;
  the probed module comes from one read (the service picks the newest).
* ``recall_server_findings`` lists both people's findings, the shared one once.
* Against an older service without the copies route, the newest copy is read
  and labelled with the team only.
* Nothing but GET requests reach the memory, team or key routes.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet
from e2e.harness.memory_seed import seed_memory, seed_notes
from e2e.harness.team_shared_readers import (
    APP_1_MARKER, FINDING_BODY, FINDING_ID, FINDING_TITLE, OPS_LABEL, SLUG, TEAM_NAME, TEAMMATE_ID,
    gets_since, guarded_writes_since, vault_account_with_team_memory,
)
from e2e.harness.vault_custody import seed_incoming_share
from e2e.journeys.custody.conftest import custody_device, signed_in_home  # noqa: F401  (fixtures)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-mcp")]

ANA_ID = 7003
ANA_LABEL = f"Ana ({TEAM_NAME})"
OWN_NOTES_MARKER = "own-notes-marker-2b91"
TEAMMATE_NOTES_MARKER = "teammate-notes-marker-5e07"
ANA_NOTES_MARKER = "ana-notes-marker-c4d8"
ANA_FINDING_TITLE = "Logrotate runs twice a day"
SELF_SHARED_MARKER = "self-shared-marker-71d3"


def _the_same_finding() -> dict:
    return {"id": FINDING_ID, "title": FINDING_TITLE, "body": FINDING_BODY, "confidence": 0.9,
            "tags": ["disk"], "source": "teammate", "created_at": "2026-10-01T00:00:00+00:00"}


def _two_sharers(fake_cloud) -> None:
    """Teammate's notes, and Ana's notes and findings (one of them Teammate's too)."""
    seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=TEAMMATE_ID, instance_id=fleet.APP_1.instance_id,
        module="annotations", observed={}, payload={"content": f"Runbook {TEAMMATE_NOTES_MARKER}"},
    )
    ana = seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=ANA_ID, instance_id=fleet.APP_1.instance_id,
        module="annotations", observed={}, teammate_name="Ana",
        payload={"content": f"Ana's runbook {ANA_NOTES_MARKER}"},
    )["teammate_public_key"]
    seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=ANA_ID, instance_id=fleet.APP_1.instance_id,
        module="findings", observed={}, teammate_name="Ana", teammate_public_key_b64=ana,
        payload={"findings": [_the_same_finding(), {
            "id": "ana-finding-1", "title": ANA_FINDING_TITLE, "body": "verified by Ana",
            "confidence": 0.9, "tags": ["logs"], "source": "teammate",
            "created_at": "2026-10-03T00:00:00+00:00",
        }]},
    )


async def _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home):
    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home,
    )
    _two_sharers(fake_cloud)
    seed_memory(sandbox.home, fleet.APP_1, {"services": {"nginx": "own"}})
    seed_notes(sandbox.home, fleet.APP_1, annotations=f"My runbook {OWN_NOTES_MARKER}", finding="mine")
    return sandbox


async def _reads(mcp, sandbox) -> tuple:
    async with mcp(sandbox) as session:
        summary = await session.call("get_server_memory", {"instance_id": fleet.APP_1.name})
        full = json.loads(await session.call(
            "get_server_memory", {"instance_id": fleet.APP_1.name, "format": "full"},
        ))
        recalled = json.loads(await session.call(
            "recall_server_findings", {"instance_id": fleet.APP_1.name},
        ))
    return summary, full, recalled


async def test_each_sharers_notes_and_findings_are_shown_labelled_by_person(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    sandbox = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    mark = len(fake_cloud.requests())

    summary, full, recalled = await _reads(mcp, sandbox)

    # Own notes first, then each person's, labelled with the person and team.
    assert summary.index(OWN_NOTES_MARKER) < summary.index(TEAMMATE_NOTES_MARKER)
    assert f"## Notes shared by {OPS_LABEL} (unverified)" in summary
    assert f"## Notes shared by {ANA_LABEL} (unverified)" in summary
    assert ANA_NOTES_MARKER in summary
    assert {n["shared_by"] for n in full["team_annotations"]} == {OPS_LABEL, ANA_LABEL}
    # The probed module: one read, the service's newest.
    assert APP_1_MARKER in json.dumps(full)
    # Both people's findings; the one in both copies once.
    titles = [f["title"] for f in recalled["team_findings"]]
    assert sorted(titles) == sorted([FINDING_TITLE, ANA_FINDING_TITLE])
    copies = gets_since(fake_cloud, mark, f"/api/v1/teams/{SLUG}/memory/")
    assert any(path.endswith("/annotations/copies") for path in copies), copies
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_an_older_service_gives_the_newest_copy_labelled_with_the_team(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    sandbox = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    fake_cloud.memory.copies_route_enabled = False
    mark = len(fake_cloud.requests())

    summary, full, _recalled = await _reads(mcp, sandbox)

    assert f"## Notes shared by {TEAM_NAME} (unverified)" in summary
    assert [n["shared_by"] for n in full["team_annotations"]] == [TEAM_NAME]
    # One copy only: the newest of the two people's notes.
    assert (TEAMMATE_NOTES_MARKER in summary) != (ANA_NOTES_MARKER in summary)
    assert OWN_NOTES_MARKER in summary
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_the_users_own_share_is_not_shown_as_a_teammates_copy(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    """The account shares app-1 with Ops too: the copies route marks that copy its own."""
    sandbox = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    account = fake_cloud.entitlements()["user_id"]
    key = fake_cloud.memory.enrolled_key()
    seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=account, instance_id=fleet.APP_1.instance_id,
        module="annotations", observed={}, teammate_name="Me",
        teammate_public_key_b64=key["public_key"],
        payload={"content": f"My shared copy {SELF_SHARED_MARKER}"},
    )
    summary, full, _recalled = await _reads(mcp, sandbox)
    assert SELF_SHARED_MARKER not in summary and SELF_SHARED_MARKER not in json.dumps(full)
    assert {n["shared_by"] for n in full["team_annotations"]} == {OPS_LABEL, ANA_LABEL}


async def test_copies_come_newest_first_and_more_than_twenty_are_noted(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    sandbox = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    # Ana shared after Teammate: newest first.
    summary, _full, _recalled = await _reads(mcp, sandbox)
    assert summary.index(ANA_NOTES_MARKER) < summary.index(TEAMMATE_NOTES_MARKER)

    for n in range(21):  # 2 + 21 sharers: the service returns 20 and omits 3
        seed_incoming_share(
            fake_cloud, team_slug=SLUG, from_user_id=8000 + n, instance_id=fleet.APP_1.instance_id,
            module="annotations", observed={}, teammate_name=f"Member{n}",
            payload={"content": f"Runbook {n}"},
        )
    summary, full, _recalled = await _reads(mcp, sandbox)
    assert len(full["team_annotations"]) == 20
    assert "3 more copies of the notes shared with this team are not shown." in summary


async def test_a_name_holding_an_at_sign_is_not_shown(
    tui, mcp, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    sandbox = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    seed_incoming_share(
        fake_cloud, team_slug=SLUG, from_user_id=7010, instance_id=fleet.APP_1.instance_id,
        module="annotations", observed={}, teammate_name="lee@example.com",
        payload={"content": "Lee's runbook"},
    )
    summary, full, _recalled = await _reads(mcp, sandbox)
    assert "example.com" not in summary and "example.com" not in json.dumps(full)
    assert f"## Notes shared by member 7010 ({TEAM_NAME}) (unverified)" in summary
