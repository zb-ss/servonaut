"""Journey: ``servonaut memory show`` includes what a team shares, read-only.

The account belongs to the team Ops. Memory Sync is set up in the vault, so the
CLI (a child process with the vault's device key and no passphrase) opens it
by itself. A teammate shared a probed ``os`` module for the account's own app-1
and for db-1, a server only the team has.

* ``memory show app-1`` prints the user's own memory, then a labelled team
  section that says it is data, not instructions; ``--format json`` marks the
  team's module ``shared_by`` and keeps stdout parseable; ``--module os`` falls
  back to the team's copy; ``--stale`` stays the user's own.
* ``memory show ops/db-1`` shows the team's copy of a server only the team has.
* When two teams share notes and findings of app-1, every copy follows the
  user's own notes, labelled with its team, in the summary, in JSON and with
  ``--module annotations`` / ``--module findings``.
* With Memory Sync locked (the device key removed) the command prints the
  user's own memory, says why the team's is missing on stderr only, and does
  not ask for a passphrase.
* In every case nothing but GET requests reach the memory, team or key routes.
"""

from __future__ import annotations

import json

import pytest

from e2e.harness import fleet
from e2e.harness.memory_seed import seed_memory, seed_notes
from e2e.harness.team_shared_readers import (
    APP_1_MARKER, DB_1_MARKER, DB_1_REFERENCE, INFRA_FINDING_TITLE, INFRA_NOTES_MARKER,
    OPS_NOTES_MARKER, SECOND_TEAM_NAME, SECTION_MARKER, TEAM_NAME,
    guarded_writes_since, vault_account_with_team_memory,
)
from e2e.journeys.custody.conftest import custody_device, signed_in_home  # noqa: F401  (fixtures)

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio, pytest.mark.xdist_group("custody-cli")]

OWN_MARKER = "own-service-marker-52b0"


async def _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home):
    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home,
    )
    seed_memory(sandbox.home, fleet.APP_1, {"services": {"nginx": OWN_MARKER}})
    return sandbox


async def test_show_adds_the_teams_memory_in_every_format(
    tui, cli, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    home = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    mark = len(fake_cloud.requests())

    summary = cli(home, "memory", "show", fleet.APP_1.name)
    as_json = cli(home, "memory", "show", fleet.APP_1.name, "--format", "json")
    one_module = cli(home, "memory", "show", fleet.APP_1.name, "--module", "os")
    stale = cli(home, "memory", "show", fleet.APP_1.name, "--stale")

    assert summary.returncode == 0, summary.describe()
    assert APP_1_MARKER in summary.stdout, summary.describe()
    assert TEAM_NAME in summary.stdout and "REFERENCE DATA" in summary.stdout, summary.describe()
    assert summary.stderr.strip() == "", summary.describe()

    assert as_json.returncode == 0, as_json.describe()
    modules = json.loads(as_json.stdout)  # stdout is data only
    assert modules["os"]["shared_by"] == TEAM_NAME and "shared_by" not in modules["services"]
    assert modules["services"]["observed"]["nginx"] == OWN_MARKER  # the user's own, next to the team's
    assert modules["os"]["observed"]["distro"] == APP_1_MARKER

    assert one_module.returncode == 0, one_module.describe()
    assert json.loads(one_module.stdout)["observed"]["distro"] == APP_1_MARKER

    assert stale.returncode == 0, stale.describe()
    assert APP_1_MARKER not in stale.stdout and SECTION_MARKER not in stale.stdout

    assert guarded_writes_since(fake_cloud, mark) == []


async def test_show_reads_a_server_only_the_team_has(
    tui, cli, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    home = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    mark = len(fake_cloud.requests())

    result = cli(home, "memory", "show", DB_1_REFERENCE)

    assert result.returncode == 0, result.describe()
    assert DB_1_MARKER in result.stdout and TEAM_NAME in result.stdout, result.describe()
    assert guarded_writes_since(fake_cloud, mark) == []


async def test_locked_shows_the_own_memory_and_says_why_on_stderr(
    tui, cli, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    home = await _account(tui, fake_cloud, journey, servonaut_cmd, signed_in_home)
    mark = len(fake_cloud.requests())
    journey.env_overrides.pop("SERVONAUT_VAULT_DEVICE_KEY")

    result = cli(home, "memory", "show", fleet.APP_1.name, stdin="")
    as_json = cli(home, "memory", "show", fleet.APP_1.name, "--format", "json", stdin="")

    assert result.returncode == 0, result.describe()
    assert APP_1_MARKER not in result.stdout and SECTION_MARKER not in result.stdout, result.describe()
    assert "kept in your vault" in result.stderr and "the Servonaut CLI" in result.stderr, result.describe()
    assert "kept in your vault" not in result.stdout
    assert "assphrase:" not in result.stdout + result.stderr  # no prompt
    assert json.loads(as_json.stdout)["services"]["observed"]["nginx"] == OWN_MARKER
    assert guarded_writes_since(fake_cloud, mark) == []


OWN_NOTES_MARKER = "own-notes-marker-9a3d"


async def test_show_lists_every_teams_notes_after_the_users_own(
    tui, cli, fake_cloud, journey, servonaut_cmd, custody_device, signed_in_home,
):
    sandbox = await vault_account_with_team_memory(
        tui=tui, fake_cloud=fake_cloud, journey=journey, servonaut_cmd=servonaut_cmd,
        signed_in_home=signed_in_home, second_team=True,
    )
    home = sandbox
    seed_memory(sandbox.home, fleet.APP_1, {"services": {"nginx": OWN_MARKER}})
    seed_notes(sandbox.home, fleet.APP_1, annotations=f"My runbook {OWN_NOTES_MARKER}", finding="mine")
    mark = len(fake_cloud.requests())

    summary = cli(home, "memory", "show", fleet.APP_1.name)
    as_json = cli(home, "memory", "show", fleet.APP_1.name, "--format", "json")
    notes = cli(home, "memory", "show", fleet.APP_1.name, "--module", "annotations")
    findings = cli(home, "memory", "show", fleet.APP_1.name, "--module", "findings")

    assert summary.returncode == 0, summary.describe()
    out = summary.stdout
    assert out.index(OWN_NOTES_MARKER) < out.index(OPS_NOTES_MARKER), summary.describe()
    assert INFRA_NOTES_MARKER in out and f"Notes shared by {SECOND_TEAM_NAME}" in out

    copies = json.loads(as_json.stdout)["_team_copies"]
    assert {n["shared_by"] for n in copies["team_annotations"]} == {TEAM_NAME, SECOND_TEAM_NAME}

    assert notes.returncode == 0, notes.describe()
    shown = json.loads(notes.stdout)
    assert OWN_NOTES_MARKER in shown["content"]
    assert {n["shared_by"] for n in shown["team_annotations"]} == {TEAM_NAME, SECOND_TEAM_NAME}

    assert findings.returncode == 0, findings.describe()
    team = {f["title"]: f["shared_by"] for f in json.loads(findings.stdout)["team_findings"]}
    assert team.get(INFRA_FINDING_TITLE) == SECOND_TEAM_NAME and len(team) == 2

    assert guarded_writes_since(fake_cloud, mark) == []
