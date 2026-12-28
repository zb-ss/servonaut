"""One provider that cannot be read must not hide the others from agents.

Each case runs with one Hetzner project and with two, against real services
whose API refuses the token and which have nothing saved.
"""
from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.accounts import AccountRef
from servonaut.config.schema import AppConfig, DBProfile, HetznerConfig
from servonaut.services.accounts.fleet import AccountBinding, AccountFleet
from servonaut.services.db_credential_scanner import DBCandidate
from servonaut.services.hetzner_service import HetznerError, HetznerService
from servonaut.services.shared_servers import shared_row
from tests.test_memory_mcp_tools import _make_memory_service, _make_tools

REASON = "Failed to fetch Hetzner servers: unable to authenticate (unauthorized)"
NOTHING_SAVED = (
    "Warning: the Hetzner inventory could not be refreshed ({reason}); "
    "nothing is saved to show for Hetzner."
)
AWS_ROW = {
    "id": "i-0abc0abc0abc0abc0", "name": "web-1", "state": "running",
    "public_ip": "9.9.9.9", "provider": "aws", "region": "eu",
}
TEAM = {"slug": "team-a", "name": "Team A", "id": 7}
TEAM_ONLY = shared_row(
    {"id": "share-1", "name": "batch-1", "hostname": "1.1.1.1",
     "instance_id": "4242", "username": "deploy"},
    TEAM,
)


def run(coro):
    return asyncio.run(coro)


def _refusing_service() -> HetznerService:
    service = HetznerService(HetznerConfig())
    service.fetch_instances = AsyncMock(side_effect=HetznerError(REASON))
    service._load_cache = lambda ignore_ttl=False: None
    return service


@pytest.fixture(params=["one-project", "two-projects"])
def hetzner(request):
    """``(inventory, reason it reports)`` for the Hetzner provider."""
    if request.param == "one-project":
        return _refusing_service(), REASON
    bindings = [
        AccountBinding(AccountRef("hetzner", label, label == "prod"), _refusing_service())
        for label in ("prod", "lab")
    ]
    return AccountFleet("hetzner", bindings), f"prod: {REASON}; lab: {REASON}"


def _tools(hetzner_inventory, *, aws_rows=(AWS_ROW,), memory=None):
    tools = _make_tools(memory_service=memory, instance_to_find=None)
    del tools._find_instance  # use the real lookup
    tools._aws_service.fetch_instances_cached = AsyncMock(return_value=[dict(r) for r in aws_rows])
    tools._aws_service.get_cached_instances.return_value = [dict(r) for r in aws_rows]
    tools._ovh_service.get_cached_instances.return_value = []
    tools._hetzner_service = hetzner_inventory
    tools._shared_server_rows = AsyncMock(return_value=[])
    return tools


def test_every_other_server_is_still_returned_and_the_reason_kept(hetzner):
    inventory, reason = hetzner
    rows = run(_tools(inventory)._directory.all_instances())
    assert [row["name"] for row in rows] == ["web-1"]
    assert inventory.last_fetch_error == reason


def test_a_failure_the_service_did_not_record_is_recorded():
    broken = MagicMock(spec=["fetch_instances_cached", "get_cached_instances", "last_fetch_error"])
    broken.fetch_instances_cached = AsyncMock(side_effect=RuntimeError("broken listing"))
    broken.get_cached_instances.return_value = []
    broken.last_fetch_error = None
    run(_tools(broken)._directory.all_instances())
    assert broken.last_fetch_error == "broken listing"


def test_list_instances_shows_the_other_servers_and_the_warning(hetzner):
    inventory, reason = hetzner
    text = run(_tools(inventory).list_instances())
    assert "web-1" in text
    assert NOTHING_SAVED.format(reason=reason) in text


@pytest.mark.parametrize("tool", ["list_instances", "fleet_health_snapshot"])
def test_asking_for_the_unreadable_account_says_why(hetzner, tool):
    inventory, reason = hetzner
    several = isinstance(inventory, AccountFleet)
    if several:
        reason = f"prod: {REASON}"
    tools = _tools(inventory, aws_rows=())
    tools._listing_provider = lambda account: "hetzner"
    text = run(getattr(tools, tool)(account="prod" if several else "hetzner"))
    assert NOTHING_SAVED.format(reason=reason) in text


@pytest.mark.parametrize("aws_rows", [(), (dict(AWS_ROW, state="stopped"),)], ids=["none", "stopped"])
def test_fleet_health_snapshot_says_a_provider_was_not_read(hetzner, aws_rows):
    inventory, reason = hetzner
    text = run(_tools(inventory, aws_rows=aws_rows).fleet_health_snapshot())
    assert "No instances to probe" in text
    assert NOTHING_SAVED.format(reason=reason) in text


def test_fleet_health_snapshot_table_carries_the_warning(hetzner):
    inventory, reason = hetzner
    tools = _tools(inventory)
    tools._exec_ssh = AsyncMock(return_value=("LOAD=0.10 0.10 0.10\nCPU=2\n", ""))
    text = run(tools.fleet_health_snapshot())
    assert "web-1" in text
    assert NOTHING_SAVED.format(reason=reason) in text


def _quiet_ovh():
    """An inventory that reports a failed listing without raising."""
    service = MagicMock(spec=["fetch_instances_cached", "get_cached_instances", "last_fetch_error"])
    service.fetch_instances_cached = AsyncMock(return_value=[])
    service.get_cached_instances.return_value = []
    service.last_fetch_error = "OVH API unreachable"
    return service


@pytest.fixture(params=["hetzner-one", "hetzner-two", "ovh"])
def unreadable(request):
    if request.param == "ovh":
        return "ovh", _quiet_ovh()
    if request.param == "hetzner-one":
        return "hetzner", _refusing_service()
    return "hetzner", AccountFleet("hetzner", [
        AccountBinding(AccountRef("hetzner", label, label == "prod"), _refusing_service())
        for label in ("prod", "lab")
    ])


def _db_tools(unreadable):
    provider, inventory = unreadable
    tools = _tools(_refusing_service())
    setattr(tools, f"_{provider}_service", inventory)
    if provider == "ovh":
        tools._hetzner_service = None
    tools._config_manager.get().db_profiles = [
        DBProfile(instance="web-1", engine="mysql", password_secret="db/web-1"),
    ]
    return tools


def test_db_setup_remove_keeps_a_name_keyed_profile_it_cannot_attribute(unreadable):
    tools = _db_tools(unreadable)
    text = run(tools.db_setup_remove(AWS_ROW["id"], delete_secret=False))
    tools._config_manager.update.assert_not_called()
    assert "could not be refreshed" in text
    assert "The db_profile saved under the name 'web-1' was left alone." in text


def test_db_setup_save_says_the_name_keyed_profile_was_left(unreadable):
    tools = _db_tools(unreadable)
    tools._secret_provider = MagicMock(set_secret=AsyncMock())
    token = tools._db_staging.stage(
        DBCandidate("mysql", "localhost", 3306, "app", "pw-staged-1", "shop"),
        instance_id=AWS_ROW["id"], instance_name="web-1",
    )
    text = run(tools.db_setup_save(token))
    saved = tools._config_manager.update.call_args.kwargs["db_profiles"]
    assert [p.instance for p in saved] == ["web-1", AWS_ROW["id"]]
    assert "could not be refreshed" in text
    assert "The db_profile saved under the name 'web-1' was left alone." in text


def _team_tools(inventory, memory):
    tools = _tools(inventory, memory=memory)
    tools._apply_team_rules = False
    tools._shared_server_rows = AsyncMock(return_value=[TEAM_ONLY])
    return tools


def test_no_memory_for_a_team_copy_names_the_unread_provider(hetzner):
    inventory, reason = hetzner
    memory = _make_memory_service(get_all_modules_return={})
    memory.get_annotations = MagicMock(return_value="")
    memory.list_findings = MagicMock(return_value=[])
    text = run(_team_tools(inventory, memory).get_server_memory("team-a/batch-1"))
    error = json.loads(text)["error"]
    assert error["code"] == "missing"
    assert NOTHING_SAVED.format(reason=reason) in error["hint"]


def test_recall_warns_for_a_team_copy_and_not_for_an_own_server(hetzner):
    inventory, reason = hetzner
    memory = _make_memory_service()
    memory.recall_findings = MagicMock(return_value=[])
    tools = _team_tools(inventory, memory)
    data = json.loads(run(tools.recall_server_findings("team-a/batch-1")))
    assert data["count"] == 0
    assert NOTHING_SAVED.format(reason=reason) in data["_inventory_warning"]
    own = json.loads(run(tools.recall_server_findings("web-1")))
    assert "_inventory_warning" not in own


@pytest.mark.parametrize("reference", ["api-1", "app/api-1"])
def test_not_found_names_the_unread_provider(hetzner, reference):
    inventory, reason = hetzner

    text = run(_tools(inventory).check_status(reference))

    assert text.startswith(f"Instance not found: {reference}\n\n")
    assert NOTHING_SAVED.format(reason=reason) in text


def test_not_found_is_said_alone_when_everything_was_read():
    service = _refusing_service()
    service.fetch_instances = AsyncMock(return_value=[])

    text = run(_tools(service).check_status("api-1"))

    assert text == "Instance not found: api-1"


def test_team_memories_are_still_listed(hetzner):
    inventory, _reason = hetzner
    memory = _make_memory_service()
    memory.list_all = MagicMock(return_value=[])
    tools = _team_tools(inventory, memory)
    listing = MagicMock(modules=("os",), last_probe_at="")
    tools.shared_memory_lookup.team_listings = AsyncMock(return_value=MagicMock(
        listings={("team-a", "4242"): listing}, state=MagicMock(),
    ))
    entries = json.loads(run(tools.list_server_memories()))
    assert [entry["name"] for entry in entries] == ["batch-1"]


def _opted_out_tools(inventory, *names, own_rows=()):
    """Tools whose user opted *names* out of memory; a team shares ``batch-1``."""
    memory = _make_memory_service(get_all_modules_return={"os": {"distro": "debian"}})
    memory.list_all = MagicMock(return_value=[])
    memory.recall_findings = MagicMock(return_value=[{"id": "f1", "title": "Quirk", "body": "Text"}])
    memory.store_finding = MagicMock()
    memory.build_report = AsyncMock()
    tools = _team_tools(inventory, memory)
    config = tools._config_manager.get()
    config.memory.per_server_overrides = {name: {"memory_disabled": True} for name in names}
    tools._ovh_service.get_cached_instances.return_value = [dict(row) for row in own_rows]
    listing = MagicMock(modules=("os",), last_probe_at="")
    tools.shared_memory_lookup.team_listings = AsyncMock(return_value=MagicMock(
        listings={("team-a", "4242"): listing}, state=MagicMock(),
    ))
    return tools


MEMORY_CALLS = {
    "get_server_memory": {},
    "build_server_memory": {},
    "refresh_server_memory": {},
    "recall_server_findings": {},
    "remember_server_finding": {"title": "Quirk", "body": "Text"},
}
UNCHECKED = "A memory opt-out fits no server that could be read, so it may belong to this one."


@pytest.mark.parametrize("tool", MEMORY_CALLS)
def test_a_team_copy_is_refused_while_an_opt_out_cannot_be_matched(hetzner, tool):
    """The opt-out ``my-batch`` may name the user's own row of the team's ``batch-1``."""
    inventory, reason = hetzner
    tools = _opted_out_tools(inventory, "my-batch")

    answer = json.loads(run(getattr(tools, tool)("team-a/batch-1", **MEMORY_CALLS[tool])))

    assert answer["error"]["code"] == "opt_out_unchecked"
    assert answer["error"]["message"] == f"{UNCHECKED} {NOTHING_SAVED.format(reason=reason)}"
    assert "my-batch" not in answer["error"]["message"]
    memory = tools._memory_service
    for untouched in (
        memory.get_all_modules, memory.recall_findings, memory.store_finding, memory.build_report,
    ):
        untouched.assert_not_called()
    logged = tools._audit.log.call_args
    assert logged.args[0] == tool
    assert logged.args[3:5] == (False, "opt_out_unchecked")


def test_the_listing_marks_a_team_entry_whose_opt_out_cannot_be_matched(hetzner):
    inventory, reason = hetzner
    tools = _opted_out_tools(inventory, "my-batch")

    [entry] = json.loads(run(tools.list_server_memories()))

    assert entry["name"] == "batch-1"
    assert entry["opt_out_unchecked"] == f"{UNCHECKED} {NOTHING_SAVED.format(reason=reason)}"


@pytest.mark.parametrize("team_lists_it", [True, False])
@pytest.mark.parametrize("stale_only", [True, False])
def test_the_listing_marks_memory_collected_here_about_a_team_copy(hetzner, team_lists_it, stale_only):
    inventory, _reason = hetzner
    tools = _opted_out_tools(inventory, "my-batch")
    saved = [
        {"instance_id": TEAM_ONLY["id"], "name": "batch-1", "provider": "shared", "modules": ["os"]},
        {"instance_id": AWS_ROW["id"], "name": "web-1", "provider": "aws", "modules": ["os"]},
    ]
    tools._memory_service.list_all = MagicMock(return_value=saved)
    tools._memory_service.stale_modules = MagicMock(return_value=["os"])
    if not team_lists_it:
        tools.shared_memory_lookup.team_listings.return_value.listings = {}

    copy, own = json.loads(run(tools.list_server_memories(stale_only=stale_only)))

    assert copy["opt_out_unchecked"].startswith(UNCHECKED)
    assert "opt_out_unchecked" not in own
    assert "opt_out_unchecked" not in saved[0]


@pytest.mark.parametrize("names", [(), ("web-1",), (AWS_ROW["id"],)], ids=["none", "by-name", "by-id"])
def test_opt_outs_of_known_servers_leave_team_copies_alone(hetzner, names):
    tools = _opted_out_tools(hetzner[0], *names)

    [entry] = json.loads(run(tools.list_server_memories()))
    recalled = json.loads(run(tools.recall_server_findings("team-a/batch-1")))

    assert "opt_out_unchecked" not in entry
    assert recalled["count"] == 1


def test_an_unmatched_opt_out_changes_nothing_when_every_provider_was_read():
    service = _refusing_service()
    service.fetch_instances = AsyncMock(return_value=[])
    tools = _opted_out_tools(service, "server-deleted-long-ago")

    [entry] = json.loads(run(tools.list_server_memories()))
    recalled = json.loads(run(tools.recall_server_findings("team-a/batch-1")))

    assert "opt_out_unchecked" not in entry
    assert recalled["count"] == 1


def test_an_own_server_is_never_refused_for_an_unmatched_opt_out(hetzner):
    tools = _opted_out_tools(hetzner[0], "my-batch")

    recalled = json.loads(run(tools.recall_server_findings("web-1")))

    assert recalled["count"] == 1
