"""Real Robot Basic-auth HTTP and fleet integration against the loopback fake."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from threading import Event

import pytest

from e2e.harness.fake_providers.hetzner_robot import Login, SeedRobotServer
from e2e.harness.hetzner_robot import (
    BAD_LOGIN,
    EMPTY,
    HARDWARE_ONLY,
    PRIMARY,
    SHARED_NUMBER,
    STAGED_NUMBER,
    STAGING,
    UNSUPPORTED,
    seed_robot_projects,
)
from servonaut.config.accounts import HETZNER, HETZNER_ROBOT, account_cache_path
from servonaut.config.manager import ConfigManager
from servonaut.services.accounts.headless import CachedFleet
from servonaut.services.accounts.registry import AccountRegistry, row_provider
from servonaut.services.cache_service import CacheService
from servonaut.services.hetzner_robot_api import (
    RobotAuthenticationError, RobotError, RobotRateLimited, RobotReviewChanged, RobotUnsupportedReset, encode,
)
from servonaut.services.hetzner_robot_service import HetznerRobotService
from servonaut.services.memory.provider import instance_provider
from servonaut.services.memory.store import MemoryStore
from servonaut.services.ssh_host_keys import host_key_alias
from servonaut.services.ssh_service import SSHService
from servonaut.utils.instance_resolver import AmbiguousInstanceError, resolve_unique


pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_robot_lists_separate_logins_and_never_infers_power_from_provisioning(seed, providers):
    config = seed_robot_projects(seed, providers)
    registry = AccountRegistry(config)
    primary = registry.service(HETZNER_ROBOT, PRIMARY)
    staging = registry.service(HETZNER_ROBOT, STAGING)
    assert registry.has_multiple_accounts()
    assert registry.find_account(STAGING).provider == HETZNER_ROBOT
    assert await primary.test_connection() == {"connected": True, "server_count": 3}
    assert await registry.service(HETZNER_ROBOT, EMPTY).test_connection() == {"connected": True, "server_count": 0}
    with pytest.raises(RobotAuthenticationError, match="refused"):
        await registry.service(HETZNER_ROBOT, BAD_LOGIN).test_connection()
    assert (await primary.get_server(SHARED_NUMBER))["provisioning_status"] == "ready"
    assert (await primary.get_server(SHARED_NUMBER))["runtime_state"] == "unknown"
    assert (await primary.get_reset_capabilities(SHARED_NUMBER))["runtime_state"] == "stopped"
    assert (await staging.get_server(STAGED_NUMBER))["primary_ipv4"] == "192.0.2.154"
    assert await primary.get_reset_capabilities(UNSUPPORTED) == {
        "server_number": UNSUPPORTED, "methods": [], "runtime_state": "unknown",
    }
    invalid = [row for row in providers.requests(HETZNER_ROBOT) if row["status"] == 401]
    assert len(invalid) == 1
    assert invalid[0]["authorization"] == "<redacted>"
    assert providers.requests(HETZNER_ROBOT, path=f"/server/{STAGED_NUMBER}", account=STAGING)
    assert providers.requests(HETZNER, method="GET") == []


async def test_same_cloud_and_robot_number_gets_distinct_fleet_memory_and_ssh_keys(seed, providers):
    config = seed_robot_projects(
        seed, providers, primary_settings={"default_username": "robot-operator"},
        staging_settings={"default_username": "staged-operator"},
    )
    registry = AccountRegistry(config)
    cloud = registry.fleet(HETZNER)
    robot = registry.fleet(HETZNER_ROBOT)
    assert cloud is not None and robot is not None
    cloud_rows, robot_rows = await asyncio.gather(
        cloud.fetch_instances_cached(force_refresh=True), robot.fetch_instances_cached(force_refresh=True),
    )
    rows = [*cloud_rows, *robot_rows]
    cloud_row = resolve_unique(str(SHARED_NUMBER), rows)
    robot_row = resolve_unique(f"{PRIMARY}/{SHARED_NUMBER}", rows)
    stage = resolve_unique(f"{STAGING}/{STAGED_NUMBER}", rows)
    assert all(row is not None for row in (cloud_row, robot_row, stage))
    assert row_provider(cloud_row) == HETZNER
    assert row_provider(robot_row) == instance_provider(robot_row) == HETZNER_ROBOT
    assert robot_row["id"] != cloud_row["id"]
    assert host_key_alias(robot_row) != host_key_alias(cloud_row)
    assert robot_row["robot_server_number"] == SHARED_NUMBER
    assert (robot_row["username"], stage["username"]) == ("robot-operator", "staged-operator")
    with pytest.raises(AmbiguousInstanceError):
        resolve_unique("web-1", rows)
    empty_custom = type("EmptyCustom", (), {"list_as_instances": lambda self: []})()
    cached = CachedFleet.from_registry(registry, empty_custom).instances()
    assert resolve_unique(f"{STAGING}/{STAGED_NUMBER}", cached)["id"] == stage["id"]
    assert resolve_unique(f"{PRIMARY}/{SHARED_NUMBER}", cached)["id"] == robot_row["id"]
    staged_settings = registry.settings(HETZNER_ROBOT, STAGING)
    replacement = HetznerRobotService(replace(
        config.hetzner_robot, username=staged_settings.username, password=staged_settings.password,
    ))
    assert replacement.get_cached_instances() == []
    after_rotation = await replacement.fetch_instances_cached(force_refresh=True)
    assert [row["robot_server_number"] for row in after_rotation] == [STAGED_NUMBER]


async def test_rebinding_robot_label_cannot_inherit_inventory_ssh_or_memory(seed, providers, journey, monkeypatch):
    config = seed_robot_projects(seed, providers).hetzner_robot
    config = replace(config, cache_path=str(journey.staging / "robot-cache.json"))
    original = HetznerRobotService(config)
    primary = providers.robot_accounts.get(PRIMARY)
    staging = providers.robot_accounts.get(STAGING)
    staging.seed_servers([SeedRobotServer(SHARED_NUMBER, "web-1", "192.0.2.151")])

    connection = original._connection()
    legacy_scope = connection.sign(original._journal().key(), "servonaut-robot-credential-v1", None)
    legacy_cache = CacheService(config.cache_ttl_seconds, cache_path=account_cache_path(config.cache_path, legacy_scope))
    legacy_id = f"hetzner-robot-0123456789abcdef0123-{SHARED_NUMBER}"
    legacy_cache.save([{"id": legacy_id, "robot_server_number": SHARED_NUMBER, "is_hetzner_robot": True}])
    assert not original.has_cached_instances()
    assert not original.get_cached_instances()

    old_view = next(row for row in await original.list_servers_for_fleet() if row["server_number"] == SHARED_NUMBER)
    old_row = original.fleet_row(old_view)
    await original.fetch_instances_cached()
    old_id = old_row["id"]
    assert resolve_unique(f"{PRIMARY}/{SHARED_NUMBER}", original.get_cached_instances())["id"] == old_id

    ssh = SSHService(ConfigManager(config_path=journey.staging / "operator-config.json"))
    ssh.set_key_path(legacy_id, str(journey.staging / "legacy-key"))
    ssh.set_key_path(old_id, str(journey.staging / "original-key"))
    memory = MemoryStore(root=journey.staging / "memory")
    memory.save_module(legacy_id, "os", {"annotation": "Historical label"}, HETZNER_ROBOT)
    memory.save_module(old_id, "os", {"annotation": "Original login"}, HETZNER_ROBOT)

    stage = config.accounts[0]
    rebound = HetznerRobotService(replace(config, username=stage.username, password=stage.password))
    assert rebound.get_cached_instances() == []
    with pytest.raises(RobotReviewChanged, match="identity changed"):
        rebound.fleet_row(old_view)
    with pytest.raises(RobotReviewChanged, match="identity changed"):
        rebound.fleet_row(await rebound.get_server(SHARED_NUMBER))
    rows = await rebound.fetch_instances_cached()
    replacement = resolve_unique(f"{PRIMARY}/{SHARED_NUMBER}", rows)
    assert replacement["public_ip"] == old_row["public_ip"]
    new_id = replacement["id"]
    assert new_id not in {old_id, legacy_id}
    assert host_key_alias(replacement) != host_key_alias(old_row)
    assert ssh.get_key_path(new_id) is None
    assert memory.get_module(new_id, "os", instance_provider(replacement)) is None
    assert resolve_unique(old_id, rebound.get_cached_instances()) is None

    primary.login = Login(primary.login.username, "fixture-rotated-password")
    monkeypatch.setenv("ROBOT_ROTATED_PASSWORD", "fixture-rotated-password")
    rotated = HetznerRobotService(replace(config, password="$ROBOT_ROTATED_PASSWORD"))
    assert rotated.get_cached_instances() == []
    rotated_rows = await rotated.fetch_instances_cached()
    after_rotation = resolve_unique(f"{PRIMARY}/{SHARED_NUMBER}", rotated_rows)
    assert after_rotation["id"] == rotated.fleet_row(old_view)["id"] == old_id
    assert host_key_alias(after_rotation) == host_key_alias(old_row)
    assert ssh.get_key_path(old_id) == str(journey.staging / "original-key")
    assert memory.get_module(old_id, "os", instance_provider(after_rotation)) == {"annotation": "Original login"}
    assert memory.get_module(legacy_id, "os", HETZNER_ROBOT) == {"annotation": "Historical label"}


async def test_reset_requires_current_distinct_review_and_never_submits_unsupported_method(seed, providers):
    config = seed_robot_projects(seed, providers)
    primary = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    with pytest.raises(RobotUnsupportedReset):
        await primary.prepare_reset(HARDWARE_ONLY, "software")
    assert providers.mutations(HETZNER_ROBOT) == []
    software = await primary.prepare_reset(SHARED_NUMBER, "software")
    staged_hardware = await primary.prepare_reset(SHARED_NUMBER, "hardware")
    with pytest.raises(RobotReviewChanged):
        await primary.apply_reset(SHARED_NUMBER, "hardware", expected=software)
    accepted = await primary.apply_reset(SHARED_NUMBER, "software", expected=software)
    assert accepted["status"] == "accepted"
    assert await primary.apply_reset(SHARED_NUMBER, "software", expected=software) == accepted
    with pytest.raises(RobotError, match="after this review"):
        await primary.apply_reset(SHARED_NUMBER, "hardware", expected=staged_hardware)
    hardware = await primary.prepare_reset(SHARED_NUMBER, "hardware")
    assert (await primary.apply_reset(SHARED_NUMBER, "hardware", expected=hardware))["status"] == "accepted"
    assert [(row["account"], row["api_path"], row["body"]) for row in providers.mutations(HETZNER_ROBOT)] == [
        (PRIMARY, f"/reset/{SHARED_NUMBER}", {"type": "sw"}),
        (PRIMARY, f"/reset/{SHARED_NUMBER}", {"type": "hw"}),
    ]


async def test_timeout_keeps_one_durable_claim_across_renamed_rotated_login(seed, providers):
    config = seed_robot_projects(seed, providers)
    root_account = providers.robot_accounts.get(PRIMARY)
    alternative_account = providers.robot_accounts.get(STAGING)
    alternative_account.seed_servers([SeedRobotServer(SHARED_NUMBER, "web-1", "192.0.2.151")])
    registry = AccountRegistry(config)
    primary = registry.service(HETZNER_ROBOT, PRIMARY)
    extra = registry.settings(HETZNER_ROBOT, STAGING)
    alternate = HetznerRobotService(replace(extra, label="robot-replaced"))
    existing = await alternate.prepare_reset(SHARED_NUMBER, "hardware")
    original = await primary.prepare_reset(SHARED_NUMBER, "software")
    root_account.script_reset("timeout")
    submitted = await primary.apply_reset(SHARED_NUMBER, "software", expected=original)
    assert submitted["status"] == "unknown"
    reopened = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    assert await reopened.get_reset_status(SHARED_NUMBER, marker=submitted["marker"]) == submitted
    assert await reopened.list_pending_resets() == [submitted]
    with pytest.raises(RobotError, match="unresolved"):
        await alternate.apply_reset(SHARED_NUMBER, "hardware", expected=existing)
    with pytest.raises(RobotError, match="unresolved"):
        await alternate.prepare_reset(SHARED_NUMBER, "software")
    with pytest.raises(RobotError, match="No reset receipt"):
        await alternate.get_reset_status(SHARED_NUMBER, marker=submitted["marker"])
    assert await alternate.list_pending_resets() == []
    assert root_account.resets == [(SHARED_NUMBER, "sw")] and alternative_account.resets == []
    (request,) = providers.mutations(HETZNER_ROBOT)
    assert request["account"] == PRIMARY


@pytest.mark.parametrize("scope_format", ["stable", "label_bound"])
async def test_rotated_robot_acknowledgement_proves_target_and_preserves_original_receipt(
    seed, providers, monkeypatch, journey, scope_format,
):
    config = seed_robot_projects(seed, providers).hetzner_robot
    audit_path = journey.directory / "robot.audit.jsonl"
    config = replace(config, audit_path=str(audit_path))
    state = providers.robot_accounts.get(PRIMARY)
    original = HetznerRobotService(config)
    prepared = await original.prepare_reset(SHARED_NUMBER, "hardware")
    state.script_reset("timeout")
    receipt = await original.apply_reset(SHARED_NUMBER, "hardware", expected=prepared)
    marker = receipt["marker"]
    assert receipt["status"] == "unknown"
    journal = original._journal()
    connection = original._connection()
    stable, legacy = original._receipt_scopes(connection, journal)
    assert stable != legacy
    assert journal.status((stable, legacy), SHARED_NUMBER, marker).scope == stable
    if scope_format == "label_bound":
        older_scope = original._label_bound_scope(connection, journal.key(), PRIMARY)
        with journal._open() as database:
            database.execute("UPDATE resets SET scope=? WHERE marker=?", (older_scope, marker))

    rotated_password = "fixture-rotated-robot-password"
    state.login = replace(state.login, password=rotated_password)
    monkeypatch.setenv("ROBOT_ROTATED_PASSWORD", "fixture-invalid-robot-password")
    rotated = HetznerRobotService(replace(config, password="$ROBOT_ROTATED_PASSWORD"))

    def require_current():
        pass

    with pytest.raises(RobotError, match="No reset receipt"):
        await rotated.get_reset_status(SHARED_NUMBER, marker=marker)
    with pytest.raises(RobotError, match="No reset receipt"):
        await rotated.prepare_reset_acknowledgement(SHARED_NUMBER, marker, require_current=require_current)

    monkeypatch.setenv("ROBOT_ROTATED_PASSWORD", rotated_password)
    alias = HetznerRobotService(replace(config, password="$ROBOT_ROTATED_PASSWORD", label="robot-alias"))
    assert await alias.get_reset_status(SHARED_NUMBER, marker=marker) == receipt
    assert await alias.list_pending_resets() == [receipt]
    alias_review = await alias.prepare_reset_acknowledgement(SHARED_NUMBER, marker, require_current=require_current)
    assert alias_review["confirmation_target"].startswith("robot-alias/")
    assert await rotated.get_reset_status(SHARED_NUMBER, marker=marker) == receipt
    assert await rotated.list_pending_resets() == [receipt]
    with pytest.raises(RobotError, match="unresolved"):
        await rotated.prepare_reset(SHARED_NUMBER, "software")
    review = await rotated.prepare_reset_acknowledgement(SHARED_NUMBER, marker, require_current=require_current)

    async def acknowledge(confirmation):
        return await rotated.acknowledge_reset(
            SHARED_NUMBER, marker, expected=review, confirmation=confirmation,
            surface="cli", require_current=require_current,
        )

    with pytest.raises(RobotError, match="did not match"):
        await acknowledge(review["confirmation_target"].replace(PRIMARY, STAGING, 1))
    original_server = state.servers[SHARED_NUMBER]
    state.seed_servers([replace(original_server, name="fixture-server-changed")])
    with pytest.raises(RobotError, match="did not match"):
        await acknowledge(review["confirmation_target"])
    state.seed_servers([original_server])
    next_password = "fixture-next-robot-password"
    state.login = replace(state.login, password=next_password)
    monkeypatch.setenv("ROBOT_ROTATED_PASSWORD", next_password)
    with pytest.raises(RobotError, match="did not match"):
        await acknowledge(review["confirmation_target"])
    state.login = replace(state.login, password=rotated_password)
    monkeypatch.setenv("ROBOT_ROTATED_PASSWORD", rotated_password)
    with rotated._journal().submission_lock(marker) as held:
        assert held
        with pytest.raises(RobotError, match="No reset receipt"):
            await acknowledge(review["confirmation_target"])
    assert await rotated.list_pending_resets() == [receipt]

    rotated._config.audit_path = str(journey.directory)
    with pytest.raises(RobotError, match="durably audit"):
        await acknowledge(review["confirmation_target"])
    assert await rotated.list_pending_resets() == [receipt]
    rotated._config.audit_path = config.audit_path
    result = await acknowledge(review["confirmation_target"])
    assert {key: value for key, value in result.items() if key != "disposition"} == receipt
    disposition = result["disposition"]
    assert disposition["provider_status"] == "unknown"
    assert disposition["provider_accepted"] is None
    assert disposition["fence_active"] is False
    assert disposition["surface"] == "cli"
    assert disposition["provider_ids"] == [SHARED_NUMBER]
    assert await rotated.get_reset_status(SHARED_NUMBER, marker=marker) == result
    assert await rotated.list_pending_resets() == []
    assert (await alias.prepare_reset(SHARED_NUMBER, "software"))["prior_reset_may_have_happened"] is True
    with pytest.raises(RobotError, match="no longer eligible"):
        await acknowledge(review["confirmation_target"])
    assert state.resets == [(SHARED_NUMBER, "hw")]
    rows = [json.loads(line) for line in audit_path.read_text().splitlines()]
    (event,) = [row for row in rows if row.get("action") == "hetzner_acknowledgement_requested"]
    refusals = [row for row in rows if row.get("action") == "hetzner_acknowledgement_refused"]
    assert refusals
    for refusal in refusals:
        assert set(refusal) == {"action", "timestamp", "family", "operation", "surface", "success"}
        assert refusal["family"] == "robot" and refusal["operation"] == "hardware-reset"
        assert refusal["surface"] == "cli" and refusal["success"] is False
    assert event["marker"] == marker and event["disposition"] == "operator_acknowledged_unknown"
    assert event["proof_mode"] == "exact_robot_server" and event["provider_status"] == "unknown"
    assert rotated_password not in json.dumps(event)
    assert review["confirmation_target"] not in json.dumps(event)

    fresh = await rotated.prepare_reset(SHARED_NUMBER, "software")
    assert fresh["prior_reset_may_have_happened"] is True
    assert fresh["marker"] != marker
    assert (await rotated.apply_reset(SHARED_NUMBER, "software", expected=fresh))["status"] == "accepted"
    assert state.resets == [(SHARED_NUMBER, "hw"), (SHARED_NUMBER, "sw")]


async def test_slow_robot_acknowledgement_read_does_not_lock_other_reset_writes(seed, providers, monkeypatch):
    config = seed_robot_projects(seed, providers)
    service = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    robot = providers.robot_accounts.get(PRIMARY)
    require_current = lambda: None
    previous_review = await service.prepare_reset(SHARED_NUMBER, "software")
    robot.script_reset("timeout")
    receipt = await service.apply_reset(SHARED_NUMBER, "software", expected=previous_review)
    marker = receipt["marker"]
    acknowledgement = await service.prepare_reset_acknowledgement(SHARED_NUMBER, marker, require_current=require_current)
    next_review = await service.prepare_reset(HARDWARE_ONLY, "hardware")

    verifying, release = Event(), Event()
    verify_target = service._verify_receipt_target

    def slow_read(connection, record, number):
        verifying.set()
        assert release.wait(15)
        return verify_target(connection, record, number)

    monkeypatch.setattr(service, "_verify_receipt_target", slow_read)
    ack_task = asyncio.create_task(service.acknowledge_reset(
        SHARED_NUMBER, marker, expected=acknowledgement, confirmation=acknowledgement["confirmation_target"],
        surface="cli", require_current=require_current,
    ))
    tasks = [ack_task]
    try:
        assert await asyncio.to_thread(verifying.wait, 5)
        reset_task = asyncio.create_task(service.apply_reset(HARDWARE_ONLY, "hardware", expected=next_review))
        tasks.append(reset_task)
        completed, _ = await asyncio.wait({reset_task}, timeout=3)
        assert reset_task in completed, "Robot provider verification held the journal write lock"
        assert reset_task.result()["status"] == "accepted"
    finally:
        release.set()
        await asyncio.gather(*tasks, return_exceptions=True)
    assert ack_task.result()["disposition"]["fence_active"] is False


async def test_legacy_unknown_robot_receipt_stays_fenced_after_password_rotation(seed, providers, monkeypatch):
    config = seed_robot_projects(seed, providers).hetzner_robot
    service = HetznerRobotService(config)
    state = providers.robot_accounts.get(PRIMARY)
    stale_reset = await service.prepare_reset(SHARED_NUMBER, "hardware")
    old_login = state.login
    marker = "7" * 32
    receipt = {
        "provider": HETZNER_ROBOT, "account": PRIMARY, "server_number": SHARED_NUMBER,
        "method": "software", "marker": marker, "status": "unknown",
        "detail": "Unknown legacy result.", "submitted_at": 1,
    }
    journal = service._journal()
    legacy = service._receipt_scopes(service._connection(), journal)[1]
    with journal._open() as database:
        database.execute(
            "INSERT INTO resets(marker, server_number, scope, status, receipt) VALUES (?, ?, ?, ?, ?)",
            (marker, SHARED_NUMBER, legacy, "unknown", encode(receipt)),
        )

    state.login = replace(old_login, password="fixture-rotated-robot-password")
    monkeypatch.setenv("ROBOT_ROTATED_PASSWORD", state.login.password)
    rotated = HetznerRobotService(replace(config, password="$ROBOT_ROTATED_PASSWORD"))
    assert await rotated.list_pending_resets() == []
    with pytest.raises(RobotError, match="No reset receipt"):
        await rotated.prepare_reset_acknowledgement(SHARED_NUMBER, marker, require_current=lambda: None)
    with pytest.raises(RobotError, match="unresolved"):
        await rotated.prepare_reset(SHARED_NUMBER, "software")

    state.login = old_login
    assert await service.get_reset_status(SHARED_NUMBER, marker=marker) == receipt
    review = await service.prepare_reset_acknowledgement(SHARED_NUMBER, marker, require_current=lambda: None)
    result = await service.acknowledge_reset(
        SHARED_NUMBER, marker, expected=review, confirmation=review["confirmation_target"],
        surface="cli", require_current=lambda: None,
    )
    assert result["status"] == "unknown"
    assert result["disposition"]["proof_mode"] == "original_robot_login"
    with pytest.raises(RobotError, match="acknowledged after this review"):
        await service.apply_reset(SHARED_NUMBER, "hardware", expected=stale_reset)
    assert providers.mutations(HETZNER_ROBOT) == []


async def test_robot_rate_limit_is_distinct_and_the_sdk_does_not_retry(seed, providers):
    config = seed_robot_projects(seed, providers)
    service = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    state = providers.robot_accounts.get(PRIMARY)
    reviewed = await service.prepare_reset(SHARED_NUMBER, "software")
    state.script_reset("rate_limited", retry_after=12)
    limited = await service.apply_reset(SHARED_NUMBER, "software", expected=reviewed)
    assert (limited["status"], limited["reason"], limited["retry_after_seconds"]) == ("failed", "rate_limited", 12)
    assert limited["limit_window_seconds"] == 3600 and limited["limit_requests"] == 50
    assert len(providers.mutations(HETZNER_ROBOT)) == 1 and state.resets == []
    state.list_status = (403, "RATE_LIMIT_EXCEEDED")
    with pytest.raises(RobotRateLimited):
        await service.list_servers()


async def test_concurrent_replay_and_wrong_ack_still_submit_one_request(seed, providers):
    config = seed_robot_projects(seed, providers)
    primary = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    state = providers.robot_accounts.get(PRIMARY)
    reviewed = await primary.prepare_reset(SHARED_NUMBER, "hardware")
    state.script_reset("wrong_ack")
    receipts = await asyncio.gather(
        primary.apply_reset(SHARED_NUMBER, "hardware", expected=reviewed),
        primary.apply_reset(SHARED_NUMBER, "hardware", expected=reviewed),
    )
    assert all(receipt["status"] == "unknown" and receipt["marker"] == reviewed["marker"] for receipt in receipts)
    assert state.resets == [(SHARED_NUMBER, "hw")]
    assert len(providers.mutations(HETZNER_ROBOT)) == 1


async def test_revocation_after_local_reservation_stops_the_reset_without_a_pending_claim(seed, providers):
    config = seed_robot_projects(seed, providers)
    primary = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    reviewed = await primary.prepare_reset(SHARED_NUMBER, "software")
    checks = 0

    def guard() -> None:
        nonlocal checks
        checks += 1
        if checks == 2:
            raise RobotError("Robot reset access changed.")

    result = await primary.apply_reset(SHARED_NUMBER, "software", expected=reviewed, require_current=guard)
    assert (result["status"], result["reason"], checks) == ("failed", "access_changed", 2)
    assert providers.mutations(HETZNER_ROBOT) == []
    assert await primary.list_pending_resets() == []
    assert (await primary.get_reset_status(SHARED_NUMBER))["status"] == "failed"
    assert (await primary.prepare_reset(SHARED_NUMBER, "software"))["marker"] != reviewed["marker"]


async def test_reset_rechecks_review_expiry_after_capability_lookup_and_claim(seed, providers, monkeypatch):
    from types import SimpleNamespace

    from servonaut.services import hetzner_robot_service as robot_module

    config = seed_robot_projects(seed, providers)
    service = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    clock = [robot_module.time.time()]
    monkeypatch.setattr(robot_module, "time", SimpleNamespace(time=lambda: clock[0]))
    first = await service.prepare_reset(SHARED_NUMBER, "software")
    fetch_capabilities = robot_module.read_capabilities

    def delayed_capabilities(connection, number):
        result = fetch_capabilities(connection, number)
        clock[0] = first["expires_at"] + 1
        return result

    with monkeypatch.context() as patch:
        patch.setattr(robot_module, "read_capabilities", delayed_capabilities)
        with pytest.raises(RobotReviewChanged, match="expired before submission"):
            await service.apply_reset(SHARED_NUMBER, "software", expected=first)
    assert providers.requests(HETZNER_ROBOT, method="POST") == []

    second = await service.prepare_reset(SHARED_NUMBER, "software")
    reads = 0

    def delay_after_claim():
        nonlocal reads
        reads += 1
        if reads == 2:
            clock[0] = second["expires_at"] + 1

    stopped = await service.apply_reset(
        SHARED_NUMBER, "software", expected=second, require_current=delay_after_claim,
    )
    assert (stopped["status"], stopped["reason"], stopped["submitted"]) == ("failed", "review_expired", False)
    assert await service.get_reset_status(SHARED_NUMBER, marker=second["marker"]) == stopped
    assert await service.list_pending_resets() == []
    assert providers.requests(HETZNER_ROBOT, method="POST") == []

    fresh = await service.prepare_reset(SHARED_NUMBER, "software")
    accepted = await service.apply_reset(SHARED_NUMBER, "software", expected=fresh)
    assert accepted["status"] == "accepted"
    assert providers.robot_accounts.get(PRIMARY).resets == [(SHARED_NUMBER, "sw")]


@pytest.mark.parametrize(("robot_ttl", "lifetime"), [(6.0, 6.0), (30.0, 12.0)])
async def test_robot_confirmation_honors_the_shorter_lifetime(seed, providers, monkeypatch, robot_ttl, lifetime):
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "12")
    config = seed_robot_projects(seed, providers)
    config.hetzner_robot.reset_review_ttl_seconds = robot_ttl
    service = AccountRegistry(config).service(HETZNER_ROBOT, PRIMARY)
    review = await service.prepare_reset(SHARED_NUMBER, "software")
    assert review["expires_at"] - review["issued_at"] == lifetime
    assert providers.mutations(HETZNER_ROBOT) == []
