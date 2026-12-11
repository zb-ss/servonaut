"""Configured lifetimes for Hetzner confirmation, separate from recovery evidence."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from servonaut.cli import hetzner_firewall_reviews, hetzner_network_reviews, hetzner_reviews
from servonaut.mcp import hetzner_dns as dns_tools
from servonaut.mcp import hetzner_storage_boxes as box_tools
from servonaut.mcp import tools as mcp_tools
from servonaut.services import hetzner_disposable_cleanup, hetzner_grouped_launch_recovery, hetzner_image_recovery
from servonaut.services import hetzner_storage_box_journal


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "12")
    return [1000.0]


@pytest.mark.parametrize(("module", "issue_name", "claim_name"), [
    (hetzner_firewall_reviews, "issue_firewall_review", "claim_firewall_review"),
    (hetzner_network_reviews, "issue_network_review", "claim_network_review"),
    (hetzner_reviews, "issue_review", "claim_review"),
])
def test_cli_review_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float], module, issue_name: str, claim_name: str,
) -> None:
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", tmp_path)
    monkeypatch.setattr(module, "time", lambda: clock[0])
    issue, claim = getattr(module, issue_name), getattr(module, claim_name)
    first = issue("project/target", "fixture-review")
    clock[0] += 12
    assert claim(first) is None
    fresh = issue("project/target", "fixture-review")
    assert claim(fresh) == "fixture-review"
    assert claim(first) is None


@pytest.mark.parametrize(("family", "staging"), [
    ("network", "_network_confirm_staging"),
    ("image", "_hetzner_image_confirm_staging"),
    ("volume", "_hetzner_volume_confirm_staging"),
    ("firewall", "_firewall_confirm_staging"),
    ("floating_ip", "_floating_ip_confirm_staging"),
    ("dns", "_dns_reviews"),
    ("storage_box", "_box_reviews"),
])
@pytest.mark.asyncio
async def test_mcp_issues_and_prunes_reviews_using_configured_lifetime(
    monkeypatch: pytest.MonkeyPatch, clock: list[float], family: str, staging: str,
) -> None:
    for module in (mcp_tools, dns_tools, box_tools):
        monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    tools = object.__new__(mcp_tools.ServonautTools)
    tools._audit = Mock()
    setattr(tools, staging, {})
    preview = {"operation": "delete", "target": "17", "arguments": {}}
    service = SimpleNamespace(
        prepare_dns_action=AsyncMock(return_value={**preview, "zone": {"name": "example.test"}}),
        prepare_storage_box_action=AsyncMock(return_value=preview),
    )
    audit = {"account": "fixture-project"}

    async def stage() -> str:
        stages = {
            "network": (tools._stage_network_confirmation, (family, audit, service, "digest", preview, {})),
            "image": (
                tools._stage_hetzner_image_action,
                (family, audit, "digest", service, SimpleNamespace(preview=preview)),
            ),
            "volume": (tools._stage_hetzner_volume, (family, audit, "digest", service, audit["account"], preview)),
            "firewall": (
                tools._stage_firewall_confirmation, (family, audit, "digest", service, audit["account"], preview),
            ),
            "floating_ip": (
                tools._stage_floating_ip_confirmation,
                (family, audit, "digest", service, audit["account"], preview),
            ),
        }
        if family == "dns":
            return (await tools._stage_dns_review("delete_zone", audit["account"], service, "digest", {}))["confirm"]
        if family == "storage_box":
            return (await tools._stage_box_review("delete", audit["account"], service, "digest", {}))["confirm"]
        prepare, args = stages[family]
        return json.loads(prepare(*args))["confirm"]

    first = await stage()
    assert getattr(tools, staging)[first][0] == 1012
    clock[0] += 12
    fresh = await stage()
    assert fresh != first
    assert set(getattr(tools, staging)) == {fresh}


@pytest.mark.parametrize("operation", ["create", "clone", "rebuild"])
def test_image_prepared_expiry_keeps_submitted_receipts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float], operation: str,
) -> None:
    journal = hetzner_image_recovery.ImageRecoveryJournal(tmp_path / "image", "1" * 32, "fixture")
    monkeypatch.setattr(hetzner_image_recovery, "time", lambda: clock[0])
    row = journal.prepare(operation, "7", marker=None, server_id=7, image_id=None, name=None)
    clock[0] += 12
    with pytest.raises(hetzner_image_recovery.ImageRecoveryReviewExpired):
        journal.claim(row, "intent")
    new = journal.prepare(operation, "7", marker=None, server_id=7, image_id=None, name=None)
    assert journal.claim(new, "intent")
    clock[0] += 1000
    assert not journal.claim(new, "intent")
    assert journal.find(operation, "7", marker=new["marker"])["status"] == "unknown"


def test_grouped_launch_does_not_refresh_a_stale_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float],
) -> None:
    for module in (hetzner_image_recovery, hetzner_grouped_launch_recovery):
        monkeypatch.setattr(module, "time", lambda: clock[0])
    journal = hetzner_grouped_launch_recovery.GroupedLaunchJournal(tmp_path / "grouped", "1" * 32, "fixture")
    first = journal.prepare_launch("web-1", "web-1", 17, "intent")
    assert journal.prepare_launch("web-1", "web-1", 17, "intent")["marker"] == first["marker"]
    clock[0] += 12
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "600")
    second = journal.prepare_launch("web-1", "web-1", 17, "intent")
    assert second["marker"] != first["marker"]
    with pytest.raises(hetzner_image_recovery.ImageRecoveryReviewExpired):
        journal.claim(first, "intent")
    assert journal.claim(second, "intent")


def test_box_journal_migration_prunes_only_unused_reviews(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float],
) -> None:
    directory = tmp_path / "box"
    directory.mkdir(mode=0o700)
    path = directory / "receipts.sqlite3"
    path.touch(mode=0o600)
    review = {"operation": "delete", "target": "7", "arguments": {"box_id": 7}}
    expired, submitted = "a" * 32, "b" * 32
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE box_receipts (
            marker TEXT PRIMARY KEY, scope TEXT NOT NULL, target TEXT NOT NULL, operation TEXT NOT NULL,
            fence TEXT NOT NULL, review TEXT NOT NULL, status TEXT NOT NULL, accepted INTEGER,
            box_id INTEGER, action_id INTEGER, resource_id INTEGER, error TEXT, blocked INTEGER NOT NULL DEFAULT 0
        )""")
        for marker, box_id, status, accepted in ((expired, 7, "prepared", None), (submitted, 8, "pending", 1)):
            stored = {**review, "target": str(box_id), "arguments": {"box_id": box_id}}
            db.execute(
                """INSERT INTO box_receipts
                   (marker, scope, target, operation, fence, review, status, accepted, box_id)
                   VALUES (?, 'fixture', ?, 'delete', ?, ?, ?, ?, ?)""",
                (marker, str(box_id), f"box:{box_id}", json.dumps(stored), status, accepted, box_id),
            )
    monkeypatch.setattr(hetzner_storage_box_journal, "time", lambda: clock[0])
    store = hetzner_storage_box_journal.StorageBoxJournal(directory, "fixture")
    with pytest.raises(ValueError, match="confirmation expired"):
        store.find("delete", "7", expired, prepared=True)
    first = store.prepare(review)
    row = store.find("delete", "7", first["marker"], prepared=True)
    clock[0] += 12
    with pytest.raises(ValueError, match="confirmation expired"):
        store.claim(row)
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "600")
    fresh = store.prepare(review)
    assert store.claim(store.find("delete", "7", fresh["marker"], prepared=True))
    assert store.find("delete", "8", submitted)["accepted"] == 1
    with closing(sqlite3.connect(path)) as db, db:
        assert {item[0] for item in db.execute("SELECT marker FROM box_receipts")} == {fresh["marker"], submitted}


def test_disposable_review_records_configured_expiry(
    monkeypatch: pytest.MonkeyPatch, clock: list[float],
) -> None:
    monkeypatch.setattr(hetzner_disposable_cleanup, "time", SimpleNamespace(time=lambda: clock[0]))
    service = SimpleNamespace(_cleanup_signature=Mock(return_value="signature"))
    confirmation, signature, expires = hetzner_disposable_cleanup.DisposableCleanup._new_cleanup_confirmation(
        service, "a" * 32, [],
    )
    assert confirmation and signature == "signature" and expires == 1012
    service._cleanup_signature.assert_called_once_with("a" * 32, confirmation, [], expires)


def test_dns_prunes_consumed_reviews_without_reviving_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float],
) -> None:
    from servonaut.services import hetzner_dns_receipts
    from servonaut.services.hetzner_dns_api import canonical_dns_json

    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", tmp_path)
    monkeypatch.setattr(hetzner_dns_receipts, "time", lambda: clock[0])
    path = tmp_path / "hetzner-dns-receipts.sqlite3"
    path.touch(mode=0o600)
    receipt = {"zone_id": 7, "zone_key": "name/example.test", "submission_id": "fixture", "status": "unknown"}
    legacy = {**receipt, "submission_id": "older"}
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE used_reviews (scope TEXT, review_id TEXT, PRIMARY KEY (scope, review_id))")
        db.execute("INSERT INTO used_reviews VALUES ('fixture', 'old-review')")
        db.execute("CREATE TABLE active (scope TEXT, zone_key TEXT, receipt TEXT, PRIMARY KEY (scope, zone_key))")
        db.execute("INSERT INTO active VALUES ('fixture', ?, ?)", (legacy["zone_key"], canonical_dns_json(legacy)))

    journal = hetzner_dns_receipts.DNSReceipts("fixture", "endpoint")
    assert journal.latest(legacy) == legacy
    journal.update(legacy, {"status": "success"})
    journal.claim(receipt, "review-1", 1012)
    journal.update(receipt, {"status": "success"})
    with pytest.raises(ValueError, match="already used"):
        journal.claim(receipt, "review-1", 1012)
    pending = {**receipt, "submission_id": "later"}
    journal.claim(pending, "review-2", 1020)
    clock[0] += 12
    assert journal.latest(pending) == pending
    with closing(sqlite3.connect(path)) as db, db:
        assert db.execute("SELECT review_id FROM used_reviews").fetchall() == [("review-2",)]

    clock[0] -= 1
    journal.update(pending, {"status": "success"})
    with pytest.raises(ValueError, match="confirmation expired"):
        journal.claim(receipt, "review-1", 1012)
    with pytest.raises(ValueError, match="already used"):
        journal.claim(pending, "review-2", 1020)


@pytest.mark.parametrize("configured,expected", [(3.0, 3.0), (float("nan"), 15.0)])
def test_dns_uses_validated_request_timeout(
    monkeypatch: pytest.MonkeyPatch, configured: float, expected: float,
) -> None:
    from servonaut.config.schema import HetznerConfig
    from servonaut.services.hetzner_service import HetznerService

    pytest.importorskip("hcloud")
    monkeypatch.setenv("SERVONAUT_HETZNER_API_URL", "http://127.0.0.1:9/v1")
    service = HetznerService(
        HetznerConfig(api_token="fixture", image_request_timeout_seconds=configured), allow_ambient_token=False,
    )
    assert service._dns_connection().timeout == expected


def test_load_balancer_prunes_only_expired_prepared_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float],
) -> None:
    from servonaut.services import hetzner_load_balancer_recovery
    from servonaut.services.hetzner_load_balancers import _initial_receipt

    monkeypatch.setattr(hetzner_load_balancer_recovery, "time", lambda: clock[0])
    directory = tmp_path / "lb"
    store = hetzner_load_balancer_recovery.LoadBalancerJournal(directory, "fixture")
    stale = store.prepare({"operation": "create", "target": "abc", "arguments": {}})
    spent = store.prepare({"operation": "create", "target": "def", "arguments": {}})
    assert store.claim(spent, _initial_receipt(spent))[1]
    clock[0] += 12
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "600")
    assert len(store.pending()) == 1
    with closing(sqlite3.connect(directory / "receipts.sqlite3")) as db:
        assert db.execute("SELECT marker FROM receipts").fetchall() == [(spent["marker"],)]
    with pytest.raises(ValueError, match="confirmation expired"):
        store.reviewed(stale["marker"], "create", "abc")
    assert store.reviewed(spent["marker"], "create", "def")[1]["status"] == "unknown"


@pytest.mark.asyncio
async def test_dns_refuses_legacy_and_rechecks_expiry_after_live_review(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: list[float],
) -> None:
    from servonaut.services import hetzner_dns, hetzner_dns_receipts
    from servonaut.services.hetzner_dns_api import DNSConnection

    api = DNSConnection("http://127.0.0.1:9/v1", "fixture", 1)
    service = hetzner_dns.HetznerDNSOperations()
    monkeypatch.setattr("servonaut.config.manager.CONFIG_DIR", tmp_path)
    monkeypatch.setattr(service, "_dns_connection", lambda: api)
    for module in (hetzner_dns, hetzner_dns_receipts):
        monkeypatch.setattr(module, "time", lambda: clock[0])
    operation, args = "create_zone", {"name": "example.test", "ttl": None}
    review = {"operation": operation, "arguments": args, "target": "example.test", "zone": None, "after": {}}
    monkeypatch.setattr(hetzner_dns, "review_dns_action", Mock(return_value=review))
    send = Mock()
    monkeypatch.setattr(hetzner_dns, "_send_dns_request", send)
    signed = await service.prepare_dns_action(operation, **args)
    assert signed["expires_at"] == 1012

    legacy = {key: value for key, value in signed.items() if key not in {"expires_at", "verification"}}
    legacy["verification"] = hetzner_dns._review_fingerprint(api, legacy)
    with pytest.raises(hetzner_dns.DNSReviewChanged, match="confirmation expired"):
        await service.apply_dns_action(operation, expected=legacy, **args)

    def delayed_review(*_args):
        clock[0] += 12
        return review

    monkeypatch.setattr(hetzner_dns, "review_dns_action", delayed_review)
    with pytest.raises(hetzner_dns.DNSReviewChanged, match="confirmation expired"):
        await service.apply_dns_action(operation, expected=signed, **args)
    send.assert_not_called()
    assert hetzner_dns._journal(api).pending() == []
