"""Check DNS review normalization, original causality, and receipt migration."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from unittest.mock import Mock

import pytest

from servonaut.config import manager
from servonaut.services import hetzner_dns_receipts as receipts
from servonaut.services.hetzner_dns import _dns_ack_evidence, _observe_dns_receipt
from servonaut.services.hetzner_dns_actions import dns_write_request, review_dns_action
from servonaut.services.hetzner_dns_api import DNSRequestError, canonical_dns_json
from servonaut.services.hetzner_dns_rules import dns_arguments


def _receipt(marker: str = "a" * 32) -> dict:
    return {
        "submission_id": marker, "operation": "set_zone_ttl", "status": "pending",
        "accepted": True, "actions": [{"id": 8, "command": "change_ttl", "status": "success", "zone_id": 7}],
        "zone_id": 7, "zone_key": "name/example.net", "expected": {"ttl": 600}, "record_type": None,
    }


def test_dns_record_edit_retains_other_values_and_comments() -> None:
    before = [
        {"value": "192.0.2.1", "comment": "first"},
        {"value": "192.0.2.2", "comment": "second"},
    ]
    api = Mock()
    api.request.side_effect = [
        {"zone": {"id": 7, "name": "example.net", "mode": "primary", "ttl": 300}},
        {"rrset": {"zone": 7, "id": "api/A", "name": "api", "type": "A", "ttl": None,
                   "records": before, "protection": {"change": False}}},
    ]
    arguments = dns_arguments("edit_record", {
        "zone": "Example.NET.", "name": "API", "record_type": "a",
        "old_value": "192.0.2.1", "record": {"comment": "updated"},
    })
    preview = review_dns_action(api, "edit_record", arguments)
    assert preview["before"]["records"] == before
    assert dns_write_request(preview) == (
        "POST", "/zones/7/rrsets/api/A/actions/set_records",
        {"records": [{"value": "192.0.2.2", "comment": "second"}, {"value": "192.0.2.1", "comment": "updated"}]},
    )


@pytest.mark.parametrize("code, status", [("not_found", "partial"), (None, "pending")])
def test_dns_only_exact_missing_resource_settles_terminal_change(code: str | None, status: str) -> None:
    api = Mock()
    api.request.side_effect = DNSRequestError(404, code=code)
    receipt = _receipt()
    result = _observe_dns_receipt(api, receipt)
    assert result["status"] == status
    assert result["actions"] == receipt["actions"] and result["accepted"] is True


@pytest.mark.parametrize("http_status, code", [(404, "not_found"), (404, None), (403, "not_found")])
def test_dns_acknowledgement_requires_exact_zone_absence(http_status: int, code: str | None) -> None:
    api = Mock()
    api.request.side_effect = DNSRequestError(http_status, code=code)
    receipt = {**_receipt(), "actions": [], "status": "unknown", "accepted": None}
    if (http_status, code) == (404, "not_found"):
        assert _dns_ack_evidence(api, receipt) == {
            "zone": None, "zone_absence": {"id": 7, "observation": "not_found"},
        }
    else:
        with pytest.raises(ValueError, match="original authenticated project connection"):
            _dns_ack_evidence(api, receipt)
    api.request.assert_called_once_with("GET", "/zones/7")


def test_dns_acknowledgement_rejects_invalid_original_zone_id() -> None:
    api = Mock()
    with pytest.raises(ValueError, match="original authenticated project connection"):
        _dns_ack_evidence(api, {**_receipt(), "zone_id": True})
    api.request.assert_not_called()


@pytest.mark.parametrize("has_endpoint", [True, False])
def test_dns_legacy_receipt_migration_preserves_scope_and_zone_fence(tmp_path, monkeypatch, has_endpoint: bool) -> None:
    monkeypatch.setattr(manager, "CONFIG_DIR", tmp_path)
    path = tmp_path / "hetzner-dns-receipts.sqlite3"
    path.touch(mode=0o600)
    receipt = _receipt()
    with closing(sqlite3.connect(path)) as db, db:
        endpoint_column = ", endpoint TEXT" if has_endpoint else ""
        db.execute(f"CREATE TABLE active (scope TEXT, zone_key TEXT, receipt TEXT{endpoint_column})")
        data = ("original", receipt["zone_key"], canonical_dns_json(receipt))
        if has_endpoint:
            db.execute("INSERT INTO active VALUES (?, ?, ?, ?)", (*data, "endpoint"))
        else:
            db.execute("INSERT INTO active VALUES (?, ?, ?)", data)

    other = receipts.DNSReceipts("replacement", "endpoint")
    assert other.pending() == []
    with pytest.raises(ValueError, match="earlier|unresolved"):
        unrelated = {**receipt, "submission_id": "b" * 32, "zone_key": "name/renamed.example.net"}
        other.claim(unrelated, unrelated["submission_id"], receipts.time() + 60)
    original = receipts.DNSReceipts("original", "endpoint")
    assert original.pending_record(receipt["submission_id"]) == receipt
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT endpoint, zone_name, zone_id FROM active").fetchone() == ("endpoint", "example.net", 7)
