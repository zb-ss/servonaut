"""The operator acknowledgement audit must be durable before a hold is released."""

import json
import os
import stat
from pathlib import Path

import pytest

from servonaut.utils.hetzner_recovery_acknowledgement import (
    RELEASE_DISPOSITION,
    RELEASE_PROOF_MODE,
    acknowledgement_review,
    append_acknowledgement_refusal,
    append_disposition_audit,
    operator_disposition,
    verify_acknowledgement,
)


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory entry durability")
def test_audit_syncs_file_before_all_new_directory_entries(tmp_path, monkeypatch):
    synced = []
    original_fsync = os.fsync

    def track_sync(fd):
        synced.append("directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
        original_fsync(fd)

    monkeypatch.setattr(os, "fsync", track_sync)
    path = tmp_path / "audit" / "cloud" / "activity.jsonl"
    append_disposition_audit(str(path), {"marker": "synthetic", "fence_active": False})
    assert synced == ["file", "directory", "directory", "directory"]
    assert "hetzner_acknowledgement_requested" in path.read_text()


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory entry durability")
def test_failed_directory_sync_refuses_acknowledgement(tmp_path, monkeypatch):
    original_fsync = os.fsync

    def reject_directory_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("Fixture directory sync failure")
        original_fsync(fd)

    monkeypatch.setattr(os, "fsync", reject_directory_sync)
    with pytest.raises(ValueError, match="remains unresolved"):
        append_disposition_audit(str(tmp_path / "activity.jsonl"), {"marker": "synthetic"})


def test_acknowledgement_events_share_main_audit_without_raw_evidence(tmp_path):
    path = tmp_path / "activity.jsonl"
    existing = {"action": "create", "target": "web-1", "success": False}
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w") as stream:
        stream.write(json.dumps(existing) + "\n")

    append_acknowledgement_refusal(str(path), family="dns", operation=None, surface="cli")
    append_disposition_audit(str(path), {
        "family": "dns", "marker": "synthetic", "provider_ids": [1], "observed_ids": [2],
        "disposition": "operator_acknowledged_unknown", "fence_active": False,
        "credential": "fictional-token", "confirmation": "fictional-confirmation",
        "review": {"records": [{"value": "fictional-rdata"}]},
    })

    content = path.read_text()
    original, refusal, request = map(json.loads, content.splitlines())
    assert original == existing
    assert refusal == {
        "action": "hetzner_acknowledgement_refused", "timestamp": refusal["timestamp"],
        "family": "dns", "operation": None, "surface": "cli", "success": False,
    }
    assert request == {
        "action": "hetzner_acknowledgement_requested", "timestamp": request["timestamp"],
        "family": "dns", "marker": "synthetic", "provider_ids": [1], "observed_ids": [2],
        "disposition": "operator_acknowledged_unknown",
    }
    assert "fictional-" not in content



def test_refusal_audit_with_unresolvable_home_still_returns(monkeypatch, caplog):
    def missing_home(path: Path) -> Path:
        raise RuntimeError("Private path detail.")

    monkeypatch.setattr(Path, "expanduser", missing_home)
    append_acknowledgement_refusal("~/audit.jsonl", family="robot", operation=None, surface="cli")
    assert "Could not write the local Hetzner acknowledgement refusal audit." in caplog.text
    assert "Private path detail." not in caplog.text


def _review(**extra):
    return acknowledgement_review(
        family="cloud", account="staging", operation="clone", target="web-1", marker="m" * 32,
        receipt={"status": "unknown", "accepted": None}, proof_mode=RELEASE_PROOF_MODE, evidence={},
        credential="fixture-credential", **extra,
    )


def test_confirmation_target_override_is_used_verbatim_and_signed():
    phrase = "staging/clone/web-1/release-unverified"
    review = _review(confirmation_target=phrase, confirmation_suffix="ignored")
    assert review["confirmation_target"] == phrase
    verify_acknowledgement(review, review, phrase)
    other = acknowledgement_review(
        family="cloud", account="staging", operation="clone", target="web-1", marker="m" * 32,
        receipt={"status": "unknown", "accepted": None}, proof_mode=RELEASE_PROOF_MODE, evidence={},
        credential="fixture-credential", prepared_at=review["prepared_at"],
        confirmation_target=phrase + "-other",
    )
    assert other["verification"] != review["verification"]
    with pytest.raises(ValueError, match="changed or did not match"):
        verify_acknowledgement(review, other, phrase)
    assert _review()["confirmation_target"].endswith("/acknowledge")


def test_release_disposition_keeps_receipt_status_and_inactive_fence():
    review = _review()
    receipt = {"status": "unknown", "accepted": None}
    released = operator_disposition(
        review, receipt, surface="cli", provider_ids=[], disposition=RELEASE_DISPOSITION,
    )
    assert released["disposition"] == RELEASE_DISPOSITION
    assert released["proof_mode"] == RELEASE_PROOF_MODE
    assert released["fence_active"] is False and released["provider_status"] == "unknown"
    assert operator_disposition(review, receipt, surface="tui", provider_ids=[])["disposition"] == (
        "operator_acknowledged_unknown"
    )
    with pytest.raises(ValueError):
        operator_disposition(review, receipt, surface="mcp", provider_ids=[], disposition=RELEASE_DISPOSITION)


def test_refusal_row_carries_proof_mode_only_when_given(tmp_path):
    path = tmp_path / "activity.jsonl"
    append_acknowledgement_refusal(str(path), family="cloud", operation="clone", surface="mcp")
    append_acknowledgement_refusal(
        str(path), family="cloud", operation="clone", surface="mcp", proof_mode=RELEASE_PROOF_MODE,
    )
    plain, released = map(json.loads, path.read_text().splitlines())
    assert "proof_mode" not in plain
    assert released["proof_mode"] == RELEASE_PROOF_MODE
