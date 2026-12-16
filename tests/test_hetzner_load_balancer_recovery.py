"""Keep a durable paid receipt separate from later provider observations."""

from __future__ import annotations

from unittest.mock import Mock

import pytest
from hcloud import APIException

from servonaut.services.hetzner_load_balancer_api import LOAD_BALANCER_MARKER
from servonaut.services import hetzner_load_balancer_recovery as recovery
from servonaut.services.hetzner_load_balancers import (
    _accept_response, _initial_receipt, _network_detachment_confirmed, _observe,
)


def _review() -> dict:
    return {
        "operation": "create", "target": "app-edge",
        "arguments": {"name": "app-edge", "load_balancer_type": "lb11", "location": "fsn1"},
    }


def test_status_cannot_promote_a_candidate_to_an_original_submission_id(tmp_path) -> None:
    store = recovery.LoadBalancerJournal(tmp_path / "recovery", "original-connection")
    review = store.prepare(_review())
    initial, claimed = store.claim(review, _initial_receipt(review))
    assert claimed

    pending = store.store(initial, {**initial, "accepted": True, "status": "pending"}, from_submission=True)
    candidate = {**pending, "observed_load_balancer": {"id": 198}}
    assert store.store(pending, candidate) == candidate
    with pytest.raises(ValueError, match="original Load Balancer submission evidence"):
        store.store(candidate, {
            **candidate, "status": "success", "action_status": "success", "load_balancer_id": 198,
        })
    assert store.pending() == [candidate]

    other = recovery.LoadBalancerJournal(tmp_path / "recovery", "replacement-connection")
    assert other.pending() == []
    with pytest.raises(ValueError, match="project connection") as denied:
        other.find("create", "app-edge", review["marker"])
    assert "198" not in str(denied.value) and review["marker"] not in str(denied.value)
    with pytest.raises(ValueError, match="earlier Load Balancer change"):
        other.prepare(_review())


def test_load_balancer_preview_expires_before_claim_and_does_not_reserve_target(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SERVONAUT_MUTATION_CONFIRM_TTL_SECONDS", "12")
    store = recovery.LoadBalancerJournal(tmp_path / "recovery", "fixture-connection")
    monkeypatch.setattr(recovery, "time", lambda: 10)
    stale = store.prepare(_review())
    monkeypatch.setattr(recovery, "time", lambda: 10 + 12)

    with pytest.raises(ValueError, match="confirmation expired"):
        store.claim(stale, _initial_receipt(stale))
    assert store.pending() == []
    fresh = store.prepare(_review())
    assert store.claim(fresh, _initial_receipt(fresh))[1] is True


@pytest.mark.parametrize("matches_marker", [True, False])
def test_lb_submit_and_observe_retains_terminal_action_when_name_changes(matches_marker: bool) -> None:
    review = {**_review(), "marker": "a" * 32}
    raw = {
        "id": 12, "name": "app-edge", "load_balancer_type": {"name": "lb11"},
        "location": {"name": "fsn1"}, "labels": {LOAD_BALANCER_MARKER: review["marker"]},
        "services": [], "targets": [], "private_net": [],
    }
    action = {
        "id": 13, "command": "create_load_balancer", "status": "running",
        "resources": [{"type": "load_balancer", "id": 12}],
    }
    initial = {**_initial_receipt(review), "accepted": True, "status": "pending"}
    receipt = _accept_response(initial, review, {"load_balancer": raw, "action": action}, 201)
    assert (receipt["load_balancer_id"], receipt["action_id"], receipt["action_status"]) == (12, 13, "running")

    raw["name"] = "renamed-edge"
    if not matches_marker:
        raw["labels"].clear()
    client = Mock()
    client.request.side_effect = [{"action": {**action, "status": "success"}}, {"load_balancer": raw}]
    _observe(client, review, receipt, [])
    assert (receipt["status"], receipt["load_balancer_id"], receipt["action_id"], receipt["action_status"]) == (
        "pending", 12, 13, "success",
    )
    assert receipt["load_balancer"] is None and ("observed_load_balancer" in receipt) == matches_marker


def test_lb_claim_rejects_review_when_legacy_disposition_becomes_attributable(tmp_path) -> None:
    directory = tmp_path / "recovery"
    old = recovery.LoadBalancerJournal(directory, "original-connection")
    reviewed = old.prepare(_review())
    marker = reviewed["marker"]
    old.claim(reviewed, _initial_receipt(reviewed))
    old.acknowledge(
        marker, lambda _, __: {"marker": marker, "recorded_at": 1.0, "fence_active": False},
        audit_path=str(tmp_path / "audit.jsonl"),
    )

    quote = {"currency": "USD", "monthly_price_gross": "5.00", "hourly_price_gross": "0.01"}
    rotated = recovery.LoadBalancerJournal(directory, "new-connection", project_key="same-project")
    stale = rotated.prepare({**_review(), "price": quote})
    assert "repeat_warning" not in stale

    adopted = recovery.LoadBalancerJournal(directory, "original-connection", project_key="same-project")
    assert adopted.pending() == []
    with pytest.raises(ValueError, match="repeat approval changed"):
        rotated.claim(stale, _initial_receipt(stale))
    fresh = rotated.prepare({**_review(), "price": quote})
    assert "be billed" in fresh["repeat_warning"]


@pytest.mark.parametrize("status, code", [(404, "not_found"), (404, "unknown_route"), (403, "not_found")])
def test_lb_network_membership_absence_requires_exact_network_not_found(status: int, code: str) -> None:
    read_statuses = []
    client = Mock()

    def missing(*args, **kwargs):
        read_statuses.append(status)
        raise APIException(code, "Fixture read failure", {})

    client.request.side_effect = missing
    review = {"arguments": {"network_id": 7}}
    if (status, code) == (404, "not_found"):
        assert _network_detachment_confirmed(client, review, {"id": 9}, read_statuses)
    else:
        with pytest.raises(APIException):
            _network_detachment_confirmed(client, review, {"id": 9}, read_statuses)
    client.request.assert_called_once_with(method="GET", url="/networks/7")
