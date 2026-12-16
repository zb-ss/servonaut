"""Reject acknowledgement when typed action listings cannot exclude running work."""

from unittest.mock import Mock

import pytest

from servonaut.services.hetzner_action_inventory import require_no_matching_running_action


def _action(action_id: int, command: str, kind: str, resource_id: int) -> dict:
    return {
        "id": action_id, "command": command, "status": "running",
        "resources": [{"type": kind, "id": resource_id}],
    }


def _page(action: dict, page: int, next_page: int | None) -> dict:
    return {"actions": [action], "meta": {"pagination": {"page": page, "next_page": next_page}}}


def test_matching_running_action_on_second_page_keeps_receipt_held() -> None:
    pages = Mock(side_effect=[
        _page(_action(23, "change_ttl", "zone", 12), 1, 2),
        _page(_action(24, "change_ttl", "zone", 13), 2, None),
    ])
    with pytest.raises(ValueError, match="still running"):
        require_no_matching_running_action(pages, "change_ttl", "zone", 13)
    assert [call.args for call in pages.call_args_list] == [(1,), (2,)]


def test_running_action_on_another_zone_does_not_hold_a_known_zone() -> None:
    page = _page(_action(23, "change_ttl", "zone", 12), 1, None)
    require_no_matching_running_action(Mock(return_value=page), "change_ttl", "zone", 13)


@pytest.mark.parametrize("command, resource_type, identifier", [
    ("create_load_balancer", "load_balancer", None),
    ("detach_from_network", "load_balancer", 12),
])
def test_possible_match_when_action_does_not_prove_unrelated_resource(
    command: str, resource_type: str, identifier: int | None,
) -> None:
    page = _page(_action(23, command, "network", 99), 1, None)
    with pytest.raises(ValueError, match="still running"):
        require_no_matching_running_action(Mock(return_value=page), command, resource_type, identifier)
