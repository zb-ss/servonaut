"""Local Cloud acknowledgement entry points keep consent and receipt state separate."""

from __future__ import annotations

import argparse
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from servonaut.cli import hetzner, hetzner_image_actions, hetzner_placement_groups
from servonaut.cli.hetzner_recovery_acknowledgement import acknowledge_locally
from servonaut.screens._hetzner_recovery_acknowledgement import acknowledge_cloud_receipt


MARKER = "b" * 32


@pytest.mark.parametrize(("operation", "target", "arguments"), [
    ("snapshot", 7, ("snapshot-status", "7")),
    ("clone", "web-1", ("clone-status", "web-1")),
    ("rebuild", 7, ("rebuild-status", "7")),
    ("grouped-launch", "web-1", ("launch-status", "web-1")),
])
def test_cli_acknowledgement_routes_exact_typed_receipt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
    operation: str, target: int | str, arguments: tuple[str, str],
) -> None:
    phrase = f"fixture/cloud/{operation}/{target}/{MARKER}/acknowledge"
    review = {
        "confirmation_target": phrase, "provider_status": "unknown", "impact": "Another write may incur charges.",
        "overview": {"reviewed_target": str(target)},
    }
    result = {"status": "unknown", "marker": MARKER, "operator_disposition": {"fence_active": False}}
    service = SimpleNamespace(
        prepare_cloud_recovery_acknowledgement=AsyncMock(return_value=review),
        acknowledge_cloud_recovery=AsyncMock(return_value=result),
    )
    monkeypatch.setattr(hetzner, "_stdin_is_terminal", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: phrase)
    parser = argparse.ArgumentParser()
    grouped = operation == "grouped-launch"
    if grouped:
        hetzner_placement_groups.add_placement_group_parsers(parser.add_subparsers())
        monkeypatch.setattr(hetzner_placement_groups, "_placement_project", lambda _: ("fixture", service))
        handler = hetzner_placement_groups.run_placement_group_command
        arguments = ("placement-groups", *arguments)
    else:
        hetzner_image_actions.add_image_action_parsers(parser.add_subparsers(dest="images_command"))
        monkeypatch.setattr(hetzner, "_build_hetzner_project", lambda _: ("fixture", service))
        handler = hetzner_image_actions.run_image_action
    args = parser.parse_args([*arguments, "--acknowledge", "--marker", MARKER, "--json"])
    assert handler(args) == 1
    output = capsys.readouterr()
    receipt = json.loads(output.out)
    assert receipt["status"] == "unknown"
    assert receipt["operator_disposition"]["fence_active"] is False
    assert phrase in output.err and "Another write may incur charges." in output.err
    assert "reviewed_target" in output.err and "Provider status: UNKNOWN" in output.err
    service.prepare_cloud_recovery_acknowledgement.assert_awaited_once_with(operation, target, marker=MARKER)
    service.acknowledge_cloud_recovery.assert_awaited_once_with(
        operation, target, marker=MARKER, review=review, confirmation=phrase, surface="cli",
    )


def test_piped_or_incorrect_confirmation_cannot_acknowledge(monkeypatch: pytest.MonkeyPatch) -> None:
    service = SimpleNamespace(
        prepare_cloud_recovery_acknowledgement=AsyncMock(return_value={"confirmation_target": "exact receipt", "provider_status": "unknown"}),
        acknowledge_cloud_recovery=AsyncMock(),
    )
    typed = Mock(return_value="different receipt")
    monkeypatch.setattr("builtins.input", typed)
    monkeypatch.setattr(hetzner, "_stdin_is_terminal", lambda: False)
    with pytest.raises(ValueError, match="interactive terminal"):
        acknowledge_locally(service, "snapshot", 7, MARKER)
    service.prepare_cloud_recovery_acknowledgement.assert_not_awaited()
    typed.assert_not_called()
    monkeypatch.setattr(hetzner, "_stdin_is_terminal", lambda: True)
    assert acknowledge_locally(service, "snapshot", 7, MARKER) is None
    service.acknowledge_cloud_recovery.assert_not_awaited()


@pytest.mark.asyncio
async def test_tui_acknowledgement_shows_current_resource_observations() -> None:
    review = {
        "confirmation_target": "exact receipt/observed-31", "impact": "Another launch may incur charges.",
        "overview": {
            "placement_group": {"id": 23, "observation": "not_found"},
            "recorded_action": {"id": 19, "status": "success"},
            "observed_resources": [{"id": 31, "name": "renamed", "status": "running"}],
        },
    }
    service = SimpleNamespace(
        prepare_cloud_recovery_acknowledgement=AsyncMock(return_value=review),
        acknowledge_cloud_recovery=AsyncMock(),
    )
    push = AsyncMock(return_value=False)
    screen = SimpleNamespace(app=SimpleNamespace(push_screen_wait=push, demo_mode=False))
    assert await acknowledge_cloud_receipt(screen, service, "grouped-launch", "web-1", MARKER, lambda: True) is None
    description = push.await_args.args[0]._description.plain
    assert "Reviewed placement group ID 23: Hetzner did not return this resource" in description
    assert "Recorded provider action ID 19: success" in description
    assert "Observed server ID 31: renamed" in description
    service.acknowledge_cloud_recovery.assert_not_awaited()
