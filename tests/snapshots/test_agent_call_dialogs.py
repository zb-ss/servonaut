"""The dialogs for requests of AI agents, over the real app at both sizes."""

from __future__ import annotations

from typing import Any

import pytest

from servonaut.screens.tool_confirm_modal import (
    AgentDangerousToolConfirmModal,
    AgentToolConfirmModal,
)

from . import _harness

_DIALOGS = {
    "yes_no": (
        AgentToolConfirmModal,
        "transfer_file",
        {"instance_id": "web-1", "local_path": "/srv/app/site.conf",
         "remote_path": "/etc/nginx/conf.d/site.conf"},
    ),
    "typed": (
        AgentDangerousToolConfirmModal,
        "run_command",
        {"instance_id": "web-1",
         "command": " && ".join(f"systemctl restart worker-{n}" for n in range(1, 40))},
    ),
}


@pytest.mark.parametrize("size", list(_harness.SIZES))
@pytest.mark.parametrize("kind", list(_DIALOGS))
def test_agent_request(screen_snapshot: Any, kind: str, size: str) -> None:
    """The countdown, the way out and both actions stay visible."""
    dialog, tool, args = _DIALOGS[kind]

    async def scenario(pilot: Any) -> None:
        await _harness.wait_for_fleet(pilot)
        # A clock that stands still, so the countdown reads the same every run.
        pilot.app.push_screen(dialog(tool, args, seconds=45, clock=lambda: 0.0))
        await _harness.wait_for_screen(pilot, dialog.__name__)
        # The controls are usable a moment after the dialog opens.
        await _harness.wait_until(
            pilot,
            lambda: not any(c.disabled for c in pilot.app.screen.query("Button, Input")),
            "the dialog's controls",
        )
        _harness.freeze_cursors(pilot.app)

    def check(pilot: Any) -> None:
        screen = pilot.app.screen
        for widget in screen.query("#agent_ask_countdown, #agent_ask_setting, Button"):
            assert widget.region.height > 0 and screen.region.contains_region(
                widget.region
            ), widget.id

    screen_snapshot(_harness.SnapshotApp(), _harness.SIZES[size], scenario, check=check)
