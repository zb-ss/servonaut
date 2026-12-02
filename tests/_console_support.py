"""Host a ConsoleScreen on the real service graph with a recording stream factory.

Tests of how Console reaches a server (host-key options, custom ports, keys,
refusal text, literal rendering) need the argv it hands to its stream, not a
real ssh process. ``console_argv`` runs one command in the Run tab and returns
that argv; ``ConsoleHost`` lets a test keep the app and drive the screen.
"""
from __future__ import annotations

from typing import Any, List, Optional

from textual import events
from textual.screen import Screen

from servonaut.screens.console import ConsoleScreen
from servonaut.services.connection_service import ConnectionService
from servonaut.services.ssh_service import SSHService
from tests._async_bounds import wait_until
from tests.test_console_screen import Factory, Host, open_console, submit


class ConsoleHost(Host):
    """``Host`` for any instance, optionally on a given config manager."""

    def __init__(
        self, instance: dict, *, factory: Optional[Factory] = None,
        config_manager: Any = None, **attributes: Any,
    ) -> None:
        super().__init__(factory or Factory())
        if config_manager is not None:
            self.config_manager = config_manager
            self.connection_service = ConnectionService(config_manager)
            self.ssh_service = SSHService(config_manager)
        self.instances = [dict(instance)]
        self.console_instance = dict(instance)
        for name, value in attributes.items():
            setattr(self, name, value)

    def on_mount(self, event: events.Mount) -> None:
        event.prevent_default()
        self.push_screen(Screen())
        self.push_screen(ConsoleScreen(
            dict(self.console_instance), stream_factory=self.factory, **self.screen_kwargs,
        ))


async def console_argv(
    instance: dict, *, config_manager: Any = None, command: str = "uptime", **attributes: Any,
) -> List[str]:
    """The ssh argv a Console Run tab builds for *command* on *instance*."""
    host = ConsoleHost(instance, config_manager=config_manager, **attributes)
    async with host.run_test(size=(160, 50)) as pilot:
        screen = await open_console(host, pilot)
        await submit(pilot, screen, command)
        await wait_until(lambda: bool(host.factory.created))
        return list(host.factory.created[0].argv)
