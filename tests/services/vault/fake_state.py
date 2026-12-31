"""State fakes for the vault tests that serve both positions of the format switch.

Every record of the newer format is read, checked and written by the real
:class:`Format2State`; a fake only says where the data is kept.
"""
from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

from servonaut.services.vault.format2_state import Format2State
from servonaut.services.vault.local_state import VaultLocalState
from servonaut.services.vault.roster_pins import RosterPins


class FakeState(Format2State):
    """A state kept in ``data``.

    The app keeps the identity pins in the same file.  A test that holds them in
    a dictionary of its own names it with ``pins``, and the state reads and
    writes them there.  ``methods`` replace the older records a fake stubs out.
    """

    # An older record that the newer ones read along with their own.
    reported_grant_note = VaultLocalState.reported_grant_note

    def __init__(
        self, data: dict[str, Any] | None = None, *,
        pins: Callable[[], dict[str, str]] | None = None, **methods: Any,
    ) -> None:
        self.data = {"vault_heads": {}} if data is None else data
        self._pins = pins
        for name, method in methods.items():
            setattr(self, name, method)

    def load(self) -> dict[str, Any]:
        state = copy.deepcopy(self.data)
        if self._pins is not None:
            state["identity_pins"] = dict(self._pins())
        return self._with_held(state)

    def update(self, change: Callable[[dict[str, Any]], None]) -> None:
        with self._stored_only():
            state = self.load()
        change(state)  # a refusal raises before anything is stored
        if self._pins is not None:
            pins, written = self._pins(), state.pop("identity_pins", {})
            pins.clear()
            pins.update(written)
        for key in [key for key in self.data if key not in state]:
            if key != "identity_pins":
                del self.data[key]
        for key, value in state.items():
            if key not in self.data or self.data[key] != value:
                self.data[key] = value


def pins_of(state: VaultLocalState) -> RosterPins:
    """The identity pins kept in *state*, wired as the app wires them."""
    return RosterPins(
        lambda: state.load().get("identity_pins", {}),
        update=lambda change: state.update_identities(
            lambda data: change(data.setdefault("identity_pins", {}))),
    )


async def no_reset() -> bool:
    """No reset of the identity is waiting."""
    return False
