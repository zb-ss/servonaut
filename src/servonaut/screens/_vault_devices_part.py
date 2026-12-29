"""The Vault screen's part in adding a computer with the newer format."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Optional

from textual.screen import ModalScreen


class NewerDevicesPart:
    """Approves a computer and decides what was handed over to this one."""

    SHOWN: tuple[str, ...] = ()

    async def _decide_differences(self, conflicts: Sequence[Any]) -> Optional[list[Any]]:
        """The handed-over entries to take over; None asks about each one as the screen does."""
        return None

    def _approval_dialog(self, sas: str, device: Mapping[str, Any]) -> Optional[ModalScreen[bool]]:
        """The dialog that compares the safety number; None uses the screen's own."""
        return None

    def _say_left_out(self, result: Any) -> bool:
        """Say what an approval did not hand over; False leaves it to the screen."""
        return False

    def _adding_refused(self, exc: BaseException) -> bool:
        """Say why adding this computer was refused; False for any other failure."""
        return False
