"""What the Vault screen says about the newer format: notices, faults and waiting members."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from textual.content import Content


class NewerStatusPart:
    """Status sentences, facts and held actions that only the newer format has."""

    SHOWN: tuple[str, ...] = ()

    async def _newer_notice(self, service: Any, status: Any, line: str) -> str:
        """The status line of a load, with the notice that matters most in front."""
        return line

    def _newer_vault_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """Facts of the selected vault that only the newer format has."""
        return []

    def _newer_member_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """What is said under a selected member who can't be let in."""
        return []

    def _roster_status(self, text: str) -> str:
        """The status line of the member list."""
        return text

    def _apply_newer_state(self, idle: bool, state: str, selected: Optional[Mapping[str, Any]]) -> None:
        """Hold the actions that the newer format rules out."""

    def _newer_next_step(self, primary: Optional[str]) -> Optional[str]:
        """The "Next:" line of a notice; None keeps the screen's own."""
        return None

    def _reset_words(self) -> dict[str, Any]:
        """What the identity reset dialog is told about the newer format."""
        return {}

    def _say_newer_refusal(self, exc: BaseException) -> bool:
        """Say a refusal of the newer format in the screen's words; False for any other failure."""
        return False
