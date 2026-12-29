"""How a worker of the Vault screen asks the person what a service call needs to know."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any, Optional


class VaultQuestions:
    """Answers the questions of one service call; one object lives for one call.

    Anything but a yes leaves things as they are.
    """

    declined = False  # some answer was not a yes
    asked = 0

    def __init__(
        self, app: Any, *, vault_name: str, show: Callable[[object], str], work: Optional[Any] = None,
    ) -> None:
        self._app = app
        self._vault_name = vault_name
        self._show = show
        self._work = work

    async def ask(self, question: Any) -> bool | str | None:
        """Answer a question of a key change; "not now" unless the person says otherwise."""
        self.asked += 1
        self.declined = True
        return None if question.removes_on_no or question.type_to_keep else False

    async def returned(self, question: Any) -> bool:
        """Whether a recovery key that is listed again is kept."""
        self.asked += 1
        self.declined = True
        return False
