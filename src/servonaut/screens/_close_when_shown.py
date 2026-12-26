"""Let a screen close itself from background work without closing another one.

Textual's ``dismiss()`` and ``pop_screen()`` remove whatever is on top, not the
screen that asks. A dialog can open over a screen at any moment (an agent's
question, say), so a screen that closes itself from a worker, a timer or after
an ``await`` uses :class:`CloseWhenShownMixin` instead.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import partial
from typing import Any, Optional


class CloseWhenShownMixin:
    """Close the screen now, or as soon as it is the top screen again.

    The result callback runs when the screen really closes, and only once. A
    screen that is removed before that closes nothing and leaves nothing behind.
    """

    _pending_close: Optional[Callable[[], Any]] = None

    def dismiss_when_shown(self, result: Any = None) -> None:
        """``dismiss(result)``, but never of a screen lying over this one."""
        self._pending_close = partial(self.dismiss, result)  # type: ignore[attr-defined]
        self._close_if_shown()

    def pop_when_shown(self) -> None:
        """``app.pop_screen()``, for a screen that is left without a result."""
        self._pending_close = self.app.pop_screen  # type: ignore[attr-defined]
        self._close_if_shown()

    def on_screen_resume(self) -> None:
        self._close_if_shown()

    def _close_if_shown(self) -> None:
        stack = self.app.screen_stack  # type: ignore[attr-defined]
        # The stack is empty while the app closes.
        if self._pending_close is not None and stack and stack[-1] is self:
            close, self._pending_close = self._pending_close, None
            close()
