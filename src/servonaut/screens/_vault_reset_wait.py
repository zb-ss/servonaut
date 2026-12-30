"""The one wait for the e-mail of an identity reset, owned by the app.

It outlives the Vault screen, which only shows that it waits.  Screens that are
open hear of it through ``reset_wait_changed`` and ``reset_wait_ended``.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from servonaut.i18n import tr
from servonaut.screens._vault_command_words import failure_words
from servonaut.services.vault import reset_wait

#: Its own worker group, so that no other work of the app cancels it.
GROUP = "vault_reset_wait"
_ATTR = "_vault_reset_wait"
#: The wait was ended from outside: sign-out, or a new service for a new sign-in.
ABANDONED = "abandoned"
#: The endings whose sentence says to recover with the new key.
NEW_KEY_ENDINGS = (reset_wait.NOT_VERIFIED, reset_wait.NOT_SAVED, reset_wait.DEVICE_GONE)


class _Wait:
    def __init__(self, service: Any) -> None:
        self.service = service
        self.worker: Any = None
        self.done = self.trouble = False


def _current(app: Any) -> _Wait | None:
    found = getattr(app, _ATTR, None)
    return found if isinstance(found, _Wait) and not found.done else None


def running(app: Any) -> bool:
    return _current(app) is not None


def troubled(app: Any) -> bool:
    """Whether the last polls failed, so the reset cannot be checked right now."""
    wait = _current(app)
    return wait is not None and wait.trouble


def start(
    app: Any, service: Any, *, poll: Callable[[], Awaitable[Any]], delay: Callable[[int], float],
) -> None:
    """Start the wait unless one runs already."""
    if running(app):
        return
    wait = _Wait(service)
    setattr(app, _ATTR, wait)
    wait.worker = app.run_worker(
        _run(app, wait, poll, delay), group=GROUP, exclusive=False, exit_on_error=False)


def stop(app: Any) -> None:
    """End the wait and forget the keys it held: the sign-in they belong to is over.

    Not for an app that closes: it says nothing then, and the worker is cancelled.
    """
    wait = _current(app)
    if wait is None:
        return
    wait.done = True
    wait.worker.cancel()
    abandon = getattr(wait.service, "abandon_identity_reset", None)
    if callable(abandon):
        abandon()
    answer = {"state": ABANDONED}
    app.notify(outcome_sentence(app, answer), severity="warning", markup=False)
    _tell(app, "reset_wait_ended", answer)


def outcome_sentence(app: Any, answer: Mapping[str, Any], *, on_screen: bool = False) -> str:
    """What became of the reset, where the wait did not just end quietly.

    *on_screen* words it for the Vault screen itself.
    """
    state = answer.get("state")
    if state == ABANDONED:
        return tr("Your reset still waits, but this computer no longer holds its keys. After the e-mail, choose "
                  "Recover and enter your new recovery key.")
    if state == reset_wait.NOT_VERIFIED:
        return tr("The reset was confirmed, but its new identity could not be verified on this computer. Choose "
                  "Recover and enter your new recovery key.")
    if state == reset_wait.NOT_SAVED:
        return tr("The reset was confirmed, but the new identity could not be saved on this computer: {reason}. "
                  "Choose Recover and enter your new recovery key.",
                  reason=failure_words(app, answer["error"]).rstrip("."))
    if state in ("confirmed", "saved_already"):
        return tr("Your new vault identity is saved on this computer.")
    if state == reset_wait.OVER:
        return tr("The reset is over: it was cancelled, expired or replaced.")
    if state == reset_wait.EXPIRED_UNREAD and on_screen:
        return tr("The time to confirm the reset has passed. Choose Refresh to see where it stands.")
    if state == reset_wait.EXPIRED_UNREAD:
        return tr("The time to confirm the reset has passed. Open Vault to see where it stands.")
    if state == reset_wait.DEVICE_GONE:
        return tr("The reset's device is no longer active. Choose Recover and enter your new recovery key.")
    return ""


def _tell(app: Any, hook: str, *given: Any) -> None:
    for screen in list(getattr(app, "screen_stack", ())):
        heard = getattr(screen, hook, None)
        if callable(heard):
            heard(*given)


async def _run(app: Any, wait: _Wait, poll: Callable[[], Awaitable[Any]], delay: Callable[[int], float]) -> None:
    def trouble(on: bool) -> None:
        wait.trouble = on
        _tell(app, "reset_wait_changed")

    try:
        answer: Mapping[str, Any] = await reset_wait.wait_for_reset(
            poll, delay=delay, trouble=trouble,
            waiting=lambda: getattr(wait.service, "identity_reset_waiting", True) is not False)
    finally:
        wait.done = True
    # A toast over the Vault screen words it as that screen does.
    sentence = outcome_sentence(app, answer, on_screen=callable(getattr(app.screen, "reset_wait_ended", None)))
    if sentence:
        saved = answer.get("state") in ("confirmed", "saved_already")
        app.notify(sentence, severity="information" if saved else "warning", markup=False)
    _tell(app, "reset_wait_ended", answer)
