"""Yes/no confirmation before a power action that interrupts a server.

Stopping, shutting down, powering off and rebooting take a server's services
down, so the provider managers ask first. The question is a plain yes/no:
typing the name back stays reserved for actions that destroy data (delete,
terminate), which use :class:`ConfirmActionScreen`.

:class:`PowerActionText` holds what a manager tells the user about each power
action, so every notice names the server the same way.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional, Tuple

from textual.app import ComposeResult
from textual.binding import Binding
from textual.content import Content
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from servonaut.i18n import tr
from servonaut.screens._button_keys import ButtonKeysMixin
from servonaut.utils.markup import literal, message_content
from servonaut.widgets.action_button import action_label
from servonaut.widgets.dialogs import (
    DialogActions,
    DialogBody,
    DialogFrame,
    DialogNotificationSpace,
)


# Keyed by the action the callers pass: button words, title and question.
_WORDING: dict[str, tuple[str, str, str]] = {
    "Start": (
        tr("Start"),
        tr("Start server"),
        tr("Start [bold]{server}[/bold] ({provider})?", server="${server}", provider="${provider}"),
    ),
    "Stop": (
        tr("Stop"),
        tr("Stop server"),
        tr("Stop [bold]{server}[/bold] ({provider})?", server="${server}", provider="${provider}"),
    ),
    "Reboot": (
        tr("Reboot"),
        tr("Reboot server"),
        tr("Reboot [bold]{server}[/bold] ({provider})?", server="${server}", provider="${provider}"),
    ),
    "Shut down": (
        tr("Shut down"),
        tr("Shut down server"),
        tr("Shut down [bold]{server}[/bold] ({provider})?", server="${server}", provider="${provider}"),
    ),
    "Power off": (
        tr("Power off"),
        tr("Power off server"),
        tr("Power off [bold]{server}[/bold] ({provider})?", server="${server}", provider="${provider}"),
    ),
    "Software reset": (
        tr("Software reset"),
        tr("Software reset server"),
        tr(
            "Software reset [bold]{server}[/bold] ({provider})?",
            server="${server}",
            provider="${provider}",
        ),
    ),
}

# Keyed by the status-line verb the callers pass.
_PROGRESS: dict[str, Callable[[str], str]] = {
    "Starting": lambda server: tr("Starting {server}…", server=server),
    "Stopping": lambda server: tr("Stopping {server}…", server=server),
    "Rebooting": lambda server: tr("Rebooting {server}…", server=server),
    "Shutting down": lambda server: tr("Shutting down {server}…", server=server),
    "Powering off": lambda server: tr("Powering off {server}…", server=server),
}


def _wording(action: str) -> tuple[str, str, str]:
    """The words for *action*; one not listed is shown as passed."""
    known = _WORDING.get(action)
    if known is not None:
        return known
    return (
        action,
        tr("{action} server", action=action),
        tr(
            "{action} [bold]{server}[/bold] ({provider})?",
            action="${action}",
            server="${server}",
            provider="${provider}",
        ),
    )


@dataclass(frozen=True)
class PowerActionText:
    """What the user reads about one power action, in plain words.

    Every message names the server by the name its table row shows (a
    demo-mode stand-in stays a stand-in, an unnamed server shows the id the
    table shows). ``{server}`` marks where that name goes. The texts are
    translations, so a stray brace in one must not raise.

    Attributes:
        in_progress: Status-line verb while the action runs, e.g. ``"Rebooting"``.
        done: Notice once the provider accepted the action, e.g.
            ``"Reboot sent to {server}."``.
        failed: Start of the notice when the provider refused it, e.g.
            ``"Could not reboot {server}"``; the reason follows a colon.
    """

    in_progress: str
    done: str
    failed: str

    def done_message(self, server: str) -> str:
        """The notice for an action the provider accepted."""
        return self.done.replace("{server}", server)

    def failed_message(self, server: str, reason: str) -> str:
        """The notice for an action the provider refused, with its *reason*."""
        return f'{self.failed.replace("{server}", server)}: {reason}'


class PowerActionConfirmModal(ButtonKeysMixin, ModalScreen[bool]):
    """Ask whether to run a disruptive power action on one server.

    Dismisses with ``True`` only when the action button is pressed. "No" has
    the focus when the modal opens, so a stray Enter cancels.
    """

    BINDINGS = [
        Binding("escape", "cancel", tr("Cancel"), show=True),
        # The key confirms; focus stays on "No" so a stray Enter still cancels.
        Binding("y", "press_button('btn_power_confirm_yes')", tr("Confirm"), show=False),
    ]

    # Textual focuses this as soon as the modal is composed, so "No" holds
    # the focus before the first key can arrive.
    AUTO_FOCUS = "#btn_power_confirm_no"

    def __init__(
        self,
        *,
        action: str,
        server_name: str,
        provider: str,
        consequence: str,
    ) -> None:
        """Initialise the modal.

        Args:
            action: Button label and verb, e.g. ``"Power off"``.
            server_name: Name shown for the server (the row's, so a
                demo-mode placeholder stays a placeholder).
            provider: Provider label, e.g. ``"Hetzner Cloud"``.
            consequence: One sentence on what the user will notice.
        """
        super().__init__(classes="dialog-screen")
        self._action = action
        self._server_name = server_name
        self._provider = provider
        self._consequence = consequence

    @property
    def message(self) -> Content:
        """The question; every interpolated value is shown literally."""
        question = message_content(
            _wording(self._action)[2],
            action=self._action,
            server=self._server_name,
            provider=self._provider,
        )
        return Content.assemble(question, "\n\n", literal(self._consequence))

    def compose(self) -> ComposeResult:
        button_words, title, _ = _wording(self._action)
        yield DialogNotificationSpace()
        yield DialogFrame(
            heading=Static(
                literal(title, "bold $text-warning"),
                id="power_confirm_title",
            ),
            body=DialogBody(Static(self.message, id="power_confirm_message")),
            actions=DialogActions(
                Button(tr("No"), id="btn_power_confirm_no"),
                Button(action_label(button_words, "y"), variant="warning", id="btn_power_confirm_yes"),
                id="power_confirm_buttons",
            ),
            id="power_confirm_container",
            size="compact",
            severity="warning",
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        self.dismiss(event.button.id == "btn_power_confirm_yes")

    def action_cancel(self) -> None:
        self.dismiss(False)


async def confirm_power_action(
    app: Any,
    *,
    action: str,
    server_name: str,
    provider: str,
    consequence: str,
) -> bool:
    """Show :class:`PowerActionConfirmModal` and wait for the answer.

    Must run inside a worker: ``push_screen_wait`` requires one in Textual 8.
    """
    confirmed = await app.push_screen_wait(
        PowerActionConfirmModal(
            action=action,
            server_name=server_name,
            provider=provider,
            consequence=consequence,
        )
    )
    return bool(confirmed)


async def confirm_and_run_power_action(
    app: Any,
    *,
    prompt: Optional[Tuple[str, str]],
    server_name: str,
    provider: str,
    in_progress_verb: str,
    set_status: Callable[[Content], None],
    run: Callable[[], Awaitable[None]],
    on_declined: Optional[Callable[[], None]] = None,
) -> bool:
    """Ask before a power action that interrupts a server, then run it.

    The flow the provider managers share: the yes/no question when the
    action is disruptive, a progress line in the manager's status bar, then
    the action itself. Must run inside a worker (see
    :func:`confirm_power_action`).

    Args:
        app: The running app.
        prompt: ``(verb, consequence)`` for a disruptive action, or ``None``
            for one that runs without asking (starting a server).
        server_name: Name shown for the server, taken from the table row so
            a demo-mode placeholder stays a placeholder.
        provider: Provider label shown in the question.
        in_progress_verb: Status-line verb, e.g. ``"Stopping"``.
        set_status: Writes the manager's status line.
        run: Performs the action once confirmed.
        on_declined: Called when the user answers no.

    Returns:
        ``False`` when the user declined, ``True`` once ``run`` finished.
    """
    if prompt is not None:
        action, consequence = prompt
        confirmed = await confirm_power_action(
            app, action=action, server_name=server_name,
            provider=provider, consequence=consequence,
        )
        if not confirmed:
            if on_declined is not None:
                on_declined()
            return False
    progress = _PROGRESS.get(in_progress_verb)
    line = progress(server_name) if progress else f"{in_progress_verb} {server_name}…"
    set_status(literal(line, "dim"))
    await run()
    return True
