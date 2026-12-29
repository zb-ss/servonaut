"""The Vault screen's key change of the newer format, with its questions."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from textual.widgets import Button, DataTable, Static

from servonaut.i18n import tr
from servonaut.screens._vault_questions import VaultQuestions
from servonaut.services.vault.display import rotation_summary, terminal_safe
from servonaut.services.vault.errors import vault_failure_reason
from servonaut.services.vault.team_vault_client import (
    VaultChangedMeanwhileError,
    VaultKeyChangeSuperseded,
    VaultKeyChangeUnknown,
    VaultRotationBlockedError,
)

# The service says these itself; matched so that nothing is said twice or left unsaid.
_NOT_CHANGED = "The vault key was not changed"  # not-ui: matches a service sentence
_UNDECIDED = "Nothing was decided about it."  # not-ui: matches a service sentence
_ALREADY_REMOVED = " already removed"  # not-ui: matches a service sentence


class KeyChangePart:
    """Changes a vault key and asks what only the person can decide."""

    SHOWN: tuple[str, ...] = ()

    def _confirm_key_change(self, selected: Mapping[str, Any]) -> bool:
        """Confirm the key change of the selected vault; False leaves it to the screen's own dialog."""
        return False

    def _vault_name(self, vault_id: str) -> str:
        """The name of the vault with this id, not yet prepared for display."""
        row = next((row for row in self._vaults if str(row.get("vault_id")) == vault_id), {})
        return terminal_safe(row.get("name") or tr("Unnamed vault"))

    async def _change_key(self, vault_id: str) -> bool:
        """Change the vault key and answer its questions; False leaves the change to the screen."""
        service = self._service()
        name = self._vault_name(vault_id)
        questions = None
        try:
            async with self._busy(tr("Changing the vault key…"), holds_screen=True) as work:
                questions = VaultQuestions(self.app, vault_name=name, show=self.scrub_text, work=work)
                result = await service.rotate(
                    vault_id=vault_id, ask=questions.ask, recovery_key=questions.returned)
        except Exception as exc:
            self._say_key_not_changed(exc, name, questions)
            return True
        self._status(rotation_summary(result))
        return True

    def _say_key_not_changed(self, exc: Exception, name: str, questions: Any) -> None:
        """Say what became of the vault key, and name the next step where one helps."""
        reason = vault_failure_reason(exc)
        # A removal made earlier wraps what stopped the change.
        stopped_by = (exc, exc.__cause__)
        removed = isinstance(exc, VaultRotationBlockedError) and _ALREADY_REMOVED in str(exc)
        left_alone = (
            isinstance(exc, VaultRotationBlockedError)
            and questions is not None and questions.declined and not questions.removing and not removed
        )
        next_step = None
        if any(isinstance(error, VaultKeyChangeUnknown) for error in stopped_by):
            self._say_key_outcome(reason)
            next_step = self._offer_refresh
        elif any(isinstance(error, VaultKeyChangeSuperseded) for error in stopped_by):
            self._say_key_outcome(reason)
        elif isinstance(exc, VaultChangedMeanwhileError):
            twice = tr("The vault key of “{vault}” was not changed: the vault changed while this ran, twice.",
                       vault=name)
            # Its own reason names what differed; the general one says nothing more.
            own = str(exc) != str(VaultChangedMeanwhileError())
            self._status(f"{twice} {reason if own else tr('Choose Change vault key to try again.')}")
            next_step = self._offer_key_change
        elif left_alone:
            self._status(tr(
                "Nothing was decided, so the vault key of “{vault}” was not changed. Nothing was sent.",
                vault=name))
            next_step = self._offer_key_change
        elif (isinstance(exc, VaultRotationBlockedError) and reason.startswith(_NOT_CHANGED)
              and reason.endswith(_UNDECIDED) and questions is not None and not questions.declined):
            # A typed key was asked for and not given: every try was used up.
            self._status(tr(
                "Three tries didn't give this recovery key's printed key, so the vault key of “{vault}” was not "
                "changed. Have the paper beside you, then choose Change vault key again.", vault=name))
            next_step = self._offer_key_change
        elif self._say_newer_refusal(exc):
            return
        else:
            # The reason can be long and name a command: it stays on the screen.
            said_already = reason.startswith(_NOT_CHANGED)
            self._status(reason if said_already else tr("The vault key was not changed ({reason}).", reason=reason))
            self.app.notify(
                tr("The vault key was not changed. The reason is at the top of this screen."),
                severity="error", markup=False,
            )
            if removed:
                next_step = self._offer_key_change
        self.query_one("#vault_status").scroll_visible(immediate=True)
        if next_step is not None:
            self.call_after_refresh(next_step)

    def _say_key_outcome(self, reason: str) -> None:
        """The service's own sentence, where "not changed" may not be true."""
        self._status(reason)
        self.app.notify(
            tr("What became of the vault key is at the top of this screen."), severity="warning", markup=False)

    def _offer_next(self, button_id: str, text: str) -> None:
        """Name the next step and move the focus there from the list."""
        step = self.query_one("#vault_next_step", Static)
        step.set_class(True, "-shown")
        step.update(text)
        button = self.query_one(f"#{button_id}", Button)
        # Focus that was moved elsewhere (the sidebar) stays.
        if button.focusable and (self.focused is None or isinstance(self.focused, DataTable)):
            button.focus(scroll_visible=False)
            self.call_after_refresh(self._reveal_focused_action)

    def _offer_refresh(self) -> None:
        self._offer_next("vault_refresh", tr("Next: Refresh"))

    def _offer_key_change(self) -> None:
        self._offer_next("vault_rotate", tr("Next: Change vault key"))

    def _grant_questions(self, vault_name: str = "") -> dict[str, Any]:
        """What "Process grants" passes on so that its key change can ask."""
        if not vault_name:
            selected = self._selected_vault() or {}
            vault_name = terminal_safe(selected.get("name") or tr("Unnamed vault"))
        questions = VaultQuestions(self.app, vault_name=vault_name, show=self.scrub_text, key_change=False)
        return {"key_change": questions.ask}
