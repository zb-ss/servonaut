"""The Vault screen's "Recover this vault" action."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from textual.widgets import DataTable

from servonaut.i18n import tr
from servonaut.screens._vault_command_words import as_sentence
from servonaut.screens._vault_questions import VaultQuestions
from servonaut.services.vault.app_update import needs_app_update
from servonaut.services.vault.display import rotation_summary, terminal_safe
from servonaut.services.vault.crypto import RecoveryKeyTextError
from servonaut.services.vault.errors import ESCROW_KEY_NOT_REGISTERED, NEWER_KEY_OLDER_VAULT, VaultUserError
from servonaut.services.vault.recovery_use import Recovered
from servonaut.services.vault.start_over import (
    ANOTHER_ADMIN, ESCROW, HELD_BY_MEMBER, is_closed, team_state,
)

# The service's states in which an owner holding the paper can use it.
_PAPER_HELPS = (ESCROW, ANOTHER_ADMIN, HELD_BY_MEMBER)
# A reason of the service that already begins by saying the recovery went through.
_SAYS_RECOVERED = "Recovered"  # not-ui: matches a service line
_RECOVER_AGAIN = "servonaut vault escrow recover"  # not-ui: matches a service sentence


#: Refusals that a key typed again can put right.
_TYPED_KEY_CODES = frozenset({
    "identity_recovery_key_typed", "format1_recovery_key_typed", "format2_recovery_key_typed",
    "recovery_key_unreadable", "recovery_key_wrong", "recovery_key_removed", "recovery_not_current",
})


def _key_refusal(exc: Exception) -> Optional[str]:
    """What was wrong with the typed key, "" where the service's own reason says it; else None.

    A sentence here means nothing was sent that another try would repeat.
    """
    if str(exc) == NEWER_KEY_OLDER_VAULT:
        return tr("This recovery key is newer than the vault appears to be, which should not happen. Nothing "
                  "was done with it.")
    code = getattr(exc, "code", None)
    if code == "recovery_not_current":
        return tr("This recovery key can't open this vault since the vault key was changed.")
    if code in _TYPED_KEY_CODES:
        return ""
    # A vault of the older format answers in terms of the value, not of the person.
    if str(exc) == ESCROW_KEY_NOT_REGISTERED:
        return tr("This recovery key doesn't belong to this vault, or it was removed.")
    if not isinstance(exc, RecoveryKeyTextError):
        return None
    if exc.wrong_kind:
        return tr("This is not a recovery key of this vault: its key starts with SVTR1-.")
    return tr("This is not a complete recovery key; check what you typed.")


class RecoverVaultPart:
    """Opens a team vault with its printed recovery key."""

    SHOWN: tuple[str, ...] = ("vault_recover_vault",)

    def _offers_recover_vault(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether recovering is offered: to a team vault's owner, where the paper leads on."""
        if not selected or selected.get("kind") != "team" or selected.get("my_role") != "owner":
            return False
        switch = self._format_switch()
        if not self._newer_on() or needs_app_update(selected, switch):
            return False
        if is_closed(selected, switch) and team_state(selected) in _PAPER_HELPS:
            return True
        waiting = getattr(self._service(), "recovery_waiting", None)
        return waiting is not None and waiting(str(selected.get("vault_id") or "")) is True

    def action_recover_vault(self) -> None:
        """Open the selected vault with its recovery key."""
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if not self._offers_recover_vault(selected):
            return
        vault_id = str(selected.get("vault_id") or "")
        self.run_worker(
            self._recover_vault(vault_id, self._vault_name(vault_id)), group="vault", exclusive=True)

    async def _recover_vault(self, vault_id: str, name: str) -> None:
        # Imported here: these screens import the Vault screen's module.
        from servonaut.screens.vault import VaultSecretPromptModal
        from servonaut.screens.vault_recover import VaultRecoveryNoticeModal

        service = self._service()
        if service is None or not vault_id:
            return
        try:
            async with self._busy(tr("Checking the vault…"), holds_screen=True):
                lines = await service.recovery_notice(vault_id)
        except Exception as exc:  # said before anything is typed
            self._status(self._not_recovered(exc))
            return
        if lines and not await self.app.push_screen_wait(VaultRecoveryNoticeModal(
                vault_name=lambda: self.scrub_text(name), lines=[self.app_sentence(line) for line in lines],
                show=self.scrub_text)):
            return
        typed, refusal, before = "", "", self._status_raw
        while True:
            printed = await self.app.push_screen_wait(VaultSecretPromptModal(
                tr("Recover “{vault}”", vault=self.scrub_text(name)),
                tr("Type the printed vault recovery key of this vault. It isn't your identity recovery key."),
                printed_key=True, value=typed, error=refusal,
            ))
            if not printed:
                if refusal:
                    self._status(before)
                return
            self._status("")  # what an earlier attempt said no longer holds
            try:
                async with self._busy(tr("Opening the vault with its recovery key…"), holds_screen=True) as work:
                    questions = VaultQuestions(self.app, vault_name=name, show=self.scrub_text, work=work)
                    result = await service.recover_escrow(
                        vault_id=vault_id, escrow_key=printed, ask=questions.ask)
            except Exception as exc:
                wrong = _key_refusal(exc)
                if wrong is not None:  # asked again, with what was typed still in the field
                    typed, refusal = printed, wrong or as_sentence(self.scrub_text(self.failure_reason(exc)))
                    continue
                said = self._not_recovered(exc)
                await self._reload_on(vault_id)  # what the recovery got to shows in the list
                self._status(said)
                return
            break
        await self._say_recovery(vault_id, name, result)

    def _not_recovered(self, exc: Exception) -> str:
        reason = self.scrub_text(self.failure_reason(exc))
        if isinstance(exc, VaultUserError):  # the service's own whole sentence
            return as_sentence(reason)
        return tr("The recovery did not finish ({reason}).", reason=reason)

    def _recovery_words(self, name: str, result: Any) -> list[str]:
        if not isinstance(result, Recovered):  # a vault of the older format: nothing more happens
            return [tr("You have access to “{vault}” again.", vault=self.scrub_text(name))]
        said = [self.scrub_text(self.app_sentence(note)) for note in result.get("notes") or ()]
        if result.get("vault_key_changed") is True:
            said.append(tr("Recovered."))
            rotated = result.get("rotation")
            rotated = dict(rotated) if isinstance(rotated, Mapping) else {}
            if rotated.get("earlier_change"):
                said.append(self.scrub_text(self.app_sentence(rotated["earlier_change"])))
            said.append(self.scrub_text(self.app_sentence(rotation_summary(rotated))))
            return said
        reason = str(result.get("reason") or "")
        if not reason.startswith(_SAYS_RECOVERED):
            said.append(tr("Recovered, but changing the vault key did not finish."))
        said.append(self.scrub_text(self.app_sentence(terminal_safe(reason))))
        if result.get("next"):
            said.append(tr("Choose Change vault key."))
        return said

    async def _reload_on(self, vault_id: str) -> None:
        """Read the list again and put the cursor back on the vault."""
        await self._load()
        row = next((i for i, v in enumerate(self._vaults) if v.get("vault_id") == vault_id), None)
        if row is not None and self._table_mode == "vaults":
            self.query_one("#vault_table", DataTable).move_cursor(row=row)

    async def _say_recovery(self, vault_id: str, name: str, result: Any) -> None:
        """What the recovery did, over the list as it is now, with the next step where one helps."""
        said = " ".join(self._recovery_words(name, result))
        recovered = result if isinstance(result, Recovered) else {}
        unchanged = isinstance(result, Recovered) and result.get("vault_key_changed") is not True
        await self._reload_on(vault_id)
        if recovered.get("recovery_keys_removed") and not unchanged:
            self._selected_vault_id = vault_id
            await self._load_recovery_keys(vault_id)
            self._status(said)
            self._name_next_step(tr("Next: New recovery key"))
            return
        self._status(said)
        if not unchanged:
            return
        if recovered.get("vault_key_changed") is None:  # nobody knows: what was said leaves it open
            if _RECOVER_AGAIN not in str(recovered.get("reason")):  # that names its own next step
                self._name_next_step(tr("Next: Refresh"))
        elif recovered.get("next"):
            self._name_next_step(tr("Next: Change vault key"))
        self.app.notify(
            tr("Changing the vault key did not finish. The reason is at the top of this screen."),
            severity="error", markup=False)
