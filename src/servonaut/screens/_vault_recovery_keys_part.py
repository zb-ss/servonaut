"""The Vault screen's view of a vault's printed recovery keys."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import date
from typing import Any, Optional

from textual.content import Content
from textual.widgets import DataTable

from servonaut.i18n import tr, trc, trn
from servonaut.screens._vault_command_words import failure_words, said_words
from servonaut.screens._vault_questions import VaultQuestions
from servonaut.services.vault import recovery_setup
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.display import rotation_summary
from servonaut.services.vault.errors import CONTACT_URL, VaultUserError, done_before, key_change_of
from servonaut.services.vault.removed_keys import short_id
from servonaut.services.vault.team_vault_client import VaultKeyChangeSuperseded, VaultKeyChangeUnknown
from servonaut.utils.markup import cell, literal
from servonaut.utils.vault_demo import learn, learn_ids

_REMOVED_LISTED = "removed_listed"


def _label_of(row: Mapping[str, Any]) -> str:
    label = row.get("label")
    return label if isinstance(label, str) and label else tr("no readable label")


def _written_day(added: Any) -> str:
    """``4 Mar 2026`` for the service's timestamp; what it sent where that is none."""
    try:
        day = date.fromisoformat(str(added or "")[:10])
    except ValueError:
        return str(added or "")[:10] or "-"
    months = (
        trc("month", "Jan"), trc("month", "Feb"), trc("month", "Mar"), trc("month", "Apr"), trc("month", "May"),
        trc("month", "Jun"), trc("month", "Jul"), trc("month", "Aug"), trc("month", "Sep"), trc("month", "Oct"),
        trc("month", "Nov"), trc("month", "Dec"),
    )
    return tr("{day} {month} {year}", day=day.day, month=months[day.month - 1], year=day.year)


def not_made_sentence(
    app: Any, exc: Exception, shown: list[Any], questions: Any, scrub: Callable[[object], str], *, check: str,
) -> str:
    """What became of a key that was not made; *shown* holds the dialogs that showed one.

    *check* says where to look, for a failure that doesn't say itself what became of a shown key.
    What was done to other keys before is said as well.
    """
    said = _not_made(scrub(failure_words(app, exc)), exc, shown, questions, check=check)
    return " ".join([said, *(scrub(said_words(app, note)) for note in done_before(exc))])


def _not_made(reason: str, exc: Exception, shown: list[Any], questions: Any, *, check: str) -> str:
    if shown and shown[0].was_cancelled:
        return tr("No recovery key was made. The key that was shown is worthless.")
    if shown and not isinstance(exc, VaultUserError):
        return tr("Making the new recovery key failed ({reason}). {check}", reason=reason, check=check)
    # After the key was shown, and after a question, the service's sentence says what became of it.
    if shown or (questions is not None and questions.declined):
        return reason
    return tr("No recovery key was made. {reason}", reason=reason)


def made_sentence(app: Any, label: str, made: Any, *, vault: str, scrub: Callable[[object], str]) -> str:
    """What became of a new key; never "opens" for one that isn't listed as made.

    *vault* is the vault's name as it may be shown.
    """
    answer = made if isinstance(made, Mapping) else {}
    key = scrub(short_id(str(answer.get("escrow_id") or "")))
    named = {"label": scrub(label), "key": key}
    listed = answer.get("listed_as_made", True)  # the older format says nothing of it
    said = []
    if listed is None:
        said.append(tr("The service took the recovery key, but the vault could not be read afterwards. Refresh "
                       "to see whether it is listed."))
    elif listed is True:
        if answer.get("can_open_vault") is True:
            said.append(tr("Recovery key “{label}” ({key}) opens “{vault}” now.", vault=vault, **named))
        else:
            reason = scrub(answer.get("grant_error") or tr("the service didn't say why"))
            said.append(tr("Recovery key “{label}” ({key}) is registered but does not open the vault yet "
                           "({reason}). Process grants finishes it.", reason=reason, **named))
    # Otherwise the key was taken back or changed: the service's notes say which.
    said += made_notes(app, answer, scrub)
    if not said:
        said.append(tr("Recovery key “{label}” ({key}) is not listed as it was made: don't count on it.", **named))
    return " ".join(said)


def made_notes(app: Any, made: Any, scrub: Callable[[object], str]) -> list[str]:
    """What the service added to a new key: its notes and what it says of all the keys."""
    answer = made if isinstance(made, Mapping) else {}
    said = [scrub(said_words(app, note)) for note in answer.get("notes") or ()]
    if answer.get("recovery_keys_line"):
        said.append(scrub(said_words(app, answer["recovery_keys_line"])))
    return said


class RecoveryKeysPart:
    """Lists, makes and removes the recovery keys of the selected vault."""

    SHOWN: tuple[str, ...] = ("vault_recovery_keys", "vault_new_recovery_key", "vault_remove_recovery_key")

    #: Whether the service lets this person make and remove keys of the listed vault.
    _recovery_may_remove: bool = False
    #: Removed here and listed again, learnt when a list was read: ``{(vault, key): (label, may remove)}``.
    _newer_listed_again: Optional[dict[tuple[str, str], tuple[str, bool]]] = None
    #: The next step of the view: the status line it belongs to and its words.
    _recovery_step: Optional[tuple[str, str, str]] = None

    def _offers_recovery_keys(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether the recovery key view is offered."""
        return True

    def _offers_new_recovery_key(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether a new recovery key can be made here: in its view, or where it is the next step."""
        if selected is None:
            return False
        if self._table_mode == "vaults":
            return self._noted_action(selected) == "vault_new_recovery_key"
        return (self._table_mode == "recovery_keys" and self._recovery_may_remove
                and recovery_setup.new_key_helps(selected))

    def _offers_remove_recovery_key(self, selected: Optional[Mapping[str, Any]]) -> bool:
        """Whether a recovery key can be removed here."""
        return (
            self._table_mode == "recovery_keys" and selected is not None and self._recovery_may_remove
            and self._selected_recovery_key() is not None
        )

    def _selected_recovery_key(self) -> Optional[Mapping[str, Any]]:
        if self._table_mode != "recovery_keys":
            return None
        return self._selected_row(self._recovery_keys)

    def _records_hint(self, view: str) -> str:
        """The line under the heading of a view."""
        if view == "recovery_keys":
            return tr("Printed keys that open this vault without a device. Each is shown once, when it is made.")
        return tr("Metadata only · values require Reveal confirmation.")

    def _holds_item_actions(self) -> bool:
        """Whether the table shows recovery keys, where "Delete key" would be read as the selected one."""
        return self._table_mode == "recovery_keys" and self._newer_on()

    # The list -------------------------------------------------------------

    def action_recovery_keys(self) -> None:
        """Open the recovery keys of the selected vault."""
        if not self._allows_identity_action("ready"):
            return
        selected = self._selected_vault()
        if selected is None:
            self.app.notify(tr("Select a vault first."), severity="warning", markup=False)
            return
        if self._refuse_without_access(selected) or not self._offers_recovery_keys(selected):
            return
        self._selected_vault_id = str(selected.get("vault_id") or "") or None
        self.run_worker(self._load_recovery_keys(self._selected_vault_id or ""), group="vault", exclusive=True)

    async def _load_recovery_keys(self, vault_id: str) -> None:
        service = self._service()
        if service is None or not vault_id:
            return
        try:
            async with self._busy(tr("Loading the vault's recovery keys…")):
                listed = await service.list_recovery_keys(vault_id=vault_id)
        except Exception as exc:
            self._report_vault_failure(
                lambda reason: tr("Could not load the recovery keys ({reason}).", reason=reason), exc)
            return
        if not self._load_is_current(vault_id):
            return
        self._show_recovery_keys(vault_id, listed)
        self._status(self._recovery_list_status(vault_id))
        self._offer_listed_again(vault_id)

    def _show_recovery_keys(self, vault_id: str, listed: Any) -> None:
        answer = listed if isinstance(listed, Mapping) else {}
        self._recovery_keys = [dict(row) for row in answer.get("recovery_keys") or () if isinstance(row, Mapping)]
        self._read_went_through(vault_id)
        self._recovery_may_remove = answer.get("may_remove") is True
        self._selected_vault_id = vault_id
        self._table_mode = "recovery_keys"
        self._note_listed_again(vault_id)
        self._render_recovery_keys()
        again = next(
            (i for i, row in enumerate(self._recovery_keys) if row.get("state_code") == _REMOVED_LISTED), None)
        if again is not None:
            self.query_one("#vault_table", DataTable).move_cursor(row=again)
        self._apply_action_state()

    def _note_listed_again(self, vault_id: str) -> None:
        """Keep, for the notice of a later load, which removed keys this list shows again."""
        kept = {key: value for key, value in (self._newer_listed_again or {}).items() if key[0] != vault_id}
        for row in self._recovery_keys:
            if row.get("state_code") == _REMOVED_LISTED:
                kept[(vault_id, str(row.get("escrow_id") or ""))] = (_label_of(row), self._recovery_may_remove)
        self._newer_listed_again = kept

    def _personal_limit(self) -> str:
        """What a personal vault's recovery keys cannot do, after what else is said of them."""
        vault = self._selected_vault()
        if vault is None or recovery_setup.new_key_helps(vault):
            return ""
        return tr("A recovery key can't open your personal vault after an identity reset yet. What brings it back "
                  "on a new computer is your identity recovery key.")

    def _recovery_list_status(self, vault_id: str) -> str:
        for (noted_vault, key), (label, may_remove) in (self._newer_listed_again or {}).items():
            if noted_vault == vault_id:
                return self._listed_again_sentence(vault_id, key, label, may_remove)
        rows = self._recovery_keys
        if not rows:
            said = [tr("This vault has no recovery key."), self._personal_limit()]
            return " ".join(filter(None, said))
        opens = sum(row.get("opens_current_vault_key") is True for row in rows)
        loaded = trn(
            "Recovery keys loaded. {count} of {total} opens the vault now.",
            "Recovery keys loaded. {count} of {total} open the vault now.",
            count=opens, total=len(rows))
        return " ".join(filter(None, [loaded, self._personal_limit()]))

    def _listed_again_sentence(self, vault_id: str, key: str, label: str, may_remove: bool) -> str:
        said = tr(
            "A recovery key you removed on this computer is listed again: “{label}” ({key}) of “{vault}”. The vault "
            "key is not changed and nothing is written to this vault until it is removed again.",
            label=self.scrub_text(label), key=self.scrub_text(short_id(key)),
            vault=self.scrub_text(self._vault_name(vault_id)))
        if may_remove:
            return said
        owner = tr("Ask the vault's owner to remove it again.")
        return f"{said} {owner}"

    def _offer_listed_again(self, vault_id: str) -> None:
        noted = (self._newer_listed_again or {}).items()
        if any(vault == vault_id and may_remove for (vault, _key), (_label, may_remove) in noted):
            self._name_next_step(tr("Next: Remove key"))

    def _name_next_step(self, text: str) -> None:
        """Name the next step of what the status line says now.

        The step is kept and offered for as long as that line stands: redrawing
        the table repaints the screen's own next step a moment later. The focus
        stays where it is, so the line stays in view on a small terminal and no
        button that removes something is one key away.
        """
        self._recovery_step = (self._table_mode, self._status_raw, text)
        self._apply_roles()

    def _recovery_next_step(self) -> Optional[str]:
        if self._recovery_step is None:
            return None
        view, said, text = self._recovery_step
        return text if (view, said) == (self._table_mode, self._status_raw) else None

    def _render_recovery_keys(self) -> None:
        """Fill the table with the loaded recovery keys."""
        self._records_heading("recovery_keys", len(self._recovery_keys), scoped=True)
        table = self.query_one("#vault_table", DataTable)
        table.clear(columns=True)
        table.add_columns(tr("Label"), tr("ID"), tr("Opens the vault now"), tr("Made"))
        for row in self._recovery_keys:
            table.add_row(
                cell(self.scrub_text(_label_of(row))),
                cell(self.scrub_text(short_id(str(row.get("escrow_id") or "")))),
                cell(self._opens_word(row)),
                cell(self.scrub_text(str(row.get("added") or "")[:10] or "-")),
            )

    @staticmethod
    def _opens_word(row: Mapping[str, Any]) -> str:
        if row.get("state_code") == _REMOVED_LISTED:
            return trc("recovery key", "Removed here, listed again")
        opens = row.get("opens_current_vault_key")
        if opens is True:
            return trc("recovery key", "Yes")
        if opens is False:
            return trc("recovery key", "No: not given the vault key")
        return trc("recovery key", "Not known")

    def _recovery_key_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """The selected recovery key as labelled facts."""
        code = row.get("state_code")
        state = {
            _REMOVED_LISTED: trc("recovery key", "removed here, listed again"),
            "unreadable": trc("recovery key", "cannot be read"),
        }.get(code)
        if state is None and row.get("opens_current_vault_key") is False:
            state = trc("recovery key", "does not open the vault yet")
        title = Content.styled(self.scrub_text(_label_of(row)), "bold")
        key = self.scrub_text(short_id(str(row.get("escrow_id") or "")))
        printed = tr("(the first 8 characters, as on the printed sheet)")
        facts = [
            title if state is None else Content.assemble(title, "  ", (state, "$text-warning")),
            self._fact(tr("ID"), f"{key} {printed}"),
            self._fact(tr("Opens the vault now"), self._opens_word(row)),
            # With the newer format on the date reads as the table beside it has it.
            self._fact(tr("Made"), str(row.get("added") or "")[:10] or "-" if self._newer_on()
                       else _written_day(row.get("added"))),
        ]
        details = self._recovery_key_details(row)
        if not self._recovery_may_remove:
            details.append(tr("Only the vault's owner makes and removes recovery keys."))
        if details:
            facts += [Content(""), *(literal(sentence) for sentence in details)]
        return facts

    def _recovery_key_details(self, row: Mapping[str, Any]) -> list[str]:
        """What this key's state means and what helps."""
        code, day = row.get("state_code"), self.scrub_text(row.get("day") or "")
        if code == _REMOVED_LISTED:
            said = [
                tr("You removed this key on this computer. It is listed again."),
                tr("Somebody put it back, or the service shows an older list. Until it is removed again the vault "
                   "key is not changed and nothing is written to this vault."),
            ]
            said.append(
                tr("Choose Remove key. If you did not expect this, report it at {url}.", url=CONTACT_URL)
                if self._recovery_may_remove else tr("Ask the vault's owner to remove it again."))
            return said
        if code == "removal_refused":
            return [tr("The service refused to remove this key on {day}. It still opens the vault. Choose Remove "
                       "key to try again.", day=day)]
        if code == "unreadable":
            return [tr("The service lists this key with a removal note that cannot be read, so it gets no vault "
                       "key.")]
        said = []
        if code in ("kept_after_removal", "kept_and_back"):
            said.append(tr("You kept it after a removal, on {day}.", day=day))
        if code in ("back", "kept_and_back"):
            said.append(tr("It was missing from the list before and is listed again."))
        if row.get("opens_current_vault_key") is False:
            said.append(tr("It was made, but Servonaut stopped before it got the vault key. Process grants "
                           "finishes it."))
        return said

    # A new key -------------------------------------------------------------

    def action_new_recovery_key(self) -> None:
        """Make a recovery key for the open vault."""
        if not self._allows_identity_action("ready"):
            return
        if not self._offers_new_recovery_key(self._selected_vault()):
            return
        self.run_worker(self._make_recovery_key(self._selected_vault_id or ""), group="vault", exclusive=True)

    async def _make_recovery_key(self, vault_id: str) -> None:
        from servonaut.screens import vault_recovery_keys as dialogs  # it builds on the screen's key dialog

        service = self._service()
        if service is None or not vault_id:
            return
        name = self._vault_name(vault_id)

        def vault() -> str:
            return self.scrub_text(name)

        label = await dialogs.answer_of(self.app, dialogs.VaultRecoveryLabelModal(vault))
        if label is None:
            return
        shown: list[Any] = []
        questions = None
        try:
            async with self._busy(tr("Checking the vault…"), holds_screen=True) as work:
                async def confirm(printed: str) -> bool:
                    key_id = getattr(printed, "short_id", "")
                    learn(self.app, "key", label)
                    learn_ids(self.app, key_id)
                    dialog = dialogs.NewRecoveryKeyModal(
                        printed, vault=vault, label=lambda: self.scrub_text(label),
                        key=lambda: self.scrub_text(key_id))
                    shown.append(dialog)
                    kept = await dialogs.answer_of(self.app, dialog) is True
                    if kept:
                        work.say(tr("Registering the recovery key…"))
                    return kept

                questions = VaultQuestions(
                    self.app, vault_name=name, show=self.scrub_text, work=work, key_change=False)
                made = await service.setup_escrow(
                    vault_id=vault_id, label=label, recovery_confirmation=confirm, ask=questions.ask, terminal=True)
        except Exception as exc:
            await self._after_recovery_change(vault_id, not_made_sentence(
                self.app, exc, shown, questions, self.scrub_text,
                check=tr("Look in the list whether it is there.")))
            return
        new_id = str(made.get("escrow_id") or "") if isinstance(made, Mapping) else ""
        learn_ids(self.app, new_id, short_id(new_id))
        await self._after_recovery_change(vault_id, made_sentence(
            self.app, label, made, vault=self.scrub_text(self._vault_name(vault_id)), scrub=self.scrub_text))

    async def _after_recovery_change(self, vault_id: str, said: str) -> Optional[list[dict[str, Any]]]:
        """Show the list as it is now, then what happened; None when the list can't be read."""
        self._vaults_stale = True
        rows = None
        try:
            async with self._busy(tr("Loading the vault's recovery keys…")):
                listed = await self._service().list_recovery_keys(vault_id=vault_id)
                if self._newer_on():  # without it, nothing is asked beyond the list of keys
                    await self._note_after_change(self._service())
        except Exception as exc:  # noqa: BLE001 - what happened is said all the same
            unread = tr("The list could not be read again ({reason}).",
                        reason=self.scrub_text(self.failure_reason(exc)))
            said = f"{said} {unread}"
        else:
            if self._load_is_current(vault_id):
                self._show_recovery_keys(vault_id, listed)
                rows = self._recovery_keys
        self._status(said)
        return rows

    # Removing one ----------------------------------------------------------

    def action_remove_recovery_key(self) -> None:
        """Remove the selected recovery key."""
        if not self._allows_identity_action("ready"):
            return
        if not self._offers_remove_recovery_key(self._selected_vault()):
            return
        row = dict(self._selected_recovery_key() or {})
        self.run_worker(
            self._remove_recovery_key(self._selected_vault_id or "", row), group="vault", exclusive=True)

    async def _remove_recovery_key(self, vault_id: str, row: Mapping[str, Any]) -> None:
        from servonaut.screens import vault_recovery_keys as dialogs  # it builds on the screen's key dialog

        service = self._service()
        escrow_id = str(row.get("escrow_id") or "")
        if service is None or not vault_id or not escrow_id:
            return
        name = self._vault_name(vault_id)
        named = {"label": self.scrub_text(_label_of(row)), "key": self.scrub_text(short_id(escrow_id))}
        opening = sum(
            other.get("opens_current_vault_key") is True and other.get("state_code") != _REMOVED_LISTED
            for other in self._recovery_keys if other.get("escrow_id") != escrow_id)
        others_shown = any(
            other.get("state_code") != _REMOVED_LISTED
            for other in self._recovery_keys if other.get("escrow_id") != escrow_id)
        confirmed: list[bool] = []
        failure: Optional[Exception] = None
        changed, next_step = "", None
        async with self._busy(tr("Checking the vault…"), holds_screen=True) as work:
            async def confirm(label: str, _short: str, others_stay: bool, asked_before: bool = False) -> bool:
                # The key as read just now, which can be another one than the table shows.
                read = {"label": label}
                named["label"] = self.scrub_text(_label_of(read))
                # A removal of these very keys was confirmed before, unless it means more by now.
                if not asked_before or (others_shown and not others_stay):
                    dialog = dialogs.RemoveRecoveryKeyScreen(
                        vault=lambda: self.scrub_text(name), label=lambda: self.scrub_text(_label_of(read)),
                        key=lambda: self.scrub_text(short_id(escrow_id)),
                        others=(opening or None) if others_stay else 0)
                    dialog.name_first(await self._first_recipients(vault_id))
                    if await dialogs.answer_of(self.app, dialog) is not True:
                        return False
                confirmed.append(True)
                work.say(tr("Removing the recovery key…"))
                return True

            try:
                removed = await service.remove_recovery_key(vault_id=vault_id, key=escrow_id, confirm=confirm)
            except Exception as exc:
                failure = exc
            else:
                if removed is None:
                    return
                changed, next_step = await self._change_key_after_removal(vault_id, name, named, removed, work)
        if failure is not None:
            await self._say_not_removed(vault_id, escrow_id, failure, bool(confirmed))
            return
        self.forget_recovery_key_note(vault_id, escrow_id)
        rows = await self._after_recovery_change(vault_id, changed)
        if next_step is not None:
            self._name_next_step(next_step)
        elif rows == [] and self._recovery_may_remove:
            none_left = tr("“{vault}” has no recovery key.", vault=self.scrub_text(name))
            self._status(f"{changed} {none_left}")
            self._name_next_step(tr("Next: New recovery key"))

    async def _change_key_after_removal(
        self, vault_id: str, name: str, named: Mapping[str, str], removed: Any, work: Any,
    ) -> tuple[str, Optional[str]]:
        """Change the vault key, which is what locks the removed key out; what to say and offer."""
        work.say(tr("Changing the vault key…"))
        next_step: Optional[str] = None
        questions = VaultQuestions(self.app, vault_name=name, show=self.scrub_text, work=work)
        try:
            result = await self._service().rotate(
                vault_id=vault_id, ask=questions.ask, recovery_key=questions.returned)
        except Exception as exc:
            reason = self.scrub_text(self.failure_reason(exc))
            # Another removal in the same run wraps what stopped the change.
            stopped_by = (exc, exc.__cause__)
            unknown = any(isinstance(error, VaultKeyChangeUnknown) for error in stopped_by)
            if unknown or any(isinstance(error, VaultKeyChangeSuperseded) for error in stopped_by):
                said = [tr("Recovery key “{label}” ({key}) was removed.", **named), reason]
                # Somebody else's change may still have given the removed key the vault key.
                next_step = tr("Next: Refresh") if unknown else tr("Next: Change vault key")
            elif key_change_of(exc) is KeyChange.SENT:
                said = [tr("Recovery key “{label}” ({key}) was removed.", **named),
                        tr("It is not known whether the vault key was changed ({reason}).", reason=reason)]
                next_step = tr("Next: Refresh")
            else:
                said = [tr("Recovery key “{label}” ({key}) was removed, but the vault key was not changed yet "
                           "({reason}).", reason=reason, **named)]
                next_step = tr("Next: Change vault key")
        else:
            said = [tr("Recovery key “{label}” ({key}) was removed.", **named),
                    self.scrub_text(self.app_sentence(rotation_summary(result)))]
        if isinstance(removed, Mapping) and removed.get("state_note"):
            said.append(self.scrub_text(self.app_sentence(removed["state_note"])))
        return " ".join(said), next_step

    async def _say_not_removed(self, vault_id: str, escrow_id: str, exc: Exception, confirmed: bool) -> None:
        """After a removal that stopped: the list says what became of the key, and so what helps."""
        reason = self.scrub_text(self.failure_reason(exc))
        if not confirmed:
            self._status(tr("The recovery key was not removed ({reason}).", reason=reason))
            return
        rows = await self._after_recovery_change(vault_id, reason)
        if rows is None:
            return
        row = next((row for row in rows if row.get("escrow_id") == escrow_id), None)
        if row is None:  # gone from the list: what is left is the change of the vault key
            self._name_next_step(tr("Next: Change vault key"))
        elif row.get("state_code") == _REMOVED_LISTED:
            self._name_next_step(tr("Next: Remove key"))
