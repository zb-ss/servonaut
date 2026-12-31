"""What the Vault screen says about the newer format: notices, faults and waiting members."""
from __future__ import annotations

import inspect
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional

from textual.content import Content
from textual.css.query import NoMatches
from textual.widgets import Button

from servonaut.i18n import tr, trc, trn
from servonaut.screens._vault_blocked import installation_sentence, service_fault_sentence
from servonaut.services import format2_switch
from servonaut.services.vault.app_update import asks_wrongly
from servonaut.services.vault.display import roster_status
from servonaut.services.vault.errors import CONTACT_URL, refusal_code
from servonaut.services.vault.own_keys import OwnKeysState
from servonaut.services.vault.removed_keys import short_id
from servonaut.services.vault.start_over import shows_newer_format, vault_state
from servonaut.widgets.action_button import ActionButton
from servonaut.utils.markup import literal

logger = logging.getLogger(__name__)

_AWAITING_UPDATE = "awaiting_update"
# Members who hold access, or never get it: nobody waits to let them in.
_NOT_WAITING = frozenset({"granted", "not_eligible"})
# A reminder the service gives only once: it is kept while the screen lives.
_SAID_ONCE = "listed_unwanted"


def exposed_sentence(personal_opens: bool) -> str:
    """What an identity that an older app was given can't do, and what a reset would cost."""
    said = tr(
        "This vault identity was handed to an older Servonaut when a computer was added. Your vaults open "
        "as before. To upgrade a vault, or to change one that uses stronger encryption, the identity has to "
        "be reset first.")
    if not personal_opens:
        return said
    warning = tr("A reset makes what is in your personal vault unreadable: save it elsewhere before.")
    return f"{said} {warning}"


@dataclass(frozen=True)
class _Notice:
    """The one thing that comes before the usual status line."""

    #: The identity state at the top right; ``None`` keeps the usual one.
    label: Optional[str]
    sentence: str
    #: The button of the next step; empty when no button helps.
    button: str = ""
    #: The vault the sentence is about, where it names one.
    vault_id: Optional[str] = None
    #: Whether it asks for a key change that is due, which comes before letting anybody in.
    due: bool = False


def _keys_alarm_sentence() -> str:
    return tr(
        "The service holds encryption keys for you that this computer did not make. Nothing new will be "
        "encrypted with them. Your existing vaults still open. Contact support at {url}.", url=CONTACT_URL)


#: Actions on an SSH key or item, which the list of recovery keys has none of.
_ITEM_ACTIONS = ("vault_reveal", "vault_rename_key", "vault_delete_key", "vault_bind_key")


class NewerStatusPart:
    """Status sentences, facts and held actions that only the newer format has."""

    SHOWN: tuple[str, ...] = ()

    _newer_note: Optional[_Notice] = None
    _newer_own_keys: str = ""
    _newer_exposed: bool = False
    _newer_alarm: bool = False
    _newer_fingerprint: str = ""
    _newer_said_once: Optional[dict[tuple[str, str], str]] = None
    #: The reminders of the last reading.
    _newer_notes: tuple[tuple[str, str, str], ...] = ()

    async def _newer_notice(self, service: Any, status: Any, line: str) -> str:
        """The status line of a load, with the notice that matters most in front."""
        own = await self._ask_newer(service, "check_own_keys")
        if getattr(own, "state", None) is OwnKeysState.PUBLISHED and not self._listed_with_keys(status):
            # The keys went up just now: the numbers read before are no longer the current ones.
            self._own_numbers = await self._read_own_numbers(service, None)
        alarm = self._newer_alarm = getattr(own, "state", None) is OwnKeysState.ALARM
        self._newer_exposed = await self._ask_newer(service, "identity_exposed") is True
        notes = self._newer_notes = self._keep_notes(await self._ask_newer(service, "recovery_key_notes"))
        usable = self._newer_switch().usable()
        self._newer_own_keys = self._own_keys_word(getattr(own, "state", None), usable)
        self._newer_note = self._first_notice(alarm, notes, usable)
        self._newer_fingerprint = ""
        if self._newer_note is None:
            if any(self._recovers_next(vault) for vault in self._vaults):
                return self._without_fingerprint(status, line)  # the step comes first on the line
            return line
        rest = self._without_fingerprint(status, line)
        note = self._newer_note
        # A reset that is really due keeps its own words; no notice asks for one.
        if note.label is not None and self._identity_action != "vault_reset":
            self._identity_summary(note.label, self._identity_action)
        return " · ".join(part for part in (note.sentence, rest) if part)

    @staticmethod
    def _listed_with_keys(status: Any) -> bool:
        remote = status.get("remote") if isinstance(status, Mapping) else None
        identity = remote.get("identity") if isinstance(remote, Mapping) else None
        return isinstance(identity, Mapping) and bool(identity.get("keys_v2"))

    async def _note_after_change(self, service: Any) -> None:
        """Read the vaults again after a change, so that facts and next step follow at once."""
        vaults = await self._ask_newer(service, "list_vaults")
        if not isinstance(vaults, list):
            return
        self._vaults = await self._with_holder_names(service, [dict(row) for row in vaults])
        self._forget_changed_waits()
        if not self._newer_on():
            return
        self._newer_notes = self._keep_notes(await self._ask_newer(service, "recovery_key_notes"))
        self._renew_note()

    def _renew_note(self) -> None:
        """Choose the notice anew from what was last read, also in the line that stands."""
        old = self._newer_note
        note = self._newer_note = self._first_notice(
            self._newer_alarm, list(self._newer_notes), self._newer_switch().usable())
        if self._standing_status is not None:
            parts = self._standing_status.split(" · ")
            if old is not None and old.sentence in parts:
                parts.remove(old.sentence)
            self._standing_status = " · ".join([*([note.sentence] if note else []), *parts])
        label = note.label if note is not None else None
        if (label or (old is not None and old.label)) and self._identity_action != "vault_reset":
            self._identity_summary(label or tr("Identity available"), self._identity_action)

    async def _ask_newer(self, service: Any, method: str) -> Any:
        """A reading that is extra to the load: a failure is logged and says nothing."""
        target = getattr(service, method, None)
        if not callable(target):
            return None
        try:
            result = target()
            return await result if inspect.isawaitable(result) else result
        except Exception as exc:  # noqa: BLE001 - the vault list stands without it
            logger.debug("Vault status reading %s failed: %s", method, type(exc).__name__)
            return None

    def _newer_switch(self) -> format2_switch.Format2Switch:
        return self._format_switch() or format2_switch.release_switch()

    def _keep_notes(self, notes: Any) -> list[tuple[str, str, str]]:
        """``(vault id, key id, code)`` of the reminders that stand now."""
        now = [
            (str(note.get("vault_id") or ""), str(note.get("key") or ""), str(note.get("code") or ""))
            for note in (notes if isinstance(notes, list) else []) if isinstance(note, Mapping)
        ]
        kept = dict(self._newer_said_once or {})
        for vault_id, key, code in now:
            kept.pop((vault_id, key), None)
            if code == _SAID_ONCE:
                kept[(vault_id, key)] = code
        self._newer_said_once = kept
        once = [(vault_id, key, code) for (vault_id, key), code in kept.items()]
        return once + [note for note in now if note[2] != _SAID_ONCE]

    def forget_recovery_key_note(self, vault_id: str, key: str) -> None:
        """A kept reminder about a key that was removed here since."""
        (self._newer_said_once or {}).pop((vault_id, key), None)
        (self._newer_listed_again or {}).pop((vault_id, key), None)

    def _first_notice(
        self, alarm: bool, notes: list[tuple[str, str, str]], usable: bool,
    ) -> Optional[_Notice]:
        if alarm:
            return _Notice(tr("Keys need attention"), _keys_alarm_sentence())
        about_a_key = self._listed_again_notice() or self._unwanted_key_notice(notes)
        if about_a_key is None:
            faulty = next((vault for vault in self._vaults if self._asked_wrongly(vault)), None)
            if faulty is not None:
                # Said before the facts, which have no room for it on a small terminal.
                return _Notice(None, service_fault_sentence(faulty, self.scrub_text))
            if self._newer_exposed:
                return _Notice(tr("Reset needed for stronger encryption"), self._exposed_sentence())
            if not usable:
                return _Notice(tr("Identity available"), installation_sentence())
            about_a_key = self._recovery_key_owed(notes)
        if about_a_key is not None and about_a_key.due:
            return about_a_key
        # Somebody who waits comes before a recovery key.
        return self._waiting_notice() or about_a_key

    def _waiting_notice(self) -> Optional[_Notice]:
        """The first vault somebody waits for, unless its key has to be changed before."""
        for vault in self._vaults:
            count = self._new_waits(vault)
            if not count or self._key_change_line(vault):
                continue
            vault_id = str(vault.get("vault_id") or "")
            sentence = trn(
                "“{vault}”: {count} person waits for access. Open Members to see what is missing.",
                "“{vault}”: {count} people wait for access. Open Members to see what is missing.",
                count=count, vault=self._noted_vault_name(vault_id))
            return _Notice(None, sentence, vault_id=vault_id)
        return None

    def _recovery_key_owed(self, notes: list[tuple[str, str, str]]) -> Optional[_Notice]:
        """What a team vault still owes about its recovery keys; a missing key comes last."""
        rows = {str(vault.get("vault_id") or ""): vault for vault in self._vaults}
        for vault_id, key, code in notes:
            vault = rows.get(vault_id)
            if vault is None or vault.get("kind") != "team":
                continue
            said = self._owed_notice(code, vault, self._noted_vault_name(vault_id), self.scrub_text(short_id(key)))
            if said is not None:
                return _Notice(None, *said, vault_id, due=code == "not_changed")
        if not self._nothing_more_urgent():
            return None
        unwanted = getattr(self._service(), "recovery_key_unwanted", None)
        for vault_id, vault in rows.items():
            if self._keyless(vault) and not (callable(unwanted) and unwanted(vault_id) is True):
                name = self._noted_vault_name(vault_id)
                return _Notice(None, self._no_key_sentence(name), "vault_new_recovery_key", vault_id)
        return None

    def _exposed_sentence(self) -> str:
        switch = self._newer_switch()
        return exposed_sentence(any(
            vault.get("kind") == "personal" and vault_state(vault, switch, faults=True) == "open"
            for vault in self._vaults
        ))

    def _listed_again_notice(self) -> Optional[_Notice]:
        """A key removed here that a list showed again, of a vault that is still listed."""
        for (vault_id, key), (label, may_remove) in (self._newer_listed_again or {}).items():
            if self._noted_vault_name(vault_id) is None:
                continue
            return _Notice(
                tr("Recovery key needs attention"), self._listed_again_sentence(vault_id, key, label, may_remove),
                "vault_remove_recovery_key" if may_remove else "")
        return None

    def _unwanted_key_notice(self, notes: list[tuple[str, str, str]]) -> Optional[_Notice]:
        for vault_id, key, code in notes:
            name = self._noted_vault_name(vault_id)
            if code != _SAID_ONCE or name is None:
                continue
            return _Notice(tr("Recovery key needs attention"), tr(
                "You said that “{vault}” stays without a recovery key, but the service lists one (ID {key}). "
                "If you didn't make it, remove it.", vault=name, key=self.scrub_text(short_id(key))),
                "vault_remove_recovery_key")
        return None

    def _noted_vault_name(self, vault_id: str) -> Optional[str]:
        """The listed vault's name as shown; ``None`` for a vault that is not listed."""
        for vault in self._vaults:
            if vault.get("vault_id") == vault_id:
                return self.scrub_text(vault.get("name") or tr("Unnamed vault"))
        return None

    def _without_fingerprint(self, status: Any, line: str) -> str:
        """Take the identity fingerprint out of *line*; the selected vault's facts hold it meanwhile."""
        fingerprint = getattr(status, "fingerprint", None)
        if fingerprint is None and isinstance(status, Mapping):
            fingerprint = status.get("fingerprint") or status.get("local_identity")
        if not fingerprint:
            return line
        said = tr("Identity fingerprint: {fingerprint}", fingerprint=fingerprint)
        parts = line.split(" · ")
        if said not in parts:
            return line
        parts.remove(said)
        self._newer_fingerprint = str(fingerprint)
        return " · ".join(parts)

    def _own_keys_word(self, state: Any, usable: bool) -> str:
        if not usable:
            return trc("own keys", "not possible on this installation")
        if state is OwnKeysState.PUBLISHED:
            return ""  # only what is missing is said
        # An exposed identity is never published: waiting would not help.
        if state in (OwnKeysState.NOT_PUBLISHED, OwnKeysState.UNAVAILABLE) and not self._newer_exposed:
            return trc("own keys", "waiting for the service")
        return ""

    def _asked_wrongly(self, vault: Optional[Mapping[str, Any]]) -> bool:
        return vault is not None and asks_wrongly(vault, self._newer_switch())

    def _encryption_word(self, row: Mapping[str, Any]) -> str:
        if shows_newer_format(row):
            return trc("vault encryption", "stronger")
        if self._offers_upgrade(row):
            return tr("standard. Stronger encryption is available (U).")
        return trc("vault encryption", "standard")

    def _newer_vault_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """Facts of the selected vault that only the newer format has."""
        facts = [self._fact(tr("Encryption"), self._encryption_word(row))]
        if self._keyless(row):
            facts.append(self._fact(tr("Recovery key"), trc("recovery key", "none")))
        if self._newer_own_keys:
            facts.append(self._fact(tr("Stronger encryption keys"), self._newer_own_keys))
        if self._newer_fingerprint:
            facts.append(self._private_fact(tr("Identity fingerprint"), self._newer_fingerprint))
        if self._asked_wrongly(row):
            facts += [Content(""), Content(service_fault_sentence(row, self.scrub_text))]
        return facts

    def _newer_member_facts(self, row: Mapping[str, Any]) -> list[Content]:
        """What is said under a selected member who can't be let in."""
        if roster_status(row) != _AWAITING_UPDATE:
            return []
        name = self.scrub_text(row.get("display_name") or row.get("user_id"))
        return [
            Content(""),
            literal(tr("{name} cannot open this vault until Servonaut is updated on their computer. There is "
                       "nothing to do for {name} here.", name=name)),
            literal(tr("After the update {name} shows as “Waiting for access”, and Process grants lets them in.",
                       name=name)),
        ]

    def _members_waiting(self) -> tuple[int, int]:
        """Of the loaded members: how many wait for an update, and how many wait at all."""
        states = [roster_status(row) for row in self._roster]
        return states.count(_AWAITING_UPDATE), sum(state not in _NOT_WAITING for state in states)

    def _roster_status(self, text: str) -> str:
        """The status line of the member list."""
        update, waiting = self._members_waiting()
        if not update:
            return text
        if update == waiting:
            return trn(
                "Members loaded. {count} member waits for an update of Servonaut: nobody can be let in now.",
                "Members loaded. {count} members wait for an update of Servonaut: nobody can be let in now.",
                count=update)
        said = trn(
            "Members loaded. {count} member waits for an update of Servonaut.",
            "Members loaded. {count} members wait for an update of Servonaut.",
            count=update)
        return f"{said} {text}"

    def _nobody_can_be_let_in(self) -> bool:
        """Whether every member the open list waits for has to update first."""
        if self._table_mode != "roster":
            return False
        update, waiting = self._members_waiting()
        return bool(update) and update == waiting

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        """The key of a held Process grants goes with its button."""
        if action == "grants" and self._newer_on() and self._nobody_can_be_let_in():
            return False
        if action == "reveal" and self._holds_item_actions():
            return False
        return super().check_action(action, parameters)

    def _apply_newer_state(self, idle: bool, state: str, selected: Optional[Mapping[str, Any]]) -> None:
        """Hold the actions that the newer format rules out."""
        from servonaut.screens.vault import _ACTIONS_NEEDING_THE_VAULT_KEY

        try:
            if self._asked_wrongly(selected):
                # Its keys go out of the footer the same way as for a vault that needs an update.
                self._selected_needs_update = True
                for button_id in _ACTIONS_NEEDING_THE_VAULT_KEY:
                    self.query_one(f"#{button_id}", Button).disabled = True
            if self._nobody_can_be_let_in():
                self.query_one("#vault_grants", Button).disabled = True
            self._mark_way_to_the_keys()
            if self._holds_item_actions():
                for button_id in _ITEM_ACTIONS:
                    self.query_one(f"#{button_id}", Button).disabled = True
        except NoMatches:
            return  # the screen is closing

    def _works(self, button_id: str) -> bool:
        """Whether the part that owns a button has it working."""
        return any(button_id in part.__dict__.get("SHOWN", ()) for part in type(self).__mro__)

    def _newer_next_step(self, primary: Optional[str]) -> Optional[str]:
        """The "Next:" line of a notice; None keeps the screen's own."""
        step = self._recovery_next_step()
        if step is not None:
            return step
        if primary is not None and primary == self._vault_next_action():
            return self._next_action_words(primary)
        if self._device_waits() and self._vault_next_action() is None:
            if primary is not None or self._table_mode == "devices":
                return None
            return tr("Next: Approve device in Devices")
        return {
            "vault_recovery_keys": tr("Next: Recovery keys"),
            "vault_new_recovery_key": tr("Next: New recovery key"),
            "vault_remove_recovery_key": tr("Next: Remove key"),
        }.get(self._notice_button())

    def _notice_button(self) -> Optional[str]:
        """The button in view that the standing notice leads to; None where none helps."""
        note = self._newer_note
        led = self._vault_next_action()
        if led is not None and self._identity_state == "ready":
            return led
        if self._device_waits():
            return None
        if note is None or not note.button or self._identity_state != "ready" or not self._works(note.button):
            return None
        # The key buttons are in their own view only: elsewhere the way there is the next step.
        if self._table_mode != "recovery_keys":
            return "vault_recovery_keys"
        offers = {
            "vault_new_recovery_key": self._offers_new_recovery_key,
            "vault_remove_recovery_key": self._offers_remove_recovery_key,
        }.get(note.button)
        return note.button if offers is None or offers(self._selected_vault()) else None

    def _mark_way_to_the_keys(self) -> None:
        """Mark the recovery key view while it is the next step."""
        marked = self._identity_action is None and self._notice_button() == "vault_recovery_keys"
        tab = self.query_one("#vault_recovery_keys", ActionButton)
        tab.set_class(marked, "-next-action")
        tab.set_role("primary" if marked else "default")
        waits = (self._identity_action is None and self._device_waits()
                 and self._vault_next_action() is None and self._table_mode != "devices")
        devices = self.query_one("#vault_devices", ActionButton)
        devices.set_class(waits, "-next-action")
        devices.set_role("primary" if waits else "default")

    def _reset_words(self) -> dict[str, Any]:
        """What the identity reset dialog is told about the newer format."""
        return {"exposed": True} if self._newer_exposed else {}

    def _say_newer_refusal(self, exc: BaseException) -> bool:
        """Say a refusal of the newer format in the screen's words; False for any other failure."""
        sentence = self._refusal_sentence(refusal_code(exc))
        if sentence is None:
            return False
        self._status(sentence)
        self.app.notify(sentence, severity="error", markup=False)
        return True

    def _refusal_sentence(self, code: Optional[str]) -> Optional[str]:
        if code in ("keys_vanished", "keys_changed"):
            return _keys_alarm_sentence()
        if code == "kem_unavailable":
            return installation_sentence()
        vault = self._selected_vault()
        if vault is None:
            return None
        if code in ("server_fault", "format_label"):
            return service_fault_sentence(vault, self.scrub_text)
        if code == "rolled_back":
            name = vault.get("name") or tr("Unnamed vault")
            return tr(
                "The service showed an older state of “{vault}” than this computer has already checked. Nothing "
                "was read or changed. If this does not go away, contact support at {url}.",
                url=CONTACT_URL, vault=self.scrub_text(name))
        return None
