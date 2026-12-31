"""What the Vault screen offers next where the newer format has something to do."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from rich.cells import cell_len, set_cell_size
from textual.content import Content
from textual.css.query import NoMatches

from servonaut.i18n import tr, trc
from servonaut.screens._vault_blocked import state_word
from servonaut.services.vault.app_update import asks_wrongly, needs_app_update
from servonaut.services.vault.display import own_identity_reported, vault_allows
from servonaut.services.vault import onboarding
from servonaut.services.vault.removed_keys import live_keys
from servonaut.services.vault.role_limits import is_owner_or_admin
from servonaut.services.vault.start_over import ESCROW, is_closed, shows_newer_format, team_state, vault_state

RECOVER = "vault_recover_vault"
_GRANTS = "vault_grants"
_NEW_KEY = "vault_new_recovery_key"
_MEMBERS = "vault_roster"
#: Actions of the list of vaults that can be the next step of the vault under the cursor.
_LEADING = (RECOVER, _GRANTS, _NEW_KEY, "vault_rotate")


def nothing_left_to_confirm(runs: object) -> bool:
    """Whether a grant run looked at the vault and left no identity or member to be approved."""
    if not isinstance(runs, list) or not runs:
        return False
    for run in runs:
        if not isinstance(run, Mapping) or run.get("pending_confirmation") or run.get("vault_blocked"):
            return False
        approvals = run.get("identity_approvals")
        if run.get("vault_failed") or (isinstance(approvals, Mapping) and approvals.get("pending")):
            return False
    return True


class NextStepPart:
    """The next step of a vault: recover it, approve who it waits for, make it a recovery key."""

    SHOWN: tuple[str, ...] = ()

    _approval_waits: frozenset[str] = frozenset()
    #: Devices of this account that wait to be approved, by the last read that listed them.
    _waiting_devices: frozenset[str] = frozenset()
    #: The action that leads the inspector now, and where its row stands otherwise.
    _led_action: Optional[str] = None
    _row_homes: Optional[dict[str, int]] = None
    #: A recovery key changed: the list of vaults no longer says what is true.
    _vaults_stale = False
    #: The vault the last load moved the cursor to; it moves once, then stays with the person.
    _led_to: Optional[str] = None
    _title_width = 0

    def _recovers_next(self, vault: Optional[Mapping[str, Any]]) -> bool:
        """Whether recovering with the printed key is what to do with *vault*."""
        if vault is None or not self._offers_recover_vault(vault):
            return False
        switch = self._format_switch()
        # A vault that somebody else can still open has that way first; it keeps its sentence.
        return not is_closed(vault, switch) or team_state(vault) == ESCROW

    def _vault_next_action(self) -> Optional[str]:
        """The next step of the vault under the cursor, in the list of vaults only."""
        if self._table_mode != "vaults" or not self._newer_on():
            return None
        vault = self._selected_row(self._vaults)
        if self._recovers_next(vault):
            return RECOVER
        if vault is None:
            return None
        if str(vault.get("vault_id") or "") in self._approval_waits:
            return _GRANTS
        if self._leads_to_members(vault):
            return _MEMBERS
        return self._noted_action(vault)

    def _people_waiting(self, vault: Mapping[str, Any]) -> int:
        """How many wait for access to a team vault, told to who can let them in; else 0.

        The number is the one the list of vaults came with; nothing is read for it.
        """
        switch = self._format_switch()
        if not (
            vault.get("kind") == "team" and is_owner_or_admin(vault) and vault_allows(vault, "grant")
            and not needs_app_update(vault, switch) and not asks_wrongly(vault, switch)
            and not is_closed(vault, switch)
        ):
            return 0
        counts = vault.get("counts")
        waiting = counts.get("pending_recipients") if isinstance(counts, Mapping) else None
        return waiting if type(waiting) is int and waiting > 0 else 0

    def _leads_to_members(self, vault: Mapping[str, Any]) -> bool:
        """Whether looking at who waits is the next thing to do with *vault*."""
        vault_id = str(vault.get("vault_id") or "")
        note = self._newer_note
        return bool(
            self._new_waits(vault) and not self._device_waits()
            and not self._key_change_line(vault)
            and not (note is not None and note.due and note.vault_id == vault_id)
        )

    def _waits_seen(self) -> dict[str, int]:
        """By vault: how many waited when they were last looked at, kept for the session."""
        seen = getattr(self.app, "vault_waits_seen", None)
        if not isinstance(seen, dict):
            seen = self.app.vault_waits_seen = {}
        return seen

    def _new_waits(self, vault: Mapping[str, Any]) -> int:
        """How many wait that nobody has looked at yet: what is worth a sentence and a next step."""
        count = self._people_waiting(vault)
        return 0 if self._waits_seen().get(str(vault.get("vault_id") or "")) == count else count

    def _waits_looked_at(self, vault_id: str) -> None:
        """Who waits was seen and nobody can be let in now: the same number is not news again."""
        for vault in self._vaults:
            count = self._people_waiting(vault) if str(vault.get("vault_id") or "") == vault_id else 0
            if count:
                self._waits_seen()[vault_id] = count
                if self._newer_on():
                    self._renew_note()
                self._redraw_next_step()

    def _forget_changed_waits(self) -> None:
        """Called with a new list of vaults: another number is news again."""
        seen = self._waits_seen()
        for vault in self._vaults:
            vault_id = str(vault.get("vault_id") or "")
            if vault_id in seen and seen[vault_id] != self._people_waiting(vault):
                del seen[vault_id]

    def _noted_action(self, vault: Mapping[str, Any]) -> Optional[str]:
        """The action the status line's sentence about *vault* asks for."""
        note = self._newer_note
        if note is None or note.vault_id != str(vault.get("vault_id") or ""):
            return None
        if note.button not in _LEADING or (note.button == _NEW_KEY and not self._works(_NEW_KEY)):
            return None
        if note.button == _NEW_KEY and self._device_waits():
            return None  # somebody waits for that; a key can be made any time
        return note.button

    def _next_action_words(self, action: str) -> str:
        return {
            RECOVER: tr("Next: Recover this vault"), _GRANTS: tr("Next: Process grants"),
            _NEW_KEY: tr("Next: New recovery key"), "vault_rotate": tr("Next: Change vault key"),
            _MEMBERS: tr("Next: Members (m)"),
        }[action]

    def _note_waiting_devices(self, devices: object, *, keep: bool = False) -> None:
        """Remember who waits, from a list of devices that was read anyway."""
        waiting = frozenset(
            str(device.get("device_id") or "") for device in (devices if isinstance(devices, list) else [])
            if isinstance(device, Mapping) and device.get("status") == "pending"
        )
        self._waiting_devices = waiting | self._waiting_devices if keep else waiting

    def _device_waits(self) -> bool:
        return bool(self._waiting_devices) and self._identity_state == "ready" and self._newer_on()

    def _keyless(self, vault: Mapping[str, Any]) -> bool:
        """Whether an owner's team vault of the newer format lists no recovery key at all."""
        return (
            self._newer_on() and vault.get("kind") == "team" and vault.get("my_role") == "owner"
            and isinstance(vault.get("my_grant"), Mapping) and isinstance(vault.get("escrow"), list)
            and shows_newer_format(vault) and not live_keys(vault)
        )

    def _lead_vault(self, noted: Optional[str]) -> Optional[str]:
        """The vault the status line is about: one to recover, else the one *noted*."""
        recover = next((vault for vault in self._vaults if self._recovers_next(vault)), None)
        return str(recover.get("vault_id") or "") if recover is not None else noted

    def _go_to_lead(self, noted: Optional[str]) -> None:
        lead = self._lead_vault(noted) if self._newer_on() else None
        if lead is not None and lead != self._led_to:
            self._selected_vault_id = lead
        self._led_to = lead

    def _lead_row(self, action: Optional[str]) -> None:
        """Mark *action*'s button and put its row first in its group; the other rows go home."""
        if self._row_homes is None:
            rows = {button_id: self.query_one(f"#{button_id}").parent for button_id in _LEADING}
            self._row_homes = {button_id: row.parent.children.index(row) for button_id, row in rows.items()}
        if self._led_action not in (None, action):
            self.query_one(f"#{self._led_action}").remove_class("-next-action")
        self._led_action = action
        # Rows go home before one is moved up, so that each home is still where it was.
        for button_id in sorted(self._row_homes, key=lambda button_id: button_id == action):
            button = self.query_one(f"#{button_id}")
            row = button.parent
            group = row.parent
            at = group.children.index(row)
            target = 1 if button_id == action else self._row_homes[button_id]  # 0 is the heading
            if target < at:
                group.move_child(row, before=target)
            elif target > at:
                group.move_child(row, after=target)
        if action in _LEADING:  # a view's tab is marked for the open view only
            self.query_one(f"#{action}").add_class("-next-action")

    def _waits_for_approval(self, vault_id: str) -> None:
        """A read of the vault stopped because an identity waits to be approved."""
        self._approval_waits = self._approval_waits | {vault_id}
        self._redraw_next_step()

    def _read_went_through(self, vault_id: str) -> None:
        if vault_id in self._approval_waits:
            self._approval_waits = self._approval_waits - {vault_id}
            self._redraw_next_step()

    def _redraw_next_step(self) -> None:
        try:
            self._sync_facts()
            self._apply_roles()
        except NoMatches:
            return  # the screen is closing

    def _state_of(self, vault: Mapping[str, Any]) -> str:
        if str(vault.get("vault_id") or "") in self._approval_waits:
            return trc("vault state", "waits for your approval")
        return state_word(vault_state(vault, self._format_switch(), faults=self._newer_on()), newer=self._newer_on())

    def _one_line_vault(self) -> bool:
        """Whether the list of vaults has one line for the selected vault: the newer format, narrow."""
        return self._newer_on() and self.has_class("-content-narrow")

    def _vault_title(self, name: str, state: str) -> Content:
        """Name and state on one line; the name gives way, the state never."""
        said = f" · {state}"
        width = self.query_one("#vault_inspector_facts").content_region.width
        self._title_width = width
        room = width - cell_len(said)
        if width and cell_len(name) > room:
            name = set_cell_size(name, max(room - 1, 0)).rstrip() + "…"
        return Content.assemble((name, "bold"), said)

    def _fit_vault_title(self) -> None:
        """Cut the name again once the line has another width."""
        try:
            width = self.query_one("#vault_inspector_facts").content_region.width
            if self._table_mode == "vaults" and self._one_line_vault() and width != self._title_width:
                self._sync_facts()
        except NoMatches:
            return  # the screen is closing

    def _nothing_more_urgent(self) -> bool:
        """Whether no vault is blocked, waits for an approval or needs its key changed."""
        return (
            self._identity_action is None
            # Only listed vaults: a wait of one that is gone says nothing any more.
            and not any(str(vault.get("vault_id") or "") in self._approval_waits for vault in self._vaults)
            and not onboarding.blocking_vaults(self._vaults, self._identity_status, self._format_switch())
            and not any(self._key_change_line(vault) for vault in self._vaults)
        )

    def _reported_in(self, vault: Mapping[str, Any]) -> bool:
        """Whether the reader's own identity is known to be reported, as far as *vault* and the status say."""
        remote = self._identity_status.get("remote")
        identity = remote.get("identity") if isinstance(remote, Mapping) else None
        identity = identity if isinstance(identity, Mapping) else {}
        return own_identity_reported(vault, identity.get("user_id"), identity.get("trust_status"))

    def _no_key_sentence(self, name: str) -> str:
        return tr("“{vault}” has no recovery key: if every owner and admin loses access, nobody can open it "
                  "again.", vault=name)

    def _owed_notice(self, code: str, vault: Mapping[str, Any], name: str, key: str) -> Optional[tuple[str, str]]:
        """What the service's note *code* about a team vault asks for, and the button that does it."""
        if code == "owed":
            sentence = self._no_key_sentence(name) if not live_keys(vault) else tr(
                "This computer can't confirm that any recovery key opens “{vault}”.", vault=name)
            return sentence, "vault_new_recovery_key"
        if code == "not_changed":
            return tr("The key of “{vault}” wasn't changed yet after its recovery. Choose Change vault key.",
                      vault=name), "vault_rotate"
        if code == "half":
            return tr("It isn't certain yet that a recovery key of “{vault}” opens it (ID {key}). Choose Process "
                      "grants.", vault=name, key=key), _GRANTS
        if code == "not_unasked":
            return tr("A recovery key of “{vault}” can't open it until you confirm it (ID {key}). Choose Change "
                      "vault key.", vault=name, key=key), "vault_rotate"
        if code == "changed":
            return tr("A recovery key of “{vault}” doesn't match the printed one, so the printed key can't open it "
                      "(ID {key}). Choose Change vault key.", vault=name, key=key), "vault_rotate"
        if code == "waits":
            if self._reported_in(vault):
                return tr("A recovery key of “{vault}” waits (ID {key}): your vault identity was reported "
                          "compromised. Reset it to get a new one.", vault=name, key=key), ""
            return tr("A recovery key of “{vault}” kept on this computer waits (ID {key}): the service lists your "
                      "vault identity as one that may not be given a key.", vault=name, key=key), ""
        if code == "unfinished":
            return tr("A recovery key of “{vault}” doesn't seem to have been finished (ID {key}). Choose New "
                      "recovery key: it asks about this one, then makes a new one.",
                      vault=name, key=key), "vault_new_recovery_key"
        return None
