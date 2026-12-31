"""Ask a person to approve the vault identities that keep a vault closed or untrusted on this computer."""
from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from .display import IdentityApprovalRequest, member_label, named_user
from .identity_approval import Shown, ShownNumber, listed_now, same_as_shown
from .reported_holder import reported_identity_ids
from .roster_pins import IdentityPinChangedError
from .safety_numbers import State, json_fields
from .team_vault_client import PendingIdentity, TeamVaultClient

Approval = Callable[[Mapping[str, Any], str, bool], bool | Awaitable[bool]]

_ROSTER_FIELDS = ("display_name", "name", "email", "role")


def outcome_entry(pending: PendingIdentity) -> dict[str, Any]:
    """The wire shape of one identity in a run's ``identity_approvals``."""
    entry = {
        "user_id": pending.user_id,
        "identity_id": pending.identity_id,
        "safety_number": pending.safety_number,
        "retired": pending.retired,
        "blocks_vault": pending.blocks_vault,
    }
    if pending.numbers is not None:  # the newer format is on
        entry.update(json_fields(pending.numbers))
        if pending.numbers.state is State.WRONG:
            entry["reason"] = pending.numbers.reason
    return entry


class RunAnswers:
    """What the person answered about vault identities in one run.

    An answer belongs to one user, one identity id AND the safety number that was shown:
    an id is chosen by the service, so a second response that lists other keys
    under the same id is a different question and is asked again.
    """

    def __init__(self) -> None:
        self._answers: dict[tuple[int, str, str], bool] = {}
        self._approved_in: set[tuple[str, int, str, str]] = set()

    def asked(self, user_id: int, identity_id: str, safety_number: str) -> bool:
        return (user_id, identity_id, safety_number) in self._answers

    def declined(self, user_id: int, identity_id: str, safety_number: str) -> bool:
        return self._answers.get((user_id, identity_id, safety_number)) is False

    def approved_in(self, vault_id: str, user_id: int, identity_id: str, safety_number: str) -> bool:
        """Whether the identity review of this vault approved exactly this user, identity and number."""
        return (vault_id, user_id, identity_id, safety_number) in self._approved_in

    def record(self, vault_id: str, user_id: int, identity_id: str, safety_number: str, approved: bool) -> None:
        self._answers[(user_id, identity_id, safety_number)] = approved
        if approved:
            self._approved_in.add((vault_id, user_id, identity_id, safety_number))


class IdentityReview:
    """Approve identities one at a time; a pin is written only for an answer of exactly ``True``."""

    def __init__(self, vaults: TeamVaultClient) -> None:
        self._vaults = vaults

    def _own_user_id(self) -> int | None:
        identity = getattr(getattr(self._vaults, "_identity_store", None), "identity", None)
        value = getattr(identity, "user_id", None)
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    @staticmethod
    def _roster_name(vault: Mapping[str, Any], user_id: int | None) -> str:
        """The roster's name of a user; empty when it gives none."""
        for row in vault.get("roster", []):
            if isinstance(row, Mapping) and row.get("user_id") == user_id:
                if any(str(row.get(key) or "").strip() for key in ("display_name", "name", "email")):
                    return member_label(row)
        return ""

    def _holder_name(self, vault: Mapping[str, Any], user_id: int | None) -> str:
        """The other holder of a disputed ID, by the name this computer knew first."""
        if user_id is None:
            return ""
        return named_user(
            self._vaults.roster.known_name(user_id) or "", self._roster_name(vault, user_id), user_id)

    def request_for(self, vault: Mapping[str, Any], pending: PendingIdentity) -> IdentityApprovalRequest:
        """The prompt subject: the roster's name for the same user id, else only the user id."""
        request = IdentityApprovalRequest(
            user_id=pending.user_id, retired=pending.retired, blocks_vault=pending.blocks_vault,
            is_own_account=self._own_user_id() == pending.user_id,
            reported=pending.identity_id in reported_identity_ids(vault), reported_grant=pending.reported,
            was_reported=pending.was_reported,
            replaced=pending.replaced,
            registered_again=pending.registered_again,
            seen_for=self._holder_name(vault, pending.seen_for),
            seen_for_self=pending.seen_for == pending.user_id,
            seen_number=pending.seen_number,
            known_as=(self._vaults.roster.known_name(pending.user_id) or "") if pending.registered_again else "",
        )
        entry = next(
            (
                row for row in vault.get("roster", [])
                if isinstance(row, Mapping) and row.get("user_id") == pending.user_id
            ),
            None,
        )
        if entry is not None:
            for field in _ROSTER_FIELDS:
                if field in entry:
                    request[field] = entry[field]
        return request

    async def review(
        self,
        vault: Mapping[str, Any],
        pending: Sequence[PendingIdentity],
        approval: Approval | None,
        answers: RunAnswers | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Offer each identity once; *answers* holds what was already answered in this run.

        Without a callback nothing is asked and nothing is pinned.  An identity
        already answered (same id and safety number) stays waiting and is not offered again.
        """
        answers = answers if answers is not None else RunAnswers()
        approved: list[dict[str, Any]] = []
        waiting: list[dict[str, Any]] = []
        for item in pending:
            if approval is None or not item.safety_number \
                    or answers.asked(item.user_id, item.identity_id, item.safety_number):
                waiting.append(outcome_entry(item))
                continue
            yes, asked, moved = await self._ask_and_approve(vault, item, approval, answers)
            if yes:  # said of the last question, the one the yes was given to
                approved.append(outcome_entry(asked))
                continue
            entry = outcome_entry(asked)
            if moved:
                entry["reason"] = "keys_changed"
            waiting.append(entry)
        return {"approved": approved, "pending": waiting}

    async def _ask_and_approve(
        self, vault: Mapping[str, Any], item: PendingIdentity, approval: Approval, answers: RunAnswers,
    ) -> tuple[bool, PendingIdentity, bool]:
        """Whether it was approved, as last asked about, and whether its keys never held still."""
        moved = False
        # Twice: another process may change the pin while the person decides.
        for last_try in (False, True):
            if not item.safety_number:
                break  # the keys listed by now don't check out: there is nothing to approve
            number = item.safety_number if item.numbers is None else ShownNumber(item.numbers, again=last_try)
            answer = approval(self.request_for(vault, item), number, True)
            if inspect.isawaitable(answer):
                answer = await answer
            answers.record(
                str(vault.get("vault_id")), item.user_id, item.identity_id, item.safety_number, answer is True,
            )
            if answer is not True:
                break
            if item.reported:
                # The person may have taken a while: judged on what the vault says now.
                vault = await self._vaults.fetch_vault(str(vault.get("vault_id")))
            elif item.keys_fingerprint is not None:
                shown = Shown(item.user_id, item.identity_id, bytes.fromhex(item.fingerprint), item.numbers)
                fresh, now = await listed_now(self._vaults, str(vault.get("vault_id")), shown)
                if not same_as_shown(now, shown):
                    moved = last_try and now is not None
                    if now is None or last_try:
                        break
                    vault, item = fresh, replace(item, numbers=now.numbers)
                    continue
            try:
                self._vaults.approve_identity(vault, item)
            except IdentityPinChangedError:
                if last_try:
                    raise
                item = next(
                    (p for p in self._vaults.pending_identities(vault) if p.identity_id == item.identity_id), item,
                )
                continue
            return True, item, False
        return False, item, moved
