"""Which items a change of the vault key takes along, when the newer protection is on.

:mod:`.rewrap_rule` decides.  This module reads what it judges, keeps the checks
a change has always made besides it, asks the person and says why a change did
not happen.  Both vault formats go through here.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from . import crypto, newer_grants, newer_items
from .chain import FORMAT_TWO, VaultRefused, VerifiedChain, offered_identity
from .display import quoted_person, shown_text, terminal_safe, unquoted
from .identity_map import identities_of
from .items import APP_KEY_TYPES
from .key_change_questions import ItemQuestion, KeyChangeAnswer, about_items, answer_of
from .newer_vault import own_identity
from .rewrap_rule import Former, Outcome, Question, Signers, Verdict, both_signatures_verify, judge_items
from .roster_pins import IdentityPinChangedError, decode_b64
from .team_vault_client import (
    VaultChangedMeanwhileError,
    VaultRotationBlockedError,
    VaultStateError,
    is_personal_scope,
)

if TYPE_CHECKING:
    from .team_vault_client import TeamVaultClient

_SIGNED_FIELDS = (
    "item_id", "type", "revision", "key_version", "author_identity_id", "wrapper_identity_id", "nonce",
    "ciphertext_sha256", "content_signature", "wrapped_item_key", "wrap_signature",
)
_NOT_CHANGED = "The vault key was not changed: "
_HELD = " Until somebody has answered, the vault takes no item changes and no new members."


def switched_on(client: Any) -> bool:
    return newer_items.switched_on(client)


def chain_for(client: TeamVaultClient, vault: Mapping[str, Any]) -> VerifiedChain:
    vault_id = str(vault["vault_id"])
    return client.newer_chain(vault_id) or client._verified_chain(vault, vault_id)


def shown_name(name: str) -> str:
    """An item's name for a question: short, and unable to close the quotes it is shown in."""
    return unquoted(shown_text(name))


def signers_for_change(client: TeamVaultClient, vault: Mapping[str, Any]) -> Signers:
    """Current members, earlier pinned identities, and those only good for showing who wrote something."""
    me = own_identity(client)
    if me is None:
        raise crypto.UnknownSignerError("vault version creator is not pinned")
    current = newer_grants.signers(client, vault, me)
    held = {member.identity.identity_id for member in current.members} | {me.identity_id}
    former, offered = [], []
    for identity_id, wire in (identities_of(vault) or {}).items():
        if str(identity_id) in held or not isinstance(wire, Mapping):
            continue
        status = wire.get("trust_status")
        try:
            if client._pins.is_pinned(wire) and not client.roster.waits(wire):
                former.append(Former(
                    newer_grants.trusted(client, wire), compromised=True if status == "compromised" else None,
                    retired=status == "retired", erased=status == "erased"))
            else:
                offered.append(offered_identity(wire))
        except (VaultRefused, IdentityPinChangedError, crypto.VaultCryptoError, ValueError):
            continue  # nothing it signed can be checked, which stops its items
    waiting = _awaiting_approval(client, vault, held)
    return Signers(
        members=current.members, former=tuple(former), offered=tuple(offered),
        awaiting_approval=waiting, me=current.me,
        compromised_fingerprints=current.compromised_fingerprints,
        compromised_signing_keys=current.compromised_signing_keys)


#: Listed states of an identity that no approval brings back.
_GONE_FOR_GOOD = frozenset({"compromised", "retired", "erased"})


def _awaiting_approval(client: TeamVaultClient, vault: Mapping[str, Any], held: set[str]) -> frozenset[int]:
    """The users whose shown identity can still be approved: only for them does the change wait.

    An identity that is not held but cannot be approved either (reported now or
    remembered so, retired, erased, unreadable) must not stop the change, which
    is what repairs a report.
    """
    if is_personal_scope(vault):
        return frozenset()
    identities, may = identities_of(vault) or {}, client.roster.gate(vault)
    waiting = set()
    for entry in vault.get("roster") or ():
        shown = entry.get("identity") if isinstance(entry, Mapping) else None
        if not isinstance(shown, Mapping) or str(shown.get("identity_id")) in held:
            continue
        listed = identities.get(str(shown.get("identity_id")))
        if not isinstance(listed, Mapping) or not may(shown) or any(
            wire.get("trust_status") in _GONE_FOR_GOOD for wire in (shown, listed)
        ):
            continue
        try:
            client._pins.verify_identity(listed)
        except (VaultRefused, crypto.VaultCryptoError, ValueError):
            continue
        waiting.add(int(entry["user_id"]))
    return frozenset(waiting)


#: How many items a sentence names; the question itself lists all.
_NAMED = 5


class _Change:
    """One judging of one vault's items."""

    def __init__(self, service: Any, vault: Mapping[str, Any], old_key: bytes, waits: Any) -> None:
        self.service, self.client, self.vault = service, service._vaults, vault
        self.vault_id, self.old_key, self.waits = str(vault["vault_id"]), old_key, waits
        self.chain = chain_for(self.client, vault)
        self.signers = signers_for_change(self.client, vault)

    async def complete(self, row: Mapping[str, Any]) -> dict[str, Any]:
        """The item the service holds under this row, at the row's revision."""
        item_id = str(row["item_id"])
        try:
            item = await self.waits.read(lambda: self.service._items.get_item(self.vault_id, item_id))
        except VaultChangedMeanwhileError:
            raise
        except crypto.IntegrityError as exc:
            raise self.service._blocked(self.unverified(row, row), item_id) from exc
        if str(item.get("item_id")) != item_id:
            # Removal is not advised: the answer says nothing about the listed item.
            from .rotation import _NOT_VERIFIED, _REPORT  # imported here: rotation imports this module

            raise self.service._blocked(_NOT_VERIFIED.format(item=item_id) + _REPORT, item_id)
        if item.get("revision") != row["revision"]:
            raise VaultChangedMeanwhileError()
        return dict(item)

    async def read(self, row: Mapping[str, Any]) -> dict[str, Any]:
        signed = "public_fingerprint" in row and all(row.get(field) for field in _SIGNED_FIELDS)
        return dict(row) if signed else await self.complete(row)

    def unverified(self, row: Mapping[str, Any], item: Mapping[str, Any]) -> str:
        return self.service._not_verified(self.vault, self.vault_id, row, item)

    def refuse_as_before(self, item: Mapping[str, Any]) -> None:
        """The checks of an item that stand whatever the rule says."""
        item_id = str(item["item_id"])
        try:
            if "ciphertext" in item and crypto.sha256(decode_b64(item["ciphertext"], "item.ciphertext")) \
                    != decode_b64(item["ciphertext_sha256"], "item.ciphertext_sha256"):
                raise ValueError("other ciphertext")
            if item["type"] in APP_KEY_TYPES and not is_personal_scope(self.vault):
                raise ValueError("app key in a team vault")
            if self.service._items.is_older_copy(item_id, int(item["revision"])):
                raise ValueError("older copy")
            newer_key = int(item["key_version"]) > int(self.vault["current_version"])
        except (KeyError, TypeError, ValueError, crypto.VaultCryptoError) as exc:
            raise self.service._blocked(self.unverified(item, item), item_id) from exc
        if newer_key:  # outside: this is no fault of the item
            raise VaultChangedMeanwhileError()

    def both_verify(self, item: Mapping[str, Any]) -> bool:
        """Both signatures, each by an identity the vault lists: stricter than the rule for reading."""
        known = {identity.identity_id: identity for identity in self.signers.offered}
        known.update(self.signers.pinned())
        author = known.get(str(item.get("author_identity_id")))
        wrapper = known.get(str(item.get("wrapper_identity_id")))
        if author is None or wrapper is None:
            return False
        return both_signatures_verify(item, self.chain.head, author, wrapper)

    def judge(self, items: list[dict[str, Any]], confirmed: tuple[Question, ...] = ()) -> list[Verdict]:
        return judge_items(
            items, self.chain.head, self.signers, seen=self.client._state.items_seen(self.vault_id),
            person_present=bool(confirmed), confirmed=confirmed)

    def person_name(self, user_id: int) -> str:
        for entry in self.vault.get("roster") or ():
            if isinstance(entry, Mapping) and entry.get("user_id") == user_id:
                quoted = quoted_person(
                    str(entry.get("display_name") or entry.get("name") or ""), str(entry.get("email") or ""))
                return f"user {user_id} {quoted}".rstrip()
        return f"user {user_id}"

    def item_name(self, item: Mapping[str, Any]) -> str:
        """The decrypted name, for the question only; raises what says that the key does not open it."""
        item_id, revision = str(item["item_id"]), int(item["revision"])
        wrapped = decode_b64(item["wrapped_item_key"], "item.wrapped_item_key")
        try:
            if self.chain.format == FORMAT_TWO:
                key = newer_items.unwrap(self.chain, self.old_key, wrapped, item_id, revision)
            else:
                version = self.service._version(self.vault, int(item["key_version"]))
                key = crypto.open_sealed(
                    wrapped, decode_b64(version["public_key"], "version.public_key"), self.old_key)
            plain = crypto.decrypt_item(
                key, decode_b64(item["nonce"], "item.nonce"), decode_b64(item["ciphertext"], "item.ciphertext"),
                crypto.item_aad(self.vault_id, item_id, str(item["type"]), revision))
            name = json.loads(plain.decode("utf-8")).get("name")
        except (AttributeError, KeyError, ValueError, crypto.VaultCryptoError, crypto.IntegrityError):
            # No cause: it could hold decrypted text.  Its signatures hold, so the
            # removal command would refuse it: no removal is advised.
            from .rotation import _NOT_VERIFIED, _REPORT

            raise self.service._blocked(_NOT_VERIFIED.format(item=item_id) + _REPORT, item_id) from None
        return shown_name(name) if isinstance(name, str) else ""

    async def reported_note(self, items: list[dict[str, Any]]) -> str | None:
        """To be said after the change: whose author is reported, by count and a few names; None without any."""
        reported = self.signers.compromised() | self.client.roster.reported(
            self.vault, identities_of(self.vault) or {})
        listed = identities_of(self.vault) or {}
        # Without a known author, a reported identity's word is all there is about an item.
        unknown = {
            str(item["item_id"]) for item in items
            if str(item.get("author_identity_id")) not in listed and str(item.get("wrapper_identity_id")) in reported
        }
        theirs = [
            item for item in items
            if str(item.get("author_identity_id")) in reported or str(item["item_id"]) in unknown
        ]
        if not theirs:
            return None
        names = []
        for item in theirs[:_NAMED]:
            try:
                name = self.item_name(item if "ciphertext" in item else await self.complete(item))
            except VaultChangedMeanwhileError:
                raise
            except (VaultStateError, VaultRotationBlockedError, crypto.IntegrityError):
                name = ""  # only the line about it loses the name
            names.append(f'"{name}"' if name else terminal_safe(item["item_id"]))
        shown = ", ".join(names) + (f" and {len(theirs) - _NAMED} more" if len(theirs) > _NAMED else "")
        subject = "1 item was" if len(theirs) == 1 else f"{len(theirs)} items were"
        vouched = (
            f" For {len(unknown)} of them the author is not known and such an identity vouched for them."
            if unknown else "")
        return (
            f"{subject} last saved with a vault identity reported as lost or compromised: {shown}.{vouched} Check "
            "them and replace the secrets in them.")

    def refusal(self, item: Mapping[str, Any], verdict: Verdict) -> str:
        item_id = str(item["item_id"])
        if verdict.outcome is Outcome.ALARM:
            # Where removing such an item is not advised otherwise, it is not here either.
            if item.get("type") in APP_KEY_TYPES or self.service._items.is_signed_app_key(self.vault, item_id, item):
                return self.unverified(item, item)
            ask_team = "" if is_personal_scope(self.vault) else " Ask your team who saved it."
            return (
                f"{_NOT_CHANGED}item {terminal_safe(item_id)} differs from what this computer accepted under "
                f"the same revision, which never happens to an honest item.{ask_team} It can only be deleted: "
                f"`servonaut vault delete {terminal_safe(item_id)} --vault {terminal_safe(self.vault_id)} "
                "--unverified`."
            )
        from .rotation import signer_advice  # imported here: rotation imports this module

        identities = identities_of(self.vault) or {}
        author = identities.get(str(item.get("author_identity_id")))
        waits = verdict.reason == "approval_needed"
        # A signer who only waits to be approved: the way there, never a removal.
        # A reported identity is not one of those: approving it is no way out.
        reported = isinstance(author, Mapping) and not self.client.roster.gate(self.vault)(author)
        advice = None if reported else signer_advice(self.client, self.vault, item_id, item)
        if advice is None and not waits:
            return self.unverified(item, item)
        if advice is None:
            user_id = author.get("user_id") if isinstance(author, Mapping) else None
            said = (
                f"{_NOT_CHANGED}approve {self.person_name(user_id)} first, whose new vault identity is waiting, "
                "with `servonaut vault grants process`; then change the vault key again."
            )
        else:
            said = f"Key rotation did not run: {advice}"
        if not waits:
            return said
        return f"{said} If they cannot confirm now, remove them from the team instead, then change the vault key."

    async def refused(self, item: Mapping[str, Any], verdict: Verdict) -> VaultRotationBlockedError:
        """The refusal of an item, said only about a vault that is still the one that was read.

        The item list is read after the vault: somebody may have joined, or a
        role or the key changed, in between.
        """
        if _moment(await self.client.fetch_vault(self.vault_id)) != _moment(self.vault):
            raise VaultChangedMeanwhileError()
        return self.service._blocked(self.refusal(item, verdict), str(item["item_id"]))

    async def questions(self, asked: list[tuple[dict[str, Any], Question]], ask: KeyChangeAnswer | None) -> tuple:
        """The questions a person said yes to; raises unless every one was answered with yes."""
        shown = []
        for item, question in asked:
            full = item if "ciphertext" in item else await self.complete(item)
            self.refuse_as_before(full)
            shown.append(ItemQuestion(question, self.item_name(full), self.person_name(question.author_user_id)))
        named = ", ".join(
            f'{terminal_safe(entry.question.item_id)} "{entry.item_name}"' for entry in shown[:_NAMED])
        if len(shown) > _NAMED:
            named += f" and {len(shown) - _NAMED} more"
        if ask is None:
            raise VaultRotationBlockedError(
                f"{_NOT_CHANGED}somebody has to say whether to keep {named}. Run `servonaut vault rotate "
                f"--vault {terminal_safe(self.vault_id)}` in a terminal.{_HELD}")
        sets = [[entry for entry in shown if _reported(entry.question) is reported] for reported in (False, True)]
        for reported, entries in zip((False, True), sets):
            if not entries:
                continue
            if await answer_of(ask, about_items(tuple(entries), reported=reported)) is not True:
                raise VaultRotationBlockedError(
                    f"{_NOT_CHANGED}{named} was not confirmed. Delete what should not stay, then change the "
                    f"vault key again.{_HELD}")
        return tuple(question for _item, question in asked)


def _moment(vault: Mapping[str, Any]) -> tuple:
    """What of a vault decides whether an item counts."""
    roster = sorted(
        (str(entry.get("user_id")), str(entry.get("role")), str((entry.get("identity") or {}).get("identity_id")))
        for entry in vault.get("roster") or () if isinstance(entry, Mapping))
    return vault.get("current_version"), sorted(map(str, identities_of(vault) or {})), roster


def _reported(question: Question) -> bool:
    """A yes for such an item is never one with ordinary items."""
    return question.author_compromised is True or question.wrapper_compromised


async def items_for_change(
    service: Any, vault: Mapping[str, Any], rows: list[Mapping[str, Any]], *, old_key: bytes, waits: Any,
    ask: KeyChangeAnswer | None, said: list[str] | None = None,
) -> list[dict[str, Any]]:
    """The live items to wrap again; raises unless every one of them may be.

    *service* is the rotation service, for its reads and its sentences.
    """
    change = _Change(service, vault, old_key, waits)
    items = [await change.read(row) for row in rows]
    verdicts = change.judge(items)
    # A list row need not carry everything: the complete item decides.
    again = [
        index for index, verdict in enumerate(verdicts)
        if "ciphertext" not in items[index]
        and (verdict.outcome is not Outcome.REWRAP or not change.both_verify(items[index]))
    ]
    for index in again:
        items[index] = await change.complete(rows[index])
    if again:
        verdicts = change.judge(items)
    asked: list[tuple[dict[str, Any], Question]] = []
    for item, verdict in zip(items, verdicts):
        change.refuse_as_before(item)
        if verdict.outcome is Outcome.RELOAD:
            raise VaultChangedMeanwhileError()
        if verdict.outcome is Outcome.ASK:
            asked.append((item, verdict.question))
        elif verdict.outcome is not Outcome.REWRAP or not change.both_verify(item):
            raise await change.refused(item, verdict)
    if asked:
        confirmed = await change.questions(asked, ask)
        if any(verdict.outcome is not Outcome.REWRAP for verdict in change.judge(items, confirmed)):
            raise VaultChangedMeanwhileError()
    if said is not None and (note := await change.reported_note(items)) is not None:
        said.append(note)
    return items
