"""Which item keys a rotation may wrap again, for both vault formats.

Wrapping an item key again signs the item with the identity of whoever rotates,
which makes it trusted for everybody.  So an item is wrapped again only when it
is trusted already, was accepted here before, or a person said so.  No I/O and
no state; the reading rule itself is not changed by anything here.
"""

from __future__ import annotations

import enum
import hmac
from collections.abc import Collection, Iterable, Mapping
from dataclasses import InitVar, dataclass, field
from typing import Any

from . import crypto
from .chain import (
    Checked,
    OfferedIdentity,
    TrustedIdentity,
    VaultRefused,
    VerifiedVersion,
    checked,
    require,
    require_checked,
    wire_bytes,
    wire_int,
    wire_text,
)
from .formats import format_for

_MEMBER_ROLES = frozenset({"member", "admin", "owner"})
_MANAGER_ROLES = frozenset({"admin", "owner"})


@dataclass(frozen=True)
class Member:
    """A person of the vault with their current identity, which this computer trusts."""

    identity: TrustedIdentity
    role: str
    compromised: bool = False
    retired: bool = False
    erased: bool = False

    @property
    def current(self) -> bool:
        return self.role in _MEMBER_ROLES and not (self.compromised or self.retired or self.erased)


@dataclass(frozen=True)
class Former:
    """A pinned identity that is nobody's current one, with what is known about it."""

    identity: TrustedIdentity
    #: ``None``: nothing is known about why it was given up.
    compromised: bool | None = None
    retired: bool = False
    erased: bool = False


@dataclass(frozen=True)
class Signers:
    """Whose signatures can be checked, and how far each identity is trusted.

    ``former`` are pinned identities that are nobody's current one.  ``offered``
    come from the vault with a verified self-signature only: they are good for
    showing a person who wrote something, never for trusting it.
    ``awaiting_approval`` are users whose new identity waits to be approved.
    ``me`` is the local identity, the only member of a personal vault.
    ``compromised_fingerprints`` and ``compromised_signing_keys`` are what this
    computer remembers of identities ever marked compromised.
    """

    members: tuple[Member, ...] = ()
    former: tuple[Former, ...] = ()
    offered: tuple[OfferedIdentity, ...] = ()
    awaiting_approval: frozenset[int] = frozenset()
    me: TrustedIdentity | None = None
    compromised_fingerprints: frozenset[bytes] = field(kw_only=True)
    compromised_signing_keys: frozenset[bytes] = field(kw_only=True)

    def __post_init__(self) -> None:
        for group, kind in ((self.members, Member), (self.former, Former)):
            require(
                all(type(entry) is kind and isinstance(entry.identity, TrustedIdentity) for entry in group),
                "unverified",
            )
        require(all(isinstance(entry, OfferedIdentity) for entry in self.offered), "unverified")
        require(self.me is None or isinstance(self.me, TrustedIdentity), "unverified")
        for marks in (self.compromised_fingerprints, self.compromised_signing_keys):
            require(isinstance(marks, frozenset) and all(isinstance(mark, bytes) for mark in marks), "local_state")
        # With two entries for one identity one of them would silently win.
        known = [entry.identity.identity_id for entry in (*self.members, *self.former)]
        offered = [identity.identity_id for identity in self.offered]
        require(len(known) == len(set(known)) and len(offered) == len(set(offered)), "unverified")
        people = [member.identity.user_id for member in self.members if member.current]
        require(len(people) == len(set(people)), "unverified")

    def current(self, version: VerifiedVersion) -> dict[str, Member]:
        """The current members by identity id."""
        if version.personal:
            require(isinstance(self.me, TrustedIdentity), "unverified")
            require(version.scope == f"user:{self.me.user_id}", "personal_owner")
            return {self.me.identity_id: Member(self.me, "owner")}
        compromised = self.compromised()
        return {
            member.identity.identity_id: member for member in self.members
            if member.current and member.identity.identity_id not in compromised
        }

    def pinned(self) -> dict[str, TrustedIdentity]:
        known = [entry.identity for entry in (*self.former, *self.members)]
        known += [] if self.me is None else [self.me]
        return {identity.identity_id: identity for identity in known}

    def compromised(self) -> frozenset[str]:
        """The ids of every identity here that holds a signing key marked compromised."""
        entries = (*self.members, *self.former)
        identities = [entry.identity for entry in entries] + list(self.offered)
        identities += [] if self.me is None else [self.me]
        marked = {entry.identity.sig_public_key for entry in entries if entry.compromised}
        marked |= self.compromised_signing_keys
        # By fingerprint too: a mark may have been kept without the signing key.
        marked |= {
            identity.sig_public_key for identity in identities
            if identity.fingerprint in self.compromised_fingerprints
        }
        return frozenset(
            identity.identity_id for identity in identities if identity.sig_public_key in marked
        )

    def known_compromised(self, identity_id: str) -> bool | None:
        """Whether an identity is marked compromised; ``None`` if nothing is known."""
        if identity_id in self.compromised():
            return True
        for entry in (*self.members, *self.former):
            if entry.identity.identity_id == identity_id:
                return entry.compromised
        return False if self.me is not None and self.me.identity_id == identity_id else None


@dataclass(frozen=True)
class Seen:
    """What this app accepted of an item under the reading rule.

    The author is ``None`` if no signature of theirs was verified.
    """

    revision: int
    ciphertext_sha256: bytes
    author_identity_id: str | None
    #: Of the listed type, nonce and public fingerprint; ``None`` in a record without it.
    public_sha256: bytes | None = None


@dataclass(frozen=True)
class Question:
    """What a person is shown, and exactly what their yes counts for.

    The caller adds the item's decrypted name and the author's display name.
    """

    vault_id: str
    item_id: str
    item_type: str
    revision: int
    ciphertext_sha256: bytes
    author_identity_id: str
    author_user_id: int
    author_fingerprint: bytes
    author_seen_before: bool
    #: ``None``: not known, which the question says.
    author_compromised: bool | None
    #: This person's identity known here is another one: the name is not confirmed.
    identity_here_differs: bool
    #: Whoever last wrapped the item key is marked compromised.
    wrapper_compromised: bool = False


class Outcome(enum.Enum):
    REWRAP = "rewrap"
    ASK = "ask"
    ALARM = "alarm"
    REFUSED = "refused"
    #: The list is older than what was accepted here: read the vault again.
    RELOAD = "reload"


class Rule(enum.Enum):
    READING = "reading"
    SEEN = "seen"
    CONFIRMED = "confirmed"


@dataclass(frozen=True)
class Verdict(Checked):
    """What may happen to one item.  ``reason`` is a stable code for a stop."""

    item_id: str | None
    outcome: Outcome
    rule: Rule | None = None
    reason: str | None = None
    question: Question | None = None
    token: InitVar[object] = None

    def __post_init__(self, token: object) -> None:
        require_checked(token)


def _verdict(item_id: str | None, outcome: Outcome, **facts: Any) -> Verdict:
    return checked(Verdict, item_id, outcome, **facts)


@dataclass(frozen=True)
class _Item:
    item_id: str
    item_type: str
    revision: int
    key_version: int
    author_id: str
    wrapper_id: str
    nonce: bytes
    ciphertext_sha256: bytes
    public_fingerprint: str | None
    content_signature: bytes
    wrapped_item_key: bytes
    wrap_signature: bytes


def _parse(item: Any) -> _Item:
    require(isinstance(item, Mapping), "malformed")
    fingerprint = item.get("public_fingerprint")
    require(fingerprint is None or isinstance(fingerprint, str), "malformed")
    return _Item(
        wire_text(item.get("item_id")),
        wire_text(item.get("type")),
        wire_int(item.get("revision")),
        wire_int(item.get("key_version")),
        wire_text(item.get("author_identity_id")),
        wire_text(item.get("wrapper_identity_id")),
        wire_bytes(item.get("nonce"), crypto.NONCE_BYTES),
        wire_bytes(item.get("ciphertext_sha256"), crypto.FINGERPRINT_BYTES),
        fingerprint,
        wire_bytes(item.get("content_signature"), crypto.SIGNATURE_BYTES),
        wire_bytes(item.get("wrapped_item_key")),
        wire_bytes(item.get("wrap_signature"), crypto.SIGNATURE_BYTES),
    )


def content_message(vault_id: str, item: _Item) -> bytes:
    """:func:`.crypto.item_content_message` for a list entry, which holds only the hash."""
    fingerprint = b"" if item.public_fingerprint is None else item.public_fingerprint.encode("utf-8")
    return crypto.msg(
        "svn-vault-item-content-v1", vault_id.encode("utf-8"), item.item_id.encode("utf-8"),
        item.item_type.encode("utf-8"), crypto.u64(item.revision), item.nonce, item.ciphertext_sha256,
        fingerprint, item.author_id.encode("utf-8"),
    )


def _public_digest(item: _Item) -> bytes:
    """What the content signature covers besides the ids, the revision and the ciphertext."""
    fingerprint = b"" if item.public_fingerprint is None else item.public_fingerprint.encode("utf-8")
    return crypto.sha256(crypto.msg(
        "svn-seen-public-v1", item.item_type.encode("utf-8"), item.nonce, fingerprint))


def _wrap_verifies(version: VerifiedVersion, item: _Item, signer: TrustedIdentity) -> bool:
    message = format_for(version).wrap_message(
        version, item_id=item.item_id, revision=item.revision, wrapped_item_key=item.wrapped_item_key,
        ciphertext_sha256=item.ciphertext_sha256, wrapper_identity_id=item.wrapper_id,
    )
    return crypto.verify(signer.sig_public_key, message, item.wrap_signature)


def _content_verifies(
    version: VerifiedVersion, item: _Item, author: TrustedIdentity | OfferedIdentity
) -> bool:
    message = content_message(version.vault_id, item)
    return crypto.verify(author.sig_public_key, message, item.content_signature)


def _stop(item_id: str | None, outcome: Outcome, reason: str) -> Verdict:
    return _verdict(item_id, outcome, reason=reason)


def _against_seen(item: _Item, seen: Seen | None) -> str | None:
    """Why the listed item contradicts what was accepted here, if it does."""
    if seen is None or seen.revision < item.revision:
        return None
    if seen.revision > item.revision:
        return "older_revision"
    if not hmac.compare_digest(seen.ciphertext_sha256, item.ciphertext_sha256):
        return "other_content"
    # Type, nonce and public fingerprint never change without a new revision either.
    if seen.public_sha256 is not None and not hmac.compare_digest(seen.public_sha256, _public_digest(item)):
        return "other_public"
    return None if seen.author_identity_id in (None, item.author_id) else "other_author"


def _judge(
    item: _Item,
    version: VerifiedVersion,
    signers: Signers,
    seen: Mapping[str, Seen],
    confirmed: Collection[Question],
) -> Verdict:
    record = seen.get(item.item_id)
    contradiction = _against_seen(item, record)
    if contradiction is not None:
        outcome = Outcome.RELOAD if contradiction == "older_revision" else Outcome.ALARM
        return _stop(item.item_id, outcome, contradiction)
    if item.key_version != version.version:
        return _stop(item.item_id, Outcome.REFUSED, "key_version")
    current, pinned = signers.current(version), signers.pinned()
    author_member, wrapper_member = current.get(item.author_id), current.get(item.wrapper_id)
    by_author = author_member is not None and _content_verifies(version, item, author_member.identity)
    by_manager = (
        wrapper_member is not None
        and wrapper_member.role in _MANAGER_ROLES
        and _wrap_verifies(version, item, wrapper_member.identity)
    )
    if by_author or by_manager:
        return _verdict(item.item_id, Outcome.REWRAP, rule=Rule.READING)
    return _judge_departed(item, version, signers, pinned, seen, confirmed)


def _judge_departed(
    item: _Item,
    version: VerifiedVersion,
    signers: Signers,
    pinned: Mapping[str, TrustedIdentity],
    seen: Mapping[str, Seen],
    confirmed: Collection[Question],
) -> Verdict:
    """An item of an author who is no current member: seen before, or ask."""
    offered = {identity.identity_id: identity for identity in signers.offered}
    author = pinned.get(item.author_id) or offered.get(item.author_id)
    if author is None:
        return _stop(item.item_id, Outcome.REFUSED, "unknown_signer")
    if not version.personal and author.user_id in signers.awaiting_approval:
        return _stop(item.item_id, Outcome.REFUSED, "approval_needed")
    # Only the author a person is asked about may stand in for a pinned wrapper.
    wrapper = pinned.get(item.wrapper_id) or (author if item.wrapper_id == item.author_id else None)
    if wrapper is None:
        return _stop(item.item_id, Outcome.REFUSED, "unknown_signer")
    if not (_content_verifies(version, item, author) and _wrap_verifies(version, item, wrapper)):
        return _stop(item.item_id, Outcome.REFUSED, "signature")
    # Rule 2 needs a pinned wrapper: the record vouches for the content, and for the
    # author if it names one.  The signatures were checked above either way.
    if item.wrapper_id in pinned and _recorded(item, seen.get(item.item_id)):
        return _verdict(item.item_id, Outcome.REWRAP, rule=Rule.SEEN)
    question = Question(
        version.vault_id, item.item_id, item.item_type, item.revision, item.ciphertext_sha256,
        item.author_id, author.user_id, author.fingerprint,
        item.author_id in pinned,
        signers.known_compromised(item.author_id),
        item.author_id not in pinned and any(known.user_id == author.user_id for known in pinned.values()),
        item.wrapper_id in signers.compromised(),
    )
    if question in confirmed:
        return _verdict(item.item_id, Outcome.REWRAP, rule=Rule.CONFIRMED)
    return _verdict(item.item_id, Outcome.ASK, question=question)


def both_signatures_verify(
    item: Mapping[str, Any], version: VerifiedVersion, author: TrustedIdentity | OfferedIdentity,
    wrapper: TrustedIdentity | OfferedIdentity,
) -> bool:
    """Whether the content and the wrap signature of *item* each verify under its identity."""
    try:
        parsed = _parse(item)
        return _content_verifies(version, parsed, author) and _wrap_verifies(version, parsed, wrapper)
    except (VaultRefused, ValueError):
        return False


def contradicts_seen(item: Mapping[str, Any], seen: Seen | None) -> str | None:
    """:func:`_against_seen` for one complete or listed item."""
    return None if seen is None else _against_seen(_parse(item), seen)


def _recorded(item: _Item, record: Seen | None) -> bool:
    """Whether exactly this revision and content of the item was accepted here before."""
    return (
        record is not None
        and record.revision == item.revision
        and hmac.compare_digest(record.ciphertext_sha256, item.ciphertext_sha256)
        and record.author_identity_id in (None, item.author_id)
        and (record.public_sha256 is None or hmac.compare_digest(record.public_sha256, _public_digest(item)))
    )


def judge_items(
    items: Iterable[Mapping[str, Any]],
    version: VerifiedVersion,
    signers: Signers,
    *,
    seen: Mapping[str, Seen],
    person_present: bool,
    confirmed: Collection[Question] = (),
) -> list[Verdict]:
    """One verdict for every live item of a list, in its order.

    *version* is the current one of the verified chain and *confirmed* the
    questions a person answered with yes.  Without a person nothing was asked,
    so no answer counts.  One bad item never hides the verdict of another; the
    rotation stops unless every verdict is :attr:`Outcome.REWRAP`.
    """
    require(isinstance(version, VerifiedVersion) and isinstance(signers, Signers), "unverified")
    require(not version.update_needed, "update_needed")
    signers.current(version)
    require(isinstance(seen, Mapping) and all(map(_is_record, seen.values())), "local_state")
    answers = confirmed if person_present is True else ()
    verdicts: list[Verdict] = []
    listed: set[str] = set()
    for entry in items:
        if isinstance(entry, Mapping) and entry.get("deleted") is True:
            continue  # A deleted item has no key to wrap again.
        item_id = entry.get("item_id") if isinstance(entry, Mapping) else None
        item_id = item_id if isinstance(item_id, str) and item_id else None
        try:
            item = _parse(entry)
            require(item.item_id not in listed, "malformed")
            listed.add(item.item_id)
            verdicts.append(_judge(item, version, signers, seen, answers))
        except VaultRefused as exc:
            verdicts.append(_stop(item_id, Outcome.REFUSED, exc.code))
        except ValueError:
            # A value of the list that no message can be built from.
            verdicts.append(_stop(item_id, Outcome.REFUSED, "malformed"))
    return verdicts


def _is_record(value: Any) -> bool:
    return (
        isinstance(value, Seen)
        and type(value.revision) is int
        and isinstance(value.ciphertext_sha256, bytes)
        and (value.author_identity_id is None or isinstance(value.author_identity_id, str))
        and (value.public_sha256 is None or isinstance(value.public_sha256, bytes))
    )


def seen_record(
    item: Any, version: VerifiedVersion, signers: Signers, *, passed_reading_rule: bool
) -> Seen | None:
    """What to remember of an item, or ``None``.  The only way a record is made.

    *passed_reading_rule* is the outcome of the app's own reading rule, which
    also accepts an earlier, approved identity of a member.  Nothing is recorded
    for an author or wrapper marked compromised; records from before stay.  The
    author is recorded only if their content signature verifies under a pinned
    key: an offered key proves nothing, because anyone can make one and sign the
    public parts of an item with it.
    """
    require(isinstance(version, VerifiedVersion) and isinstance(signers, Signers), "unverified")
    if passed_reading_rule is not True or (isinstance(item, Mapping) and item.get("deleted") is True):
        return None
    try:
        parsed = _parse(item)
        compromised = signers.compromised()
        if parsed.author_id in compromised or parsed.wrapper_id in compromised:
            return None
        author = signers.pinned().get(parsed.author_id)
        verified = author is not None and _content_verifies(version, parsed, author)
    except (VaultRefused, ValueError):
        return None
    return Seen(
        parsed.revision, parsed.ciphertext_sha256, parsed.author_id if verified else None, _public_digest(parsed))


def may_write_under(
    version: VerifiedVersion, signers: Signers, *, recovery_grant_to_self: bool = False
) -> bool:
    """Whether an item may be written, access granted or a recovery key added under *version*.

    Not when its creator is no current member: rotate first.  The one exception
    is the grant to oneself in a recovery with the vault recovery key, which a
    rotation follows directly.  Reading is never affected.
    """
    require(isinstance(version, VerifiedVersion) and isinstance(signers, Signers), "unverified")
    if version.update_needed:
        return False
    return recovery_grant_to_self is True or version.creator_identity_id in signers.current(version)


def require_current_creator(
    version: VerifiedVersion, signers: Signers, *, recovery_grant_to_self: bool = False
) -> None:
    allowed = may_write_under(version, signers, recovery_grant_to_self=recovery_grant_to_self)
    require(not version.update_needed, "update_needed")
    require(allowed, "creator_left")
