"""Showing text another user or the service chose, safely, in a terminal."""
from __future__ import annotations

import re
import shlex
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any

from . import crypto

# Bidirectional-text controls that can make a shown name read differently.
_BIDI_CONTROLS = frozenset("‎‏‪‫‬‭‮⁦⁧⁨⁩")


def terminal_safe(value: object) -> str:
    """*value* as inert text: no control characters, escape sequences or bidi controls."""
    return "".join(
        char for char in str(value)
        if not (ord(char) < 32 or 127 <= ord(char) <= 159 or char in _BIDI_CONTROLS)
    )


#: How much of a name or an id somebody else chose is shown.
SHOWN_LENGTH = 60
#: A person's name is cut shorter, so that it cannot push the e-mail address out.
NAME_LENGTH = 40

#: The two joiners some scripts need; every other format character is invisible.
_JOINERS = ("\u200c", "\u200d")
#: Code points without a visible form: ``Default_Ignorable_Code_Point`` of the
#: Unicode Character Database (DerivedCoreProperties.txt).  Many are not format
#: characters: letters that fill, marks that select a variant.
_IGNORABLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)
#: A symbol that is drawn as a space.
_BLANK = "\u2800"
#: Marks that look like an apostrophe or a quotation mark, single, double or
#: triple, beside the Unicode categories of opening and closing quotes.
_QUOTE_ALIKES = frozenset(
    '"\'`\u00b4\u02b9\u02ba\u02bb\u02bc\u02bd\u02c8\u02ca\u02cb\u02dd\u02ee\u02f4\u02f5\u02f6\u030b\u0374'
    '\u055a\u05f3\u05f4\u07f4\u07f5\u1cd3\u1fbd\u1fbf\u1fef\u1ffd\u1ffe\u2018\u2019\u201a\u201b\u201c\u201d'
    '\u201e\u201f\u2032\u2033\u2034\u2035\u2036\u2037\u2057\u275b\u275c\u275d\u275e\u2e42\u3003\u301d\u301e'
    '\u301f\uff02\uff07\uff40\ua78c')


def _unseen(char: str) -> bool:
    if char.isspace() or char in _JOINERS:
        return False
    return unicodedata.category(char) == "Cf" or any(low <= ord(char) <= high for low, high in _IGNORABLE)


def shown_text(value: object, fallback: str = "", *, limit: int = SHOWN_LENGTH) -> str:
    """A name or an id somebody else chose, as one short line of visible text."""
    visible = "".join(" " if char == _BLANK else char for char in str(value) if not _unseen(char))
    line = terminal_safe(" ".join(visible.split()))
    if len(line) > limit:
        line = f"{line[:limit - 3]}..."
    return line or fallback


def command_word(value: object) -> str:
    """*value* as one word of a command to type: an id of the service's may be any text."""
    return shlex.quote(terminal_safe(value))


def compared(shown: str) -> str:
    """What two shown names have in common when a person cannot tell them apart."""
    folded = unicodedata.normalize("NFKC", shown).casefold()
    return " ".join("".join(char for char in folded if char not in _JOINERS).split())


def quoted_person(name: str, email: str) -> str:
    """A person's name and address inside quotation marks; empty without either.

    Nothing inside can close them, not even for the eye, so everything before
    the first quotation mark of a line comes from Servonaut.
    """
    address = shown_text(email)
    shown = "" if name == email else shown_text(name, limit=NAME_LENGTH)
    inner = " ".join(part for part in (shown, f"<{address}>" if address else "") if part)
    return f'"{unquoted(inner)}"' if inner else ""


def unquoted(text: str) -> str:
    """*text* with every quotation mark shown as an apostrophe, and several in a row as one."""
    plain = "".join(
        "'" if char in _QUOTE_ALIKES or unicodedata.category(char) in ("Pi", "Pf") else char for char in text)
    return re.sub("'{2,}", "'", plain)


def strip_terminal_controls(value: object) -> str:
    """*value* without control characters, keeping line breaks and tabs.

    For text that may run over several lines (messages, revealed values):
    escape sequences and other controls are removed, the layout stays.
    """
    return "".join(
        char for char in str(value)
        if char in "\n\t" or not (ord(char) < 32 or 127 <= ord(char) <= 159 or char in _BIDI_CONTROLS)
    )


def markup_literal(value: object) -> str:
    """Escape every opening bracket for literal text in Textual 8 markup.

    Rich's escape leaves unmatched brackets unescaped, which can swallow a
    later trusted tag in Textual's parser. Backslashes stay literal: never
    end untrusted text directly before a closing tag; insert a separator.
    """
    return str(value).replace("[", "\\[")


# Why a grant run skipped a member whose state this version does not know.
UNKNOWN_STATUS_REASON = "unsupported_member_status"
# Why a member was left out whose identity the vault did not list among its identities.
UNLISTED_IDENTITY_REASON = "identity_not_listed"
# Why a member was left out of a vault of the newer format; set by the client.
APP_UPDATE_REASON = "app_update_needed"
# Why a holder got no new key, or a member no grant; set by the client, with the name.
REPORTED_REASON = "identity_compromised"
UNCONFIRMED_REASON = "identity_unconfirmed"
NOT_ELIGIBLE_REASON = "not_eligible"
_HELD_BACK = {
    REPORTED_REASON: "their vault identity was reported as lost or stolen",
    UNCONFIRMED_REASON: "their vault identity is not confirmed yet",
    NOT_ELIGIBLE_REASON: "they may no longer have access to this vault",
    # Only given with the newer protection on: each is what the service lists.
    "identity_retired": "the service lists their vault identity as retired",
    "identity_erased": "the service lists their vault identity as erased",
    "listed_twice": "the service lists this person twice",
}

_ROLE_LABELS = {"owner": "Owner", "admin": "Admin", "member": "Member", "viewer": "Viewer"}

# Roster states that wait for somebody to let the member in.
_WAITING_STATUSES = frozenset({"awaiting_grant", "awaiting_approval", "identity_changed"})
# Not a service state: a member this vault identity may not let in at the moment.
_CANNOT_BE_LET_IN = "cannot_be_let_in"

_MEMBER_STATUS_LABELS = {
    _CANNOT_BE_LET_IN: "Can't be let in now",
    "awaiting_identity": "Needs Vault setup",
    "awaiting_confirmation": "Waiting for e-mail confirmation",
    "awaiting_grant": "Waiting for access",
    "awaiting_update": "Waiting for update",
    "granted": "Has access",
    "not_eligible": "No vault access (viewer)",
}

# A grant run's note on a vault that only its recovery key opens: kept for the wording, not part of --json.
RECOVERY_KEY_ONLY = "recovery_key_only"

# How an exposure can be closed, as `--resolution` takes it, with the words for each.
EXPOSURE_RESOLUTIONS = {
    "rotated": "the key was replaced",
    "accepted_risk": "accepted risk",
    "not_deployed": "the key is not on any server",
}

def exposure_is_open(row: Mapping[str, Any]) -> bool:
    """Whether nobody has closed this exposure yet."""
    return not row.get("resolved_at")


def exposure_subject(row: Mapping[str, Any], unnamed: Callable[[str], str]) -> str:
    """Who or what an exposure is about, or "" where the answer does not say.

    The subject is a member (``user_id`` and ``display_name``); a member
    without a name is worded by *unnamed*. A subject in plain text is kept.
    """
    subject = row.get("subject")
    if isinstance(subject, str):
        return subject
    if not isinstance(subject, Mapping):
        return ""
    name = subject.get("display_name")
    if isinstance(name, str) and name.strip():
        return name
    user_id = subject.get("user_id")
    return unnamed(str(user_id)) if user_id not in (None, "") else ""


def safety_number(fingerprint: Any) -> str:
    """The safety number of *fingerprint* (hex), or "" where it is not one."""
    from . import safety_numbers  # it reaches back into this module

    return safety_numbers.of_hex(fingerprint)


_DEVICE_STATUS_LABELS = {"pending": "Waiting for approval", "awaiting_reset": "Waiting for the reset", "active": "Active", "revoked": "Revoked"}


def _readable(value: object) -> str:
    """Terminal-safe *value* with underscores as spaces and a leading capital."""
    text = terminal_safe(value).replace("_", " ").strip()
    return text[:1].upper() + text[1:]


def role_label(value: object) -> str:
    """The people-facing name of a team role; the raw value never changes."""
    if value is None:
        return ""
    return _ROLE_LABELS.get(str(value).strip().lower()) or _readable(value)


def member_status_label(value: object) -> str:
    """The people-facing name of a vault member's status."""
    if value is None:
        return ""
    return _MEMBER_STATUS_LABELS.get(str(value).strip().lower()) or _readable(value)


def roster_status(entry: Mapping[str, Any]) -> str:
    """The entry's status, or that nobody here can let this member in now."""
    status = str(entry.get("status", ""))
    identity = entry.get("identity")
    if status in _WAITING_STATUSES and isinstance(identity, Mapping) and identity.get("grantable") is False:
        return _CANNOT_BE_LET_IN
    return status


def roster_status_label(entry: Mapping[str, Any]) -> str:
    """:func:`member_status_label` of a roster entry, as this vault identity sees it."""
    return member_status_label(roster_status(entry) or None)


def device_status_label(value: object) -> str:
    """The people-facing name of a device's status."""
    if value is None:
        return ""
    return _DEVICE_STATUS_LABELS.get(str(value).strip().lower()) or _readable(value)


def flatten_rows(value: Any, prefix: str = "") -> list[tuple[str, Any]]:
    """Dotted ``key: value`` rows of nested mappings and lists, nested data included."""
    if isinstance(value, Mapping):
        rows: list[tuple[str, Any]] = []
        for key, item in value.items():
            rows.extend(flatten_rows(item, f"{prefix}{key}."))
        return rows if rows or not prefix else [(prefix[:-1], "{}")]
    if isinstance(value, list):
        if not value:
            return [(prefix[:-1], "[]")] if prefix else []
        rows = []
        for index, item in enumerate(value, start=1):
            rows.extend(flatten_rows(item, f"{prefix}{index}."))
        return rows
    return [(prefix[:-1], value)]


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


def member_label(entry: Mapping[str, Any]) -> str:
    """A vault roster member as people know them: name and e-mail, else the user id."""
    name = str(entry.get("display_name") or entry.get("name") or "").strip()
    email = str(entry.get("email") or "").strip()
    shown, address = shown_text(name, limit=NAME_LENGTH), shown_text(email)
    if shown and address and email != name:
        return f"{shown} <{address}>"
    return shown or address or f"user {shown_text(entry.get('user_id'))}"


def reported_as_lost_or_stolen(identity: Mapping[str, Any]) -> bool:
    """Whether the service lists *identity* as reported; it keeps the time of an earlier report."""
    return identity.get("trust_status") == "compromised" or bool(identity.get("compromised_at"))


def member_reported(entry: Mapping[str, Any]) -> bool:
    """Whether a member's row lists the identity in it as reported."""
    identity = entry.get("identity")
    return entry.get("status") == "identity_compromised" or (
        isinstance(identity, Mapping) and reported_as_lost_or_stolen(identity))


class IdentityApprovalRequest(dict):
    """A vault identity this computer is asked to approve, as the approval callback receives it.

    Built by the client only: a roster entry from the service is a plain dict
    and can never be an instance, so roster data cannot choose the wording or
    the kind of the prompt.  ``retired`` marks an earlier identity of the user,
    ``blocks_vault`` one that keeps the vault closed on this computer,
    ``reported`` one that the service lists as reported lost or stolen,
    ``reported_grant`` a reported one of which only its grant to this user is asked about.
    """

    retired: bool = False
    blocks_vault: bool = False
    is_own_account: bool = False
    #: The approved keys under an identity id not approved for them.
    registered_again: bool = False
    #: With that: whom this computer first saw the id for, by name, and whether
    #: that is the same user with other keys.
    seen_for: str = ""
    seen_for_self: bool = False
    #: With that: the safety number of the keys it was first seen with.
    seen_number: str = ""
    #: The name this computer knew the person by before.
    known_as: str = ""
    #: The service lists the identity as reported, wherever it says so.
    reported: bool = False
    #: The identity was reported; only its grant to this person is asked about.
    reported_grant: bool = False
    #: An earlier identity that was reported as lost or stolen.
    was_reported: bool = False
    #: An earlier identity that was replaced without a report: the day, ``""`` if unknown.
    replaced: str | None = None

    def __init__(
        self, *args: Any, retired: bool = False, blocks_vault: bool = False, is_own_account: bool = False,
        registered_again: bool = False, seen_for: str = "", seen_for_self: bool = False, known_as: str = "",
        seen_number: str = "", reported: bool = False, reported_grant: bool = False, was_reported: bool = False,
        replaced: str | None = None, **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.retired = retired
        self.blocks_vault = blocks_vault
        # Set by the client from this computer's own identity, never from service data.
        self.is_own_account = is_own_account
        self.registered_again = registered_again
        self.seen_for = seen_for
        self.seen_for_self = seen_for_self
        self.seen_number = seen_number
        self.known_as = known_as
        self.reported = reported
        # This client's finding: the identity was reported and only its grant is asked about.
        self.reported_grant = reported_grant
        self.was_reported = was_reported
        self.replaced = replaced


def named_user(known: str, listed: str, user_id: Any) -> str:
    """A user by the name known here and the user ID, with what the service calls them now."""
    name = known or listed
    if not name:
        return f"user {user_id}"
    if known and listed and listed != known:
        return f"{name} (user {user_id}, the service now calls them {listed})"
    return f"{name} (user {user_id})"


def registered_question_who(entry: IdentityApprovalRequest) -> str:
    """How the questions about an ID name the person."""
    listed = any(str(entry.get(key) or "").strip() for key in ("display_name", "name", "email"))
    if entry.is_own_account:
        return f"your own account (user {entry.get('user_id')})"
    return named_user(entry.known_as, member_label(entry) if listed else "", entry.get("user_id"))


def approval_title(entry: Mapping[str, Any], changed: bool) -> str:
    """The heading of an approval dialog."""
    if isinstance(entry, IdentityApprovalRequest) and entry.reported_grant:
        return "Accept access from a reported vault identity?"
    if isinstance(entry, IdentityApprovalRequest) and entry.registered_again:
        if entry.seen_for:
            return "Approve a vault identity under an ID seen before?"
        return "Approve a vault identity that was registered again?"
    if isinstance(entry, IdentityApprovalRequest):
        return "Approve an earlier vault identity?" if entry.retired else "Approve a changed vault identity?"
    return "Changed identity: approve vault access?" if changed else "Approve vault access?"


def approval_question(entry: Mapping[str, Any]) -> str:
    """The yes/no question an approval prompt ends with."""
    if isinstance(entry, IdentityApprovalRequest):
        return "Approve this identity? [y/N] "
    return "Approve this member? [y/N] "


#: Said in an approval prompt, before anything else that speaks for or against it.
_REPORTED_LINE = "The Servonaut service lists this vault identity as reported lost or stolen."


#: Said before a question that is put a second time.
_ASKED_AGAIN = "The vault changed while you were answering. Look again: this may differ from what you saw."


def _number_lines(safety_number: str) -> list[str]:
    """The lines that show the number of a question, with the older one where there are two."""
    numbers = getattr(safety_number, "numbers", None)
    if numbers is None:
        return [f"Safety number: {safety_number}"]
    from . import safety_numbers  # it reaches back into this module

    said = safety_numbers.lines(numbers)
    return [*said, safety_numbers.COMPARE_FIRST] if numbers.older else said


def _identity_request_lines(entry: IdentityApprovalRequest, safety_number: str) -> list[str]:
    named = any(str(entry.get(key) or "").strip() for key in ("display_name", "name", "email"))
    label = member_label(entry) if named else f"a former member (user {entry.get('user_id')})"
    if entry.is_own_account:
        label = "your own account"
    if entry.reported_grant:
        return [
            f"The vault identity of {label} was reported as lost or compromised.",
            "They are the only one who can still give you access to this vault. Accept it only to get the "
            "vault back, and change the vault key right away.",
            f"Items saved under that identity are shown as they are; this computer can't tell whether {label} "
            "saved them. Check them before you use them.",
            *_number_lines(safety_number),
            "Accept only if they confirm exactly this safety number over a channel you trust.",
        ]
    if entry.registered_again:
        who = registered_question_who(entry)
        first = who[:1].upper() + who[1:]
        number = _number_lines(safety_number)
        if entry.reported:
            number[0] = f"{_REPORTED_LINE} {number[0]}"
        if not entry.seen_for:
            return [
                f"{first}'s vault identity was registered again, with the same keys you approved before.",
                *number,
                f"Approve it only if {who} confirms that they did this.",
            ]
        said = (
            [f"This computer first saw this ID for {who} with other keys."] if entry.seen_for_self else
            [f"This computer first saw this ID for {entry.seen_for}.", "One of the two was shown wrongly."]
        )
        if entry.seen_number:
            other = "the other keys" if entry.seen_for_self else entry.seen_for
            said.append(f"Safety number of {other}: {entry.seen_number}")
        return [*said, *number, f"Compare this safety number with {who} before approving."]
    if entry.retired and entry.was_reported:
        whose = "your account" if entry.is_own_account else label
        return [
            f"This earlier vault identity of {whose} was reported as lost or stolen.",
            "Approving it lets this computer open the vault's older keys and change the vault key.",
            "Whoever has what was lost can show the same number today.",
            *_number_lines(safety_number),
            "Compare the safety number with one written down before the report. Without one, leave it unapproved.",
        ]
    if entry.retired and entry.replaced is not None:
        whose = "your account" if entry.is_own_account else label
        when = f" on {entry.replaced}" if entry.replaced else ""
        return [
            f"This is an earlier vault identity of {whose}, which was replaced{when}.",
            *_number_lines(safety_number),
            "Compare the safety number with a computer or a note that still shows it.",
        ]
    if entry.retired:
        lines = [f"An earlier vault identity of {label} was never approved on this computer."]
    else:
        lines = [f"{'Your own account' if entry.is_own_account else label} has a changed vault identity that needs your approval."]
    if entry.reported:
        lines.append(_REPORTED_LINE)
    if entry.blocks_vault:
        lines.append(
            "Until you approve it, this vault cannot be opened on this computer: this identity "
            "rotated the vault key or granted your access."
        )
    else:
        lines.append("Until you approve it, items saved with it cannot be read on this computer.")
    own = entry.is_own_account
    if entry.retired:
        lines.append(
            f"It is no longer {'your' if own else 'their'} current identity, so "
            f"{'you' if own else 'they'} may not be able to show this number "
            f"{'yourself' if own else 'themselves'}. A teammate whose computer already trusts it can read "
            "it out with `servonaut vault verify-member`."
        )
        lines.append("Approving it also trusts vault versions and grants made with it.")
    elif own:
        lines.append(
            "Your vault identity changed since this computer last saw it: it was created on another "
            "computer, or Servonaut was set up again."
        )
    else:
        lines.append(
            "Their vault identity changed since this computer last saw it. Approve only if they "
            "confirm they set Servonaut up again (a new computer, a reset): otherwise someone "
            "else may be using their account."
        )
    lines.extend(_number_lines(safety_number))
    if own:
        lines.append("Approve it only if you created this identity on one of your own computers.")
        if entry.retired:
            lines.append("If you cannot compare it with the number on the computer that created it, leave it unapproved.")
    elif entry.retired:
        lines.append(
            "Approve only if someone you trust confirms exactly this safety number over a channel you trust."
        )
    else:
        lines.append("Approve only if they confirm exactly this safety number over a channel you trust.")
    return lines


def member_approval_lines(entry: Mapping[str, Any], safety_number: str, changed: bool) -> list[str]:
    """What an approver reads before a team member's vault identity is let into a vault.

    *entry* is the member's roster entry; *changed* says their identity is
    not the one this computer saw before. Every value may come from another
    user: callers show the lines as inert text.
    """
    again = [_ASKED_AGAIN] if getattr(safety_number, "again", False) else []
    if isinstance(entry, IdentityApprovalRequest):
        return [*again, *_identity_request_lines(entry, safety_number)]
    role = str(entry.get("role") or "").strip()
    label = f"{member_label(entry)}{f' ({role})' if role else ''}"
    if changed and entry.get("status") == "granted":
        lines = [f"{label} has a changed vault identity that needs your approval."]
    else:
        lines = [f"{label} is waiting for access to this vault."]
    if member_reported(entry):
        lines.append(_REPORTED_LINE)
    if changed:
        lines.append(
            "Their vault identity changed since this computer last saw it. Approve only if they "
            "confirm they set Servonaut up again (a new computer, a reset): otherwise someone "
            "else may be using their account."
        )
    lines.extend(_number_lines(safety_number))
    lines.append("Approve only if they confirm exactly this safety number over a channel you trust.")
    return [*again, *lines]


def grant_summary(results: Any) -> str:
    """What a grant-processing run did, in one or two sentences for people.

    *results* is ``process_grants``' list of per-vault outcomes (``accepted``,
    ``skipped`` and ``pending_confirmation`` entries).
    """
    runs = [run for run in results if isinstance(run, Mapping)] if isinstance(results, list) else []
    granted = sum(len(_rows(run.get("accepted"))) for run in runs)
    every_row = [row for run in runs for row in _rows(run.get("skipped"))]
    skipped_rows = [row for row in every_row if not isinstance(row, KeyWithheld)]
    unsupported = _unsupported(skipped_rows)
    unlisted = _unsupported(skipped_rows, UNLISTED_IDENTITY_REASON)
    outdated = _update_sentence(skipped_rows)
    held = _held_sentences(every_row)
    skipped = len(skipped_rows) - unsupported - unlisted - _unsupported(skipped_rows, APP_UPDATE_REASON) \
        - sum(1 for row in skipped_rows if _named_as_held(row))
    pending = [
        entry for run in runs for entry in _rows(run.get("pending_confirmation"))
        if isinstance(entry, Mapping)
    ]
    # Where members stand is only said for runs that processed grants: a run that
    # only reviewed identities has not looked at who is waiting.
    standing = [
        sentence for run in runs if run.get("grants_processed") is not False and (sentence := access_standing(run))
    ]
    standing += [
        terminal_safe(run[key])
        for run in runs for key in ("rotation_blocked", "rotation_not_allowed") if run.get(key)
    ]
    if any(entry.get("safety_number") == "" for entry in pending):
        from .safety_numbers import WRONG_SENTENCE  # it reaches back into this module

        standing.append(WRONG_SENTENCE)
    standing += [str(run["unnamed_holders_note"]) for run in runs if run.get("unnamed_holders_note")]
    for run in runs:
        if gone := no_longer_listed_sentence(run.get("no_longer_listed")):
            standing.append(f"{_in_vault(run)}{gone}" if len(runs) > 1 else gone)
    standing += [said for run in runs if (said := first_recipients_sentence(run.get("first_recipients")))]
    identity_sentences = _identity_sentences(runs)
    reported = [
        sentence for run in runs
        if (sentence := reported_recovery_keys_sentence(
            run.get("reported_recovery_keys"), _quoted_vault(run) if len(runs) > 1 else "the vault"))
    ]
    failures = [*_failure_sentences(runs), *_recovery_key_sentences(runs)]
    newer = _left_out_for_update(runs)
    if newer and all(run.get("needs_update") for run in runs):
        return newer
    if newer:
        failures.append(newer)
    failures += [terminal_safe(note) for run in runs for note in run.get("recovery_key_notes") or ()]
    failures += _recovery_key_lines(runs)
    if not (granted or skipped or unsupported or unlisted or outdated or held or pending or identity_sentences):
        if failures and len(_failure_sentences(runs)) == len(runs):
            # A vault whose key was changed before it failed still says what the change did.
            changed = any((run.get("vault_failed") or {}).get("key_changed") is True for run in runs)
            return " ".join([*failures, *(standing if changed else ()), *reported])
        return " ".join(["No one is waiting for access.", *standing, *failures, *reported])
    sentences = []
    if granted:
        sentences.append(f"Granted access to {_count(granted, 'member', 'members')}.")
    # A member who already has access is not waiting for it: only their changed identity needs approving.
    has_access = [entry for entry in pending if entry.get("already_granted") is True]
    pending = [entry for entry in pending if entry.get("already_granted") is not True]
    if pending:
        changed = sum(1 for entry in pending if entry.get("identity_changed") is True)
        waiting = f"{_count(len(pending), 'member still needs', 'members still need')} approval before getting access"
        if changed:
            waiting += f" ({changed} with a changed vault identity)"
        sentences.append(waiting + ".")
    if has_access:
        sentences.append(f"{_count(len(has_access), 'member has', 'members have')} a changed vault identity that needs approval.")
    if skipped:
        sentences.append(f"{_count(skipped, 'grant was', 'grants were')} not applied.")
    sentences += [str(run["reported_items_note"]) for run in runs if run.get("reported_items_note")]
    if unsupported:
        sentences.append(_unsupported_sentence(unsupported))
    if unlisted:
        sentences.append(_unlisted_sentence(unlisted))
    if outdated:
        sentences.append(outdated)
    sentences += held
    return " ".join([*sentences, *identity_sentences, *standing, *failures, *reported])


def _left_out_for_update(runs: list[Mapping[str, Any]]) -> str:
    """The vaults a run over all of them left out because opening them takes a newer version."""
    names = []
    for run in runs:
        vault = run.get("vault") if run.get("needs_update") else None
        if isinstance(vault, Mapping):
            name = shown_text(vault.get("name") or "", "Unnamed vault")
            names.append("your personal vault" if vault.get("kind") == "personal" else f'the team vault "{name}"')
    if not names:
        return ""
    return (
        f"Left out, because they use the new vault format: {', '.join(names)}. "
        "Update Servonaut on this computer to open them."
    )


def _recovery_key_lines(runs: list[Mapping[str, Any]]) -> list[str]:
    """Which recovery keys open the vaults whose key was changed in this run."""
    lines = []
    for run in runs:
        notes = run.get("recovery_key_change_notes") or ()
        said = [str(line) for line in (run.get("recovery_keys_line"), *notes) if line]
        if not said:
            continue
        name = (run.get("vault") or {}).get("name")
        about = f'In "{shown_text(name)}": ' if len(runs) > 1 and name else ""
        lines.append(about + " ".join(said))
    return lines


def _recovery_key_sentences(runs: list[Mapping[str, Any]]) -> list[str]:
    """Recovery keys that got the vault key in this run, or still cannot open their vault."""
    granted = sum(int(run.get("recovery_keys_granted") or 0) for run in runs)
    failed = sum(int(run.get("recovery_keys_failed") or 0) for run in runs)
    sentences = []
    if granted:
        sentences.append(f"{_count(granted, 'recovery key', 'recovery keys')} can now open the vault.")
    if failed:
        sentences.append(
            f"{_count(failed, 'recovery key', 'recovery keys')} still cannot open the vault; run this again."
        )
    errors = dict.fromkeys(
        terminal_safe(run["recovery_keys_error"]) for run in runs if run.get("recovery_keys_error")
    )
    sentences += [f"Recovery keys still cannot open the vault: {reason}." for reason in errors]
    return sentences


def _unsupported_sentence(number: int) -> str:
    """Said when members were left out because this version does not know their state."""
    return (
        f"{_count(number, 'member was', 'members were')} skipped: this version of Servonaut "
        "cannot handle their member state yet; update Servonaut."
    )


def _unlisted_sentence(number: int) -> str:
    """Said when members were left out whose identity could not be checked."""
    return (
        f"{_count(number, 'member was', 'members were')} skipped: the service did not list their vault identity "
        "with the vault, so it could not be checked."
    )


def _update_sentence(rows: Any) -> str:
    """Who got no access because their app is too old, by name; empty if nobody."""
    names = [
        shown_text(row.get("name") or "", f"user {row.get('user_id')}")
        for row in rows or () if _reason(row) == APP_UPDATE_REASON
    ]
    if not names:
        return ""
    return (
        f"{_people('No access yet for ', names, ':')} their Servonaut is too old for this vault. "
        "Ask them to update Servonaut, then run this again."
    )


class KeyWithheld(dict):
    """A result row of somebody with access who got no key, said in the words of the question.

    A type of its own, so that no row of a service answer can bring its own words.
    """

    def __init__(self, words: str, **row: Any) -> None:
        super().__init__(row)
        self.words = words


class NumberNoted(KeyWithheld):
    """A member's row whose number needs a sentence beside it: *words*, not part of --json."""


class ServiceSaid(KeyWithheld):
    """A row of the service's answer: *words* are its reason, said as the service's and no more."""


def _reason(row: Any) -> str:
    """The code a row was left out for, or "" for none this app can read: the service's rows are read here too."""
    reason = row.get("reason") if isinstance(row, Mapping) else None
    return reason if isinstance(reason, str) else ""


def _rows(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _named_as_held(row: Any) -> bool:
    return _reason(row) in _HELD_BACK and bool(row.get("name"))


def _people(before: str, labels: list[str], after: str) -> str:
    """A list of people by name inside a sentence, which demo mode exchanges as written.

    The stand-in goes by the name without the address, as the screens show it elsewhere.
    """
    names = [label.rsplit(" <", 1)[0] if label.endswith(">") else label for label in labels]
    return _naming(before, "person", names, labels, after)


def quoted_key_label(label: str, shown: str) -> str:
    """*shown*, to stand between quotation marks: a recovery key's label, which somebody chose."""
    _naming('"', "key", [label], [shown], '"')
    return shown


def _held_sentences(rows: Any) -> list[str]:
    """Who got no vault key and why, by name."""
    said: dict[tuple[str, str], list[str]] = {}
    for row in rows or ():
        if isinstance(row, KeyWithheld):
            lead = "The service says it made no grant for" if isinstance(row, ServiceSaid) else "No vault key for"
            said.setdefault((lead, row.words), []).append(shown_text(row["name"], limit=NAME_LENGTH + SHOWN_LENGTH))
    sentences = [f"{_people(f'{lead} ', names, ':')} {why}." for (lead, why), names in said.items()]
    for reason, why in _HELD_BACK.items():
        names = [shown_text(row["name"], limit=NAME_LENGTH + SHOWN_LENGTH) for row in rows or ()
                 if not isinstance(row, KeyWithheld) and _named_as_held(row) and row["reason"] == reason]
        if names:
            sentences.append(f"{_people('No vault key for ', names, ':')} {why}.")
    return sentences


def _unsupported(rows: Any, reason: str = UNKNOWN_STATUS_REASON) -> int:
    """How many rows were left out for *reason*."""
    return sum(1 for row in rows or ()
               if not isinstance(row, KeyWithheld) and _reason(row) == reason)


def _failure_sentences(runs: list[Mapping[str, Any]]) -> list[str]:
    """One sentence per vault the run could not process."""
    sentences = []
    for run in runs:
        failure = run.get("vault_failed")
        if not isinstance(failure, Mapping):
            continue
        label = vault_owner_label(run)
        if label == "the vault":
            vault = run.get("vault") if isinstance(run.get("vault"), Mapping) else {}
            label = f"the vault {terminal_safe(vault.get('vault_id') or '')}".rstrip()
        reason = terminal_safe(failure.get("reason") or "")
        said = f"{label[0].upper()}{label[1:]} was not processed"
        if failure.get("key_changed") is True:
            said = f"The key of {label} was changed, but the run stopped after that"
        command = run.get(RECOVERY_KEY_ONLY)
        if command is not None:  # another run cannot open it
            how = f"; run `{terminal_safe(command)}`" if command else ""
            sentences.append(f"{said}: it opens with its recovery key only{how}.")
            continue
        silent = failure.get("retry_helps") is False or failure.get("says_when") is True
        again = "" if silent else " Run this again to retry it."
        stop = "" if reason.endswith(SENTENCE_ENDS) else "."
        sentences.append(f"{said}{f': {reason}' if reason else ''}{stop}{again}")
    return sentences


def key_change_notes(changed: Any) -> list[str]:
    """What else a change of a vault key has to say: what could not be noted, and about its recovery keys."""
    answer = changed if isinstance(changed, Mapping) else {}
    notes = (answer.get("state_note"), *(answer.get("recovery_key_change_notes") or ()))
    return list(dict.fromkeys(str(note) for note in notes if note))


def reported_recovery_keys_sentence(keys: Any, vault: str = "the vault") -> str:
    """That recovery keys of a reported identity got the new vault key too, or "" for none.

    *keys* are ``keys_of_reported_identities``' rows.  A label is a name somebody
    chose: it is shown short and cannot close the quotation marks around it.
    """
    rows = [key for key in keys or () if isinstance(key, Mapping)]
    gone = [key for key in rows if key.get("change_command")]
    unknown = [key for key in rows if key.get("check_command")]
    listed = [key for key in rows if key not in gone and key not in unknown]
    return " ".join(filter(None, (
        _reported_keys(listed, vault, _how_to_remove(listed)), _reported_keys(unknown, vault, _look_first(unknown)),
        _reported_keys_gone(gone, vault))))


def _quoted_labels(rows: list[Mapping[str, Any]]) -> list[str]:
    quoted = []
    for key in rows:
        shown = unquoted(shown_text(key.get("label"), "unnamed"))
        if shown_text(key.get("label")):
            quoted_key_label(str(key["label"]), shown)
        quoted.append(f'"{shown}"')
    return quoted


def _how_to_remove(rows: list[Mapping[str, Any]]) -> str:
    commands = [str(key["remove_command"]) for key in rows if key.get("remove_command")]
    them = "it" if len(rows) == 1 else "them"
    return f"Remove {them} with {', '.join(commands)}." if commands else f"Ask the team's owner to remove {them}."


def _look_first(rows: list[Mapping[str, Any]]) -> str:
    """Before a removal, where no list from after the change was read: an ID may stand for another key."""
    if not rows:
        return ""
    listed = "it is" if len(rows) == 1 else "they are"
    return (f"The list could not be looked up again after that, so look whether {listed} still listed before "
            f"you remove anything. Run {rows[0]['check_command']}.")


def _reported_keys(rows: list[Mapping[str, Any]], vault: str, advice: str) -> str:
    labels = _quoted_labels(rows)
    if not labels:
        return ""
    if len(labels) == 1:
        return (
            f"The recovery key {labels[0]} opens {vault} with the new vault key too. It was registered "
            "with a vault identity that was reported as lost or stolen; the Servonaut service keeps "
            f"such a key when it is older than the report. {advice}"
        )
    among = "among them " if len(labels) > 3 else ""
    return (
        f"{len(labels)} recovery keys ({among}{', '.join(labels[:3])}) open {vault} with the new vault key "
        "too. They were registered with a vault identity that was reported as lost or stolen; the "
        f"Servonaut service keeps such keys when they are older than the report. {advice}"
    )


def _reported_keys_gone(rows: list[Mapping[str, Any]], vault: str) -> str:
    """Of keys that got the new vault key and are not listed as such any more: nothing is left to remove."""
    labels = _quoted_labels(rows)
    if not labels:
        return ""
    change = f"Run {rows[0]['change_command']}."
    if len(labels) == 1:
        return (
            f"The recovery key {labels[0]} got the new vault key too and is not listed any more. It was "
            "registered with a vault identity that was reported as lost or stolen, and it can open "
            f"{vault} until the vault key is changed again. {change}"
        )
    among = "among them " if len(labels) > 3 else ""
    return (
        f"{len(labels)} recovery keys ({among}{', '.join(labels[:3])}) got the new vault key too and are not "
        "listed any more. They were registered with a vault identity that was reported as lost or stolen, "
        f"and they can open {vault} until the vault key is changed again. {change}"
    )


#: How many of those who get a key for the first time a sentence names.
_FIRST_NAMED = 5


def first_recipient_label(person: Mapping[str, Any]) -> str:
    """One of the ``first_recipients`` of a result: name and user id."""
    name, user_id = terminal_safe(person.get("name") or ""), terminal_safe(person.get("user_id"))
    return f"{name} (user {user_id})" if name else f"user {user_id}"


def first_recipients_sentence(people: Any) -> str:
    """Who got a vault key from this computer for the first time; empty if nobody did."""
    rows = [row for row in people or () if isinstance(row, Mapping)]
    if not rows:
        return ""
    named = rows[:_FIRST_NAMED]
    more = len(rows) - _FIRST_NAMED
    return _naming(
        "For the first time from this computer: ", "person",
        [str(row.get("name") or "") or f"user {row.get('user_id')}" for row in named],
        [first_recipient_label(row) for row in named], f"{f' and {more} more' if more > 0 else ''}.")


#: Words of a built sentence that name somebody, with how to put them together again around other names.
#: Demo mode replaces them as a whole: a short name or an unusual address can't be picked out afterwards.
_NAMING: dict[str, tuple[str, str, tuple[str, ...], str]] = {}
_MAX_NAMING = 500


def naming_words() -> list[tuple[str, tuple[str, str, tuple[str, ...], str]]]:
    """The longest first, so that no list is replaced as part of another."""
    return sorted(_NAMING.items(), key=lambda item: len(item[0]), reverse=True)


def _naming(before: str, kind: str, names: list[str], shown: list[str], after: str = "") -> str:
    words = f"{before}{', '.join(shown)}{after}"
    _NAMING[words] = (before, kind, tuple(names), after)
    while len(_NAMING) > _MAX_NAMING:
        del _NAMING[next(iter(_NAMING))]
    return words


def _in_vault(run: Mapping[str, Any]) -> str:
    """``In <the vault>: ``, as ``_quoted_vault`` names it."""
    vault = run.get("vault") if isinstance(run.get("vault"), Mapping) else {}
    for key, kind, before in (("team_name", "team", 'In the vault of "'), ("name", "vault", 'In the vault "')):
        if shown := unquoted(shown_text(vault.get(key) or "")):
            return _naming(before, kind, [str(vault[key])], [shown], '": ')
    return "In the vault: "


def no_longer_listed_sentence(rows: Any) -> str:
    """Who held the key when last read here and is not listed any more; empty if nobody."""
    listed = [row for row in _rows(rows) if isinstance(row, Mapping)]
    if not listed:
        return ""
    names = [
        str(row.get("display_name") or row.get("name") or "").strip() or str(row.get("email") or "").strip()
        or f"user {row.get('user_id')}" for row in listed
    ]
    said = _naming("gets no new key: ", "person", names, [terminal_safe(member_label(row)) for row in listed])
    return f"Had access when this computer last read the vault, is no longer listed and {said}."


def no_longer_listed_lines(results: Any) -> list[str]:
    """For each vault of a grant run that has one, the line naming the vault and the people."""
    return [
        f"{_in_vault(run)}{line}"
        for run in _rows(results)
        if isinstance(run, Mapping) and (line := no_longer_listed_sentence(run.get("no_longer_listed")))
    ]


def rotation_summary(result: Any) -> str:
    """What a vault key rotation did, in one or two sentences for people.

    *result* is the service's answer (``current_version``, ``grants_created``,
    ``skipped_recipients``) with what this client added: the ``vault`` it
    changed and its own findings.
    """
    answer = result if isinstance(result, Mapping) else {}
    vault = answer.get("vault") if isinstance(answer.get("vault"), Mapping) else {}
    skipped = _rows(answer.get("skipped"))
    name = f'"{shown_text(vault["name"])}"' if vault.get("name") else "the vault"
    version = answer.get("current_version")
    sentences = [f"The key of {name} was replaced{f' (now version {version})' if type(version) is int else ''}."]
    if vault.get("kind") == "team":
        granted = answer.get("grants_created")
        if type(granted) is int:
            sentences.append(f"{_count(granted, 'person has', 'people have')} access.")
        # Those this client has its own finding about are spoken of below.
        named = [row.get("user_id") for row in skipped if isinstance(row, Mapping)]
        waiting = sum(
            1 for row in _rows(answer.get("skipped_recipients"))
            if isinstance(row, Mapping) and row.get("user_id") not in named
        )
        if waiting:
            sentences.append(f"{_count(waiting, 'person is', 'people are')} still waiting for it.")
    if first := first_recipients_sentence(answer.get("first_recipients")):
        sentences.append(first)
    for key in ("recovery_keys_line", "reported_items_note", "others_wait_note", "unnamed_holders_note"):
        if answer.get(key):
            sentences.append(str(answer[key]))
    if unsupported := _unsupported(skipped):
        sentences.append(_unsupported_sentence(unsupported))
    if unlisted := _unsupported(skipped, UNLISTED_IDENTITY_REASON):
        sentences.append(_unlisted_sentence(unlisted))
    if outdated := _update_sentence(skipped):
        sentences.append(outdated)
    sentences += _held_sentences(skipped)
    if gone := no_longer_listed_sentence(answer.get("no_longer_listed")):
        sentences.append(gone)
    if reported := reported_recovery_keys_sentence(answer.get("reported_recovery_keys")):
        sentences.append(reported)
    return " ".join([*sentences, *key_change_notes(answer)])


def _identity_sentences(runs: list[Mapping[str, Any]]) -> list[str]:
    """What the identity review of a grant run did: approved, kept waiting, or a vault left closed.

    The keys are produced by the client for every run; a run without them
    (older callers, hand-built results) simply says nothing here.
    """
    approved = waiting = 0
    sentences = []
    for run in runs:
        outcome = run.get("identity_approvals")
        outcome = outcome if isinstance(outcome, Mapping) else {}
        approved += len([entry for entry in outcome.get("approved") or [] if isinstance(entry, Mapping)])
        if run.get("vault_blocked") is True:
            label = vault_owner_label(run)
            # The label is a team or vault name: never change its letters, only capitalise our own words.
            label = f"The {label[4:]}" if label.startswith("the vault") else label
            sentences.append(f"{label} cannot be opened on this computer until a vault identity is approved.")
        else:
            waiting += len([entry for entry in outcome.get("pending") or [] if isinstance(entry, Mapping)])
    head = []
    if approved:
        head.append(f"Approved {_count(approved, 'vault identity', 'vault identities')}.")
    tail = []
    if waiting:
        verb = "vault identity still needs" if waiting == 1 else "vault identities still need"
        what = "it signed" if waiting == 1 else "they signed"
        tail.append(f"{waiting} {verb} your approval; what {what} stays untrusted on this computer.")
    return [*head, *sentences, *tail]


# Where a team vault's members stand, in the order they are said; statuses
# not listed are counted under the last phrase.
_STANDING = (
    (("granted",), "has access", "have access"),
    (("awaiting_confirmation",), "is waiting for e-mail confirmation", "are waiting for e-mail confirmation"),
    (("awaiting_identity",), "needs Vault setup", "need Vault setup"),
    (("awaiting_grant", "awaiting_approval", "identity_changed"), "is waiting for access", "are waiting for access"),
    (("not_eligible",), "is a viewer", "are viewers"),
    (("identity_compromised",), "needs a new vault identity", "need a new vault identity"),
    ((_CANNOT_BE_LET_IN,), "can't be let in now", "can't be let in now"),
)


def vault_owner_label(run: Mapping[str, Any]) -> str:
    """A grant run's vault as people say it: "Example team's vault", else its name."""
    vault = run.get("vault") if isinstance(run.get("vault"), Mapping) else {}
    team = terminal_safe(vault.get("team_name") or "").strip()
    if team:
        return f"{team}'s vault"
    name = shown_text(vault.get("name") or "")
    return f'the vault "{name}"' if name else "the vault"


def _access_to(run: Mapping[str, Any]) -> str:
    """``access to <the vault>.``, as ``vault_owner_label`` names it."""
    vault = run.get("vault") if isinstance(run.get("vault"), Mapping) else {}
    if team := terminal_safe(vault.get("team_name") or "").strip():
        return _naming("access to ", "team", [str(vault["team_name"])], [team], "'s vault.")
    if name := shown_text(vault.get("name") or ""):
        return _naming('access to the vault "', "vault", [str(vault["name"])], [name], '".')
    return "access to the vault."


def _quoted_vault(run: Mapping[str, Any]) -> str:
    """The same vault inside a sentence that its name cannot continue or turn around."""
    vault = run.get("vault") if isinstance(run.get("vault"), Mapping) else {}
    if team := unquoted(shown_text(vault.get("team_name") or "")):
        return f'the vault of "{team}"'
    name = unquoted(shown_text(vault.get("name") or ""))
    return f'the vault "{name}"' if name else "the vault"


def access_standing(run: Mapping[str, Any]) -> str:
    """Where a team vault's members stand after a grant run, or "" for a personal vault."""
    vault = run.get("vault") if isinstance(run.get("vault"), Mapping) else {}
    counts = run.get("access_counts")
    if vault.get("kind") != "team" or not isinstance(counts, Mapping) or not counts:
        return ""
    known = {status for statuses, _one, _many in _STANDING for status in statuses}
    parts = []
    for statuses, one, many in _STANDING:
        number = sum(int(counts.get(status) or 0) for status in statuses)
        if number:
            parts.append(_count(number, one, many))
    other = sum(int(value or 0) for status, value in counts.items() if status not in known)
    if other:
        parts.append(_count(other, "has another status", "have another status"))
    return f"In {vault_owner_label(run)}: {', '.join(parts)}." if parts else ""


def person_label(entry: Mapping[str, Any]) -> str:
    """A vault member as a notice names them."""
    return terminal_safe(member_label(entry))


def granted_access_lines(
    results: Any, person: Callable[[Mapping[str, Any]], str] = person_label,
) -> list[str]:
    """One sentence per vault in which a grant run gave members access, for a toast.

    *person* names each member. Demo mode puts its stand-ins in here: a list of
    names can't be picked out of the finished sentence.
    """
    runs = [run for run in results if isinstance(run, Mapping)] if isinstance(results, list) else []
    lines = []
    for run in runs:
        first = first_recipients_sentence(run.get("first_recipients"))
        members = [m for m in run.get("granted_members") or [] if isinstance(m, Mapping)]
        if not members:
            lines += [first] if first else []
            continue
        names = [person(member) for member in members]
        who = names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"
        verb = "now has" if len(names) == 1 else "now have"
        lines.append(f"{who} {verb} {_access_to(run)}")
        lines += [first] if first else []
    return lines


# Said before an SSH key rotation's outcome when it rotated the vault key first.
VAULT_KEY_ROTATED_FIRST = (
    "The vault key was rotated first, as the service required (usually after a member leaves)."
)


def vault_key_rotated_first(outcome: Mapping[str, Any]) -> str:
    """What to say before an SSH key rotation's outcome when the vault key was rotated first."""
    if outcome.get("vault_key_rotated") is not True:
        return ""
    rows = outcome.get("members_skipped")
    said = [VAULT_KEY_ROTATED_FIRST]
    if first := first_recipients_sentence(outcome.get("first_recipients")):
        said.append(first)
    if unsupported := _unsupported(rows):
        said.append(_unsupported_sentence(unsupported))
    if unlisted := _unsupported(rows, UNLISTED_IDENTITY_REASON):
        said.append(_unlisted_sentence(unlisted))
    if outdated := _update_sentence(rows):
        said.append(outdated)
    said += _held_sentences(rows)
    if gone := no_longer_listed_sentence(outcome.get("no_longer_listed")):
        said.append(gone)
    if reported := reported_recovery_keys_sentence(outcome.get("reported_recovery_keys")):
        said.append(reported)
    return " ".join([*said, *key_change_notes(outcome)])


def ssh_rotation_failure(result: Any, *, retry: str) -> str:
    """Why an SSH key rotation stopped and what to do next, for people.

    *result* is ``rotate_ssh_key``'s outcome when ``rotated`` is false;
    *retry* says how to start the rotation again on the calling surface.
    Until the vault item is saved, every new key is taken off the hosts again
    and each keeps its old key; after that, the old key may still be on some.
    """
    outcome = result if isinstance(result, Mapping) else {}
    hosts = [host for host in outcome.get("hosts") or [] if isinstance(host, Mapping)]
    reason = outcome.get("error")
    stopped = (
        f"SSH key rotation did not finish ({terminal_safe(reason)})." if reason
        else "SSH key rotation did not finish."
    )
    if outcome.get("item_written") is False:
        left = [terminal_safe(host.get("server_id")) for host in hosts if host.get("status") == "new_key_left"]
        if not left:
            return (
                f"{stopped} Nothing changed on the servers: the old key is still in place and no new key "
                f"was left behind. The exposure stays open; {retry} once the cause is fixed."
            )
        new_key = terminal_safe(outcome.get("public_fingerprint") or "")
        return (
            f"{stopped} The old key is still in place on every server, but the unused new key"
            f"{f' ({new_key})' if new_key else ''} could not be removed from: {', '.join(left)}; "
            f"delete its line from authorized_keys there. The exposure stays open; {retry} once the cause is fixed."
        )
    unfinished = [
        terminal_safe(host.get("server_id")) for host in hosts if host.get("status") != "old_key_removed"
    ]
    return (
        f"{stopped} The exposed key may still log in to: {', '.join(unfinished) or 'the selected servers'}. "
        f"The exposure stays open; remove the old key from those servers, then {retry}."
    )


# Shown in the import dialog and printed by the CLI before a key goes into a team vault.
TEAM_VAULT_KEY_NOTE = (
    "Everyone with access to this team vault can reveal and copy any private key you "
    "import into it, and keep that copy after leaving the team. To avoid that, give each "
    "member their own key, or use SSH certificates (servonaut ca enable)."
)


def key_change_required(vault: Mapping[str, Any]) -> bool:
    """Whether the service says this vault's key has to be changed, by this user or somebody else."""
    rotation = vault.get("rotation")
    return isinstance(rotation, Mapping) and (
        rotation.get("required") is True or rotation.get("vault_required") is True
    )


def vault_allows(vault: Mapping[str, Any], permission: str) -> bool:
    """Whether the vault's ``permissions`` allow *permission* (``write_items``, ``rotate``,
    ``grant``, ``manage`` or ``view_exposures``).

    False only when the service says so; one that says nothing is asked and decides.
    """
    permissions = vault.get("permissions")
    return not isinstance(permissions, Mapping) or permissions.get(permission) is not False


def may_change_vault_key(vault: Mapping[str, Any]) -> bool:
    """False only when the service says this vault identity can't; an older service says nothing."""
    return vault_allows(vault, "rotate")


def own_identity_reported(vault: Mapping[str, Any], user_id: object, trust_status: object = None) -> bool:
    """Whether the reader's own identity is known to be reported; False when nothing says so."""
    if trust_status == "compromised":
        return True
    return user_id is not None and any(
        isinstance(entry, Mapping) and entry.get("user_id") == user_id
        and entry.get("status") == "identity_compromised"
        for entry in vault.get("roster") or []
    )


def key_change_refusal(vault: Mapping[str, Any], *, reported: bool) -> str:
    """Why this reader can't change the vault key: ``reported``, ``role`` or ``unknown``.

    ``unknown``: the service says no and nothing tells why, so no reason is given.
    """
    if reported:
        return "reported"
    return "role" if vault.get("my_role") not in {"owner", "admin"} else "unknown"


def key_change_not_allowed(vault: Mapping[str, Any], *, reported: bool) -> str:
    """Why the vault key is not changed here, and who can change it."""
    name = shown_text(vault.get("name") or "", "Unnamed vault")
    due = key_change_required(vault)
    reason = key_change_refusal(vault, reported=reported)
    if reason == "unknown":
        lead = f'The key of "{name}" must be changed, but it' if due else f'The key of "{name}"'
        return f"{lead} can't be changed from this computer now."
    if reason == "role":
        lead = f'The key of "{name}" must be changed: only' if due else "Only"
        what = "can do that" if due else f'can change the key of "{name}"'
        return f"{lead} an owner or admin {what}."
    lead = (
        f'The key of "{name}" must be changed, but this vault identity can\'t do it'
        if due else f'This vault identity can\'t change the key of "{name}"'
    )
    return f"{lead}: an owner or admin whose vault identity was not reported can."


def key_change_required_line(vault: Mapping[str, Any], user_id: object = None) -> str | None:
    """What to do about it, by what this user may do; None when nothing is due."""
    if not key_change_required(vault):
        return None
    name = shown_text(vault.get("name") or "", "Unnamed vault")
    if vault.get("my_role") not in {"owner", "admin"}:
        return f'The key of "{name}" must be changed: ask an owner or admin to do it.'
    if not may_change_vault_key(vault):
        return key_change_not_allowed(vault, reported=own_identity_reported(vault, user_id))
    vault_id = terminal_safe(vault.get("vault_id") or "")
    return f'The key of "{name}" must be changed: run `servonaut vault rotate --vault {vault_id} --yes`.'


#: What a whole sentence ends with.
SENTENCE_ENDS = (".", "!", "?", "\u2026", "\u3002")


def failed_line(label: str, reason: str) -> str:
    """A failure as one line: a whole sentence stands alone, a fragment goes in brackets after *label*."""
    if reason[:1].isupper() and reason.endswith(SENTENCE_ENDS):
        return reason
    return f"{label} ({reason.removesuffix('.')})."
