"""What the upgrade screen says: built from the service's review, never from its sentences."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any, NamedTuple, Optional

from textual.content import Content

from servonaut.i18n import tr, trc, trn
from servonaut.screens._vault_blocked import installation_sentence
from servonaut.screens._vault_status_part import exposed_sentence
from servonaut.services.vault.display import quoted_person, role_label
from servonaut.services.vault.format_upgrade import StepRefused
from servonaut.services.vault.removed_keys import short_id
from servonaut.services.vault.safety_numbers import covering

#: Names said in one line; the review lists everybody.
_NAMED = 5


class Line(NamedTuple):
    """One line of a box; a line that belongs to the one above it is set in."""

    content: Content
    inset: bool = False


def line(text: str, style: str = "") -> Line:
    return Line(Content.styled(text, style))


def inset(text: str, style: str = "") -> Line:
    return Line(Content.styled(text, style), True)


def gap() -> Line:
    return Line(Content(""))


class Words:
    """The names and counts of one review, as they may be shown now.

    *hide_name* gives a stand-in for a name in demo mode, *show* redacts a
    text, and *own_id* is the reader's user id where it is known.
    """

    def __init__(
        self, overview: Any, *, show: Callable[[object], str], hide_name: Callable[[object], str],
        own_id: Optional[int], demo: bool, said: Callable[[str], str],
    ) -> None:
        self.overview, self.review = overview, overview.review
        self._show, self._hide_name, self._own_id, self._demo = show, hide_name, own_id, demo
        self._said = said
        people = overview.in_full.get("people") if isinstance(overview.in_full, Mapping) else None
        self._people = {row[0]: (row[1], row[2]) for row in people or ()}
        self._names = self._unambiguous()

    # -- names -----------------------------------------------------------------

    def _plain_name(self, user_id: int) -> str:
        name, email = self._people.get(user_id, ("", ""))
        if not name and not email:  # a fake or an older answer: the quoted form it made
            return self._show(self.overview.quoted.get(user_id, ""))
        if self._demo:
            name, email = self._hide_name(name) if name else "", self._show(email) if email else ""
        return quoted_person(name, email)

    def _unambiguous(self) -> dict[int, str]:
        """Each person as named here; two who would read the same also get their id."""
        ids = {*self._people, *self.overview.names, *(entry.user_id for entry in self.review.recipients)}
        named = {user_id: self._plain_name(user_id) for user_id in ids}
        counted: dict[str, int] = {}
        for shown in named.values():
            counted[shown] = counted.get(shown, 0) + 1
        for user_id, shown in named.items():
            if not shown and user_id == self._own_id:
                named[user_id] = tr("You")
            elif not shown:
                named[user_id] = tr("user {id}", id=user_id)
            elif counted[shown] > 1:
                named[user_id] = f"{shown} {tr('user {id}', id=user_id)}"
        return named

    def name(self, user_id: int) -> str:
        return self._names.get(user_id) or tr("user {id}", id=user_id)

    def some(self, names: list[str]) -> str:
        """The first few names, and how many more there are."""
        shown = ", ".join(names[:_NAMED])
        more = len(names) - _NAMED
        if more > 0:
            shown = f"{shown} {trn('and {count} more', 'and {count} more', count=more)}"
        return shown

    def person(self, user_id: int, marks: Iterable[str] = ()) -> Content:
        """The name in bold, the role after it, then what to know about them."""
        parts: list[Any] = [(self.name(user_id), "bold")]
        role = self.overview.roles.get(user_id, "")
        if role:
            parts.append(f" · {self._show(role_label(role))}")
        noted = (self._show(self._said(mark)) for mark in self.overview.marks.get(user_id, ()))
        said = "; ".join([*marks, *noted])
        if said:
            parts.append(f" ({said})")
        return Content.assemble(*parts)

    def devices(self) -> list[str]:
        """The reader's computers to update; one only the service knows is counted, not named."""
        outdated = self.review.own_devices_outdated
        known = self.overview.devices
        named = [
            self._hide_name(known[key]) if self._demo else self._show(known[key])
            for key in outdated if key in known
        ]
        more = len(outdated) - len(named)
        if more:
            named.append(trn(
                "{count} more computer the service names", "{count} more computers the service names", count=more))
        return named

    # -- who cannot open it ----------------------------------------------------

    def shut_out(self) -> list[tuple[str, str, tuple[int, ...]]]:
        """``(reason, "{names}: reason", user ids)`` for everybody who cannot open it afterwards."""
        review = self.review
        groups = (
            (tr("until they update Servonaut"), tr("{names}: until they update Servonaut"), review.without_keys),
            (tr("until you approve their new identity"), tr("{names}: until you approve their new identity"),
             review.awaiting_approval),
            (tr("their keys could not be checked"), tr("{names}: their keys could not be checked"),
             tuple(user_id for user_id, _code in review.unusable_keys)),
            (tr("can't be given a key as they are listed"), tr("{names}: can't be given a key as they are listed"),
             review.not_grantable),
        )
        listed = {user_id for _reason, _sentence, ids in groups for user_id in ids}
        rest = tuple(user_id for user_id in review.loses_access if user_id not in listed)
        kept = [group for group in groups if group[2]]
        if rest:
            kept.append(("", "{names}", rest))  # not-ui: a placeholder alone
        return kept

    def cannot_count(self) -> int:
        return len({user_id for _reason, _sentence, ids in self.shut_out() for user_id in ids})

    def can_count(self) -> int:
        return len(self.review.recipients)

    # -- the review ------------------------------------------------------------

    def who(self) -> list[Line]:
        """The left box: who can open the vault."""
        lines: list[Line] = []
        cannot = self.cannot_count()
        if cannot:
            lines.append(line(trn(
                "Cannot open it afterwards ({count})", "Cannot open it afterwards ({count})", count=cannot),
                "$warning"))
            for reason, _sentence, ids in self.shut_out():
                for user_id in ids:
                    parts: list[Any] = [self.person(user_id)]
                    if reason:
                        parts += ["  ", Content.styled(reason, "$warning")]
                    if user_id in self.review.loses_access:
                        parts += [" · ", Content.styled(tr("can open it today"), "$warning")]
                    lines.append(Line(Content.assemble(*parts), True))
            lines.append(gap())
        lines.append(line(trn(
            "Can open it afterwards ({count})", "Can open it afterwards ({count})", count=self.can_count()), "bold"))
        for entry in self.review.recipients:
            lines.append(Line(self.person(entry.user_id, self._marks_of(entry)), True))
            if entry.first_sight:
                lines.append(self._number_of(entry))
        if self.overview.known_since:
            lines += [gap(), line(tr(
                "This computer has known this vault only since {day}, so it cannot say who was added before that.",
                day=self.overview.known_since))]
        if self.overview.unlisted:
            count = len(self.overview.unlisted)
            lines += [gap(), line(trn(
                "The service names {count} person the member list does not show.",
                "The service names {count} people the member list does not show.", count=count), "$warning")]
            lines += [inset(tr("user {id}", id=user_id)) for user_id in self.overview.unlisted]
        if self.overview.items_problem:
            lines += [gap(), line(
                tr("Some items need your decision first. Continue asks about them."), "$warning")]
        return lines

    def _number_of(self, entry: Any) -> Line:
        """The safety number of somebody whose keys this computer sees for the first time."""
        identity = entry.identity
        number = covering(identity.fingerprint, identity.keys_fingerprint).number
        return inset(tr("Safety number: {number}", number=tr("(hidden)") if self._demo else number))

    def _marks_of(self, entry: Any) -> list[str]:
        marks = []
        if entry.user_id == self._own_id and self.name(entry.user_id) != tr("You"):
            marks.append(tr("you"))
        if entry.first_access:
            marks.append(tr("new: cannot open it today"))
        if entry.first_sight:
            marks.append(tr("this computer sees their keys for the first time"))
        return marks

    def urgent(self) -> bool:
        """Whether the right box holds what must be seen first where the boxes are stacked."""
        return bool(self.review.own_devices_outdated) or "sole_holder" in self.review.warnings

    def what_else(self) -> list[Line]:
        """The right box: everything else the upgrade changes; empty when there is nothing."""
        sections = [section for section in (
            self._sole_holder(), self._own_computers(), self._member_computers(), self._scripts(),
            self._recovery_keys(), self._service_differs(),
        ) if section]
        lines: list[Line] = []
        for section in sections:
            if lines:
                lines.append(gap())
            lines += section
        return lines

    def nothing_else(self) -> Line:
        return line(tr("Checked, nothing to report: your other computers, recovery keys, named secrets."))

    def no_recovery_key(self) -> list[Line]:
        """What still opens a vault after the upgrade without a vault recovery key, where that is news."""
        if self.overview.personal:  # it follows the identity
            return [line(tr("Your identity recovery key opens it if you lose every device."))]
        if self.review.removed_recovery_keys:  # a new one is made right after
            return []
        return [line(tr("After the upgrade no vault recovery key opens this vault."), "$warning")]

    def _sole_holder(self) -> list[Line]:
        if "sole_holder" not in self.review.warnings:
            return []
        if sum(role in ("owner", "admin") for role in self.overview.roles.values()) <= 1:  # nobody to wait for
            return [line(tr("You are the only owner or admin."), "$warning")]
        managers = [
            user_id for user_id in self.review.without_keys
            if self.overview.roles.get(user_id) in ("owner", "admin")]
        if len(managers) == 1:
            after = tr("Nobody else can let people in or change the vault key until {name} has updated.",
                       name=self.name(managers[0]))
        else:
            after = tr("Nobody else can let people in or change the vault key until another owner or admin has "
                       "updated.")
        return [line(tr("You will be the only owner or admin who can open it"), "$warning"), inset(after)]

    def _own_computers(self) -> list[Line]:
        if not self.review.own_devices_outdated:
            return []
        lines = [line(tr("Your own computers"), "$warning"), inset(tr(
            "Update Servonaut on these first, or they can no longer open this vault: {names}",
            names=", ".join(self.devices())))]
        if self.overview.personal:
            lines.append(inset(tr("Memory Sync and config sync stop on those computers until they are updated.")))
        return lines

    def _member_computers(self) -> list[Line]:
        behind = self.review.members_with_outdated_devices
        if not behind:
            return []
        return [
            line(tr("Other members' computers"), "bold"),
            inset(trn(
                "{count} member has a computer that cannot open this vault until it is updated.",
                "{count} members have a computer that cannot open this vault until it is updated.",
                count=len(behind))),
            *(inset(self.name(user_id)) for user_id in behind),
        ]

    def _scripts(self) -> list[Line]:
        secrets, emergency = self.review.named_secrets, self.review.emergency_keys
        if not secrets and not emergency:
            return []
        lines = [line(tr("Scripts and servers"), "bold")]
        if secrets:
            lines.append(inset(trn("{count} named secret", "{count} named secrets", count=secrets)))
        if emergency:
            lines.append(inset(trn("{count} emergency key", "{count} emergency keys", count=emergency)))
        lines.append(inset(tr(
            "A script or server that reads them with an older Servonaut can no longer read them.")))
        return lines

    def key_id(self, escrow_id: str) -> str:
        return tr("(hidden)") if self._demo else self._show(short_id(escrow_id))

    def recovery_sentence(self) -> str:
        """What happens to the recovery keys; empty when the vault has none."""
        removed = self.review.removed_recovery_keys
        if not removed:
            return ""
        if len(removed) > 1:
            return trn(
                "{count} recovery key stops working. You get one new key in the next step.",
                "{count} recovery keys stop working. You get one new key in the next step.", count=len(removed))
        key = removed[0]
        if key.label is None:
            return tr("A recovery key without a readable label ({key}) stops working. You get a new one in the "
                      "next step.", key=self.key_id(key.escrow_id))
        return tr("“{label}” ({key}) stops working. You get a new one in the next step.",
                  label=self.label(key.label), key=self.key_id(key.escrow_id))

    def label(self, label: str) -> str:
        return self._hide_name(label) if self._demo else self._show(label)

    def _recovery_keys(self) -> list[Line]:
        said = self.recovery_sentence()
        return [line(tr("Recovery key"), "bold"), inset(said)] if said else []

    def _service_differs(self) -> list[Line]:
        if "service_differs" not in self.review.warnings:
            return []
        return [line(tr("The service counts differently"), "bold"), inset(tr(
            "What the Servonaut service says about this upgrade differs from what this computer checked. This "
            "screen shows what this computer checked itself, with the service's higher numbers."))]

    def counts(self, can: str) -> list[str]:
        """*can*, then how many cannot open it; nothing for a personal vault."""
        if self.overview.personal:
            return []
        said = [can]
        cannot = self.cannot_count()
        if cannot:
            said.append(trn("{count} cannot.", "{count} cannot.", count=cannot))
        return said

    def fixed(self) -> Content:
        """The line above the buttons that is in view whatever is scrolled."""
        parts: list[Any] = [tr("Afterwards only a current Servonaut opens this vault."), " "]
        can = trn("{count} person can.", "{count} people can.", count=self.can_count())
        for count in self.counts(can):
            parts += [Content.styled(count, "$warning"), " "]
        if self.review.own_devices_outdated:
            parts += [Content.styled(tr("Your own computers are among those that cannot."), "$warning"), " "]
        parts.append(Content.styled(tr("This cannot be undone."), "bold $warning"))
        return Content.assemble(*parts)

    # -- the name step ---------------------------------------------------------

    def grave(self) -> list[Line]:
        """The warnings one yes does not cover, above the field."""
        lines = []
        if "sole_holder" in self.review.warnings:
            lines.append(line(tr("No other owner or admin can open this vault afterwards."), "$warning"))
        losing = len(self.review.loses_access)
        if losing:
            lines.append(line(trn(
                "{count} person can open this vault today and cannot afterwards.",
                "{count} people can open this vault today and cannot afterwards.", count=losing), "$warning"))
        return lines

    def what_happens(self, vault: str) -> list[Line]:
        lines = [line(tr("“{vault}” gets stronger encryption for good.", vault=vault))]
        # No sentence stands before the counts here, so the first says what can be done.
        counts = self.counts(trn(
            "{count} person can open it afterwards.", "{count} people can open it afterwards.",
            count=self.can_count()))
        if counts:
            lines.append(line(" ".join(counts)))
        said = self.recovery_sentence()
        if said:
            lines.append(line(said))
        lines.append(line(tr("This cannot be undone."), "$warning"))
        return lines

    # -- the result ------------------------------------------------------------

    def can_open_now(self) -> Line:
        names = []
        for entry in self.review.recipients:
            name = self.name(entry.user_id)
            if entry.user_id == self._own_id and name != tr("You"):  # "You (you)" says it twice
                name = f"{name} ({tr('you')})"
            names.append(name)
        return line(trn(
            "Can open it now ({count}): {names}", "Can open it now ({count}): {names}",
            count=len(names), names=self.some(names)), "bold")

    def cannot_yet(self) -> list[Line]:
        count = self.cannot_count()
        if not count:
            return []
        lines = [line(trn("Cannot open it yet ({count})", "Cannot open it yet ({count})", count=count), "$warning")]
        for _reason, sentence, ids in self.shut_out():
            lines.append(inset(sentence.format(names=self.some([self.name(user_id) for user_id in ids]))))
        return lines

    def next_steps(self) -> list[Line]:
        lines: list[Line] = []
        devices = self.devices()
        if devices:
            lines.append(inset("• " + tr("Update Servonaut on {names}.", names=self.some(devices))))
        behind = [self.name(user_id) for user_id in self.review.without_keys]
        if behind:
            lines.append(inset("• " + tr(
                "Ask {names} to update Servonaut. Until then Members shows them as “Waiting for update”.",
                names=self.some(behind))))
        if self.overview.holds_ssh_keys:
            lines.append(inset("• " + tr(
                "SSH keys stored before today were protected by the older encryption. Replace the important ones "
                "when you can.")))
        return [line(trc("heading above the next steps", "Next"), "bold"), *lines] if lines else []


def blocker_words(code: str, *, personal_opens: bool, said: Callable[[str], str]) -> tuple[str, str]:
    """``(why, what to do)`` for a blocker; the advice is empty where there is none.

    *said* words the service's own sentence, used where this screen has none.
    """
    own = _own_blocker_words(personal_opens)
    return own.get(code) or (said(StepRefused.texts.get(code, code)), "")


def _own_blocker_words(personal_opens: bool) -> dict[str, tuple[str, str]]:
    """The blockers this screen has words of its own for."""
    update = tr("Choose Refresh on the Vault screen, then try again.")
    return {
        "already_upgraded": (tr("This vault uses stronger encryption already."), ""),
        "upgrades_unavailable": (
            tr("The Servonaut service does not offer this upgrade yet."), tr("Try again later.")),
        "cannot_upgrade": (tr("Only an owner or admin can upgrade this vault."), ""),
        "kem_unavailable": (installation_sentence(), ""),
        "own_keys_missing": (tr("Your own keys for stronger encryption are not on the service yet."), update),
        "own_keys_damaged": (tr("Your own keys for stronger encryption are damaged at the service."), update),
        "identity_exposed": (
            exposed_sentence(personal_opens), tr("Choose Reset identity on the Vault screen first.")),
        "recovery_key_owner_only": (
            tr("This vault has a recovery key, so only its owner can upgrade it."), tr("Ask the vault's owner.")),
    }


def is_blocker(code: object) -> bool:
    return code in StepRefused.texts


def worded_refusal(exc: BaseException) -> str:
    """The blocker code of a refused step this screen has words for, else empty.

    The service refuses a step before it sends a change, so such a refusal
    leaves the vault as it was.
    """
    cause = exc.__cause__
    code = cause.code if isinstance(cause, StepRefused) else ""
    return code if is_blocker(code) and code in _own_blocker_words(False) else ""
