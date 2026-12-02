"""Read-only view of the memory teams share with the user.

A member's own memory store never holds what a team shares: the owner's
copy stays on the service, sealed to each member's key. This reader lists
what is shared and opens it on demand, so a screen or tool can show it next
to (or instead of) a local snapshot.

Nothing here writes: no upload, no local store, no sync queue. Every answer
is kept for ``memory.team_memory_cache_seconds`` so a redraw never asks the
service again, and every failure reads as "nothing shared", because the
shared copy is only ever a fallback.
"""
from __future__ import annotations

import logging
import math
import re
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from servonaut.services.memory.interfaces import (
    BetaWaitlist,
    MemoryBackendError,
    UpsellRequired,
)

logger = logging.getLogger(__name__)


#: Memory modules that hold authored text (notes and findings) rather than
#: probe results. A copy of one is never replaced by a newer copy: every
#: copy is kept, labelled with who supplied it.
AUTHORED_MODULES = frozenset({"annotations", "findings"})


def missing_authored(grant_modules: Any) -> List[str]:
    """The notes and findings modules a share of *grant_modules* leaves out.

    ``None`` (a share of every module) leaves out none.
    """
    if grant_modules is None:
        return []
    return [m for m in sorted(AUTHORED_MODULES) if m not in grant_modules]


@dataclass(frozen=True)
class AuthoredCopy:
    """One copy of an authored module (notes or findings), labelled.

    Attributes:
        module: ``"annotations"`` or ``"findings"``.
        label: Who supplied the copy: the person and team that shared it
            (``"Ana (Ops)"``), or the team's name alone when the service names
            no person; readers make it inert before showing it.
        data: The module as received (``content`` or ``findings``).
    """

    module: str
    label: str
    data: Dict[str, Any]
    #: Who shared this copy (the service's user id), when the copy is one
    #: person's (see :meth:`SharedMemoryReader.read`); ``None`` otherwise.
    sharer: Optional[int] = None
    #: The name the sharer chose (untrusted text); only the reader uses it, to
    #: label the copy.
    shared_by: Any = field(default=None, repr=False, compare=False)
    #: The team the copy was read from (``""`` when built by hand).
    team_slug: str = field(default="", compare=False)


@dataclass(frozen=True)
class SharedMemory:
    """The modules of one shared server, in the shape of a local snapshot.

    Attributes:
        team_slug: Slug of the team sharing it.
        team_name: Name of that team, for display.
        modules: ``{module: {"observed", "declared", "probed_at"}}``.
        authored: Every copy of the authored modules (notes and findings),
            each labelled with who shared it: one per sharer from the
            reader, every team's from :func:`combine_shared`. A
            :class:`SharedMemory` built by hand may instead keep a single
            team's authored modules in ``modules``. Read them through
            :func:`authored_copies`.
        instance_id: The id the team's grant is keyed on (``""`` when built
            by hand); a ``custom-<name>`` id names a server by name only.
    """

    team_slug: str
    team_name: str
    modules: Dict[str, Dict[str, Any]]
    #: Which team each module came from, when several teams were combined.
    sources: Dict[str, str] = field(default_factory=dict)
    authored: Tuple[AuthoredCopy, ...] = ()
    #: Short notes for the reader about the copies (plain text, from this
    #: client, never from a teammate), e.g. that copies of a custom server
    #: may describe different machines.
    notices: Tuple[str, ...] = ()
    instance_id: str = ""

    @property
    def probed_at(self) -> str:
        """When the newest module was probed (``""`` when none says)."""
        return max((m.get("probed_at") or "" for m in self.modules.values()), default="")


@dataclass(frozen=True)
class SharedListing:
    """What the team's list says about one shared server, without opening it.

    Attributes:
        team_slug: Slug of the team sharing it.
        team_name: Name of that team.
        module_count: How many modules the user can read.
        last_probe_at: When the server was last probed (``""`` if unknown).
        granted_by_user_id: Who shared it (None if the list did not say); the
            caller when the caller is one of several sharers (see ``granters``).
        required_role: The lowest team role that may read it.
    """

    team_slug: str
    team_name: str
    module_count: int
    last_probe_at: str
    instance: Dict[str, Any] = field(default_factory=dict)
    modules: tuple = ()
    granted_by_user_id: Optional[int] = None
    required_role: str = ""
    #: Everyone who shared the server with the team (one grant each).
    granters: tuple = ()

    @property
    def instance_id(self) -> str:
        return str(self.instance.get("instance_id") or "")


class SharedMemoryReader:
    """Lists and opens the memory shared with the user through teams.

    Args:
        team_service: The :class:`TeamMemoryService` to ask.
        ttl_provider: Returns how long, in seconds, an answer is reused.
        clock: Monotonic clock, replaceable in tests.
        teams_provider: Async callable returning the user's teams
            (``[{"slug", "name"}]``), or ``None`` when they could not be read
            (never taken as "no teams"); lets :meth:`prefetch_all` find
            grants the user's server list says nothing about.
    """

    def __init__(
        self,
        team_service: Any,
        ttl_provider: Callable[[], float],
        clock: Callable[[], float] = time.monotonic,
        teams_provider: Optional[Callable[[], Any]] = None,
    ) -> None:
        self._teams_provider = teams_provider
        self._team_service = team_service
        self._ttl_provider = ttl_provider
        self._clock = clock
        self._reads: Dict[Tuple[str, str], Tuple[float, Optional[SharedMemory]]] = {}
        self._listings: Dict[Tuple[str, str], SharedListing] = {}

    def _fresh(self, stamped_at: float) -> bool:
        return self._clock() - stamped_at < self.cache_seconds()

    def is_unlocked(self) -> bool:
        """Whether the memory key is at hand to open what teams share."""
        try:
            return bool(self._team_service.is_unlocked())
        except Exception as exc:  # noqa: BLE001 — a probe must never fail a read
            logger.debug("Shared memory lock not probed (%s)", type(exc).__name__)
            return False

    def can_list(self) -> bool:
        """Whether the signed-in plan has team memory (``False`` signed out).

        Answered from what is held, without asking the service, so a caller
        can skip listing at no cost.
        """
        probe = getattr(self._team_service, "is_entitled", None)
        if probe is None:
            return True
        try:
            return bool(probe())
        except Exception as exc:  # noqa: BLE001 — a probe must never fail a read
            logger.debug("Team memory entitlement not probed (%s)", type(exc).__name__)
            return False

    def cache_seconds(self) -> float:
        """How long, in seconds, an answer of this reader is reused."""
        try:
            seconds = float(self._ttl_provider() or 0.0)
        except Exception:  # noqa: BLE001 — an unusable setting means "ask again"
            return 0.0
        return seconds if math.isfinite(seconds) and seconds > 0 else 0.0

    def cached_listings(self) -> Dict[Tuple[str, str], SharedListing]:
        """Every listing held, keyed by ``(team_slug, owner's instance id)``."""
        return dict(self._listings)

    def cached_listing(self, team_slug: str, instance_id: str) -> Optional[SharedListing]:
        """The last listing of *instance_id*, without asking the service."""
        return self._listings.get((team_slug, instance_id))

    def shared_by(self, user_id: Optional[int], instance_ids: Iterable[str]) -> List[SharedListing]:
        """The shares *user_id* made of any of *instance_ids*, one per team.

        What the owner of a server is told it is "shared with". Reads only the
        listings held (see :meth:`prefetch_all`); empty when the caller is not
        known. Sorted by team name.
        """
        if user_id is None:
            return []
        wanted = {str(i) for i in instance_ids if i}
        found: Dict[str, SharedListing] = {}
        for (slug, instance_id), listing in self._listings.items():
            if instance_id in wanted and user_id in (listing.granters or (listing.granted_by_user_id,)):
                found.setdefault(slug, listing)
        return sorted(found.values(), key=lambda item: (item.team_name.lower(), item.team_slug))

    async def prefetch_all(self, extra_slugs: Any = ()) -> bool:
        """List what every team of the user shares (plus *extra_slugs*).

        Returns whether every list was read. When the user's team list was
        read, the listings of a team the user is no longer in are dropped.
        A failure never raises: one team must not hide the rest.
        """
        ok = True
        teams: Dict[str, str] = {}
        listed = False
        if self._teams_provider is not None:
            try:
                answer = await self._teams_provider()
            except Exception as exc:  # noqa: BLE001 — the team list is optional
                logger.debug("Teams not listed for shared memory: %s", exc)
                answer = None
            if answer is None:
                # Could not be read: never taken as "the user left every team".
                ok = False
            else:
                for team in answer:
                    if isinstance(team, dict) and isinstance(team.get("slug"), str):
                        teams[team["slug"]] = str(team.get("name") or team["slug"])
                listed = True
        for slug in extra_slugs:
            teams.setdefault(slug, slug)
        if listed:
            self._forget_teams(set(self._listings_slugs()) - set(teams))
        for slug in sorted(teams):
            try:
                if await self.prefetch_listing(slug, teams[slug]) is False:
                    ok = False
            except Exception as exc:  # noqa: BLE001 — one team must not hide the rest
                logger.warning("Could not list what team %s shares: %s", slug, exc)
                ok = False
        return ok

    def _listings_slugs(self) -> List[str]:
        return sorted({slug for slug, _instance in self._listings})

    def _forget_teams(self, slugs: Iterable[str]) -> None:
        """Drop everything held of *slugs* (the user left them, or they are gone)."""
        gone = set(slugs)
        if not gone:
            return
        self._listings = {k: v for k, v in self._listings.items() if k[0] not in gone}
        self._reads = {k: v for k, v in self._reads.items() if k[0] not in gone}

    async def prefetch_listing(self, team_slug: str, team_name: str = "") -> bool:
        """Ask the service what *team_slug* shares and keep the answer.

        Returns ``False`` when the list could not be read (the old answer is
        kept). A team the service says the user may not read (403) or that is
        gone (404), and a plan without team memory, count as an answer: its
        listings are dropped.
        """
        try:
            shared = await self._team_service.list_shared_instances(team_slug)
        except (UpsellRequired, BetaWaitlist) as exc:
            logger.debug("Team %s shares nothing on this plan: %s", team_slug, exc)
            self._forget_teams([team_slug])
            return True
        except MemoryBackendError as exc:
            logger.debug("Team %s could not be listed: %s", team_slug, exc)
            return False
        except Exception as exc:  # noqa: BLE001 — an HTTP answer about the team
            if getattr(exc, "status", None) in (403, 404):
                logger.debug("Team %s is no longer readable: %s", team_slug, exc)
                self._forget_teams([team_slug])
                return True
            raise
        # The fresh answer replaces the team's old one whole, so a grant that
        # was revoked or narrowed disappears instead of lingering.
        fresh: Dict[Tuple[str, str], SharedListing] = {}
        caller = self._caller_user_id()
        for item in shared:
            instance_id = item.grant.instance_id or str(item.instance.get("instance_id") or "")
            key = (team_slug, instance_id)
            # One row per grant: every person who shared the server gives one,
            # so the rows of one server are merged (modules: their union).
            held = fresh.get(key)
            modules = tuple(dict.fromkeys([*(held.modules if held else ()), *item.readable_modules]))
            granter = item.grant.granted_by_user_id
            granters = tuple(dict.fromkeys([*(held.granters if held else ()),
                                            *([granter] if granter is not None else [])]))
            mine = held is None or granter == caller
            fresh[key] = SharedListing(
                team_slug=team_slug,
                team_name=team_name or team_slug,
                module_count=len(modules),
                last_probe_at=max(str(item.instance.get("last_probe_at") or ""),
                                  held.last_probe_at if held else ""),
                instance=dict(item.instance) if mine else held.instance,
                modules=modules,
                granted_by_user_id=granter if mine else held.granted_by_user_id,
                required_role=str(item.grant.required_role or "") if mine else held.required_role,
                granters=granters,
            )
        self._listings = {k: v for k, v in self._listings.items() if k[0] != team_slug}
        self._listings.update(fresh)
        # A server the team no longer shares is not read from the cache either.
        self._reads = {
            k: v for k, v in self._reads.items() if k[0] != team_slug or k in fresh
        }
        return True

    def _caller_user_id(self) -> Optional[int]:
        probe = getattr(self._team_service, "caller_user_id", None)
        try:
            found = probe() if callable(probe) else None
        except Exception:  # noqa: BLE001 — unknown caller
            return None
        return found if isinstance(found, int) and not isinstance(found, bool) else None

    async def read(
        self, team_slug: str, team_name: str, instance_id: str
    ) -> Optional[SharedMemory]:
        """Open what *team_slug* shares of *instance_id*, or ``None``."""
        key = (team_slug, instance_id)
        remembered = self._reads.get(key)
        if remembered and self._fresh(remembered[0]):
            return remembered[1]
        result = await self._read_uncached(team_slug, team_name, instance_id)
        self._reads[key] = (self._clock(), result)
        return result

    async def _read_uncached(
        self, team_slug: str, team_name: str, instance_id: str
    ) -> Optional[SharedMemory]:
        try:
            shared = await self._team_service.list_shared_instances(team_slug)
            # The list has one row per grant: every person who shared the
            # server gives a row, so the readable modules are their union.
            matches = [
                s for s in shared
                if instance_id in (s.grant.instance_id, str(s.instance.get("instance_id") or ""))
            ]
            if not matches:
                return None
            owner_id = matches[0].grant.instance_id
            readable: List[str] = []
            for match in matches:
                readable += [m for m in match.readable_modules if m not in readable]
            modules: Dict[str, Dict[str, Any]] = {}
            authored: List[AuthoredCopy] = []
            notices: List[str] = []
            for module in readable:
                try:
                    if module in AUTHORED_MODULES:
                        try:
                            copies, omitted = await self._read_authored(
                                team_slug, team_name, owner_id, module,
                            )
                        except Exception as exc:  # noqa: BLE001 — the probed modules do not depend on this read
                            # A 403, a 5xx, a timeout or a typed backend error alike.
                            logger.debug("Shared %s of team %s not read (%s)", module, team_slug, type(exc).__name__)
                            notices.append(unreadable_notice(module))
                            continue
                        authored += copies
                        if omitted:
                            notices.append(omitted_notice(module, omitted))
                        continue
                    opened = await self._team_service.read_shared_module(team_slug, owner_id, module)
                except ValueError as exc:  # an unsafe id from the service: skip it
                    logger.warning("Skipped shared module %r: %s", module, exc)
                    continue
                if opened is None:
                    continue
                try:
                    modules[module] = _for_display(opened)
                except Exception as exc:  # noqa: BLE001 — one bad module must not hide the rest
                    logger.warning("Skipped shared module %r (%s)", module, type(exc).__name__)
        except MemoryBackendError as exc:
            logger.debug("Nothing readable from team %s: %s", team_slug, exc)
            return None
        if not modules and not authored:
            return None
        authored = _label_people(authored, team_name)
        return SharedMemory(
            team_slug, team_name, modules, authored=tuple(authored),
            notices=(*_custom_server_notices(owner_id, authored), *notices), instance_id=owner_id,
        )

    async def _read_authored(
        self, team_slug: str, team_name: str, instance_id: str, module: str,
    ) -> Tuple[List[AuthoredCopy], int]:
        """``(copies, omitted)`` of the notes or findings *module*, labelled by person and team.

        ``omitted`` counts the sharers' copies the service did not return.
        An older service without the copies route gives its single newest
        copy, labelled with the team.
        """
        reader = getattr(self._team_service, "read_shared_copies", None)
        answer = await reader(team_slug, instance_id, module) if reader is not None else None
        if answer is None:
            opened = await self._team_service.read_shared_module(team_slug, instance_id, module)
            if opened is None:
                return [], 0
            return [AuthoredCopy(module, team_name, _for_display(opened), team_slug=team_slug)], 0
        found = []
        for copy in answer.get("copies") or []:
            try:
                data = _for_display(copy["opened"])
            except Exception as exc:  # noqa: BLE001 — one bad copy must not hide the rest
                logger.warning("Skipped a shared %r copy (%s)", module, type(exc).__name__)
                continue
            sharer = copy.get("granted_by_user_id")
            # Labelled once every module is read (see ``_label_people``).
            found.append(AuthoredCopy(
                module, "", data, sharer, copy.get("shared_by"), team_slug,
            ))
        omitted = answer.get("omitted")
        return found, omitted if isinstance(omitted, int) and omitted > 0 else 0


def _label_people(copies: List["AuthoredCopy"], team_name: str) -> List["AuthoredCopy"]:
    """*copies* with each person's label, the same in every module.

    A copy that already has a label (an older service's single copy) is kept.
    People who would share one label are told apart by their user id, over
    notes and findings together.
    """
    people: Dict[Any, Any] = {}
    for copy in copies:
        if not copy.label and copy.sharer is not None:
            people.setdefault(copy.sharer, copy.shared_by)
    base = {pid: sharer_label(by, pid, team_name) for pid, by in people.items()}
    taken = [label for label in base.values()]
    labels: Dict[Any, str] = {
        pid: (sharer_label(people[pid], pid, team_name, distinguish=True)
              if taken.count(label) > 1 else label)
        for pid, label in base.items()
    }
    out = []
    for copy in copies:
        if copy.label:
            out.append(copy)
        else:
            label = labels.get(copy.sharer) or sharer_label(copy.shared_by, copy.sharer, team_name)
            out.append(replace(copy, label=label))
    return out


#: Anything shaped like an e-mail address in a sharer's name (after NFKC,
#: so a full-width or small "@" counts too).
_EMAIL_SHAPE = re.compile(r"[^\s@<>()]+\s*@\s*[^\s@<>()]+")

#: Longest person and team name in a label: the team is never cut off.
_PERSON_CAP = 40
_TEAM_CAP = 36


#: A name that imitates the fallback label ("member 12", "Member #12").
_FALLBACK_SHAPE = re.compile(r"member\s*#?\s*\d+", re.IGNORECASE)

#: Brackets a teammate's name may not carry: they would fake a team suffix.
_NAME_BRACKETS = str.maketrans("", "", "()[]{}<>#")

_MASK = "(e-mail hidden)"


def sharer_label(
    shared_by: Any, user_id: Optional[int], team_name: str, *, distinguish: bool = False,
) -> str:
    """``"<person> (<team>)"`` for a copy one person shared, as plain text.

    The person is what the service sends (``shared_by``: a teammate's chosen
    name, so untrusted text): normalised and cleaned first (NFKC, control,
    format and invisible characters and brackets removed), then anything
    shaped like an e-mail address is hidden, and each part is capped on its
    own so a long name cannot push the team out. ``member <id>`` when it
    sends none, only an e-mail address, or a name that imitates that
    fallback. The team's name alone when neither is known. With *distinguish*
    the person's user id is added, for people who would share one label.
    Readers still make the label inert before showing it.
    """
    from servonaut.services.memory.shared_authored import one_line

    known_id = isinstance(user_id, int) and not isinstance(user_id, bool)
    person = one_line(shared_by, 200) if isinstance(shared_by, str) else ""
    person = person.translate(_NAME_BRACKETS)
    person = _EMAIL_SHAPE.sub(_MASK, person)
    person = person[:_PERSON_CAP].strip()
    fallback = f"member {user_id}" if known_id else ""
    if not person.replace(_MASK, "").strip() or _FALLBACK_SHAPE.fullmatch(person):
        person = fallback
    elif distinguish and known_id:
        person = f"{person} #{user_id}"
    team = one_line(team_name, _TEAM_CAP) if isinstance(team_name, str) else ""
    return f"{person} ({team})" if person else team


#: Said once when a custom server's notes or findings come from a teammate.
CUSTOM_SERVER_NOTICE = (
    "This is a custom server, known by its name only: notes and findings "
    "teammates shared for a server with this name may describe a different machine."
)


def omitted_notice(module: str, omitted: int) -> str:
    """Says that *omitted* more copies of *module* were not returned.

    No team is named: the name is chosen by a team owner, and the notice may
    be shown away from any team's label (several teams are combined).
    """
    what = "notes" if module == "annotations" else "findings"
    copies = "teammate's copy" if omitted == 1 else "teammates' copies"
    return f"{omitted} more {copies} of the {what} are not shown."


def unreadable_notice(module: str) -> str:
    """Says that teammates' notes or findings could not be read just now."""
    what = "notes" if module == "annotations" else "findings"
    return f"Teammates' {what} could not be read just now."


#: Notices that are true whatever else is shown, so they are never dropped
#: with an empty authored part, and are said once when teams are combined.
_UNREADABLE_NOTICES = frozenset(unreadable_notice(m) for m in ("annotations", "findings"))


#: How the notice for a team's server matched by a private address only ends
#: (see ``private_address.private_match_notice``). It is about the server, so
#: it is shown with the team's probed modules too.
PRIVATE_MATCH_NOTICE_ENDING = (
    "shares a server at the same private address or local name as this one; "
    "it may be a different server (not confirmed by the user)."
)


def unreadable_notices(notices: Iterable[str]) -> Tuple[str, ...]:
    """The notices among *notices* that hold whatever else is shown.

    The "could not be read" ones and the one about a server matched by a
    private address only.
    """
    return tuple(
        n for n in notices if n in _UNREADABLE_NOTICES or n.endswith(PRIVATE_MATCH_NOTICE_ENDING)
    )


def _custom_server_notices(instance_id: str, authored: Iterable[AuthoredCopy]) -> Tuple[str, ...]:
    """The notice when a ``custom-<name>`` server has any teammate's notes or findings.

    A teammate's custom server with the same name can be a different
    machine, so one copy from another person is enough.
    """
    if not str(instance_id or "").lower().startswith("custom-"):
        return ()
    return (CUSTOM_SERVER_NOTICE,) if any(True for _ in authored) else ()


def shared_with_text(listings: Iterable[SharedListing], redact: Callable[[str], str]) -> str:
    """``Shared with Team A (viewer and above).`` for the shares the user made.

    One clause per team, its name passed through *redact* (demo mode); empty
    when there is none.
    """
    parts = []
    for listing in listings:
        role = f" ({listing.required_role} and above)" if listing.required_role else ""
        parts.append(f"{redact(listing.team_name or listing.team_slug)}{role}")
    return f"Shared with {'; '.join(parts)}." if parts else ""


def _for_display(module: Dict[str, Any]) -> Dict[str, Any]:
    """*module*, with authored notes and findings also as ``observed`` rows.

    The payloads stay under their own keys (``content``, ``findings``); the
    rows only let a table show them. Read-only: nothing here is saved.
    """
    shown = dict(module)
    # A teammate's module is not validated on the way in: anything but a
    # mapping where one belongs reads as empty.
    observed = dict(shown["observed"]) if isinstance(shown.get("observed"), dict) else {}
    if "declared" in shown and not isinstance(shown["declared"], dict):
        shown["declared"] = {}
    if not isinstance(shown.get("probed_at"), str):
        shown["probed_at"] = ""
    if isinstance(shown.get("content"), str):
        observed.setdefault("note", shown["content"])
    if isinstance(shown.get("findings"), list):
        for index, record in enumerate(shown["findings"], 1):
            text = record.get("title") or record.get("text") if isinstance(record, dict) else record
            observed.setdefault(f"finding {index}", str(text if text else record))
    shown["observed"] = observed
    return shown


@dataclass(frozen=True)
class ShareCandidate:
    """One team that may share a server: where to ask, and under which id.

    Attributes:
        team_slug: Slug of the team.
        team_name: Name of the team, for display.
        instance_id: The id the OWNER's grant is keyed on (never the id the
            member's own row carries).
    """

    team_slug: str
    team_name: str
    instance_id: str


def is_own_server_of(share_row: Dict[str, Any], own: Dict[str, Any]) -> bool:
    """Whether the team's *share_row* is the user's own server *own*.

    The rule the server list and the connection features use
    (``shared_servers.own_twin``): the team recorded the server's id, or both
    rows have the same address and port. Every reader of team-shared memory
    uses it, so a server listed once (as the user's own) has one memory.
    """
    from servonaut.services.shared_servers import is_same_server, is_shared_row

    return not is_shared_row(own) and is_same_server(share_row, own)


def own_server_for(share_row: Dict[str, Any], own_rows: Any) -> Optional[Dict[str, Any]]:
    """The user's own row in *own_rows* that *share_row* is a copy of, else None.

    The same choice as the server list: an id match first, else the first
    row at the same address (``shared_servers.own_twin``).
    """
    from servonaut.services.shared_servers import own_twin

    found = own_twin(share_row, [row for row in own_rows or [] if isinstance(row, dict)])
    return found  # type: ignore[return-value]


def share_rows(target: Dict[str, Any], fleet_rows: Any) -> list:
    """The team rows that stand for *target*: itself when it is one, else the
    rows of *fleet_rows* that are a copy of it (see :func:`is_own_server_of`)."""
    from servonaut.services.shared_servers import is_shared_row

    if is_shared_row(target):
        return [target]
    return [
        row for row in fleet_rows or []
        if isinstance(row, dict) and is_shared_row(row) and is_own_server_of(row, target)
    ]


def share_candidates(target: Dict[str, Any], fleet_rows: Any) -> list:
    """The teams that may share *target*, from the rows the user lists.

    A team's shared row names its team and the server's real ``instance_id``.
    One of the user's own servers that a team also shares has no such row of
    its own (it is folded into the own row), so the team rows that stand for
    it are found among *fleet_rows*, by :func:`is_own_server_of`, because what
    a team shares is read as this server's memory.
    """
    from servonaut.services.memory.team_merge import share_identity

    found = []
    for row in share_rows(target, fleet_rows):
        slug = str(row.get("team_slug") or "")
        instance_id = share_identity(row)["instance_id"]
        if slug and instance_id:
            found.append(ShareCandidate(slug, str(row.get("team_name") or slug), instance_id))
    return found


def grant_instance_id(row: Any) -> str:
    """The provider-assigned id a team grant may be keyed on for *row*, else ``""``.

    Only the id a cloud provider gave the server counts. A custom server's id
    (``custom-<name>``) is made from its name, and a team share's own id is a
    record id of the team, so neither says that a grant is this server.
    """
    from servonaut.services.shared_servers import is_shared_row

    if not isinstance(row, dict) or is_shared_row(row) or row.get("is_custom") is True:
        return ""
    instance_id = str(row.get("id") or "").strip()
    if not instance_id or instance_id.lower().startswith("custom-"):
        return ""
    # Records filed under a team's share (``shared``) hold a team record id. A
    # ``custom`` provider is not excluded here: memory written before AWS had
    # its own provider says so for EC2 ids, and a real custom server is told
    # by its ``custom-`` id above.
    if str(row.get("provider") or "").strip().lower() == "shared":
        return ""
    return instance_id


def grant_candidates(target: Any, listings: Dict[Tuple[str, str], "SharedListing"]) -> list:
    """The teams whose grant listing is keyed on *target*'s provider id.

    *listings* is ``{(team_slug, owner's instance id): SharedListing}`` (what
    :meth:`SharedMemoryReader.cached_listings` holds). Nothing is asked of the
    service. Sorted by team slug.
    """
    instance_id = grant_instance_id(target)
    if not instance_id:
        return []
    return [
        ShareCandidate(slug, listing.team_name or slug, instance_id)
        for (slug, listed_id), listing in sorted(listings.items())
        if listed_id == instance_id and slug
    ]


def apply_display_names(instance: Dict[str, Any], app: Any) -> None:
    """Set a memory-only row's shown name, id and provider for the current demo mode.

    The real values live under ``real_*`` and never change; what is shown is
    derived again whenever demo mode is toggled.
    """
    real_id = instance.get("real_id")
    if not real_id:
        return
    real = {
        "id": str(real_id),
        "name": str(instance.get("real_name") or real_id),
        "provider": str(instance.get("real_provider") or "shared"),
    }
    redaction = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and redaction is not None:
        instance["id"] = redaction.redact_instance_id(real["id"])
        instance["name"] = redaction.redact_name(real["name"])
        instance["provider"] = redaction.redact_provider(real["provider"])
        return
    instance.update(real)


@dataclass(frozen=True)
class TeamMerge:
    """The user's own modules with the newer probed modules teams share.

    Attributes:
        modules: ``{module: data}`` as a reader shows it.
        from_team: ``{module: team name}`` of every module taken from a team
            copy (the name as received; readers make it inert).
        pinned: ``{module: {key: declared entry}}``: the user's own pinned
            (``declared``) values kept on top of a team's module. They are
            the user's, never the team's.
    """

    modules: Dict[str, Dict[str, Any]]
    from_team: Dict[str, str] = field(default_factory=dict)
    pinned: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def team_module(self, shared: Optional["SharedMemory"], name: str) -> Optional[Dict[str, Any]]:
        """The team's own copy of module *name* (without the user's pins), or None."""
        if shared is None or name not in self.from_team:
            return None
        return shared.modules.get(name)


def _own_pins(module: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    declared = module.get("declared") if isinstance(module, dict) else None
    return dict(declared) if isinstance(declared, dict) else {}


def merge_team(
    local: Dict[str, Dict[str, Any]], shared: Optional[SharedMemory]
) -> TeamMerge:
    """*local* modules, with a team's probed module wherever it is newer or missing.

    Probed modules: the newest copy wins as a whole, except that the user's
    own pinned (``declared``) values stay on top, field by field. Notes and
    findings (:data:`AUTHORED_MODULES`) are never taken from a team here:
    every team's copy is read through :func:`authored_copies` instead, so
    neither replaces the user's own.
    """
    if shared is None:
        return TeamMerge(dict(local))
    merged = dict(local)
    from_team: Dict[str, str] = {}
    pinned: Dict[str, Dict[str, Any]] = {}
    for name, module in shared.modules.items():
        if name in AUTHORED_MODULES or not isinstance(module, dict):
            continue
        mine = merged.get(name)
        if mine is not None and (module.get("probed_at") or "") <= (mine.get("probed_at") or ""):
            continue
        pins = _own_pins(mine)
        if pins:
            theirs = module.get("declared")
            theirs = dict(theirs) if isinstance(theirs, dict) else {}
            merged[name] = {**module, "declared": {**theirs, **pins}}
            pinned[name] = pins
        else:
            merged[name] = module
        from_team[name] = shared.sources.get(name) or shared.team_name
    return TeamMerge(merged, from_team, pinned)


def authored_copies(shared: Optional[SharedMemory], module: str) -> List[AuthoredCopy]:
    """Every copy of the authored *module* in *shared*, in the order received."""
    if shared is None:
        return []
    if shared.authored:
        return [c for c in shared.authored if c.module == module and isinstance(c.data, dict)]
    data = shared.modules.get(module)
    if not isinstance(data, dict):
        return []
    return [AuthoredCopy(module, shared.sources.get(module) or shared.team_name, data)]


def _all_authored(shared: SharedMemory) -> List[AuthoredCopy]:
    return [c for name in sorted(AUTHORED_MODULES) for c in authored_copies(shared, name)]


@dataclass(frozen=True)
class TeamNotes:
    """One distinct notes text teams share, with every label that supplied it."""

    labels: Tuple[str, ...]
    text: str


def team_notes(shared: Optional[SharedMemory], own_notes: str = "") -> List[TeamNotes]:
    """The notes teams share, comment primer removed, one entry per distinct text.

    A copy whose text is already part of the user's own notes is left out
    (the team holds the user's own text); copies with the same text are
    shown once, with every label that supplied them.
    """
    from servonaut.services.memory.notes import notes_for_display
    from servonaut.services.memory.shared_authored import shared_notes_text
    from servonaut.services.memory.team_merge import is_contained_text

    own = notes_for_display(own_notes if isinstance(own_notes, str) else "")
    found: List[TeamNotes] = []
    for copy in authored_copies(shared, "annotations"):
        text = notes_for_display(shared_notes_text(copy.data))
        if not text or (own and is_contained_text(own, text)):
            continue
        index = next((i for i, n in enumerate(found) if n.text == text), None)
        if index is None:
            found.append(TeamNotes((copy.label,), text))
        elif copy.label not in found[index].labels:
            found[index] = TeamNotes((*found[index].labels, copy.label), text)
    return found


def team_finding_items(
    shared: Optional[SharedMemory], own_ids: Iterable[str] = (),
) -> List[Tuple[str, Any]]:
    """``(label, raw record)`` of every finding teams share, de-duplicated.

    A finding whose id the user holds is left out (the team holds the user's
    own). Another copy's finding is left out only when it is the same finding:
    same id and same title and body (or, without an id, same title and body).
    Two teams' findings that share an id but say different things are both
    kept, each with its label, so one copy can never hide another. Within one
    copy every record is kept, as written. The records are as received;
    readers normalise them.
    """
    own = {str(i) for i in own_ids if i}
    seen: set = set()
    found: List[Tuple[str, Any]] = []
    for copy in authored_copies(shared, "findings"):
        records = copy.data.get("findings")
        before = set(seen)
        for record in records if isinstance(records, list) else []:
            if isinstance(record, dict):
                rid = record.get("id")
                key = str(rid) if isinstance(rid, str) and rid else ""
                text_key = (str(record.get("title") or ""), str(record.get("body") or ""))
            else:
                key, text_key = "", (str(record), "")
            if key and key in own:
                continue
            identity = (key, *text_key)
            if identity in before:
                continue
            seen.add(identity)
            found.append((copy.label, record))
    return found


def labels_of_teams(shared: Optional[SharedMemory], team_slugs: Iterable[str]) -> frozenset:
    """The labels of the notes and findings copies read from the teams *team_slugs*."""
    slugs = {slug for slug in team_slugs if slug}
    if shared is None or not slugs:
        return frozenset()
    return frozenset(c.label for c in _all_authored(shared) if c.team_slug in slugs)


def has_team_authored(shared: Optional[SharedMemory]) -> bool:
    """Whether *shared* holds any team's notes or findings."""
    return shared is not None and bool(_all_authored(shared))


def combine_shared(found: Any) -> Optional[SharedMemory]:
    """One view of what several teams share of a server (None if nothing).

    Each probed module comes from the team whose copy is newest, and
    remembers which team that was. Notes and findings are never chosen
    between: every copy is kept in ``authored``, labelled with its team.
    """
    parts = [
        s for s in found
        if s is not None and (s.modules or s.authored)
    ]
    if not parts:
        return None
    modules: Dict[str, Dict[str, Any]] = {}
    sources: Dict[str, str] = {}
    authored: List[AuthoredCopy] = []
    notices: List[str] = []
    instance_id = next((p.instance_id for p in parts if p.instance_id), "")
    for part in parts:
        notices += [
            n for n in part.notices
            if n not in notices or not (n == CUSTOM_SERVER_NOTICE or n in _UNREADABLE_NOTICES)
        ]
        for name, module in part.modules.items():
            if name in AUTHORED_MODULES:
                continue
            mine = modules.get(name)
            if mine is None or (module.get("probed_at") or "") > (mine.get("probed_at") or ""):
                modules[name] = module
                sources[name] = part.sources.get(name, part.team_name)
        authored.extend(_all_authored(part))
    if not modules and not authored:
        return None
    # Over every team: one teammate's copy in each of two teams counts too.
    for notice in _custom_server_notices(instance_id, authored):
        if notice not in notices:
            notices.insert(0, notice)
    return SharedMemory(
        parts[0].team_slug, parts[0].team_name, modules, sources, tuple(authored), tuple(notices),
        instance_id,
    )


def shared_source_text(
    shared: SharedMemory,
    team_name: str,
    redact: Callable[[str], str] = lambda n: n,
    shown: Optional[Any] = None,
) -> str:
    """The plain label of where shared memory comes from.

    Built from the modules actually *shown* from the team copies (default:
    all of them), never from the first team read: one team gives "Shared by
    <team>, probed <date>", several give each team with the modules it
    supplied. *team_name* is only used when the modules carry no source.
    *redact* maps a team name to what may be shown. Empty when no module
    is shown from the teams.
    """
    names = sorted(shared.modules if shown is None else (n for n in shown if n in shared.modules))
    if not names:
        return ""
    probed = max((shared.modules[n].get("probed_at") or "" for n in names), default="")
    probed = probed[:16].replace("T", " ")
    when = f", probed {probed}" if probed else ""
    by_team: Dict[str, list] = {}
    for name in names:
        by_team.setdefault(shared.sources.get(name) or team_name, []).append(name)
    if len(by_team) == 1:
        return f"Shared by {redact(next(iter(by_team)))}{when}"
    parts = [f"{redact(team)} ({', '.join(mods)})" for team, mods in sorted(by_team.items())]
    return f"Shared by {'; '.join(parts)}{when}"
