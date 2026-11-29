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

import ipaddress
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from servonaut.services.memory.interfaces import MemoryBackendError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SharedMemory:
    """The modules of one shared server, in the shape of a local snapshot.

    Attributes:
        team_slug: Slug of the team sharing it.
        team_name: Name of that team, for display.
        modules: ``{module: {"observed", "declared", "probed_at"}}``.
    """

    team_slug: str
    team_name: str
    modules: Dict[str, Dict[str, Any]]
    #: Which team each module came from, when several teams were combined.
    sources: Dict[str, str] = field(default_factory=dict)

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
        granted_by_user_id: Who shared it (None if the list did not say).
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
            (``[{"slug", "name"}]``); lets :meth:`prefetch_all` find grants
            the user's server list says nothing about.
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
        return self._clock() - stamped_at < float(self._ttl_provider() or 0.0)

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
            return max(float(self._ttl_provider() or 0.0), 0.0)
        except (TypeError, ValueError):
            return 0.0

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
            if instance_id in wanted and listing.granted_by_user_id == user_id:
                found.setdefault(slug, listing)
        return sorted(found.values(), key=lambda item: (item.team_name.lower(), item.team_slug))

    async def prefetch_all(self, extra_slugs: Any = ()) -> None:
        """List what every team of the user shares (plus *extra_slugs*)."""
        teams: Dict[str, str] = {}
        if self._teams_provider is not None:
            try:
                for team in await self._teams_provider() or []:
                    if isinstance(team, dict) and isinstance(team.get("slug"), str):
                        teams[team["slug"]] = str(team.get("name") or team["slug"])
            except Exception as exc:  # noqa: BLE001 — the team list is optional
                logger.debug("Teams not listed for shared memory: %s", exc)
        for slug in extra_slugs:
            teams.setdefault(slug, slug)
        for slug in sorted(teams):
            try:
                await self.prefetch_listing(slug, teams[slug])
            except Exception as exc:  # noqa: BLE001 — one team must not hide the rest
                logger.warning("Could not list what team %s shares: %s", slug, exc)

    async def prefetch_listing(self, team_slug: str, team_name: str = "") -> None:
        """Ask the service what *team_slug* shares and keep the answer."""
        try:
            shared = await self._team_service.list_shared_instances(team_slug)
        except MemoryBackendError as exc:
            logger.debug("Team %s lists nothing shared: %s", team_slug, exc)
            return
        # The fresh answer replaces the team's old one whole, so a grant that
        # was revoked or narrowed disappears instead of lingering.
        fresh: Dict[Tuple[str, str], SharedListing] = {}
        for item in shared:
            instance_id = item.grant.instance_id or str(item.instance.get("instance_id") or "")
            fresh[(team_slug, instance_id)] = SharedListing(
                team_slug=team_slug,
                team_name=team_name or team_slug,
                module_count=len(item.readable_modules),
                last_probe_at=str(item.instance.get("last_probe_at") or ""),
                instance=dict(item.instance),
                modules=tuple(item.readable_modules),
                granted_by_user_id=item.grant.granted_by_user_id,
                required_role=str(item.grant.required_role or ""),
            )
        self._listings = {k: v for k, v in self._listings.items() if k[0] != team_slug}
        self._listings.update(fresh)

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
            match = next(
                (s for s in shared
                 if instance_id in (s.grant.instance_id, str(s.instance.get("instance_id") or ""))),
                None,
            )
            if match is None:
                return None
            modules: Dict[str, Dict[str, Any]] = {}
            for module in match.readable_modules:
                try:
                    opened = await self._team_service.read_shared_module(
                        team_slug, match.grant.instance_id, module
                    )
                except ValueError as exc:  # an unsafe id from the service: skip it
                    logger.warning("Skipped shared module %r: %s", module, exc)
                    continue
                if opened is not None:
                    modules[module] = _for_display(opened)
        except MemoryBackendError as exc:
            logger.debug("Nothing readable from team %s: %s", team_slug, exc)
            return None
        return SharedMemory(team_slug, team_name, modules) if modules else None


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
    observed = dict(shown.get("observed") or {})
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


#: Name endings that say a host is only meaningful on one network.
_LOCAL_HOST_SUFFIXES = (
    ".local", ".localdomain", ".internal", ".lan", ".home.arpa", ".localhost",
    ".home", ".corp", ".intranet", ".private", ".test", ".example", ".invalid", ".box",
)


def _matches_by_id(row: Dict[str, Any], target: Dict[str, Any]) -> bool:
    recorded = str(row.get("instance_id") or "")
    return bool(recorded) and recorded == str(target.get("id") or "")


def _is_identifying_address(address: Any) -> bool:
    """Whether *address* names one machine anywhere: a globally routable IP
    literal, or a fully qualified host name.

    A private address exists in many networks, and a short or local name
    (``localhost``, ``db``, ``nas.local``) names a different machine on each,
    so an address like that never says two rows are the same server.
    """
    host = str(address or "").strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host or any(ch.isspace() for ch in host):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or not all(labels) or labels[-1].isdigit():
        return False
    return host != "localhost" and not host.endswith(_LOCAL_HOST_SUFFIXES)


def is_own_server_of(share_row: Dict[str, Any], own: Dict[str, Any]) -> bool:
    """Whether the team's *share_row* is the user's own server *own*.

    The one predicate every reader of team-shared memory uses to fold a
    team's copy into an own server: the recorded instance id is the server's
    id, or the two rows have the same address and port and that address
    identifies one machine (see :func:`_is_identifying_address`). Anything
    weaker would merge another machine's memory into the user's own.
    """
    from servonaut.services.shared_servers import is_same_server, is_shared_row

    if is_shared_row(own) or not is_same_server(share_row, own):
        return False
    return _matches_by_id(share_row, own) or _is_identifying_address(own.get("public_ip"))


def own_server_for(share_row: Dict[str, Any], own_rows: Any) -> Optional[Dict[str, Any]]:
    """The user's own row in *own_rows* that *share_row* is a copy of, else None."""
    for own in own_rows or []:
        if isinstance(own, dict) and is_own_server_of(share_row, own):
            return own
    return None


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


def merge_shared(
    local: Dict[str, Dict[str, Any]], shared: Optional[SharedMemory]
) -> Dict[str, Dict[str, Any]]:
    """*local* modules, with a shared module wherever it is newer or missing."""
    if shared is None:
        return local
    merged = dict(local)
    for name, module in shared.modules.items():
        mine = merged.get(name)
        if mine is None or (module.get("probed_at") or "") > (mine.get("probed_at") or ""):
            merged[name] = module
    return merged


def combine_shared(found: Any) -> Optional[SharedMemory]:
    """One view of what several teams share of a server (None if nothing).

    Each module comes from the team whose copy is newest, and remembers
    which team that was.
    """
    parts = [s for s in found if s is not None and s.modules]
    if not parts:
        return None
    modules: Dict[str, Dict[str, Any]] = {}
    sources: Dict[str, str] = {}
    for part in parts:
        for name, module in part.modules.items():
            mine = modules.get(name)
            if mine is None or (module.get("probed_at") or "") > (mine.get("probed_at") or ""):
                modules[name] = module
                sources[name] = part.sources.get(name, part.team_name)
    return SharedMemory(parts[0].team_slug, parts[0].team_name, modules, sources)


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
