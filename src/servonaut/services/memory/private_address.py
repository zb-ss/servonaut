"""Which team memory follows a server matched only by a private address.

A server a team shares counts as one of the user's own when the team recorded
the user's server id, or when both use the same address and port (see
``shared_servers.is_same_server``). A private address (``10.0.0.5``) exists in
many networks, so a match that rests on one alone may be another machine.

The user is asked once per own server and team (see ``TeamServerAnswer``).
This module is the one place that

* decides whether a match rests on a private address only,
* applies the saved answers to the teams that may share a server, and
* reports both for the screens that tell the user.

Only memory follows the answer. Nothing here changes
``shared_servers.is_same_server`` for any other caller.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from servonaut.services.memory.shared_view import ShareCandidate, share_rows
from servonaut.services.shared_servers import (
    is_same_server,
    is_shared_row,
    own_twin,
    server_address,
)

#: ``{(own server id, team slug): same_server}`` (see ``MemoryConfig.team_server_answer_map``).
Answers = Mapping[Tuple[str, str], bool]


@dataclass(frozen=True)
class PrivateMatch:
    """A team's server matched to an own server by a private address only.

    Every field is plain data from the rows; readers make team and server
    names inert (and demo-redacted) before showing them.
    """

    team_slug: str
    team_name: str
    own_id: str
    own_name: str
    own_host: str
    own_port: int
    own_kind: str
    shared_name: str
    shared_host: str
    shared_port: int
    shared_kind: str

    @property
    def own_address(self) -> str:
        return f"{self.own_host}:{self.own_port}"

    @property
    def shared_address(self) -> str:
        return f"{self.shared_host}:{self.shared_port}"


@dataclass(frozen=True)
class WithheldTeam:
    """A team whose memory is not used for a server: the user said it is a different one."""

    team_slug: str
    team_name: str
    own_id: str
    own_name: str


@dataclass(frozen=True)
class ShareMatches:
    """The teams that may share a server, after the saved answers.

    Attributes:
        candidates: Where to read team memory (answered "different" removed).
        private: Teams matched by a private address only that the user has
            not answered yet.
        withheld: Teams the user answered "different server" for.
    """

    candidates: Tuple[ShareCandidate, ...] = ()
    private: Tuple[PrivateMatch, ...] = ()
    withheld: Tuple[WithheldTeam, ...] = ()


def is_private_host(host: Any) -> bool:
    """Whether *host* is an IP address that is not globally routable.

    Private (RFC 1918), loopback, link-local and similar. A host name is not:
    names resolve through DNS to one address in one place.
    """
    text = str(host or "").strip().strip("[]")
    if "%" in text:  # an IPv6 zone id
        text = text.split("%", 1)[0]
    try:
        return not ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def matched_by_private_address_only(shared: Mapping[str, Any], own: Mapping[str, Any]) -> bool:
    """Whether the team's *shared* row is the user's *own* row by a private address alone.

    The same match ``shared_servers.is_same_server`` makes, minus an id match:
    the team recorded another id (or none), and the address both share is
    private.
    """
    if not is_same_server(shared, own):
        return False
    recorded = str(shared.get("instance_id") or "")
    if recorded and recorded == str(own.get("id") or ""):
        return False
    return is_private_host(server_address(shared)[0])


def server_kind(row: Mapping[str, Any]) -> str:
    """A short plain description of what kind of server *row* is."""
    if is_shared_row(row):
        return "team server"
    if row.get("is_custom") is True:
        return "custom server"
    provider = str(row.get("provider") or "").strip()
    if not provider or provider.lower() == "aws":
        return "AWS instance"
    return f"{provider} server"


def own_row_for(target: Mapping[str, Any], fleet_rows: Optional[Iterable[Any]]) -> Optional[Mapping[str, Any]]:
    """The user's own row *target* stands for: itself, or the twin of a team's row."""
    if not is_shared_row(target):
        return target
    rows = [row for row in fleet_rows or [] if isinstance(row, dict)]
    return own_twin(target, rows)


def answer_for(answers: Optional[Answers], own_id: str, team_slug: str) -> Optional[bool]:
    """The saved answer for the pair, or ``None``."""
    if not answers or not own_id:
        return None
    return answers.get((own_id, team_slug))


def resolve_shares(
    target: Mapping[str, Any],
    fleet_rows: Optional[Sequence[Any]],
    answers: Optional[Answers] = None,
    extra: Iterable[ShareCandidate] = (),
) -> ShareMatches:
    """The teams that may share *target*, with the saved answers applied.

    *fleet_rows* are the rows the user lists (``None``: the list could not be
    read, so no row matches); *extra* are candidates found another way (a
    team's memory grant for the server's own id). A team the user answered
    "different server" for is dropped from every source. A team whose rows
    all match by a private address only, with no answer yet, is reported in
    ``private``.
    """
    from servonaut.services.memory.team_merge import share_identity

    own = own_row_for(target, fleet_rows)
    own_id = str(own.get("id") or "") if own is not None else ""
    rows = share_rows(dict(target), fleet_rows) if fleet_rows is not None else []

    found: List[Tuple[ShareCandidate, Mapping[str, Any]]] = []
    for row in rows:
        slug = str(row.get("team_slug") or "")
        instance_id = share_identity(row)["instance_id"]
        if slug and instance_id:
            found.append((ShareCandidate(slug, str(row.get("team_name") or slug), instance_id), row))

    withheld: Dict[str, WithheldTeam] = {}
    candidates: List[ShareCandidate] = []
    seen = set()
    for candidate, _row in found:
        if _drop(candidate, own, own_id, answers, withheld):
            continue
        candidates.append(candidate)
        seen.add((candidate.team_slug, candidate.instance_id))
    for candidate in extra:
        key = (candidate.team_slug, candidate.instance_id)
        if key in seen or _drop(candidate, own, own_id, answers, withheld):
            continue
        candidates.append(candidate)
        seen.add(key)

    return ShareMatches(
        tuple(candidates), _private_matches(found, own, own_id, answers), tuple(withheld.values()),
    )


def _team(name: Any) -> str:
    """A team's name as an inert one-line label (teammates choose it)."""
    from servonaut.services.memory.shared_authored import safe_label

    return safe_label(name)


def _server(name: Any) -> str:
    """A server's name as one short line (a teammate may have chosen it)."""
    from servonaut.services.memory.shared_authored import one_line

    return one_line(name, 80)


def _drop(
    candidate: ShareCandidate, own: Optional[Mapping[str, Any]], own_id: str,
    answers: Optional[Answers], withheld: Dict[str, WithheldTeam],
) -> bool:
    if answer_for(answers, own_id, candidate.team_slug) is not False:
        return False
    withheld.setdefault(candidate.team_slug, WithheldTeam(
        candidate.team_slug, _team(candidate.team_name or candidate.team_slug), own_id,
        _server(str((own or {}).get("name") or own_id)),
    ))
    return True


def _private_matches(
    found: Sequence[Tuple[ShareCandidate, Mapping[str, Any]]],
    own: Optional[Mapping[str, Any]],
    own_id: str,
    answers: Optional[Answers],
) -> Tuple[PrivateMatch, ...]:
    if own is None or not own_id:
        return ()
    by_team: Dict[str, List[Mapping[str, Any]]] = {}
    for candidate, row in found:
        by_team.setdefault(candidate.team_slug, []).append(row)
    matches: List[PrivateMatch] = []
    for slug, rows in by_team.items():
        if answer_for(answers, own_id, slug) is not None:
            continue
        if not all(matched_by_private_address_only(row, own) for row in rows):
            continue
        shared = rows[0]
        own_host, own_port = server_address(own)
        shared_host, shared_port = server_address(shared)
        matches.append(PrivateMatch(
            team_slug=slug,
            team_name=_team(shared.get("team_name") or slug),
            own_id=own_id,
            own_name=_server(own.get("name") or own_id),
            own_host=own_host, own_port=own_port, own_kind=server_kind(own),
            shared_name=_server(shared.get("name") or ""),
            shared_host=shared_host, shared_port=shared_port, shared_kind=server_kind(shared),
        ))
    return tuple(matches)


def probed_summary(modules: Optional[Mapping[str, Any]]) -> str:
    """One inert line of what was probed (``Ubuntu 24.04, postgres 16.4``), else ``""``.

    The modules may be a teammate's, so every part is cut to one short line.
    """
    from servonaut.services.memory.shared_authored import one_line
    from servonaut.services.memory.stack_summary import build_stack_summary

    if not isinstance(modules, Mapping) or not modules:
        return ""
    try:
        stack = build_stack_summary(dict(modules))
    except (AttributeError, TypeError, ValueError):
        return ""
    parts: List[str] = []
    os_name = stack.get("os") or _distro(modules)
    if os_name:
        parts.append(str(os_name))
    for database in stack.get("databases") or []:
        parts.append(f"{database.get('engine')} {database.get('version')}")
    web = (stack.get("web") or {}).get("server")
    if web:
        parts.append(str(web))
    return ", ".join(one_line(part, 40) for part in parts[:4] if part)


def _distro(modules: Mapping[str, Any]) -> str:
    """``distro version`` from the os module, for a copy that has no ``pretty_name``."""
    observed = (modules.get("os") or {}).get("observed") if isinstance(modules.get("os"), Mapping) else None
    if not isinstance(observed, Mapping) or not observed.get("distro"):
        return ""
    return " ".join(str(observed[k]) for k in ("distro", "version") if observed.get(k))


def save_answer(
    config_manager: Any, own_id: str, team_slug: str, same_server: Optional[bool],
) -> None:
    """Save the user's answer for the pair, or forget it (``None``). Only the app calls this."""
    config = config_manager.get()
    if same_server is None:
        config.memory.clear_team_server_answer(own_id, team_slug)
    else:
        config.memory.set_team_server_answer(own_id, team_slug, same_server)
    config_manager.save(config)
