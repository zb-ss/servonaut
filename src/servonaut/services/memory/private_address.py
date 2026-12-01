"""Which team memory follows a server matched only by a private address.

A server a team shares counts as one of the user's own when the team recorded
the user's server id, or when both use the same address and port (see
``shared_servers.is_same_server``). A private address (``10.0.0.5``) or a
local name (``db.internal``) exists in many networks, so a match that rests on
one alone may be another machine. The same goes for the id of a custom server:
it is made from its name, so two servers of one name share it.

The user is asked once per own server and team server (see ``TeamServerAnswer``).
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

from servonaut.config.schema import TeamServerAnswer
from servonaut.services.memory.shared_view import (
    PRIVATE_MATCH_NOTICE_ENDING,
    ShareCandidate,
    grant_instance_id,
    share_rows,
)
from servonaut.services.shared_servers import (
    is_same_server,
    is_shared_row,
    own_twin,
    server_address,
)

#: The saved answers (see ``MemoryConfig.team_server_answer_list``).
Answers = Sequence[TeamServerAnswer]

#: Name endings that repeat across networks, like a private address.
_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")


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
    team_id: str = ""
    shared_instance_id: str = ""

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
    team_id: str = ""
    shared_instance_id: str = ""
    shared_host: str = ""
    shared_port: int = 0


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
    """Whether *host* is not tied to one place: a non-global IP address or a local name.

    Private (RFC 1918), loopback, link-local and similar addresses, and names
    that only resolve inside a network: ``localhost``, a single label
    (``db-1``) and ``.local``, ``.internal``, ``.lan`` or ``.home.arpa``
    names. A public host name resolves through DNS to one address in one
    place, so it is not.
    """
    text = str(host or "").strip().strip("[]")
    if "%" in text:  # an IPv6 zone id
        text = text.split("%", 1)[0]
    if not text:
        return False
    try:
        return not ipaddress.ip_address(text).is_global
    except ValueError:
        pass
    name = text.lower().rstrip(".")
    return bool(name) and ("." not in name or name.endswith(_LOCAL_SUFFIXES))


def matched_by_private_address_only(shared: Mapping[str, Any], own: Mapping[str, Any]) -> bool:
    """Whether the team's *shared* row is the user's *own* row by a private address alone.

    The same match ``shared_servers.is_same_server`` makes, minus an id match
    that proves anything: the team recorded another id (or none), or the id
    is one a name makes (a custom server's ``custom-<name>``), and the
    address both share is private.
    """
    if not is_same_server(shared, own):
        return False
    recorded = str(shared.get("instance_id") or "")
    if recorded and recorded == str(own.get("id") or "") and grant_instance_id(own):
        return False
    own_host, own_port = server_address(own)
    return bool(own_host) and server_address(shared) == (own_host, own_port) and is_private_host(own_host)


def private_match_notice(match: PrivateMatch) -> str:
    """One neutral line for readers without a screen: this team's copy may be another server."""
    return f"Team {match.team_name} {PRIVATE_MATCH_NOTICE_ENDING}"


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


def answer_for(
    answers: Optional[Answers], own_id: str, team_slug: str, instance_id: str,
    team_id: str = "", host: str = "", port: int = 0,
) -> Optional[bool]:
    """The saved answer for this own server and team server, or ``None``.

    An answer applies to the team server it was given for: the same recorded
    server id, the same team (by id when both are known) and, when the caller
    knows them, the same host and port. Anything else is unanswered.
    """
    if not answers or not own_id or not instance_id:
        return None
    for answer in answers:
        if (
            answer.server_id != own_id or answer.team_slug != team_slug
            or answer.shared_instance_id != instance_id
        ):
            continue
        if answer.team_id and team_id and answer.team_id != team_id:
            continue
        if host and answer.shared_host and (answer.shared_host, answer.shared_port) != (host, port):
            continue
        return answer.same_server
    return None


def _answer_of_row(
    answers: Optional[Answers], own_id: str, candidate: ShareCandidate,
    row: Optional[Mapping[str, Any]],
) -> Optional[bool]:
    """The saved answer for a found team server (*row*), or for a grant's candidate (no row)."""
    if row is None:
        return answer_for(answers, own_id, candidate.team_slug, candidate.instance_id)
    host, port = server_address(row)
    return answer_for(
        answers, own_id, candidate.team_slug, candidate.instance_id,
        str(row.get("team_id") or ""), host, port,
    )


def resolve_shares(
    target: Mapping[str, Any],
    fleet_rows: Optional[Sequence[Any]],
    answers: Optional[Answers] = None,
    extra: Iterable[ShareCandidate] = (),
    answers_readable: bool = True,
) -> ShareMatches:
    """The teams that may share *target*, with the saved answers applied.

    *fleet_rows* are the rows the user lists (``None``: the list could not be
    read, so no row matches); *extra* are candidates found another way (a
    team's memory grant for the server's own id). A team server the user
    answered "different server" for is dropped from every source. Each team
    server matched by a private address only, with no answer yet, is
    reported in ``private``. With *answers_readable* false (the saved
    answers could not be read) such a server is dropped silently instead: an
    answer that may exist must not be guessed open.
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

    withheld: Dict[Tuple[str, str], WithheldTeam] = {}
    candidates: List[ShareCandidate] = []
    seen = set()
    kept: List[Tuple[ShareCandidate, Mapping[str, Any]]] = []
    for candidate, row in found:
        if _drop(candidate, row, own, own_id, answers, answers_readable, withheld):
            continue
        candidates.append(candidate)
        kept.append((candidate, row))
        seen.add((candidate.team_slug, candidate.instance_id))
    for candidate in extra:
        key = (candidate.team_slug, candidate.instance_id)
        if key in seen or _drop(candidate, None, own, own_id, answers, answers_readable, withheld):
            continue
        candidates.append(candidate)
        seen.add(key)

    private = _private_matches(kept, own, own_id, answers) if answers_readable else ()
    return ShareMatches(tuple(candidates), private, tuple(withheld.values()))


def _team(name: Any) -> str:
    """A team's name as an inert one-line label (teammates choose it)."""
    from servonaut.services.memory.shared_authored import safe_label

    return safe_label(name)


def _server(name: Any) -> str:
    """A server's name as one short line (a teammate may have chosen it)."""
    from servonaut.services.memory.shared_authored import one_line

    return one_line(name, 80)


def _drop(
    candidate: ShareCandidate, row: Optional[Mapping[str, Any]], own: Optional[Mapping[str, Any]],
    own_id: str, answers: Optional[Answers], answers_readable: bool,
    withheld: Dict[Tuple[str, str], WithheldTeam],
) -> bool:
    answer = _answer_of_row(answers, own_id, candidate, row)
    if answer is None:
        # Answers that cannot be read may say "different": stay out of a
        # server matched by a private address only.
        return bool(
            not answers_readable and row is not None and own is not None
            and matched_by_private_address_only(row, own)
        )
    if answer:
        return False
    host, port = server_address(row) if row is not None else ("", 0)
    withheld.setdefault((candidate.team_slug, candidate.instance_id), WithheldTeam(
        candidate.team_slug, _team(candidate.team_name or candidate.team_slug), own_id,
        _server(str((own or {}).get("name") or own_id)),
        team_id=str((row or {}).get("team_id") or ""),
        shared_instance_id=candidate.instance_id, shared_host=host, shared_port=port,
    ))
    return True


def _private_matches(
    found: Sequence[Tuple[ShareCandidate, Mapping[str, Any]]],
    own: Optional[Mapping[str, Any]],
    own_id: str,
    answers: Optional[Answers],
) -> Tuple[PrivateMatch, ...]:
    """One match per team server that rests on a private address only and has no answer."""
    if own is None or not own_id:
        return ()
    own_host, own_port = server_address(own)
    matches: Dict[Tuple[str, str], PrivateMatch] = {}
    for candidate, row in found:
        key = (candidate.team_slug, candidate.instance_id)
        if key in matches or _answer_of_row(answers, own_id, candidate, row) is not None:
            continue
        if not matched_by_private_address_only(row, own):
            continue
        shared_host, shared_port = server_address(row)
        matches[key] = PrivateMatch(
            team_slug=candidate.team_slug,
            team_name=_team(row.get("team_name") or candidate.team_slug),
            own_id=own_id,
            own_name=_server(own.get("name") or own_id),
            own_host=own_host, own_port=own_port, own_kind=server_kind(own),
            shared_name=_server(row.get("name") or ""),
            shared_host=shared_host, shared_port=shared_port, shared_kind=server_kind(row),
            team_id=str(row.get("team_id") or ""),
            shared_instance_id=candidate.instance_id,
        )
    return tuple(matches.values())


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
    config_manager: Any, subject: Any, same_server: Optional[bool],
) -> None:
    """Save the user's answer for the team server *subject* names, or forget it (``None``).

    *subject* is the :class:`PrivateMatch` that was asked about or the
    :class:`WithheldTeam` being taken back. Only the app calls this. The
    answers in memory change only when they were saved.
    """
    config = config_manager.get()
    memory = config.memory
    previous = list(memory.team_server_answers)
    answer = TeamServerAnswer(
        subject.own_id, subject.team_slug, bool(same_server), subject.team_id,
        subject.shared_instance_id, subject.shared_host, subject.shared_port,
    )
    try:
        if same_server is None:
            memory.clear_team_server_answer(answer)
        else:
            memory.set_team_server_answer(answer)
        config_manager.save(config)
    except BaseException:
        memory.team_server_answers = previous
        raise
