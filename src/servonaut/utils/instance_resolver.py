"""Shared instance resolution: ids, names and ``account/name`` references.

Every surface that turns a user- or agent-supplied reference into a server
(TUI, CLI, MCP tools, AI chat, relay) resolves it here, so the contract is
defined once and tested once:

- an instance id wins (ids are unique within a provider). A registered
  provider chooses the text of its ids, so such an id never wins over another
  server's name: both are reported as ambiguous;
- ``<account>/<name>`` or ``<account>/<id>`` picks a server of one account
  (account labels are unique across providers; a primary account's default
  label is the provider name, so ``hetzner/web-1`` always works);
  ``custom/<name>`` picks a custom server (``custom`` is a reserved label);
- a bare name must match exactly one server. A name shared by several
  servers is refused with :class:`AmbiguousInstanceError`, which lists the
  qualified references to retry with. Nothing is ever picked by guessing.

Matching is case-insensitive.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Mapping, Optional, Sequence

from servonaut.providers import descriptors

# Row keys (kept in sync with servonaut.services.accounts.fleet).
_ACCOUNT_KEY = "account"
_QUALIFIED_KEY = "account_qualified"
# Qualifier for custom servers, which belong to no provider account.
CUSTOM_QUALIFIER = "custom"

# Where a name is unique only inside a group of a project, the tag holding it.
# services.azure.mapping.RESOURCE_GROUP_TAG, not imported before it is used.
_GROUP_TAGS = {"azure": "azure-resource-group"}

_PROVIDER_TITLES = {
    "aws": "AWS", "hetzner": "Hetzner", "ovh": "OVH", "custom": "custom", "shared": "team",
    "hetzner-robot": "Hetzner Robot",
}

_ROBOT_INSTANCE_ID_RE = re.compile(r"hetzner-robot-(?:v2-)?[0-9a-f]{20}-[1-9][0-9]{0,18}")


def is_robot_instance_id(instance_id: str) -> bool:
    """Recognize current and historical Robot IDs without treating either as Cloud."""
    return _ROBOT_INSTANCE_ID_RE.fullmatch(instance_id) is not None


def is_aws_row(row: dict) -> bool:
    """Whether *row* is an EC2 instance."""
    return descriptors.is_aws_row(row)


class AmbiguousInstanceError(LookupError):
    """A reference that matches more than one server."""

    def __init__(self, reference: str, candidates: Sequence[dict]):
        self.reference = reference
        self.candidates = list(candidates)
        options = ", ".join(describe_candidate(row, self.candidates) for row in self.candidates)
        super().__init__(
            f"{reference!r} matches {len(self.candidates)} servers: {options}. "
            f"Use one of these references or an instance ID."
        )


def display_name(row: dict) -> str:
    """The name to show for *row*: ``account/name`` when its provider has
    several accounts, otherwise the plain name (unchanged from before)."""
    name = str(row.get("name") or "")
    if row.get(_QUALIFIED_KEY) and row.get(_ACCOUNT_KEY):
        return f"{row[_ACCOUNT_KEY]}/{name or row.get('id') or ''}"
    return name


def _qualifier(row: dict) -> str:
    """The account label of a provider row, ``custom`` for a custom server,
    the team's slug for a team shared server (``ops/web-1``)."""
    if row.get("is_shared") is True:
        return str(row.get("team_slug") or "")
    if row.get("is_custom"):
        return CUSTOM_QUALIFIER
    return str(row.get(_ACCOUNT_KEY) or "")


def qualified_reference(row: dict) -> str:
    """A reference that picks *row*: ``account/name`` (``account/id`` when
    unnamed), ``custom/name`` for a custom server, else the bare id."""
    qualifier = _qualifier(row)
    name = str(row.get("name") or "")
    instance_id = str(row.get("id") or "")
    if qualifier:
        return f"{qualifier}/{name or instance_id}"
    return instance_id or name


def candidate_reference(row: dict, candidates: Sequence[dict] = ()) -> str:
    """The reference to suggest for *row* among *candidates*.

    ``account/name`` when that picks this row alone; the instance id when
    another candidate has the same ``account/name`` (two servers of one
    account sharing a name, e.g. an auto-scaling group).
    A registered provider's row is named ``account/id`` when neither of those
    picks it alone.
    """
    ref = qualified_reference(row)
    if sum(1 for other in candidates if qualified_reference(other) == ref) > 1:
        ref = str(row.get("id") or ref)
    qualifier = _qualifier(row)
    if qualifier and is_contract_row(row) and len(match_instances(ref, candidates)) > 1:
        return f"{qualifier}/{row.get('id')}"
    return ref


def describe_candidate(row: dict, candidates: Sequence[dict] = ()) -> str:
    """``prod/web-1 (i-0abc, AWS)`` for an ambiguity message."""
    ref = candidate_reference(row, candidates)
    instance_id = str(row.get("id") or "")
    provider = descriptors.row_family(row)
    if is_contract_row(row):
        title = descriptors.title_for(provider)
    else:
        title = _PROVIDER_TITLES.get(provider) or str(row.get("provider") or "").strip() or provider
    parts = [instance_id if instance_id != ref else "", title]
    if instance_id == ref and is_contract_row(row):
        # An id alone tells nobody which server it is.
        parts += [
            descriptors.project_of(row), _group_if_needed(row, candidates),
            str(row.get("region") or ""),
        ]
    details = ", ".join(part for part in parts if part)
    return f"{ref} ({details})" if details else ref


def _group_if_needed(row: dict, candidates: Sequence[dict]) -> str:
    """The row's group, when name, project and region leave another candidate alike."""
    tag = _GROUP_TAGS.get(descriptors.row_family(row))
    tags = row.get("tags")
    if not tag or not isinstance(tags, Mapping):
        return ""
    alike = any(
        _key(other) != _key(row) and _looks(other) == _looks(row) for other in candidates
    )
    return str(tags.get(tag) or "") if alike else ""


def _looks(row: dict) -> tuple:
    """What an ambiguity line without ids and groups tells of a server."""
    return (
        descriptors.row_family(row), str(row.get("name") or "").lower(),
        descriptors.project_of(row), str(row.get("region") or ""),
    )


def _key(row: dict) -> tuple:
    return (descriptors.row_family(row), str(row.get("id") or ""), str(row.get(_ACCOUNT_KEY) or ""))


def is_contract_row(row: dict) -> bool:
    """Whether *row* belongs to a registered provider."""
    descriptor = descriptors.descriptor_for(row)
    return descriptor is not None and not descriptor.legacy


def with_hidden_names(by_id: Sequence[dict], rows: Iterable[dict], needle: str) -> List[dict]:
    """The id matches *by_id*, plus the servers an id must not hide.

    When a registered provider's row is among them, every row of *rows* named
    *needle* (lower case) is returned too.
    """
    matches = list(by_id)
    if any(is_contract_row(row) for row in matches):
        matches.extend(row for row in rows if str(row.get("name") or "").lower() == needle)
    return _unique(matches)


def match_instances(reference: str, rows: Iterable[dict]) -> List[dict]:
    """Every row *reference* could mean (see the module docstring).

    Returns the id matches when there are any (see :func:`with_hidden_names`
    for a registered provider's ids). Otherwise returns the
    union of ``account/...`` matches and plain name matches, so a custom
    server literally named ``prod/web-1`` and account ``prod``'s ``web-1``
    are both reported rather than one silently shadowing the other.
    """
    needle = (reference or "").strip().lower()
    if not needle:
        return []
    rows = [row for row in rows if isinstance(row, dict)]

    by_id = [row for row in rows if str(row.get("id") or "").lower() == needle]
    if by_id:
        return with_hidden_names(by_id, rows, needle)

    matches: List[dict] = []
    if "/" in needle:
        label, _, rest = needle.partition("/")
        if label and rest:
            for row in rows:
                if _qualifier(row).lower() != label:
                    continue
                if (
                    str(row.get("id") or "").lower() == rest
                    or str(row.get("name") or "").lower() == rest
                    or (row.get("is_hetzner_robot") and str(row.get("robot_server_number") or "") == rest)
                ):
                    matches.append(row)
    matches.extend(row for row in rows if str(row.get("name") or "").lower() == needle)
    return _unique(matches)


def _unique(rows: List[dict]) -> List[dict]:
    seen: Dict[tuple, dict] = {}
    for row in rows:
        seen.setdefault(_key(row), row)
    return list(seen.values())


def resolve_unique(reference: str, rows: Iterable[dict]) -> Optional[dict]:
    """The one row *reference* names, or None when nothing matches.

    Raises:
        AmbiguousInstanceError: The reference matches several servers.
    """
    matches = match_instances(reference, rows)
    if len(matches) > 1:
        raise AmbiguousInstanceError(reference, matches)
    return matches[0] if matches else None


def resolve_instance_from_lists(
    id_or_name: str,
    aws: Iterable[dict],
    custom: Iterable[dict],
    ovh: Optional[Iterable[dict]] = None,
    hetzner: Optional[Iterable[dict]] = None,
) -> Optional[dict]:
    """Resolve *id_or_name* across the provider lists (see :func:`resolve_unique`).

    Raises:
        AmbiguousInstanceError: The reference matches several servers.
    """
    pools = list(aws) + list(custom) + list(ovh or []) + list(hetzner or [])
    return resolve_unique(id_or_name, pools)


# The row flags that say which slice of the fleet a row belongs to.
_SOURCE_FLAGS = ("is_shared", "is_custom", "is_ovh", "is_hetzner")


def row_identity(row: dict) -> Optional[str]:
    """A key that tells one listed server from every other, or None without an id.

    Ids are only unique within a provider (and a team), so the key also names
    the source, the account and the team. A row with no id has no identity:
    nothing may be tracked by it.
    """
    server_id = str(row.get("id") or "")
    if not server_id:
        return None
    source = "+".join(flag for flag in _SOURCE_FLAGS if row.get(flag))
    team = str(row.get("team_slug") or row.get("team_name") or "") if row.get("is_shared") else ""
    return "\x1f".join((source, str(row.get("account") or ""), team, server_id))
