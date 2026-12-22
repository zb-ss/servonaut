"""Which providers there are, and which one a server row belongs to.

A row is recognised positively: by the flag its source puts on it, by its
provider label, or by the shape of its id. A row that matches none of these
is ``UNKNOWN``, so nothing provider-specific is ever done to it by default.

This module imports the standard library only, so that any layer can use it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, FrozenSet, Mapping, Optional, Tuple, Union

UNKNOWN = "unknown"
AWS = "aws"
SHARED = "shared"

_POWER = ("power.start", "power.stop", "power.reboot")


@dataclass(frozen=True)
class ProviderDescriptor:
    """One provider family and what can be done with its servers."""

    id: str
    title: str
    capabilities: FrozenSet[str]
    # The flag its rows carry; None when they are recognised without one.
    row_flag: Optional[str] = None
    # The name of the rule that picks the SSH login.
    ssh_username: str = "config_default"
    # Other provider labels that mean this family.
    aliases: Tuple[str, ...] = ()
    legacy: bool = False


# A row carrying several flags belongs to the first of these that matches.
_LEGACY: Tuple[ProviderDescriptor, ...] = (
    ProviderDescriptor(
        AWS, "AWS", frozenset(("list", "state", *_POWER)),
        aliases=("ec2", "amazon"), legacy=True,
    ),
    ProviderDescriptor(
        "custom", "Custom", frozenset(),
        row_flag="is_custom", ssh_username="custom", legacy=True,
    ),
    ProviderDescriptor(
        "ovh", "OVH", frozenset(("list",)),
        row_flag="is_ovh", ssh_username="account", aliases=("ovhcloud",), legacy=True,
    ),
    ProviderDescriptor(
        "hetzner-robot", "Hetzner Robot", frozenset(("list",)),
        row_flag="is_hetzner_robot", ssh_username="row_or_root", legacy=True,
    ),
    ProviderDescriptor(
        "hetzner", "Hetzner", frozenset(("list", "state", *_POWER)),
        row_flag="is_hetzner", ssh_username="row_or_root", legacy=True,
    ),
    ProviderDescriptor(
        SHARED, "Team", frozenset(),
        row_flag="is_shared", ssh_username="team", legacy=True,
    ),
)

_BY_ID = {descriptor.id: descriptor for descriptor in _LEGACY}
_AWS_LABELS = (AWS, *_BY_ID[AWS].aliases)

# Names no provider added later may take: the families above and their
# aliases, and words that already mean something in a server list or an id.
NEVER_REGISTERED: FrozenSet[str] = frozenset((
    *_BY_ID,
    *(alias for descriptor in _LEGACY for alias in descriptor.aliases),
    "team", "servonaut", UNKNOWN, "all", "i",
))
# Names only a backend shipped with the app may take.
BUILTIN_ONLY: FrozenSet[str] = frozenset(("gcp", "azure"))


def row_family(row: Mapping[str, Any]) -> str:
    """The id of the family *row* belongs to, or ``UNKNOWN``."""
    # A team's shared row keeps the flags of the server it mirrors.
    if row.get("is_shared") is True:
        return SHARED
    for descriptor in _LEGACY:
        if descriptor.row_flag and descriptor.id != SHARED and row.get(descriptor.row_flag):
            return descriptor.id
    label = str(row.get("provider") or "").strip().lower()
    if label:
        # A label naming a flagged family, without its flag, is not trusted.
        return AWS if label in _AWS_LABELS else UNKNOWN
    # EC2 rows carry neither flag nor label, only the instance id.
    return AWS if str(row.get("id") or "").startswith("i-") else UNKNOWN


def is_aws_row(row: Mapping[str, Any]) -> bool:
    """Whether *row* is an EC2 instance."""
    return row_family(row) == AWS


def is_legacy_row(row: Mapping[str, Any]) -> bool:
    """Whether *row* belongs to one of the families built into the app."""
    descriptor = descriptor_for(row)
    return descriptor is not None and descriptor.legacy


def descriptor_for(
    row_or_family: Union[str, Mapping[str, Any]],
) -> Optional[ProviderDescriptor]:
    """The descriptor of a row or a family id; None when it is not known."""
    family = row_or_family if isinstance(row_or_family, str) else row_family(row_or_family)
    return _BY_ID.get(family)


def title_for(row_or_family: Union[str, Mapping[str, Any]]) -> str:
    """The provider's name, else the row's own label, else ``Unknown``."""
    descriptor = descriptor_for(row_or_family)
    if descriptor is not None:
        return descriptor.title
    label = ""
    if not isinstance(row_or_family, str):
        label = str(row_or_family.get("provider") or "").strip()
    return label or UNKNOWN.title()


def families() -> Tuple[str, ...]:
    """Every known family id. For membership tests, not an order to list by."""
    return tuple(_BY_ID)
