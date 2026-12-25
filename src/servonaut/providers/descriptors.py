"""Which providers there are, and which one a server row belongs to.

A row is recognised positively: by the flag its source puts on it, by its
provider label, or by the shape of its id. A row that matches none of these
is ``UNKNOWN``, so nothing provider-specific is ever done to it by default.

The families built into the app are a fixed table. Further providers that
implement the contract (:mod:`servonaut.providers.contract`) are added at run
time with :func:`register_provider`.

This module imports the standard library and one helper that does the same, so
that any layer can use it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    FrozenSet,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from servonaut.utils.invisible_text import visible_text

if TYPE_CHECKING:
    from servonaut.providers.contract import ProviderBackend

UNKNOWN = "unknown"
AWS = "aws"
SHARED = "shared"

# The shape of a family id. Here rather than in the contract module because
# registration checks it and this module imports nothing of the app.
FAMILY_RE = r"^[a-z0-9]+(-[a-z0-9]+)*$"
FAMILY_MAX_LENGTH = 32

_POWER = ("power.start", "power.stop", "power.reboot")
# What a registered provider may declare.
_CAPABILITIES = frozenset(("list", "state", *_POWER, "tools"))
_TITLE_MAX_LENGTH = 64
# Names of providers the app may ship; only a backend of the app's own may use them.
_BUILTIN_ONLY_TITLES = ("GCP", "Google Cloud", "Google Cloud Platform", "Azure", "Microsoft Azure")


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
    # The tag that holds the project a server belongs to, for a provider whose
    # accounts list several. It tells servers of one name apart.
    project_tag: str = ""
    # The tag that holds the group of a project a server is in, where a name is
    # unique only inside a group (an Azure resource group). For providers
    # shipped with the app.
    group_tag: str = ""
    # Its users call that project a subscription; screens label it so.
    project_is_subscription: bool = False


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
    # OVH VPS ids begin with "vps-".
    "vps",
))
# Names only a backend shipped with the app may take.
BUILTIN_ONLY: FrozenSet[str] = frozenset(("gcp", "azure"))


@dataclass(frozen=True)
class ProviderAccount:
    """One account of a registered provider, as its registration supplies it."""

    label: str
    # Builds the backend that talks to this account.
    backend: Callable[[], "ProviderBackend"]
    # Credential values, removed from every message before it is shown.
    secrets: Tuple[str, ...] = ()


AccountsSource = Callable[[Any], Sequence[ProviderAccount]]


@dataclass(frozen=True)
class _Registration:
    descriptor: ProviderDescriptor
    accounts: AccountsSource


_REGISTERED: Dict[str, _Registration] = {}


def _title_key(text: str) -> str:
    """*text* as titles are compared: what a reader would take for the same."""
    # NFKC turns some invisible letters into others, so they are dropped after it.
    return "".join(visible_text(unicodedata.normalize("NFKC", text).casefold()).split())


def _imitates_a_provider(title: str, *, builtin: bool) -> bool:
    """Whether *title* could be read as another provider's name."""
    names = [UNKNOWN]
    for descriptor in _LEGACY:
        names += (descriptor.id, descriptor.title, *descriptor.aliases)
    for entry in _REGISTERED.values():
        names += (entry.descriptor.id, entry.descriptor.title)
    if not builtin:
        names += _BUILTIN_ONLY_TITLES
    return _title_key(title) in {_title_key(name) for name in names}


def register_provider(
    descriptor: ProviderDescriptor, *, accounts: AccountsSource, builtin: bool = False,
) -> None:
    """Add a provider that implements the contract.

    Args:
        descriptor: The new family; its rows carry no flag, only ``provider``.
        accounts: Called with the app config; returns the accounts to list,
            the primary one first.
        builtin: True only for backends shipped with the app, which may take
            the names in ``BUILTIN_ONLY``.

    Raises:
        ValueError: The family or its descriptor is not acceptable.
    """
    family = descriptor.id
    if len(family) > FAMILY_MAX_LENGTH or not re.fullmatch(FAMILY_RE, family):
        raise ValueError(f"Provider family {family!r} is not a valid name")
    if family in NEVER_REGISTERED:
        raise ValueError(f"Provider family {family!r} is reserved")
    if family in BUILTIN_ONLY and not builtin:
        raise ValueError(f"Provider family {family!r} is reserved for the app")
    if family in _REGISTERED:
        raise ValueError(f"Provider family {family!r} is already registered")
    # A server id is "<family>-<native id>", so no family may begin another.
    for other in (*NEVER_REGISTERED, *BUILTIN_ONLY, *_REGISTERED):
        if family.startswith(f"{other}-") or other.startswith(f"{family}-"):
            raise ValueError(f"Provider family {family!r} clashes with {other!r}")
    if descriptor.row_flag is not None:
        raise ValueError(f"Provider family {family!r} cannot have a row flag")
    if "list" not in descriptor.capabilities:
        raise ValueError(f"Provider family {family!r} must be able to list servers")
    if set(descriptor.capabilities) - _CAPABILITIES:
        raise ValueError(f"Provider family {family!r} declares an unknown capability")
    if descriptor.legacy:
        raise ValueError(f"Provider family {family!r} cannot be marked as built in")
    if descriptor.aliases:
        raise ValueError(f"Provider family {family!r} cannot have aliases")
    title = descriptor.title
    if not (
        isinstance(title, str)
        and _title_key(title)
        and len(title) <= _TITLE_MAX_LENGTH
        and title.isprintable()
    ):
        raise ValueError(
            f"Provider family {family!r} needs a printable title of at most "
            f"{_TITLE_MAX_LENGTH} characters"
        )
    if _imitates_a_provider(title, builtin=builtin):
        raise ValueError(f"Provider family {family!r} has the title of another provider")
    _REGISTERED[family] = _Registration(descriptor, accounts)


def unregister_provider(family: str) -> None:
    """Remove a registered provider (for tests and test harnesses)."""
    _REGISTERED.pop(family, None)


def registered() -> Tuple[ProviderDescriptor, ...]:
    """The registered providers, in the order they were added."""
    return tuple(entry.descriptor for entry in _REGISTERED.values())


def accounts_source(family: str) -> AccountsSource:
    """The function that lists a registered provider's accounts.

    Raises:
        KeyError: *family* is not registered.
    """
    return _REGISTERED[family].accounts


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
        if label in _AWS_LABELS:
            return AWS
        return label if label in _REGISTERED else UNKNOWN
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
    entry = _REGISTERED.get(family)
    return entry.descriptor if entry is not None else _BY_ID.get(family)


def title_for(row_or_family: Union[str, Mapping[str, Any]]) -> str:
    """The provider's name, else the row's own label, else ``Unknown``."""
    descriptor = descriptor_for(row_or_family)
    if descriptor is not None:
        return descriptor.title
    label = ""
    if not isinstance(row_or_family, str):
        label = str(row_or_family.get("provider") or "").strip()
    return label or UNKNOWN.title()


def project_of(row: Mapping[str, Any]) -> str:
    """The project a registered provider's server belongs to, or an empty text."""
    descriptor = descriptor_for(row)
    return _tag_of(row, descriptor.project_tag) if descriptor else ""


def calls_project_subscription(row: Mapping[str, Any]) -> bool:
    """Whether the project of *row* is to be labelled a subscription."""
    descriptor = descriptor_for(row)
    return descriptor is not None and descriptor.project_is_subscription


def group_of(row: Mapping[str, Any]) -> str:
    """The group of its project a registered provider's server is in, or an empty text."""
    descriptor = descriptor_for(row)
    return _tag_of(row, descriptor.group_tag) if descriptor else ""


def _tag_of(row: Mapping[str, Any], tag: str) -> str:
    tags = row.get("tags")
    if not tag or not isinstance(tags, Mapping):
        return ""
    return str(tags.get(tag) or "")


def families() -> Tuple[str, ...]:
    """Every known family id. For membership tests, not an order to list by."""
    return (*_BY_ID, *_REGISTERED)
