"""Google Cloud accounts as the config describes them.

The ``gcp`` block is the first account and its ``accounts`` list adds more,
as for every other provider. This module reads that shape for everything that
needs it. It does no IO, never raises on a hand-edited value (one of the wrong
type reads as empty) and does not look at ``gcp.enabled``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Sequence, Tuple

from servonaut.config.accounts import GCP, AccountRef, primary_label

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig

# An id may carry the domain of the organisation that owns it ("example.com:shop").
PROJECT_ID_RE = r"^(?:[a-z0-9][a-z0-9.-]*:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$"
ZONE_RE = r"^[a-z][a-z0-9-]{1,61}[a-z0-9]$"
# The rule the provider contract sets for an SSH user name.
SSH_USER_RE = r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$"

SIGN_IN_MACHINE = "machine"
SIGN_IN_KEY_FILE = "key_file"


@dataclass(frozen=True)
class GcpAccountSettings:
    """Effective settings of one Google Cloud account.

    Attributes:
        ref: The account's identity; ``primary`` for the ``gcp`` block itself.
        project_ids: Projects to list, without repeats.
        sign_in: ``SIGN_IN_MACHINE`` or ``SIGN_IN_KEY_FILE``. An account that
            signs in with a key file never falls back to the machine's login,
            also while ``credentials_path`` is empty on this device.
        credentials_path: The key file; empty for a machine sign-in.
        zones: Zones to list; empty means every zone.
        default_username: SSH user name; empty uses the app's default.
    """

    ref: AccountRef
    project_ids: Tuple[str, ...]
    sign_in: str
    credentials_path: str
    zones: Tuple[str, ...]
    default_username: str


def configured_gcp_accounts(config: "AppConfig") -> List[GcpAccountSettings]:
    """Every account the config describes, the first one even without projects.

    For the settings screen, which edits the first account before it exists.
    """
    block = config.gcp
    first = AccountRef(GCP, primary_label(GCP, config), True)
    accounts = [_settings(first, block)]
    extras = block.accounts if isinstance(block.accounts, list) else []
    for extra in extras:
        ref = AccountRef(GCP, _text(getattr(extra, "label", "")), False)
        accounts.append(_settings(ref, extra))
    return accounts


def gcp_accounts(config: "AppConfig") -> List[GcpAccountSettings]:
    """The accounts that exist, the first one before the extra ones.

    The first account does not exist while it names no project: switching
    Google Cloud on alone must not fail a listing at every start.
    """
    return [
        account for account in configured_gcp_accounts(config)
        if account.project_ids or not account.ref.primary
    ]


def project_problem(project_id: str) -> Optional[str]:
    """Why *project_id* is not a project id, or None when it is one."""
    if isinstance(project_id, str) and re.fullmatch(PROJECT_ID_RE, project_id):
        return None
    # The value is not repeated: it may be a secret pasted into the wrong field.
    return (
        "This is not a project ID. Use the ID, such as shop-prod-1234, "
        "not the project's name or number."
    )


def project_entry(projects: Sequence[str], project: str) -> Optional[int]:
    """The place of an unusable *project* in *projects*, from 1; else None."""
    if project_problem(project) is None:
        return None
    return projects.index(project) + 1


def project_name(projects: Sequence[str], project: str) -> str:
    """How a message names *project*: an unusable value by its place only."""
    entry = project_entry(projects, project)
    return project if entry is None else f"Project entry {entry}"


def projects_in_two_accounts(config: "AppConfig") -> Dict[str, Tuple[str, str]]:
    """Projects listed twice: ``project -> (first label, second label)``."""
    holders: Dict[str, str] = {}
    repeated: Dict[str, Tuple[str, str]] = {}
    for account in configured_gcp_accounts(config):
        for project in account.project_ids:
            if project in holders:
                repeated.setdefault(project, (holders[project], account.ref.label))
            else:
                holders[project] = account.ref.label
    return repeated


def identifying_values(
    config: "AppConfig", key_identities: Iterable[str] = (),
) -> Tuple[str, ...]:
    """The values that tell whose Google Cloud this is, for demo mode to hide.

    Args:
        config: The loaded config.
        key_identities: The identity (an e-mail address) of each key file,
            read by the caller: this module reads no file.

    Returns:
        Every account's project ids, then the identities, without repeats.
    """
    projects = [
        project
        for account in configured_gcp_accounts(config)
        for project in account.project_ids
    ]
    return _strings([*projects, *key_identities])


def _settings(ref: AccountRef, entry: Any) -> GcpAccountSettings:
    path = _text(getattr(entry, "credentials_path", ""))
    sign_in = _sign_in(getattr(entry, "sign_in", ""), path)
    return GcpAccountSettings(
        ref=ref,
        project_ids=_strings(getattr(entry, "project_ids", None)),
        sign_in=sign_in,
        credentials_path=path if sign_in == SIGN_IN_KEY_FILE else "",
        zones=_strings(getattr(entry, "zones", None)),
        default_username=_text(getattr(entry, "default_username", "")),
    )


def _sign_in(value: Any, path: str) -> str:
    """The chosen sign-in; settings saved without a choice go by the path."""
    if value in (SIGN_IN_MACHINE, SIGN_IN_KEY_FILE):
        return value
    return SIGN_IN_KEY_FILE if path else SIGN_IN_MACHINE


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _strings(value: Any) -> Tuple[str, ...]:
    """The non-empty strings of a list, stripped, without repeats, in order."""
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(dict.fromkeys(text for text in map(_text, value) if text))
