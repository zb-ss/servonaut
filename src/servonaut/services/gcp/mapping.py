"""From Compute Engine's vocabulary to the provider contract's.

Pure functions over decoded API answers. They accept anything: a value of the
wrong type reads as absent, and the contract's own checks judge the rest.
"""

from __future__ import annotations

import re
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from servonaut.config.gcp_accounts import SSH_USER_RE, ZONE_RE
from servonaut.providers.contract import ServerRecord

# A tag of its own: "project" is a label people already use.
PROJECT_TAG = "gcp-project"
# The unsigned number Google gives every server; it goes into request URLs.
INSTANCE_ID_RE = r"^[1-9][0-9]{0,19}$"

_PRIMARY_INTERFACE = "nic0"

_STATES = {
    "RUNNING": "running",
    "PENDING": "pending",
    "PROVISIONING": "pending",
    "STAGING": "pending",
    "PENDING_STOP": "shutting-down",
    "STOPPING": "shutting-down",
    "SUSPENDING": "shutting-down",
    "DEPROVISIONING": "shutting-down",
    "TERMINATED": "stopped",
    "STOPPED": "stopped",
    "SUSPENDED": "stopped",
}


def state_of(status: Any) -> str:
    """The contract state of a Google instance ``status``."""
    return _STATES.get(status, "unknown") if isinstance(status, str) else "unknown"


def instance_id(instance: Mapping[str, Any]) -> Optional[str]:
    """The numeric id of *instance*, or None when it has no usable one."""
    value = instance.get("id")
    if isinstance(value, int) and not isinstance(value, bool):
        value = str(value)
    if isinstance(value, str) and re.fullmatch(INSTANCE_ID_RE, value):
        return value
    return None


def zone_of(instance: Mapping[str, Any]) -> str:
    """The zone name of *instance*; Google sends it as a URL."""
    return _last_part(instance.get("zone"))


def zone_of_scope(scope: str) -> Optional[str]:
    """The zone a scope such as ``zones/europe-west1-b`` names, if it names one."""
    parts = scope.split("/")
    if len(parts) >= 2 and parts[-2] == "zones" and re.fullmatch(ZONE_RE, parts[-1]):
        return parts[-1]
    return None


def in_zones(zone: str, zones: Collection[str]) -> bool:
    """Whether *zone* is one that was asked for; no choice means every zone."""
    return not zones or zone in zones


def unread_zones(unread: Sequence[str], zones: Collection[str]) -> Tuple[str, ...]:
    """The unread scopes that matter, as zone names, without repeats.

    A scope that names no zone counts: it may hold a wanted server.
    """
    named: List[str] = []
    for scope in unread:
        zone = zone_of_scope(scope)
        if zone is None:
            named.append(scope)
        elif in_zones(zone, zones):
            named.append(zone)
    return tuple(dict.fromkeys(named))


def to_record(
    instance: Mapping[str, Any], *, project: str, default_username: str,
) -> Optional[ServerRecord]:
    """The server record of *instance*, or None when it has no usable id."""
    native = instance_id(instance)
    if native is None:
        return None
    interfaces = _interfaces(instance)
    return ServerRecord(
        id=native,
        name=_text(instance.get("name")),
        state=state_of(instance.get("status")),
        type=_last_part(instance.get("machineType")),
        region=zone_of(instance),
        public_ip=_public_ip(interfaces),
        private_ip=_first(_text(entry.get("networkIP")) for entry in interfaces),
        ssh_username=(
            default_username if re.fullmatch(SSH_USER_RE, default_username) else None
        ),
        tags=_tags(instance.get("labels"), project),
    )


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _last_part(url: Any) -> str:
    return _text(url).rsplit("/", 1)[-1]


def _first(values: Any) -> Optional[str]:
    return next((value for value in values if value), None)


def _entries(value: Any) -> List[Mapping[str, Any]]:
    if not isinstance(value, list):
        return []
    return [entry for entry in value if isinstance(entry, Mapping)]


def _interfaces(instance: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    """The network interfaces, the primary one first."""
    return sorted(
        _entries(instance.get("networkInterfaces")),
        key=lambda entry: entry.get("name") != _PRIMARY_INTERFACE,
    )


def _public_ip(interfaces: Sequence[Mapping[str, Any]]) -> Optional[str]:
    """An external IPv4 address, else an external IPv6 one."""
    for list_name, field_name in (("accessConfigs", "natIP"), ("ipv6AccessConfigs", "externalIpv6")):
        address = _first(
            _text(access.get(field_name))
            for entry in interfaces
            for access in _entries(entry.get(list_name))
        )
        if address:
            return address
    return None


def _tags(labels: Any, project: str) -> Dict[str, str]:
    tags: Dict[str, str] = {}
    if isinstance(labels, Mapping):
        tags = {
            key: value for key, value in labels.items()
            if isinstance(key, str) and isinstance(value, str)
        }
    # Written last: a label of the same name must not pass for the project.
    tags[PROJECT_TAG] = project
    return tags
