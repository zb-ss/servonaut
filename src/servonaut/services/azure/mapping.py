"""From Resource Graph rows to the provider contract's vocabulary.

Pure functions over decoded API answers. They accept anything: a value of the
wrong type or shape reads as absent. The contract rejects a whole record for
one bad field, so an address or user name that would not pass is dropped here
and the server stays listed.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Mapping, Optional

from servonaut.config.azure_accounts import SSH_USER_RE
from servonaut.providers.contract import ServerRecord
from servonaut.services.azure.locations import VM_ID_RE, Place, checked_place

SUBSCRIPTION_TAG = "azure-subscription"
RESOURCE_GROUP_TAG = "azure-resource-group"
_PRIORITY_TAG = "azure-priority"
_SCALE_SET_TAG = "azure-scale-set"
_RESERVED_TAGS = frozenset(
    (SUBSCRIPTION_TAG, RESOURCE_GROUP_TAG, _PRIORITY_TAG, _SCALE_SET_TAG)
)

_HOSTNAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_RE = re.compile(rf"{_HOSTNAME_LABEL}(?:\.{_HOSTNAME_LABEL})*\.?")
_HOSTNAME_MAX_LENGTH = 253

_STATES = {
    "powerstate/running": "running",
    "powerstate/starting": "pending",
    "powerstate/stopping": "shutting-down",
    "powerstate/deallocating": "shutting-down",
    "powerstate/stopped": "stopped",
    "powerstate/deallocated": "stopped",
}


def state_from_code(code: str) -> str:
    """The contract state of a power state code such as ``PowerState/running``."""
    return _STATES.get(_text(code).lower(), "unknown")


def state_from_statuses(statuses: Any) -> str:
    """The contract state from an instance view's ``statuses``."""
    for status in statuses if isinstance(statuses, list) else []:
        code = _text(status.get("code")) if isinstance(status, Mapping) else ""
        if code.lower().startswith("powerstate/"):
            return state_from_code(code)
    return "unknown"


def to_record(row: Mapping[str, Any], *, default_username: str) -> Optional[ServerRecord]:
    """The server record of *row*, or None when it has no usable ``vmId``."""
    vm_id = _vm_id(row)
    if vm_id is None:
        return None
    return ServerRecord(
        id=vm_id,
        name=_text(row.get("name")),
        state=state_from_code(row.get("power")),
        type=_text(row.get("size")),
        region=_text(row.get("location")),
        public_ip=_address(row.get("publicIp")),
        private_ip=_address(row.get("privateIp")),
        hostname=_hostname(row.get("fqdn")),
        ssh_username=_username(row.get("adminUsername"), default_username),
        tags=_tags(row),
    )


def place_of(row: Mapping[str, Any]) -> Optional[Place]:
    """Where the server of *row* is, or None when the row does not say."""
    if not isinstance(row, Mapping):
        return None
    return checked_place(row.get("subscriptionId"), row.get("resourceGroup"), row.get("name"))


def _vm_id(row: Any) -> Optional[str]:
    value = _text(row.get("vmId")) if isinstance(row, Mapping) else ""
    return value.lower() if VM_ID_RE.fullmatch(value) else None


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _address(value: Any) -> Optional[str]:
    text = _text(value)
    # A zone id may hold any text and means nothing outside one machine.
    if "%" in text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _hostname(value: Any) -> Optional[str]:
    text = _text(value)
    if len(text) > _HOSTNAME_MAX_LENGTH or not _HOSTNAME_RE.fullmatch(text):
        return None
    return text


def _username(admin: Any, default: str) -> Optional[str]:
    """The machine's own admin, else the account's default, else none."""
    for name in (_text(admin), default):
        if SSH_USER_RE.fullmatch(name):
            return name
    return None


def _tags(row: Mapping[str, Any]) -> Dict[str, str]:
    """The app's own tags, then the user's; a user tag never takes their names."""
    scale_set = _text(row.get("scaleSet")).rsplit("/", 1)[-1]
    spot = _text(row.get("priority")).lower() == "spot"
    own = {
        SUBSCRIPTION_TAG: _text(row.get("subscriptionId")).lower(),
        RESOURCE_GROUP_TAG: _text(row.get("resourceGroup")),
        _PRIORITY_TAG: "spot" if spot else "",
        _SCALE_SET_TAG: scale_set,
    }
    tags = {key: value for key, value in own.items() if value}
    labels = row.get("tags")
    for key, value in (labels.items() if isinstance(labels, Mapping) else ()):
        # Azure ignores the case of a tag's name.
        if isinstance(key, str) and isinstance(value, str) and key.lower() not in _RESERVED_TAGS:
            tags[key] = value
    return tags
