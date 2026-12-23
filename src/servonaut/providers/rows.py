"""Server rows of contract providers, the dicts every surface works with."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

from servonaut.providers.contract import ServerRecord, server_id
from servonaut.providers.descriptors import descriptor_for


@dataclass(frozen=True)
class SshHints:
    """What a provider suggests for reaching a server over SSH.

    The user's own connection rules win over every hint.
    """

    username: Optional[str] = None
    port: Optional[int] = None
    # Used when the server has no IP address.
    hostname: Optional[str] = None


def record_to_row(family: str, record: ServerRecord) -> Dict[str, Any]:
    """The row of a validated *record*.

    Only these keys are written, so a record can never set a key path, a
    bastion, an SSH option or a command. ``provider`` is what recognises the
    row; account keys are added by the account fleet.
    """
    return {
        "id": server_id(family, record.id),
        "native_id": record.id,
        "name": record.name,
        "type": record.type,
        "state": record.state,
        "public_ip": record.public_ip,
        "private_ip": record.private_ip,
        "region": record.region,
        "key_name": "",
        "provider": family,
        "hostname": record.hostname,
        "username": record.ssh_username,
        "port": record.ssh_port,
        "tags": dict(record.tags),
    }


def native_id(row: Mapping[str, Any]) -> str:
    """The provider's own id of a contract row, for its API calls.

    Never taken out of ``id``, which may hold a hash of it.

    Raises:
        ValueError: The row carries none.
    """
    value = row.get("native_id")
    if not isinstance(value, str) or not value:
        raise ValueError("This server has no provider id.")
    return value


def ssh_hints(row: Mapping[str, Any]) -> SshHints:
    """The hints of a registered contract provider's row; empty for others."""
    descriptor = descriptor_for(row)
    if descriptor is None or descriptor.legacy:
        return SshHints()
    username, port, hostname = row.get("username"), row.get("port"), row.get("hostname")
    return SshHints(
        username=username if isinstance(username, str) and username else None,
        port=port if type(port) is int else None,
        hostname=hostname if isinstance(hostname, str) and hostname else None,
    )
