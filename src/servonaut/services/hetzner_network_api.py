"""Wire compatibility for Hetzner Cloud Networks on older SDK versions."""
from __future__ import annotations

import inspect
from typing import Any
from urllib.parse import urlsplit

from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages

_MEMBER_PAGINATION = PaginationMessages(
    "Hetzner returned invalid network member pagination.",
    "Network membership changed during pagination. Refresh and retry.",
    "Hetzner returned incomplete network member pagination.",
)

def canonical_network_endpoint(endpoint: str | None) -> tuple[str, str, int, str]:
    if endpoint is None:
        from hcloud import Client

        endpoint = inspect.signature(Client).parameters["api_endpoint"].default
    parsed = urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    default_port = 443 if scheme == "https" else 80
    port = parsed.port if parsed.port is not None else default_port
    return scheme, parsed.hostname or "", port, parsed.path


def read_members(client: Any, network_id: int) -> list[dict[str, Any]]:
    """Read every member page, including on hcloud 2.0, which lacks this SDK method."""
    rows = read_cloud_pages(
        lambda page: client.request(
            method="GET", url=f"/networks/{network_id}/members", params={"page": page},
        ),
        "members", _member_identity, _MEMBER_PAGINATION,
    )
    return sorted(map(_member_view, rows), key=_member_identity)


def _member_identity(record: dict[str, Any]) -> tuple[str, int]:
    resource_id, resource_type = record.get("id"), record.get("type")
    if type(resource_id) is not int or resource_id < 1 or not isinstance(resource_type, str):
        raise ValueError("Hetzner returned an invalid network member identity.")
    return resource_type, resource_id


def _member_view(record: dict[str, Any]) -> dict[str, Any]:
    resource_type, resource_id = _member_identity(record)
    if not isinstance(record["alias_ips"], list):
        raise ValueError("Hetzner returned invalid network member addresses.")
    return {
        "id": resource_id,
        "type": resource_type,
        "ip": record["ip"],
        "alias_ips": sorted(record["alias_ips"]),
        "subnet": record["subnet"],
        "status": record["status"],
    }


def read_server(client: Any, server_id: int) -> dict[str, Any]:
    # hcloud 2.0 reads datacenter.location and drops the modern top-level location.
    server = client.request(method="GET", url=f"/servers/{server_id}")["server"]
    if server["id"] != server_id:
        raise ValueError("Hetzner returned a different server than requested.")
    location = server.get("location") or (server.get("datacenter") or {}).get("location")
    return {
        "id": server_id,
        "name": server["name"],
        "network_zone": location.get("network_zone") if location else None,
        "networks": sorted(member["network"] for member in server["private_net"]),
    }


def attach_server(
    client: Any, network: Any, server_id: int, ip: str | None, ip_range: str | None,
) -> Any:
    from hcloud.actions import BoundAction
    from hcloud.servers.domain import Server

    attach = client.servers.attach_to_network
    if ip_range is None:
        return attach(Server(id=server_id), network, ip=ip)
    if "ip_range" in inspect.signature(attach).parameters:
        return attach(Server(id=server_id), network, ip_range=ip_range)
    # The documented API accepts this field, but hcloud 2.0 cannot serialize it.
    response = client.request(
        method="POST", url=f"/servers/{server_id}/actions/attach_to_network",
        json={"network": network.id, "ip_range": ip_range},
    )
    return BoundAction(client.actions, response["action"])
