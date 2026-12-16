"""Validate the exact network request and its live topology."""
from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network
from typing import Any

_PRIVATE_RANGES = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_PUBLIC_INTERFACE_GATEWAY = IPv4Address("172.31.1.1")  # Reserved by the Hetzner API.
# Minimum sizes defined by the Network create and add subnet API contracts.
_NETWORK_MAX_PREFIX = 24
_SUBNET_MAX_PREFIX = 30
_SERVER_SUBNET_TYPES = {"cloud", "server"}
_FIELDS = {
    "create": {"name", "ip_range"},
    "add_subnet": {"network_id", "ip_range", "network_zone"},
    "delete_subnet": {"network_id", "ip_range"},
    "add_route": {"network_id", "destination", "gateway"},
    "delete_route": {"network_id", "destination", "gateway"},
    "attach": {"network_id", "server_id", "ip", "ip_range"},
    "detach": {"network_id", "server_id"},
    "delete": {"network_id"},
}


def positive_id(value: Any, label: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{label} must be a positive integer.")
    return value


def networks_argument_map(operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return an exact, normalized argument map for a supported operation."""
    from servonaut.services.hetzner_service import _validate_resource_name

    if not isinstance(operation, str) or operation not in _FIELDS:
        raise ValueError("Unsupported network operation.")
    args = dict(arguments)
    if operation == "attach":
        args.setdefault("ip", None)
        args.setdefault("ip_range", None)
        if args["ip"] is not None and args["ip_range"] is not None:
            raise ValueError("Choose automatic allocation in a subnet or enter a private IP.")
    if args.keys() != _FIELDS[operation]:
        raise ValueError("Supply the arguments for the selected network operation.")
    for key in ("network_id", "server_id"):
        if key in args:
            positive_id(args[key], key.replace("_", " ").title())
    if "ip_range" in args and (operation != "attach" or args["ip_range"] is not None):
        ip_range = cidr(args["ip_range"])
        if not any(ip_range.subnet_of(private_range) for private_range in _PRIVATE_RANGES):
            raise ValueError("Use a private RFC 1918 IPv4 range.")
        if operation == "create" and ip_range.prefixlen > _NETWORK_MAX_PREFIX:
            raise ValueError(f"A Hetzner network must be /{_NETWORK_MAX_PREFIX} or larger.")
        if operation == "add_subnet" and ip_range.prefixlen > _SUBNET_MAX_PREFIX:
            raise ValueError(f"A Hetzner subnet must be /{_SUBNET_MAX_PREFIX} or larger.")
        args["ip_range"] = str(ip_range)
    if "destination" in args:
        args["destination"] = str(cidr(args["destination"]))
        args["gateway"] = str(ip(args["gateway"]))
    if args.get("ip") is not None:
        args["ip"] = str(ip(args["ip"]))
    for key, kind in (("name", "network name"), ("network_zone", "network zone")):
        if key in args:
            if isinstance(args[key], str) and not args[key].isprintable():
                raise ValueError(f"Enter a {kind} without control characters.")
            _validate_resource_name(args[key], kind)
    return args


def cidr(value: Any) -> IPv4Network:
    if isinstance(value, str) and "/" in value:
        try:
            return IPv4Network(value)
        except ValueError:
            pass
    raise ValueError("Enter a canonical IPv4 CIDR with no host bits.")


def ip(value: Any) -> IPv4Address:
    if isinstance(value, str):
        try:
            return IPv4Address(value)
        except ValueError:
            pass
    raise ValueError("Enter an IPv4 address.")


def server_member(network: dict, server_id: int) -> dict | None:
    return next(
        (member for member in network["members"]
         if member["type"] == "server" and member["id"] == server_id),
        None,
    )


def addresses(member: dict) -> list[str]:
    return [address for address in (member["ip"], *member["alias_ips"]) if address]


def validate_subnet(operation: str, args: dict, network: dict) -> None:
    ip_range = cidr(args["ip_range"])
    if operation == "add_subnet":
        if not ip_range.subnet_of(cidr(network["ip_range"])):
            raise ValueError("The subnet must be inside the network range.")
        if any(ip_range.overlaps(cidr(subnet["ip_range"])) for subnet in network["subnets"]):
            raise ValueError("The subnet overlaps an existing subnet.")
        return
    if not any(subnet["ip_range"] == args["ip_range"] for subnet in network["subnets"]):
        raise ValueError("This subnet does not exist in the network.")
    for member in network["members"]:
        member_ips = addresses(member)
        if (
            member["subnet"] == args["ip_range"]
            or any(ip(address) in ip_range for address in member_ips)
            or (not member_ips and member["subnet"] is None)
        ):
            raise ValueError("A network member occupies or may still be joining this subnet.")


def validate_route(operation: str, args: dict, network: dict) -> None:
    route = {"destination": args["destination"], "gateway": args["gateway"]}
    if operation == "delete_route":
        if route not in network["routes"]:
            raise ValueError("This route does not exist in the network.")
        return
    if any(current["destination"] == route["destination"] for current in network["routes"]):
        raise ValueError("This network already has a route for that destination.")
    if not any(
        member["type"] == "server" and member["status"] == "ok"
        and route["gateway"] in addresses(member) for member in network["members"]
    ):
        raise ValueError("Use the private IP of a ready server in this network as the gateway.")


def validate_attachment(args: dict, network: dict, server: dict, existing: list[str]) -> None:
    network_range = cidr(network["ip_range"])
    if server_member(network, server["id"]) or network["id"] in server["networks"]:
        raise ValueError("The server already has a membership in this network.")
    if any(network_range.overlaps(cidr(other)) for other in existing):
        raise ValueError("The network range overlaps a network already attached to the server.")
    subnets = [
        subnet for subnet in network["subnets"]
        if subnet["type"] in _SERVER_SUBNET_TYPES
        and subnet["network_zone"] == server["network_zone"]
    ]
    if not server["network_zone"] or not subnets:
        raise ValueError("No cloud subnet is available in the server's network zone.")
    if args["ip_range"] is not None and not any(
        subnet["ip_range"] == args["ip_range"] for subnet in subnets
    ):
        raise ValueError("Choose a cloud subnet in the server's network zone.")
    if args["ip"] is not None:
        _validate_attachment_ip(ip(args["ip"]), network_range, subnets, network["members"])


def _validate_attachment_ip(
    address: IPv4Address, network_range: IPv4Network, subnets: list[dict], members: list[dict],
) -> None:
    subnet = next(
        (cidr(subnet["ip_range"]) for subnet in subnets if address in cidr(subnet["ip_range"])),
        None,
    )
    if subnet is None:
        raise ValueError("The private IP must be in a cloud subnet in the server's network zone.")
    if address in {
        subnet.network_address, subnet.broadcast_address,
        network_range.network_address + 1, _PUBLIC_INTERFACE_GATEWAY,
    }:
        raise ValueError("That private IP is reserved by Hetzner.")
    if any(str(address) in addresses(member) for member in members):
        raise ValueError("That private IP is already assigned to a network member.")
