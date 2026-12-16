"""Validation and comparison of Hetzner Cloud firewall rules and assignments."""
from __future__ import annotations

import json
import re
from collections import Counter
from ipaddress import ip_network
from typing import Any

_RULE_KEYS = {"direction", "protocol", "port", "source_ips", "destination_ips", "description"}
_PROTOCOLS = {"tcp", "udp", "icmp", "esp", "gre"}
_PORT = re.compile(r"[0-9]{1,5}(?:-[0-9]{1,5})?")
_ARGUMENTS = {
    "create": {"name", "rules"},
    "set_rules": {"firewall_id", "rules"},
    "apply": {"firewall_id", "resource"},
    "remove": {"firewall_id", "resource"},
    "delete": {"firewall_id"},
}


def positive_id(value: object, name: str) -> int:
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} ID must be a positive integer.")
    return value


def _text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError(f"{name} must be nonempty text without control characters.")
    return value.strip()


def firewall_arguments(operation: str, arguments: dict) -> dict:
    if not isinstance(operation, str) or operation not in _ARGUMENTS or arguments.keys() != _ARGUMENTS[operation]:
        raise ValueError("Invalid firewall operation or arguments.")
    result = dict(arguments)
    if operation == "create":
        result["name"] = _text(result["name"], "Firewall name")
    else:
        result["firewall_id"] = positive_id(result["firewall_id"], "Firewall")
    if "rules" in result:
        result["rules"] = firewall_rules(result["rules"])
    if "resource" in result:
        result["resource"] = firewall_resource(result["resource"])
    return result


def firewall_resource(value: object) -> dict:
    if isinstance(value, dict):
        type_name = value.get("type")
        if type_name == "server" and value.keys() == {"type", "server_id"}:
            return {"type": type_name, "server_id": positive_id(value["server_id"], "Server")}
        if type_name == "label_selector" and value.keys() == {"type", "selector"}:
            return {"type": type_name, "selector": _text(value["selector"], "Label selector")}
    raise ValueError("Select one direct server or one label selector.")


def _cidrs(values: object, *, strict: bool) -> list[str]:
    if not isinstance(values, list):
        raise ValueError("Firewall addresses must be a list of IPv4 or IPv6 CIDRs.")
    networks = set()
    for address in values:
        if not isinstance(address, str) or "/" not in address or "%" in address:
            raise ValueError("Enter IPv4 or IPv6 addresses in CIDR notation.")
        try:
            networks.add(str(ip_network(address, strict=strict)))
        except ValueError:
            raise ValueError("Firewall CIDRs must be valid prefixes without host bits.") from None
    return sorted(networks)


def _port(value: Any, protocol: str, *, strict: bool) -> str | None:
    if protocol not in {"tcp", "udp"}:
        if value is not None:
            raise ValueError("Only TCP and UDP firewall rules use ports.")
        return None
    if value == "any" or (not strict and value is None):
        return value
    if isinstance(value, str) and _PORT.fullmatch(value):
        bounds = [int(part) for part in value.split("-")]
        if 1 <= bounds[0] <= bounds[-1] <= 65535:
            if bounds[0] == bounds[-1]:
                return str(bounds[0])
            return "-".join(str(port) for port in bounds)
    raise ValueError("Enter a TCP or UDP port from 1 to 65535, a range, or 'any'.")


def _rule(value: object, *, strict: bool) -> dict:
    if not isinstance(value, dict) or (strict and value.keys() - _RULE_KEYS):
        raise ValueError("Each firewall rule must contain only supported fields.")
    direction = value.get("direction")
    protocol = value.get("protocol")
    if not isinstance(direction, str) or direction not in {"in", "out"}:
        raise ValueError("Firewall rule direction must be 'in' or 'out'.")
    if not isinstance(protocol, str) or protocol not in _PROTOCOLS:
        raise ValueError("Firewall rule protocol must be TCP, UDP, ICMP, ESP or GRE.")
    source = _cidrs(value.get("source_ips", []), strict=strict)
    destination = _cidrs(value.get("destination_ips", []), strict=strict)
    if strict and (
        (direction == "in" and (not source or destination))
        or (direction == "out" and (not destination or source))
    ):
        raise ValueError("Specify source CIDRs for inbound rules and destination CIDRs for outbound rules.")
    description = value.get("description")
    if description is not None and (
        not isinstance(description, str) or (strict and description and not description.isprintable())
    ):
        raise ValueError("A firewall rule description must be text without control characters.")
    return {
        "direction": direction, "protocol": protocol, "port": _port(value.get("port"), protocol, strict=strict),
        "source_ips": source, "destination_ips": destination, "description": description or None,
    }


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def firewall_rules(values: object, *, strict: bool = True) -> list[dict]:
    if not isinstance(values, list):
        raise ValueError("Supply the complete firewall rules as a JSON array.")
    return sorted((_rule(rule, strict=strict) for rule in values), key=canonical)


def rule_changes(before: list[dict], after: list[dict]) -> dict:
    previous = Counter(map(canonical, before))
    proposed = Counter(map(canonical, after))
    return {
        "added": sorted(map(json.loads, (proposed - previous).elements()), key=canonical),
        "removed": sorted(map(json.loads, (previous - proposed).elements()), key=canonical),
    }
