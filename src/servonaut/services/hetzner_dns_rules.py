"""Validate DNS inputs and preserve the exact contents of reviewed record sets."""
from __future__ import annotations

import re
from collections import Counter
from ipaddress import ip_address
from typing import Any

from servonaut.services.hetzner_dns_api import canonical_dns_json, dns_id

DNS_RECORD_TYPES = frozenset("A AAAA CAA CNAME DS HINFO HTTPS MX NS PTR RP SOA SRV SVCB TLSA TXT".split())
DNS_OPERATIONS = (
    "create_zone", "set_zone_ttl", "protect_zone", "delete_zone", "create_rrset", "set_records",
    "add_record", "edit_record", "remove_record", "set_rrset_ttl", "protect_rrset", "delete_rrset",
)
_ZONE_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_RELATIVE_LABEL = re.compile(r"[a-z0-9_-]{1,63}")
_RRSET = {"zone", "name", "record_type"}
_REQUIRED = {
    "create_zone": {"name"},
    "set_zone_ttl": {"zone", "ttl"},
    "protect_zone": {"zone", "delete"},
    "delete_zone": {"zone"},
    "create_rrset": _RRSET | {"records"},
    "set_records": _RRSET | {"records"},
    "add_record": _RRSET | {"record"},
    "edit_record": _RRSET | {"old_value", "record"},
    "remove_record": _RRSET | {"value"},
    "set_rrset_ttl": _RRSET | {"ttl"},
    "protect_rrset": _RRSET | {"change"},
    "delete_rrset": _RRSET,
}


def dns_zone_name(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("Use an exact DNS zone name.")
    try:
        name = value.strip().removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("Use a valid DNS zone name.") from None
    labels = name.split(".")
    if len(labels) < 2 or len(name) > 253 or not all(_ZONE_LABEL.fullmatch(label) for label in labels):
        raise ValueError("Use a valid DNS zone name, such as example.net.")
    return name


def zone_selector(value: Any) -> int | str:
    if dns_id(value):
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal() and int(value) > 0:
        return int(value)
    return dns_zone_name(value)


def rrset_identity(name: Any, record_type: Any) -> tuple[str, str]:
    if not isinstance(name, str) or not name.isascii() or len(name) > 253:
        raise ValueError("Use a relative DNS name or @ for the zone apex.")
    name = name.lower()
    if name != "@":
        labels = name.split(".")
        if labels[0] == "*":
            labels = labels[1:]
        if not all(_RELATIVE_LABEL.fullmatch(label) for label in labels):
            raise ValueError("Use a relative DNS name or @ for the zone apex.")
    if not isinstance(record_type, str) or record_type.upper() not in DNS_RECORD_TYPES:
        raise ValueError("Select a supported DNS record type.")
    return name, record_type.upper()


def _ttl(value: Any, *, inherit: bool) -> int | None:
    if value is None and inherit:
        return None
    if type(value) is not int or not 60 <= value <= (2**31 - 1):
        raise ValueError("DNS TTL must be between 60 and 2147483647 seconds.")
    return value


def _record_value(value: Any, record_type: str) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable() or len(value) > 4096:
        raise ValueError("Enter a nonempty DNS record value of at most 4096 characters.")
    if record_type in {"A", "AAAA"}:
        try:
            address = ip_address(value)
        except ValueError:
            raise ValueError("Enter an address matching the DNS record type.") from None
        if address.version != (4 if record_type == "A" else 6) or "%" in value:
            raise ValueError("Enter an address matching the DNS record type.")
        return str(address)
    return value


def _record(record: Any, record_type: str, *, patch: bool = False) -> dict:
    if not isinstance(record, dict) or not record or set(record) - {"value", "comment"}:
        raise ValueError("Each DNS record must specify a value and may include a comment.")
    if not patch and "value" not in record:
        raise ValueError("Each DNS record must specify a value.")
    result = {}
    if "value" in record:
        result["value"] = _record_value(record["value"], record_type)
    if "comment" in record or not patch:
        comment = record.get("comment")
        if comment is not None and (
            not isinstance(comment, str) or (comment and not comment.isprintable()) or len(comment) > 512
        ):
            raise ValueError("DNS record comments must be text of at most 512 characters.")
        result["comment"] = comment or None
    return result


def sorted_records(records: list[dict]) -> list[dict]:
    if len({record["value"] for record in records}) != len(records):
        raise ValueError("A DNS record set cannot contain duplicate values.")
    return sorted(records, key=canonical_dns_json)


def dns_arguments(operation: str, raw: dict) -> dict:
    if not isinstance(operation, str) or operation not in _REQUIRED:
        raise ValueError("Select a supported DNS operation.")
    required = _REQUIRED[operation]
    optional = {"ttl"} if operation in {"create_zone", "create_rrset"} else set()
    if not required <= raw.keys() or raw.keys() - required - optional:
        raise ValueError("Supply the arguments for the selected DNS operation.")
    args = dict(raw)
    if operation == "create_zone":
        args["name"] = dns_zone_name(args["name"])
    if "zone" in args:
        args["zone"] = zone_selector(args["zone"])
    if "record_type" in args:
        args["name"], args["record_type"] = rrset_identity(args["name"], args["record_type"])
    if "ttl" in args or optional:
        args["ttl"] = _ttl(args.get("ttl"), inherit=operation != "set_zone_ttl")
    for key in ("delete", "change"):
        if key in args and type(args[key]) is not bool:
            raise ValueError("Specify whether DNS protection should be enabled.")
    if "records" in args:
        if not isinstance(args["records"], list) or not args["records"]:
            raise ValueError("Supply one or more DNS records. Confirm record-set deletion separately.")
        args["records"] = sorted_records([_record(row, args["record_type"]) for row in args["records"]])
    if "record" in args:
        args["record"] = _record(args["record"], args["record_type"], patch=operation == "edit_record")
    for key in ("old_value", "value"):
        if key in args:
            args[key] = _record_value(args[key], args["record_type"])
    return args


def changed_records(before: list[dict], after: list[dict]) -> dict:
    from json import loads

    old, new = Counter(map(canonical_dns_json, before)), Counter(map(canonical_dns_json, after))
    return {
        "added": [loads(item) for item in sorted((new - old).elements())],
        "removed": [loads(item) for item in sorted((old - new).elements())],
    }
