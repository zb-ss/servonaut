"""Typed Cloud volume wire formats missing from hcloud 2.0 through 2.28."""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any

from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages

VOLUME_MARKER_LABEL = "servonaut-volume-request"
_PAGINATION_MESSAGES = PaginationMessages(
    invalid="Hetzner returned invalid volume pagination.",
    changed="Volume inventory changed during pagination. Refresh and retry.",
    incomplete="Hetzner returned an incomplete volume listing.",
)
_NAME = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,62}[a-zA-Z0-9])?")
_OPERATIONS = {
    "create": {"name", "size", "location"}, "attach": {"volume_id", "server_id"},
    "detach": {"volume_id"}, "grow": {"volume_id", "size"}, "rename": {"volume_id", "name"},
    "protect": {"volume_id", "delete"}, "delete": {"volume_id"},
}
# Per-volume Cloud API capacity bounds in GB. Hetzner enforces project quotas separately.
_MIN_SIZE, _MAX_SIZE = 10, 10240


def positive_id(value: object, label: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{label} must be a positive integer.")
    return value


def volume_name(value: object) -> str:
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise ValueError(
            "Use a volume name of up to 64 letters, digits, dots, dashes or underscores, "
            "starting and ending with a letter or digit."
        )
    return value


def volume_arguments(operation: str, supplied: dict) -> dict:
    if not isinstance(operation, str) or operation not in _OPERATIONS or supplied.keys() != _OPERATIONS[operation]:
        raise ValueError("Supply the arguments for the selected volume operation.")
    args = dict(supplied)
    for key in ("volume_id", "server_id"):
        if key in args:
            positive_id(args[key], key.replace("_", " ").capitalize())
    if "name" in args:
        volume_name(args["name"])
    if "size" in args and (type(args["size"]) is not int or not _MIN_SIZE <= args["size"] <= _MAX_SIZE):
        raise ValueError(f"Volume allocation must be an integer from {_MIN_SIZE} to {_MAX_SIZE} GB.")
    if "delete" in args and type(args["delete"]) is not bool:
        raise ValueError("Specify whether deletion protection should be enabled.")
    if "location" in args and (not isinstance(args["location"], str) or not args["location"].strip()):
        raise ValueError("Choose a Hetzner location.")
    return args


def volume_target(operation: str, args: dict) -> str:
    return args["name"] if operation == "create" else str(args["volume_id"])


def _neutral_assignee(raw: dict) -> tuple[dict | None, bool]:
    if "assignee" not in raw:
        legacy = raw.get("server")
        if type(legacy) is int and legacy > 0:
            return {"type": "server", "id": legacy}, True
        return None, "server" in raw and legacy is None
    value = raw["assignee"]
    if value is None:
        return None, raw.get("server") is None
    if not isinstance(value, dict):
        return None, False
    kind, resource_id = value.get("type"), value.get("id")
    if not isinstance(kind, str) or not kind.strip() or type(resource_id) is not int or resource_id < 1:
        return None, False
    assignee = {"id": resource_id, "type": kind}
    if "server" not in raw:
        return assignee, True
    legacy = raw.get("server")
    if kind == "server":
        return assignee, type(legacy) is int and legacy == resource_id
    return assignee, legacy is None


def volume_view(raw: dict) -> dict:
    assignee, attachment_known = _neutral_assignee(raw)
    labels = raw.get("labels") or {}
    protection = raw.get("protection") or {}
    return {
        "id": positive_id(raw["id"], "Volume ID"), "name": raw["name"], "size": raw["size"],
        "location": _location_name(raw.get("location")), "status": raw.get("status"), "assignee": assignee,
        "attachment_known": attachment_known, "delete_protected": protection.get("delete"),
        "linux_device": raw.get("linux_device"), "format": raw.get("format"),
        "labels": {key: value for key, value in labels.items() if key != VOLUME_MARKER_LABEL},
    }


def volume_rows(client: Any, **filters: str) -> list[dict]:
    return read_cloud_pages(
        lambda page: client.request(method="GET", url="/volumes", params={**filters, "page": page}),
        "volumes", lambda row: positive_id(row["id"], "Volume ID"), _PAGINATION_MESSAGES,
    )


def read_volume(client: Any, volume_id: int) -> dict:
    positive_id(volume_id, "Volume ID")
    raw = client.request(method="GET", url=f"/volumes/{volume_id}")["volume"]
    if positive_id(raw["id"], "Volume ID") != volume_id:
        raise ValueError("Hetzner returned a different volume than requested.")
    return raw


def read_volume_server(client: Any, server_id: int) -> dict:
    raw = client.request(method="GET", url=f"/servers/{positive_id(server_id, 'Server ID')}")["server"]
    if positive_id(raw["id"], "Server ID") != server_id:
        raise ValueError("Hetzner returned a different server than requested.")
    location = _location_name(raw.get("location"))
    datacenter = raw.get("datacenter")
    legacy = _location_name(datacenter.get("location")) if isinstance(datacenter, dict) else None
    if location and legacy and location != legacy:
        raise ValueError("Hetzner reported conflicting locations for this server.")
    # Older replies can provide location only in the embedded datacenter.
    return {"id": server_id, "name": raw["name"], "location": location or legacy}


def _location_name(location: object) -> str | None:
    if not isinstance(location, dict):
        return None
    name = location.get("name")
    return name if isinstance(name, str) and name.strip() else None


def volume_pricing(client: Any, location: str, size: int, previous_size: int) -> dict:
    """Show the allocation and the project's reference rate when available."""
    from hcloud import APIException
    from requests.exceptions import RequestException

    delta = size - previous_size
    quote = {
        "location": location, "allocated_gb": size, "additional_gb": delta,
        "currency": None, "monthly_price_per_gb_net": None, "monthly_price_per_gb_gross": None,
        "estimated_monthly_total_gross": None, "estimated_monthly_increase_gross": None,
    }
    try:
        pricing = client.request(method="GET", url="/pricing")["pricing"]
        currency = pricing["currency"]
        rates = pricing["volume"]["price_per_gb_month"]
        if not all(isinstance(rates[key], str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", rates[key])
                   for key in ("net", "gross")):
            return quote
        net, gross = Decimal(rates["net"]), Decimal(rates["gross"])
        if not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
            return quote
        if not all(price.is_finite() and price >= 0 for price in (net, gross)):
            return quote
        total, increase = gross * size, gross * delta
    except (APIException, RequestException, KeyError, TypeError, ValueError, ArithmeticError):
        return quote
    return {
        **quote, "currency": currency, "monthly_price_per_gb_net": str(net),
        "monthly_price_per_gb_gross": str(gross), "estimated_monthly_total_gross": str(total),
        "estimated_monthly_increase_gross": str(increase),
    }


def submit_volume(client: Any, operation: str, args: dict, marker: str) -> dict | None:
    if operation == "create":
        return client.request(method="POST", url="/volumes", json={
            **args, "labels": {VOLUME_MARKER_LABEL: marker},
        })
    path = f"/volumes/{args['volume_id']}"
    if operation == "rename":
        return client.request(method="PUT", url=path, json={"name": args["name"]})
    if operation == "delete":
        return client.request(method="DELETE", url=path)
    if operation == "detach":
        return client.request(method="POST", url=f"{path}/actions/detach")
    if operation == "attach":
        route = "attach"
        body = {"assignee": {"id": args["server_id"], "type": "server"}, "automount": False}
    elif operation == "grow":
        route, body = "resize", {"size": args["size"]}
    else:
        route, body = "change_protection", {"delete": args["delete"]}
    return client.request(method="POST", url=f"{path}/actions/{route}", json=body)
