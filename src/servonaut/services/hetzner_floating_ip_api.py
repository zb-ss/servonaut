"""Project-bound Floating IP wire adapter with no automatic write retries."""
from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from ipaddress import ip_interface
from typing import Any
from urllib.parse import urlsplit

FLOATING_IP_OPERATIONS = ("allocate", "assign", "unassign", "move", "protect", "release")
FLOATING_IP_MARKER = "servonaut-floating-ip-request"
_FIELDS = {
    "allocate": {"name", "family", "home_location"},
    "assign": {"floating_ip_id", "server_id"},
    "unassign": {"floating_ip_id"},
    "move": {"floating_ip_id", "server_id"},
    "protect": {"floating_ip_id", "delete"},
    "release": {"floating_ip_id"},
}
_FAMILY_VERSIONS = {"ipv4": 4, "ipv6": 6}


class FloatingIPRequestError(RuntimeError):
    """A bounded diagnostic that omits response bodies and request headers."""

    def __init__(self, status: int | None, *, code: str | None = None, request_not_sent: bool = False) -> None:
        super().__init__(
            f"Hetzner Floating IP request returned HTTP {status}." if status is not None else
            "No complete reply was received from Hetzner."
        )
        self.status = status
        self.code = code
        self.request_not_sent = request_not_sent


@dataclass(frozen=True)
class FloatingIPConnection:
    endpoint: str
    token: str = field(repr=False)
    timeout: float
    is_ambient: bool = False

    @property
    def origin(self) -> str:
        parts = urlsplit(self.endpoint)
        port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
        return f"{parts.scheme}://{parts.hostname}:{port}{parts.path.rstrip('/')}"

    @property
    def scope(self) -> str:
        return hmac.digest(self.token.encode(), f"floating-ip:{self.origin}".encode(), hashlib.sha256).hex()

    def request(self, method: str, path: str, **arguments: Any) -> dict:
        from requests import Session
        from requests.exceptions import RequestException

        from servonaut.services.hetzner_service import _connection_failed_before_send

        # The SDK can resend a POST after a gateway failure. Capture the
        # original status and body without redirects, retries or netrc auth.
        with Session() as session:
            try:
                response = session.request(
                    method, self.endpoint + path, allow_redirects=False, timeout=self.timeout,
                    auth=self._authorize, headers={"Accept": "application/json"},
                    **arguments,
                )
            except RequestException as exc:
                raise FloatingIPRequestError(None, request_not_sent=_connection_failed_before_send(exc)) from None
            if not 200 <= response.status_code < 300:
                try:
                    code = response.json()["error"]["code"]
                except (ValueError, KeyError, TypeError):
                    code = None
                raise FloatingIPRequestError(response.status_code, code=code if isinstance(code, str) else None)
            try:
                body = response.json() if response.content else {}
            except ValueError:
                raise FloatingIPRequestError(response.status_code) from None
            if not isinstance(body, dict):
                raise FloatingIPRequestError(response.status_code)
            return body

    def _authorize(self, prepared_request: Any) -> Any:
        # Explicit authentication ignores ambient netrc credentials while
        # retaining the normal proxy and TLS certificate environment.
        prepared_request.headers["Authorization"] = f"Bearer {self.token}"
        return prepared_request


def positive_id(value: Any) -> bool:
    return type(value) is int and value > 0


def _name(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or not value.isprintable() or "/" in value:
        raise ValueError(f"Enter a valid {label}.")
    return value.strip()


def floating_ip_arguments(operation: str, values: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(operation, str) or operation not in _FIELDS or values.keys() != _FIELDS[operation]:
        raise ValueError("Supply the arguments for the chosen Floating IP action.")
    arguments = dict(values)
    if operation == "allocate":
        if arguments["family"] not in ("ipv4", "ipv6"):
            raise ValueError("Select IPv4 or IPv6.")
        arguments["name"] = _name(arguments["name"], "Floating IP name")
        arguments["home_location"] = _name(arguments["home_location"], "home location")
        return arguments
    for key in ("floating_ip_id", "server_id"):
        if key in arguments and not positive_id(arguments[key]):
            raise ValueError("Floating IP and server IDs must be positive integers.")
    if operation == "protect" and type(arguments["delete"]) is not bool:
        raise ValueError("Specify whether deletion protection is enabled.")
    return arguments


def action_target(operation: str, arguments: dict) -> str:
    return arguments["name"] if operation == "allocate" else str(arguments["floating_ip_id"])


def floating_ip_rows(api: FloatingIPConnection, resource: str, **filters: Any) -> Iterator[dict]:
    page = 1
    seen = set()
    expected_total = None
    while True:
        reply = api.request("GET", f"/{resource}", params={**filters, "page": page})
        pagination = reply["meta"]["pagination"]
        total, last_page = pagination.get("total_entries"), pagination.get("last_page")
        if (
            type(pagination["page"]) is not int or pagination["page"] != page
            or (total is not None and (type(total) is not int or total < 0))
            or (last_page is not None and not positive_id(last_page))
        ):
            raise ValueError("Hetzner returned invalid pagination metadata.")
        if page == 1:
            expected_total = total
        if total != expected_total:
            raise ValueError("Hetzner inventory changed during pagination. Refresh the list and try again.")
        for row in reply[resource]:
            identity = row.get("id")
            if not positive_id(identity) or identity in seen:
                raise ValueError("Hetzner returned inconsistent inventory. Refresh the list and try again.")
            seen.add(identity)
            yield row
        next_page = pagination["next_page"]
        if next_page is None:
            if (last_page not in (None, page)) or (total is not None and len(seen) != total):
                raise ValueError("Hetzner returned an incomplete inventory.")
            return
        if not positive_id(next_page) or next_page != page + 1 or (last_page is not None and last_page < next_page):
            raise ValueError("Hetzner returned invalid pagination metadata.")
        page = next_page


def floating_ip_view(row: dict) -> dict:
    if not positive_id(row.get("id")):
        raise ValueError("Hetzner returned an invalid Floating IP ID.")
    location = row.get("home_location") or {}
    protection = (row.get("protection") or {}).get("delete")
    server_id = row.get("server")
    return {
        "id": row["id"], "name": row.get("name"), "address": row.get("ip"), "family": row.get("type"),
        "home_location": location.get("name"), "network_zone": location.get("network_zone"),
        "server_id": server_id if positive_id(server_id) else None,
        "assignment_known": "server" in row and (server_id is None or positive_id(server_id)),
        "delete_protected": protection if type(protection) is bool else None,
        "blocked": row.get("blocked"),
    }


def get_floating_ip_view(api: FloatingIPConnection, floating_ip_id: int) -> dict:
    if not positive_id(floating_ip_id):
        raise ValueError("Floating IP ID must be a positive integer.")
    view = floating_ip_view(api.request("GET", f"/floating_ips/{floating_ip_id}")["floating_ip"])
    if view["id"] != floating_ip_id:
        raise ValueError("Hetzner returned a different Floating IP.")
    return view


def _primary_exists(row: Any, version: int) -> bool:
    if not isinstance(row, dict) or not positive_id(row.get("id")):
        return False
    try:
        address = ip_interface(row["ip"])
    except (KeyError, ValueError, TypeError):
        return False
    return address.version == version and not address.ip.is_unspecified


def floating_ip_server_view(row: dict) -> dict:
    location = row.get("location") or (row.get("datacenter") or {}).get("location") or {}
    public_net = row.get("public_net") or {}
    return {
        "id": row["id"], "name": row.get("name"), "location": location.get("name"),
        "network_zone": location.get("network_zone"),
        "has_primary_ipv4": _primary_exists(public_net.get("ipv4"), 4),
        "has_primary_ipv6": _primary_exists(public_net.get("ipv6"), 6),
    }


def get_floating_ip_server(api: FloatingIPConnection, server_id: int) -> dict:
    result = floating_ip_server_view(api.request("GET", f"/servers/{server_id}")["server"])
    if result["id"] != server_id:
        raise ValueError("Hetzner returned a different server.")
    return result


def _price(value: Any) -> str | None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
        return None
    try:
        value = Decimal(value)
        return format(value, "f") if value.is_finite() and value >= 0 else None
    except InvalidOperation:
        return None


def floating_ip_pricing(api: FloatingIPConnection, family: str, home_location: str) -> dict:
    quote = {"currency": None, "monthly_net": None, "monthly_gross": None,
             "home_location": home_location, "family": family}
    try:
        pricing = api.request("GET", "/pricing")["pricing"]
        currency = pricing["currency"]
        if not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency):
            return quote
        families = [row["prices"] for row in pricing["floating_ips"] if row["type"] == family]
        if len(families) != 1:
            return quote
        rates = [row["price_monthly"] for row in families[0] if row["location"] == home_location]
        if len(rates) != 1:
            return quote
        net = _price(rates[0]["net"])
        gross = _price(rates[0]["gross"])
    except (FloatingIPRequestError, KeyError, TypeError):
        return quote
    if net is None or gross is None:
        return quote
    return {**quote, "currency": currency, "monthly_net": net, "monthly_gross": gross}
