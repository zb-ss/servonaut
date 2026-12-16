"""Project-scoped Console DNS wire transport and public data projection."""
from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages

_PAGINATION_MESSAGES = PaginationMessages(
    invalid="Hetzner Cloud DNS returned an invalid inventory page.",
    changed="The DNS inventory changed during pagination. Refresh and try again.",
    incomplete="Hetzner Cloud DNS returned an incomplete inventory.",
)


class DNSRequestError(RuntimeError):
    def __init__(self, status: int | None, *, code: str | None = None, request_not_sent: bool = False) -> None:
        super().__init__(
            f"Hetzner Cloud DNS returned HTTP {status}." if status is not None
            else "No complete reply was received from Hetzner Cloud DNS."
        )
        self.status = status
        self.code = code
        self.request_not_sent = request_not_sent

    @property
    def resource_missing(self) -> bool:
        return self.status == 404 and self.code == "not_found"


def canonical_dns_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def dns_id(value: Any) -> bool:
    return type(value) is int and 1 <= value <= (2**53 - 1)


@dataclass(frozen=True)
class DNSConnection:
    endpoint: str
    token: str = field(repr=False)
    timeout: float

    def _endpoint_address(self) -> tuple[str, str | None, int, str]:
        parts = urlsplit(self.endpoint)
        port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
        return parts.scheme, parts.hostname, port, parts.path

    def endpoint_id(self) -> str:
        """Identify the provider address independently of the selected credential."""
        return hashlib.sha256(canonical_dns_json(self._endpoint_address()).encode()).hexdigest()

    def fingerprint(self, purpose: str, value: Any) -> str:
        payload = canonical_dns_json([purpose, self._endpoint_address(), value])
        return hmac.digest(self.token.encode(), payload.encode(), hashlib.sha256).hex()

    def request(self, method: str, path: str, **options: Any) -> dict:
        from requests import Session
        from requests.exceptions import RequestException

        with Session() as session:
            try:
                reply = session.request(
                    method, self.endpoint + path, auth=self._authorize, allow_redirects=False,
                    timeout=self.timeout, headers={"Accept": "application/json"}, **options,
                )
            except RequestException as exc:
                from servonaut.services.hetzner_service import _connection_failed_before_send

                raise DNSRequestError(None, request_not_sent=_connection_failed_before_send(exc)) from None
            if not 200 <= reply.status_code < 300:
                code = _provider_error_code(reply)
                raise DNSRequestError(reply.status_code, code=code)
            try:
                payload = reply.json() if reply.content else {}
            except ValueError:
                raise DNSRequestError(reply.status_code) from None
            if not isinstance(payload, dict):
                raise DNSRequestError(reply.status_code)
            return payload

    def _authorize(self, prepared: Any) -> Any:
        # Explicit auth avoids taking netrc credentials from the environment.
        prepared.headers["Authorization"] = f"Bearer {self.token}"
        return prepared


def _provider_error_code(reply: Any) -> str | None:
    try:
        error = reply.json()["error"]
        code, message = error["code"], error["message"]
    except (ValueError, KeyError, TypeError):
        return None
    return code if isinstance(code, str) and isinstance(message, str) and message else None


def dns_pages(api: DNSConnection, path: str, key: str, **filters: Any) -> Iterator[dict]:
    def identify(row: dict) -> int | str:
        identity = row.get("id")
        if key == "zones" and dns_id(identity):
            return identity
        if key == "rrsets" and isinstance(identity, str) and identity == f"{row.get('name')}/{row.get('type')}":
            return identity
        raise ValueError("Hetzner Cloud DNS returned an invalid resource identity.")

    return iter(read_cloud_pages(
        lambda page: api.request("GET", path, params={**filters, "page": page}), key, identify, _PAGINATION_MESSAGES,
    ))


def dns_zone_view(row: dict) -> dict:
    if not dns_id(row.get("id")) or not isinstance(row.get("name"), str):
        raise ValueError("Hetzner Cloud DNS returned an invalid zone.")
    primary = [
        {key: nameserver[key] for key in ("address", "port") if key in nameserver}
        for nameserver in row.get("primary_nameservers") or []
    ]
    nameservers = row.get("authoritative_nameservers") or {}
    return {
        "id": row["id"], "name": row["name"], "mode": row.get("mode"), "ttl": row.get("ttl"),
        "delete_protected": (row.get("protection") or {}).get("delete"),
        "status": row.get("status"), "record_count": row.get("record_count"), "transfer_status": None,
        "primary_nameservers": primary,
        "authoritative_nameservers": nameservers.get("assigned") or [],
        "delegation_status": nameservers.get("delegation_status"),
    }


def dns_rrset_view(row: dict, zone: dict) -> dict:
    if not dns_id(row.get("zone")) or row["zone"] != zone["id"]:
        raise ValueError("Hetzner returned a record set for a different DNS zone.")
    if "ttl" not in row:
        raise ValueError("Hetzner did not report the record-set TTL.")
    if row.get("id") != f"{row['name']}/{row['type']}":
        raise ValueError("Hetzner returned an invalid DNS record-set identity.")
    ttl = row["ttl"]
    records = [{"value": record["value"], "comment": record.get("comment")} for record in row["records"]]
    return {
        "zone_id": zone["id"], "name": row["name"], "record_type": row["type"],
        "ttl": ttl, "effective_ttl": zone["ttl"] if ttl is None else ttl,
        "change_protected": (row.get("protection") or {}).get("change"),
        "records": sorted(records, key=canonical_dns_json),
    }


def rrset_path(zone_id: int, name: str, record_type: str) -> str:
    return f"/zones/{zone_id}/rrsets/{quote(name, safe='')}/{quote(record_type, safe='')}"


def read_zone(api: DNSConnection, zone: int | str) -> dict:
    view = dns_zone_view(api.request("GET", f"/zones/{quote(str(zone), safe='')}")["zone"])
    if (isinstance(zone, int) and view["id"] != zone) or (isinstance(zone, str) and view["name"].lower() != zone):
        raise ValueError("Hetzner returned a different DNS zone.")
    return view


def read_rrset(api: DNSConnection, zone: dict, name: str, record_type: str) -> dict | None:
    try:
        view = dns_rrset_view(api.request("GET", rrset_path(zone["id"], name, record_type))["rrset"], zone)
    except DNSRequestError as exc:
        if exc.resource_missing:
            return None
        raise
    if view["name"].lower() != name or view["record_type"] != record_type:
        raise ValueError("Hetzner returned a different record set.")
    return view
