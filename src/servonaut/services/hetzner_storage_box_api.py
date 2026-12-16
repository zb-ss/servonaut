"""Project-bound wire adapter for the Hetzner Storage Box management API."""

from __future__ import annotations

import inspect
import sys
from collections.abc import Callable
from decimal import Decimal, InvalidOperation
from functools import partial
from typing import Any

from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages

STORAGE_BOX_ENDPOINT = "https://api.hetzner.com/v1"
STORAGE_BOX_ENDPOINT_ENV = "SERVONAUT_HETZNER_STORAGE_BOX_API_URL"
REQUEST_LABEL = "servonaut-storage-box-request"
BOX_ACCESS_FIELDS = frozenset({
    "reachable_externally", "samba_enabled", "ssh_enabled", "webdav_enabled", "zfs_enabled",
})
SUBACCOUNT_ACCESS_FIELDS = (BOX_ACCESS_FIELDS - {"zfs_enabled"}) | {"readonly"}
PLAN_FIELDS = ("max_snapshots", "minute", "hour", "day_of_week", "day_of_month")
MAX_PROVIDER_ID = 2**53 - 1
_PAGINATION_MESSAGES = PaginationMessages(
    invalid="Hetzner returned invalid Storage Box pagination.",
    changed="Storage Box inventory changed during pagination. Refresh and retry.",
    incomplete="Hetzner returned an incomplete Storage Box listing.",
)
_DEFINITE_REFUSALS = {
    400: {"json_error"},
    401: {"unauthorized"},
    403: {"forbidden", "maintenance", "resource_limit_exceeded", "token_readonly"},
    404: {"not_found"},
    405: {"method_not_allowed"},
    409: {"conflict", "uniqueness_error"},
    410: {"deprecated_api_endpoint"},
    412: {"resource_unavailable"},
    422: {"invalid_input", "unsupported_error"},
    423: {"locked", "protected"},
    429: {"rate_limit_exceeded"},
}


def provider_id(value: Any) -> int:
    if type(value) is not int or not 1 <= value <= MAX_PROVIDER_ID:
        raise ValueError("A positive Hetzner resource ID is required.")
    return value


class StorageBoxAPIError(Exception):
    """A sanitized failure on the Storage Box endpoint."""

    def __init__(self, status: int | None, *, refused: bool = False) -> None:
        self.status, self.refused = status, refused
        if not refused:
            message = "Could not verify the Storage Box API response."
        elif status == 401:
            message = "Hetzner did not authenticate the selected Storage Box project."
        elif status == 403:
            message = "Hetzner denied this operation in the selected Storage Box project."
        elif status == 404:
            message = "The resource was not found in the selected Storage Box project."
        else:
            message = f"Hetzner rejected the Storage Box request (HTTP {status})."
        super().__init__(message)


def _provider_refused(response: Any) -> bool:
    codes = _DEFINITE_REFUSALS.get(response.status_code)
    if not codes:
        return False
    try:
        payload = response.json()
    except (ValueError, TypeError):
        return False
    error = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(error, dict) or not isinstance(error.get("message"), str):
        return False
    code = error.get("code")
    return isinstance(code, str) and code in codes


class StorageBoxAPI:
    """Use a dedicated SDK client and never reconcile via the Cloud API."""

    def __init__(self, token: str, endpoint: str, timeout: float) -> None:
        from hcloud import Client

        options = {"token": token, "timeout": timeout, "application_name": "servonaut"}
        if "api_endpoint_hetzner" in inspect.signature(Client).parameters:
            client = Client(api_endpoint_hetzner=endpoint, **options)
            transport = getattr(client, "_client_hetzner", None)
            if not hasattr(transport, "_retry_max_retries"):
                raise ValueError("This hcloud version cannot guarantee one Storage Box submission.")
            transport._retry_max_retries = 0
            self._request = transport.request
        else:
            # hcloud 2.0 has only one endpoint per client. This client is
            # still dedicated to the documented Storage Box routes.
            client = Client(api_endpoint=endpoint, **options)
            if "_tries" not in inspect.signature(client.request).parameters:
                raise ValueError("This hcloud version cannot guarantee one Storage Box submission.")
            self._request = partial(client.request, _tries=sys.maxsize)

    def request(
        self, method: str, path: str, *, body: dict | None = None,
        accepted: Callable[[], None] | None = None, not_sent: Callable[[], None] | None = None, **params: Any,
    ) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        status, refused = None, False

        def observe(response: Any, **kwargs: Any) -> None:
            nonlocal status, refused
            status = response.status_code
            refused = _provider_refused(response)
            if accepted is not None and 200 <= status < 300:
                accepted()

        try:
            payload = self._request(
                method=method, url=path, params=params or None, json=body,
                hooks={"response": observe}, allow_redirects=False,
            )
        except (APIException, RequestException, KeyError, TypeError, ValueError) as exc:
            if not_sent is not None and status is None:
                from servonaut.services.hetzner_service import _connection_failed_before_send

                if _connection_failed_before_send(exc):
                    not_sent()
            # The body and SDK exception can contain the submitted password.
            raise StorageBoxAPIError(status, refused=refused) from None
        if status is None or not 200 <= status < 300 or not isinstance(payload, dict):
            raise StorageBoxAPIError(status, refused=refused)
        return payload

    def list(self, path: str, key: str, **params: Any) -> list[dict]:
        def fetch(page: int) -> dict:
            reply = self.request("GET", path, page=page, **params)
            if page == 1 and key in {"snapshots", "subaccounts"} and "meta" not in reply:
                # These two child collections can return a complete unpaginated list.
                return {**reply, "meta": {"pagination": {"page": 1, "next_page": None}}}
            return reply

        return read_cloud_pages(fetch, key, lambda row: provider_id(row.get("id")), _PAGINATION_MESSAGES)

    def resource(self, path: str, key: str, identity: int, *, box_id: int | None = None) -> dict:
        payload = self.request("GET", f"{path}/{provider_id(identity)}")
        resource = payload.get(key)
        if not isinstance(resource, dict) or provider_id(resource.get("id")) != identity:
            raise ValueError("Hetzner returned a different resource than requested.")
        if box_id is not None and provider_id(resource.get("storage_box")) != box_id:
            raise ValueError("Hetzner returned a resource from another Storage Box.")
        return resource


def _mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _bool(value: Any) -> bool | None:
    return value if type(value) is bool else None


def _amount(value: Any) -> str | None:
    if type(value) not in (str, int, float):
        return None
    text = str(value)
    if any(character not in "0123456789+-.eE" for character in text):
        return None
    try:
        number = Decimal(text)
    except InvalidOperation:
        return None
    return text if number.is_finite() and number >= 0 else None


def type_view(raw: dict) -> dict:
    prices = []
    raw_prices = raw.get("prices")
    for row in raw_prices if isinstance(raw_prices, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get("location"), str):
            continue
        quote = {"location": row["location"]}
        for term in ("price_hourly", "price_monthly", "setup_fee"):
            quote[term] = {tax: _amount(_mapping(row.get(term)).get(tax)) for tax in ("net", "gross")}
        prices.append(quote)
    return {
        "id": provider_id(raw.get("id")), "name": _text(raw.get("name")),
        "capacity_bytes": _count(raw.get("size")), "prices": prices,
        **{key: _count(raw.get(key)) for key in ("snapshot_limit", "automatic_snapshot_limit", "subaccounts_limit")},
    }


def box_view(raw: dict) -> dict:
    plan = _mapping(raw.get("snapshot_plan"))
    stats = _mapping(raw.get("stats"))
    model = type_view(_mapping(raw.get("storage_box_type")))
    return {
        "id": provider_id(raw.get("id")), "name": _text(raw.get("name")),
        "location": _text(_mapping(raw.get("location")).get("name")),
        "type_id": model["id"], "type": model["name"], "capacity_bytes": model["capacity_bytes"],
        "used_bytes": _count(stats.get("size")), "data_bytes": _count(stats.get("size_data")),
        "snapshot_bytes": _count(stats.get("size_snapshots")),
        "delete_protected": _bool(_mapping(raw.get("protection")).get("delete")),
        "access_settings": access_view(raw.get("access_settings"), BOX_ACCESS_FIELDS),
        "snapshot_plan": {key: _count(plan.get(key)) for key in PLAN_FIELDS} if plan else None,
        **{key: _text(raw.get(key)) for key in ("status", "username", "server", "created")},
        **{key: model[key] for key in ("snapshot_limit", "automatic_snapshot_limit", "subaccounts_limit")},
    }


def access_view(raw: Any, fields: frozenset[str]) -> dict[str, bool | None]:
    return {key: _bool(_mapping(raw).get(key)) for key in sorted(fields)}


def snapshot_view(raw: dict, box_id: int) -> dict:
    _require_parent(raw, box_id)
    return {
        "id": provider_id(raw.get("id")), "box_id": box_id,
        "name": _text(raw.get("name")), "description": _text(raw.get("description")),
        "created": _text(raw.get("created")), "is_automatic": _bool(raw.get("is_automatic")),
        "size_bytes": _count(_mapping(raw.get("stats")).get("size")),
        "filesystem_bytes": _count(_mapping(raw.get("stats")).get("size_filesystem")),
    }


def subaccount_view(raw: dict, box_id: int) -> dict:
    _require_parent(raw, box_id)
    return {
        "id": provider_id(raw.get("id")), "box_id": box_id,
        **{key: _text(raw.get(key)) for key in ("name", "description", "home_directory", "username", "server", "created")},
        "access_settings": access_view(raw.get("access_settings"), SUBACCOUNT_ACCESS_FIELDS),
    }


def _require_parent(raw: dict, box_id: int) -> None:
    if provider_id(raw.get("storage_box")) != box_id:
        raise ValueError("Hetzner returned a resource from another Storage Box.")
