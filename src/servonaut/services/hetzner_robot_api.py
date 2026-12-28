"""The independent Basic-auth client and response views for Robot Webservice."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from ipaddress import ip_address, ip_network
from typing import Any
from urllib.parse import urlsplit

import httpx

from servonaut.config.secrets import is_secret_ref, reference_problem, resolve_secret
from servonaut.utils.endpoints import EndpointOverrideError, endpoint_or_default


ROBOT_API_URL_ENV = "SERVONAUT_HETZNER_ROBOT_API_URL"
ROBOT_API_URL = "https://robot-ws.your-server.de"
RESET_METHODS = {"software": "sw", "hardware": "hw"}
_ERROR_CODES = {
    "INVALID_INPUT", "RATE_LIMIT_EXCEEDED", "RESET_FAILED", "RESET_MANUAL_ACTIVE",
    "RESET_NOT_AVAILABLE", "SERVER_NOT_FOUND",
}


class RobotError(ValueError):
    """A safe error for the local Robot surfaces."""


class RobotAuthenticationError(RobotError):
    pass


class RobotUnsupportedReset(RobotError):
    pass


class RobotReviewChanged(RobotError):
    pass


class RobotRequestError(RobotError):
    def __init__(
        self, status: int | None = None, code: str | None = None, *, request_not_sent: bool = False,
    ) -> None:
        self.status, self.code = status, code
        self.request_not_sent = request_not_sent
        message = f"Robot returned HTTP {status}." if status is not None else "Robot could not be reached."
        super().__init__(message)


class RobotRateLimited(RobotError):
    def __init__(self, details: dict, retry_after: str | None) -> None:
        self.retry_after_seconds = _retry_delay(retry_after)
        self.limit_requests = _positive_int(details.get("max_request"))
        self.limit_window_seconds = _positive_int(details.get("interval"))
        message = "Robot rate limit reached."
        if self.retry_after_seconds is not None:
            message += f" Wait at least {self.retry_after_seconds} seconds."
        elif self.limit_window_seconds is not None:
            message += f" The provider's limit window is {self.limit_window_seconds} seconds."
        super().__init__(message)


def _retry_delay(value: str | None) -> int | None:
    if not value:
        return None
    if value.isascii() and value.isdecimal():
        return int(value) if len(value) <= 9 else None
    try:
        moment = parsedate_to_datetime(value)
        if moment.tzinfo is None:
            return None
        return max(0, math.ceil((moment - datetime.now(timezone.utc)).total_seconds()))
    except (OverflowError, TypeError, ValueError):
        return None


def _positive_int(value: Any) -> int | None:
    return value if type(value) is int and value > 0 else None


def server_number(value: Any) -> int:
    if type(value) is str and value.isascii() and value.isdecimal() and len(value) <= 18:
        value = int(value)
    if _positive_int(value) is None or value >= 2**63:
        raise RobotError("Use a positive Robot server number.")
    return value


def encode(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


@dataclass(frozen=True)
class RobotConnection:
    endpoint: str
    username: str = field(repr=False)
    password: str = field(repr=False)
    timeout: float

    @classmethod
    def for_settings(cls, settings: Any) -> RobotConnection:
        if settings.enabled is not True:
            raise RobotError("Hetzner Robot is switched off in Settings.")
        if not isinstance(settings.password, str) or not is_secret_ref(settings.password):
            raise RobotError("Set a protected Robot password reference in Settings.")
        problem = reference_problem("Hetzner Robot login", [
            ("username setting", settings.username), ("password setting", settings.password),
        ])
        if problem:
            raise RobotError(problem)
        try:
            username = resolve_secret(settings.username, warn_unreadable=False)
            password = resolve_secret(settings.password, warn_unreadable=False)
            endpoint = endpoint_or_default(ROBOT_API_URL_ENV, ROBOT_API_URL)
        except (EndpointOverrideError, AttributeError, OSError, UnicodeError):
            raise RobotError("Check the Robot login references and API endpoint.") from None
        if not _credential_text(username) or ":" in username or not _credential_text(password):
            raise RobotError("Set a valid Robot web-service login in Settings.")
        timeout = settings.request_timeout_seconds
        if type(timeout) not in (float, int) or not math.isfinite(timeout) or timeout <= 0:
            raise RobotError("Configure a positive Robot request timeout.")
        return cls(endpoint, username, password, float(timeout))

    def sign(self, key: bytes, purpose: str, value: object) -> str:
        parts = urlsplit(self.endpoint)
        origin = (parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80), parts.path)
        envelope = encode((purpose, origin, self.username, self.password, value))
        return hmac.digest(key, envelope.encode("ascii"), "sha256").hex()

    def _login_identity(self, purpose: str) -> bytes:
        parts = urlsplit(self.endpoint)
        scheme = parts.scheme.lower()
        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
        identity = (purpose, scheme, parts.hostname, port, parts.path.rstrip("/"), self.username)
        return encode(identity).encode("ascii")

    def login_scope(self, key: bytes) -> str:
        return hmac.digest(key, self._login_identity("servonaut-robot-login-v3"), "sha256").hex()

    def fleet_namespace(self) -> str:
        # Keep the public fleet ID stable for existing SSH key bindings and known-host aliases.
        return hashlib.sha256(self._login_identity("robot-fleet-v2")).hexdigest()[:20]

    def request(self, method: str, path: str, *, data: dict | None = None) -> Any:
        try:
            with httpx.Client(trust_env=False, follow_redirects=False, timeout=self.timeout) as client:
                response = client.request(
                    method, self.endpoint + path, data=data, auth=(self.username, self.password),
                    headers={"Accept": "application/json"},
                )
        except (httpx.ConnectError, httpx.ConnectTimeout):
            raise RobotRequestError(request_not_sent=True) from None
        except httpx.RequestError:
            raise RobotRequestError() from None
        try:
            body = response.json()
        except ValueError:
            body = None
        status = response.status_code
        if status == 401:
            raise RobotAuthenticationError("Robot refused the web-service login.")
        if 200 <= status < 300 and body is not None:
            return body
        details = body.get("error") if isinstance(body, dict) else None
        details = details if isinstance(details, dict) else {}
        code = details.get("code")
        if status == 429 or (status == 403 and code == "RATE_LIMIT_EXCEEDED"):
            raise RobotRateLimited(details, response.headers.get("Retry-After"))
        raise RobotRequestError(status, code if isinstance(code, str) and code in _ERROR_CODES else None)


def _credential_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and value.isprintable() and all(ord(char) <= 255 for char in value)


def _address(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or "%" in value:
        raise RobotError("Robot returned an invalid address.")
    try:
        return str(ip_address(value))
    except ValueError:
        raise RobotError("Robot returned an invalid address.") from None


def _network(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or "%" in value:
        raise RobotError("Robot returned an invalid network.")
    if "/" not in value:
        return _address(value)
    try:
        return str(ip_network(value, strict=True))
    except ValueError:
        raise RobotError("Robot returned an invalid network.") from None


def _array(value: Any) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise RobotError("Robot returned an incomplete inventory.")
    return value


def _object(response: Any, key: str) -> dict:
    view = response.get(key) if isinstance(response, dict) else None
    if not isinstance(view, dict):
        raise RobotError("Robot returned an incomplete response.")
    return view


def _server_view(response: Any) -> dict:
    raw = _object(response, "server")
    number = server_number(raw.get("server_number"))
    if not all(isinstance(raw.get(field), str) for field in ("server_name", "product", "dc", "status")):
        raise RobotError("Robot returned incomplete server details.")
    subnets = _array(raw.get("subnet"))
    if any(not isinstance(item, dict) or not isinstance(item.get("ip"), str) for item in subnets):
        raise RobotError("Robot returned incomplete network details.")
    primary, v6 = _address(raw.get("server_ip")), _network(raw.get("server_ipv6_net"))
    if (primary and ip_address(primary).version != 4) or (v6 and ":" not in v6):
        raise RobotError("Robot returned an invalid address family.")
    return {
        "server_number": number, "name": raw["server_name"] or f"Server {number}",
        "primary_ipv4": primary, "ipv6_network": v6,
        "ips": [_address(item) for item in _array(raw.get("ip")) if item],
        "subnets": [_network(f"{item['ip']}/{item.get('mask')}") for item in subnets],
        "product": raw["product"], "datacenter": raw["dc"], "provisioning_status": raw["status"],
        "runtime_state": "unknown",
    }


def read_servers(connection: RobotConnection) -> list[dict]:
    try:
        body = connection.request("GET", "/server")
    except RobotRequestError as exc:
        if exc.status == 404 and exc.code == "SERVER_NOT_FOUND":
            return []
        raise
    if not isinstance(body, list):
        raise RobotError("Robot returned an incomplete inventory.")
    servers = [_server_view(item) for item in body]
    if len({row["server_number"] for row in servers}) != len(servers):
        raise RobotError("Robot returned duplicate server numbers.")
    return servers


def read_server(connection: RobotConnection, number: int) -> dict:
    server = _server_view(connection.request("GET", f"/server/{number}"))
    if server["server_number"] != number:
        raise RobotError("Robot returned a different server number.")
    return server


def read_capabilities(connection: RobotConnection, number: int, *, require_success: bool = False) -> dict:
    try:
        raw = _object(connection.request("GET", f"/reset/{number}"), "reset")
    except RobotRequestError as exc:
        if not require_success and exc.status == 404 and exc.code == "RESET_NOT_AVAILABLE":
            return {"server_number": number, "methods": [], "runtime_state": "unknown"}
        raise
    modes = raw.get("type")
    if (
        server_number(raw.get("server_number")) != number
        or not isinstance(modes, list)
        or any(not isinstance(mode, str) for mode in modes)
    ):
        raise RobotError("Robot returned invalid reset capabilities.")
    operating_state = raw.get("operating_status")
    if not isinstance(operating_state, str):
        operating_state = ""
    state = {"running": "running", "stopped": "stopped", "off": "stopped"}.get(operating_state, "unknown")
    return {
        "server_number": number, "methods": [verb for verb, mode in RESET_METHODS.items() if mode in modes],
        "runtime_state": state,
    }


def validate_reset_reply(body: Any, server: dict, mode: str) -> None:
    reply = _object(body, "reset")
    number = reply.get("server_number")
    ipv4, ipv6 = _address(reply.get("server_ip")), _network(reply.get("server_ipv6_net"))
    if reply.get("type") != mode or (number is None and ipv4 is None and ipv6 is None):
        raise RobotError("Robot did not identify the submitted reset.")
    if number is not None and server_number(number) != server["server_number"]:
        raise RobotError("Robot returned a different reset server.")
    if (ipv4 is not None and ipv4 != server["primary_ipv4"]) or (ipv6 is not None and ipv6 != server["ipv6_network"]):
        raise RobotError("Robot returned a different reset address.")
