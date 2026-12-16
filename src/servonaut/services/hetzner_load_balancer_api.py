"""Project-bound Load Balancer wire operations supported on the SDK floor."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from decimal import Decimal, InvalidOperation
from typing import Any

from servonaut.services.hetzner_action_inventory import require_no_matching_running_action
from servonaut.services.hetzner_network_validation import ip, positive_id
from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages

LOAD_BALANCER_MARKER = "servonaut-load-balancer-request"
_PAGINATION_MESSAGES = PaginationMessages(
    invalid="Hetzner returned an invalid inventory page.",
    changed="Hetzner inventory changed during pagination. Refresh and retry.",
    incomplete="Hetzner returned an incomplete inventory.",
)
_PROTOCOLS = {"tcp", "http", "https"}
_COMMANDS = {
    "create": "create_load_balancer",
    "delete": "delete_load_balancer",
    "add_service": "add_service",
    "update_service": "update_service",
    "delete_service": "delete_service",
    "add_target": "add_target",
    "remove_target": "remove_target",
    "attach_network": "attach_to_network",
    "detach_network": "detach_from_network",
}
_ARGS = {
    "create": {"name", "load_balancer_type", "location"},
    "delete": {"load_balancer_id"},
    "add_service": {"load_balancer_id", "service"},
    "update_service": {"load_balancer_id", "listen_port", "service"},
    "delete_service": {"load_balancer_id", "listen_port"},
    "add_target": {"load_balancer_id", "server_id", "use_private_ip"},
    "remove_target": {"load_balancer_id", "server_id"},
    "attach_network": {"load_balancer_id", "network_id", "ip"},
    "detach_network": {"load_balancer_id", "network_id"},
}


def action_arguments(operation: str, arguments: dict[str, Any]) -> dict[str, Any]:
    from servonaut.services.hetzner_service import _validate_resource_name

    if not isinstance(operation, str) or operation not in _ARGS:
        raise ValueError("Unsupported Load Balancer operation.")
    args = deepcopy(arguments)
    if operation == "add_target":
        args.setdefault("use_private_ip", False)
    if operation == "attach_network":
        args.setdefault("ip", None)
    if args.keys() != _ARGS[operation]:
        raise ValueError("Supply the arguments for the selected Load Balancer operation.")
    for key, value in args.items():
        if key.endswith("_id"):
            positive_id(value, key.replace("_", " ").title())
        elif key in {"name", "load_balancer_type", "location"}:
            if not isinstance(value, str) or not value.isprintable():
                raise ValueError(f"Enter a valid Load Balancer {key.replace('_', ' ')}.")
            _validate_resource_name(value, key.replace("_", " "))
    if "listen_port" in args:
        _port(args["listen_port"])
    if "use_private_ip" in args:
        _boolean(args["use_private_ip"])
    if args.get("ip") is not None:
        args["ip"] = str(ip(args["ip"]))
    if "service" in args:
        args["service"] = _service_fields(args["service"], change=operation == "update_service")
        if operation == "update_service":
            listen = args["service"].pop("listen_port", args["listen_port"])
            if listen != args["listen_port"]:
                raise ValueError("Select the existing listener port. Use separate reviews to replace it.")
            if not args["service"]:
                raise ValueError("Supply a change for the selected listener.")
    return args


def action_target(operation: str, args: dict) -> str:
    return args["name"] if operation == "create" else str(args["load_balancer_id"])


def status_target(operation: str, target: int | str) -> str:
    from servonaut.services.hetzner_service import _validate_resource_name

    if not isinstance(operation, str) or operation not in _ARGS:
        raise ValueError("Unsupported Load Balancer operation.")
    if operation == "create":
        if not isinstance(target, str) or not target.isprintable():
            raise ValueError("Enter a valid Load Balancer name.")
        _validate_resource_name(target, "Load Balancer name")
        return target
    if isinstance(target, str) and target.isascii() and target.isdecimal():
        target = int(target)
    return str(positive_id(target, "Load Balancer ID"))


def _port(value: Any) -> None:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Enter a port between 1 and 65535.")


def _boolean(value: Any) -> None:
    if type(value) is not bool:
        raise ValueError("Use true or false for this setting.")


def _protocol(value: Any, allowed: set[str] = _PROTOCOLS) -> None:
    if not isinstance(value, str) or value not in allowed:
        raise ValueError("Select a supported Load Balancer protocol.")


def _fields(value: Any, validators: dict) -> dict:
    if not isinstance(value, dict) or not value or value.keys() - validators.keys():
        raise ValueError("Supply the supported fields for this Load Balancer setting.")
    for key, field in value.items():
        validators[key](field)
    return value


def _positive_setting(value: Any) -> None:
    positive_id(value, "Load Balancer setting")


def _text(value: Any) -> None:
    if not isinstance(value, str) or (value and not value.isprintable()):
        raise ValueError("Supply a string without control characters.")


def _health_path(value: Any) -> None:
    _text(value)
    if not value.startswith("/"):
        raise ValueError("Start the health check path with a slash.")


def _status_codes(value: Any) -> None:
    if not isinstance(value, list) or not value or any(
        not isinstance(code, str) or not re.fullmatch(r"[1-5][0-9?]{2}", code) for code in value
    ):
        raise ValueError("Use HTTP status codes or patterns such as 2??.")


def _certificate_ids(value: Any) -> None:
    if not isinstance(value, list):
        raise ValueError("Supply a list of existing certificate IDs.")
    for identifier in value:
        positive_id(identifier, "Certificate ID")
    if len(value) != len(set(value)):
        raise ValueError("Select each certificate once.")


def _http_options(value: Any) -> None:
    _fields(value, {
        "certificates": _certificate_ids, "cookie_name": _text, "cookie_lifetime": _positive_setting,
        "redirect_http": _boolean, "sticky_sessions": _boolean, "timeout_idle": _positive_setting,
    })


def _health_options(value: Any) -> None:
    _fields(value, {
        "protocol": lambda protocol: _protocol(protocol, {"tcp", "http"}),
        "port": _port, "interval": _positive_setting, "timeout": _positive_setting, "retries": _positive_setting,
        "http": lambda options: _fields(options, {
            "domain": _text, "path": _health_path, "response": _text, "status_codes": _status_codes, "tls": _boolean,
        }),
    })


def _service_fields(value: Any, *, change: bool) -> dict:
    service = _fields(value, {
        "protocol": _protocol, "listen_port": _port, "destination_port": _port, "proxyprotocol": _boolean,
        "http": _http_options, "health_check": _health_options,
    })
    if not change and {"protocol", "listen_port", "destination_port"} - service.keys():
        raise ValueError("Choose the listener protocol, listening port, and destination port.")
    return service


def read_rows(client: Any, endpoint: str, field: str, **filters: Any) -> list[dict]:
    return read_cloud_pages(
        lambda page: client.request(method="GET", url=endpoint, params={**filters, "page": page}),
        field, lambda row: positive_id(row["id"], "Hetzner resource ID"), _PAGINATION_MESSAGES,
    )


def read_resource(client: Any, endpoint: str, field: str, identifier: int) -> dict:
    raw = client.request(method="GET", url=f"{endpoint}/{identifier}")[field]
    if type(raw["id"]) is not int or raw["id"] != identifier:
        raise ValueError("Hetzner returned a different resource than requested.")
    return raw


def require_no_load_balancer_action(client: Any, operation: str, identifier: int | None) -> None:
    from hcloud import APIException
    from requests.exceptions import RequestException

    try:
        require_no_matching_running_action(
            lambda page: client.request(
                method="GET", url="/load_balancers/actions", params={"status": "running", "page": page},
            ),
            _COMMANDS[operation], "load_balancer", identifier,
        )
    except (APIException, RequestException):
        raise ValueError("Could not verify the running Load Balancer actions in the original project.") from None


def service_view(raw: dict) -> dict:
    return {key: deepcopy(raw[key]) for key in (
        "protocol", "listen_port", "destination_port", "proxyprotocol", "http", "health_check",
    ) if key in raw}


def _target_view(raw: dict, *, include_health: bool) -> dict:
    result: dict[str, Any] = {"type": raw["type"], "use_private_ip": raw.get("use_private_ip")}
    if raw.get("server") is not None:
        result["server_id"] = positive_id(raw["server"]["id"], "Server ID")
    if raw.get("ip") is not None:
        result["ip"] = raw["ip"]["ip"]
    if raw.get("label_selector") is not None:
        result["label_selector"] = raw["label_selector"]["selector"]
    if raw.get("targets") is not None:
        result["targets"] = [_target_view(child, include_health=include_health) for child in raw["targets"]]
    if include_health:
        result["health_status"] = [{
            "listen_port": row["listen_port"], "status": row["status"],
            "detail": row.get("detail"), "http_status_code": row.get("http_status_code"),
        } for row in raw.get("health_status") or []]
    return result


def load_balancer_view(raw: dict, *, include_health: bool = True) -> dict:
    location = raw["location"]
    public_net = raw.get("public_net") or {}
    return {
        "id": positive_id(raw["id"], "Load Balancer ID"),
        "name": raw["name"], "load_balancer_type": raw["load_balancer_type"]["name"],
        "location": location["name"], "network_zone": location.get("network_zone"),
        "algorithm": (raw.get("algorithm") or {}).get("type"),
        "public_network_enabled": public_net.get("enabled"),
        "public_ipv4": (public_net.get("ipv4") or {}).get("ip"),
        "public_ipv6": (public_net.get("ipv6") or {}).get("ip"),
        "delete_protected": (raw.get("protection") or {}).get("delete"),
        "services": sorted((service_view(row) for row in raw["services"]), key=lambda row: row["listen_port"]),
        "targets": [_target_view(target, include_health=include_health) for target in raw["targets"]],
        "private_networks": sorted(
            ({"network_id": positive_id(row["network"], "Network ID"), "ip": row["ip"]} for row in raw["private_net"]),
            key=lambda row: row["network_id"],
        ),
    }


def certificate_view(raw: dict) -> dict:
    return {
        "id": positive_id(raw["id"], "Certificate ID"), "name": raw["name"],
        "type": raw.get("type"), "domain_names": raw.get("domain_names") or [],
        "not_valid_after": raw.get("not_valid_after"),
    }


def _gross(price: dict | None) -> str | None:
    gross = (price or {}).get("gross")
    if not isinstance(gross, str):
        return None
    try:
        amount = Decimal(gross)
    except InvalidOperation:
        return None
    return gross if amount.is_finite() and amount >= 0 else None


def type_view(raw: dict, currency: str | None) -> dict:
    return {
        "id": positive_id(raw["id"], "Load Balancer type ID"),
        "name": raw["name"], "description": raw.get("description"),
        "prices": [{
            "location": price["location"], "currency": currency,
            "monthly_price_gross": _gross(price.get("price_monthly")) if currency else None,
            "hourly_price_gross": _gross(price.get("price_hourly")) if currency else None,
        } for price in raw.get("prices") or []],
        "deprecation": raw.get("deprecation"),
    }


def write_request(client: Any, review: dict) -> dict:
    operation, args, marker = review["operation"], review["arguments"], review["marker"]
    path = "/load_balancers"
    if operation == "create":
        body = {**args, "labels": {LOAD_BALANCER_MARKER: marker}}
        return client.request(method="POST", url=path, json=body)
    path += f"/{args['load_balancer_id']}"
    if operation == "delete":
        return client.request(method="DELETE", url=path)
    path += f"/actions/{_COMMANDS[operation]}"
    if operation in {"add_service", "update_service"}:
        body = listener_payload(review)
    elif operation == "delete_service":
        body = {"listen_port": args["listen_port"]}
    elif operation in {"add_target", "remove_target"}:
        body = {"type": "server", "server": {"id": args["server_id"]}}
        if operation == "add_target":
            body["use_private_ip"] = args["use_private_ip"]
    else:
        body = {"network": args["network_id"]}
        if args.get("ip") is not None:
            body["ip"] = args["ip"]
    return client.request(method="POST", url=path, json=body)


def listener_payload(review: dict) -> dict:
    args = review["arguments"]
    body = deepcopy(args["service"])
    if review["operation"] == "update_service":
        body["listen_port"] = args["listen_port"]
        after = review["listener_after"]
        if "http" in body:
            body["http"] = _known_options(after.get("http"), {
                "certificates", "cookie_name", "cookie_lifetime", "redirect_http", "sticky_sessions", "timeout_idle",
            })
        if "health_check" in body:
            health = after["health_check"]
            body["health_check"] = _known_options(health, {"protocol", "port", "interval", "timeout", "retries"})
            if health.get("protocol") == "http" and health.get("http") is not None:
                body["health_check"]["http"] = _known_options(
                    health["http"], {"domain", "path", "response", "status_codes", "tls"},
                )
    return body


def _known_options(options: dict | None, fields: set[str]) -> dict:
    return {key: value for key, value in (options or {}).items() if key in fields and value is not None}


def action_view(
    action: dict, review: dict, resource_id: int | None, action_id: int | None = None,
) -> dict:
    provider_action = positive_id(action["id"], "Action ID")
    operation = review["operation"]
    if action_id not in (None, provider_action) or action["command"] != _COMMANDS[operation]:
        raise ValueError("Hetzner returned a different Load Balancer action than requested.")
    identifier, network_binding = _action_resources(action["resources"], review, resource_id)
    status = action["status"]
    if status not in {"running", "success", "error"}:
        raise ValueError("Hetzner returned an unknown Load Balancer action status.")
    return {"action_id": provider_action, "action_status": status, "load_balancer_id": identifier,
            "action_network_binding": network_binding}


def _action_resources(resources: Any, review: dict, resource_id: int | None) -> tuple[int, str | None]:
    expected = {"load_balancer": resource_id}
    operation = review["operation"]
    if operation in {"add_target", "remove_target"}:
        expected["server"] = review["arguments"]["server_id"]
    if operation in {"attach_network", "detach_network"}:
        expected["network"] = review["arguments"]["network_id"]
    if operation == "detach_network":
        expected["server"] = None
    observed = {}
    if not isinstance(resources, list):
        raise ValueError("Hetzner returned an invalid Load Balancer action resource list.")
    for row in resources:
        kind = row.get("type") if isinstance(row, dict) else None
        if not isinstance(kind, str) or kind not in expected or kind in observed:
            raise ValueError("The Hetzner action contains resources outside the reviewed operation.")
        identifier = positive_id(row.get("id"), "Action resource ID")
        if expected[kind] not in (None, identifier):
            raise ValueError("The Hetzner action does not match the reviewed resources.")
        observed[kind] = identifier
    if "load_balancer" in observed and not (operation == "detach_network" and "server" in observed):
        return observed["load_balancer"], None
    if operation == "detach_network" and resource_id is not None and observed.keys() == {"network", "server"}:
        # This documented shape identifies the operation's network. The server
        # ID is opaque evidence and must never stand in for the reviewed LB ID.
        binding = json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()
        return resource_id, hashlib.sha256(binding).hexdigest()
    raise ValueError("The Hetzner action does not identify the reviewed Load Balancer or detach network.")
