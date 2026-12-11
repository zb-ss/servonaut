"""Project-scoped Hetzner Cloud Networks operations."""
from __future__ import annotations

import asyncio
import hmac
import json
from copy import deepcopy
from typing import Any

from servonaut.services.hetzner_network_api import (
    attach_server,
    canonical_network_endpoint,
    read_members,
    read_server,
)
from servonaut.services.hetzner_network_validation import (
    cidr,
    ip,
    networks_argument_map,
    positive_id,
    server_member,
    validate_attachment,
    validate_route,
    validate_subnet,
)

_MUTATION_COMMAND = {"attach": "attach_to_network", "detach": "detach_from_network"}
_RECEIPT_WRAPPER_FIELDS = {"account", "next_step", "verification"}
_UNVERIFIABLE_RECEIPT = (
    "This network receipt cannot be verified with this project's current connection. "
    "Restore the original connection or inspect the resource in the Hetzner Console "
    "before submitting again."
)
_REJECTED_STATUSES = {400, 401, 403, 404, 405, 409, 412, 422, 423, 429}
_SAFE_REJECTION_CODES = {
    "conflict", "forbidden", "invalid_input", "ip_not_available", "locked",
    "networks_overlap", "no_subnet_available", "not_found", "protected",
    "rate_limit_exceeded", "resource_in_use", "resource_limit_exceeded",
    "server_already_attached", "server_not_attached", "token_readonly", "unauthorized",
    "uniqueness_error",
}


def _network_view(network: Any) -> dict[str, Any]:
    subnets = [{
        "type": subnet.type,
        "ip_range": subnet.ip_range,
        "network_zone": subnet.network_zone,
        "gateway": subnet.gateway,
        "vswitch_id": subnet.vswitch_id,
    } for subnet in network.subnets]
    routes = [
        {"destination": route.destination, "gateway": route.gateway} for route in network.routes
    ]
    return {
        "id": network.id,
        "name": network.name,
        "ip_range": network.ip_range,
        "delete_protected": network.protection["delete"],
        "subnets": sorted(subnets, key=lambda subnet: subnet["ip_range"]),
        "routes": sorted(routes, key=lambda route: (route["destination"], route["gateway"])),
    }


def _network(client: Any, network_id: int) -> Any:
    network = client.networks.get_by_id(network_id)
    if network.id != network_id:
        raise ValueError("Hetzner returned a different network than requested.")
    return network


def _network_detail(client: Any, network: Any) -> dict[str, Any]:
    return {**_network_view(network), "members": read_members(client, network.id)}


def _target(operation: str, args: dict) -> str:
    if operation == "create":
        return f"network/create/{args['name']}/{args['ip_range']}"
    target = f"network/{args['network_id']}/{operation}"
    if "server_id" in args:
        return f"{target}/server/{args['server_id']}"
    if "destination" in args:
        return f"{target}/{args['destination']}/{args['gateway']}"
    if "ip_range" in args:
        return f"{target}/{args['ip_range']}"
    return target


class HetznerNetworkOperations:
    """Network methods sharing the provider service's project binding and audit."""

    async def list_networks(self) -> list[dict[str, Any]]:
        """List CIDRs and topology without expanding each network's membership."""
        def read() -> list[dict]:
            client = self._get_image_action_client()
            return [_network_view(network) for network in client.networks.get_all()]

        return await asyncio.to_thread(read)

    async def get_network(self, network_id: int) -> dict[str, Any]:
        """Read one network and all member pages in its project."""
        positive_id(network_id, "Network ID")

        def read() -> dict:
            client = self._get_image_action_client()
            return _network_detail(client, _network(client, network_id))

        return await asyncio.to_thread(read)

    async def get_network_server(self, identifier: int | str) -> dict[str, Any]:
        """Resolve a server by ID or exact name in this project."""
        def read() -> dict:
            client = self._get_image_action_client()
            if isinstance(identifier, str):
                server = client.servers.get_by_name(identifier)
                details = read_server(client, server.id) if server is not None else None
                if details is None or details["name"] != identifier:
                    raise ValueError("Server name was not found in this Hetzner project.")
                return details
            return read_server(client, positive_id(identifier, "Server ID"))

        return await asyncio.to_thread(read)

    async def prepare_network_action(self, operation: str, **arguments: Any) -> dict[str, Any]:
        """Read and validate the exact project and topology that will be affected."""
        args = networks_argument_map(operation, arguments)

        def read() -> dict:
            return self._network_preview(self._get_image_action_client(), operation, args)[0]

        return await asyncio.to_thread(read)

    def network_review_fingerprint(self, preview: dict[str, Any]) -> str:
        """Bind a cross-process confirmation to its reviewed project connection."""
        return self._network_mac("hetzner-network-review", preview)

    def _network_mac(self, purpose: str, data: dict[str, Any]) -> str:
        endpoint, token = self._get_project_connection()
        message = json.dumps(
            [purpose, canonical_network_endpoint(endpoint), data],
            sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        return hmac.digest(token.encode("utf-8"), message, "sha256").hex()

    def _seal_network_receipt(self, receipt: dict) -> dict:
        verification = self._network_mac("hetzner-network-receipt-v1", receipt)
        return {**receipt, "verification": verification}

    def _open_network_receipt(self, receipt: dict) -> dict:
        from servonaut.services.hetzner_service import HetznerNotConfiguredError

        verification = receipt.get("verification") if isinstance(receipt, dict) else None
        if not isinstance(verification, str) or len(verification) != 64 or not verification.isascii():
            raise ValueError(_UNVERIFIABLE_RECEIPT)
        # The CLI and MCP add routing and presentation fields after signature creation.
        try:
            payload = deepcopy({
                key: value for key, value in receipt.items() if key not in _RECEIPT_WRAPPER_FIELDS
            })
            expected = self._network_mac("hetzner-network-receipt-v1", payload)
        except (HetznerNotConfiguredError, ValueError, TypeError, RecursionError) as exc:
            raise ValueError(_UNVERIFIABLE_RECEIPT) from exc
        if not hmac.compare_digest(verification, expected):
            raise ValueError(_UNVERIFIABLE_RECEIPT)
        return payload

    def _network_preview(self, client: Any, operation: str, args: dict) -> tuple[dict, Any]:
        preview = {"operation": operation, "arguments": args, "target": _target(operation, args)}
        if operation == "create":
            if client.networks.get_by_name(args["name"]) is not None:
                raise ValueError("A network with that name already exists in this project.")
            return {**preview, "network": {**args}}, None
        bound = _network(client, args["network_id"])
        network = _network_detail(client, bound)
        preview["network"] = network
        if operation.endswith("_subnet"):
            validate_subnet(operation, args, network)
            if operation == "add_subnet":
                zones = {zone.network_zone for zone in client.locations.get_all()}
                if args["network_zone"] not in zones:
                    raise ValueError("The network zone is unavailable in this project.")
        elif operation.endswith("_route"):
            validate_route(operation, args, network)
        elif operation in _MUTATION_COMMAND:
            preview["server"] = self._review_network_server(client, operation, args, network)
        elif network["delete_protected"]:
            raise ValueError("This network is protected against deletion.")
        return preview, bound

    @staticmethod
    def _review_network_server(client: Any, operation: str, args: dict, network: dict) -> dict:
        server = read_server(client, args["server_id"])
        if operation == "attach":
            attached = [
                _network(client, positive_id(network_id, "Network ID")).ip_range
                for network_id in server["networks"] if network_id != network["id"]
            ]
            validate_attachment(args, network, server, attached)
            server["attached_network_ranges"] = attached
        else:
            member = server_member(network, server["id"])
            if member is None:
                raise ValueError("The server is not attached to this network.")
            if member["status"] in {"attaching", "detaching", "updating"}:
                raise ValueError("Wait for the current membership change before detaching.")
        return server

    async def apply_network_action(
        self, operation: str, *, expected: dict, **arguments: Any,
    ) -> dict[str, Any]:
        """Revalidate the reviewed topology and submit the request exactly once."""
        args = networks_argument_map(operation, arguments)
        reviewed = deepcopy(expected)

        def apply() -> dict:
            statuses: list[int] = []
            client = self._get_image_action_client(observe_write_status=statuses.append)
            preview, network = self._network_preview(client, operation, args)
            if preview != reviewed:
                raise ValueError("The network or its affected members changed. Review it again.")
            return self._submit_network_action(
                client, operation, args, network, statuses,
            )

        return await asyncio.to_thread(apply)

    def _submit_network_action(
        self, client: Any, operation: str, args: dict, network: Any, write_statuses: list[int],
    ) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        receipt = _receipt(operation, args)
        self._audit(
            f"network_{operation}", str(receipt["network_id"] or ""),
            success=False, status="submitting",
            network_id=receipt["network_id"], server_id=args.get("server_id"),
        )
        try:
            _perform(client, network, receipt)
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError) as exc:
            # A missing or unusable submission response is not proof of rejection.
            if write_statuses and write_statuses[-1] in _REJECTED_STATUSES:
                code = exc.code if isinstance(exc, APIException) else None
                reason = f"HTTP {write_statuses[-1]}"
                if isinstance(code, str) and code in _SAFE_REJECTION_CODES:
                    reason = f"{code}, {reason}"
                receipt.update(status="failed", error=f"Hetzner rejected the request ({reason}).")
        if receipt["status"] == "pending":
            try:
                _observe_network(client, receipt)
            except (APIException, RequestException, ValueError, KeyError, TypeError):
                receipt["error"] = "Hetzner status is unavailable. Check the receipt again."
        if receipt["status"] == "unknown":
            receipt["error"] = "Hetzner did not confirm the outcome. Check status before retrying."
        self._audit(
            f"network_{operation}", str(receipt["network_id"] or ""),
            success=receipt["status"] == "success",
            status=receipt["status"], network_id=receipt["network_id"],
            action_id=receipt["action_id"], server_id=args.get("server_id"),
        )
        return self._seal_network_receipt(receipt)

    async def get_network_action_status(self, receipt: dict[str, Any]) -> dict[str, Any]:
        """Reconcile a receipt with provider reads only."""
        return await asyncio.to_thread(self._check_network_receipt, receipt)

    def _check_network_receipt(self, supplied: dict) -> dict:
        receipt = self._open_network_receipt(supplied)
        if receipt["status"] != "failed":
            # A fresh read can update observations without discarding acknowledged writes.
            receipt.pop("error", None)
            self._read_network_status(receipt)
        return self._seal_network_receipt(receipt)

    def _read_network_status(self, receipt: dict) -> None:
        from hcloud import APIException
        from requests.exceptions import RequestException

        client = self._get_image_action_client()
        action_id = receipt["action_id"]
        try:
            if action_id is not None and receipt.get("action_status") != "success":
                manager = client.servers if receipt["operation"] in _MUTATION_COMMAND else client.networks
                try:
                    action = manager.actions.get_by_id(action_id)
                except APIException as exc:
                    if exc.code not in ("not_found", 404):
                        raise
                    receipt["error"] = "Hetzner no longer reports this action. Review the observed state."
                else:
                    _update_action(receipt, action, action_id)
            try:
                _refresh_network_observation(client, receipt)
            except (ValueError, KeyError, AttributeError, TypeError):
                receipt["error"] = "Hetzner status is unavailable. Check the receipt again."
        except (RequestException, APIException):
            # Keep the receipt usable after a failed read. Nothing is resubmitted.
            receipt["error"] = "Hetzner status is unavailable. Check the receipt again."


def _receipt(operation: str, args: dict) -> dict:
    return {
        "operation": operation, "arguments": args, "network_id": args.get("network_id"),
        "action_id": None, "status": "unknown",
    }


def _perform(client: Any, network: Any, receipt: dict) -> None:
    args = receipt["arguments"]
    operation = receipt["operation"]
    if operation == "create":
        created = client.networks.create(name=args["name"], ip_range=args["ip_range"])
        if created.name == args["name"] and created.ip_range == args["ip_range"]:
            receipt.update(status="success", network_id=positive_id(created.id, "Network ID"))
    elif operation == "delete":
        if client.networks.delete(network):
            # The SDK returns True for any 2xx. Verify the observed outcome.
            receipt["status"] = "pending"
    else:
        _update_action(receipt, _perform_network_change(client, network, operation, args))


def _perform_network_change(client: Any, network: Any, operation: str, args: dict) -> Any:
    from hcloud.networks.domain import NetworkRoute, NetworkSubnet
    from hcloud.servers.domain import Server

    if operation == "attach":
        return attach_server(client, network, args["server_id"], args["ip"], args["ip_range"])
    if operation == "detach":
        return client.servers.detach_from_network(Server(id=args["server_id"]), network)
    if operation == "add_subnet":
        subnet = NetworkSubnet(
            type="cloud", ip_range=args["ip_range"], network_zone=args["network_zone"],
        )
        return client.networks.add_subnet(network, subnet)
    if operation == "delete_subnet":
        subnet = next(subnet for subnet in network.subnets if subnet.ip_range == args["ip_range"])
        return client.networks.delete_subnet(network, subnet)
    route = NetworkRoute(destination=args["destination"], gateway=args["gateway"])
    return getattr(client.networks, operation)(network, route)


def _update_action(receipt: dict, action: Any, expected_id: int | None = None) -> None:
    operation = receipt["operation"]
    args = receipt["arguments"]
    action_id = positive_id(action.id, "Action ID")
    resources = {(resource["type"], resource["id"]) for resource in action.resources}
    expected_resources = {("network", receipt["network_id"])}
    if operation in _MUTATION_COMMAND:
        expected_resources.add(("server", args["server_id"]))
    if (
        (expected_id is not None and action_id != expected_id)
        or action.command != _MUTATION_COMMAND.get(operation, operation)
        or not expected_resources.issubset(resources)
    ):
        raise ValueError("This action does not belong to the requested network operation.")
    receipt.update(action_id=action_id, action_status=action.status)
    if action.status == "error":
        receipt.update(status="failed", error="The Hetzner network action failed.")
    elif action.status in {"success", "running"}:
        receipt["status"] = "pending"


def _refresh_network_observation(client: Any, receipt: dict) -> None:
    prior_status = receipt["status"]
    update = {key: value for key, value in receipt.items() if key not in {
        "observed", "observed_network_id", "member",
    }}
    _observe_network(client, update)
    if prior_status in {"success", "failed"}:
        update["status"] = prior_status
    receipt.clear()
    receipt.update(update)


def _observe_network(client: Any, receipt: dict) -> None:
    from hcloud import APIException

    operation = receipt["operation"]
    args = receipt["arguments"]
    try:
        network_id = receipt["network_id"]
        network = (
            _network(client, network_id) if network_id is not None
            else client.networks.get_by_name(args["name"])
        )
    except APIException as exc:
        if exc.code not in ("not_found", 404):
            raise
        network = None
    if operation == "create":
        if network and network.name == args["name"] and network.ip_range == args["ip_range"]:
            receipt["observed"] = "network_present"
            receipt["observed_network_id"] = network.id
        elif network is None:
            receipt["observed"] = "absent"
        else:
            receipt["observed"] = "network_changed"
        return
    if network is None:
        receipt["observed"] = "absent"
        if operation == "delete":
            receipt["status"] = "success"
        return
    if operation == "delete":
        receipt["observed"] = "network_present"
        return
    detail = _network_detail(client, network) if operation in _MUTATION_COMMAND else _network_view(network)
    if _observed_change(receipt, detail) and receipt.get("action_status") == "success":
        receipt["status"] = "success"


def _observed_change(receipt: dict, network: dict) -> bool:
    args = receipt["arguments"]
    operation = receipt["operation"]
    if operation in _MUTATION_COMMAND:
        member = server_member(network, args["server_id"])
        receipt["member"] = member
        if member is None:
            return operation == "detach"
        if member["status"] == "error" and receipt.get("action_status") == "success":
            receipt.update(status="failed", error="Hetzner reports a network membership error.")
        return operation == "attach" and _attachment_ready(receipt, member)
    if operation.endswith("_subnet"):
        present = any(
            subnet["ip_range"] == args["ip_range"] and (
                operation == "delete_subnet"
                or (subnet["type"] == "cloud" and subnet["network_zone"] == args["network_zone"])
            )
            for subnet in network["subnets"]
        )
    else:
        present = {"destination": args["destination"], "gateway": args["gateway"]} in network["routes"]
    receipt["observed"] = "present" if present else "absent"
    return present == operation.startswith("add_")


def _attachment_ready(receipt: dict, member: dict) -> bool:
    args = receipt["arguments"]
    if member["status"] != "ok" or not member["ip"]:
        return False
    subnet = args["ip_range"]
    if subnet is not None and (member["subnet"] != subnet or ip(member["ip"]) not in cidr(subnet)):
        if receipt.get("action_status") == "success":
            receipt.update(status="failed", error="Hetzner attached the server outside the selected subnet.")
        return False
    return args["ip"] is None or args["ip"] == member["ip"]
