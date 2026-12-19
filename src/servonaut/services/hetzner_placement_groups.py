"""Project-scoped reads, reviews, and receipts for Hetzner placement groups."""
from __future__ import annotations

import asyncio
import hmac
import inspect
import json
from copy import deepcopy
from secrets import token_hex
from typing import Any, Callable
from urllib.parse import urlsplit

from servonaut.services.hetzner_grouped_launch_recovery import (
    GROUPED_LAUNCH_LABEL,
    GroupedLaunchJournal,
    launch_journal,
)
from servonaut.services.hetzner_image_recovery import (
    ImageRecoveryCredentialUnverified,
    ImageRecoveryError,
)

_COMMANDS = {"add_server": "add_to_placement_group", "remove_server": "remove_from_placement_group"}
_ARGUMENTS = {
    "create": {"name"},
    "delete": {"group_id"},
    "add_server": {"group_id", "server_id"},
    "remove_server": {"group_id", "server_id"},
}
DEFINITE_WRITE_REJECTIONS = {400, 401, 403, 404, 405, 409, 412, 422, 423, 429}
_RECEIPT_WRAPPER_FIELDS = {"account", "next_step", "verification"}
_GROUP_REQUEST_LABEL = "servonaut-placement-group-request"
_PLACEMENT_REJECTIONS = {
    "resource_limit_exceeded": "The project or spread group has reached its Hetzner capacity limit.",
    "resource_unavailable": "Hetzner could not place the server on an eligible host.",
    "uniqueness_error": "A placement group with that name already exists in this project.",
}


def _positive_id(value: object, kind: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{kind} ID must be a positive integer.")
    return value


def _arguments(operation: str, values: dict) -> dict:
    if not isinstance(operation, str) or operation not in _ARGUMENTS or values.keys() != _ARGUMENTS[operation]:
        raise ValueError("Invalid placement group operation or arguments.")
    if operation == "create":
        name = values["name"]
        if not isinstance(name, str) or not name.strip() or not name.isprintable():
            raise ValueError("Enter a placement group name without control characters.")
        return {"name": name.strip()}
    arguments = {"group_id": _positive_id(values["group_id"], "Placement group")}
    if operation in _COMMANDS:
        arguments["server_id"] = _positive_id(values["server_id"], "Server")
    return arguments


def _group_view(group: Any) -> dict:
    if not isinstance(group, dict):
        group = {"id": group.id, "name": group.name, "type": group.type, "servers": group.servers}
    return {
        "id": _positive_id(group["id"], "Placement group"),
        "name": group["name"],
        "type": group["type"],
        "server_ids": sorted(_positive_id(server_id, "Server") for server_id in group["servers"]),
    }


def _group(client: Any, group_id: int) -> Any:
    group = client.placement_groups.get_by_id(_positive_id(group_id, "Placement group"))
    if getattr(group, "id", None) != group_id:
        raise ValueError("Hetzner returned a different placement group than requested.")
    return group


def _server_view(server: dict) -> dict:
    # The SDK's old Server parser requires a datacenter that new responses may
    # omit. A placement review only needs these fields from the provider body.
    group = server["placement_group"]
    return {
        "id": _positive_id(server["id"], "Server"),
        "name": server["name"],
        "status": server["status"],
        "placement_group_id": _positive_id(group["id"], "Placement group") if group is not None else None,
        "placement_group_name": group["name"] if group is not None else None,
    }


def _raw_server(client: Any, server_id: int) -> dict:
    server = client.request(method="GET", url=f"/servers/{server_id}")["server"]
    if _positive_id(server["id"], "Server") != server_id:
        raise ValueError("Hetzner returned a different server than requested.")
    return server


def _server(client: Any, server_id: int) -> dict:
    return _server_view(_raw_server(client, server_id))


def _list_placement_rows(
    client: Any, resource: str, view: Callable[[dict], dict], **filters: Any,
) -> list[dict]:
    rows: dict[int, dict] = {}
    page: int | None = 1
    total_entries: int | None = None
    last_page: int | None = None
    while page is not None:
        response = client.request(method="GET", url=f"/{resource}", params={"page": page, **filters})
        for row in map(view, response[resource]):
            if row["id"] in rows:
                raise ValueError("Hetzner returned duplicate resources during pagination. Refresh and retry.")
            rows[row["id"]] = row
        pagination = (response.get("meta") or {}).get("pagination")
        if not isinstance(pagination, dict):
            raise ValueError("Hetzner returned incomplete pagination. Refresh and retry.")
        total_entries = _pagination_count(pagination, "total_entries", total_entries)
        last_page = _pagination_count(pagination, "last_page", last_page)
        page = _next_page(pagination, page, last_page)
    if (last_page == 0 and rows) or (total_entries is not None and len(rows) != total_entries):
        raise ValueError("Hetzner returned incomplete pagination. Refresh and retry.")
    return list(rows.values())


def _pagination_count(pagination: dict, key: str, previous: int | None) -> int | None:
    count = pagination.get(key)
    if count is None:
        return previous
    if type(count) is not int or count < 0 or (previous is not None and count != previous):
        raise ValueError("Hetzner pagination changed. Refresh and retry.")
    return count


def _next_page(pagination: dict, page: int, last_page: int | None) -> int | None:
    next_page = pagination.get("next_page")
    if (
        pagination.get("page") != page
        or "next_page" not in pagination
        or (next_page is not None and (type(next_page) is not int or next_page != page + 1))
        or (last_page and (next_page is None) != (page == last_page))
    ):
        raise ValueError("Hetzner returned invalid pagination. Refresh and retry.")
    return next_page


def _canonical_endpoint(endpoint: str | None) -> tuple[str, str, int, str]:
    if endpoint is None:
        from hcloud import Client

        endpoint = inspect.signature(Client).parameters["api_endpoint"].default
    parsed = urlsplit(endpoint)
    scheme = parsed.scheme.lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return scheme, parsed.hostname or "", port, parsed.path.rstrip("/")


def _review(client: Any, operation: str, args: dict) -> tuple[dict, Any]:
    preview = {"operation": operation, "arguments": args}
    if operation == "create":
        if client.placement_groups.get_by_name(args["name"]) is not None:
            raise ValueError("A placement group with that name already exists in this project.")
        preview["target"] = f"placement-group/create/{args['name']}"
        preview["group"] = {"name": args["name"], "type": "spread"}
        return preview, None

    group = _group(client, args["group_id"])
    preview["group"] = _group_view(group)
    preview["target"] = f"placement-group/{group.id}/{operation}"
    if operation == "delete" and preview["group"]["server_ids"]:
        raise ValueError("Remove every server before deleting this placement group.")
    if operation in _COMMANDS:
        server = _server(client, args["server_id"])
        _check_member(operation, preview["group"], server)
        preview["server"] = server
        preview["target"] += f"/server/{server['id']}"
    return preview, group


def _check_member(operation: str, group: dict, server: dict) -> None:
    grouped_here = server["placement_group_id"] == group["id"]
    listed_here = server["id"] in group["server_ids"]
    if grouped_here != listed_here:
        raise ValueError("Hetzner reports inconsistent membership. Refresh and review again.")
    if operation == "remove_server":
        if not grouped_here:
            raise ValueError("The server is not a member of this placement group.")
        return
    if grouped_here:
        raise ValueError("The server is already a member of this placement group.")
    if server["placement_group_id"] is not None:
        raise ValueError("Remove the server from its current placement group before adding it.")
    if group["type"] != "spread":
        raise ValueError("This placement group is not a spread group.")
    if server["status"] != "off":
        raise ValueError("Power off the server before adding it to a placement group.")


class HetznerPlacementGroupOperations:
    """Placement group methods on the same project-bound client as server commands."""

    def _review_placement_for_create(self, client: Any, group_id: int) -> dict:
        group = _group_view(_group(client, group_id))
        if group["type"] != "spread":
            raise ValueError("This placement group is not a spread group.")
        return group

    def _revalidate_placement_for_create(self, client: Any, expected: dict) -> Any:
        from servonaut.services.hetzner_service import HetznerError

        group = _group(client, expected["id"])
        if _group_view(group) != expected:
            raise HetznerError("The placement group changed. Review server creation again.")
        return group

    def _verify_created_placement(
        self, client: Any, server_id: int, server_name: str, expected: dict, marker: str,
    ) -> bool:
        raw = _raw_server(client, server_id)
        server = _server_view(raw)
        group = _group_view(_group(client, expected["id"]))
        return (
            server["name"] == server_name
            and (raw.get("labels") or {}).get(GROUPED_LAUNCH_LABEL) == marker
            and server["placement_group_id"] == expected["id"]
            and group["name"] == expected["name"]
            and group["type"] == "spread"
            and server_id in group["server_ids"]
        )

    def _grouped_launch_journal(self) -> GroupedLaunchJournal:
        from servonaut.config.manager import CONFIG_DIR

        endpoint, token = self._get_project_connection()
        return launch_journal(CONFIG_DIR / "hetzner-image-recovery", self._config, endpoint, token)

    def _verify_server_name_available(self, client: Any, name: str) -> None:
        from servonaut.services.hetzner_service import HetznerError

        rows = _list_placement_rows(client, "servers", _server_view, name=name)
        if any(row["name"].casefold() == name.casefold() for row in rows):
            raise HetznerError(f"Server {name!r} already exists in this project. Select it by ID.")
        if rows:
            raise HetznerError("Hetzner did not return an exact server-name match. Review the project again.")

    async def get_grouped_server_create_status(self, name: str, *, marker: str | None = None) -> dict:
        """Read a grouped launch by original name even if the provider server was renamed."""
        from servonaut.services.hetzner_service import _validate_resource_name

        _validate_resource_name(name, kind="server")
        return await asyncio.to_thread(self._read_grouped_launch, name, marker)

    def _read_grouped_launch(self, name: str, marker: str | None) -> dict:
        from servonaut.services.hetzner_service import HetznerError

        journal = self._grouped_launch_journal()
        receipt = None
        try:
            target = journal.find_launch(name.lower(), marker)
            if target is None:
                raise HetznerError("No submitted grouped launch matches this project and original server name.")
            receipt, group_id = target
            return self._observe_grouped_launch(journal, receipt, group_id)
        except ImageRecoveryCredentialUnverified:
            message = "Could not verify this project for the grouped launch. Use the original project connection."
            raise HetznerError(message + (journal.release_hint(receipt) if receipt is not None else "")) from None
        except ImageRecoveryError:
            raise HetznerError(_pending_launch_message(name)) from None

    def _observe_grouped_launch(self, journal: GroupedLaunchJournal, receipt: Any, group_id: int) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        result = {
            key: receipt[key] for key in ("name", "status", "marker", "server_id", "action_id")
        }
        result["group_id"] = group_id
        result["accepted"] = None if receipt["accepted"] is None else bool(receipt["accepted"])
        is_original = journal.is_original_credential(receipt)
        if receipt["operator_disposition"] is not None and (is_original or journal.is_released(receipt)):
            next_step = "The original launch outcome remains unverified. A later launch requires a fresh paid review."
            if not is_original:
                return journal.released_status(receipt, next_step)
            return {**result, "operator_disposition": journal.summary(receipt)["operator_disposition"], "next_step": next_step}
        if receipt["status"] == "failed" and receipt["resource_missing"]:
            if not is_original:
                raise ImageRecoveryCredentialUnverified()
            if result["accepted"] is False:
                result["next_step"] = "Hetzner did not accept this creation. Request a fresh review."
            return result

        if not is_original and receipt["server_id"] is None:
            raise ImageRecoveryCredentialUnverified()
        client = self._get_image_action_client()
        try:
            server = _find_launch_server(client, receipt["marker"], receipt["server_id"])
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError):
            server = None
        if server is None:
            if not is_original:
                raise ImageRecoveryCredentialUnverified()
            if self._reconcile_grouped_failure(journal, receipt):
                return {**result, "status": "failed", "next_step": "Hetzner reported a failed launch and the server is absent."}
            if receipt["status"] != "success":
                result["status"] = "partial" if receipt["server_id"] is not None else "unknown"
            return result

        in_group = _observe_launch_membership(client, server, group_id)
        if not is_original and not in_group:
            raise ImageRecoveryCredentialUnverified()
        if receipt["server_id"] is None:
            # Names, labels, and memberships can all be copied to a new server.
            # A marker search can show a candidate, but cannot release this claim.
            result.update(observed_server_id=server["id"], observed_name=server["name"])
            return result
        result.update(server_id=server["id"], observed_name=server["name"])
        if in_group:
            journal.settle_verified_launch(receipt, server["id"], group_id)
            result["status"] = "success"
        elif receipt["status"] != "success":
            # The name is useful observation, but the absent membership cannot
            # settle the original launch or authorize a further submission.
            result["status"] = "partial"
        return result

    def _reconcile_grouped_failure(self, journal: GroupedLaunchJournal, receipt: Any) -> bool:
        from hcloud import APIException
        from requests.exceptions import RequestException

        action_id, server_id = receipt["action_id"], receipt["server_id"]
        if receipt["status"] not in {"pending", "unknown", "failed"} or action_id is None or server_id is None:
            return False
        statuses: list[int] = []
        try:
            client = self._get_image_action_client(observe_read_status=statuses.append)
            action = client.request("GET", f"/servers/actions/{action_id}")["action"]
            if self._grouped_create_action_id(action, server_id) != action_id or action.get("status") != "error":
                return False
            absent = self._read_cloud_ack_resource(client, statuses, f"/servers/{server_id}") is None
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError):
            return False
        if absent:
            journal.remember(receipt, {"status": "failed", "_resource_missing": True})
        return absent

    async def list_placement_groups(self) -> list[dict]:
        def read() -> list[dict]:
            return _list_placement_rows(self._get_image_action_client(), "placement_groups", _group_view)

        return await asyncio.to_thread(read)

    async def get_placement_group(self, group_id: int) -> dict:
        _positive_id(group_id, "Placement group")

        def read() -> dict:
            client = self._get_image_action_client()
            group = _group_view(_group(client, group_id))
            group["members"] = [_server(client, server_id) for server_id in group["server_ids"]]
            if any(member["placement_group_id"] != group_id for member in group["members"]):
                raise ValueError("Placement group membership changed while loading. Refresh and try again.")
            return group

        return await asyncio.to_thread(read)

    async def get_placement_group_server(self, identifier: int | str) -> dict:
        def read() -> dict:
            client = self._get_image_action_client()
            if isinstance(identifier, str):
                rows = _list_placement_rows(client, "servers", _server_view, name=identifier)
                matches = [row for row in rows if row["name"] == identifier]
                if len(matches) != 1:
                    raise ValueError("No unique server with that name in this Hetzner project.")
                return matches[0]
            return _server(client, _positive_id(identifier, "Server"))

        return await asyncio.to_thread(read)

    async def list_placement_group_candidates(self, group_id: int) -> list[dict]:
        _positive_id(group_id, "Placement group")

        def read() -> list[dict]:
            client = self._get_image_action_client()
            _group(client, group_id)
            return _list_placement_rows(client, "servers", _server_view)

        return await asyncio.to_thread(read)

    def _placement_group_mac(self, purpose: str, data: dict) -> str:
        endpoint, token = self._get_project_connection()
        message = json.dumps(
            [purpose, _canonical_endpoint(endpoint), data],
            sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        return hmac.digest(token.encode("utf-8"), message, "sha256").hex()

    def placement_group_review_fingerprint(self, preview: dict) -> str:
        payload = {key: value for key, value in preview.items() if key != "verification"}
        return self._placement_group_mac("hetzner-placement-group-review-v1", payload)

    async def prepare_placement_group_action(self, operation: str, **arguments: Any) -> dict:
        args = _arguments(operation, arguments)

        def read() -> dict:
            preview, _ = _review(self._get_image_action_client(), operation, args)
            return {**preview, "verification": self.placement_group_review_fingerprint(preview)}

        return await asyncio.to_thread(read)

    async def apply_placement_group_action(
        self, operation: str, *, expected: dict, **arguments: Any,
    ) -> dict:
        args = _arguments(operation, arguments)
        reviewed = deepcopy(expected)

        def apply() -> dict:
            _verify_placement_mac(reviewed, self.placement_group_review_fingerprint(reviewed))
            statuses: list[int] = []
            read_statuses: list[int] = []
            client = self._get_image_action_client(observe_write_status=statuses.append, observe_read_status=read_statuses.append)
            current, group = _review(client, operation, args)
            current["verification"] = self.placement_group_review_fingerprint(current)
            if current != reviewed:
                raise ValueError("The placement group or server changed. Review it again.")
            return self._submit_placement_group_action(client, current, group, statuses, read_statuses)

        return await asyncio.to_thread(apply)

    def _submit_placement_group_action(
        self, client: Any, preview: dict, group: Any, statuses: list[int], read_statuses: list[int],
    ) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        from servonaut.services.hetzner_service import _connection_failed_before_send

        operation, args = preview["operation"], preview["arguments"]
        receipt = {
            "operation": operation, "arguments": args, "group_id": args.get("group_id"),
            "action_id": None, "status": "unknown", "marker": token_hex(16),
            "reviewed_group": preview["group"], "reviewed_server": preview.get("server"),
        }
        self._audit_placement_receipt(receipt, "submitting")
        try:
            _perform(client, group, receipt)
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError, TimeoutError) as exc:
            if statuses and statuses[-1] in DEFINITE_WRITE_REJECTIONS:
                code = getattr(exc, "code", None)
                if isinstance(code, str) and code in _PLACEMENT_REJECTIONS:
                    receipt.update(status="failed", provider_error_code=code, error=_PLACEMENT_REJECTIONS[code])
                else:
                    receipt.update(status="failed", error=f"Hetzner rejected the request (HTTP {statuses[-1]}).")
            elif not statuses and _connection_failed_before_send(exc):
                receipt.update(status="failed", request_not_sent=True, error="The placement group request was not sent.")
            elif statuses and 200 <= statuses[-1] < 300:
                receipt["response_conflicted"] = True
        if receipt["status"] == "pending":
            _observe_placement_status(client, receipt, read_statuses, read_action=False)
        elif receipt["status"] == "unknown":
            receipt["error"] = "Hetzner did not confirm the outcome. Check status before retrying."
        self._audit_placement_receipt(receipt, receipt["status"])
        if receipt["status"] != "failed":
            self._invalidate_cache()
        return self._seal_placement_receipt(receipt)

    def _audit_placement_receipt(self, receipt: dict, status: str) -> None:
        self._audit(
            f"placement_group_{receipt['operation']}", str(receipt["group_id"] or ""),
            success=status == "success", status=status, group_id=receipt["group_id"],
            action_id=receipt["action_id"], server_id=receipt["arguments"].get("server_id"),
            marker=receipt.get("marker"), resolution=receipt.get("resolution"),
        )

    def _seal_placement_receipt(self, receipt: dict) -> dict:
        proof = self._placement_group_mac("hetzner-placement-group-receipt-v1", receipt)
        return {**receipt, "verification": proof}

    async def get_placement_group_action_status(self, receipt: dict) -> dict:
        supplied = deepcopy(receipt)

        def status() -> dict:
            payload = {key: value for key, value in supplied.items() if key not in _RECEIPT_WRAPPER_FIELDS}
            proof = self._placement_group_mac("hetzner-placement-group-receipt-v1", payload)
            _verify_placement_mac(supplied, proof)
            previous_status = payload["status"]
            if previous_status != "failed":
                read_statuses: list[int] = []
                client = self._get_image_action_client(observe_read_status=read_statuses.append)
                _observe_placement_status(client, payload, read_statuses, read_action=True)
            if payload["status"] != previous_status:
                self._audit_placement_receipt(payload, payload["status"])
            return self._seal_placement_receipt(payload)

        return await asyncio.to_thread(status)


def _verify_placement_mac(supplied: dict, proof: str) -> None:
    claimed = supplied.get("verification")
    if not isinstance(claimed, str) or not claimed.isascii() or not hmac.compare_digest(claimed, proof):
        raise ValueError(
            "This placement group review or receipt does not match the current project connection."
        )


def _pending_launch_message(name: str) -> str:
    return (
        f"Check grouped launch status before retrying with "
        f"`servonaut hetzner placement-groups launch-status {name!r} --account PROJECT` "
        "using the original project."
    )


def _find_launch_server(client: Any, marker: str, known_server_id: int | None) -> dict | None:
    # Scan this credential's inventory without transmitting saved IDs or the marker.
    rows = _list_placement_rows(client, "servers", lambda row: row)
    matches = [row for row in rows if (row.get("labels") or {}).get(GROUPED_LAUNCH_LABEL) == marker]
    if len(matches) != 1:
        return None
    server = _server_view(matches[0])
    if known_server_id is not None and server["id"] != known_server_id:
        return None
    fresh = _raw_server(client, server["id"])
    if (fresh.get("labels") or {}).get(GROUPED_LAUNCH_LABEL) != marker:
        return None
    return _server_view(fresh)


def _observe_launch_membership(client: Any, server: dict, expected_group_id: int) -> bool:
    from hcloud import APIException
    from requests.exceptions import RequestException

    observed_group_id = server["placement_group_id"]
    if observed_group_id != expected_group_id:
        return False
    try:
        group = _group_view(_group(client, observed_group_id))
    except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError):
        return False
    return group["type"] == "spread" and server["id"] in group["server_ids"]


def _perform(client: Any, group: Any, receipt: dict) -> None:
    from hcloud.actions import BoundAction
    from hcloud.servers.domain import Server

    operation, args = receipt["operation"], receipt["arguments"]
    if operation == "create":
        response = client.placement_groups.create(
            name=args["name"], type="spread", labels={_GROUP_REQUEST_LABEL: receipt["marker"]},
        )
        created = _group_view(response.placement_group)
        if created["name"] != args["name"] or created["type"] != "spread":
            raise ValueError("Hetzner returned a different placement group than requested.")
        receipt["group_id"] = created["id"]
        if response.action is not None:
            _record_action(receipt, response.action)
        else:
            receipt["status"] = "success"
    elif operation == "delete":
        if client.placement_groups.delete(group):
            receipt["status"] = "pending"
    elif operation == "add_server":
        # hcloud 2.0 sends the ID as a string. The current API requires an integer.
        response = client.request(
            method="POST", url=f"/servers/{args['server_id']}/actions/add_to_placement_group",
            json={"placement_group": group.id},
        )
        _record_action(receipt, BoundAction(client.actions, response["action"]))
    else:
        action = client.servers.remove_from_placement_group(Server(id=args["server_id"]))
        _record_action(receipt, action)


def _record_action(receipt: dict, action: Any) -> None:
    operation, args = receipt["operation"], receipt["arguments"]
    action_id = _positive_id(action.id, "Action")
    command = _COMMANDS.get(operation, "create_placement_group")
    resources = {
        (resource["type"], _positive_id(resource["id"], "Action resource"))
        for resource in action.resources
    }
    target = (
        ("server", args["server_id"]) if operation in _COMMANDS
        else ("placement_group", receipt["group_id"])
    )
    previous_id = receipt["action_id"]
    if (
        (previous_id is not None and action_id != previous_id)
        or action.command != command
        or target not in resources
        or any(kind == target[0] and ref != target[1] for kind, ref in resources)
        or any(kind == "placement_group" and ref != receipt["group_id"] for kind, ref in resources)
    ):
        raise ValueError("This action does not belong to the reviewed placement group operation.")
    if action.status not in {"success", "running", "error"}:
        raise ValueError("Hetzner reported an unsupported placement group action state.")
    receipt.update(action_id=action_id, action_status=action.status, status="pending")
    if action.status == "error":
        receipt.update(status="failed", error="The Hetzner placement group action failed.")


def _observe_placement_status(client: Any, receipt: dict, read_statuses: list[int], *, read_action: bool) -> None:
    from hcloud import APIException
    from requests.exceptions import RequestException

    prior_status = receipt["status"]
    if prior_status != "unknown":
        receipt.pop("error", None)
    if read_action and receipt["action_id"] and receipt.get("action_status") != "success":
        try:
            actions = client.servers.actions if receipt["operation"] in _COMMANDS else client.actions
            _record_action(receipt, actions.get_by_id(receipt["action_id"]))
        except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError, TimeoutError):
            receipt["error"] = "The Hetzner action could not be verified. Review the observed state."
    try:
        _observe_group(client, receipt, read_statuses)
    except (APIException, RequestException, AttributeError, KeyError, TypeError, ValueError, TimeoutError):
        if receipt["status"] != "failed":
            receipt["error"] = "Hetzner status is unavailable. Check the receipt again."
    if prior_status in {"success", "reconciled"}:
        receipt["status"] = prior_status


def _observe_group(client: Any, receipt: dict, read_statuses: list[int]) -> None:
    from hcloud import APIException

    operation, args = receipt["operation"], receipt["arguments"]
    group_id = receipt["group_id"]
    read_statuses.clear()
    try:
        group = (
            _group(client, group_id) if group_id is not None
            else client.placement_groups.get_by_name(args["name"])
        )
    except APIException as exc:
        if read_statuses != [404] or exc.code != "not_found":
            raise
        group = None
    receipt["observed"] = "absent" if group is None else "group_present"
    if group is None:
        receipt.pop("server", None)
        receipt.pop("observed_group_id", None)
        if operation == "delete":
            if receipt["status"] == "pending":
                receipt.update(status="success", error=None)
            elif _may_reconcile_placement(receipt):
                receipt.update(status="reconciled", resolution="provider_state")
        return
    if operation == "create":
        observed = _group_view(group)
        if group_id is None and (observed["name"] != args["name"] or observed["type"] != "spread"):
            receipt.pop("observed_group_id", None)
            receipt["observed"] = "group_changed"
            return
        receipt["observed_group_id"] = observed["id"]
        if group_id is not None and receipt.get("action_status") == "success":
            receipt.update(status="success", error=None)
        elif (
            _may_reconcile_placement(receipt) and receipt.get("marker")
            and (getattr(group, "labels", None) or {}).get(_GROUP_REQUEST_LABEL) == receipt["marker"]
        ):
            receipt.update(status="reconciled", resolution="provider_state")
    if operation in _COMMANDS:
        server = _server(client, args["server_id"])
        receipt["server"] = server
        listed = server["id"] in _group_view(group)["server_ids"]
        assigned = server["placement_group_id"] == group_id
        if listed == assigned:
            receipt["observed"] = "member_present" if assigned else "member_absent"
            matches = assigned if operation == "add_server" else not assigned
            if matches and receipt.get("action_status") == "success":
                receipt.update(status="success", error=None)
            elif matches and _may_reconcile_placement(receipt) and receipt.get("reviewed_server"):
                receipt.update(status="reconciled", resolution="provider_state")


def _may_reconcile_placement(receipt: dict) -> bool:
    return receipt["status"] == "unknown" and receipt["action_id"] is None and not receipt.get("response_conflicted")
