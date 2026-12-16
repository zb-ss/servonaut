"""Selected-project Storage Box reads, reviewed writes and action reconciliation."""

from __future__ import annotations

import asyncio
import hmac
import json
from typing import Any

from servonaut.services.hetzner_recovery_dispositions import require_no_pending_actions
from servonaut.services.hetzner_storage_box_api import (
    REQUEST_LABEL, STORAGE_BOX_ENDPOINT, STORAGE_BOX_ENDPOINT_ENV, StorageBoxAPI,
    StorageBoxAPIError, box_view, provider_id, snapshot_view, subaccount_view, type_view,
)
from servonaut.services.hetzner_storage_box_journal import (
    StorageBoxJournal, StorageBoxReceiptNotFound, receipt_view, validate_marker,
)
from servonaut.services.hetzner_storage_box_review import (
    BOXES, OPERATIONS, TYPES, box_arguments, box_path, box_target, check_password,
    read_review, require_box_price, snapshots, subaccounts,
)
from servonaut.utils.endpoints import endpoint_or_default
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at, acknowledgement_review, append_acknowledgement_refusal,
    operator_disposition, verify_acknowledgement,
)

_BOX_ACTIONS = {
    "resize": "change_type", "access": "update_access_settings", "protect": "change_protection",
    "password_reset": "reset_password", "snapshot_rollback": "rollback_snapshot",
}
_SUBACCOUNT_ACTIONS = {
    "subaccount_home": "change_home_directory", "subaccount_access": "update_access_settings",
    "subaccount_password_reset": "reset_subaccount_password",
}
_CREATED_NESTED = {"snapshot_create": "snapshot", "subaccount_create": "subaccount"}
_NO_ELIGIBLE_BOX = "No eligible Storage Box receipt could be verified in this project."
_STATUS_MESSAGES = {
    "unknown": "Hetzner did not acknowledge the request. Check the same receipt before trying again.",
    "pending": "Hetzner accepted the request. Check the same receipt to verify completion.",
    "failed": "Hetzner reported that the Storage Box action failed.",
}


class HetznerStorageBoxesOperations:
    """Use the owning Hetzner service's selected account on the Box API."""

    def _storage_box_identity(self) -> tuple[str, str, str]:
        endpoint = endpoint_or_default(STORAGE_BOX_ENDPOINT_ENV, STORAGE_BOX_ENDPOINT)
        token = self.resolve_token()
        scope = hmac.digest(token.encode(), endpoint.encode(), "sha256").hex()
        return endpoint, token, scope

    async def storage_box_review_scope(self) -> str:
        """Identify the active connection for a local review without a provider request."""
        return (await asyncio.to_thread(self._storage_box_identity))[2]

    def _storage_box_connection(self) -> tuple[StorageBoxAPI, StorageBoxJournal]:
        from servonaut.config.manager import CONFIG_DIR
        from servonaut.services.hetzner_service import HetznerSDKMissingError

        endpoint, token, scope = self._storage_box_identity()
        try:
            api = StorageBoxAPI(token, endpoint, self._config.storage_box_request_timeout())
        except ImportError:
            raise HetznerSDKMissingError("hcloud is not installed. Install servonaut[hetzner].") from None
        return api, StorageBoxJournal(CONFIG_DIR / "hetzner-storage-box-recovery", scope, endpoint)

    async def list_storage_boxes(self) -> list[dict]:
        def read() -> list[dict]:
            api, _ = self._storage_box_connection()
            return [box_view(row) for row in api.list(BOXES, "storage_boxes")]

        return await asyncio.to_thread(read)

    async def get_storage_box(self, box_id: int) -> dict:
        def read() -> dict:
            api, _ = self._storage_box_connection()
            return box_view(api.resource(BOXES, "storage_box", box_id))

        return await asyncio.to_thread(read)

    async def list_storage_box_types(self) -> list[dict]:
        def read() -> list[dict]:
            api, _ = self._storage_box_connection()
            return [type_view(row) for row in api.list(TYPES, "storage_box_types")]

        return await asyncio.to_thread(read)

    async def list_storage_box_snapshots(self, box_id: int) -> list[dict]:
        def read() -> list[dict]:
            api, _ = self._storage_box_connection()
            return snapshots(api, box_id)

        return await asyncio.to_thread(read)

    async def list_storage_box_subaccounts(self, box_id: int) -> list[dict]:
        def read() -> list[dict]:
            api, _ = self._storage_box_connection()
            return subaccounts(api, box_id)

        return await asyncio.to_thread(read)

    async def prepare_storage_box_action(
        self, operation: str, *, marker: str | None = None, **arguments: Any,
    ) -> dict:
        args = box_arguments(operation, arguments)
        validate_marker(marker)

        def prepare() -> dict:
            api, journal = self._storage_box_connection()
            if marker is None:
                return journal.prepare(read_review(api, operation, args))
            row = journal.find(operation, box_target(operation, args), marker, prepared=True)
            review = json.loads(row["review"])
            if review["arguments"] != args:
                raise ValueError("The Storage Box receipt belongs to different reviewed arguments.")
            return {**review, "marker": marker}

        return await asyncio.to_thread(prepare)

    async def apply_storage_box_action(
        self, operation: str, *, expected: dict, password: str | None = None, **arguments: Any,
    ) -> dict:
        args = box_arguments(operation, arguments)
        marker = expected.get("marker")
        if marker is None:
            raise ValueError("A reviewed Storage Box confirmation is required.")
        validate_marker(marker)
        return await asyncio.to_thread(self._submit_storage_box, operation, args, expected, marker, password)

    def _submit_storage_box(
        self, operation: str, args: dict, expected: dict, marker: str, password: str | None,
    ) -> dict:
        api, journal = self._storage_box_connection()
        target = box_target(operation, args)
        row = journal.find(operation, target, marker, prepared=True)
        review = json.loads(row["review"])
        if {**review, "marker": marker} != expected or review["arguments"] != args:
            raise ValueError("The request differs from the confirmed Storage Box review.")
        if row["status"] != "prepared":
            return self._read_storage_box_status(api, journal, operation, target, marker)
        require_box_price(review)
        check_password(operation, password)
        with journal.submission_lock(row) as acquired:
            if not acquired:
                raise ValueError("This Storage Box submission is still in progress. Check its status again.")
            current = journal.find(operation, target, marker, prepared=True)
            if current["status"] == "prepared":
                saved = {key: value for key, value in review.items() if key not in {"prior_disposition", "recovery_warning"}}
                if read_review(api, operation, args) != saved:
                    raise ValueError("The Storage Box, price or expected impact changed. Request a fresh review.")
                if journal.claim(current):
                    self._send_storage_box_write(api, journal, current, review, password)
        return self._read_storage_box_status(api, journal, operation, target, marker)

    def _send_storage_box_write(
        self, api: StorageBoxAPI, journal: StorageBoxJournal, row: Any, review: dict, password: str | None,
    ) -> None:
        operation, target, marker = review["operation"], review["target"], row["marker"]
        method, path, body, command = _wire_request(review, password, marker)
        self._audit(f"storage_box_{operation}", target, success=False, status="submitting", marker=marker)
        not_sent = False

        def observe_not_sent() -> None:
            nonlocal not_sent
            not_sent = True

        try:
            response = api.request(
                method, path, body=body,
                accepted=lambda: journal.remember(row, {"status": "pending", "accepted": True}),
                not_sent=observe_not_sent,
            )
            evidence = _capture_submission(review, response, command)
        except StorageBoxAPIError as exc:
            current = journal.find(operation, target, marker)
            evidence = {"status": current["status"], "error": _STATUS_MESSAGES[current["status"]]}
            if not_sent:
                evidence = {"status": "not_sent", "accepted": False,
                            "error": "The connection failed before the Storage Box request was sent. Request a fresh review."}
            elif exc.refused:
                evidence = {"status": "failed", "accepted": False, "error": str(exc)}
        except (KeyError, TypeError, ValueError):
            evidence = {"status": "pending", "error": _STATUS_MESSAGES["pending"]}
        journal.remember(row, evidence)

    async def get_storage_box_action_status(
        self, operation: str, target: int | str, *, marker: str | None = None,
    ) -> dict:
        if not isinstance(operation, str) or operation not in OPERATIONS:
            raise ValueError("Choose a supported Storage Box receipt operation.")
        if operation != "create":
            if isinstance(target, str) and target.isascii() and target.isdecimal():
                target = int(target)
            target = str(provider_id(target))
        elif not isinstance(target, str) or not target.strip():
            raise ValueError("Enter the original Storage Box name.")
        validate_marker(marker)

        def read() -> dict:
            api, journal = self._storage_box_connection()
            return self._read_storage_box_status(api, journal, operation, target, marker)

        return await asyncio.to_thread(read)

    async def list_pending_storage_box_actions(self) -> list[dict]:
        def read() -> list[dict]:
            _, journal = self._storage_box_connection()
            return journal.pending()

        return await asyncio.to_thread(read)

    async def prepare_storage_box_acknowledgement(self, operation: str, target: str, marker: str) -> dict:
        def prepare() -> dict:
            api, journal = self._storage_box_connection()
            row = journal.acknowledgement_receipt(operation, target, marker)
            with journal.submission_lock(row) as acquired:
                if not acquired:
                    raise ValueError(
                        "The original Storage Box submission is still in progress."
                        if journal.has_original_credential(row) else _NO_ELIGIBLE_BOX,
                    )
                row = journal.acknowledgement_receipt(operation, target, marker)
                return self._storage_box_acknowledgement_review(
                    api, row, journal.credential, journal.has_original_credential(row),
                )

        return await asyncio.to_thread(prepare)

    async def acknowledge_storage_box_action(self, expected: dict, confirmation: str, *, surface: str) -> dict:
        from servonaut.services.hetzner_service import HetznerError

        def apply() -> dict:
            prepared_at = acknowledgement_prepared_at(expected)
            api, journal = self._storage_box_connection()
            row = journal.acknowledgement_receipt(expected["operation"], expected["target"], expected["marker"])

            def recheck(current: Any, original: bool) -> dict:
                fresh = self._storage_box_acknowledgement_review(
                    api, current, journal.credential, original, prepared_at=prepared_at,
                )
                verify_acknowledgement(expected, fresh, confirmation)
                arguments = json.loads(current["review"])["arguments"]
                ids = [current[key] for key in ("box_id", "action_id", "resource_id") if current[key] is not None]
                ids.extend(arguments[key] for key in ("snapshot_id", "subaccount_id") if key in arguments)
                disposition = operator_disposition(
                    fresh, receipt_view(current), surface=surface, provider_ids=list(dict.fromkeys(ids)),
                )
                observed = fresh["overview"]["current_resource"]
                if action := fresh["overview"]["recorded_action"]:
                    disposition["observed_action_status"] = action["action_status"]
                if observed is not None:
                    if current["box_id"] is None:
                        disposition.update(observed_box_id=observed["id"], observed_ids=[observed["id"]])
                    elif current["resource_id"] is None and (child := _CREATED_NESTED.get(current["operation"])):
                        if (candidate := observed[child]) is not None:
                            disposition["observed_ids"] = [candidate["id"]]
                return disposition

            with journal.submission_lock(row) as acquired:
                if not acquired:
                    raise ValueError(
                        "The original Storage Box submission is still in progress."
                        if journal.has_original_credential(row) else _NO_ELIGIBLE_BOX,
                    )
                disposition = journal.acknowledge(
                    row, recheck, audit_path=self._config.audit_path,
                    verify_current=lambda: acknowledgement_prepared_at(expected),
                )
            return {**receipt_view(row), "operator_disposition": disposition}

        try:
            return await asyncio.to_thread(apply)
        except (ValueError, HetznerError):
            operation = expected.get("operation") if isinstance(expected, dict) else None
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="storage-boxes",
                operation=operation if isinstance(operation, str) and operation in OPERATIONS else None,
                surface=surface if isinstance(surface, str) and surface in ("cli", "tui") else None,
            )
            raise

    def _storage_box_acknowledgement_review(
        self, api: StorageBoxAPI, row: Any, credential: str, original: bool, *, prepared_at: float | None = None,
    ) -> dict:
        review = json.loads(row["review"])
        if row["status"] not in {"unknown", "pending"} or row["operator_disposition"] is not None:
            raise ValueError(_NO_ELIGIBLE_BOX)
        try:
            action = _storage_box_acknowledgement_action(api, row, review)
            direct_create = row["accepted"] and (
                (row["operation"] == "create" and row["box_id"] is not None)
                or (row["operation"] in _CREATED_NESTED and row["resource_id"] is not None)
            )
            evidence, proof = _storage_box_acknowledgement_evidence(
                api, row, review, original=original, allow_absence=action is not None or direct_create,
            )
            _require_no_box_actions(api, evidence["id"] if evidence is not None else None)
            if original and _storage_box_can_reconcile(api, row, review, action):
                raise ValueError("Check the confirmed Storage Box state using the original receipt.")
        except (StorageBoxAPIError, ValueError, KeyError, TypeError):
            raise ValueError(_NO_ELIGIBLE_BOX) from None
        candidate = evidence if row["operation"] == "create" else (
            evidence.get(_CREATED_NESTED.get(row["operation"])) if evidence else None
        )
        return acknowledgement_review(
            family="storage-boxes", account=self._config.label.strip() or "hetzner", operation=row["operation"],
            target=row["target"], marker=row["marker"], receipt=dict(row),
            proof_mode=proof,
            evidence={"resource": evidence, "recorded_action": action}, credential=credential, prepared_at=prepared_at,
            overview={"arguments": review["arguments"], "reviewed_pricing": review.get("pricing"),
                      "reviewed_impact": review.get("impact"), "current_resource": evidence, "recorded_action": action},
            confirmation_suffix=f"observed-{candidate['id']}" if candidate else None,
        )

    def _read_storage_box_status(
        self, api: StorageBoxAPI, journal: StorageBoxJournal, operation: str,
        target: str, marker: str | None,
    ) -> dict:
        try:
            row = journal.find(operation, target, marker)
        except StorageBoxReceiptNotFound:
            if marker is None:
                raise
            return _disposed_box_status(api, journal.find_disposed(operation, target, marker))
        if row["operator_disposition"] is not None:
            return receipt_view(row)
        if row["status"] in {"unknown", "pending"}:
            with journal.submission_lock(row) as acquired:
                if not acquired:
                    return {**receipt_view(row), "error": "The original Storage Box submission is still in progress."}
                row = journal.find(operation, target, row["marker"])
                return self._read_storage_box_provider_status(api, journal, row)
        return self._read_storage_box_provider_status(api, journal, row)

    def _read_storage_box_provider_status(self, api: StorageBoxAPI, journal: StorageBoxJournal, row: Any) -> dict:
        result = receipt_view(row)
        if result.get("operator_disposition"):
            return result
        if result["status"] in {"failed", "success", "not_sent", "observed_absent", "observed_state"} and not row["blocked"]:
            return result
        review = json.loads(row["review"])
        try:
            verified = _observe_status(api, review, result)
        except (StorageBoxAPIError, KeyError, TypeError, ValueError):
            result["error"] = "Could not verify the Storage Box state. Check the same receipt again."
        else:
            if verified:
                journal.remember(row, result)
        self._audit(
            f"storage_box_{row['operation']}_status", row["target"], success=result["status"] == "success",
            status=result["status"], marker=result["marker"], action_id=result["action_id"],
            **({"observed_result": result["observed_result"]} if "observed_result" in result else {}),
        )
        return {key: value for key, value in result.items() if key != "blocked"}


def _disposed_box_status(api: StorageBoxAPI, row: Any) -> dict:
    if row is None:
        raise StorageBoxReceiptNotFound()
    try:
        observed, _ = _storage_box_acknowledgement_evidence(api, row, json.loads(row["review"]), original=False)
        disposition = json.loads(row["operator_disposition"])
        if (observed_id := disposition.get("observed_box_id")) is not None and observed["id"] != observed_id:
            raise StorageBoxReceiptNotFound()
        if (child := _CREATED_NESTED.get(row["operation"])) and disposition.get("observed_ids"):
            if observed[child]["id"] not in disposition["observed_ids"]:
                raise StorageBoxReceiptNotFound()
    except (StorageBoxAPIError, ValueError, KeyError, TypeError):
        raise StorageBoxReceiptNotFound() from None
    return receipt_view(row)


def _wire_request(review: dict, password: str | None, marker: str) -> tuple[str, str, dict | None, str | None]:
    operation, args = review["operation"], review["arguments"]
    if operation == "create":
        body = {"name": args["name"], "storage_box_type": review["pricing"]["type"],
                "location": args["location"], "password": password, "labels": {REQUEST_LABEL: marker}}
        if "access_settings" in args:
            body["access_settings"] = args["access_settings"]
        return "POST", BOXES, body, "create"
    path = box_path(args["box_id"])
    if operation == "delete":
        return "DELETE", path, None, "delete"
    if operation in _BOX_ACTIONS:
        command = _BOX_ACTIONS[operation]
        bodies = {
            "resize": {"storage_box_type": (review.get("pricing") or {}).get("type")},
            "access": args.get("access_settings"),
            "protect": {"delete": args.get("delete")},
            "password_reset": {"password": password},
            "snapshot_rollback": {"snapshot": (review.get("snapshot") or {}).get("name")},
        }
        return "POST", f"{path}/actions/{command}", bodies[operation], command
    if operation == "snapshot_schedule":
        body = args["schedule"]
        command = "disable_snapshot_plan" if body is None else "enable_snapshot_plan"
        return "POST", f"{path}/actions/{command}", body, command
    if operation == "snapshot_create":
        body = {"labels": {REQUEST_LABEL: marker}}
        if "description" in args:
            body["description"] = args["description"]
        return "POST", f"{path}/snapshots", body, "create_snapshot"
    if operation == "snapshot_delete":
        return "DELETE", f"{path}/snapshots/{args['snapshot_id']}", None, "delete_snapshot"
    path = f"{path}/subaccounts"
    if operation == "subaccount_create":
        body = {key: args[key] for key in ("home_directory", "name", "description", "access_settings") if key in args}
        return "POST", path, {**body, "password": password, "labels": {REQUEST_LABEL: marker}}, "create_subaccount"
    path = f"{path}/{args['subaccount_id']}"
    if operation == "subaccount_delete":
        return "DELETE", path, None, "delete_subaccount"
    if operation == "subaccount_edit":
        return "PUT", path, {key: args[key] for key in ("name", "description") if key in args}, None
    command = _SUBACCOUNT_ACTIONS[operation]
    body = {"home_directory": args["home_directory"]} if operation == "subaccount_home" else (
        {"password": password} if operation == "subaccount_password_reset" else args["access_settings"]
    )
    return "POST", f"{path}/actions/{command}", body, command


def _action_ids(action: dict, command: str, box_id: int | None, child: str | None, child_id: int | None) -> tuple[int, int, int | None]:
    if action["command"] != command or action["status"] not in {"running", "success", "error"}:
        raise ValueError("Hetzner returned an action for a different Storage Box request.")
    resources = action["resources"]
    expected = {"storage_box": box_id}
    child_type = f"storage_box_{child}"
    if child is not None:
        expected[child_type] = child_id
    if not isinstance(resources, list) or len(resources) != len(expected):
        raise ValueError("Hetzner returned an action with unreviewed or missing resources.")
    links: dict[str, int] = {}
    for resource in resources:
        kind = resource.get("type") if isinstance(resource, dict) else None
        if not isinstance(kind, str) or kind not in expected or kind in links:
            raise ValueError("Hetzner returned an action with unreviewed or duplicate resources.")
        identity = provider_id(resource.get("id"))
        if expected[kind] not in (None, identity):
            raise ValueError("Hetzner returned an action for a different Storage Box or child resource.")
        links[kind] = identity
    return provider_id(action["id"]), links["storage_box"], links.get(child_type)


def _reviewed_child(review: dict) -> str | None:
    args = review["arguments"]
    return _CREATED_NESTED.get(review["operation"]) or (
        "snapshot" if "snapshot_id" in args else "subaccount" if "subaccount_id" in args else None
    )


def _capture_submission(review: dict, response: dict, command: str | None) -> dict:
    operation, args = review["operation"], review["arguments"]
    result = {"status": "pending", "accepted": True, "box_id": args.get("box_id")}
    nested = _CREATED_NESTED.get(operation)
    child = _reviewed_child(review)
    child_id = args.get(f"{child}_id")
    if operation == "create" and isinstance(response.get("storage_box"), dict):
        result["box_id"] = _optional_id(response["storage_box"].get("id"))
    if nested and isinstance(response.get(nested), dict):
        raw = response[nested]
        if raw.get("storage_box") is not None:
            if provider_id(raw["storage_box"]) != result["box_id"]:
                raise ValueError("Hetzner returned a child resource from a different Storage Box.")
            child_id = _optional_id(raw.get("id"))
            result["resource_id"] = child_id
    if command is None:
        returned = response.get("subaccount") or {}
        if returned.get("id") != child_id or returned.get("storage_box") != result["box_id"]:
            result["error"] = _STATUS_MESSAGES["pending"]
        return result
    try:
        action_id, box_id, resource_id = _action_ids(
            response["action"], command, result["box_id"], child, child_id,
        )
    except (KeyError, TypeError, ValueError):
        result["error"] = _STATUS_MESSAGES["pending"]
    else:
        result.update(box_id=box_id, action_id=action_id, resource_id=resource_id)
    return result


def _optional_id(value: Any) -> int | None:
    try:
        return provider_id(value)
    except ValueError:
        return None


def _observe_status(api: StorageBoxAPI, review: dict, result: dict) -> bool:
    operation = review["operation"]
    _, _, _, command = _wire_request(review, None, result["marker"])
    if result["accepted"] is not True or (command is not None and result["action_id"] is None):
        disposition = "pending" if result["accepted"] is True else "unknown"
        result["error"] = result["error"] or _STATUS_MESSAGES[disposition]
        if _observe_unresolved_resource(api, review, result) and result["action_id"] is None:
            result["observed_result"] = "expected_state"
            if operation in {"delete", "snapshot_delete", "subaccount_delete"}:
                result.update(status="observed_absent", observed="absent", error=None)
                return True
            if result["accepted"] is True:
                _require_no_box_actions(api, result["box_id"])
                result.update(status="observed_state", error=None)
                return True
        return False
    if command is not None:
        action = _present(api, f"{BOXES}/actions", "action", result["action_id"])
        if action is None:
            return _observe_expired_delete(api, review, result)
        child = _reviewed_child(review)
        _action_ids(action, command, result["box_id"], child, result["resource_id"])
        if action["status"] == "error":
            box_id = result["box_id"]
            blocked = operation == "create" and (
                box_id is None or _present(api, BOXES, "storage_box", box_id) is not None
            )
            result.update(status="failed", error=_STATUS_MESSAGES["failed"], blocked=blocked)
            if blocked:
                result["requires_reconciliation"] = True
            else:
                result.pop("requires_reconciliation", None)
            return True
        if action["status"] != "success":
            return False
    if _change_visible(api, review, result):
        result.update(status="success", error=None)
    else:
        result["error"] = _STATUS_MESSAGES["pending"]
    return True


def _observe_expired_delete(api: StorageBoxAPI, review: dict, result: dict) -> bool:
    if review["operation"] not in {"delete", "snapshot_delete", "subaccount_delete"}:
        return False
    if not _observe_unresolved_resource(api, review, result):
        return False
    _require_no_box_actions(api, result["box"]["id"] if result["box"] is not None else None)
    result.update(status="observed_absent", observed="absent", observed_result="expected_state", error=None)
    return True


def _present(api: StorageBoxAPI, path: str, key: str, identity: int, *, box_id: int | None = None) -> dict | None:
    try:
        return api.resource(path, key, identity, box_id=box_id)
    except StorageBoxAPIError as exc:
        if exc.status != 404 or not exc.refused:
            raise
        return None


def _marker_matches(raw: dict, marker: str) -> bool:
    labels = raw.get("labels")
    return isinstance(labels, dict) and labels.get(REQUEST_LABEL) == marker


def _marked_resource(api: StorageBoxAPI, path: str, collection: str, marker: str, *, strict: bool = False) -> dict | None:
    rows = api.list(path, collection, label_selector=f"{REQUEST_LABEL}={marker}")
    matches = [raw for raw in rows if _marker_matches(raw, marker)]
    if strict and (len(matches) != len(rows) or len(matches) > 1):
        raise ValueError("Hetzner returned an ambiguous Storage Box marker listing.")
    return matches[0] if len(matches) == 1 else None


def _child_view(raw: dict, child: str, box_id: int) -> dict:
    return snapshot_view(raw, box_id) if child == "snapshot" else subaccount_view(raw, box_id)


def _observe_unresolved_resource(api: StorageBoxAPI, review: dict, result: dict) -> bool:
    box_id, marker = result["box_id"], result["marker"]
    operation, args, before = review["operation"], review["arguments"], review["box"]
    if box_id is None:
        candidate = _marked_resource(api, BOXES, "storage_boxes", marker)
        if candidate is not None:
            result["observed_box"] = box_view(candidate)
        return False
    raw = _present(api, BOXES, "storage_box", box_id)
    if raw is None:
        return operation == "delete" and bool(before) and before["delete_protected"] is False
    box = result["box"] = box_view(raw)
    same_box = bool(before) and (
        box["status"] == "active" and box["id"] == before["id"] == args["box_id"]
        and bool(before["location"]) and box["location"] == before["location"]
        and bool(before["created"]) and box["created"] == before["created"]
    )
    child = _reviewed_child(review)
    if child is None:
        return same_box and _box_change_observed(operation, args, before, box, raw)
    path = f"{box_path(box_id)}/{child}s"
    child_id = result["resource_id"] or review["arguments"].get(f"{child}_id")
    if child_id is not None:
        raw = _present(api, path, child, child_id, box_id=box_id)
        if raw is not None:
            result["resource"] = _child_view(raw, child, box_id)
        return same_box and _box_child_change_observed(operation, args, review[child], result.get("resource"))
    elif review["operation"] in _CREATED_NESTED:
        candidate = _marked_resource(api, path, f"{child}s", marker)
        if candidate is not None:
            result["observed_resource"] = _child_view(candidate, child, box_id)
    return False


def _box_change_observed(operation: str, args: dict, before: dict, box: dict, raw: dict) -> bool:
    if operation == "resize":
        return before["type_id"] != args["type_id"] == box["type_id"]
    if operation == "protect":
        return (type(before["delete_protected"]) is bool and before["delete_protected"] != args["delete"]
                and box["delete_protected"] is args["delete"])
    if operation == "access":
        return _known_change(before["access_settings"], box["access_settings"], args["access_settings"])
    if operation == "snapshot_schedule":
        return ("snapshot_plan" in raw and (raw["snapshot_plan"] is None or isinstance(raw["snapshot_plan"], dict))
                and before["snapshot_plan"] != args["schedule"] == box["snapshot_plan"])
    return False


def _box_child_change_observed(operation: str, args: dict, before: dict | None, child: dict | None) -> bool:
    if before is None:
        return False
    if operation in {"snapshot_delete", "subaccount_delete"}:
        return child is None
    if child is None or not before["created"] or child["created"] != before["created"]:
        return False
    if operation == "subaccount_access":
        return _known_change(before["access_settings"], child["access_settings"], args["access_settings"])
    if operation in {"subaccount_edit", "subaccount_home"}:
        expected = {key: args[key] for key in ("name", "description", "home_directory") if key in args}
        return _known_change(before, child, expected)
    return False


def _known_change(before: dict, after: dict, expected: dict) -> bool:
    return (all(before.get(key) is not None for key in expected) and not _matches_subset(before, expected)
            and _matches_subset(after, expected))


def _require_no_box_actions(api: StorageBoxAPI, box_id: int | None) -> None:
    path = box_path(box_id) if box_id is not None else BOXES
    require_no_pending_actions(lambda page: api.request("GET", f"{path}/actions", status=["running"], page=page))


def _storage_box_acknowledgement_action(api: StorageBoxAPI, row: Any, review: dict) -> dict | None:
    action_id = row["action_id"]
    if action_id is None:
        return None
    action = _present(api, f"{BOXES}/actions", "action", action_id)
    if action is None:
        return {"action_id": action_id, "action_status": "not_found"}
    _, _, _, command = _wire_request(review, None, row["marker"])
    _action_ids(action, command, row["box_id"], _reviewed_child(review), row["resource_id"])
    if action["status"] in {"running", "error"}:
        raise ValueError("Check the recorded action using the original receipt.")
    return {"action_id": action_id, "action_status": action["status"]}


def _storage_box_can_reconcile(api: StorageBoxAPI, row: Any, review: dict, action: dict | None) -> bool:
    if not row["accepted"]:
        return False
    if action is not None:
        if action["action_status"] == "success":
            return _change_visible(api, review, receipt_view(row))
        return _observe_expired_delete(api, review, receipt_view(row))
    return _observe_unresolved_resource(api, review, receipt_view(row))


def _storage_box_acknowledgement_evidence(
    api: StorageBoxAPI, row: Any, review: dict, *, original: bool, allow_absence: bool = False,
) -> tuple[dict | None, str]:
    operation = review["operation"]
    credential = "original" if original else "rotated"
    if operation == "create":
        return _marked_box_creation(api, row, review, original=original, allow_absence=allow_absence)
    try:
        box = _storage_box_acknowledgement_state(api, review, row["box_id"])
    except StorageBoxAPIError as exc:
        if original and allow_absence and exc.status == 404 and exc.refused:
            return None, "original_exact_resource_absent"
        raise
    child = _CREATED_NESTED.get(operation)
    if child is None:
        return box, f"{credential}_exact_resource"
    candidate, proof = _marked_child_creation(
        api, row, review, child, original=original, allow_absence=allow_absence,
    )
    box[child] = candidate
    return box, proof


def _marked_box_creation(
    api: StorageBoxAPI, row: Any, review: dict, *, original: bool, allow_absence: bool,
) -> tuple[dict | None, str]:
    marked = _marked_resource(api, BOXES, "storage_boxes", row["marker"], strict=True)
    box_id = row["box_id"]
    if marked is None and original and box_id is None:
        return None, "original_empty_marker_inventory"
    if marked is None and original and allow_absence:
        raw = _present(api, BOXES, "storage_box", box_id)
        if raw is None:
            return None, "original_exact_resource_absent"
        proof = "original_recorded_create_resource"
    elif marked is None or box_id not in (None, marked["id"]):
        raise ValueError("The marked Storage Box could not be verified.")
    else:
        raw = api.resource(BOXES, "storage_box", marked["id"])
        if not _marker_matches(raw, row["marker"]):
            raise ValueError("The marked Storage Box could not be verified.")
        proof = "original_marker_bound_create" if original else "rotated_marker_bound_create"
    box = box_view(raw)
    args = review["arguments"]
    if (box["status"] not in {"active", "initializing"} or not box["created"]
            or box["location"] != args["location"] or box["type_id"] is None
            or (not original and box["type_id"] != args["type_id"])):
        raise ValueError("The marked Storage Box could not be verified.")
    if marked is None and row["action_id"] is None and (box["name"], box["type_id"]) != (args["name"], args["type_id"]):
        raise ValueError("The recorded Storage Box could not be verified.")
    return {field: box[field] for field in ("id", "name", "created", "location", "type_id", "status", "access_settings")}, proof


def _marked_child_creation(
    api: StorageBoxAPI, row: Any, review: dict, child: str, *, original: bool, allow_absence: bool,
) -> tuple[dict | None, str]:
    box_id = row["box_id"]
    path = f"{box_path(box_id)}/{child}s"
    marked = _marked_resource(api, path, f"{child}s", row["marker"], strict=True)
    child_id = row["resource_id"]
    if marked is None and original and child_id is None:
        return None, "original_empty_marker_inventory"
    if marked is None and original and allow_absence:
        raw = _present(api, path, child, child_id, box_id=box_id)
        if raw is None:
            return None, "original_exact_resource_absent"
        proof = "original_recorded_create_resource"
    elif marked is None or child_id not in (None, marked["id"]):
        raise ValueError("The marked Storage Box child could not be verified.")
    else:
        raw = api.resource(path, child, marked["id"], box_id=box_id)
        if not _marker_matches(raw, row["marker"]):
            raise ValueError("The marked Storage Box child could not be verified.")
        proof = "original_marker_bound_create" if original else "rotated_marker_bound_create"
    candidate = _child_view(raw, child, box_id)
    if (not candidate["created"]
            or (child == "snapshot" and candidate["is_automatic"] is not False)
            or (not original and child == "subaccount"
                and candidate["home_directory"] != review["arguments"]["home_directory"])):
        raise ValueError("The marked Storage Box child could not be verified.")
    if (marked is None and row["action_id"] is None
            and not _nested_create_state_matches(candidate, child, review["arguments"])):
        raise ValueError("The recorded Storage Box child could not be verified.")
    return {key: value for key, value in candidate.items() if not key.endswith("_bytes")}, proof


def _storage_box_acknowledgement_state(api: StorageBoxAPI, review: dict, box_id: int) -> dict:
    raw = api.resource(BOXES, "storage_box", box_id)
    box = box_view(raw)
    before, operation, args = review["box"], review["operation"], review["arguments"]
    if (not before or box["status"] != "active" or not before["created"] or not before["location"]
            or any(box[field] != before[field] for field in ("id", "created", "location"))):
        raise ValueError("The Storage Box identity changed.")
    state = {field: box[field] for field in ("id", "created", "location", "type_id", "status", "name",
                                             "delete_protected", "access_settings", "snapshot_plan")}
    if operation == "delete" and type(box["delete_protected"]) is not bool:
        raise ValueError("The Storage Box protection is unknown.")
    if operation == "resize" and box["type_id"] is None:
        raise ValueError("The current Storage Box type is unknown.")
    fields = {"resize": "type_id", "protect": "delete_protected", "access": "access_settings",
              "snapshot_schedule": "snapshot_plan"}
    if field := fields.get(operation):
        if operation == "protect" and any(type(row[field]) is not bool for row in (box, before)):
            raise ValueError("The Storage Box protection is unknown.")
        if operation == "access" and any(
            type(row[field].get(key)) is not bool for row in (box, before) for key in args["access_settings"]
        ):
            raise ValueError("The Storage Box access settings are unknown.")
        if operation == "snapshot_schedule" and (
            "snapshot_plan" not in raw or (raw["snapshot_plan"] is not None and not box["snapshot_plan"])
        ):
            raise ValueError("The Storage Box snapshot plan is unknown.")
    if (child := _reviewed_child(review)) and operation not in _CREATED_NESTED:
        saved = review.get(child)
        if not saved or not saved["created"]:
            raise ValueError("The original Storage Box child is unknown.")
        raw_child = api.resource(f"{box_path(box_id)}/{child}s", child, saved["id"], box_id=box_id)
        current = _child_view(raw_child, child, box_id)
        if current["created"] != saved["created"]:
            raise ValueError("The Storage Box child identity changed.")
        reported = {key: current[key] for key in current if not key.endswith("_bytes")}
        old = {key: saved[key] for key in reported}
        if operation == "subaccount_access" and any(
            type(item["access_settings"].get(key)) is not bool for item in (reported, old) for key in args["access_settings"]
        ):
            raise ValueError("The Storage Box subaccount access settings are unknown.")
        state[child] = reported
    if operation == "snapshot_rollback":
        state["snapshots"] = sorted((row["id"], row["created"]) for row in snapshots(api, box_id))
    return state


def _change_visible(api: StorageBoxAPI, review: dict, result: dict) -> bool:
    operation, args = review["operation"], review["arguments"]
    box_id = result["box_id"]
    if box_id is None:
        return False
    raw = _present(api, BOXES, "storage_box", box_id)
    if operation == "delete":
        return raw is None
    if raw is None:
        return False
    box = box_view(raw)
    result["box"] = box
    if operation == "create":
        return (
            box["status"] == "active" and box["name"] == args["name"] and box["type_id"] == args["type_id"]
            and box["location"] == args["location"] and _marker_matches(raw, result["marker"])
            and _matches_subset(box["access_settings"], args.get("access_settings", {}))
        )
    if operation == "resize":
        return box["type_id"] == args["type_id"] and box["status"] == "active"
    if operation == "protect":
        return box["delete_protected"] is args["delete"]
    if operation == "access":
        return _matches_subset(box["access_settings"], args["access_settings"])
    if operation == "snapshot_schedule":
        return box["snapshot_plan"] == args["schedule"]
    if operation in {"password_reset", "subaccount_password_reset"}:
        return True  # The bound provider action confirms the change without a data-plane login.
    if operation == "snapshot_rollback":
        remaining = {row["id"] for row in snapshots(api, box_id)}
        discarded = {row["id"] for row in review["impact"]["newer_snapshots"]}
        return args["snapshot_id"] in remaining and remaining.isdisjoint(discarded)
    return _nested_change_visible(api, review, result, box_id)


def _nested_change_visible(api: StorageBoxAPI, review: dict, result: dict, box_id: int) -> bool:
    operation, args = review["operation"], review["arguments"]
    child = "snapshot" if operation.startswith("snapshot_") else "subaccount"
    identity = result["resource_id"] or args.get(f"{child}_id")
    if identity is None:
        return False
    raw = _present(api, f"{box_path(box_id)}/{child}s", child, identity, box_id=box_id)
    if operation.endswith("_delete"):
        return raw is None
    if raw is None:
        return False
    if operation in _CREATED_NESTED:
        record = _child_view(raw, child, box_id)
        result["resource"] = record
        return _marker_matches(raw, result["marker"]) and _nested_create_state_matches(record, child, args)
    account = subaccount_view(raw, box_id)
    if operation == "subaccount_access":
        return _matches_subset(account["access_settings"], args["access_settings"])
    return _matches_subset(account, {key: args[key] for key in ("name", "description", "home_directory") if key in args})


def _nested_create_state_matches(record: dict, child: str, args: dict) -> bool:
    if child == "snapshot":
        return record["is_automatic"] is False and _matches_subset(
            record, {key: args[key] for key in ("description",) if key in args},
        )
    return _matches_subset(record, {
        key: args[key] for key in ("name", "description", "home_directory") if key in args
    }) and _matches_subset(record["access_settings"], args.get("access_settings", {}))


def _matches_subset(actual: dict, expected: dict) -> bool:
    return all(actual.get(key) == value for key, value in expected.items())
