"""Project-scoped Cloud volume operations and recoverable submissions."""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Callable
from typing import Any

from servonaut.services.hetzner_image_recovery import (
    ImageRecoveryCredentialUnverified,
    ImageRecoveryError,
    ImageRecoveryPending,
)
from servonaut.services.hetzner_recovery_dispositions import require_no_pending_actions
from servonaut.services.hetzner_volume_api import (
    VOLUME_MARKER_LABEL,
    positive_id,
    read_volume,
    read_volume_server,
    submit_volume,
    volume_arguments,
    volume_name,
    volume_pricing,
    volume_rows,
    volume_target,
    volume_view,
)
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at, acknowledgement_review, append_acknowledgement_refusal,
    operator_disposition, verify_acknowledgement,
)

_ACTION_COMMANDS = {
    "create": "create_volume", "attach": "attach_volume", "detach": "detach_volume",
    "grow": "resize_volume", "protect": "change_protection",
}
_VOLUME_OPERATIONS = frozenset((*_ACTION_COMMANDS, "rename", "delete"))
_JOURNAL_OPERATION = "volume"
_REJECTED_HTTP_STATUSES = frozenset({400, 401, 403, 404, 405, 409, 412, 415, 422, 423, 429})
_NO_ELIGIBLE_VOLUME = "No eligible volume receipt could be verified in this project."
_VOLUME_NOT_SENT = "The connection failed before the volume request was sent. Request a fresh review."


def _journal_target(operation: str, target: str) -> str:
    return f"name:{target}" if operation == "create" else f"id:{target}"


def _status_target(operation: str, target: str | int) -> str:
    if operation == "create":
        return volume_name(target)
    if not isinstance(operation, str) or operation not in _VOLUME_OPERATIONS:
        raise ValueError("Unknown volume operation.")
    if isinstance(target, str) and target.isascii() and target.isdecimal():
        target = int(target)
    return str(positive_id(target, "Volume ID"))


def _receipt(row: Any) -> dict:
    review = json.loads(row["review"])
    result = {
        **{field: review[field] for field in ("operation", "target", "arguments")},
        **{field: row[field] for field in ("status", "marker", "volume_id", "action_id")},
        "accepted": bool(row["accepted"]) if row["accepted"] is not None else None,
        "volume": None,
    }
    if row["status"] == "failed" and not row["resource_missing"]:
        result["requires_reconciliation"] = True
    if row["action_status"] is not None:
        result["action_status"] = row["action_status"]
    if row["operator_disposition"] is not None:
        result["operator_disposition"] = json.loads(row["operator_disposition"])
    if row["status"] == "observed_absent":
        result.update(observed="absent", observed_result="expected_state")
    elif row["status"] == "observed_state":
        result["observed_result"] = "expected_state"
    elif row["status"] == "not_sent":
        result["error"] = _VOLUME_NOT_SENT
    return result


def _read_or_absent(client: Any, volume_id: int, is_not_found: Callable[[Any], bool]) -> dict | None:
    from hcloud import APIException

    try:
        return read_volume(client, volume_id)
    except APIException as exc:
        if not is_not_found(exc):
            raise
        return None


def _action_links(action: dict, operation: str) -> dict[str, int]:
    allowed = {"volume", "server"} if operation in {"attach", "detach"} else {"volume"}
    resources = action["resources"]
    if not isinstance(resources, list):
        raise ValueError("The volume action does not identify its resources.")
    links: dict[str, int] = {}
    for resource in resources:
        kind = resource.get("type") if isinstance(resource, dict) else None
        if not isinstance(kind, str) or kind not in allowed or kind in links:
            raise ValueError("The volume action includes an unreviewed or duplicate resource.")
        links[kind] = positive_id(resource.get("id"), "Action resource ID")
    return links


def _action_fields(action: dict, review: dict, volume_id: int | None, expected_id: int | None = None) -> dict:
    operation = review["operation"]
    action_id = positive_id(action["id"], "Action ID")
    if (expected_id is not None and expected_id != action_id) or action["command"] != _ACTION_COMMANDS[operation]:
        raise ValueError("The action does not belong to the reviewed volume operation.")
    links = _action_links(action, operation)
    if volume_id is None and operation == "create":
        volume_id = links.get("volume")
    if volume_id is None:
        raise ValueError("The action does not identify the volume.")
    volume = {"volume": volume_id}
    if operation == "detach":
        # The detach response can name only the former server. Its action
        # ID is stored by the authenticated journal at submission time.
        former = {"server": review["volume"]["assignee"]["id"]}
        valid = links in (former, volume, volume | former)
    elif operation == "attach":
        valid = links == {**volume, "server": review["arguments"]["server_id"]}
    else:
        valid = links == volume
    if not valid or action["status"] not in {"running", "success", "error"}:
        raise ValueError("The action does not match the reviewed volume and target.")
    return {"action_id": action_id, "action_status": action["status"], "volume_id": volume_id}


class HetznerVolumesMixin:
    """Use the owning HetznerService's selected project for every network read or write."""

    async def list_volumes(self) -> list[dict]:
        def _list() -> list[dict]:
            return [volume_view(raw) for raw in volume_rows(self._get_image_action_client())]

        return await asyncio.to_thread(_list)

    async def get_volume(self, volume_id: int) -> dict:
        def _read() -> dict:
            return volume_view(read_volume(self._get_image_action_client(), volume_id))

        return await asyncio.to_thread(_read)

    async def get_volume_server(self, identifier: int | str) -> dict:
        def _read() -> dict:
            client = self._get_image_action_client()
            if isinstance(identifier, str):
                if not identifier.strip():
                    raise ValueError("Choose a server in the selected project.")
                if identifier.isascii() and identifier.isdecimal():
                    return read_volume_server(client, int(identifier))
                servers = client.servers.get_all(name=identifier)
                matches = [server.id for server in servers if server.name == identifier]
                if len(matches) != 1:
                    raise ValueError("Server not found by exact name in the selected project.")
                return read_volume_server(client, matches[0])
            return read_volume_server(client, identifier)

        return await asyncio.to_thread(_read)

    async def prepare_volume_action(self, operation: str, *, marker: str | None = None, **arguments: Any) -> dict:
        args = volume_arguments(operation, arguments)
        self._validate_operation_marker(marker)
        return await asyncio.to_thread(self._prepare_volume_review, operation, args, marker)

    def _prepare_volume_review(self, operation: str, args: dict, marker: str | None) -> dict:
        journal = self._project_recovery_journal("volume")
        target = volume_target(operation, args)
        review = None if marker else self._volume_review(self._get_image_action_client(), operation, args, capture_identity=True)
        row = self._volume_journal_call(
            journal.prepare, _JOURNAL_OPERATION, _journal_target(operation, target),
            marker=marker, name=args.get("name"), server_id=args.get("server_id"), image_id=None,
            volume_id=args.get("volume_id"), review=json.dumps(review) if review else None,
            volume_origin_endpoint=self._canonical_project_endpoint(),
        )
        saved = json.loads(row["review"])
        if saved["operation"] != operation or saved["arguments"] != args:
            raise ValueError("The marker belongs to a different reviewed volume request.")
        if row["status"] == "prepared":
            _require_repeat_volume_price(saved, saved.get("pricing"))
        return {**saved, "marker": row["marker"]}

    @staticmethod
    def _volume_review(client: Any, operation: str, args: dict, *, capture_identity: bool = False) -> dict:
        review = {"operation": operation, "target": volume_target(operation, args), "arguments": args, "volume": None}
        if operation == "create":
            if args["location"] not in {location.name for location in client.locations.get_all()}:
                raise ValueError("This Hetzner location is unavailable in the selected project.")
            if any(raw["name"] == args["name"] for raw in volume_rows(client, name=args["name"])):
                raise ValueError("A volume with this name already exists in the selected project.")
            review["pricing"] = volume_pricing(client, args["location"], args["size"], 0)
            return review
        raw = read_volume(client, args["volume_id"])
        volume = volume_view(raw)
        if capture_identity and isinstance(raw.get("created"), str) and raw["created"]:
            review["resource_created"] = raw["created"]
            if marker_digest := _volume_marker_digest(raw):
                review["resource_marker_digest"] = marker_digest
        review["volume"] = volume
        if volume["status"] != "available":
            raise ValueError("The volume is still unavailable.")
        if operation in {"attach", "detach", "delete"} and not volume["attachment_known"]:
            raise ValueError("Hetzner did not provide a verifiable volume assignment.")
        if operation == "attach":
            if volume["assignee"] is not None:
                raise ValueError("The volume is already attached.")
            server = read_volume_server(client, args["server_id"])
            if not volume["location"] or volume["location"] != server["location"]:
                raise ValueError("The volume and server must be in the same Hetzner location.")
            review["server"] = server
        elif operation == "detach":
            if volume["assignee"] is None or volume["assignee"]["type"] != "server":
                raise ValueError("Only a volume attached to a Cloud server can be detached here.")
        elif operation == "delete":
            if volume["delete_protected"] is not False:
                raise ValueError("Turn off volume deletion protection first.")
            if volume["assignee"] is not None:
                raise ValueError("Detach the volume before deleting it.")
        elif operation == "grow":
            if type(volume["size"]) is not int or args["size"] <= volume["size"]:
                raise ValueError("The new volume allocation must exceed its current size.")
            if not volume["location"]:
                raise ValueError("Hetzner did not report the volume's location.")
            review["pricing"] = volume_pricing(client, volume["location"], args["size"], volume["size"])
        return review

    async def apply_volume_action(self, operation: str, *, expected: dict, **arguments: Any) -> dict:
        args = volume_arguments(operation, arguments)
        marker = expected.get("marker")
        self._validate_operation_marker(marker)
        if marker is None:
            raise ValueError("Use the marker from the reviewed volume request.")
        return await asyncio.to_thread(self._apply_volume_review, operation, args, expected, marker)

    def _apply_volume_review(self, operation: str, args: dict, expected: dict, marker: str) -> dict:
        journal = self._project_recovery_journal("volume")
        row = self._volume_journal_call(
            journal.prepare, _JOURNAL_OPERATION, _journal_target(operation, volume_target(operation, args)),
            marker=marker, name=None, server_id=None, image_id=None,
        )
        review = json.loads(row["review"])
        if {**review, "marker": marker} != expected or review["operation"] != operation or review["arguments"] != args:
            raise ValueError("The marker, operation or arguments do not match the exact volume review.")
        if row["status"] != "prepared":
            return self._read_volume_status(journal, row, review)

        with journal.submission_lock(row) as acquired:
            if not acquired:
                raise ValueError("This volume submission is still in progress. Check its status again.")
            current = self._volume_journal_call(journal.find, _JOURNAL_OPERATION, row["target"], marker=marker)
            result = self._submit_volume_review(journal, row, review) if current and current["status"] == "prepared" else None
        if result is None or result["status"] == "pending":
            return self._read_volume_status(journal, row, review)
        return {key: value for key, value in result.items() if not key.startswith("_")}

    def _submit_volume_review(self, journal: Any, row: Any, review: dict) -> dict | None:
        from hcloud import APIException
        from requests.exceptions import RequestException

        operation, args, marker = review["operation"], review["arguments"], row["marker"]

        response_status = None
        submission_started = False
        not_sent = False

        def _observe_not_sent() -> None:
            nonlocal not_sent
            not_sent = submission_started

        def _observe_status(status: int) -> None:
            nonlocal response_status
            if submission_started:
                response_status = status
                if status == _submission_status(operation):
                    # Persist the HTTP acknowledgment before the SDK parses the body.
                    self._volume_journal_call(
                        journal.remember, row, {"status": "pending", "accepted": True}, from_submission=True,
                    )

        client = self._get_image_action_client(
            observe_write_status=_observe_status, observe_write_not_sent=_observe_not_sent,
        )
        fresh = self._volume_review(client, operation, args, capture_identity="resource_created" in review)
        _require_repeat_volume_price(review, fresh.get("pricing"))
        if fresh != {key: value for key, value in review.items() if key not in {"prior_disposition", "recovery_warning"}}:
            raise ValueError("The volume, server or price changed. Request a fresh review.")
        intent = self._image_submission_intent(row, review)
        if not self._volume_journal_call(journal.claim, row, intent):
            return None

        result = {**_receipt(row), "status": "unknown"}
        self._audit_volume_result(operation, result, status="submitting")
        try:
            submission_started = True
            response = submit_volume(client, operation, args, marker)
            self._accept_volume_response(response, response_status, review, result)
        except (APIException, RequestException, ValueError, KeyError, TypeError, AttributeError):
            if not_sent:
                result.update(
                    status="not_sent", accepted=False, _resource_missing=True,
                    error=_VOLUME_NOT_SENT,
                )
            elif response_status in _REJECTED_HTTP_STATUSES:
                result.update(
                    status="failed", error=f"Hetzner refused the volume request (HTTP {response_status}).",
                    accepted=False, _resource_missing=True,
                )
            elif response_status == _submission_status(operation):
                result.update(
                    accepted=True, status="pending",
                    error="Hetzner accepted the volume request without a complete receipt. Check status before retrying.",
                )
            else:
                result["error"] = "Hetzner did not confirm the volume request. Check status before retrying."
        finally:
            submission_started = False
        self._volume_journal_call(journal.remember, row, result, from_submission=True)
        self._audit_volume_result(operation, result)
        return result

    @staticmethod
    def _accept_volume_response(response: dict | None, status: int | None, review: dict, result: dict) -> None:
        operation = review["operation"]
        if status != _submission_status(operation):
            raise ValueError("Unexpected Hetzner volume reply.")
        if operation == "delete":
            result.update(status="pending", accepted=True)
            return
        if not isinstance(response, dict):
            raise ValueError("Hetzner returned no volume receipt.")
        if operation == "rename":
            volume = response["volume"]
            if positive_id(volume["id"], "Volume ID") != result["volume_id"]:
                raise ValueError("The reply identifies a different volume.")
            result.update(status="pending", accepted=True)
            return
        if operation == "create":
            volume_id = _submitted_volume_id(response, review)
            if volume_id is not None:
                # An exact resource from the original response can be tracked
                # independently when the action evidence is incomplete.
                result["volume_id"] = volume_id
            if response.get("next_actions"):
                raise ValueError("Hetzner returned unexpected follow-up actions for detached volume creation.")
        else:
            volume_id = result["volume_id"]
        fields = _action_fields(response["action"], review, volume_id)
        result.update(fields, status="pending", accepted=True)

    async def get_volume_action_status(
        self, operation: str, target: str | int, *, marker: str | None = None,
    ) -> dict:
        target = _status_target(operation, target)
        self._validate_operation_marker(marker)

        def _read() -> dict:
            journal = self._project_recovery_journal("volume")
            row = self._volume_journal_call(
                journal.find, _JOURNAL_OPERATION, _journal_target(operation, target), marker=marker,
            )
            if row is None or row["status"] == "prepared":
                raise ValueError("No submitted volume receipt matches the project and target.")
            review = json.loads(row["review"])
            if review["operation"] != operation:
                raise ValueError("No submitted volume receipt matches the project and target.")
            if row["operator_disposition"] is not None:
                return self._disposed_volume_status(row, review, exact_marker=marker is not None)
            self._require_volume_credential(row)
            return self._read_volume_status(journal, row, review)

        return await asyncio.to_thread(_read)

    def _disposed_volume_status(self, row: Any, review: dict, *, exact_marker: bool) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException
        from servonaut.services.hetzner_service import HetznerError

        if row["disposition_credential_verified"]:
            return _receipt(row)
        error = "No submitted volume receipt matches the project and target."
        if not exact_marker or row["origin_endpoint"] != self._canonical_project_endpoint():
            raise ValueError(error)
        try:
            client = self._get_image_action_client()
            raw, _ = self._volume_acknowledgement_resource(client, row, review, original=False)
            observed_id = json.loads(row["operator_disposition"]).get("observed_volume_id")
            if observed_id is not None and (raw is None or raw["id"] != observed_id):
                raise ValueError(error)
        except (APIException, RequestException, HetznerError, ValueError, KeyError, TypeError, AttributeError):
            raise ValueError(error) from None
        return _receipt(row)

    async def list_pending_volume_actions(self) -> list[dict]:
        def _read() -> list[dict]:
            return self._volume_journal_call(self._project_recovery_journal("volume").pending, _receipt)

        return await asyncio.to_thread(_read)

    async def prepare_volume_acknowledgement(self, operation: str, target: str, marker: str) -> dict:
        journal = self._project_recovery_journal("volume")

        def prepare() -> dict:
            row = self._volume_acknowledgement_row(journal, operation, target, marker)
            with journal.submission_lock(row) as acquired:
                if not acquired:
                    raise ValueError(
                        "The original volume submission is still in progress."
                        if row["original_credential"] else _NO_ELIGIBLE_VOLUME,
                    )
                return self._volume_acknowledgement_review(
                    self._volume_acknowledgement_row(journal, operation, target, marker),
                )

        return await asyncio.to_thread(prepare)

    async def acknowledge_volume_action(self, expected: dict, confirmation: str, *, surface: str) -> dict:
        from servonaut.services.hetzner_service import HetznerError

        def apply() -> dict:
            prepared_at = acknowledgement_prepared_at(expected)
            journal = self._project_recovery_journal("volume")
            row = self._volume_acknowledgement_row(journal, expected["operation"], expected["target"], expected["marker"])

            def recheck(current: Any) -> dict:
                fresh = self._volume_acknowledgement_review(current, prepared_at=prepared_at)
                verify_acknowledgement(expected, fresh, confirmation)
                ids = [current[key] for key in ("volume_id", "action_id") if current[key] is not None]
                disposition = operator_disposition(fresh, _receipt(current), surface=surface, provider_ids=ids)
                volume = fresh["overview"]["current_volume"]
                if action := fresh["overview"]["recorded_action"]:
                    disposition["observed_action_status"] = action["action_status"]
                if current["volume_id"] is None and volume is not None:
                    disposition.update(observed_volume_id=volume["id"], observed_ids=[volume["id"]])
                return disposition

            with journal.submission_lock(row) as acquired:
                if not acquired:
                    raise ValueError(
                        "The original volume submission is still in progress."
                        if row["original_credential"] else _NO_ELIGIBLE_VOLUME,
                    )
                disposition = self._volume_journal_call(
                    journal.acknowledge, row, recheck, allow_receipt_proof=True,
                    audit_path=self._config.audit_path,
                    verify_current=lambda: acknowledgement_prepared_at(expected),
                )
            return {**_receipt(row), "operator_disposition": disposition}

        try:
            return await asyncio.to_thread(apply)
        except (ValueError, HetznerError):
            operation = expected.get("operation") if isinstance(expected, dict) else None
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="volumes",
                operation=operation if isinstance(operation, str) and operation in _VOLUME_OPERATIONS else None,
                surface=surface if isinstance(surface, str) and surface in ("cli", "tui") else None,
            )
            raise

    def _volume_acknowledgement_row(self, journal: Any, operation: str, target: str, marker: str) -> Any:
        supplied_target = _status_target(operation, target)
        self._validate_operation_marker(marker)
        if marker is None:
            raise ValueError("Use the exact marker from the volume receipt.")
        try:
            row = journal.find(_JOURNAL_OPERATION, _journal_target(operation, supplied_target), marker=marker)
        except ImageRecoveryError:
            raise ValueError(_NO_ELIGIBLE_VOLUME) from None
        if row is None or json.loads(row["review"])["operation"] != operation:
            raise ValueError(_NO_ELIGIBLE_VOLUME)
        return row

    def _volume_acknowledgement_review(self, row: Any, *, prepared_at: float | None = None) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException
        from servonaut.services.hetzner_service import HetznerError

        review = json.loads(row["review"])
        original = bool(row["original_credential"])
        endpoint = self._canonical_project_endpoint()
        if (row["status"] not in {"unknown", "pending"}
                or row["operator_disposition"] is not None or (not original and row["origin_endpoint"] != endpoint)):
            raise ValueError(_NO_ELIGIBLE_VOLUME)
        try:
            client, is_not_found = self._volume_status_client()
            action = _volume_acknowledgement_action(client, row, review, is_not_found)
            direct_create = review["operation"] == "create" and row["accepted"] and row["volume_id"] is not None
            raw, proof = self._volume_acknowledgement_resource(
                client, row, review, original=original, allow_absence=action is not None or direct_create,
                is_not_found=is_not_found,
            )
            current = volume_view(raw) if raw is not None else None
            _require_no_volume_actions(client, current["id"] if current is not None else None)
            if original and _volume_can_reconcile(review, row, raw, current, action):
                raise ValueError("Check the confirmed volume state using the original receipt.")
        except (APIException, RequestException, HetznerError, ValueError, KeyError, TypeError, AttributeError):
            raise ValueError(_NO_ELIGIBLE_VOLUME) from None
        observed = None if current is None else {
            key: current[key] for key in ("id", "name", "size", "location", "status", "assignee", "delete_protected")
        }
        return acknowledgement_review(
            family="volumes", account=self._config.label.strip() or "hetzner", operation=review["operation"],
            target=review["target"], marker=row["marker"], receipt=dict(row),
            proof_mode=proof,
            evidence={"endpoint": endpoint, "volume": current, "created": raw.get("created") if raw else None,
                      "recorded_action": action},
            credential=self._image_recovery_digest("volume-acknowledgement", endpoint), prepared_at=prepared_at,
            overview={"arguments": review["arguments"], "reviewed_pricing": review.get("pricing"),
                      "current_volume": observed, "recorded_action": action},
            confirmation_suffix=(
                f"observed-{current['id']}" if review["operation"] == "create" and current is not None else None
            ),
        )

    def _volume_acknowledgement_resource(
        self, client: Any, row: Any, review: dict, *, original: bool, allow_absence: bool = False,
        is_not_found: Callable[[Any], bool] | None = None,
    ) -> tuple[dict | None, str]:
        credential = "original" if original else "rotated"
        volume_id = row["volume_id"]
        absence_check = is_not_found if original and allow_absence else None
        if review["operation"] != "create":
            raw = _read_or_absent(client, volume_id, absence_check) if absence_check else read_volume(client, volume_id)
            if raw is None:
                return None, "original_exact_resource_absent"
            if not _volume_acknowledgement_state(review, volume_view(raw), raw, original=original):
                raise ValueError("The reviewed volume could not be verified.")
            return raw, f"{credential}_exact_resource"
        marked = self._find_marked_volume(client, row, strict=True)
        if marked is None and original and volume_id is None:
            return None, "original_empty_marker_inventory"
        if marked is None and absence_check is not None:
            raw = _read_or_absent(client, volume_id, absence_check)
            if raw is None:
                return None, "original_exact_resource_absent"
            if _created_volume_identity(raw, review) and (row["action_id"] is not None or raw["name"] == review["target"]):
                return raw, "original_recorded_create_resource"
        if marked is None or volume_id not in (None, marked["id"]):
            raise ValueError("The marked volume could not be verified.")
        raw = read_volume(client, marked["id"])
        if not _has_volume_marker(raw, row["marker"]) or not _created_volume_identity(raw, review):
            raise ValueError("The marked volume could not be verified.")
        return raw, f"{credential}_marker_bound_create"

    def _volume_journal_call(self, method: Callable, *args: Any, **kwargs: Any) -> Any:
        from servonaut.services.hetzner_service import HetznerError, HetznerImageRecoveryPendingError

        try:
            return method(*args, **kwargs)
        except ImageRecoveryCredentialUnverified:
            raise HetznerError(
                "The current credential could not be verified against this volume's recovery history. "
                "Check status with the original project before submitting again."
            ) from None
        except ImageRecoveryPending as exc:
            raise HetznerImageRecoveryPendingError(exc) from None
        except ImageRecoveryError as exc:
            raise HetznerError(str(exc)) from None

    def _read_volume_status(self, journal: Any, row: Any, review: dict) -> dict:
        current = self._volume_journal_call(
            journal.find, _JOURNAL_OPERATION, row["target"], marker=row["marker"],
        )
        if current is None:
            raise ValueError("The volume receipt is unavailable.")
        if current["operator_disposition"] is not None:
            return _receipt(current)
        self._require_volume_credential(current)
        result = _receipt(current)
        if _volume_observation_finished(result, current):
            return result

        if result["status"] in {"unknown", "pending"}:
            with journal.submission_lock(current) as acquired:
                if not acquired:
                    result["error"] = "The original volume submission is still in progress. Check this receipt again."
                    return result
                # The submitter may have finished between the first read and acquiring the lock.
                current = self._volume_journal_call(
                    journal.find, _JOURNAL_OPERATION, row["target"], marker=row["marker"],
                )
                if current is None:
                    raise ValueError("The volume receipt is unavailable.")
                if current["operator_disposition"] is not None:
                    return _receipt(current)
                self._require_volume_credential(current)
                return self._read_volume_provider_status(journal, current, review, _receipt(current))
        return self._read_volume_provider_status(journal, current, review, result)

    def _read_volume_provider_status(self, journal: Any, current: Any, review: dict, result: dict) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException
        from servonaut.services.hetzner_service import HetznerError

        if _volume_observation_finished(result, current):
            return result

        try:
            client, is_not_found = self._volume_status_client()
            self._observe_volume(client, current, review, result, is_not_found)
        except (APIException, RequestException, HetznerError, ValueError, KeyError, TypeError, AttributeError):
            result["error"] = "Could not verify the Hetzner volume state. Check the same receipt again."
            return {key: value for key, value in result.items() if not key.startswith("_")}
        if result["status"] == "pending" and result["volume_id"] is None:
            result["error"] = "Hetzner accepted the request without identifying the created volume. Check the same receipt again."
        elif result["status"] == "pending" and review["operation"] == "create" and result["action_id"] is None:
            result["error"] = "Hetzner identified the volume but has not confirmed its creation action."
        self._volume_journal_call(journal.remember, current, result)
        self._audit_volume_result(f"{review['operation']}_status", result)
        return {key: value for key, value in result.items() if not key.startswith("_")}

    def _volume_status_client(self) -> tuple[Any, Callable[[Any], bool]]:
        http_status = None

        def observe_status(status: int) -> None:
            nonlocal http_status
            http_status = status

        return self._get_image_action_client(observe_read_status=observe_status), (
            lambda error: http_status == 404 and error.code == "not_found"
        )

    def _require_volume_credential(self, row: Any) -> None:
        if not row["credential_verified"]:
            from servonaut.services.hetzner_service import HetznerError

            raise HetznerError("Check this volume receipt with the original project credential and API endpoint.")

    def _audit_volume_result(self, operation: str, result: dict, *, status: str | None = None) -> None:
        disposition = status or result["status"]
        identities = {key: result[key] for key in ("volume_id", "action_id") if type(result[key]) is int}
        self._audit(
            f"volume_{operation}", str(identities.get("volume_id", "")),
            success=disposition == "success", status=disposition, **identities,
            **({"observed_result": result["observed_result"]} if "observed_result" in result else {}),
        )

    def _observe_volume(
        self, client: Any, row: Any, review: dict, result: dict, is_not_found: Callable[[Any], bool],
    ) -> None:
        operation = review["operation"]
        if operation == "create":
            raw = self._read_created_volume(client, row, review, is_not_found)
            if raw is None and row["volume_id"] is None:
                observed = self._find_marked_volume(client, row)
                if observed is not None:
                    result["observed_volume"] = volume_view(observed)
        else:
            raw = _read_or_absent(client, row["volume_id"], is_not_found)
        if raw is not None:
            result.update(volume=volume_view(raw), volume_id=raw["id"])
        action_id = result["action_id"]
        if action_id is not None and result.get("action_status") not in {"success", "error"}:
            self._read_recorded_volume_action(client, action_id, review, result, is_not_found)
        self._finish_volume_observation(operation, review, result)
        if (result["status"] == "pending" and result["accepted"] is True and action_id is None
                and raw is not None and _volume_expected_state_observed(operation, review, result["volume"])
                and _volume_identity_matches(review, raw)):
            _require_no_volume_actions(client, result["volume_id"])
            result.update(status="observed_state", observed_result="expected_state")

    @staticmethod
    def _find_marked_volume(client: Any, row: Any, *, strict: bool = False) -> dict | None:
        candidates = volume_rows(client, label_selector=f"{VOLUME_MARKER_LABEL}={row['marker']}")
        matched = [raw for raw in candidates if _has_volume_marker(raw, row["marker"])]
        if len(matched) > 1 or (strict and len(matched) != len(candidates)):
            raise ValueError("Hetzner returned several volumes with this request marker.")
        return matched[0] if matched else None

    @staticmethod
    def _read_created_volume(client: Any, row: Any, review: dict, is_not_found: Callable[[Any], bool]) -> dict | None:
        if row["volume_id"] is None:
            return None
        raw = _read_or_absent(client, row["volume_id"], is_not_found)
        if raw is None:
            return None
        saved = review["arguments"]
        if raw["location"]["name"] != saved["location"] or type(raw["size"]) is not int or raw["size"] < saved["size"]:
            raise ValueError("The volume does not match the recorded allocation.")
        return raw

    @staticmethod
    def _read_recorded_volume_action(
        client: Any, action_id: int, review: dict, result: dict, is_not_found: Callable[[Any], bool],
    ) -> None:
        from hcloud import APIException

        try:
            action = client.request(method="GET", url=f"/volumes/actions/{action_id}")["action"]
        except APIException as exc:
            if not is_not_found(exc):
                raise
            return
        result.update(_action_fields(action, review, result["volume_id"], action_id))

    @staticmethod
    def _finish_volume_observation(operation: str, review: dict, result: dict) -> None:
        action_status = result.get("action_status")
        volume = result["volume"]
        if action_status == "error":
            result.update(status="failed", error="Hetzner reported that the volume action failed.")
            # An unsuccessful create can still leave a billable volume.
            resource_missing = volume is None and result.get("observed_volume") is None
            result["_resource_missing"] = operation != "create" or resource_missing
            result["requires_reconciliation"] = operation == "create" and not resource_missing
        elif result["status"] == "failed":
            return
        elif operation == "delete" and volume is None:
            result["observed"] = "absent"
            if result["accepted"] is True:
                result["status"] = "success"
            elif result["status"] == "unknown" and result["action_id"] is None:
                result.update(status="observed_absent", observed_result="expected_state")
        elif volume is not None and _volume_change_applied(operation, review, volume):
            synchronous = operation == "rename" and action_status is None
            if action_status == "success" or (synchronous and result["accepted"] is True):
                result.update(status="success")
        if (
            result["status"] == "unknown" and result["accepted"] is None and result["action_id"] is None
            and _volume_expected_state_observed(operation, review, volume)
        ):
            result["observed_result"] = "expected_state"


def _submission_status(operation: str) -> int:
    return {"delete": 204, "rename": 200}.get(operation, 201)


def _require_repeat_volume_price(review: dict, pricing: dict | None) -> None:
    operation = review["operation"]
    if not review.get("prior_disposition") or operation not in {"create", "grow"}:
        return
    fields = ("currency", "estimated_monthly_total_gross")
    if operation == "grow":
        fields += ("estimated_monthly_increase_gross",)
    if not pricing or any(not pricing.get(field) for field in fields):
        raise ValueError("Hetzner must provide current monthly volume pricing after acknowledgement. Request a fresh review.")


def _conflicting_volume_link(action: object, volume_id: int) -> bool:
    resources = action.get("resources") if isinstance(action, dict) else None
    return isinstance(resources, list) and any(
        item["id"] != volume_id for item in resources
        if isinstance(item, dict) and item.get("type") == "volume"
        and type(item.get("id")) is int and item["id"] > 0
    )


def _submitted_volume_id(response: dict, review: dict) -> int | None:
    """Read independent resource evidence. Only a validated action can fill gaps."""
    raw = response.get("volume")
    if not isinstance(raw, dict):
        return None
    volume_id = raw.get("id")
    if type(volume_id) is not int or volume_id <= 0:
        volume_id = None
    args = review["arguments"]
    location = raw.get("location")
    returned = {
        "name": raw.get("name"), "size": raw.get("size"),
        "location": location.get("name") if isinstance(location, dict) else None,
    }
    if (
        (volume_id is not None and _conflicting_volume_link(response.get("action"), volume_id))
        or raw.get("assignee") is not None or raw.get("server") is not None
        or any(
            value is not None and (type(value) is not type(args[key]) or value != args[key])
            for key, value in returned.items()
        )
    ):
        raise ValueError("The reply conflicts with the reviewed volume allocation.")
    if returned == args and {"assignee", "server"}.intersection(raw):
        return volume_id
    return None


def _volume_change_applied(operation: str, review: dict, volume: dict) -> bool:
    args = review["arguments"]
    if operation == "create":
        return volume["status"] == "available"
    if operation == "attach":
        return volume["attachment_known"] and volume["assignee"] == {"id": args["server_id"], "type": "server"}
    if operation == "detach":
        return volume["attachment_known"] and volume["assignee"] is None
    if operation == "grow":
        return type(volume["size"]) is int and volume["size"] == args["size"]
    if operation == "rename":
        return volume["name"] == args["name"]
    if operation == "protect":
        return volume["delete_protected"] is args["delete"]
    return False


def _volume_expected_state_observed(operation: str, review: dict, volume: dict | None) -> bool:
    before = review.get("volume")
    if operation == "create" or not before or before["status"] != "available":
        return False
    if operation == "delete":
        # Absence here comes only from an exact-ID structured HTTP 404.
        return volume is None
    if not volume or volume["status"] != "available" or volume["id"] != before["id"]:
        return False
    if not before["location"] or volume["location"] != before["location"]:
        return False
    if operation in {"attach", "detach"} and not before["attachment_known"]:
        return False
    if operation == "protect" and type(before["delete_protected"]) is not bool:
        return False
    return _volume_change_applied(operation, review, volume) and not _volume_change_applied(operation, review, before)


def _volume_marker_digest(raw: dict) -> str | None:
    labels = raw.get("labels")
    marker = labels.get(VOLUME_MARKER_LABEL) if isinstance(labels, dict) else None
    return hashlib.sha256(marker.encode()).hexdigest() if isinstance(marker, str) and marker else None


def _has_volume_marker(raw: dict, marker: str) -> bool:
    labels = raw.get("labels")
    return isinstance(labels, dict) and labels.get(VOLUME_MARKER_LABEL) == marker


def _created_volume_identity(raw: dict, review: dict) -> bool:
    current, args = volume_view(raw), review["arguments"]
    return (current["location"] == args["location"] and current["status"] in {"creating", "available"}
            and type(current["size"]) is int and current["size"] >= args["size"])


def _volume_acknowledgement_action(
    client: Any, row: Any, review: dict, is_not_found: Callable[[Any], bool],
) -> dict | None:
    from hcloud import APIException

    action_id = row["action_id"]
    if action_id is None:
        return None
    try:
        action = client.request(method="GET", url=f"/volumes/actions/{action_id}")["action"]
    except APIException as exc:
        if not is_not_found(exc):
            raise
        return {"action_id": action_id, "action_status": "not_found"}
    evidence = _action_fields(action, review, row["volume_id"], action_id)
    if evidence["action_status"] in {"running", "error"}:
        raise ValueError("Check the recorded action using the original receipt.")
    return evidence


def _volume_can_reconcile(
    review: dict, row: Any, raw: dict | None, current: dict | None, action: dict | None,
) -> bool:
    operation = review["operation"]
    if action is not None:
        succeeded = row["action_status"] == "success" or action["action_status"] == "success"
        return succeeded and current is not None and _volume_change_applied(operation, review, current)
    if operation == "rename":
        return row["accepted"] is True and current is not None and _volume_change_applied(operation, review, current)
    return (row["accepted"] is True and raw is not None and _volume_identity_matches(review, raw)
            and _volume_expected_state_observed(operation, review, current))


def _volume_observation_finished(result: dict, row: Any) -> bool:
    return (result["status"] in {"not_sent", "observed_absent", "observed_state"}
            or (result["status"] == "failed" and row["resource_missing"]))


def _require_no_volume_actions(client: Any, volume_id: int | None) -> None:
    path = f"/volumes/{volume_id}/actions" if volume_id is not None else "/volumes/actions"
    require_no_pending_actions(lambda page: client.request(
        method="GET", url=path, params={"status": ["running"], "page": page},
    ))


def _volume_identity_matches(review: dict, raw: dict) -> bool:
    created = review.get("resource_created")
    marker_digest = review.get("resource_marker_digest")
    return (bool(created) and raw.get("created") == created
            and (marker_digest is None or _volume_marker_digest(raw) == marker_digest))


def _volume_acknowledgement_state(review: dict, current: dict, raw: dict, *, original: bool) -> bool:
    before = review["volume"]
    if (before is None or current["status"] != "available" or not before["location"]
            or (current["id"], current["location"]) != (before["id"], before["location"])):
        return False
    saved_creation = review.get("resource_created")
    if (saved_creation is not None and saved_creation != raw.get("created")) or (not original and not saved_creation):
        return False
    if not original and review.get("resource_marker_digest") and review["resource_marker_digest"] != _volume_marker_digest(raw):
        return False
    operation = review["operation"]
    if operation in {"attach", "detach", "delete"} and not current["attachment_known"]:
        return False
    key = {"attach": "assignee", "detach": "assignee", "delete": "assignee", "grow": "size",
           "rename": "name", "protect": "delete_protected"}[operation]
    if operation == "delete":
        if type(current["delete_protected"]) is not bool:
            return False
        if saved_creation:
            return True
        return current[key] is None and current["delete_protected"] is False
    field_types = {"grow": int, "rename": str, "protect": bool}
    if operation in field_types and (type(current[key]) is not field_types[operation] or type(before[key]) is not field_types[operation]):
        return False
    if saved_creation:
        # The provider's creation timestamp and exact ID establish identity when mutable fields have changed.
        return True
    return current[key] == before[key] or _volume_expected_state_observed(operation, review, current)
