"""Project-scoped Floating IP operations on the owning Hetzner service."""
from __future__ import annotations

import asyncio
import inspect
import json
import sqlite3
from typing import Any
from urllib.parse import quote

from servonaut.config.schema import DEFAULT_HETZNER_ACTION_REQUEST_TIMEOUT_SECONDS
from servonaut.services.hetzner_floating_ip_actions import (
    acknowledgement_evidence,
    initial_receipt,
    observe_action,
    receipt_resource,
    require_floating_ip_idle,
    review_action,
    submit_action,
)
from servonaut.services.hetzner_floating_ip_api import (
    FLOATING_IP_OPERATIONS,
    FloatingIPConnection,
    action_target,
    floating_ip_arguments,
    floating_ip_rows,
    floating_ip_server_view,
    floating_ip_view,
    get_floating_ip_view,
)
from servonaut.services.hetzner_floating_ip_receipts import FloatingIPReceipts, encode
from servonaut.services.hetzner_recovery_lock import receipt_submission_lock
from servonaut.utils.endpoints import EndpointOverrideError, endpoint_or_default
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at,
    acknowledgement_review,
    append_acknowledgement_refusal,
    append_disposition_audit,
    operator_disposition,
    verify_acknowledgement,
)


_UNVERIFIED_RECEIPT = "No matching unresolved Floating IP submission in this project on this device."


class FloatingIPReviewChanged(ValueError):
    """The provider state has changed since confirmation."""


class HetznerFloatingIPOperations:
    def _floating_ip_connection(self) -> FloatingIPConnection:
        from servonaut.services.hetzner_service import (
            HETZNER_API_URL_ENV, HetznerNotConfiguredError, HetznerSDKMissingError,
        )

        try:
            from hcloud import Client
        except ImportError as exc:
            raise HetznerSDKMissingError("Install the Hetzner extra to use Floating IPs.") from exc
        try:
            default = inspect.signature(Client).parameters["api_endpoint"].default
            endpoint = endpoint_or_default(HETZNER_API_URL_ENV, default)
        except EndpointOverrideError as exc:
            raise HetznerNotConfiguredError(str(exc)) from exc
        timeout = self._request_timeout or DEFAULT_HETZNER_ACTION_REQUEST_TIMEOUT_SECONDS
        token, is_ambient = self._resolve_token_with_source()
        return FloatingIPConnection(endpoint, token, timeout, is_ambient=is_ambient)

    def _floating_ip_journal(self, api: FloatingIPConnection) -> FloatingIPReceipts:
        config = self._config
        project_slot = self._recovery_project_key(config.recovery_scope_id)
        is_configured = bool(
            config.enabled or config.api_token or config.accounts or config.recovery_retired_projects
            or (not api.is_ambient and config.recovery_project_id)
        )
        # A primary-profile anchor does not prove which project supplied an ambient token.
        return FloatingIPReceipts(
            api.scope, config.label.strip().casefold() or "hetzner", "" if api.is_ambient else project_slot or "",
            api.origin,
            identity_unverified=is_configured and config.recovery_project_id != "" and project_slot is None,
        )

    async def floating_ip_review_scope(self) -> str:
        """Identify the active connection opaquely while the UI loads separate reads."""
        return await asyncio.to_thread(lambda: self._floating_ip_connection().scope)

    async def list_floating_ips(self) -> list[dict]:
        def read() -> list[dict]:
            api = self._floating_ip_connection()
            return [floating_ip_view(row) for row in floating_ip_rows(api, "floating_ips")]

        return await asyncio.to_thread(read)

    async def get_floating_ip(self, floating_ip_id: int) -> dict:
        return await asyncio.to_thread(
            lambda: get_floating_ip_view(self._floating_ip_connection(), floating_ip_id),
        )

    async def list_floating_ip_servers(self) -> list[dict]:
        def read() -> list[dict]:
            api = self._floating_ip_connection()
            return [floating_ip_server_view(row) for row in floating_ip_rows(api, "servers")]

        return await asyncio.to_thread(read)

    async def list_floating_ip_locations(self) -> list[dict]:
        def read() -> list[dict]:
            api = self._floating_ip_connection()
            return [
                {"id": row["id"], "name": row["name"], "network_zone": row.get("network_zone")}
                for row in floating_ip_rows(api, "locations")
            ]

        return await asyncio.to_thread(read)

    async def prepare_floating_ip_action(
        self, operation: str, *, marker: str | None = None, **arguments: Any,
    ) -> dict:
        args = floating_ip_arguments(operation, arguments)

        def prepare() -> dict:
            api = self._floating_ip_connection()
            journal = self._floating_ip_journal(api)
            target = action_target(operation, args)
            if marker is not None:
                row = journal.read(operation, target, marker)
                saved = json.loads(row["review"])
                if saved["arguments"] != args:
                    raise ValueError("This marker belongs to a different Floating IP review.")
                return saved
            target_key = f"{'allocate' if operation == 'allocate' else 'address'}/{target}"
            disposition_count = journal.allocation_disposition_count() if operation == "allocate" else 0
            review = self._review_floating_ip(api, operation, args, disposition_count)
            return journal.issue(review, target_key, allocation_disposition_count=disposition_count)

        return await asyncio.to_thread(prepare)

    @staticmethod
    def _review_floating_ip(api: FloatingIPConnection, operation: str, args: dict, disposition_count: int) -> dict:
        if disposition_count:
            require_floating_ip_idle(api)
        review = review_action(api, operation, args)
        if disposition_count and review["pricing"]["monthly_gross"] is None:
            raise ValueError("Hetzner did not provide a current monthly price for this allocation.")
        return review

    async def apply_floating_ip_action(self, operation: str, *, expected: dict, **arguments: Any) -> dict:
        args = floating_ip_arguments(operation, arguments)
        if not isinstance(expected, dict) or not expected.get("marker"):
            raise ValueError("Confirm the complete Floating IP review before submitting.")
        return await asyncio.to_thread(self._apply_floating_ip_action, operation, expected, args)

    def _apply_floating_ip_action(self, operation: str, expected: dict, args: dict) -> dict:
        api = self._floating_ip_connection()
        journal = self._floating_ip_journal(api)
        row = journal.read(operation, action_target(operation, args), expected["marker"])
        saved = json.loads(row["review"])
        if saved != expected or saved["arguments"] != args:
            raise ValueError("This marker, project or action does not match the exact Floating IP review.")
        if row["receipt"] is not None:
            return self._observe_floating_ip_receipt(api, journal, row)
        try:
            current = self._review_floating_ip(api, operation, args, row["allocation_disposition_count"])
        except ValueError as exc:
            raise FloatingIPReviewChanged(f"{exc} Review the Floating IP again.") from None
        if saved.get("earlier_allocation_uncertain"):
            current["earlier_allocation_uncertain"] = True
        if {**current, "marker": row["marker"]} != saved:
            raise FloatingIPReviewChanged("The Floating IP, destination or billed price changed. Request a fresh review.")
        return self._send_floating_ip_action(api, journal, row, saved)

    def _send_floating_ip_action(
        self, api: FloatingIPConnection, journal: FloatingIPReceipts, row: sqlite3.Row, saved: dict,
    ) -> dict:
        marker = saved["marker"]
        with receipt_submission_lock(journal.lock_directory(), marker) as held:
            if not held:
                raise ValueError("This Floating IP submission is still in progress. Check status again.")
            initial = initial_receipt(saved)
            if journal.claim(row, initial):
                self._audit_floating_ip(initial, "submitting")
                sent = journal.update(submit_action(api, saved, initial))
                self._audit_floating_ip(sent, sent["status"])
        return self._observe_floating_ip_receipt(api, journal, journal.read(saved["operation"], saved["target"], marker))

    def _audit_floating_ip(self, receipt: dict, status: str) -> None:
        self._audit(
            f"floating_ip_{receipt['operation']}", str(receipt["floating_ip_id"] or ""),
            success=status == "success", status=status, phase=receipt["phase"],
            floating_ip_id=receipt["floating_ip_id"], target_server_id=receipt["target_server_id"],
            action_ids=[action["id"] for action in receipt["actions"]],
            marker=receipt["marker"], resolution=receipt.get("resolution"),
        )

    async def get_floating_ip_action_status(
        self, operation: str, target: int | str, *, marker: str | None = None,
    ) -> dict:
        if operation not in FLOATING_IP_OPERATIONS or type(target) not in (str, int) or not str(target).strip():
            raise ValueError("Supply the Floating IP operation and its original target.")
        if operation != "allocate":
            text = str(target)
            if not text.isascii() or not text.isdecimal() or int(text) <= 0:
                raise ValueError("Use a positive Floating IP ID as the target.")
            target = int(text)
        elif not isinstance(target, str):
            raise ValueError("Use the Floating IP name as the allocation target.")

        def read() -> dict:
            api = self._floating_ip_connection()
            journal = self._floating_ip_journal(api)
            try:
                row = journal.read(operation, str(target), marker)
            except ValueError:
                if marker is None:
                    raise
                row = journal.verified_project_candidate(operation, str(target), marker, unresolved=False)
                original, receipt = json.loads(row["review"]), json.loads(row["receipt"])
                if not self._verify_rotated_floating_ip(api, original, receipt):
                    raise ValueError(_UNVERIFIED_RECEIPT) from None
                if row["operator_disposition"] is not None:
                    receipt["operator_disposition"] = json.loads(row["operator_disposition"])
                return receipt
            return self._observe_floating_ip_receipt(api, journal, row)

        return await asyncio.to_thread(read)

    def _observe_floating_ip_receipt(
        self, api: FloatingIPConnection, journal: FloatingIPReceipts, row: sqlite3.Row,
    ) -> dict:
        if row["receipt"] is None:
            raise ValueError("This review has not submitted a Floating IP action.")
        with receipt_submission_lock(journal.lock_directory(), row["marker"]) as held:
            current = journal.read(row["operation"], row["target"], row["marker"])
            if not held:
                return json.loads(current["receipt"])
            return self._observe_floating_ip_locked(api, journal, current)

    def _observe_floating_ip_locked(
        self, api: FloatingIPConnection, journal: FloatingIPReceipts, row: sqlite3.Row,
    ) -> dict:
        receipt = json.loads(row["receipt"])
        if row["operator_disposition"] is not None:
            return {**receipt, "operator_disposition": json.loads(row["operator_disposition"])}
        previous = row["receipt"]

        def checkpoint(proof: dict) -> dict:
            nonlocal previous
            accepted_state = journal.update(proof, previous=previous)
            previous = encode(accepted_state)
            return accepted_state

        updated = observe_action(api, json.loads(row["review"]), receipt, checkpoint=checkpoint)
        if encode(updated) == previous:
            return updated
        result = journal.update(updated, previous=previous)
        if result["status"] != receipt["status"] or result.get("resolution") != receipt.get("resolution"):
            self._audit_floating_ip(result, result["status"])
        return result

    @staticmethod
    def _verify_rotated_floating_ip(api: FloatingIPConnection, original: dict, receipt: dict) -> bool:
        try:
            return receipt_resource(api, original, receipt) is not None
        except ValueError:
            return False

    async def list_pending_floating_ip_actions(self) -> list[dict]:
        def read() -> list[dict]:
            api = self._floating_ip_connection()
            journal = self._floating_ip_journal(api)
            return journal.pending(lambda original, receipt: self._verify_rotated_floating_ip(api, original, receipt))

        return await asyncio.to_thread(read)

    async def prepare_floating_ip_acknowledgement(self, operation: str, target: int | str, marker: str) -> dict:
        return await asyncio.to_thread(self._floating_ip_acknowledgement, operation, str(target), marker)

    async def acknowledge_floating_ip_action(
        self, review: dict, confirmation: str, *, surface: str,
    ) -> dict:
        from servonaut.services.hetzner_service import HetznerError

        operation = review.get("operation") if isinstance(review, dict) else None
        try:
            if not isinstance(review, dict):
                raise ValueError("Request a fresh Floating IP acknowledgement review.")
            return await asyncio.to_thread(
                self._floating_ip_acknowledgement, operation, review.get("target"), review.get("marker"),
                expected=review, confirmation=confirmation, surface=surface,
            )
        except (ValueError, HetznerError):
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="floating-ips",
                operation=operation if isinstance(operation, str) and operation in FLOATING_IP_OPERATIONS else None,
                surface=surface if isinstance(surface, str) and surface in ("cli", "tui") else None,
            )
            raise

    def _floating_ip_acknowledgement(
        self, operation: str, target: str, marker: str,
        *, expected: dict | None = None, confirmation: str = "", surface: str = "",
    ) -> dict:
        if operation not in FLOATING_IP_OPERATIONS or not isinstance(target, str):
            raise ValueError("Use the operation, target, and marker from the original Floating IP receipt.")
        api = self._floating_ip_connection()
        journal = self._floating_ip_journal(api)
        row = journal.verified_project_candidate(operation, target, marker)
        if row["scope"] != api.scope and not self._verify_rotated_floating_ip(
            api, json.loads(row["review"]), json.loads(row["receipt"]),
        ):
            raise ValueError(_UNVERIFIED_RECEIPT)
        with receipt_submission_lock(journal.lock_directory(), marker) as held:
            if not held:
                raise ValueError("The Floating IP submission is still in progress. Check status again.")
            row = journal.verified_project_candidate(operation, target, row["marker"])
            return self._review_floating_ip_acknowledgement(api, journal, row, expected, confirmation, surface)

    def _review_floating_ip_acknowledgement(
        self, api: FloatingIPConnection, journal: FloatingIPReceipts, row: sqlite3.Row,
        expected: dict | None, confirmation: str, surface: str,
    ) -> dict:
        prepared_at = acknowledgement_prepared_at(expected) if expected is not None else None
        receipt, original = json.loads(row["receipt"]), json.loads(row["review"])
        same_credential = row["scope"] == api.scope
        if same_credential:
            observed = observe_action(api, original, receipt, checkpoint=lambda proof: proof)
            if observed["status"] not in {"unknown", "pending"}:
                journal.update(observed, previous=row["receipt"])
                self._audit_floating_ip(observed, observed["status"])
                raise ValueError("The provider outcome is now available. Check the Floating IP receipt status.")
        try:
            evidence = acknowledgement_evidence(api, original, receipt, same_credential=same_credential)
        except ValueError:
            if same_credential:
                raise
            raise ValueError(_UNVERIFIED_RECEIPT) from None
        proof_mode = "original_credential" if same_credential else "verified_resource"
        overview = {"Current Floating IP": evidence}
        observed_id = evidence["id"] if evidence is not None else None
        recorded_id = receipt["floating_ip_id"]
        confirmation_suffix = None
        if original["operation"] == "allocate":
            overview["Original billing estimate"] = original["pricing"]
            overview["Billing impact"] = (
                "The earlier allocation may already have incurred charges. A later allocation may add a second charge."
            )
            if observed_id is not None:
                confirmation_suffix = f"observed-{observed_id}"
                if name := evidence["name"]:
                    confirmation_suffix += f"/{quote(name, safe='')}"
                if same_credential and recorded_id is not None:
                    proof_mode = "original_recorded_address"
            elif recorded_id is not None:
                overview["Recorded Floating IP ID"] = recorded_id
                overview["Current Floating IP"] = "Hetzner did not find the recorded address."
                confirmation_suffix = f"recorded-{recorded_id}"
                proof_mode = "original_recorded_address_absent"
            else:
                overview["Current Floating IP"] = "No matching name or receipt marker was visible."
        review = acknowledgement_review(
            family="floating-ips", account=self._config.label or "hetzner", operation=row["operation"],
            target=row["target"], marker=row["marker"], receipt=receipt, proof_mode=proof_mode,
            evidence={"scope": api.scope, "resource": evidence}, credential=api.token, prepared_at=prepared_at,
            overview=overview, confirmation_suffix=confirmation_suffix,
        )
        if expected is None:
            return review
        verify_acknowledgement(expected, review, confirmation)
        provider_ids = [action["id"] for action in receipt["actions"]]
        resource_id = observed_id if observed_id is not None else recorded_id
        if resource_id is not None:
            provider_ids.insert(0, resource_id)
        disposition = operator_disposition(review, receipt, surface=surface, provider_ids=provider_ids)
        journal.acknowledge(
            row, disposition, lambda event: append_disposition_audit(self._config.audit_path, event),
            observed_id=observed_id,
        )
        return {"status": receipt["status"], "operator_disposition": disposition}
