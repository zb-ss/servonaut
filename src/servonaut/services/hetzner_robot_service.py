"""Scoped Robot inventory and one-attempt reset workflows."""

from __future__ import annotations

import asyncio
import hmac
import logging
import math
import os
import re
import time
from collections.abc import Callable
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_bytes, token_hex
from threading import Lock

from servonaut.config.accounts import HETZNER_ROBOT, account_cache_path, label_problem
from servonaut.config.schema import HetznerRobotConfig, mutation_confirm_ttl_seconds
from servonaut.config.secrets import resolve_secret
from servonaut.services.cache_service import CacheService
from servonaut.services.hetzner_robot_api import (
    RESET_METHODS,
    RobotAuthenticationError,
    RobotConnection,
    RobotError,
    RobotRateLimited,
    RobotRequestError,
    RobotReviewChanged,
    RobotUnsupportedReset,
    encode,
    read_capabilities,
    read_server,
    read_servers,
    server_number as parse_server_number,
    validate_reset_reply,
)
from servonaut.services.hetzner_robot_resets import RobotResetJournal, RobotResetRecord
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at, acknowledgement_review, append_acknowledgement_refusal,
    operator_disposition, verify_acknowledgement,
)

logger = logging.getLogger(__name__)
_MARKER = re.compile(r"[0-9a-f]{32}")
_UNKNOWN = "Robot did not confirm the reset outcome. Verify independently before acting."
_MISSING_RECEIPT = "No reset receipt is available for this Robot server and connection."
_REJECTIONS = {
    (400, "INVALID_INPUT"), (404, "SERVER_NOT_FOUND"), (404, "RESET_NOT_AVAILABLE"), (409, "RESET_MANUAL_ACTIVE"),
}


class _RobotReviewExpired(RobotReviewChanged):
    """The reviewed target can only be used before its deadline."""


def reset_confirmation(account: str, number: int, method: str) -> str:
    """Name the selected Robot account, server and method in a confirmation."""
    return f"{account}/{number}/{method}"


class HetznerRobotService:
    """One separately authenticated Robot account."""

    def __init__(self, config: HetznerRobotConfig) -> None:
        self._config = config
        self.account = config.label or HETZNER_ROBOT
        if label_problem(self.account) is not None:
            raise RobotError("Configure a valid Robot account label.")
        self.last_fetch_error: str | None = None
        self.last_fetch_partial = False
        # Set when the last read failed and the cached rows stand in for it.
        self.last_fetch_exception: BaseException | None = None
        self._review_key = token_bytes(32)
        self._claim_lock = Lock()
        self._verified_cache_connection: RobotConnection | None = None

    def _connection(self) -> RobotConnection:
        return RobotConnection.for_settings(self._config)

    def validate_connection_settings(self) -> None:
        """Validate local credentials and endpoint configuration without API calls."""
        self._connection()

    async def test_connection(self) -> dict:
        """Check the authenticated list route, including an empty account."""
        servers = await self.list_servers()
        return {"connected": True, "server_count": len(servers)}

    async def list_servers(self) -> list[dict]:
        return await asyncio.to_thread(lambda: read_servers(self._connection()))

    async def list_servers_for_fleet(self) -> list[dict]:
        """Read SSH selection rows with provenance from the same connection."""
        def read() -> list[dict]:
            connection = self._connection()
            namespace = connection.fleet_namespace()
            return [{**row, "fleet_identity": namespace} for row in read_servers(connection)]

        return await asyncio.to_thread(read)

    async def get_server(self, server_number: int) -> dict:
        number = parse_server_number(server_number)
        return await asyncio.to_thread(lambda: read_server(self._connection(), number))

    async def get_reset_capabilities(self, server_number: int) -> dict:
        number = parse_server_number(server_number)
        return await asyncio.to_thread(lambda: read_capabilities(self._connection(), number))

    @staticmethod
    def _label_bound_scope(connection: RobotConnection, key: bytes, account: str) -> str:
        identity = encode(("servonaut-robot-login-v2", connection.fleet_namespace(), account.casefold()))
        return hmac.digest(key, identity.encode("ascii"), "sha256").hex()

    def _receipt_scopes(self, connection: RobotConnection, journal: RobotResetJournal) -> tuple[str, ...]:
        key = journal.key()
        login = connection.login_scope(key)
        credential = connection.sign(key, "servonaut-robot-credential-v1", None)
        previous = journal.label_bound_scopes(lambda account: self._label_bound_scope(connection, key, account))
        return (login, credential, *(scope for scope in previous if scope not in (login, credential)))

    def _journal(self) -> RobotResetJournal:
        return RobotResetJournal()

    def _cache(self, connection: RobotConnection) -> CacheService:
        cache_scope = self._label_bound_scope(connection, self._journal().key(), self.account)
        path = account_cache_path(self._config.cache_path, cache_scope)
        return CacheService(self._config.cache_ttl_seconds, cache_path=Path(path))

    def get_cached_instances(self) -> list[dict]:
        try:
            connection = self._connection()
            if self._verified_cache_connection != connection:
                return []
            return self._login_rows(self._cache(connection).load_any() or [], connection.fleet_namespace())
        except RobotError:
            return []

    def is_cache_fresh(self) -> bool:
        try:
            connection = self._connection()
            return self._verified_cache_connection == connection and self._cache(connection).is_fresh()
        except RobotError:
            return False

    def has_cached_instances(self) -> bool:
        try:
            connection = self._connection()
            return self._verified_cache_connection == connection and self._cache(connection).load_any() is not None
        except RobotError:
            return False

    async def fetch_instances_cached(self, force_refresh: bool = False) -> list[dict]:
        return await asyncio.to_thread(self._fleet_rows, force_refresh)

    def _fleet_rows(self, force_refresh: bool) -> list[dict]:
        self.last_fetch_error, self.last_fetch_partial = None, False
        self.last_fetch_exception = None
        connection = self._connection()
        namespace = connection.fleet_namespace()
        if self._verified_cache_connection != connection:
            self._verified_cache_connection = None
        try:
            cache = self._cache(connection)
        except RobotError:
            cache = None
        if (
            self._verified_cache_connection == connection and cache is not None
            and not force_refresh and (cached := cache.load()) is not None
        ):
            return self._login_rows(cached, namespace)
        try:
            rows = [self._fleet_row(server, namespace) for server in read_servers(connection)]
        except RobotError as exc:
            self.last_fetch_error = str(exc)
            self.last_fetch_exception = exc
            if isinstance(exc, RobotAuthenticationError) or (
                isinstance(exc, RobotRequestError) and exc.status == 403
            ):
                self._verified_cache_connection = None
                raise
            verified = self._verified_cache_connection == connection
            fallback = cache.load_any() if cache is not None and verified else None
            if fallback is None:
                raise
            self.last_fetch_partial = True
            return self._login_rows(fallback, namespace)
        if cache is not None:
            cache.save(rows)
        self._verified_cache_connection = connection
        return self._login_rows(rows, namespace)

    def _login_rows(self, rows: list[dict], namespace: str) -> list[dict]:
        configured_key = self._config.default_local_ssh_key
        key = None
        if isinstance(configured_key, str):
            # OpenSSH owns the key file. The row only carries its path.
            value = configured_key.removeprefix("file:") if configured_key.startswith("file:") else resolve_secret(configured_key)
            if value and value.isprintable():
                key = value
        current = []
        for row in rows:
            if not isinstance(row, dict) or row.get("is_hetzner_robot") is not True:
                continue
            try:
                number = parse_server_number(row.get("robot_server_number"))
            except RobotError:
                continue
            if row.get("id") != self._instance_id(namespace, number):
                continue
            current.append({
                **row, "account": self.account,
                "state": "unknown", "username": self._config.default_username or "root", "ssh_key": key,
            })
        return current

    @staticmethod
    def _instance_id(namespace: str, number: int) -> str:
        return f"{HETZNER_ROBOT}-v2-{namespace}-{number}"

    def fleet_instance_id(self, server_number: int) -> str:
        return self._instance_id(self._connection().fleet_namespace(), parse_server_number(server_number))

    def fleet_row(self, view: dict) -> dict:
        """Turn verified Robot inventory into an SSH workflow row."""
        namespace = self._connection().fleet_namespace()
        if view.get("fleet_identity") != namespace:
            raise RobotReviewChanged("The Robot account identity changed. Refresh the inventory before opening this server.")
        return self._login_rows([self._fleet_row(view, namespace)], namespace)[0]

    def _fleet_row(self, view: dict, namespace: str) -> dict:
        number = parse_server_number(view["server_number"])
        return {
            "id": self._instance_id(namespace, number),
            "provider_id": str(number), "robot_server_number": number, "account": self.account,
            "provider": HETZNER_ROBOT, "is_hetzner_robot": True,
            "name": view["name"], "type": view["product"], "region": view["datacenter"],
            "state": view["runtime_state"], "provisioning_status": view["provisioning_status"],
            "public_ip": view["primary_ipv4"] or next(iter(view["ips"]), None), "private_ip": None, "key_name": "",
        }

    @staticmethod
    def _method(method: str) -> str:
        if not isinstance(method, str) or method not in RESET_METHODS:
            raise RobotUnsupportedReset("Select a software or hardware Robot reset.")
        return RESET_METHODS[method]

    def _review_target(self, connection: RobotConnection, number: int, method: str) -> dict:
        server = read_server(connection, number)
        capabilities = read_capabilities(connection, number)
        if method not in capabilities["methods"]:
            raise RobotUnsupportedReset("Robot does not offer the selected reset method for this server.")
        return {
            "provider": HETZNER_ROBOT, "account": self.account, "server_number": number,
            "method": method, "server": server, "capabilities": capabilities,
        }

    async def prepare_reset(self, server_number: int, method: str) -> dict:
        number = parse_server_number(server_number)
        self._method(method)

        def prepare() -> dict:
            connection = self._connection()
            preview = self._review_target(connection, number, method)
            journal = self._journal()
            scopes = self._receipt_scopes(connection, journal)
            journal.require_unoccupied(number, scopes)
            if journal.has_acknowledgement(number, scopes):
                preview["prior_reset_may_have_happened"] = True
            issued_at = time.time()
            preview.update(marker=token_hex(16), issued_at=issued_at, expires_at=issued_at + self._review_ttl())
            preview["verification"] = connection.sign(self._review_key, "robot-reset-review-v2", preview)
            return preview

        return await asyncio.to_thread(prepare)

    def _review_ttl(self) -> float:
        ttl = self._config.reset_review_ttl_seconds
        if type(ttl) not in (int, float) or not math.isfinite(ttl) or ttl <= 0:
            raise RobotError("Configure a positive Robot review expiry.")
        return min(ttl, mutation_confirm_ttl_seconds())

    async def apply_reset(
        self, server_number: int, method: str, *, expected: dict,
        require_current: Callable[[], None] | None = None,
    ) -> dict:
        number = parse_server_number(server_number)
        mode = self._method(method)
        return await asyncio.to_thread(self._apply_reset, number, method, mode, expected, require_current)

    def _verify_review(self, connection: RobotConnection, number: int, method: str, expected: dict) -> dict:
        if not isinstance(expected, dict):
            raise RobotReviewChanged("Review the exact Robot server and reset method first.")
        review = {key: value for key, value in expected.items() if key != "verification"}
        verification = expected.get("verification")
        try:
            signed = connection.sign(self._review_key, "robot-reset-review-v2", review)
        except (TypeError, ValueError):
            raise RobotReviewChanged("Review the exact Robot server and reset method first.") from None
        if not isinstance(verification, str) or not verification.isascii() or not hmac.compare_digest(signed, verification):
            raise RobotReviewChanged("This Robot review belongs to a different connection or target.")
        if (
            review.get("account") != self.account or review.get("server_number") != number
            or review.get("method") != method or review["expires_at"] <= time.time()
        ):
            raise RobotReviewChanged("This Robot review expired or names a different account, server or reset method.")
        return review

    def _apply_reset(
        self, number: int, method: str, mode: str, expected: dict,
        require_current: Callable[[], None] | None,
    ) -> dict:
        connection = self._connection()
        journal = self._journal()
        scopes = self._receipt_scopes(connection, journal)
        review = self._verify_review(connection, number, method, expected)
        current = self._review_target(connection, number, method)
        review_metadata = {"marker", "issued_at", "expires_at", "prior_reset_may_have_happened"}
        if current != {key: value for key, value in review.items() if key not in review_metadata}:
            raise RobotReviewChanged("Robot server details or reset capabilities changed. Review them again.")
        receipt = {
            "provider": HETZNER_ROBOT, "account": self.account, "server_number": number, "method": method,
            "marker": review["marker"], "status": "unknown", "detail": _UNKNOWN, "submitted_at": time.time(),
        }
        self._require_reset_access(connection, require_current, review["expires_at"])
        with ExitStack() as submission:
            # Only this service can verify its live review. A concurrent replay
            # must see the durable claim before it observes the submission lock.
            with self._claim_lock:
                held = submission.enter_context(journal.submission_lock(receipt["marker"]))
                if not held:
                    return journal.status(scopes, number, receipt["marker"]).view()
                if (previous := journal.claim(scopes, receipt, review)) is not None:
                    return previous
            return self._send_claimed_reset(connection, journal, scopes[0], mode, review, receipt, require_current)

    def _send_claimed_reset(
        self, connection: RobotConnection, journal: RobotResetJournal, scope: str, mode: str,
        review: dict, receipt: dict, require_current: Callable[[], None] | None,
    ) -> dict:
        self._audit(receipt, "submitting")
        # A competing journal writer can delay the claim while access or expiry changes.
        try:
            self._require_reset_access(connection, require_current, review["expires_at"])
        except RobotError as exc:
            reason = "review_expired" if isinstance(exc, _RobotReviewExpired) else "access_changed"
            receipt.update(status="failed", detail=str(exc), reason=reason, submitted=False)
            journal.finish(scope, receipt)
            self._audit(receipt, receipt["status"])
            return receipt
        self._submit_reset(connection, receipt["server_number"], mode, review["server"], receipt)
        try:
            journal.finish(scope, receipt)
        except RobotError:
            # The pre-submission claim remains unknown if the receipt cannot be persisted.
            receipt.update(status="unknown", detail=_UNKNOWN)
            receipt.pop("accepted_at", None)
        self._audit(receipt, receipt["status"])
        return receipt

    def _require_reset_access(
        self, connection: RobotConnection, require_current: Callable[[], None] | None, expires_at: float,
    ) -> None:
        if require_current is not None:
            require_current()
        if self._connection() != connection:
            raise RobotReviewChanged("The Robot web-service login changed. Review the reset again.")
        if expires_at <= time.time():
            raise _RobotReviewExpired("The Robot reset review expired before submission. Review it again.")

    @staticmethod
    def _submit_reset(connection: RobotConnection, number: int, mode: str, server: dict, receipt: dict) -> None:
        try:
            body = connection.request("POST", f"/reset/{number}", data={"type": mode})
            validate_reset_reply(body, server, mode)
        except RobotRateLimited as exc:
            receipt.update(
                status="failed", detail=str(exc), reason="rate_limited",
                retry_after_seconds=exc.retry_after_seconds, limit_window_seconds=exc.limit_window_seconds,
                limit_requests=exc.limit_requests,
            )
        except RobotAuthenticationError as exc:
            receipt.update(status="failed", detail=str(exc), reason="authentication")
        except RobotRequestError as exc:
            if exc.request_not_sent:
                receipt.update(status="failed", detail="The Robot reset request was not sent.",
                               reason="request_not_sent", submitted=False)
            elif (exc.status, exc.code) in _REJECTIONS:
                receipt.update(status="failed", detail=str(exc), reason=exc.code)
        except RobotError:
            # An incomplete or contradictory acknowledgement cannot prove acceptance.
            return
        else:
            receipt.update(status="accepted", detail="Robot accepted the reset request.", accepted_at=time.time())

    async def get_reset_status(self, server_number: int, *, marker: str | None = None) -> dict:
        number = parse_server_number(server_number)
        if marker is not None and (not isinstance(marker, str) or _MARKER.fullmatch(marker) is None):
            raise RobotError("Use the recovery marker from the original Robot reset receipt.")

        def read() -> dict:
            connection = self._connection()
            journal = self._journal()
            record = journal.status(self._receipt_scopes(connection, journal), number, marker)
            self._verify_receipt_target(connection, record, number)
            return record.view()

        return await asyncio.to_thread(read)

    async def list_pending_resets(self) -> list[dict]:
        def read() -> list[dict]:
            connection = self._connection()
            journal = self._journal()
            try:
                read_servers(connection)
            except RobotError:
                raise RobotError(_MISSING_RECEIPT) from None
            result = []
            for record in journal.pending(self._receipt_scopes(connection, journal)):
                self._verify_receipt_target(connection, record, record.receipt["server_number"])
                result.append(record.view())
            return result

        return await asyncio.to_thread(read)

    def _verify_receipt_target(self, connection: RobotConnection, record: RobotResetRecord, number: int) -> dict:
        if record.receipt["provider"] != HETZNER_ROBOT or record.receipt["server_number"] != number:
            raise RobotError(_MISSING_RECEIPT)
        try:
            observed = {
                "server": read_server(connection, number),
                "capabilities": read_capabilities(connection, number, require_success=True),
            }
            if self._connection() != connection:
                raise RobotError(_MISSING_RECEIPT)
        except RobotError:
            raise RobotError(_MISSING_RECEIPT) from None
        return observed

    def _acknowledgement_review(
        self, connection: RobotConnection, record: RobotResetRecord, number: int, prepared_at: float | None = None,
    ) -> dict:
        observed = self._verify_receipt_target(connection, record, number)
        if not record.acknowledgeable:
            raise RobotError("This Robot receipt is no longer eligible for acknowledgement.")
        receipt = record.receipt
        review = acknowledgement_review(
            family="robot", account=self.account, operation=f"{receipt['method']}-reset",
            target=str(number), marker=receipt["marker"], receipt=receipt,
            proof_mode="exact_robot_server" if record.review is not None else "original_robot_login",
            evidence={"observed": observed, "original_review": record.review, "scope": record.scope},
            credential=connection.sign(self._review_key, "robot-acknowledgement-v1", None),
            prepared_at=prepared_at,
        )
        server = observed["server"]
        review.update(server_name=server["name"], server_address=server["primary_ipv4"] or next(iter(server["ips"]), ""))
        return review

    async def prepare_reset_acknowledgement(
        self, server_number: int, marker: str, *, require_current: Callable[[], None],
    ) -> dict:
        number = parse_server_number(server_number)
        self._require_receipt_marker(marker)

        def prepare() -> dict:
            require_current()
            connection, journal = self._connection(), self._journal()
            record = journal.status(self._receipt_scopes(connection, journal), number, marker)
            review = self._acknowledgement_review(connection, record, number)
            self._require_acknowledgement_access(connection, review, require_current)
            return review

        return await asyncio.to_thread(prepare)

    async def acknowledge_reset(
        self, server_number: int, marker: str, *, expected: dict, confirmation: str,
        surface: str, require_current: Callable[[], None],
    ) -> dict:
        try:
            number = parse_server_number(server_number)
            self._require_receipt_marker(marker)
            return await asyncio.to_thread(
                self._acknowledge_reset, number, marker, expected, confirmation, surface, require_current,
            )
        except RobotError:
            operation = expected.get("operation") if isinstance(expected, dict) else None
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="robot",
                operation=operation if isinstance(operation, str) and operation in ("hardware-reset", "software-reset") else None,
                surface=surface if isinstance(surface, str) and surface in ("cli", "tui") else None,
            )
            raise

    @staticmethod
    def _require_receipt_marker(marker: str) -> None:
        if not isinstance(marker, str) or _MARKER.fullmatch(marker) is None:
            raise RobotError(_MISSING_RECEIPT)

    def _require_acknowledgement_access(
        self, connection: RobotConnection, review: dict, require_current: Callable[[], None],
    ) -> float:
        try:
            prepared_at = acknowledgement_prepared_at(review)
        except ValueError as exc:
            raise RobotError(str(exc)) from None
        self._require_reset_access(connection, require_current, prepared_at + self._review_ttl())
        return prepared_at

    def _acknowledge_reset(
        self, number: int, marker: str, expected: dict, confirmation: str, surface: str,
        require_current: Callable[[], None],
    ) -> dict:
        connection, journal = self._connection(), self._journal()
        prepared_at = self._require_acknowledgement_access(connection, expected, require_current)
        scopes = self._receipt_scopes(connection, journal)
        record = journal.status(scopes, number, marker)
        if not record.acknowledgeable:
            self._verify_receipt_target(connection, record, number)
            raise RobotError("This Robot receipt is no longer eligible for acknowledgement.")
        with journal.submission_lock(marker) as held:
            if not held:
                raise RobotError(_MISSING_RECEIPT)
            fresh = self._acknowledgement_review(connection, record, number, prepared_at)

            def disposition_for_current_review() -> dict:
                self._require_acknowledgement_access(connection, expected, require_current)
                verify_acknowledgement(expected, fresh, confirmation)
                return operator_disposition(fresh, record.receipt, surface=surface, provider_ids=[number])

            disposition = journal.acknowledge(
                scopes, record, audit_path=self._config.audit_path,
                disposition_for_current_review=disposition_for_current_review,
            )
        return {**record.receipt, "disposition": disposition}

    def _audit(self, receipt: dict, status: str) -> None:
        path = Path(self._config.audit_path).expanduser()
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8") as target:
                row = {key: receipt[key] for key in ("provider", "account", "server_number", "method", "marker")}
                row.update(action="reset", status=status, timestamp=datetime.now(timezone.utc).isoformat())
                target.write(encode(row) + "\n")
        except OSError:
            logger.warning("Could not write the local Robot reset audit.")
