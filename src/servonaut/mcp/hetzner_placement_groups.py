"""Local MCP tools for project-scoped Hetzner spread placement groups."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import time
from typing import Any

from servonaut.config.accounts import primary_label
from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.mcp.hetzner_audit import ConfirmationDenied, audit_ids
from servonaut.services.accounts import UnknownAccountError
from servonaut.utils.hetzner_placement_actions import (
    grouped_server_recovery_receipt,
    grouped_server_review,
    incomplete_grouped_server_receipt,
    placement_action_receipt,
    placement_receipt_project,
    prepare_placement_request,
)
from servonaut.utils.markup import single_line_text
from servonaut.services.tool_failures import tool_failure


class HetznerPlacementTools:
    """Placement group handlers for ServonautTools."""

    async def hetzner_list_placement_groups(self, account: str = "") -> str:
        return await self._read_placement_groups(
            "hetzner_list_placement_groups", "list_placement_groups", account, {},
        )

    async def hetzner_get_placement_group(self, group_id: int, account: str = "") -> str:
        return await self._read_placement_groups(
            "hetzner_get_placement_group", "get_placement_group", account, {"group_id": group_id},
        )

    async def hetzner_get_placement_group_action_status(self, receipt: dict, account: str = "") -> str:
        return await self._read_placement_groups(
            "hetzner_get_placement_group_action_status", "get_placement_group_action_status",
            account, {"receipt": receipt},
        )

    async def hetzner_get_grouped_server_create_status(
        self, name: str, account: str = "", marker: str | None = None,
    ) -> str:
        arguments = {"name": name, "marker": marker} if marker is not None else {"name": name}
        return await self._read_placement_groups(
            "hetzner_get_grouped_server_create_status", "get_grouped_server_create_status", account, arguments,
        )

    async def hetzner_create_placement_group(self, name: str, account: str = "", confirm: str = "") -> str:
        return await self._write_placement_group(
            "hetzner_create_placement_group", "create", account, confirm, {"name": name},
        )

    async def hetzner_add_server_to_placement_group(
        self, group_id: int, server: int | str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_placement_group(
            "hetzner_add_server_to_placement_group", "add_server", account, confirm,
            {"group_id": group_id, "server": server},
        )

    async def hetzner_remove_server_from_placement_group(
        self, group_id: int, server: int | str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._write_placement_group(
            "hetzner_remove_server_from_placement_group", "remove_server", account, confirm,
            {"group_id": group_id, "server": server},
        )

    async def hetzner_delete_placement_group(self, group_id: int, account: str = "", confirm: str = "") -> str:
        return await self._write_placement_group(
            "hetzner_delete_placement_group", "delete", account, confirm, {"group_id": group_id},
        )

    def _placement_project(self, account: str) -> tuple[str, Any]:
        if self._accounts is not None and self._accounts.configured_accounts("hetzner"):
            ref = self._accounts.account("hetzner", account or None)
            return ref.label, self._accounts.service("hetzner", ref.label)
        service = self._account_service("hetzner", account, self._hetzner_service)
        return primary_label("hetzner", self._config_manager.get()), service

    @staticmethod
    def _placement_audit_args(arguments: dict) -> dict:
        return audit_ids(arguments, "group_id", "server_id", "server")

    @staticmethod
    def _validate_placement_account(account: str) -> None:
        if not isinstance(account, str) or (account and not account.strip()):
            raise ValueError("Account must be a project label.")

    async def _read_placement_groups(self, tool: str, method: str, account: str, arguments: dict) -> str:
        audit = self._with_account(self._placement_audit_args(arguments), self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            self._validate_placement_account(account)
            if "receipt" in arguments:
                account = placement_receipt_project(arguments["receipt"], account or None)
            refusal = self._hetzner_refusal(tool, audit, account)
            if refusal:
                return refusal
            project, service = self._placement_project(account)
            audit["account"] = project
            result = await getattr(service, method)(**arguments)
        except UnknownAccountError as exc:
            return self._account_refused(tool, audit, exc)
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"hetzner_placement_read_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        if isinstance(result, list):
            self._audit.log(tool, audit, f"{len(result)} placement groups", True)
            return json.dumps([{**row, "account": project} for row in result])
        if method == "get_grouped_server_create_status":
            result = grouped_server_recovery_receipt(project, arguments["name"], result)
        return self._placement_result(tool, audit, project, result)

    async def _write_placement_group(
        self, tool: str, operation: str, account: str, confirm: str, supplied: dict,
    ) -> str:
        audit = self._with_account(self._placement_audit_args(supplied), self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            self._validate_placement_account(account)
            if not isinstance(confirm, str):
                raise ValueError("Confirm must be the token from the placement group preview.")
            staged = self._take_placement_confirmation(confirm) if confirm else None
            refusal = self._hetzner_refusal(tool, audit, account)
            if refusal:
                return refusal
            project, service = self._placement_project(account)
            audit["account"] = project
            signature = json.dumps([tool, project, supplied], sort_keys=True)
            if staged is None:
                preview = await prepare_placement_request(service, operation, supplied)
                audit.update(self._placement_audit_args(preview["arguments"]))
                return self._stage_placement_confirmation(tool, audit, service, signature, preview)
            _, expected, previous_service, preview = staged
            if expected != signature or previous_service is not service:
                raise ConfirmationDenied("The project, tool, or arguments changed. Request a fresh preview.")
            audit.update(self._placement_audit_args(preview["arguments"]))
            result = await service.apply_placement_group_action(operation, expected=preview, **preview["arguments"])
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"hetzner_placement_write_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        return self._placement_result(tool, audit, project, result)

    def _stage_placement_confirmation(
        self, tool: str, audit: dict, service: Any, signature: str, preview: dict,
    ) -> str:
        now = time.monotonic()
        self._placement_confirm_staging = {
            token: staged for token, staged in self._placement_confirm_staging.items() if staged[0] > now
        }
        token = secrets.token_urlsafe(18)
        self._placement_confirm_staging[token] = (
            now + mutation_confirm_ttl_seconds(), signature, service, preview,
        )
        project = audit["account"]
        self._audit.log(tool, audit, "", False, "confirmation_required")
        return json.dumps({
            **preview, "target": f"{project}/{preview['target']}", "account": project,
            "status": "confirmation_required", "confirm": token,
            "next_step": "Review the preview with the user, then pass the token with the same arguments.",
        })

    def _take_placement_confirmation(self, token: str) -> tuple[float, str, Any, dict]:
        # An identical concurrent call must find the token consumed before any provider await.
        staged = self._placement_confirm_staging.pop(token, None)
        if staged is None or staged[0] <= time.monotonic():
            raise ConfirmationDenied("Confirmation token is unknown, expired, or already used.")
        return staged

    def _placement_result(self, tool: str, audit: dict, project: str, result: dict) -> str:
        status = result.get("status", "success")
        self._audit.log(tool, audit, status, status not in {"failed", "partial", "unknown"})
        return json.dumps(placement_action_receipt(project, result))

    async def _create_grouped_server(self, account: str, confirm: str, arguments: dict) -> str:
        tool = "hetzner_create_server"
        audit = self._placement_audit_args({"group_id": arguments.get("placement_group_id")})
        audit.update(_grouped_server_audit_args(arguments))
        self._with_account(audit, self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            self._validate_placement_account(account)
            if not isinstance(confirm, str):
                raise ValueError("Confirm must be the token from the grouped launch preview.")
            staged = self._take_placement_confirmation(confirm) if confirm else None
            if arguments.get("placement_group_id") is None:
                raise ValueError("A grouped launch confirmation requires its placement group.")
            refusal = self._hetzner_refusal(tool, audit, account)
            if refusal:
                return refusal
            project, service = self._placement_project(account)
            audit["account"] = project
            signature = json.dumps([tool, project, arguments], sort_keys=True)
            if staged is not None and (staged[1] != signature or staged[2] is not service):
                raise ConfirmationDenied("The project or grouped server options changed. Request a fresh preview.")
            reviewed = staged[3]["verification"] if staged is not None else None
            return await self._submit_grouped_server(tool, audit, service, signature, arguments, reviewed)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"hetzner_grouped_create_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"

    async def _submit_grouped_server(
        self, tool: str, audit: dict, service: Any, signature: str, arguments: dict, reviewed: str | None,
    ) -> str:
        from servonaut.services.hetzner_service import HetznerCreateDeclined, HetznerPlacementCreateIncomplete

        preview = None

        def review(summary: dict) -> bool:
            nonlocal preview
            audit.update(_grouped_server_audit_args(summary))
            preview = grouped_server_review(summary, arguments["wait_until_running"])
            fingerprint = service.placement_group_review_fingerprint(preview)
            preview.pop("_recovery_fingerprint", None)
            preview["verification"] = fingerprint
            return reviewed is not None and hmac.compare_digest(reviewed, fingerprint)

        try:
            instance = await service.create_server(**arguments, confirm=review)
        except HetznerCreateDeclined:
            if reviewed is not None or preview is None:
                raise ConfirmationDenied("The grouped launch changed. Request a fresh preview.") from None
            return self._stage_placement_confirmation(tool, audit, service, signature, preview)
        except HetznerPlacementCreateIncomplete as exc:
            project = audit["account"]
            receipt = incomplete_grouped_server_receipt(project, arguments["name"], exc)
            return self._placement_result(tool, audit, project, receipt)
        return self._hetzner_created_server_result(audit, instance)


def _grouped_server_audit_args(arguments: dict) -> dict[str, str]:
    audit = {}
    for field, pattern in (("name", r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}"),
                           ("server_type", r"[a-zA-Z0-9][a-zA-Z0-9-]{0,31}")):
        value = arguments.get(field)
        if isinstance(value, str) and re.fullmatch(pattern, value):
            audit[field] = value
    return audit
