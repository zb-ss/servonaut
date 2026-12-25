"""Local Storage Box tools with a password-free request and review contract."""
from __future__ import annotations

import json
import secrets
import time
from typing import Any

from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.mcp.hetzner_audit import ConfirmationDenied, audit_ids, audit_operation, audit_selected_id
from servonaut.services.accounts import UnknownAccountError
from servonaut.services.hetzner_storage_box_review import OPERATIONS, PASSWORD_OPERATIONS, box_arguments
from servonaut.utils.markup import single_line_text
from servonaut.services.tool_failures import tool_failure

BOX_MCP_OPERATIONS = tuple(operation for operation in OPERATIONS if operation not in PASSWORD_OPERATIONS)
_ALLOWED = frozenset(BOX_MCP_OPERATIONS)


class HetznerStorageBoxTools:
    async def hetzner_list_storage_boxes(self, account: str = "") -> str:
        return await self._read_box_tool("list_storage_boxes", "storage_boxes", account)

    async def hetzner_get_storage_box(self, box_id: int, account: str = "") -> str:
        return await self._read_box_tool("get_storage_box", "storage_box", account, box_id=box_id)

    async def hetzner_list_storage_box_types(self, account: str = "") -> str:
        return await self._read_box_tool("list_storage_box_types", "storage_box_types", account)

    async def hetzner_list_storage_box_snapshots(self, box_id: int, account: str = "") -> str:
        return await self._read_box_tool("list_storage_box_snapshots", "snapshots", account, box_id=box_id)

    async def hetzner_list_storage_box_subaccounts(self, box_id: int, account: str = "") -> str:
        return await self._read_box_tool("list_storage_box_subaccounts", "subaccounts", account, box_id=box_id)

    async def hetzner_list_pending_storage_box_actions(self, account: str = "") -> str:
        return await self._read_box_tool("list_pending_storage_box_actions", "receipts", account)

    async def hetzner_get_storage_box_action_status(
        self, operation: str, target: int | str, marker: str, account: str = "",
    ) -> str:
        return await self._read_box_tool(
            "get_storage_box_action_status", None, account, operation=operation, target=target, marker=marker,
        )

    def _box_project(self, account: str):
        if not isinstance(account, str) or (account and not account.strip()):
            raise ValueError("Account must be a Hetzner project label.")
        return self._hetzner_project(account)

    async def _read_box_tool(self, method: str, field: str | None, account: str, **arguments) -> str:
        tool = f"hetzner_{method}"
        audit = self._with_account({**audit_ids(arguments, "box_id"),
                                   **audit_operation(arguments.get("operation"), _ALLOWED)},
                                   self._hetzner_audit_account(account))
        target = audit_selected_id(arguments.get("target"))
        if target is not None:
            audit["box_id"] = target
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if field is None and "operation" not in audit:
                raise ValueError("Check this operation in the interactive Storage Boxes workspace.")
            project, service = self._box_project(account)
            audit["account"] = project
            refusal = self._hetzner_refusal(tool, audit, project)
            if refusal:
                return refusal
            result = await getattr(service, method)(**arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:  # API boundary
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"storage_box_read_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        if field is None:
            audit.update(audit_ids(result, "box_id", "resource_id"))
        self._audit.log(tool, audit, "Read Storage Box data", True)
        if field is None:
            return json.dumps({**result, "account": project})
        if field == "receipts":
            result = [{**row, "account": project} for row in result if row["operation"] in _ALLOWED]
        return json.dumps({"account": project, field: result})

    async def hetzner_apply_storage_box_action(
        self, operation: str, arguments: dict[str, Any], account: str = "", confirm: str = "",
    ) -> str:
        tool = "hetzner_apply_storage_box_action"
        audit = self._with_account({**audit_operation(operation, _ALLOWED),
                                   **audit_ids(arguments, "box_id", "snapshot_id", "subaccount_id", "type_id")},
                                   self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if not isinstance(confirm, str) or not isinstance(arguments, dict):
                raise ValueError("Use an arguments object and the confirmation token from a Storage Box review.")
            staged = self._box_reviews.pop(confirm, None) if confirm else None
            if not isinstance(operation, str) or operation not in _ALLOWED:
                raise ValueError("Choose a supported local MCP Storage Box operation.")
            arguments = box_arguments(operation, arguments)
            project, service = self._box_project(account)
            audit["account"] = project
            refusal = self._hetzner_refusal(tool, audit, project)
            if refusal:
                return refusal
            signature = json.dumps([project, operation, arguments], sort_keys=True)
            if not confirm:
                result = await self._stage_box_review(operation, project, service, signature, arguments)
                self._audit.log(tool, audit, "", False, "confirmation_required")
                return json.dumps(result)
            result = await self._submit_box_review(staged, operation, project, service, signature, arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:  # API boundary
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"storage_box_action_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        status = result["status"]
        self._audit.log(tool, audit, status, status not in {"failed", "unknown", "not_sent"})
        return json.dumps(result)

    async def _stage_box_review(self, operation, project, service, signature, arguments) -> dict:
        preview = await service.prepare_storage_box_action(operation, **arguments)
        if preview.get("requires_password"):
            raise ValueError("Open the interactive Storage Boxes workspace for this operation.")
        now = time.monotonic()
        self._box_reviews = {token: state for token, state in self._box_reviews.items() if state[0] > now}
        token = secrets.token_urlsafe(24)
        self._box_reviews[token] = (now + mutation_confirm_ttl_seconds(), service, signature, json.dumps(preview))
        target = f"{project}/storage-box/{preview['target']}"
        if "snapshot_id" in arguments:
            target += f"/snapshot/{arguments['snapshot_id']}"
        if "subaccount_id" in arguments:
            target += f"/subaccount/{arguments['subaccount_id']}"
        displayed = {key: value for key, value in preview.items() if key != "requires_password"}
        return {**displayed, "status": "confirmation_required", "account": project, "confirm": token,
                "confirmation_target": target}

    async def _submit_box_review(self, staged, operation, project, service, signature, arguments) -> dict:
        if staged is None or staged[0] <= time.monotonic():
            raise ConfirmationDenied(
                "The Storage Box confirmation is unknown, expired or already used. Review the change again."
            )
        _, selected_service, reviewed_signature, preview = staged
        if selected_service is not service or reviewed_signature != signature:
            raise ConfirmationDenied("The selected Storage Box project or change differs from the review.")
        result = await service.apply_storage_box_action(operation, expected=json.loads(preview), **arguments)
        return {**result, "account": project}
