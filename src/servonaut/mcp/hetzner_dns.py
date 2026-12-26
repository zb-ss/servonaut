"""Local MCP DNS tools with an exact, one-use mutation review."""
from __future__ import annotations

import json
import secrets
import time
from typing import Any

from servonaut.config.schema import mutation_confirm_ttl_seconds
from servonaut.config.accounts import primary_label
from servonaut.mcp.hetzner_audit import ConfirmationDenied, audit_ids, audit_operation, audit_selected_id
from servonaut.services.accounts import UnknownAccountError
from servonaut.services.hetzner_dns import DNSReviewChanged
from servonaut.services.hetzner_dns_rules import DNS_OPERATIONS, DNS_RECORD_TYPES, dns_zone_name
from servonaut.utils.hetzner_dns import DNS_ACTION_ERRORS, dns_receipt, dns_receipt_account, dns_target
from servonaut.utils.markup import single_line_text
from servonaut.services.tool_failures import tool_failure


def _dns_audit_subject(arguments: object, operation: str | None = None) -> dict:
    if not isinstance(arguments, dict):
        return {}
    zone = arguments.get("zone_id", arguments.get("zone"))
    name = zone
    if isinstance(zone, dict):
        name = zone.get("name")
        zone = zone.get("id")
    if operation == "create_zone":
        name = arguments.get("name")
    audit = audit_ids({"zone_id": audit_selected_id(zone)}, "zone_id")
    if isinstance(name, str) and len(name) <= 254 and not name.isdecimal():
        try:
            audit["zone_name"] = dns_zone_name(name)
        except ValueError:
            pass
    record_type = arguments.get("record_type")
    if isinstance(record_type, str) and record_type.upper() in DNS_RECORD_TYPES:
        audit["record_type"] = record_type.upper()
    return audit


class HetznerDNSTools:
    async def hetzner_list_dns_zones(self, account: str = "") -> str:
        return await self._read_dns("list_dns_zones", "zones", account)

    async def hetzner_get_dns_zone(self, zone: int | str, account: str = "") -> str:
        return await self._read_dns("get_dns_zone", "zone", account, zone=zone)

    async def hetzner_list_dns_rrsets(self, zone: int | str, account: str = "") -> str:
        return await self._read_dns("list_dns_rrsets", "rrsets", account, zone=zone)

    async def hetzner_get_dns_rrset(self, zone: int | str, name: str, record_type: str, account: str = "") -> str:
        return await self._read_dns("get_dns_rrset", "rrset", account, zone=zone, name=name, record_type=record_type)

    async def hetzner_list_pending_dns_actions(self, account: str = "") -> str:
        return await self._read_dns("list_pending_dns_actions", "receipts", account)

    async def hetzner_get_dns_action_status(self, receipt: dict[str, Any], account: str = "") -> str:
        return await self._read_dns("get_dns_action_status", None, account, receipt=receipt)

    def _dns_project(self, account: str):
        if not isinstance(account, str) or (account and not account.strip()):
            raise ValueError("Account must be a Hetzner project label.")
        if self._accounts is not None and self._accounts.configured_accounts("hetzner"):
            selected = self._accounts.account("hetzner", account or None)
            return selected.label, self._accounts.service("hetzner", selected.label)
        return primary_label("hetzner", self._config_manager.get()), self._account_service(
            "hetzner", account, self._hetzner_service,
        )

    async def _read_dns(self, method: str, field: str | None, account: str, **arguments) -> str:
        tool = f"hetzner_{method}"
        audit = self._with_account(_dns_audit_subject(arguments), self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if field is None:
                account = dns_receipt_account(arguments["receipt"], account or None)
            project, service = self._dns_project(account)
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
            self._audit.log(tool, audit, "", False, f"dns_read_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        if isinstance(result, dict):
            audit.update(_dns_audit_subject({"zone": result} if field == "zone" else result))
            audit.update(audit_operation(result.get("operation"), DNS_OPERATIONS))
        self._audit.log(tool, audit, "Read DNS data", True)
        if field is None:
            return json.dumps(dns_receipt(project, result))
        if field == "receipts":
            result = [dns_receipt(project, row) for row in result]
        return json.dumps({"account": project, field: result})

    async def hetzner_apply_dns_action(
        self, operation: str, arguments: dict[str, Any], account: str = "", confirm: str = "",
    ) -> str:
        tool = "hetzner_apply_dns_action"
        audit = self._with_account({**audit_operation(operation, DNS_OPERATIONS), **_dns_audit_subject(arguments, operation)},
                                   self._hetzner_audit_account(account))
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        try:
            if not isinstance(confirm, str) or not isinstance(arguments, dict):
                raise ValueError("Use an arguments object and the confirmation token from a DNS review.")
            staged = self._dns_reviews.pop(confirm, None) if confirm else None
            project, service = self._dns_project(account)
            audit["account"] = project
            refusal = self._hetzner_refusal(tool, audit, project)
            if refusal:
                return refusal
            signature = json.dumps([project, operation, arguments], sort_keys=True)
            if not confirm:
                result = await self._stage_dns_review(operation, project, service, signature, arguments)
                audit.update(_dns_audit_subject(result))
                self._audit.log(tool, audit, "", False, "confirmation_required")
                return json.dumps(result)
            result = await self._submit_dns_review(staged, operation, project, service, signature, arguments, audit)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except (ConfirmationDenied, DNSReviewChanged) as exc:
            self._audit.log(tool, audit, "", False, "confirm_denied")
            return f"Error: {single_line_text(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {single_line_text(str(exc))}"
        except Exception as exc:  # API boundary
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"dns_action_error: {fault.detail}")
            return f"Error: {single_line_text(fault.text)}"
        status = result["status"]
        audit.update(_dns_audit_subject(result))
        self._audit.log(tool, audit, status, status not in DNS_ACTION_ERRORS)
        return json.dumps(result)

    async def _stage_dns_review(self, operation, project, service, signature, arguments) -> dict:
        preview = await service.prepare_dns_action(operation, **arguments)
        now = time.monotonic()
        self._dns_reviews = {token: state for token, state in self._dns_reviews.items() if state[0] > now}
        token = secrets.token_urlsafe(24)
        saved = json.dumps(preview)
        self._dns_reviews[token] = (now + mutation_confirm_ttl_seconds(), service, signature, saved)
        return {**preview, "status": "confirmation_required", "account": project, "confirm": token,
                "confirmation_target": dns_target(project, preview)}

    async def _submit_dns_review(self, staged, operation, project, service, signature, arguments, audit) -> dict:
        if staged is None or staged[0] <= time.monotonic():
            raise ConfirmationDenied("The DNS confirmation is unknown, expired or already used. Review the change again.")
        _, reviewed_service, reviewed_signature, preview = staged
        if reviewed_service is not service or reviewed_signature != signature:
            raise ConfirmationDenied("The DNS project or requested change differs from the review.")
        expected = json.loads(preview)
        audit.update(_dns_audit_subject(expected))
        return dns_receipt(project, await service.apply_dns_action(operation, expected=expected, **arguments))
