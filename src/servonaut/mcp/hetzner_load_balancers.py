"""Local MCP entry points for reviewed Hetzner Cloud Load Balancer actions."""

from __future__ import annotations

import json

from servonaut.mcp.hetzner_audit import ConfirmationDenied, audit_ids
from servonaut.services.accounts import UnknownAccountError
from servonaut.services.hetzner_load_balancer_api import action_arguments
from servonaut.services.hetzner_load_balancer_recovery import validate_marker
from servonaut.services.vault.display import terminal_safe
from servonaut.services.tool_failures import tool_failure


class HetznerLoadBalancerTools:
    async def hetzner_list_load_balancers(self, account: str = "") -> str:
        return await self._lb_read("hetzner_list_load_balancers", "list_load_balancers", account, {})

    async def hetzner_get_load_balancer(self, load_balancer_id: int, account: str = "") -> str:
        return await self._lb_read("hetzner_get_load_balancer", "get_load_balancer", account,
                                   {"load_balancer_id": load_balancer_id})

    async def hetzner_list_load_balancer_types(self, account: str = "") -> str:
        return await self._lb_read("hetzner_list_load_balancer_types", "list_load_balancer_types", account, {})

    async def hetzner_list_load_balancer_certificates(self, account: str = "") -> str:
        return await self._lb_read("hetzner_list_load_balancer_certificates", "list_load_balancer_certificates", account, {})

    async def hetzner_list_pending_load_balancer_actions(self, account: str = "") -> str:
        return await self._lb_read("hetzner_list_pending_load_balancer_actions", "list_pending_load_balancer_actions", account, {})

    async def hetzner_get_load_balancer_action_status(
        self, operation: str, target: str | int, marker: str | None = None, account: str = "",
    ) -> str:
        return await self._lb_read("hetzner_get_load_balancer_action_status", "get_load_balancer_action_status", account,
                                   {"operation": operation, "target": target, "marker": marker})

    async def hetzner_create_load_balancer(
        self, name: str, load_balancer_type: str, location: str, account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_create_load_balancer", "create", account, confirm,
                                    {"name": name, "load_balancer_type": load_balancer_type, "location": location})

    async def hetzner_delete_load_balancer(self, load_balancer_id: int, account: str = "", confirm: str = "") -> str:
        return await self._lb_write("hetzner_delete_load_balancer", "delete", account, confirm,
                                    {"load_balancer_id": load_balancer_id})

    async def hetzner_add_load_balancer_service(
        self, load_balancer_id: int, service: dict, account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_add_load_balancer_service", "add_service", account, confirm,
                                    {"load_balancer_id": load_balancer_id, "service": service})

    async def hetzner_update_load_balancer_service(
        self, load_balancer_id: int, listen_port: int, service: dict, account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_update_load_balancer_service", "update_service", account, confirm,
                                    {"load_balancer_id": load_balancer_id, "listen_port": listen_port, "service": service})

    async def hetzner_delete_load_balancer_service(
        self, load_balancer_id: int, listen_port: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_delete_load_balancer_service", "delete_service", account, confirm,
                                    {"load_balancer_id": load_balancer_id, "listen_port": listen_port})

    async def hetzner_add_load_balancer_target(
        self, load_balancer_id: int, server_id: int, use_private_ip: bool = False,
        account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_add_load_balancer_target", "add_target", account, confirm,
                                    {"load_balancer_id": load_balancer_id, "server_id": server_id,
                                     "use_private_ip": use_private_ip})

    async def hetzner_remove_load_balancer_target(
        self, load_balancer_id: int, server_id: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_remove_load_balancer_target", "remove_target", account, confirm,
                                    {"load_balancer_id": load_balancer_id, "server_id": server_id})

    async def hetzner_attach_load_balancer_network(
        self, load_balancer_id: int, network_id: int, ip: str | None = None,
        account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_attach_load_balancer_network", "attach_network", account, confirm,
                                    {"load_balancer_id": load_balancer_id, "network_id": network_id, "ip": ip})

    async def hetzner_detach_load_balancer_network(
        self, load_balancer_id: int, network_id: int, account: str = "", confirm: str = "",
    ) -> str:
        return await self._lb_write("hetzner_detach_load_balancer_network", "detach_network", account, confirm,
                                    {"load_balancer_id": load_balancer_id, "network_id": network_id})

    def _lb_audit(self, account: str, arguments: dict) -> dict:
        ids = audit_ids(arguments, "load_balancer_id", "listen_port", "server_id", "network_id")
        return self._with_account(ids, self._hetzner_audit_account(account))

    def _lb_refusal(self, tool: str, audit: dict, account: str) -> str | None:
        allowed, reason = self._guard.check_tool(tool)
        if not allowed:
            self._audit.log(tool, audit, "", False, reason)
            return f"Blocked: {reason}"
        if not isinstance(account, str) or (account and not account.strip()):
            raise ValueError("Account must be a project label.")
        return self._hetzner_refusal(tool, audit, account)

    async def _lb_read(self, tool: str, method: str, account: str, arguments: dict) -> str:
        audit = self._lb_audit(account, arguments)
        try:
            refusal = self._lb_refusal(tool, audit, account)
            if refusal:
                return refusal
            project, service = self._hetzner_network_project(account)
            audit["account"] = project
            result = await getattr(service, method)(**arguments)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {terminal_safe(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"hetzner_load_balancer_read_error: {fault.detail}")
            return f"Error: {terminal_safe(fault.text)}"
        return self._lb_result(tool, audit, project, result)

    async def _lb_write(self, tool: str, operation: str, account: str, confirm: str, arguments: dict) -> str:
        audit = self._lb_audit(account, arguments)
        if operation == "create":
            try:
                audit.update(action_arguments(operation, arguments))
            except ValueError:
                pass
        try:
            refusal = self._lb_refusal(tool, audit, account)
            if refusal:
                return refusal
            if not isinstance(confirm, str):
                raise ValueError("Supply the confirmation token from the Load Balancer review.")
            staged = self._take_network_confirmation(confirm) if confirm else None
            project, service = self._hetzner_network_project(account)
            audit["account"] = project
            signature = json.dumps([tool, project, arguments], sort_keys=True)
            if staged is None:
                preview = await service.prepare_load_balancer_action(operation, **arguments)
                _audit_lb_receipt(audit, preview)
                return self._stage_network_confirmation(tool, audit, service, signature, preview, arguments,
                                                        resource="load-balancer/")
            _, expected, previous_service, preview, reviewed = staged
            if expected != signature or previous_service is not service:
                raise ConfirmationDenied("The project, tool, or arguments changed. Request a fresh preview.")
            _audit_lb_receipt(audit, preview)
            result = await service.apply_load_balancer_action(operation, expected=preview, **reviewed)
        except UnknownAccountError as exc:
            return self._hetzner_audit_account_refused(tool, audit, exc)
        except ConfirmationDenied as exc:
            self._audit.log(tool, audit, "", False, "confirm_denied")
            return f"Error: {terminal_safe(str(exc))}"
        except ValueError as exc:
            self._audit.log(tool, audit, "", False, "validation")
            return f"Error: {terminal_safe(str(exc))}"
        except Exception as exc:
            fault = tool_failure(exc, tool)
            self._audit.log(tool, audit, "", False, f"hetzner_load_balancer_write_error: {fault.detail}")
            return f"Error: {terminal_safe(fault.text)}"
        return self._lb_result(tool, audit, project, result)

    def _lb_result(self, tool: str, audit: dict, project: str, result: dict | list) -> str:
        if isinstance(result, list):
            self._audit.log(tool, audit, f"{len(result)} results", True)
            return json.dumps([{**row, "account": project} for row in result])
        status = result.get("status", "success")
        _audit_lb_receipt(audit, result)
        self._audit.log(tool, audit, status, status not in {"failed", "partial", "unknown"})
        response = {**result, "account": project}
        if status in {"pending", "unknown"}:
            response["next_step"] = "Check this recovery marker in the same project before submitting again."
        return json.dumps(response)


def _audit_lb_receipt(audit: dict, receipt: dict) -> None:
    audit.update(audit_ids(receipt, "load_balancer_id", "action_id"))
    marker = receipt.get("marker")
    try:
        validate_marker(marker)
    except ValueError:
        return
    if marker is not None:
        audit["marker"] = marker
