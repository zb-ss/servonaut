"""Stdio-only tools for one explicitly selected Hetzner Robot account."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable

from servonaut.config.accounts import HETZNER_ROBOT, label_problem
from servonaut.config.manager import SavedRobotAccess
from servonaut.mcp.guards import GuardLevel
from servonaut.services.accounts.registry import UnknownAccountError
from servonaut.services.hetzner_robot_api import RobotError, RobotRateLimited
from servonaut.services.hetzner_robot_service import HetznerRobotService, reset_confirmation


class RobotTools:
    """Drive the same reviewed, single-submission flow as the local UI."""

    _robot_stdio = False
    _robot_review: tuple[dict, tuple[int, int, int]] | None = None

    def enable_local_robot_tools(self) -> None:
        """Bind Robot tools to an explicitly constructed stdio server."""
        self._robot_stdio = True

    @property
    def has_hetzner_robot(self) -> bool:
        return (
            self._robot_stdio and self._has_provider(HETZNER_ROBOT, None)
            and self._robot_access() is not None
        )

    def _robot_access(self) -> SavedRobotAccess | None:
        return self._config_manager.read_current_robot_access()

    async def _robot_call(
        self, tool: str, account: str, operate: Callable[[HetznerRobotService], Awaitable[dict | list]],
        *, number: int | None = None, method: str | None = None,
    ) -> str:
        args = {"provider": HETZNER_ROBOT}
        if type(account) is str and label_problem(account) is None:
            args["account"] = account
        if type(number) is int:
            args["server_number"] = number
        if method is not None:
            args["method"] = method
        allowed, reason = self._guard.check_tool(tool)
        applying = tool in {"hetzner_robot_reset_software", "hetzner_robot_reset_hardware"}
        if not self._robot_stdio:
            return self._robot_error(tool, args, "local_only", "Use the local stdio MCP server.")
        access = self._robot_access()
        if access is None:
            self._robot_review = None
            return self._robot_error(tool, args, "access_changed", "Robot is disabled or its settings changed. Reconnect after checking Settings.")
        if not allowed or (applying and access.guard_level != GuardLevel.DANGEROUS):
            if applying:
                self._robot_review = None
            return self._robot_error(
                tool, args, "guard_denied", reason if not allowed else "Reset requires the dangerous guard tier.",
            )
        if not self._has_provider(HETZNER_ROBOT, None) or "account" not in args:
            return self._robot_error(tool, args, "unavailable", "Select a configured Robot account.")
        try:
            service = self._accounts.service(HETZNER_ROBOT, account)
            args["account"] = service.account
            result = await operate(service)
        except UnknownAccountError:
            return self._robot_error(tool, args, "unavailable", "Select an available Robot account.")
        except RobotRateLimited as exc:
            return self._robot_error(
                tool, args, "rate_limited", str(exc), retry_after_seconds=exc.retry_after_seconds,
                limit_window_seconds=exc.limit_window_seconds, limit_requests=exc.limit_requests,
            )
        except RobotError as exc:
            return self._robot_error(tool, args, "robot_error", str(exc))
        output = json.dumps(result)
        success = not applying or result["status"] == "accepted"
        self._audit.log(tool, args, "", success, "" if success else result["status"])
        return output

    def _robot_error(self, tool: str, args: dict, code: str, message: str, **details: object) -> str:
        self._audit.log(tool, args, "", False, code)
        return json.dumps({"error": {"code": code, "message": message, **details}})

    async def hetzner_robot_list_servers(self, account: str) -> str:
        return await self._robot_call(
            "hetzner_robot_list_servers", account, lambda service: service.list_servers(),
        )

    async def hetzner_robot_get_server(self, account: str, server_number: int) -> str:
        return await self._robot_call(
            "hetzner_robot_get_server", account, lambda service: service.get_server(server_number),
            number=server_number,
        )

    async def hetzner_robot_get_reset_methods(self, account: str, server_number: int) -> str:
        return await self._robot_call(
            "hetzner_robot_get_reset_methods", account,
            lambda service: service.get_reset_capabilities(server_number), number=server_number,
        )

    async def hetzner_robot_get_reset_status(self, account: str, server_number: int, marker: str = "") -> str:
        return await self._robot_call(
            "hetzner_robot_get_reset_status", account,
            lambda service: service.get_reset_status(server_number, marker=marker or None), number=server_number,
        )

    async def hetzner_robot_list_pending_resets(self, account: str) -> str:
        return await self._robot_call(
            "hetzner_robot_list_pending_resets", account, lambda service: service.list_pending_resets(),
        )

    async def hetzner_robot_review_reset(self, account: str, server_number: int, method: str) -> str:
        async def prepare(service: HetznerRobotService) -> dict:
            self._robot_review = None
            access = self._robot_access()
            if access is None:
                raise RobotError("Robot account access changed. Check Settings and reconnect.")
            review = await service.prepare_reset(server_number, method)
            saved = self._robot_access()
            if saved is None or saved.revision != access.revision:
                raise RobotError("Robot settings changed during review. Review the reset again.")
            self._robot_review = (review, access.revision)
            return {
                **{key: value for key, value in review.items() if key != "verification"},
                "confirmation": reset_confirmation(service.account, server_number, method),
                "consequence": (
                    "Interrupts power. Unsaved data can be lost." if method == "hardware"
                    else "Restarts the server and interrupts its services."
                ),
            }

        return await self._robot_call("hetzner_robot_review_reset", account, prepare, number=server_number)

    async def _robot_apply(
        self, method: str, account: str, server_number: int, marker: str, confirmation: str,
    ) -> str:
        async def apply(service: HetznerRobotService) -> dict:
            staged = self._robot_review
            if staged is None:
                raise RobotError("Review the exact account, server and reset method first.")
            review, revision = staged
            if (
                review["marker"] != marker or review["account"] != service.account
                or review["server_number"] != server_number or review["method"] != method
                or confirmation != reset_confirmation(service.account, server_number, method)
            ):
                raise RobotError("Confirm the exact account, server and method from the current Robot review.")
            self._robot_review = None

            def require_current() -> None:
                access = self._robot_access()
                if access is None or access.revision != revision or access.guard_level != GuardLevel.DANGEROUS:
                    raise RobotError("Robot settings or MCP permissions changed. Review the reset again.")

            require_current()
            return await service.apply_reset(
                server_number, method, expected=review, require_current=require_current,
            )

        return await self._robot_call(
            f"hetzner_robot_reset_{method}", account, apply, number=server_number, method=method,
        )

    async def hetzner_robot_reset_software(
        self, account: str, server_number: int, marker: str, confirmation: str,
    ) -> str:
        return await self._robot_apply("software", account, server_number, marker, confirmation)

    async def hetzner_robot_reset_hardware(
        self, account: str, server_number: int, marker: str, confirmation: str,
    ) -> str:
        return await self._robot_apply("hardware", account, server_number, marker, confirmation)
