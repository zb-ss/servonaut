"""Dedicated-server commands scoped to a Hetzner Robot account."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections.abc import Callable

from servonaut.cli.prompting import StoppedAtQuestion, read_line
from servonaut.config.accounts import HETZNER_ROBOT
from servonaut.config.manager import ConfigManager
from servonaut.services.accounts.registry import AccountRegistry, UnknownAccountError
from servonaut.services.hetzner_robot_api import RobotError
from servonaut.services.hetzner_robot_service import HetznerRobotService, reset_confirmation

_COMMANDS = {
    "list": "List dedicated servers.",
    "show": "Show a dedicated server.",
    "test-connection": "Check the selected Robot login.",
    "reset-methods": "List the server's supported reset methods.",
    "reset-status": "Read this server's local reset receipt.",
    "pending-resets": "List resets with unresolved outcomes.",
    "acknowledge-reset": "Acknowledge one unresolved reset after independently checking its outcome.",
    "reset-software": "Review and confirm a software reset.",
    "reset-hardware": "Review and confirm a hardware reset.",
}


def add_robot_parser(subparsers: argparse._SubParsersAction) -> None:
    robot = subparsers.add_parser("robot", help="Manage Hetzner Robot dedicated servers.")
    commands = robot.add_subparsers(dest="robot_command", required=True)
    for name, help_text in _COMMANDS.items():
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--account", required=True, metavar="LABEL", help="Robot account label.")
        command.add_argument("--json", action="store_true", help="Output JSON.")
        if name not in {"list", "test-connection", "pending-resets"}:
            command.add_argument("server_number", type=int, help="Robot server number.")
        if name in {"reset-status", "acknowledge-reset"}:
            command.add_argument("--marker", required=name == "acknowledge-reset", help="Recovery marker from the receipt.")


def _current_robot_access(manager: ConfigManager) -> Callable[[], None]:
    access = manager.read_current_robot_access()
    if access is None:
        raise RobotError("Robot settings changed. Reopen the command and review the receipt and target again.")

    def require_current() -> None:
        saved = manager.read_current_robot_access()
        if saved is None or saved.revision != access.revision:
            raise RobotError("Robot settings changed. Reopen the command and review the receipt and target again.")

    return require_current


async def _reset(
    service: HetznerRobotService, manager: ConfigManager, number: int, method: str,
) -> dict | None:
    require_current = _current_robot_access(manager)
    review = await service.prepare_reset(number, method)
    server = review["server"]
    confirmation = reset_confirmation(service.account, number, method)
    label = json.dumps(server["name"], ensure_ascii=True)
    ip = server["primary_ipv4"] or next(iter(server["ips"]), "no public address")
    effect = (
        "A hardware reset interrupts power. Unsaved data can be lost."
        if method == "hardware" else "A software reset restarts the server and interrupts services."
    )
    if review.get("prior_reset_may_have_happened"):
        effect += " A previous reset with an unknown outcome may already have happened."
    try:
        typed = read_line(
            f"Review {method} reset for Hetzner Robot {label} ({service.account}/{number}, {ip}).\n{effect}\n"
            f"Type {confirmation} to submit once: ")
    except StoppedAtQuestion:
        raise StoppedAtQuestion("Reset cancelled.") from None
    if typed.rstrip("\r\n") != confirmation:
        print("Reset cancelled.", file=sys.stderr)
        return None

    require_current()
    return await service.apply_reset(number, method, expected=review, require_current=require_current)


async def _acknowledge_reset(
    service: HetznerRobotService, manager: ConfigManager, number: int, marker: str,
) -> dict | None:
    from servonaut.cli.hetzner import _stdin_is_terminal

    if not _stdin_is_terminal():
        raise RobotError("Run Robot reset acknowledgement in a terminal to confirm it interactively.")
    require_current = _current_robot_access(manager)
    review = await service.prepare_reset_acknowledgement(number, marker, require_current=require_current)
    target = review["confirmation_target"]
    name = json.dumps(review["server_name"], ensure_ascii=True)
    address = review["server_address"] or "no public address"
    try:
        confirmation = read_line(
            f"Review the unknown {review['operation']} for Robot {name} ({service.account}/{number}, {address}).\n"
            "The earlier reset may already have happened. Verify the outcome independently.\n"
            "Acknowledging unlocks this receipt locally. The provider outcome stays unknown.\n"
            f"Type {target} after verifying the outcome: ").rstrip("\r\n")
    except StoppedAtQuestion:
        raise StoppedAtQuestion("Acknowledgement cancelled.") from None
    if confirmation != target:
        print("Acknowledgement cancelled.", file=sys.stderr)
        return None
    return await service.acknowledge_reset(
        number, marker, expected=review, confirmation=confirmation, surface="cli",
        require_current=require_current,
    )


async def _run(
    service: HetznerRobotService, manager: ConfigManager, args: argparse.Namespace,
) -> dict | list | None:
    command = args.robot_command
    if command == "list":
        return await service.list_servers()
    if command == "test-connection":
        return await service.test_connection()
    if command == "pending-resets":
        return await service.list_pending_resets()
    if command == "show":
        return await service.get_server(args.server_number)
    if command == "reset-methods":
        return await service.get_reset_capabilities(args.server_number)
    if command == "reset-status":
        return await service.get_reset_status(args.server_number, marker=args.marker)
    if command == "acknowledge-reset":
        return await _acknowledge_reset(service, manager, args.server_number, args.marker)
    return await _reset(service, manager, args.server_number, command.removeprefix("reset-"))


def _show(result: dict | list, *, use_json: bool) -> None:
    if use_json:
        print(json.dumps(result))
    elif isinstance(result, list):
        if not result:
            print("No results in this Robot account.")
        for item in result:
            _show(item, use_json=False)
            print()
    elif "submitted_at" in result:
        print(f"{result['status'].capitalize()}: {result['detail']}")
        print(f"Recovery marker: {result['marker']}")
        if result.get("disposition"):
            print("Acknowledged by a local operator. The provider outcome remains unknown.")
    else:
        for key, value in result.items():
            print(f"{key.replace('_', ' ').capitalize()}: {json.dumps(value, ensure_ascii=True)}")


def handle_robot_command(args: argparse.Namespace) -> int:
    manager = ConfigManager(allow_read_only=True)
    registry = AccountRegistry(manager.get(), config_manager=manager)
    try:
        service = registry.service(HETZNER_ROBOT, args.account)
    except UnknownAccountError:
        print("Robot account unavailable. Check its label and login in Settings → Hetzner.", file=sys.stderr)
        return 2
    try:
        result = asyncio.run(_run(service, manager, args))
    except RobotError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if result is None:
        return 3
    _show(result, use_json=args.json)
    if args.robot_command in {"reset-software", "reset-hardware"}:
        if result["status"] == "unknown":
            return 5
        if result["status"] == "failed":
            return 1
    return 0
