"""CLI for project-scoped Floating IP operations and their receipts."""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from typing import TYPE_CHECKING, Any

from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.services.hetzner_floating_ip_api import FLOATING_IP_OPERATIONS, action_target, floating_ip_arguments
from servonaut.utils.hetzner_floating_ip_actions import (
    FLOATING_IP_ERRORS,
    cli_confirmation,
    cli_confirmation_marker,
    cli_confirmation_matches,
    confirmation_target,
    floating_ip_receipt,
    floating_ip_review,
)
from servonaut.utils.markup import single_line_text

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService


def add_floating_ip_parsers(commands: argparse._SubParsersAction) -> None:
    parent = commands.add_parser("floating-ips", help="Manage Hetzner Cloud Floating IPs.")
    sub = parent.add_subparsers(dest="floating_ip_command", required=True)
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--account", metavar="LABEL", help="Project label. Defaults to the primary project.")
    options.add_argument("--json", action="store_true", help="Emit JSON.")
    sub.add_parser("list", parents=[options], help="List Floating IPs in one project.")
    show = sub.add_parser("show", parents=[options], help="Inspect a Floating IP and its assignment.")
    show.add_argument("floating_ip_id", metavar="FLOATING_IP_ID", type=int)
    sub.add_parser("pending", parents=[options], help="List unresolved submissions and unfinished moves.")
    status = sub.add_parser("status", parents=[options], help="Read the status of a submitted change.")
    status.add_argument("operation", choices=FLOATING_IP_OPERATIONS)
    status.add_argument("target", help="Allocation name for allocate, Floating IP ID for other operations.")
    status.add_argument("--marker", help="Recovery marker from the preview or receipt.")
    acknowledgement = sub.add_parser("acknowledge", parents=[options], help="Acknowledge a verified local write hold.")
    acknowledgement.add_argument("operation", choices=FLOATING_IP_OPERATIONS)
    acknowledgement.add_argument("target", help="Original allocation name or Floating IP ID.")
    acknowledgement.add_argument("--marker", required=True, help="Marker from the original receipt.")
    _add_floating_ip_writes(sub, options)


def _add_floating_ip_writes(sub: argparse._SubParsersAction, options: argparse.ArgumentParser) -> None:
    write = argparse.ArgumentParser(add_help=False, parents=[options])
    consent = write.add_mutually_exclusive_group()
    consent.add_argument("--preview", action="store_true", help="Print a JSON review and confirmation token.")
    consent.add_argument("--confirm", metavar="TOKEN", help="Confirm the exact review.")
    allocate = sub.add_parser("allocate", parents=[write], help="Allocate a billed, unassigned address.")
    allocate.add_argument("name")
    allocate.add_argument("--family", choices=("ipv4", "ipv6"), required=True)
    allocate.add_argument("--home-location", required=True)
    descriptions = {
        "assign": "Assign an unassigned address to a server.",
        "unassign": "Unassign the address from its server.",
        "move": "Review both endpoints and confirm unassignment. Then separately confirm assignment.",
        "protect": "Change deletion protection.",
        "release": "Release an unassigned, unprotected address.",
    }
    for operation, description in descriptions.items():
        parser = sub.add_parser(operation, parents=[write], help=description)
        parser.add_argument("floating_ip_id", metavar="FLOATING_IP_ID", type=int)
        if operation in {"assign", "move"}:
            parser.add_argument("server_id", metavar="SERVER_ID", type=int)
        if operation == "protect":
            parser.add_argument("--delete-protected", action=argparse.BooleanOptionalAction, required=True)


def _write_arguments(args: argparse.Namespace) -> dict[str, Any]:
    arguments = {
        key: getattr(args, key) for key in ("name", "family", "home_location", "floating_ip_id", "server_id")
        if hasattr(args, key)
    }
    if args.floating_ip_command == "protect":
        arguments["delete"] = args.delete_protected
    return floating_ip_arguments(args.floating_ip_command, arguments)


def _terminal_confirmation(target: str) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    if not _stdin_is_terminal():
        return False
    print(f"Type {target!r} to confirm: ", end="", file=sys.stderr, flush=True)
    try:
        with ctrl_c_interrupts():
            return input() == target
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return False


async def _write_floating_ip(
    args: argparse.Namespace, account: str, service: HetznerService,
) -> tuple[int, dict | None]:
    from servonaut.cli.hetzner import _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_SUCCESS

    operation = args.floating_ip_command
    arguments = _write_arguments(args)
    target = confirmation_target(account, operation, action_target(operation, arguments))
    try:
        marker = cli_confirmation_marker(args.confirm, target) if args.confirm is not None else None
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return _EXIT_DECLINED, None
    preview = await service.prepare_floating_ip_action(operation, marker=marker, **arguments)
    review = floating_ip_review(account, preview)
    if args.preview:
        return _EXIT_SUCCESS, {**review, "confirm": cli_confirmation(account, preview)}
    if args.confirm is not None and not cli_confirmation_matches(args.confirm, account, preview):
        print("Confirmation does not match the reviewed Floating IP action.", file=sys.stderr)
        return _EXIT_DECLINED, None
    print(json.dumps(review, indent=2), file=sys.stderr, flush=True)
    if args.confirm is None and not _terminal_confirmation(target):
        token = cli_confirmation(account, preview)
        print(f"No change submitted. After reviewing, use --confirm {shlex.quote(token)}.", file=sys.stderr)
        return _EXIT_DECLINED, None
    result = floating_ip_receipt(account, await service.apply_floating_ip_action(operation, expected=preview, **arguments))
    return (_EXIT_GENERIC_ERROR if result["status"] in FLOATING_IP_ERRORS else _EXIT_SUCCESS), result


async def _read_floating_ip(args: argparse.Namespace, project: str, service: HetznerService) -> dict:
    command = args.floating_ip_command
    if command == "list":
        return {"account": project, "floating_ips": await service.list_floating_ips()}
    if command == "show":
        return {"account": project, "floating_ip": await service.get_floating_ip(args.floating_ip_id)}
    if command == "pending":
        return {"account": project, "actions": await service.list_pending_floating_ip_actions()}
    result = await service.get_floating_ip_action_status(args.operation, args.target, marker=args.marker)
    return floating_ip_receipt(project, result)


def _print_result(result: dict, args: argparse.Namespace) -> None:
    if args.json or args.floating_ip_command != "list":
        print(json.dumps(result, indent=2))
        return
    print(f"Floating IPs in {single_line_text(result['account'])}")
    for row in result["floating_ips"]:
        assignment = str(row["server_id"] or "unassigned") if row["assignment_known"] else "assignment unknown"
        protection = {True: "protected", False: "unprotected"}.get(row["delete_protected"], "protection unknown")
        values = (row["id"], row["name"], row["address"], row["family"], row["home_location"],
                  row["network_zone"], assignment, protection)
        print(" | ".join(single_line_text(str(value)) for value in values if value is not None))
    if not result["floating_ips"]:
        print("No Floating IPs found.")


def run_floating_ip_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS, _EXIT_VALIDATION,
        _build_hetzner_project, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    try:
        if args.account is not None and not args.account.strip():
            raise ValueError("Account must be a project label.")
        project, service = _build_hetzner_project(args.account)
        if args.floating_ip_command in FLOATING_IP_OPERATIONS:
            code, result = _run_async(_write_floating_ip(args, project, service))
        elif args.floating_ip_command == "acknowledge":
            review = _run_async(service.prepare_floating_ip_acknowledgement(args.operation, args.target, args.marker))
            print(json.dumps(review, indent=2), file=sys.stderr)
            print("The old operation may already have taken effect. This only releases its local write hold.", file=sys.stderr)
            if not _terminal_confirmation(review["confirmation_target"]):
                return _EXIT_DECLINED
            result = _run_async(service.acknowledge_floating_ip_action(review, review["confirmation_target"], surface="cli"))
            code = _EXIT_SUCCESS
        else:
            result = _run_async(_read_floating_ip(args, project, service))
            code = _EXIT_GENERIC_ERROR if result.get("status") in FLOATING_IP_ERRORS else _EXIT_SUCCESS
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except ValueError as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    if result is not None:
        _print_result(result, args)
    return code
