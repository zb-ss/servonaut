"""Commands for block volumes and their provider actions."""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from typing import TYPE_CHECKING, Any

from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.utils.hetzner_volumes import (
    VOLUME_OPERATIONS,
    volume_cli_token,
    volume_cli_token_marker,
    volume_cli_token_matches,
    volume_confirmation_target,
    volume_receipt,
    volume_review,
)
from servonaut.utils.markup import single_line_text

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService


def add_volumes_parser(subparsers: argparse._SubParsersAction) -> None:
    volumes = subparsers.add_parser("volumes", help="Manage Hetzner block volumes.")
    commands = volumes.add_subparsers(dest="volumes_command", required=True)
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--account", metavar="LABEL", help="Project label. Defaults to the primary project.")
    shared.add_argument("--json", action="store_true", help="Emit JSON.")
    commands.add_parser("list", parents=[shared], help="List volumes in one project.")
    show = commands.add_parser("show", parents=[shared], help="Inspect a volume by ID.")
    show.add_argument("volume_id", metavar="VOLUME_ID", type=int)
    commands.add_parser("pending", parents=[shared], help="List unresolved submissions in this project.")
    status = commands.add_parser("status", parents=[shared], help="Check a previously submitted action.")
    status.add_argument("operation", choices=VOLUME_OPERATIONS)
    status.add_argument("target", help="Volume name for create, numeric volume ID for other operations.")
    status.add_argument("--marker", help="Recovery marker from the preview or receipt.")
    acknowledge = commands.add_parser("acknowledge", parents=[shared], help="Record a local acknowledgement of an unresolved receipt.")
    acknowledge.add_argument("operation", choices=VOLUME_OPERATIONS)
    acknowledge.add_argument("target", help="Numeric ID from the original volume receipt.")
    acknowledge.add_argument("--marker", required=True, help="Exact marker from the original receipt.")
    _add_volume_write_parsers(commands, shared)


def _add_volume_write_parsers(
    commands: argparse._SubParsersAction, shared: argparse.ArgumentParser,
) -> None:
    write = argparse.ArgumentParser(add_help=False, parents=[shared])
    consent = write.add_mutually_exclusive_group()
    consent.add_argument("--preview", action="store_true", help="Review the action and obtain a confirmation token.")
    consent.add_argument("--confirm", metavar="TOKEN", help="Submit the exact action from a previous preview.")
    create = commands.add_parser("create", parents=[write], help="Allocate billed storage in a location.")
    create.add_argument("name")
    create.add_argument("--location", required=True)
    create.add_argument("--size", type=int, required=True, help="Billed size in GB.")
    descriptions = {
        "attach": "Attach a volume to a server in its location.",
        "detach": "Detach a volume from its server.",
        "grow": "Increase the billed allocation in GB.",
        "rename": "Change a volume name.",
        "protect": "Change deletion protection.",
        "delete": "Permanently delete a detached volume.",
    }
    for operation, description in descriptions.items():
        parser = commands.add_parser(operation, parents=[write], help=description)
        parser.add_argument("volume_id", metavar="VOLUME_ID", type=int)
        if operation == "attach":
            parser.add_argument("server_id", metavar="SERVER_ID", type=int)
        if operation == "grow":
            parser.add_argument("--size", type=int, required=True, help="New total billed size in GB.")
        if operation == "rename":
            parser.add_argument("name")
        if operation == "protect":
            parser.add_argument("--delete-protected", action=argparse.BooleanOptionalAction, required=True)


def _action_arguments(args: argparse.Namespace) -> dict[str, Any]:
    arguments = {key: getattr(args, key) for key in ("volume_id", "name", "size", "server_id", "location")
                 if hasattr(args, key)}
    if args.volumes_command == "protect":
        arguments["delete"] = args.delete_protected
    return arguments


def _terminal_consent(target: str) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    if not _stdin_is_terminal():
        return False
    print(f"Type {target!r} to confirm: ", end="", flush=True, file=sys.stderr)
    try:
        with ctrl_c_interrupts():
            return input() == target
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return False


async def _write_volume(
    args: argparse.Namespace, account: str, service: HetznerService,
) -> tuple[int, dict[str, Any] | None]:
    from servonaut.cli.hetzner import _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_SUCCESS

    operation = args.volumes_command
    arguments = _action_arguments(args)
    name_or_id = args.name if operation == "create" else str(args.volume_id)
    target = volume_confirmation_target(account, operation, name_or_id)
    try:
        marker = volume_cli_token_marker(args.confirm, target) if args.confirm is not None else None
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return _EXIT_DECLINED, None
    preview = await service.prepare_volume_action(operation, marker=marker, **arguments)
    review = volume_review(account, preview)
    if args.preview:
        return _EXIT_SUCCESS, {**review, "confirm": volume_cli_token(account, preview)}
    if args.confirm is not None and not volume_cli_token_matches(args.confirm, account, preview):
        print("Confirmation does not match this review. Request a fresh preview.", file=sys.stderr)
        return _EXIT_DECLINED, None
    print(json.dumps(review, indent=2), file=sys.stderr, flush=True)
    if args.confirm is None and not _terminal_consent(review["confirmation_target"]):
        print("No change submitted. Use --confirm " + shlex.quote(volume_cli_token(account, preview)) + ".",
              file=sys.stderr)
        return _EXIT_DECLINED, None
    result = volume_receipt(account, await service.apply_volume_action(operation, expected=preview, **arguments))
    return (_EXIT_GENERIC_ERROR if result["status"] in {"failed", "unknown", "not_sent"} else _EXIT_SUCCESS), result


async def _read_volume(
    args: argparse.Namespace, account: str, service: HetznerService,
) -> dict[str, Any]:
    if args.volumes_command == "list":
        return {"account": account, "volumes": await service.list_volumes()}
    if args.volumes_command == "show":
        return {"account": account, "volume": await service.get_volume(args.volume_id)}
    if args.volumes_command == "pending":
        return {"account": account, "actions": await service.list_pending_volume_actions()}
    result = await service.get_volume_action_status(args.operation, args.target, marker=args.marker)
    return volume_receipt(account, result)


def _print_volume(volume: dict[str, Any]) -> None:
    assignee = volume.get("assignee")
    if not volume.get("attachment_known"):
        attachment = "attachment unknown"
    elif assignee:
        attachment = f"{assignee['type']} {assignee['id']}"
    else:
        attachment = "detached"
    protection = {True: "protected", False: "unprotected"}.get(
        volume.get("delete_protected"), "protection unknown",
    )
    fields = (volume.get("id"), volume.get("name"), f"{volume.get('size')} GB",
              volume.get("location") or "location unknown", attachment, protection, volume.get("status"))
    print(" | ".join(single_line_text(str(value)) for value in fields if value is not None))
    if volume.get("linux_device"):
        print(f"Device {single_line_text(volume['linux_device'])}")


def _print_result(result: dict[str, Any], args: argparse.Namespace) -> None:
    if args.json or getattr(args, "preview", False):
        print(json.dumps(result, indent=2))
        return
    if args.volumes_command == "list":
        print(f"Volumes in {single_line_text(result['account'])}")
        for volume in result["volumes"]:
            _print_volume(volume)
        if not result["volumes"]:
            print("No volumes found.")
    elif args.volumes_command == "show":
        print(f"Volume in {single_line_text(result['account'])}")
        _print_volume(result["volume"])
    elif args.volumes_command == "pending":
        print(json.dumps(result, indent=2))
    else:
        for key in ("account", "operation", "target", "status", "volume_id", "action_id", "marker", "error"):
            if result.get(key) is not None:
                print(f"{key.replace('_', ' ').capitalize()} {single_line_text(str(result[key]))}")
        if observed := result.get("observed_volume"):
            print(f"Observed volume {observed['id']} (submission unverified)")
        if result.get("observed_result") == "expected_state":
            suffix = "" if result.get("accepted") is True else " The original submission is unconfirmed."
            print(f"Hetzner shows the requested state.{suffix}")
        if result.get("operator_disposition"):
            print("Acknowledged locally. The original provider outcome remains unknown.")
        if result.get("next_step"):
            print(result["next_step"])


def run_volume_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS, _EXIT_VALIDATION,
        _build_hetzner_project, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError, UnknownAccountError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    try:
        if args.account is not None and not args.account.strip():
            raise ValueError("Account label must not be empty.")
        account, service = _build_hetzner_project(args.account)
        if args.volumes_command in VOLUME_OPERATIONS:
            code, result = _run_async(_write_volume(args, account, service))
        elif args.volumes_command == "acknowledge":
            from servonaut.cli.hetzner_recovery_acknowledgement import acknowledge_from_terminal

            result = acknowledge_from_terminal(
                lambda: service.prepare_volume_acknowledgement(args.operation, args.target, args.marker),
                lambda review, typed: service.acknowledge_volume_action(review, typed, surface="cli"),
            )
            if result is None:
                return _EXIT_DECLINED
            result = {**result, "account": account}
            code = _EXIT_SUCCESS
        else:
            result = _run_async(_read_volume(args, account, service))
            code = _EXIT_GENERIC_ERROR if result.get("status") in {"failed", "unknown", "not_sent"} else _EXIT_SUCCESS
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except (UnknownAccountError, ValueError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    if result is not None:
        _print_result(result, args)
    return code
