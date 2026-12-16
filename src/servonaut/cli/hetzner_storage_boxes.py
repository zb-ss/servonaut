"""Local Storage Box inventory and reviewed management commands."""

from __future__ import annotations

import argparse
import getpass
import hmac
import json
import sys
import warnings
from typing import Any

from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.services.hetzner_storage_box_api import StorageBoxAPIError
from servonaut.services.hetzner_storage_box_review import OPERATIONS, PASSWORD_OPERATIONS, require_box_price
from servonaut.utils.formatting import format_file_size
from servonaut.utils.markup import single_line_text

_READS = {
    "list": ("List Storage Boxes in the selected project.", "list_storage_boxes"),
    "show": ("Inspect a Storage Box by ID.", "get_storage_box"),
    "types": ("List Storage Box types and regional prices.", "list_storage_box_types"),
    "snapshots": ("List snapshots for a Storage Box.", "list_storage_box_snapshots"),
    "subaccounts": ("List subaccounts for a Storage Box.", "list_storage_box_subaccounts"),
    "pending": ("List this project's unresolved Storage Box receipts.", "list_pending_storage_box_actions"),
}
_WRITES = {
    "create": ("create", "Provision a billed Storage Box."),
    "resize": ("resize", "Change capacity and review the resulting regional charge."),
    "protect": ("protect", "Set Storage Box deletion protection."),
    "delete": ("delete", "Delete an unprotected Storage Box and its contents."),
    "access": ("access", "Update Storage Box access settings."),
    "snapshot-create": ("snapshot_create", "Create a manual snapshot."),
    "snapshot-delete": ("snapshot_delete", "Delete a snapshot."),
    "schedule": ("snapshot_schedule", "Enable, change or disable scheduled snapshots."),
    "rollback": ("snapshot_rollback", "Review and roll back to an earlier snapshot."),
    "subaccount-add": ("subaccount_create", "Create a subaccount using a locally entered password."),
    "subaccount-edit": ("subaccount_edit", "Update a subaccount name or description."),
    "subaccount-delete": ("subaccount_delete", "Delete a subaccount."),
    "subaccount-access": ("subaccount_access", "Update a subaccount's access settings."),
    "subaccount-home": ("subaccount_home", "Change the directory served by a subaccount."),
    "reset-password": ("password_reset", "Reset the Storage Box password locally."),
    "reset-subaccount-password": ("subaccount_password_reset", "Reset a subaccount password locally."),
}
_ACCESS_FLAGS = {
    "external": "reachable_externally", "samba": "samba_enabled", "ssh": "ssh_enabled",
    "webdav": "webdav_enabled", "snapshot-directory": "zfs_enabled", "readonly": "readonly",
}
_SCHEDULE_FIELDS = ("max_snapshots", "hour", "minute", "day_of_week", "day_of_month")


def add_storage_boxes_parser(subparsers: Any) -> None:
    parser = subparsers.add_parser("storage-boxes", help="Manage project Storage Boxes and snapshots.")
    commands = parser.add_subparsers(dest="box_command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--account", metavar="PROJECT", help="Use this configured Hetzner project.")
    common.add_argument("--json", action="store_true", help="Write the result as JSON.")

    for name, (description, _) in _READS.items():
        command = commands.add_parser(name, parents=[common], help=description)
        if name in {"show", "snapshots", "subaccounts"}:
            command.add_argument("box_id", type=int, metavar="BOX_ID")
    status = commands.add_parser("status", parents=[common], help="Check a submitted Storage Box receipt.")
    status.add_argument("operation", choices=sorted(OPERATIONS))
    status.add_argument("target", help="Original Storage Box name for create, otherwise the Box ID.")
    status.add_argument("--marker", help="Exact marker from the reviewed receipt.")
    acknowledge = commands.add_parser("acknowledge", parents=[common], help="Record a local acknowledgement of an unresolved receipt.")
    acknowledge.add_argument("operation", choices=sorted(OPERATIONS))
    acknowledge.add_argument("target", help="Original Box ID from the receipt.")
    acknowledge.add_argument("--marker", required=True, help="Exact marker from the original receipt.")

    for name, (operation, description) in _WRITES.items():
        command = commands.add_parser(name, parents=[common], help=description)
        command.add_argument("--confirm", metavar="REVIEW", help="Exact confirmation from the preview.")
        command.add_argument("--preview", action="store_true", help="Show the review without submitting.")
        if operation in PASSWORD_OPERATIONS:
            command.add_argument("--password-stdin", action="store_true",
                                 help="Receive a password from a local pipe after matching the confirmation.")
        _add_write_arguments(command, operation)


def _add_write_arguments(parser: argparse.ArgumentParser, operation: str) -> None:
    required, optional = OPERATIONS[operation]
    fields = required | optional
    for key in ("box_id", "snapshot_id", "subaccount_id"):
        if key in fields:
            parser.add_argument(key, type=int, metavar=key.upper())
    if operation == "create":
        parser.add_argument("name")
        parser.add_argument("--location", required=True)
    for key in ("name", "type_id", "description", "home_directory"):
        if key in fields and (key != "name" or operation != "create"):
            parser.add_argument(
                f"--{key.replace('_', '-')}", required=key in required,
                type=int if key == "type_id" else str,
            )
    if "delete" in fields:
        parser.add_argument(
            "--delete-protection", dest="delete", action=argparse.BooleanOptionalAction, required=True,
        )
    if "access_settings" in fields:
        flags = set(_ACCESS_FLAGS)
        flags.discard("snapshot-directory" if operation.startswith("subaccount_") else "readonly")
        for flag in sorted(flags):
            parser.add_argument(f"--{flag}", dest=_ACCESS_FLAGS[flag], action=argparse.BooleanOptionalAction)
    if "schedule" in fields:
        parser.add_argument("--disable", action="store_true", help="Turn off automatic snapshots.")
        for key in _SCHEDULE_FIELDS:
            parser.add_argument(f"--{key.replace('_', '-')}", type=int, help="Schedule values use UTC.")


def _arguments(args: argparse.Namespace, operation: str) -> dict:
    required, optional = OPERATIONS[operation]
    supplied = {
        key: value for key in (required | optional) - {"access_settings", "schedule"}
        if (value := getattr(args, key, None)) is not None
    }
    settings = {dest: value for dest in _ACCESS_FLAGS.values() if (value := getattr(args, dest, None)) is not None}
    if settings or "access_settings" in required:
        supplied["access_settings"] = settings
    if operation == "snapshot_schedule":
        schedule = {key: value for key in _SCHEDULE_FIELDS if (value := getattr(args, key)) is not None}
        if args.disable and schedule:
            raise ValueError("Choose a schedule or disable it.")
        supplied["schedule"] = None if args.disable else schedule
    return supplied


def _local_password(args: argparse.Namespace) -> str:
    from servonaut.cli.hetzner import _stdin_is_terminal

    if _stdin_is_terminal():
        # getpass falls back to an echoing prompt on some broken consoles.
        with warnings.catch_warnings(), ctrl_c_interrupts():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                return getpass.getpass("Storage Box password: ", stream=sys.stderr)
            except (EOFError, getpass.GetPassWarning):
                raise ValueError("A masked local password prompt is unavailable.") from None
    if args.password_stdin and sys.stdin is not None:
        return sys.stdin.readline(130).rstrip("\r\n")
    raise ValueError("Supply the password through a masked terminal prompt or a local --password-stdin pipe.")


def _confirmation(args: argparse.Namespace, review: dict, token: str) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    print(json.dumps({**review, "confirmation": token}, indent=2), file=sys.stderr, flush=True)
    if args.preview or not _stdin_is_terminal():
        print("After reviewing, repeat the command with the full --confirm value.", file=sys.stderr)
        return False
    try:
        print(f"Type {token!r} to confirm: ", end="", file=sys.stderr, flush=True)
        with ctrl_c_interrupts():
            return hmac.compare_digest(input().encode(), token.encode())
    except (EOFError, KeyboardInterrupt):
        return False


def _write(args: argparse.Namespace, service: Any, account: str) -> int:
    from servonaut.cli.hetzner import _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_SUCCESS, _run_async

    operation, _ = _WRITES[args.box_command]
    arguments = _arguments(args, operation)
    target = arguments.get("name") if operation == "create" else arguments.get("box_id")
    prefix = f"{account}/storage-box/{target}/{operation}@"
    marker = None
    if args.confirm is not None:
        if args.preview or not args.confirm.startswith(prefix) or not args.confirm.removeprefix(prefix):
            raise ValueError("Use the exact confirmation for the selected Storage Box project and target.")
        marker = args.confirm.removeprefix(prefix)
    reviewed = _run_async(service.prepare_storage_box_action(operation, marker=marker, **arguments))
    token = prefix + reviewed["marker"]
    if args.confirm is None and not _confirmation(args, {**reviewed, "account": account}, token):
        return _EXIT_DECLINED
    # A consumed local review can display its receipt without reading another password.
    password = None
    if reviewed["requires_password"]:
        if marker is not None:
            try:
                receipt = _run_async(service.get_storage_box_action_status(operation, reviewed["target"], marker=marker))
            except ValueError:
                pass  # Prepared, with no provider submission to recover.
            else:
                _output(args, {**receipt, "account": account})
                return _EXIT_GENERIC_ERROR if receipt["status"] in {"unknown", "failed", "not_sent"} else _EXIT_SUCCESS
        require_box_price(reviewed)
        password = _local_password(args)
    receipt = _run_async(service.apply_storage_box_action(
        operation, expected=reviewed, password=password, **arguments,
    ))
    _output(args, {**receipt, "account": account})
    return _EXIT_GENERIC_ERROR if receipt["status"] in {"unknown", "failed", "not_sent"} else _EXIT_SUCCESS


def _output(args: argparse.Namespace, result: Any) -> None:
    if args.json or not isinstance(result, list):
        print(json.dumps(result, indent=2))
        return
    if not result:
        print("No matching Storage Box resources.")
        return
    for row in result:
        values = [row.get("id") or row.get("target"), row.get("name") or row.get("operation"), row.get("status")]
        if "capacity_bytes" in row and row["capacity_bytes"] is not None:
            values.append(format_file_size(row["capacity_bytes"]))
        print("  ".join(single_line_text(str(value)) for value in values if value is not None))


def handle_storage_boxes_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS, _EXIT_VALIDATION,
        _build_hetzner_project, _label_hetzner_result, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError, UnknownAccountError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    try:
        if args.account is not None and not args.account.strip():
            raise ValueError("Account label must not be empty.")
        account, service = _build_hetzner_project(args.account)
        if args.box_command == "acknowledge":
            from servonaut.cli.hetzner_recovery_acknowledgement import acknowledge_from_terminal

            result = acknowledge_from_terminal(
                lambda: service.prepare_storage_box_acknowledgement(args.operation, args.target, args.marker),
                lambda review, typed: service.acknowledge_storage_box_action(review, typed, surface="cli"),
            )
            if result is None:
                return _EXIT_DECLINED
            _output(args, {**result, "account": account})
            return _EXIT_SUCCESS
        if args.box_command in _WRITES:
            return _write(args, service, account)
        if args.box_command == "status":
            receipt = _run_async(service.get_storage_box_action_status(args.operation, args.target, marker=args.marker))
            _output(args, {**receipt, "account": account})
            return _EXIT_GENERIC_ERROR if receipt["status"] in {"unknown", "failed", "not_sent"} else _EXIT_SUCCESS
        _, method = _READS[args.box_command]
        target = [args.box_id] if hasattr(args, "box_id") else []
        result = _run_async(getattr(service, method)(*target))
        if args.json:
            result = _label_hetzner_result(result, account)
        else:
            print(f"Hetzner project {single_line_text(account)}")
        _output(args, result)
        return _EXIT_SUCCESS
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except (ValueError, UnknownAccountError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except StorageBoxAPIError as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    except Exception:
        print("Could not complete the Storage Box request. Check its receipt before retrying.", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
