"""Headless Hetzner image mutations and read-only action status commands."""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from typing import TYPE_CHECKING, Any

from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.services.hetzner_image_actions import (
    PreparedImageAction,
    image_action_receipt,
    prepare_image_action,
    validate_positive_id,
    validate_reconciliation,
)
from servonaut.utils.hetzner_recovery_acknowledgement import RELEASE_DISPOSITION

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService


def add_image_action_parsers(commands: argparse._SubParsersAction) -> None:
    create = commands.add_parser("create", help="Create a snapshot of a server.")
    create.add_argument("server_id", metavar="SERVER_ID", type=int)
    create.add_argument("--description", required=True)
    create.add_argument("--label", metavar="KEY=VALUE", action="append")

    update = commands.add_parser("update", help="Edit a snapshot or backup.")
    update.add_argument("--description")
    labels = update.add_mutually_exclusive_group()
    labels.add_argument("--label", metavar="KEY=VALUE", action="append")
    labels.add_argument("--clear-labels", action="store_true")

    protect = commands.add_parser("protect", help="Change image deletion protection.")
    protect.add_argument(
        "--delete-protected", action=argparse.BooleanOptionalAction, required=True,
    )
    delete = commands.add_parser("delete", help="Permanently delete an eligible image.")
    convert = commands.add_parser("convert", help="Convert a backup to a billed snapshot.")
    clone = commands.add_parser("clone", help="Launch a server from a snapshot or backup.")
    for command in (update, protect, delete, convert, clone):
        command.add_argument("image_id", metavar="IMAGE_ID", type=int)
    clone.add_argument("name", metavar="NAME")
    clone.add_argument("--type", dest="server_type")
    clone.add_argument("--location")
    keys = clone.add_mutually_exclusive_group()
    keys.add_argument("--ssh-key", dest="ssh_keys", action="append",
                      help="SSH key name or ID. Repeat for multiple keys.")
    keys.add_argument("--no-ssh-keys", dest="ssh_keys", action="store_const", const=[],
                      help="Explicitly launch without injecting any SSH keys.")
    clone.add_argument("--allow-no-ssh-keys", action="store_true")

    rebuild = commands.add_parser("rebuild", help="Replace an existing server disk from a snapshot or backup.")
    rebuild.add_argument("server_id", metavar="SERVER_ID", type=int)
    rebuild.add_argument("image_id", metavar="IMAGE_ID", type=int)
    rebuild.add_argument("--marker", help="Recovery reference from this rebuild's previous review.")

    for command in (create, update, protect, delete, convert, clone, rebuild):
        _project_and_json(command)
        command.add_argument(
            "--confirm", metavar="TARGET",
            help="Confirm the exact project-qualified target shown by the command.",
        )
    _add_status_parsers(commands)


def _add_status_parsers(commands: argparse._SubParsersAction) -> None:
    snapshot = commands.add_parser(
        "snapshot-status", help="Check a snapshot creation, including after interruption.",
        description="Check a snapshot in the same project using the source server ID. "
                    "Without a receipt, look up the submission on this device.",
    )
    snapshot.add_argument("server_id", metavar="SERVER_ID", type=int)
    snapshot_status_mode = snapshot.add_mutually_exclusive_group()
    snapshot_status_mode.add_argument("--wait", action="store_true",
                          help="Poll the existing snapshot until it resolves or the wait expires.")
    clone = commands.add_parser(
        "clone-status", help="Check a clone launch, including after interruption.",
        description="Check a clone in the same project using the exact new server name. "
                    "Without a receipt, look up the submission on this device.",
    )
    clone.add_argument("name", metavar="NAME")
    clone.add_argument("--server-id", type=int, help="New server ID from the receipt.")
    rebuild = commands.add_parser("rebuild-status", help="Read an existing rebuild receipt.")
    rebuild.add_argument("server_id", metavar="SERVER_ID", type=int)
    for mode in (snapshot_status_mode, clone, rebuild):
        mode.add_argument("--acknowledge", action="store_true",
                          help="Review and acknowledge an unresolved local receipt. Requires --marker.")
        mode.add_argument("--release-unverified", action="store_true",
                          help="Review and release an unresolved local receipt that the current token "
                               "cannot check. Requires --marker.")
    for command in (snapshot, clone, rebuild):
        command.add_argument("--action-id", type=int, help="Provider action ID from the receipt.")
        command.add_argument("--marker", help="Recovery marker from the preview or receipt.")
    snapshot.add_argument("--image-id", type=int, help="Snapshot image ID from the receipt.")
    clone.add_argument("--image-id", type=int, help="Source image ID to narrow the lookup.")
    rebuild.add_argument("--image-id", type=int, help="The reviewed source image ID from the receipt.")
    action = commands.add_parser("image-action-status", help="Check an image action by ID.")
    action.add_argument("image_id", metavar="IMAGE_ID", type=int)
    action.add_argument("action_id", metavar="ACTION_ID", type=int)
    for command in (snapshot, clone, rebuild, action):
        _project_and_json(command)


def _project_and_json(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--account", metavar="LABEL",
                        help="Project label. Defaults to the primary project.")
    parser.add_argument("--json", action="store_true", help="Emit a JSON receipt.")


def _parse_labels(values: list[str] | None) -> dict[str, str] | None:
    if values is None:
        return None
    labels: dict[str, str] = {}
    for pair in values:
        key, separator, value = pair.partition("=")
        if not separator or not key or key in labels:
            raise ValueError("Use --label KEY=VALUE with a unique, non-empty key.")
        labels[key] = value
    return labels


def _write_arguments(args: argparse.Namespace) -> dict[str, Any]:
    match args.images_command:
        case "create":
            return {
                "server_id": args.server_id, "description": args.description,
                "labels": _parse_labels(args.label),
            }
        case "update":
            return {
                "image_id": args.image_id, "description": args.description,
                "labels": {} if args.clear_labels else _parse_labels(args.label),
            }
        case "protect":
            return {"image_id": args.image_id, "delete": args.delete_protected}
        case "clone":
            return {
                "image_id": args.image_id, "name": args.name, "server_type": args.server_type,
                "location": args.location, "ssh_keys": args.ssh_keys,
                "allow_no_ssh_keys": args.allow_no_ssh_keys or args.ssh_keys == [],
            }
        case "rebuild":
            return {"server_id": args.server_id, "image_id": args.image_id}
        case _:
            return {"image_id": args.image_id}


async def _read_status(service: HetznerService, args: argparse.Namespace) -> dict[str, Any]:
    if args.images_command == "image-action-status":
        validate_positive_id(args.image_id, "Image ID")
        validate_positive_id(args.action_id, "Action ID")
        return await service.get_image_action_status(args.image_id, args.action_id)
    options = dict(action_id=args.action_id, image_id=args.image_id, marker=args.marker)
    if args.images_command == "snapshot-status":
        validate_positive_id(args.server_id, "Server ID")
        validate_reconciliation(**options)
        read = service.wait_for_snapshot if args.wait else service.get_snapshot_status
        return await read(args.server_id, **options)
    if args.images_command == "rebuild-status":
        validate_positive_id(args.server_id, "Server ID")
        validate_reconciliation(**options)
        return await service.get_rebuild_status(args.server_id, **options)
    options["server_id"] = args.server_id
    validate_reconciliation(**options)
    return await service.get_clone_status(args.name, **options)


def _confirm_action(action: PreparedImageAction, supplied: str | None) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    preview = dict(action.preview)
    if "price" in preview and preview["price"] is None:
        preview["price"] = "Unknown"
    if "estimated_monthly_price_gross" in preview and preview["estimated_monthly_price_gross"] is None:
        preview["estimated_monthly_price_gross"] = "Unknown"
    print(json.dumps(preview, indent=2, default=str), file=sys.stderr, flush=True)
    target = action.target
    if supplied is None and _stdin_is_terminal():
        print(f"Type {target!r} to confirm: ", end="", flush=True, file=sys.stderr)
        try:
            with ctrl_c_interrupts():
                supplied = input()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
    if supplied == target:
        return True
    flag = f"--confirm {shlex.quote(target)}"
    if preview["operation"] == "Rebuild server":
        flag += f" --marker {shlex.quote(preview['marker'])}"
    print(f"No change submitted. To confirm, use {flag}.", file=sys.stderr)
    return False


def _print_receipt(receipt: dict[str, Any], as_json: bool) -> None:
    from servonaut.utils.hetzner_images import IMAGE_RECOVERY_OBSERVATIONS
    from servonaut.utils.markup import single_line_text

    if as_json:
        print(json.dumps(receipt, indent=2, default=str))
        return
    for key in ("account", "status", "action_id", "image_id", "server_id", "marker", "error"):
        value = receipt.get(key)
        if value is not None:
            print(f"{key.replace('_', ' ').capitalize()}: {single_line_text(str(value))}")
    for key, label in IMAGE_RECOVERY_OBSERVATIONS:
        if (value := receipt.get(key)) is not None:
            print(f"{label}: {single_line_text(str(value))}")
    if "accepted" in receipt:
        accepted = {True: "Yes", False: "No", None: "Unknown"}[receipt["accepted"]]
        print(f"Provider acceptance: {accepted}")
    disposition = receipt.get("operator_disposition")
    # A credential that can't verify the receipt reads only the reduced summary, which has no operator_disposition.
    if receipt.get("disposition") == RELEASE_DISPOSITION or (
        disposition and disposition.get("disposition") == RELEASE_DISPOSITION
    ):
        print("Released locally without provider evidence. The provider outcome remains unknown.")
    elif disposition:
        print("Locally acknowledged. The provider outcome remains unknown.")
    if receipt.get("next_step"):
        print(receipt["next_step"])


def run_image_action(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS,
        _EXIT_VALIDATION, _build_hetzner_project, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError, UnknownAccountError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError
    from servonaut.utils.markup import single_line_text

    command = args.images_command
    try:
        if args.account is not None and not args.account.strip():
            raise ValueError("Account label must not be empty.")
        account, service = _build_hetzner_project(args.account)
        acknowledging = getattr(args, "acknowledge", False)
        releasing = getattr(args, "release_unverified", False)
        if acknowledging and releasing:
            raise ValueError("Use either --acknowledge or --release-unverified.")
        if acknowledging or releasing:
            from servonaut.cli.hetzner_recovery_acknowledgement import acknowledge_locally, release_locally

            extra_ids = (args.action_id, args.image_id)
            if command == "clone-status":
                extra_ids += (args.server_id,)
            if any(identifier is not None for identifier in extra_ids):
                verb = "release" if releasing else "acknowledge"
                raise ValueError(f"Use the original target and --marker to {verb} this receipt.")
            operation = command.removesuffix("-status")
            target = args.name if operation == "clone" else args.server_id
            result = (release_locally if releasing else acknowledge_locally)(service, operation, target, args.marker)
            if result is None:
                return _EXIT_DECLINED
        elif command.endswith("-status"):
            result = _run_async(_read_status(service, args))
        else:
            arguments = _write_arguments(args)
            options = {}
            if command == "rebuild":
                if args.confirm is not None and args.marker is None:
                    raise ValueError("Rebuild confirmation requires --marker from the previous review.")
                options["marker"] = args.marker
            prepared = _run_async(prepare_image_action(service, account, command, arguments, **options))
            if not _confirm_action(prepared, args.confirm):
                return _EXIT_DECLINED
            result = _run_async(prepared.submit())
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except (UnknownAccountError, ValueError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR

    _print_receipt(image_action_receipt(account, result), args.json)
    unresolved = result["status"] in {"unknown", "failed"} or (
        (getattr(args, "acknowledge", False) or getattr(args, "release_unverified", False))
        and result["status"] == "pending"
    )
    return _EXIT_GENERIC_ERROR if unresolved else _EXIT_SUCCESS
