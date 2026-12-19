"""Project-scoped Hetzner spread placement group commands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from servonaut.cli.hetzner_reviews import REVIEW_UNAVAILABLE, claim_review, confirm_review
from servonaut.utils.hetzner_placement_actions import (
    grouped_server_recovery_receipt,
    grouped_server_review,
    incomplete_grouped_server_receipt,
    placement_action_receipt,
    placement_receipt_project,
    prepare_placement_request,
)
from servonaut.utils.markup import single_line_text

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService



def add_placement_group_parsers(commands: argparse._SubParsersAction) -> None:
    groups = commands.add_parser("placement-groups", help="Manage Hetzner spread placement groups.")
    sub = groups.add_subparsers(dest="placement_group_command", required=True)
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--account", metavar="LABEL", help="Hetzner project label.")
    options.add_argument("--json", action="store_true", help="Emit JSON.")
    writes = argparse.ArgumentParser(add_help=False)
    writes.add_argument("--confirm", metavar="REVIEW", help="Use the exact confirmation shown in the preview.")

    sub.add_parser("list", parents=[options], help="List placement groups in one project.")
    show = sub.add_parser("show", parents=[options], help="Show a placement group and its members.")
    show.add_argument("group_id", metavar="GROUP_ID", type=int)
    status = sub.add_parser("status", parents=[options], help="Check a submitted placement group action.")
    status.add_argument("--receipt", required=True, metavar="FILE", help="JSON receipt, or '-' for stdin.")
    launch_status = sub.add_parser("launch-status", parents=[options], help="Check a grouped server launch.")
    launch_status.add_argument("name", metavar="ORIGINAL_NAME", help="Server name used on the original launch.")
    launch_status.add_argument("--marker", help="Use a launch's original recovery marker when available.")
    launch_status.add_argument("--acknowledge", action="store_true",
                               help="Review and acknowledge an unresolved launch. Requires --marker.")
    launch_status.add_argument("--release-unverified", action="store_true",
                               help="Review and release an unresolved launch that the current token "
                                    "cannot check. Requires --marker.")
    create = sub.add_parser("create", parents=[options, writes], help="Create a spread placement group.")
    create.add_argument("name", metavar="NAME")
    create.set_defaults(operation="create", argument_names=("name",))
    _add_membership_parsers(sub, [options, writes])


def _add_membership_parsers(
    commands: argparse._SubParsersAction, parents: list[argparse.ArgumentParser],
) -> None:
    delete = commands.add_parser("delete", parents=parents, help="Delete an empty placement group.")
    delete.add_argument("group_id", metavar="GROUP_ID", type=int)
    delete.set_defaults(operation="delete", argument_names=("group_id",))
    for command, operation, help_text in (
        ("add-server", "add_server", "Add a stopped server to a placement group."),
        ("remove-server", "remove_server", "Remove a server from a placement group."),
    ):
        parser = commands.add_parser(command, parents=parents, help=help_text)
        parser.add_argument("group_id", metavar="GROUP_ID", type=int)
        parser.add_argument("server", metavar="SERVER", help="Server name or ID in the selected project.")
        parser.set_defaults(operation=operation, argument_names=("group_id", "server"))


def _placement_project(account: str | None) -> tuple[str, HetznerService]:
    from servonaut.cli.hetzner import _build_ambient_service, _headless_registry
    from servonaut.config.accounts import primary_label

    if account is not None and not account.strip():
        raise ValueError("Account must be a project label.")
    registry = _headless_registry()
    if registry.configured_accounts("hetzner"):
        ref = registry.account("hetzner", account)
        return ref.label, registry.service("hetzner", ref.label)
    config = registry.config
    return primary_label("hetzner", config), _build_ambient_service(account, config)


def _read_receipt(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    with Path(path).expanduser().open(encoding="utf-8") as stream:
        return json.load(stream)


def _confirm_placement_preview(
    service: HetznerService, project: str, preview: dict[str, Any],
    supplied: str | None, claimed: str | None,
) -> bool:
    target = f"{project}/{preview['target']}"
    review = {**preview, "account": project, "target": target}
    fingerprint = service.placement_group_review_fingerprint(review)
    review.pop("_recovery_fingerprint", None)
    return confirm_review(review, fingerprint, supplied, claimed)


def _print_groups(project: str, rows: list[dict[str, Any]], as_json: bool) -> None:
    if as_json:
        print(json.dumps([{**row, "account": project} for row in rows], indent=2))
        return
    if not rows:
        print(f"No Hetzner placement groups in {single_line_text(project)}.")
        return
    for row in rows:
        entry = f"{project}/placement-group/{row['id']}  {row['name']}  {row['type']}  {len(row['server_ids'])} servers"
        print(single_line_text(entry))


def _apply_group_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_SUCCESS, _run_async

    supplied = getattr(args, "confirm", None)
    claimed = claim_review(supplied) if supplied is not None else None
    if supplied is not None and claimed is None:
        print(REVIEW_UNAVAILABLE, file=sys.stderr)
        return _EXIT_DECLINED
    command = args.placement_group_command
    receipt = _read_receipt(args.receipt) if command == "status" else None
    account = placement_receipt_project(receipt, args.account) if command == "status" else args.account
    project, service = _placement_project(account)
    if command == "list":
        _print_groups(project, _run_async(service.list_placement_groups()), args.json)
        return _EXIT_SUCCESS
    if command == "show":
        detail = _run_async(service.get_placement_group(args.group_id))
        print(json.dumps({**detail, "account": project}, indent=2))
        return _EXIT_SUCCESS
    if command == "launch-status":
        acknowledging = getattr(args, "acknowledge", False)
        releasing = getattr(args, "release_unverified", False)
        if acknowledging and releasing:
            raise ValueError("Use either --acknowledge or --release-unverified.")
        if acknowledging or releasing:
            from servonaut.cli.hetzner_recovery_acknowledgement import acknowledge_locally, release_locally

            result = (release_locally if releasing else acknowledge_locally)(
                service, "grouped-launch", args.name, args.marker,
            )
            if result is None:
                return _EXIT_DECLINED
        else:
            options = {"marker": args.marker} if args.marker is not None else {}
            result = _run_async(service.get_grouped_server_create_status(args.name, **options))
        print(json.dumps(grouped_server_recovery_receipt(project, args.name, result), indent=2))
        unresolved = result["status"] in {"unknown", "partial", "failed"} or (
            (acknowledging or releasing) and result["status"] == "pending"
        )
        return _EXIT_GENERIC_ERROR if unresolved else _EXIT_SUCCESS
    if command == "status":
        result = _run_async(service.get_placement_group_action_status(receipt))
    else:
        arguments = {field: getattr(args, field) for field in args.argument_names}
        preview = _run_async(prepare_placement_request(service, args.operation, arguments))
        if not _confirm_placement_preview(service, project, preview, supplied, claimed):
            return _EXIT_DECLINED
        result = _run_async(service.apply_placement_group_action(
            args.operation, expected=preview, **preview["arguments"],
        ))
    print(json.dumps(placement_action_receipt(project, result), indent=2))
    return _EXIT_GENERIC_ERROR if result["status"] in {"failed", "unknown"} else _EXIT_SUCCESS


def run_placement_group_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_VALIDATION
    from servonaut.services.accounts import AccountUnavailableError, UnknownAccountError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    try:
        return _apply_group_command(args)
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except (UnknownAccountError, ValueError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR


def run_grouped_create(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS, _EXIT_VALIDATION,
        _print_created_server, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError
    from servonaut.services.hetzner_service import (
        HetznerCreateDeclined, HetznerNotConfiguredError, HetznerPlacementCreateIncomplete,
        HetznerSDKMissingError,
    )

    try:
        claimed = claim_review(args.confirm) if args.confirm is not None else None
        if args.confirm is not None and claimed is None:
            print(REVIEW_UNAVAILABLE, file=sys.stderr)
            return _EXIT_DECLINED
        project, service = _placement_project(args.account)
        wait = not args.no_wait

        def confirm(summary: dict) -> bool:
            return _confirm_placement_preview(
                service, project, grouped_server_review(summary, wait), args.confirm, claimed,
            )

        instance = _run_async(service.create_server(
            name=args.name, server_type=args.server_type, image=args.image,
            location=args.location, ssh_keys=args.ssh_keys, wait_until_running=wait,
            placement_group_id=args.placement_group_id, confirm=confirm,
            **({'disposable': True} if getattr(args, 'disposable', False) else {}),
        ))
    except HetznerCreateDeclined:
        return _EXIT_DECLINED
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except HetznerPlacementCreateIncomplete as exc:
        receipt = incomplete_grouped_server_receipt(project, args.name, exc)
        if args.json:
            print(json.dumps(receipt, indent=2))
        else:
            print(single_line_text(str(exc)), file=sys.stderr)
            print(receipt["next_step"], file=sys.stderr)
            if notice := receipt.get("cleanup_notice"):
                print(notice, file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    except ValueError as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:
        print(f"Error creating server: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    _print_created_server(instance, args.json)
    return _EXIT_SUCCESS
