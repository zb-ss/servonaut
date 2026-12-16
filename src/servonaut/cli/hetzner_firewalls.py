"""Commands for project-scoped firewall reviews, changes, and status."""
from __future__ import annotations

import argparse
import hmac
import json
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from servonaut.cli.hetzner_firewall_reviews import claim_firewall_review, issue_firewall_review
from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.utils.hetzner_firewall_actions import (
    FIREWALL_ACTION_ERRORS,
    firewall_receipt,
    firewall_receipt_account,
    firewall_review,
)
from servonaut.utils.markup import single_line_text

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService

_REVIEW_UNAVAILABLE = (
    "Confirmation is unknown, expired, or already used. Check any previous receipt before requesting a new review."
)


def add_firewall_parsers(commands: argparse._SubParsersAction) -> None:
    firewalls = commands.add_parser("firewalls", help="Manage Hetzner Cloud firewalls.")
    sub = firewalls.add_subparsers(dest="firewall_command", required=True)
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--account", metavar="LABEL", help="Project label. Defaults to the primary project.")
    options.add_argument("--json", action="store_true", help="Emit JSON.")
    sub.add_parser("list", parents=[options], help="List firewalls in one project.")
    show = sub.add_parser("show", parents=[options], help="Inspect rules and assignments.")
    show.add_argument("firewall_id", metavar="FIREWALL_ID", type=int)
    status = sub.add_parser("status", parents=[options], help="Check a receipt or recover a submitted deletion.")
    lookup = status.add_mutually_exclusive_group(required=True)
    lookup.add_argument("--receipt", metavar="FILE", help="JSON receipt, or '-' for stdin.")
    lookup.add_argument("--firewall-id", type=int, metavar="ID", help="Find a local deletion claim by its exact firewall ID.")
    status.add_argument("--marker", help="Open a specific deletion receipt by its original marker.")
    acknowledgement = sub.add_parser("acknowledge", parents=[options], help="Acknowledge a verified local write hold.")
    acknowledgement.add_argument("firewall_id", type=int)
    acknowledgement.add_argument("--marker", required=True, help="Marker from the original receipt.")
    acknowledgement.add_argument("--receipt", help="Complete saved JSON receipt for a non-delete action.")
    _add_firewall_writes(sub, options)


def _add_firewall_writes(
    sub: argparse._SubParsersAction, options: argparse.ArgumentParser,
) -> None:
    write = argparse.ArgumentParser(add_help=False, parents=[options])
    consent = write.add_mutually_exclusive_group()
    consent.add_argument("--preview", action="store_true", help="Print a JSON review and confirmation token.")
    consent.add_argument("--confirm", metavar="TOKEN", help="Use a confirmation token from the exact review.")
    create = sub.add_parser("create", parents=[write], help="Create an unattached firewall.")
    create.add_argument("name", metavar="NAME")
    rules = sub.add_parser("set-rules", parents=[write], help="Replace all inbound and outbound rules.")
    rules.add_argument("firewall_id", metavar="FIREWALL_ID", type=int)
    for edits in (create, rules):
        edits.add_argument("--rules-file", required=True, metavar="FILE", help="JSON rule array, or '-' for stdin.")
    for operation in ("apply", "remove"):
        parser = sub.add_parser(operation, parents=[write], help=f"{operation.capitalize()} a firewall assignment.")
        parser.add_argument("firewall_id", metavar="FIREWALL_ID", type=int)
        resource = parser.add_mutually_exclusive_group(required=True)
        resource.add_argument("--server-id", metavar="SERVER_ID", type=int, help="Direct server assignment.")
        resource.add_argument("--label-selector", metavar="SELECTOR", help="Project server label selector.")
    delete = sub.add_parser("delete", parents=[write], help="Delete an unassigned firewall.")
    delete.add_argument("firewall_id", metavar="FIREWALL_ID", type=int)


def _read_json(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    with Path(path).expanduser().open(encoding="utf-8") as stream:
        return json.load(stream)


def _write_arguments(args: argparse.Namespace) -> dict[str, Any]:
    command = args.firewall_command
    if command == "create":
        return {"name": args.name, "rules": _read_json(args.rules_file)}
    arguments: dict[str, Any] = {"firewall_id": args.firewall_id}
    if command == "set-rules":
        arguments["rules"] = _read_json(args.rules_file)
    if command in {"apply", "remove"}:
        if args.server_id is not None:
            arguments["resource"] = {"type": "server", "server_id": args.server_id}
        else:
            arguments["resource"] = {"type": "label_selector", "selector": args.label_selector}
    return arguments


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


async def _write_firewall(
    args: argparse.Namespace, project: str, service: HetznerService, claimed: str | None,
) -> tuple[int, dict[str, Any] | None]:
    from servonaut.cli.hetzner import _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_SUCCESS

    operation = args.firewall_command.replace("-", "_")
    arguments = _write_arguments(args)
    preview = await service.prepare_firewall_action(operation, **arguments)
    fingerprint = service.firewall_review_fingerprint({**preview, "account": project})
    review = firewall_review(project, preview)
    target = review["confirmation_target"]
    if args.preview:
        return _EXIT_SUCCESS, {**review, "confirm": issue_firewall_review(target, fingerprint)}
    if args.confirm is not None and (claimed is None or not hmac.compare_digest(claimed, fingerprint)):
        print("The project, firewall, or reviewed changes changed. Request a fresh preview.", file=sys.stderr)
        return _EXIT_DECLINED, None
    print(json.dumps(review, indent=2), file=sys.stderr, flush=True)
    if args.confirm is None and not _terminal_confirmation(target):
        token = issue_firewall_review(target, fingerprint)
        print(f"No change submitted. After reviewing, use --confirm {shlex.quote(token)}.", file=sys.stderr)
        return _EXIT_DECLINED, None
    result = firewall_receipt(project, await service.apply_firewall_action(operation, expected=preview, **arguments))
    return (_EXIT_GENERIC_ERROR if result["status"] in FIREWALL_ACTION_ERRORS else _EXIT_SUCCESS), result


def _print_inventory(project: str, firewalls: list[dict[str, Any]], as_json: bool) -> None:
    if as_json:
        print(json.dumps({"account": project, "firewalls": firewalls}, indent=2))
        return
    print(f"Firewalls in {single_line_text(project)}")
    if not firewalls:
        print("No firewalls found.")
    for row in firewalls:
        summary = f"{row['id']} | {row['name']} | {len(row['rules'])} rules | {len(row['assignments'])} assignments"
        print(single_line_text(summary))


def run_firewall_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS, _EXIT_VALIDATION,
        _build_hetzner_project, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    command = args.firewall_command
    try:
        if args.account is not None and not args.account.strip():
            raise ValueError("Account must be a project label.")
        supplied = getattr(args, "confirm", None)
        claimed = claim_firewall_review(supplied) if supplied is not None else None
        if supplied is not None and claimed is None:
            print(_REVIEW_UNAVAILABLE, file=sys.stderr)
            return _EXIT_DECLINED
        from_receipt = command == "status" and args.receipt is not None
        if from_receipt and getattr(args, "marker", None) is not None:
            raise ValueError("Use --marker with --firewall-id. A complete receipt already includes its marker.")
        receipt = _read_json(args.receipt) if from_receipt else None
        account = firewall_receipt_account(receipt, args.account) if from_receipt else args.account
        project, service = _build_hetzner_project(account)
        if command == "list":
            _print_inventory(project, _run_async(service.list_firewalls()), args.json)
            return _EXIT_SUCCESS
        if command == "show":
            detail = _run_async(service.get_firewall(args.firewall_id))
            result, code = {"account": project, "firewall": detail}, _EXIT_SUCCESS
        elif command == "status":
            status = service.get_firewall_action_status(receipt) if from_receipt else (
                service.get_firewall_delete_status(args.firewall_id, **({"marker": args.marker} if args.marker else {}))
            )
            result = firewall_receipt(project, _run_async(status))
            code = _EXIT_GENERIC_ERROR if result["status"] in FIREWALL_ACTION_ERRORS else _EXIT_SUCCESS
        elif command == "acknowledge":
            receipt = _read_json(args.receipt) if args.receipt is not None else None
            review = _run_async(service.prepare_firewall_acknowledgement(args.firewall_id, args.marker, receipt=receipt))
            print(json.dumps(review, indent=2), file=sys.stderr)
            print("The old operation may already have taken effect. This only releases its local write hold.", file=sys.stderr)
            if not _terminal_confirmation(review["confirmation_target"]):
                return _EXIT_DECLINED
            result = _run_async(service.acknowledge_firewall_action(
                review, review["confirmation_target"], surface="cli", receipt=receipt,
            ))
            code = _EXIT_SUCCESS
        else:
            code, result = _run_async(_write_firewall(args, project, service, claimed))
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
        print(json.dumps(result, indent=2))
    return code
