"""Project-scoped Hetzner private network commands."""

from __future__ import annotations

import argparse
import hmac
import json
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from servonaut.cli.hetzner_network_reviews import claim_network_review, issue_network_review
from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.utils.hetzner_network_actions import (
    network_action_receipt,
    network_receipt_project,
    prepare_network_request,
)
from servonaut.utils.markup import single_line_text

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService

_UNAVAILABLE_REVIEW = (
    "Confirmation is unknown, expired, or already used. "
    "Check any previous receipt before requesting a new review."
)


def add_network_parsers(commands: argparse._SubParsersAction) -> None:
    networks = commands.add_parser("networks", help="Manage Hetzner private networks.")
    sub = networks.add_subparsers(dest="network_command", required=True)
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--account", metavar="LABEL", help="Hetzner project label.")
    options.add_argument("--json", action="store_true", help="Emit JSON.")
    writes = argparse.ArgumentParser(add_help=False)
    writes.add_argument("--confirm", metavar="REVIEW", help="Use the exact confirmation shown in the preview.")

    sub.add_parser("list", parents=[options], help="List networks in one project.")
    show = sub.add_parser("show", parents=[options], help="Inspect a network's subnets, routes, and members.")
    show.add_argument("network_id", metavar="NETWORK_ID", type=int)
    status = sub.add_parser("status", parents=[options], help="Check a submitted network action.")
    status.add_argument("--receipt", required=True, metavar="FILE", help="JSON receipt, or '-' for stdin.")
    create = sub.add_parser("create", parents=[options, writes], help="Create a network.")
    create.set_defaults(operation="create", argument_names=("name", "ip_range"))
    create.add_argument("name", metavar="NAME")
    create.add_argument("--ip-range", required=True, metavar="CIDR")
    _add_network_edits(sub, [options, writes])


def _add_network_edits(sub: argparse._SubParsersAction, parents: list[argparse.ArgumentParser]) -> None:
    def edit(command: str, operation: str, help_text: str, *fields: str) -> argparse.ArgumentParser:
        parser = sub.add_parser(command, parents=parents, help=help_text)
        parser.add_argument("network_id", metavar="NETWORK_ID", type=int)
        parser.set_defaults(operation=operation, argument_names=("network_id", *fields))
        return parser

    add_subnet = edit("add-subnet", "add_subnet", "Add a cloud subnet.", "ip_range", "network_zone")
    add_subnet.add_argument("--network-zone", required=True, metavar="ZONE")
    remove_subnet = edit("remove-subnet", "delete_subnet", "Remove an unoccupied subnet.", "ip_range")
    for parser in (add_subnet, remove_subnet):
        parser.add_argument("--ip-range", required=True, metavar="CIDR")
    for command, operation, detail in (
        ("add-route", "add_route", "Add a route."),
        ("remove-route", "delete_route", "Remove a route."),
    ):
        route = edit(command, operation, detail, "destination", "gateway")
        route.add_argument("--destination", required=True, metavar="CIDR")
        route.add_argument("--gateway", required=True, metavar="IP")
    attach = edit("attach", "attach", "Attach a server to the network.", "server", "ip", "ip_range")
    detach = edit("detach", "detach", "Detach a server from the network.", "server")
    for parser in (attach, detach):
        parser.add_argument("server", metavar="SERVER", help="Server name or ID in the selected project.")
    address = attach.add_mutually_exclusive_group()
    address.add_argument("--ip", help="Requested private IP.")
    address.add_argument("--subnet", dest="ip_range", metavar="CIDR",
                         help="Subnet for automatic address assignment.")
    edit("delete", "delete", "Delete a network after reviewing affected members.")


def _network_project(account: str | None) -> tuple[str, HetznerService]:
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


def _confirm_network_preview(
    service: HetznerService, project: str, preview: dict[str, Any], supplied: str | None,
    claimed: str | None,
) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    target = f"{project}/{preview['target']}"
    review = {**preview, "account": project, "target": target}
    fingerprint = service.network_review_fingerprint(review)
    if supplied is not None and claimed is not None and hmac.compare_digest(claimed, fingerprint):
        print(json.dumps({**review, "confirmation": supplied}, indent=2), file=sys.stderr, flush=True)
        return True
    confirmation = issue_network_review(target, fingerprint)
    print(json.dumps({**review, "confirmation": confirmation}, indent=2), file=sys.stderr, flush=True)
    if supplied is None and _stdin_is_terminal():
        print(f"Type {confirmation!r} to confirm: ", end="", file=sys.stderr, flush=True)
        try:
            with ctrl_c_interrupts():
                supplied = input()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
    if supplied == confirmation:
        reviewed = claim_network_review(confirmation)
        if reviewed is not None and hmac.compare_digest(reviewed, fingerprint):
            return True
        print(_UNAVAILABLE_REVIEW, file=sys.stderr)
        return False
    print(f"No change submitted. After reviewing, use --confirm {shlex.quote(confirmation)}.", file=sys.stderr)
    return False


def _print_networks(project: str, rows: list[dict[str, Any]], as_json: bool) -> None:
    if as_json:
        print(json.dumps([{**row, "account": project} for row in rows], indent=2))
        return
    if not rows:
        print(f"No Hetzner networks in {single_line_text(project)}.")
        return
    for row in rows:
        entry = f"{project}/network/{row['id']}  {row['name']}  {row['ip_range']}"
        print(single_line_text(entry))


def run_network_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS,
        _EXIT_VALIDATION, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    command = args.network_command
    try:
        supplied = getattr(args, "confirm", None)
        claimed = claim_network_review(supplied) if supplied is not None else None
        if supplied is not None and claimed is None:
            print(_UNAVAILABLE_REVIEW, file=sys.stderr)
            return _EXIT_DECLINED
        receipt = _read_receipt(args.receipt) if command == "status" else None
        account = network_receipt_project(receipt, args.account) if command == "status" else args.account
        project, service = _network_project(account)
        if command == "list":
            _print_networks(project, _run_async(service.list_networks()), args.json)
            return _EXIT_SUCCESS
        if command == "show":
            detail = _run_async(service.get_network(args.network_id))
            print(json.dumps({**detail, "account": project}, indent=2))
            return _EXIT_SUCCESS
        if command == "status":
            result = _run_async(service.get_network_action_status(receipt))
        else:
            arguments = {field: getattr(args, field) for field in args.argument_names}
            preview, arguments = _run_async(prepare_network_request(service, args.operation, arguments))
            if not _confirm_network_preview(service, project, preview, supplied, claimed):
                return _EXIT_DECLINED
            result = _run_async(service.apply_network_action(args.operation, expected=preview, **arguments))
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except ValueError as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    print(json.dumps(network_action_receipt(project, result), indent=2))
    return _EXIT_GENERIC_ERROR if result["status"] in {"failed", "unknown"} else _EXIT_SUCCESS
