"""Project-scoped inventory, review and recovery for Cloud Load Balancers."""

from __future__ import annotations

import argparse
import hmac
import json
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from servonaut.cli.hetzner_network_reviews import claim_network_review, issue_network_review
from servonaut.cli.hetzner_networks import _network_project
from servonaut.cli.hetzner_recovery_acknowledgement import acknowledge_from_terminal
from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.utils.markup import single_line_text

if TYPE_CHECKING:
    from servonaut.services.hetzner_service import HetznerService


_READS = {
    "list": ("list_load_balancers", "List this project's load balancers."),
    "show": ("get_load_balancer", "Show listeners, targets, health and private networks."),
    "types": ("list_load_balancer_types", "Show project load balancer types and regional prices."),
    "certificates": ("list_load_balancer_certificates", "List existing HTTPS certificates in this project."),
    "pending": ("list_pending_load_balancer_actions", "List pending and unknown operations in this project."),
    "status": ("get_load_balancer_action_status", "Reconcile an operation with read-only provider requests."),
}

_WRITES = {
    "create": ("Create a load balancer.", ("name", "load_balancer_type", "location")),
    "delete": ("Delete this load balancer and its listeners.", ("load_balancer_id",)),
    "add-service": ("Add a listener.", ("load_balancer_id", "service")),
    "update-service": ("Review changes to an existing listener and health check.",
                       ("load_balancer_id", "listen_port", "service")),
    "delete-service": ("Delete an existing listener.", ("load_balancer_id", "listen_port")),
    "add-target": ("Add a server target.", ("load_balancer_id", "server_id", "use_private_ip")),
    "remove-target": ("Remove a server target.", ("load_balancer_id", "server_id")),
    "attach-network": ("Attach the load balancer to a private network.", ("load_balancer_id", "network_id", "ip")),
    "detach-network": ("Detach the load balancer from a private network.", ("load_balancer_id", "network_id")),
}

_UNAVAILABLE = "Confirmation is unknown, expired, or already used. Check pending operations before requesting a fresh review."


def add_load_balancer_parsers(commands: argparse._SubParsersAction) -> None:
    group = commands.add_parser("load-balancers", help="Manage Hetzner Cloud load balancers.")
    sub = group.add_subparsers(dest="load_balancer_command", required=True)
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--account", metavar="LABEL", help="Hetzner project label.")
    options.add_argument("--json", action="store_true", help="Emit JSON.")
    acknowledge = sub.add_parser("acknowledge", parents=[options], help="Locally acknowledge an unresolved load balancer receipt.")
    acknowledge.add_argument("--marker", required=True, help="Recovery marker from the original unresolved receipt.")
    for name, (method, help_text) in _READS.items():
        parser = sub.add_parser(name, parents=[options], help=help_text)
        parser.set_defaults(method=method, argument_names=())
        if name == "show":
            _load_balancer_id(parser)
            parser.set_defaults(argument_names=("load_balancer_id",))
        elif name == "status":
            parser.add_argument("operation", choices=[command.replace("-", "_") for command in _WRITES])
            parser.add_argument("target", help="Load balancer name for create, ID for other operations.")
            parser.add_argument("--marker", help="Recovery marker from the review or pending list.")
            parser.set_defaults(argument_names=("operation", "target", "marker"))
    for name, (help_text, fields) in _WRITES.items():
        parser = sub.add_parser(name, parents=[options], help=help_text)
        parser.add_argument("--confirm", metavar="REVIEW", help="One-time confirmation from the exact preview.")
        parser.set_defaults(operation=name.replace("-", "_"), argument_names=fields)
        _write_arguments(parser, fields)


def _load_balancer_id(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("load_balancer_id", metavar="LOAD_BALANCER_ID", type=int)


def _write_arguments(parser: argparse.ArgumentParser, fields: tuple[str, ...]) -> None:
    if "name" in fields:
        parser.add_argument("name", metavar="NAME")
        parser.add_argument("--type", dest="load_balancer_type", required=True)
        parser.add_argument("--location", required=True)
        return
    _load_balancer_id(parser)
    for field, metavar in (("listen_port", "PORT"), ("server_id", "SERVER_ID"), ("network_id", "NETWORK_ID")):
        if field in fields:
            parser.add_argument(field, type=int, metavar=metavar)
    if "service" in fields:
        parser.add_argument("--service-file", dest="service", required=True, metavar="JSON",
                            help="Listener and health-check JSON file, or '-' for stdin.")
    if "use_private_ip" in fields:
        parser.add_argument("--private", dest="use_private_ip", action="store_true", help="Use a shared private network.")
    if "ip" in fields:
        parser.add_argument("--ip", help="Requested IPv4 address on the selected network.")


def _listener_file(path: str) -> dict:
    if path == "-":
        return json.load(sys.stdin)
    with Path(path).expanduser().open(encoding="utf-8") as stream:
        return json.load(stream)


def _qualified_preview(project: str, preview: dict) -> dict:
    return {**preview, "account": project, "target": f"{project}/load-balancer/{preview['target']}"}


def _confirmation(service: HetznerService, project: str, preview: dict) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    shown = _qualified_preview(project, preview)
    fingerprint = service.load_balancer_review_fingerprint(shown)
    challenge = issue_network_review(f"{shown['target']}@{preview['marker']}", fingerprint)
    print(json.dumps({**shown, "confirmation": challenge}, indent=2), file=sys.stderr, flush=True)
    if _stdin_is_terminal():
        print(f"Type {challenge!r} to confirm: ", end="", file=sys.stderr, flush=True)
        try:
            with ctrl_c_interrupts():
                reply = input()
        except (EOFError, KeyboardInterrupt):
            reply = ""
            print(file=sys.stderr)
        if reply == challenge:
            claimed = claim_network_review(reply)
            if claimed is not None and hmac.compare_digest(claimed, fingerprint):
                return True
            print(_UNAVAILABLE, file=sys.stderr)
            return False
    print(f"No change submitted. After reviewing, use --confirm {shlex.quote(challenge)}.", file=sys.stderr)
    return False


def _write(service: HetznerService, project: str, args: argparse.Namespace, arguments: dict) -> dict | None:
    from servonaut.cli.hetzner import _run_async

    supplied = args.confirm
    claimed = claim_network_review(supplied) if supplied is not None else None
    if supplied is not None and claimed is None:
        print(_UNAVAILABLE, file=sys.stderr)
        return None
    if "service" in arguments:
        arguments["service"] = _listener_file(arguments["service"])
    marker = supplied.rsplit("@", 2)[-2] if supplied is not None else None
    preview = _run_async(service.prepare_load_balancer_action(args.operation, marker=marker, **arguments))
    if claimed is None:
        if not _confirmation(service, project, preview):
            return None
    elif not hmac.compare_digest(claimed, service.load_balancer_review_fingerprint(_qualified_preview(project, preview))):
        print("Confirmation does not match this project and operation. Request a fresh review.", file=sys.stderr)
        return None
    return _run_async(service.apply_load_balancer_action(args.operation, expected=preview, **arguments))


def _print_result(project: str, result: dict | list, *, text_inventory: bool) -> None:
    if text_inventory:
        if not result:
            print(f"No load balancers in {single_line_text(project)}.")
        for row in result:
            print(single_line_text(
                f"{project}/load-balancer/{row['id']}  {row['name']}  {row['location']}  "
                f"{len(row['services'])} listeners  {len(row['targets'])} targets  {len(row['private_networks'])} private networks",
            ))
        return
    output = ([{**row, "account": project} for row in result] if isinstance(result, list)
              else {**result, "account": project})
    print(json.dumps(output, indent=2))


def run_load_balancer_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import (
        _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS, _EXIT_VALIDATION, _run_async,
    )
    from servonaut.services.accounts import AccountUnavailableError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    try:
        project, service = _network_project(args.account)
        if args.load_balancer_command == "acknowledge":
            result = acknowledge_from_terminal(
                lambda: service.prepare_load_balancer_acknowledgement(args.marker, account=project),
                lambda review, phrase: service.acknowledge_load_balancer_receipt(
                    args.marker, account=project, review=review, confirmation=phrase, surface="cli",
                ),
            )
        else:
            arguments = {field: getattr(args, field) for field in args.argument_names}
            result = (
                _run_async(getattr(service, args.method)(**arguments))
                if args.load_balancer_command in _READS else _write(service, project, args, arguments)
            )
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except ValueError as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    if result is None:
        return _EXIT_DECLINED
    _print_result(project, result, text_inventory=args.load_balancer_command == "list" and not args.json)
    if (
        args.load_balancer_command != "acknowledge" and isinstance(result, dict)
        and result.get("status") in {"failed", "partial", "unknown"}
    ):
        return _EXIT_GENERIC_ERROR
    return _EXIT_SUCCESS
