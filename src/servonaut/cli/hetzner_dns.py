"""Inspect DNS and submit a reviewed change in one selected Hetzner project."""
from __future__ import annotations

import argparse
import hmac
import json
import sys
from pathlib import Path
from typing import Any

from servonaut.cli.hetzner_recovery_acknowledgement import acknowledge_from_terminal
from servonaut.cli.prompting import ctrl_c_interrupts
from servonaut.services.hetzner_dns_rules import DNS_RECORD_TYPES
from servonaut.utils.hetzner_dns import DNS_ACTION_ERRORS, DNS_ACTION_LABELS, dns_receipt, dns_receipt_account, dns_target
from servonaut.utils.markup import single_line_text

_RRSET_KEYS = ("zone", "name", "record_type")


def _ttl(value: str) -> int | None:
    if value.lower() == "inherit":
        return None
    try:
        return int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("use seconds or 'inherit'") from None


def add_dns_parser(parent: argparse._SubParsersAction) -> None:
    dns = parent.add_parser("dns", help="Manage Hetzner Cloud DNS zones and record sets.")
    sub = dns.add_subparsers(dest="dns_command", required=True)
    options = argparse.ArgumentParser(add_help=False)
    options.add_argument("--account", metavar="LABEL", help="Hetzner Cloud project label.")
    options.add_argument("--json", action="store_true", help="Emit JSON.")
    sub.add_parser("list", parents=[options], help="List primary and secondary zones.")
    for name in ("show", "rrsets", "rrset"):
        read = sub.add_parser(name, parents=[options], help="Inspect the selected project resource.")
        read.add_argument("zone", metavar="ZONE", help="Zone ID or exact name.")
        if name == "rrset":
            _rrset_arguments(read)
    sub.add_parser("pending", parents=[options], help="List unresolved DNS receipts in this project.")
    status = sub.add_parser("status", parents=[options], help="Check an existing DNS receipt without submitting a write.")
    status.add_argument("--receipt", required=True, metavar="FILE", help="Complete JSON receipt or '-' for stdin.")
    acknowledge = sub.add_parser("acknowledge", parents=[options], help="Locally acknowledge an unresolved DNS receipt.")
    acknowledge.add_argument("--marker", required=True, help="Submission ID from the original unresolved receipt.")
    _add_dns_writes(sub, options)


def _rrset_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument("name", metavar="NAME", help="Relative name or @ for the zone apex.")
    command.add_argument("record_type", metavar="TYPE", type=str.upper, choices=sorted(DNS_RECORD_TYPES))


def _add_dns_writes(sub: argparse._SubParsersAction, options: argparse.ArgumentParser) -> None:
    write = argparse.ArgumentParser(add_help=False, parents=[options])
    confirmation = write.add_mutually_exclusive_group()
    confirmation.add_argument("--preview", action="store_true", help="Write the complete review as JSON without submitting.")
    confirmation.add_argument("--confirm", metavar="TARGET", help="Type the exact target in the saved review.")
    write.add_argument("--review-file", metavar="FILE", help="Saved JSON preview for noninteractive confirmation.")
    for operation, label in DNS_ACTION_LABELS.items():
        command = sub.add_parser(operation.replace("_", "-"), parents=[write], help=label + ".")
        command.set_defaults(operation=operation)
        if operation == "create_zone":
            command.add_argument("name", metavar="NAME")
        else:
            command.add_argument("zone", metavar="ZONE", help="Zone ID or exact name.")
        if operation not in {"create_zone", "set_zone_ttl", "protect_zone", "delete_zone"}:
            _rrset_arguments(command)
        _operation_options(command, operation)


def _operation_options(command: argparse.ArgumentParser, operation: str) -> None:
    if operation in {"create_zone", "create_rrset"}:
        command.add_argument("--ttl", type=_ttl, help="Seconds. Omit to use the default.")
    elif operation in {"set_zone_ttl", "set_rrset_ttl"}:
        command.add_argument("ttl", type=_ttl, metavar="TTL", help="Seconds; use 'inherit' for a record set.")
    if operation in {"protect_zone", "protect_rrset"}:
        command.add_argument("protection", choices=("on", "off"))
    if operation in {"create_rrset", "set_records"}:
        command.add_argument("--records-file", required=True, help="JSON array of value/comment objects, or '-' for stdin.")
    if operation in {"add_record", "edit_record"}:
        command.add_argument("--value", required=operation == "add_record")
        comments = command.add_mutually_exclusive_group()
        comments.add_argument("--comment")
        if operation == "edit_record":
            comments.add_argument("--clear-comment", action="store_true")
            command.add_argument("old_value", metavar="OLD_VALUE")
    if operation == "remove_record":
        command.add_argument("value", metavar="VALUE")


def _read_json(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    with Path(path).expanduser().open(encoding="utf-8") as stream:
        return json.load(stream)


def _arguments(args: argparse.Namespace) -> dict:
    operation = args.operation
    arguments = {key: getattr(args, key) for key in (*_RRSET_KEYS, "ttl", "old_value") if hasattr(args, key)}
    if operation in {"protect_zone", "protect_rrset"}:
        arguments["delete" if operation == "protect_zone" else "change"] = args.protection == "on"
    if operation in {"create_rrset", "set_records"}:
        arguments["records"] = _read_json(args.records_file)
    if operation in {"add_record", "edit_record"}:
        arguments["record"] = record = {}
        if args.value is not None:
            record["value"] = args.value
        if args.comment is not None or getattr(args, "clear_comment", False):
            record["comment"] = args.comment
    if operation == "remove_record":
        arguments["value"] = args.value
    return arguments


def _project(account: str | None):
    from servonaut.cli.hetzner import _build_service, _headless_registry
    from servonaut.config.accounts import primary_label

    registry = _headless_registry()
    if not registry.configured_accounts("hetzner"):
        return primary_label("hetzner", registry.config), _build_service(account)
    selected = registry.account("hetzner", account or primary_label("hetzner", registry.config))
    return selected.label, registry.service("hetzner", selected.label)


def _read_dns(service, account: str, args: argparse.Namespace, receipt: dict | None) -> dict:
    from servonaut.cli.hetzner import _run_async

    command = args.dns_command
    if command == "list":
        return {"account": account, "zones": _run_async(service.list_dns_zones())}
    if command == "show":
        return {"account": account, "zone": _run_async(service.get_dns_zone(args.zone))}
    if command == "rrsets":
        return {"account": account, "rrsets": _run_async(service.list_dns_rrsets(args.zone))}
    if command == "rrset":
        return {"account": account, "rrset": _run_async(service.get_dns_rrset(args.zone, args.name, args.record_type))}
    if command == "pending":
        return {"account": account, "receipts": [dns_receipt(account, row) for row in _run_async(service.list_pending_dns_actions())]}
    return dns_receipt(account, _run_async(service.get_dns_action_status(receipt)))


def _confirm_interactively(review: dict, target: str) -> bool:
    from servonaut.cli.hetzner import _stdin_is_terminal

    print(json.dumps(review, indent=2), file=sys.stderr, flush=True)
    if not _stdin_is_terminal():
        print("Review with --preview, then confirm the saved review with --review-file and --confirm.", file=sys.stderr)
        return False
    print(f"Type {target!r} to confirm: ", end="", file=sys.stderr, flush=True)
    try:
        with ctrl_c_interrupts():
            return input() == target
    except (EOFError, KeyboardInterrupt):
        print(file=sys.stderr)
        return False


def _project_review(service, account: str, preview: dict) -> str:
    return service.dns_review_fingerprint({"account": account, "preview": preview})


def _write_dns(service, account: str, args: argparse.Namespace) -> dict | None:
    from servonaut.cli.hetzner import _run_async

    operation, arguments = args.operation, _arguments(args)
    if args.review_file is not None or args.confirm is not None:
        if args.review_file is None or args.confirm is None:
            raise ValueError("Supply both --review-file and --confirm from the same DNS preview.")
        review = _read_json(args.review_file)
        if not isinstance(review, dict) or review.get("account") != account or not isinstance(review.get("target"), str):
            raise ValueError("Use the DNS preview from this exact project.")
        if args.confirm != dns_target(account, review):
            raise ValueError("Type the exact project-qualified target shown in the saved review.")
        preview = {key: value for key, value in review.items()
                   if key not in {"account", "confirmation_target", "project_verification"}}
        seal = review.get("project_verification")
        if not isinstance(seal, str) or not seal.isascii() or not hmac.compare_digest(seal, _project_review(service, account, preview)):
            raise ValueError("The saved DNS review does not match the original project and change.")
    else:
        preview = _run_async(service.prepare_dns_action(operation, **arguments))
        target = dns_target(account, preview)
        review = {**preview, "account": account, "confirmation_target": target}
        if args.preview:
            return {**review, "project_verification": _project_review(service, account, preview)}
        if not _confirm_interactively(review, target):
            return None
    result = _run_async(service.apply_dns_action(operation, expected=preview, **arguments))
    return dns_receipt(account, result)


def run_dns_command(args: argparse.Namespace) -> int:
    from servonaut.cli.hetzner import _EXIT_DECLINED, _EXIT_GENERIC_ERROR, _EXIT_NOT_CONFIGURED, _EXIT_SUCCESS, _EXIT_VALIDATION
    from servonaut.services.accounts import AccountUnavailableError, UnknownAccountError
    from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerSDKMissingError

    try:
        if args.account is not None and not args.account.strip():
            raise ValueError("Account label must not be empty.")
        receipt = _read_json(args.receipt) if args.dns_command == "status" else None
        requested = dns_receipt_account(receipt, args.account) if args.dns_command == "status" else args.account
        account, service = _project(requested)
        if args.dns_command == "acknowledge":
            result = acknowledge_from_terminal(
                lambda: service.prepare_dns_acknowledgement(args.marker, account=account),
                lambda review, phrase: service.acknowledge_dns_receipt(
                    args.marker, account=account, review=review, confirmation=phrase, surface="cli",
                ),
            )
            if result is not None:
                result = dns_receipt(account, result)
        elif hasattr(args, "operation"):
            result = _write_dns(service, account, args)
        else:
            result = _read_dns(service, account, args, receipt)
    except (AccountUnavailableError, HetznerNotConfiguredError, HetznerSDKMissingError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_NOT_CONFIGURED
    except (UnknownAccountError, ValueError, OSError) as exc:
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_VALIDATION
    except Exception as exc:  # API boundary
        print(f"Error: {single_line_text(str(exc))}", file=sys.stderr)
        return _EXIT_GENERIC_ERROR
    if result is None:
        return _EXIT_DECLINED
    if args.dns_command == "list" and not args.json:
        print(f"DNS zones in {single_line_text(account)}")
        if not result["zones"]:
            print("No DNS zones found.")
        for zone in result["zones"]:
            print(single_line_text(f"{zone['id']} | {zone['name']} | {zone['mode']} | {zone['status'] or 'Unknown'}"))
    else:
        print(json.dumps(result, indent=2))
    return _EXIT_GENERIC_ERROR if (
        args.dns_command != "acknowledge" and result.get("status") in DNS_ACTION_ERRORS
    ) else _EXIT_SUCCESS
