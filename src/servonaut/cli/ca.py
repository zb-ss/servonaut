"""Headless commands for SSH certificate authority administration."""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import sys
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import asdict, is_dataclass
from typing import Any, Optional

from servonaut.cli import ca_words
from servonaut.cli.prompting import StoppedAtQuestion, read_line, yes_no
from servonaut.cli.vault import refuse_unsupported_platform
from servonaut.services.api_client import APIError, ClientUpdateRequiredError
from servonaut.services.vault import platform_support
from servonaut.services.vault.ca_certificates import certificate_line
from servonaut.services.vault.display import terminal_safe
from servonaut.services.vault.errors import SSH_CA_SWITCHED_OFF, is_feature_disabled, vault_failure_reason

_EXIT_OK = 0
_EXIT_ERROR = 1
_EXIT_USAGE = 2
_EXIT_ABORTED = 5
CaServiceFactory = Callable[[], Any]
_service_factory: Optional[CaServiceFactory] = None


def set_ca_service_factory(factory: Optional[CaServiceFactory]) -> None:
    global _service_factory
    _service_factory = factory


def is_ca_command(args: argparse.Namespace) -> bool:
    return getattr(args, "subcommand", None) == "ca"


def add_ca_parser(subparsers: Any) -> None:
    ca = subparsers.add_parser("ca", help="Manage team SSH certificate authority access.")
    commands = ca.add_subparsers(dest="ca_command")
    commands.required = True
    enable = commands.add_parser("enable", help="Enable the SSH CA for a team.")
    enable.add_argument("--team", required=True)
    enable.add_argument("--yes", action="store_true")
    status = commands.add_parser("status", help="Show CA status and pins.")
    status.add_argument("--team", required=True)
    policy = commands.add_parser("policy", help="Show or update CA policy JSON.")
    policy.add_argument("--team", required=True)
    policy.add_argument("--set", dest="policy_json", default=None, help="Policy JSON object.")
    enroll = commands.add_parser("enroll", help="Create and execute a host enrollment job.")
    enroll.add_argument("server")
    enroll.add_argument("--team", required=True)
    enroll.add_argument("--break-glass-item", default=None)
    refresh = commands.add_parser("refresh", help="Refresh an enrolled host certificate.")
    refresh.add_argument("server")
    refresh.add_argument("--team", required=True)
    refresh.add_argument("--yes", action="store_true")
    unenroll = commands.add_parser("unenroll", help="Remove managed CA configuration from a host.")
    unenroll.add_argument("server")
    unenroll.add_argument("--team", required=True)
    unenroll.add_argument("--yes", action="store_true")
    krl = commands.add_parser("krl", help="Fetch and deliver the current revocation list.")
    krl.add_argument("--team", required=True)
    krl.add_argument("--server", action="append", default=[])
    scan = commands.add_parser(
        "break-glass-scan",
        help="Read enrolled hosts' SSH logs for break-glass logins and report new ones.",
    )
    scan.add_argument("--team", required=True)
    scan.add_argument("--server", action="append", default=[], help="Limit to this server; repeat for each.")
    scan.add_argument("--hours", type=int, default=24, help="How far back to look (1-720, default 24).")
    certificates = commands.add_parser(
        "certificates", help="List the team's SSH certificates you can revoke, with their serials.",
    )
    certificates.add_argument("--team", required=True)
    certificates.add_argument(
        "--all", dest="include_all", action="store_true",
        help="Also list expired, revoked and server certificates.",
    )
    revoke = commands.add_parser(
        "revoke", help="Revoke one issued certificate by its serial (see `ca certificates`).",
    )
    revoke.add_argument("serial", type=int)
    revoke.add_argument("--team", required=True)
    revoke.add_argument("--note", default=None, help="Reason recorded with the revocation.")
    revoke.add_argument("--yes", action="store_true")
    audit = commands.add_parser("audit", help="Verify the CA issuance audit chain.")
    audit.add_argument("--team", required=True)
    jobs = commands.add_parser(
        "jobs", help="List SSH certificate jobs waiting for you to carry them out, such as a rollover's refreshes.",
    )
    jobs.add_argument("--team", required=True)
    trust = commands.add_parser(
        "trust", help="Accept the team's changed SSH CA after comparing its fingerprints.",
    )
    trust.add_argument("--team", required=True)
    ca.add_argument("--json", action="store_true", help="Emit metadata JSON.")
    _add_json_to_subcommands(ca)


def _add_json_to_subcommands(parser: argparse.ArgumentParser) -> None:
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for child in action.choices.values():
            if "--json" not in child._option_string_actions:
                child.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
            _add_json_to_subcommands(child)


def _run(coro: Awaitable[Any]) -> Any:
    return asyncio.run(coro)


def _default_services() -> Any:
    from servonaut.services.vault.command_service import VaultCommandService
    return VaultCommandService.from_local_session()


async def _invoke(services: Any, method: str, /, **kwargs: Any) -> Any:
    target = getattr(services, method, None)
    if target is None and isinstance(services, Mapping):
        target = services.get(method)
    if target is None:
        raise RuntimeError(f"CA command service does not provide {method}().")
    value = target(**kwargs)
    return await value if hasattr(value, "__await__") else value


def _plain(value: Any) -> Any:
    if is_dataclass(value):
        return _plain(asdict(value))
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(v) for v in value]
    return value


def _print_json(value: Any) -> None:
    print(json.dumps(_plain(value), indent=2, sort_keys=True, default=str))


async def _server_names(services: Any, team: str) -> Mapping[str, str]:
    """Shared server names by id, for the plain output; the ids stand in when they can't be read."""
    try:
        names = await _invoke(services, "ca_server_names", team=team)
    except Exception:  # noqa: BLE001 - names are a courtesy
        return {}
    return names if isinstance(names, Mapping) else {}


def _changes_rules(policy_json: Optional[str]) -> bool:
    return bool(policy_json is not None and json.loads(policy_json))


async def _say(args: argparse.Namespace, services: Any, value: Any) -> None:
    """Print a command's answer: the whole record with ``--json``, else what it means."""
    if args.json:
        _print_json(value)
        return
    command, plain = args.ca_command, _plain(value)
    names: Mapping[str, str] = {}
    if command in {"status", "enable", "policy", "krl", "break-glass-scan"}:
        names = await _server_names(services, args.team)
    if command == "status":
        lines = ca_words.status(plain, args.team, names)
    elif command == "enable":
        lines = ca_words.enabled(plain, args.team, names)
    elif command == "policy":
        lines = ca_words.policy(plain, args.team, names, saved=_changes_rules(args.policy_json))
    elif command == "krl":
        lines = ca_words.delivered(plain, names)
    elif command == "break-glass-scan":
        lines = ca_words.scanned(plain, names)
    elif command in {"enroll", "refresh", "unenroll"}:
        lines = ca_words.host_job(plain, command, args.server)
    else:
        lines = {"revoke": ca_words.revoked, "audit": ca_words.audit, "trust": ca_words.trusted}[command](plain)
    print("\n".join(lines))


def _confirm(args: argparse.Namespace, action: str) -> bool:
    if getattr(args, "yes", False):
        return True
    if not sys.stdin.isatty():
        print(f"Refusing in a non-interactive shell without --yes: {action}", file=sys.stderr)
        return False
    return read_line(yes_no(action), stream=sys.stdout).strip().lower() in {"y", "yes"}


async def _handle(args: argparse.Namespace) -> int:
    if args.ca_command == "break-glass-scan" and not 1 <= args.hours <= 720:
        print("Error: --hours must be between 1 and 720.", file=sys.stderr)
        return _EXIT_USAGE
    if args.ca_command == "revoke" and args.serial < 1:
        print("Error: the serial must be a positive number.", file=sys.stderr)
        return _EXIT_USAGE
    try:
        services = (_service_factory or _default_services)()
        if args.ca_command == "enable":
            if not _confirm(args, "Enable SSH CA issuance for this team"):
                return _EXIT_ABORTED
            value = await _invoke(services, "ca_enable", team=args.team)
        elif args.ca_command == "status":
            value = await _invoke(services, "ca_status", team=args.team)
        elif args.ca_command == "policy":
            policy = None
            if args.policy_json is not None:
                parsed = json.loads(args.policy_json)
                if not isinstance(parsed, dict):
                    raise ValueError("--set must be a JSON object.")
                policy = parsed
            value = await _invoke(services, "ca_policy", team=args.team, policy=policy)
        elif args.ca_command in {"enroll", "refresh", "unenroll"}:
            if not sys.stdin.isatty():
                # Checked before any job exists: the host name has to be typed.
                print(
                    f"Refusing in a non-interactive shell: an SSH certificate {args.ca_command} "
                    "needs the host name typed to confirm it.",
                    file=sys.stderr,
                )
                return _EXIT_ABORTED
            if args.ca_command == "enroll":
                value = await _invoke(
                    services,
                    "ca_enroll",
                    team=args.team,
                    server=args.server,
                    break_glass_item_id=args.break_glass_item,
                    confirmation=_confirm_hostname,
                )
            else:
                if not _confirm(args, f"{args.ca_command.title()} CA access for {args.server}"):
                    return _EXIT_ABORTED
                value = await _invoke(
                    services, f"ca_{args.ca_command}", team=args.team, server=args.server,
                    confirmation=_confirm_hostname,
                )
            outcome = _job_outcome(value)
            if outcome != "succeeded":
                await _say(args, services, value)
                consequence = (
                    "the host keeps its previous setup" if outcome == "rolled_back" else
                    "the host may be partly changed; check its SSH configuration (sshd -t) before you rely on it"
                )
                print(f"The {args.ca_command} did not complete ({outcome}); {consequence}.", file=sys.stderr)
                return _EXIT_ERROR
            if isinstance(value, Mapping) and value.get("resumed") is True:
                print(f"Carried out the {args.ca_command} job that was waiting for this server.", file=sys.stderr)
        elif args.ca_command == "krl":
            value = await _invoke(services, "ca_deliver_krl", team=args.team, servers=args.server)
        elif args.ca_command == "break-glass-scan":
            value = await _invoke(
                services, "ca_break_glass_scan", team=args.team, servers=args.server or None, since_hours=args.hours,
            )
        elif args.ca_command == "certificates":
            value = await _invoke(services, "ca_certificates", team=args.team, include_all=args.include_all)
            if not args.json:
                _print_certificates(value, args.team, include_all=args.include_all)
                return _EXIT_OK
        elif args.ca_command == "revoke":
            if not _confirm(args, f"Revoke certificate serial {args.serial} for team {args.team}"):
                return _EXIT_ABORTED
            value = await _invoke(services, "ca_revoke", team=args.team, serial=args.serial, note=args.note)
            print(
                f"Enrolled hosts refuse it once the revocation list is delivered: "
                f"servonaut ca krl --team {args.team}",
                file=sys.stderr,
            )
        elif args.ca_command == "audit":
            value = await _invoke(services, "ca_audit", team=args.team)
        elif args.ca_command == "jobs":
            value = await _invoke(services, "ca_jobs", team=args.team)
            if not args.json:
                _print_jobs(value)
                return _EXIT_OK
        elif args.ca_command == "trust":
            value = await _invoke(services, "ca_trust", team=args.team, confirmation=_confirm_trust)
            if isinstance(value, Mapping) and value.get("declined") is True:
                print("Nothing changed.", file=sys.stderr)
                return _EXIT_ABORTED
        else:
            raise ValueError(f"Unknown CA command: {args.ca_command}")
        await _say(args, services, value)
    except ClientUpdateRequiredError as exc:
        print(exc.message, file=sys.stderr)
        return _EXIT_ERROR
    except APIError as exc:
        if is_feature_disabled(exc, "ssh_ca"):
            return _report_ca_switched_off(args)
        print(f"CA request failed ({vault_failure_reason(exc)}).", file=sys.stderr)
        return _EXIT_ERROR
    except Exception as exc:
        if is_feature_disabled(exc, "ssh_ca"):
            return _report_ca_switched_off(args)
        print(f"CA operation failed ({vault_failure_reason(exc)}).", file=sys.stderr)
        return _EXIT_ERROR
    return _EXIT_OK


def _report_ca_switched_off(args: argparse.Namespace) -> int:
    """Certificates not yet switched on is an answer for ``status``; any other command did nothing."""
    if args.ca_command == "status":
        if args.json:
            _print_json(
                {"enabled": False, "available": False, "reason": "feature_disabled", "message": SSH_CA_SWITCHED_OFF},
            )
        else:
            print(SSH_CA_SWITCHED_OFF)
        return _EXIT_OK
    print(f"{SSH_CA_SWITCHED_OFF} Nothing was changed.", file=sys.stderr)
    return _EXIT_ERROR


def handle_ca_command(args: argparse.Namespace) -> int:
    if platform_support.vault_unsupported():
        # SSH certificates are part of the vault.
        return refuse_unsupported_platform(bool(getattr(args, "json", False)))
    return _run(_handle(args))


def _job_outcome(value: Any) -> str:
    result = value.get("result") if isinstance(value, Mapping) else None
    status = result.get("status") if isinstance(result, Mapping) else None
    return status if isinstance(status, str) and status else "unknown"


def _print_jobs(value: Any) -> None:
    jobs = value.get("jobs") if isinstance(value, Mapping) else None
    if not jobs:
        print("No SSH certificate jobs are waiting for you in this team.")
        return
    for job in jobs:
        print(f"{job['kind']} {job['server']}: run `{job['command']}`")


def _print_certificates(value: Any, team: str, *, include_all: bool) -> None:
    certificates = value.get("certificates") if isinstance(value, Mapping) else None
    if not certificates:
        if include_all:
            print("This team has not issued any SSH certificates yet.")
        else:
            print(
                "No certificate in this team can still be revoked. Add --all to list every "
                "certificate the team issued."
            )
        return
    for certificate in certificates:
        print(certificate_line(certificate))
    if not include_all:
        print(f"Revoke one with: servonaut ca revoke <serial> --team {terminal_safe(team)}", file=sys.stderr)


def _confirm_trust(summary: Mapping[str, Any]) -> bool:
    """A person compares the pinned and presented CA fingerprints, then decides.

    There is deliberately no ``--yes``: a changed CA must be checked by a human,
    and a changed host CA needs part of its new fingerprint typed back.
    """
    if not sys.stdin.isatty():
        print("Refusing in a non-interactive shell: trusting a changed SSH CA needs a person.", file=sys.stderr)
        return False
    pinned = summary.get("pinned") if isinstance(summary.get("pinned"), Mapping) else {}
    presented = summary.get("presented") if isinstance(summary.get("presented"), Mapping) else {}
    for label, key in (("User CA", "user_ca_fingerprint"), ("Host CA", "host_ca_fingerprint")):
        print(f"{label}: pinned {pinned.get(key) or 'none'}", file=sys.stderr)
        print(f"{' ' * len(label)}  now    {presented.get(key)}", file=sys.stderr)
    print(
        "Compare these with the User CA and Host CA fingerprints on the team's SSH access page "
        "in the web app before you continue.",
        file=sys.stderr,
    )
    if summary.get("host_ca_changed") is True:
        expected = str(presented.get("host_ca_fingerprint") or "")[-8:]
        print(
            "The HOST CA changed. Servers prove who they are with it, so only accept this if the team "
            "owner confirms the change outside Servonaut.",
            file=sys.stderr,
        )
        typed = read_line("Type the last 8 characters of the new host CA fingerprint: ")
        return bool(expected) and typed.strip() == expected
    answer = read_line(f"Trust this SSH CA for team {summary.get('team')}? [y/N] ")
    return answer.strip().lower() in {"y", "yes"}


def _confirm_hostname(summary: Mapping[str, Any]) -> str:
    """Require typed hostname after the service fetched verified enrollment data."""
    hostname = str(summary.get("hostname") or "")
    if not hostname or not sys.stdin.isatty():
        return ""
    params = summary.get("params")
    params = params if isinstance(params, Mapping) else {}
    server = params.get("server") if isinstance(params.get("server"), Mapping) else {}
    user_cas = params.get("user_ca_public_keys") or []
    host_ca = params.get("host_ca_public_key") or ""
    principals = params.get("principals_by_login") if isinstance(params.get("principals_by_login"), Mapping) else {}
    break_glass = params.get("break_glass") if isinstance(params.get("break_glass"), Mapping) else None
    roles = summary.get("user_ca_roles") if isinstance(summary.get("user_ca_roles"), Mapping) else {}
    print(f"SSH certificate job: {terminal_safe(summary.get('kind') or params.get('kind') or 'enroll')}")
    print(f"Enrollment target: {terminal_safe(hostname)}")
    print("User CA fingerprints:")
    for key in user_cas:
        fingerprint = _fingerprint_line(str(key))
        role = roles.get(fingerprint)
        print(f"  {fingerprint}" + (f"  ({role})" if role else "  (not a known team CA)"))
    print(f"Host CA fingerprint: {_fingerprint_line(str(host_ca))}")
    print("Login principals:")
    for login, values in principals.items():
        print(f"  {terminal_safe(login)}: {', '.join(terminal_safe(value) for value in values)}")
    from servonaut.services.vault.ca_enrollment import BREAK_GLASS_AUTHORIZED_KEYS, MANAGED_PATHS_SUMMARY

    print(f"Managed paths: {MANAGED_PATHS_SUMMARY}")
    if break_glass is not None:
        print(
            f"Break-glass key: {break_glass.get('public_fingerprint') or break_glass.get('item_id', 'configured')} "
            f"for root, from {', '.join(map(str, break_glass.get('from_cidrs') or [])) or 'anywhere'} "
            f"(appended to {BREAK_GLASS_AUTHORIZED_KEYS})"
        )
    else:
        print("Break-glass key: none")
    try:
        return read_line(f"Type {terminal_safe(hostname)} to continue: ", stream=sys.stdout).strip()
    except StoppedAtQuestion:
        # The job is open on the service by now; the server itself is untouched.
        raise StoppedAtQuestion("Stopped. The server was not changed.") from None


def _fingerprint_line(public_line: str) -> str:
    """Render an OpenSSH fingerprint without trusting a server-provided label."""
    try:
        from servonaut.services.vault.crypto import openssh_fingerprint
        parts = public_line.split()
        if len(parts) < 2:
            raise ValueError("missing public key blob")
        return openssh_fingerprint(base64.b64decode(parts[1], validate=True))
    except Exception:
        return "invalid public key"
