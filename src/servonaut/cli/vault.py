"""Headless commands for the native encrypted vault.

The command module deliberately contains presentation and explicit terminal
confirmation only.  Cryptography, HTTP and state changes remain in the vault
services, which makes this surface safe to exercise with injected fakes.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import secrets
import shlex
import sys
import unicodedata
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, is_dataclass
from datetime import date
from pathlib import Path
from typing import Any, Optional

from servonaut.cli import vault_start_over, vault_words
from servonaut.cli.prompting import (
    NOTHING_CHANGED,
    StoppedAtQuestion,
    read_hidden,
    read_line,
    stopped,
    yes_no,
)
from servonaut.services.api_client import APIError, ClientUpdateRequiredError
from servonaut.services.vault.change_record import KeyChange
from servonaut.services.vault.own_keys import OwnKeysState
from servonaut.services.vault import reset_wait
from servonaut.services.vault.pending_reset import AWAITING_RESET, as_listed
from servonaut.services.vault.safety_numbers import Numbers
from servonaut.services.vault.removed_keys import ReturnedKey, short_id
from servonaut.services.vault.ca_certificates import when_label
from servonaut.services.vault.reported_holder import saved_under_sentence
from servonaut.services.vault.team_vault_client import key_change_note, VaultNoAccessError, VaultRecoveryUnknown
from servonaut.services.vault.app_keys import PersonalVaultUnopenable
from servonaut.services.vault.device_flow2 import conflict_words
from servonaut.services.vault.items import APP_KEY_LABELS
from servonaut.services.vault.app_update import NEEDS_UPDATE, asks_wrongly, client_switch, needs_app_update
from servonaut.services.vault.start_over import key_change_out_of_reach, vault_state
from servonaut.services.vault.display import (
    failed_line,
    KeyWithheld,
    EXPOSURE_RESOLUTIONS,
    RECOVERY_KEY_ONLY,
    TEAM_VAULT_KEY_NOTE,
    approval_question,
    command_word,
    grant_summary,
    key_change_required_line,
    member_approval_lines,
    rotation_summary,
    first_recipient_label,
    shown_text,
    ssh_rotation_failure,
    terminal_safe,
    unquoted,
    vault_key_rotated_first,
)
from servonaut.services.vault.errors import (
    UNBIND_NOT_AVAILABLE, DeviceReportError, HostKeysNeeded, VaultAppUpdateNeeded, VaultDeviceRejected,
    VaultDuplicateKey, VaultKeyInUse, VaultUserError,
    done_before, key_change_of, vault_failure_reason,
    CONTACT_URL,
    IF_KEY_NOT_CHANGED,
    NOT_CONFIRMED_YET,
)
from servonaut.services.vault.recovery_line import NONE_OPENS
from servonaut.services.vault.recovery_use import Recovered
from servonaut.services.vault.recovery_reminder import NOT_CHANGED_WORDS
from servonaut.services.vault.reset_impact import identity_holders, replaced_recovery_key_note, spent_recovery_key_note
from servonaut.services.vault.identity_client import DEVICE_PLATFORMS
from servonaut.services.format2_switch import release_switch
from servonaut.services.vault import recovery_setup
from servonaut.services.vault.role_limits import OWNER_OR_ADMIN_ONLY, refused_by_role
from servonaut.services.vault import onboarding, platform_support
from servonaut.services.vault import upgrade as upgrade_rules

_EXIT_OK = 0
_EXIT_ERROR = 1
_EXIT_USAGE = 2
_EXIT_ABORTED = 5
_RECOVERY_KEY_LIMIT = (
    "What this key can do today: `servonaut vault escrow recover` restores your access to this vault with it "
    "while your vault identity stays the same. Servonaut cannot yet open a personal vault with it after an "
    "identity reset."
)
_NO_WAY_BACK_YET = (
    "Servonaut cannot open it with its recovery key after an identity reset yet either. A later version may be "
    "able to. If you want to wait for it, keep the vault."
)
_VAULT_HELP = "Vault id, or the vault's name as `servonaut vault list` shows it."
# Wrong passphrases accepted before an import gives up.
_PASSPHRASE_ATTEMPTS = 3

logger = logging.getLogger(__name__)

VaultServiceFactory = Callable[[], Any]
_service_factory: Optional[VaultServiceFactory] = None


def set_vault_service_factory(factory: Optional[VaultServiceFactory]) -> None:
    """Install a command-service factory; intended for app wiring and tests."""
    global _service_factory
    _service_factory = factory


def _warn_incomplete_rotation(rotation: Any) -> None:
    """Say why the rotation stopped and what is left on which hosts."""
    print(f"Warning: {ssh_rotation_failure(rotation, retry='run the rotation again')}", file=sys.stderr)


def _report_exposure_resolution(rotation: Mapping[str, Any], vault_id: str) -> bool:
    """Say what happened to the rotated item's exposures; ``False`` when one needs attention."""
    outcome = rotation.get("exposures")
    if not isinstance(outcome, Mapping):
        return True
    for exposure_id in outcome.get("resolved") or []:
        print(f"Exposure {exposure_id} resolved as rotated.")
    if outcome.get("needs_owner"):
        print("Rotation done; ask an owner or admin to resolve the exposure.", file=sys.stderr)
    failed = [entry for entry in outcome.get("failed") or [] if isinstance(entry, Mapping)]
    for entry in failed:
        exposure_id = entry.get("exposure_id")
        target = f"exposure {exposure_id}" if exposure_id else "the exposure"
        how = (
            f"`servonaut vault exposures --vault {command_word(vault_id)} --resolve {command_word(exposure_id)} "
            "--resolution rotated`"
            if exposure_id else f"`servonaut vault exposures --vault {vault_id}`"
        )
        print(
            f"Warning: the rotation is done, but {target} could not be marked resolved "
            f"({entry.get('reason')}); resolve it with {how}.",
            file=sys.stderr,
        )
    return not failed


def _note_replaced_keys(listed: Any) -> None:
    """An exposure whose key was replaced in the vault is not closed yet."""
    rows = listed.get("data", []) if isinstance(listed, Mapping) else []
    for row in rows:
        if isinstance(row, Mapping) and row.get("key_replaced") is True:
            print(
                f"Note: exposure {row.get('exposure_id')}: key replaced in the vault; "
                "the old key may still be on servers."
            )


def _host_keys_are_well_formed(host_keys: list[str] | None) -> bool:
    """Check --host-key values before anything is sent; explain a bad one."""
    for value in host_keys or []:
        fields = value.split()
        if len(fields) != 2 or not fields[0].startswith(("ssh-", "ecdsa-", "sk-")):
            print(
                "Error: --host-key takes one OpenSSH public key without a host name or "
                "comment, for example 'ssh-ed25519 AAAAC3…'. Copy it from "
                "`ssh-keyscan` output without the leading host field.",
                file=sys.stderr,
            )
            return False
    return True


def is_vault_command(args: argparse.Namespace) -> bool:
    return getattr(args, "subcommand", None) == "vault"


def _add_upgrade_parser(commands: Any) -> None:
    upgrade = commands.add_parser("upgrade", help="Upgrade a vault to the newer format; this cannot be undone.")
    upgrade.add_argument("--vault", required=True, help=_VAULT_HELP)
    mode = upgrade.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Show what the upgrade would do and change nothing.")
    mode.add_argument(
        "--review", metavar="CODE",
        help="Upgrade without asking if the review is still the one a dry run printed this code with.")


def add_vault_parser(subparsers: Any) -> None:
    """Register the complete ``servonaut vault`` command group."""
    vault = subparsers.add_parser("vault", help="Manage encrypted personal and team vaults.")
    commands = vault.add_subparsers(dest="vault_command")
    commands.required = True

    commands.add_parser("status", help="Show identity, device and vault status.")
    setup = commands.add_parser("setup", help="Create or restore a vault identity.")
    setup.add_argument("--device-name", default=None)
    setup.add_argument("--platform", default=None, choices=DEVICE_PLATFORMS)
    # With the newer format a vault has recovery keys of its own, so each key is named by what it opens.
    newer = release_switch().ready
    setup.add_argument(
        "--yes", action="store_true",
        help="Confirm identity recovery key display requirements." if newer
        else "Confirm recovery-key display requirements.")

    recover = commands.add_parser(
        "recover", help="Restore a device with the identity recovery key." if newer
        else "Restore a device with the recovery key.")
    recover.add_argument("--device-name", default=None)
    recover.add_argument("--platform", default=None, choices=DEVICE_PLATFORMS)
    identity = commands.add_parser("identity", help="Manage identity confirmation.")
    identity_sub = identity.add_subparsers(dest="vault_identity_command", required=True)
    identity_sub.add_parser("confirm", help="Refresh identity confirmation after login with MFA.")

    reset = commands.add_parser("reset-identity", help="Start an identity reset.")
    reset.add_argument("--reason", required=True, choices=("lost_all_devices", "compromised", "rotate"))
    reset.add_argument(
        "--yes", action="store_true",
        help="Confirm the recovery consequences. A team vault only you can open is still typed out by name.",
    )
    recovery_key = commands.add_parser(
        "recovery-key", help="Manage the identity recovery key." if newer else "Manage the recovery key.")
    recovery_sub = recovery_key.add_subparsers(dest="vault_recovery_command", required=True)
    recovery_sub.add_parser(
        "rotate", help="Replace the identity recovery key." if newer else "Replace the recovery key.")

    devices = commands.add_parser("devices", help="List, approve, or revoke devices.")
    device_sub = devices.add_subparsers(dest="vault_devices_command", required=True)
    device_sub.add_parser("list", help="List current and recently finished devices.")
    add = device_sub.add_parser("add", help="Register this device and wait for approval on another device.")
    add.add_argument("--device-name", default=None)
    add.add_argument("--platform", default=None, choices=DEVICE_PLATFORMS)
    approve = device_sub.add_parser("approve", help="Approve a pending device after comparing its SAS.")
    approve.add_argument("device_id")
    revoke = device_sub.add_parser("revoke", help="Revoke a device.")
    revoke.add_argument("device_id")
    revoke.add_argument("--reason", required=True, choices=("retired", "lost", "compromised"))
    revoke.add_argument("--yes", action="store_true")

    create = commands.add_parser("create", help="Create a personal or team vault.")
    create.add_argument("--team", default=None, help="Team slug; omit for a personal vault.")
    create.add_argument("--name", default=None)
    create.add_argument("--grant-policy", choices=("auto", "approval"), default="auto")
    commands.add_parser("list", help="List readable vaults.")
    items = commands.add_parser("items", help="List item metadata only.")
    items.add_argument("--vault", required=True, help=_VAULT_HELP)
    items.add_argument("--include-deleted", action="store_true")
    items.add_argument("--names", action="store_true", help="Decrypt SSH key names locally and include them.")
    show = commands.add_parser("show", help="Show item metadata; --reveal requires confirmation.")
    show.add_argument("item_id")
    show.add_argument("--vault", required=True, help=_VAULT_HELP)
    show.add_argument("--reveal", action="store_true")
    show.add_argument("--yes", action="store_true")

    rename = commands.add_parser("rename", help="Rename a vault SSH key.")
    rename.add_argument("item_id")
    rename.add_argument("--vault", required=True, help=_VAULT_HELP)
    rename.add_argument("--name", required=True, help="New SSH key name (1 to 200 characters).")
    delete = commands.add_parser(
        "delete", help="Remove an unused SSH key, or with --unverified an item that cannot be verified, from the vault only.",
    )
    delete.add_argument("item_id")
    delete.add_argument("--vault", required=True, help=_VAULT_HELP)
    delete.add_argument(
        "--unbind", action="store_true",
        help="Also remove the key's saved server assignments, for every member, then delete it (vault owner or admin).",
    )
    delete.add_argument(
        "--break-glass", action="store_true",
        help="Allow deleting a team vault's emergency root break-glass key (owner or admin).",
    )
    delete.add_argument(
        "--unverified", action="store_true",
        help=("Remove an item of any type that cannot be verified on this computer, such as one that stops "
              + ("a change of the vault key" if newer else "a key rotation")
              + " (vault owner or admin). Its content is lost for everybody."),
    )
    delete.add_argument("--yes", action="store_true")

    imports = commands.add_parser("import", help="Import SSH material into the encrypted vault.")
    import_sub = imports.add_subparsers(dest="vault_import_command", required=True)
    import_ssh = import_sub.add_parser("ssh", help="Import a local SSH private key file.")
    import_ssh.add_argument("--vault", required=True, help=_VAULT_HELP)
    import_ssh.add_argument("--name", default=None, help="Key name; defaults to the file name.")
    import_ssh.add_argument(
        "--path", required=True,
        help="Private key file, e.g. ~/.ssh/id_ed25519; asks for its passphrase when it has one.",
    )
    import_ssh.add_argument(
        "--break-glass", action="store_true",
        help="Store the key as the team's emergency root key for SSH CA enrollment.",
    )
    import_ssh.add_argument(
        "--from-cidr", action="append", default=[],
        help="Source network allowed to use the break-glass key; repeat for each. Required with --break-glass.",
    )
    import_bw = import_sub.add_parser("bitwarden", help="Import SSH keys from Bitwarden without deleting them.")
    import_bw.add_argument("--vault", required=True, help=_VAULT_HELP)
    import_bw.add_argument("--name", default=None, help="Key name; defaults to the Bitwarden item name.")
    import_bw.add_argument("--item", required=True, help="Existing Bitwarden SSH item UUID.")
    bind = commands.add_parser("bind", help="Bind a vault SSH item to a server.")
    bind.add_argument("server")
    bind.add_argument("item_id")
    bind.add_argument("--vault", required=True, help=_VAULT_HELP)
    bind.add_argument("--team", required=True, help="Team the server is shared with.")
    bind.add_argument("--login", default=None)
    bind.add_argument("--pin-host-key", action="store_true",
                      help="Pin the host key this machine already trusts for the server.")
    bind.add_argument("--host-key", action="append", default=[],
                      help="Verified OpenSSH host key to pin; repeat for each key.")
    bind.add_argument("--yes", action="store_true")
    bind_personal = commands.add_parser("bind-personal", help="Bind a vault SSH item to a personal server with explicit host pins.")
    bind_personal.add_argument("--vault", required=True, help=_VAULT_HELP)
    bind_personal.add_argument("--item", required=True)
    bind_personal.add_argument(
        "--provider", required=True, help="The server's provider (aws, ovh, hetzner, a connector's name, ...), or custom for a custom server.",
    )
    bind_personal.add_argument(
        "--instance-id", required=True,
        help="The instance id; for --provider custom, the custom server's name as shown in Servonaut.",
    )
    bind_personal.add_argument("--hostname", required=True)
    bind_personal.add_argument("--port", type=int, default=22)
    bind_personal.add_argument("--login", required=True)
    bind_personal.add_argument("--host-key", action="append", required=True, help="Verified OpenSSH host key; repeat for each pin.")
    bind_personal.add_argument("--yes", action="store_true")
    auto_bind = commands.add_parser(
        "auto-bind",
        help=(
            "Bind personal-vault SSH keys to your servers: the key file set for a server, "
            "else the key named like its key pair, then like the server."
        ),
    )
    auto_bind.add_argument("--vault", default=None, help=f"{_VAULT_HELP} Default: your personal vault.")
    auto_bind.add_argument("--team", default=None, help="Bind a team vault's keys to that team's shared servers.")
    auto_bind.add_argument("--dry-run", action="store_true", help="Show what would be bound and change nothing.")
    auto_bind.add_argument(
        "--yes", action="store_true",
        help="Pin the host keys this computer already trusts and bind without asking.",
    )
    auto_bind.add_argument(
        "--fetch-host-keys", action="store_true",
        help="Connect once to record host keys for servers missing them (still connects once per server with --dry-run).",
    )
    rotate = commands.add_parser(
        "rotate", help="Change the vault key." if newer else "Rotate a vault encryption version.")
    rotate.add_argument("--vault", required=True, help=_VAULT_HELP)
    rotate.add_argument("--yes", action="store_true")
    if newer:
        _add_upgrade_parser(commands)
    exposures = commands.add_parser("exposures", help="List, remediate, or resolve key exposure warnings.")
    exposures.add_argument("--vault", required=True, help=_VAULT_HELP)
    exposure_action = exposures.add_mutually_exclusive_group()
    exposure_action.add_argument("--resolve", default=None, metavar="EXPOSURE_ID")
    exposure_action.add_argument("--rotate-ssh", default=None, metavar="ITEM_ID", help="Rotate an exposed SSH item on selected servers.")
    exposures.add_argument("--resolution", choices=tuple(EXPOSURE_RESOLUTIONS), default=None)
    exposures.add_argument("--note", default=None)
    exposures.add_argument("--team", default=None, help="Team owning the selected shared servers.")
    exposures.add_argument("--server", action="append", default=[], help="Shared server ID to remediate; repeat for each host.")
    exposures.add_argument("--yes", action="store_true")
    grants = commands.add_parser("grants", help="Process member grants and approve changed vault identities.")
    grant_sub = grants.add_subparsers(dest="vault_grants_command", required=True)
    process = grant_sub.add_parser("process", help="Process grants for one vault or all readable vaults.")
    process.add_argument("--vault", default=None, help=_VAULT_HELP)
    process.add_argument(
        "--yes", action="store_true",
        help="Do not ask: members and vault identities that need your approval (safety number) stay pending.",
    )
    start_over = commands.add_parser(
        "start-over",
        help="Remove your personal vault when nothing can open it any more, and start with an empty one.",
    )
    start_over.add_argument("--vault", default=None, help=_VAULT_HELP)
    start_over.add_argument("--dry-run", action="store_true", help="Only show what would be removed.")
    start_over.add_argument(
        "--no-create", action="store_true",
        help="Do not create a new vault afterwards. Without it, a run that only finishes an earlier "
             "removal creates the new vault too.",
    )

    verify = commands.add_parser(
        "verify-member",
        help="Display a member's safety number, and any earlier identities of theirs, for out-of-band comparison.",
    )
    verify.add_argument("member")

    escrow = commands.add_parser(
        "escrow", help="Manage a vault's recovery keys." if newer else "Manage a vault's offline recovery keys.")
    escrow_sub = escrow.add_subparsers(dest="vault_escrow_command", required=True)
    escrow_setup = escrow_sub.add_parser(
        "setup", help="Create a vault recovery key." if newer else "Create an offline escrow recovery key.")
    escrow_setup.add_argument("--vault", required=True, help=_VAULT_HELP)
    escrow_setup.add_argument("--label", required=not newer)
    if newer:
        escrow_setup.add_argument(
            "--not-wanted", action="store_true",
            help="Make none: note on this computer that the vault stays without a vault recovery key.")
    escrow_recover = escrow_sub.add_parser(
        "recover", help="Recover a locked sole-owner vault with a vault recovery key." if newer
        else "Recover a locked sole-owner vault with an escrow key.")
    escrow_recover.add_argument("--vault", required=True, help=_VAULT_HELP)
    escrow_recover.add_argument("--yes", action="store_true")
    escrow_list = escrow_sub.add_parser("list", help="List a vault's recovery keys.")
    escrow_list.add_argument("--vault", required=True, help=_VAULT_HELP)
    escrow_remove = escrow_sub.add_parser("remove", help="Remove a vault recovery key and change the vault key.")
    escrow_remove.add_argument("--vault", required=True, help=_VAULT_HELP)
    escrow_remove.add_argument("--key", required=True, help="The key's id, or its first eight characters, as `escrow list` shows it.")
    escrow_remove.add_argument("--yes", action="store_true")

    vault.add_argument("--json", action="store_true", help="Emit safe metadata JSON; never emits revealed secret values.")
    _add_json_to_subcommands(vault)


def _add_json_to_subcommands(parser: argparse.ArgumentParser) -> None:
    """Accept ``--json`` after any vault action as users conventionally expect."""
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
    """Build the integration facade lazily, after optional vault modules exist."""
    from servonaut.services.vault.command_service import VaultCommandService
    return VaultCommandService.from_local_session()


def _services() -> Any:
    factory = _service_factory or _default_services
    return factory()


async def _invoke(services: Any, method: str, /, **kwargs: Any) -> Any:
    """Call an async command facade method without leaking implementation details."""
    target = getattr(services, method, None)
    if target is None and isinstance(services, Mapping):
        target = services.get(method)
    if target is None:
        raise RuntimeError(f"Vault command service does not provide {method}().")
    result = target(**kwargs)
    if hasattr(result, "__await__"):
        return await result
    return result


async def _refuse_other_account_keys(services: Any) -> None:
    """Refuse before the command asks its first question; the service checks again."""
    if callable(getattr(services, "refuse_other_account_keys", None)):
        await _invoke(services, "refuse_other_account_keys")


def _structured(value: Any) -> Any:
    """Turn dataclasses into built-in values without changing JSON data."""
    if is_dataclass(value):
        return _structured(asdict(value))
    if isinstance(value, KeyWithheld):  # its words are not a field of the row
        return type(value)(value.words, **{key: _structured(item) for key, item in value.items()})
    if isinstance(value, Mapping):
        return {str(key): _structured(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_structured(item) for item in value]
    return value


def _plain(value: Any) -> Any:
    """Remove terminal control characters from values written for people."""
    value = _structured(value)
    if isinstance(value, str):
        return "".join(char for char in value if unicodedata.category(char) != "Cc")
    if isinstance(value, KeyWithheld):
        return type(value)(_plain(value.words), **{key: _plain(item) for key, item in value.items()})
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


def _redact_revealed(value: Any) -> Any:
    """Prevent a `--json` convenience flag from exporting a secret by mistake."""
    sensitive = {"value", "private_key_openssh", "recovery_key", "plaintext", "secret"}
    if isinstance(value, Mapping):
        return {
            key: "[revealed only on terminal]" if key.lower() in sensitive else _redact_revealed(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_revealed(item) for item in value]
    return value


_RECOVERY_KEY_CANNOT_OPEN = (
    "The recovery key is registered, but it cannot open the vault yet. "
    "Run `servonaut vault grants process` to repeat the grant."
)


def _recovery_keys_failed(results: Any) -> bool:
    """Whether a grant run left a recovery key without the vault key."""
    return isinstance(results, list) and any(
        isinstance(run, Mapping) and (run.get("recovery_keys_failed") or run.get("recovery_keys_error"))
        for run in results
    )


async def _print_report_advice(services: Any, report: Any) -> None:
    """What a stored device report leaves to do; said beside the answer, also with ``--json``."""
    if not isinstance(report, Mapping):
        return
    if report.get("report") == "stored":
        print("This computer is already removed from your devices: the report was stored.", file=sys.stderr)
    if report.get("identity_reset_recommended") is True:
        step = onboarding.before_reset(onboarding.RESET_IDENTITY, await _invoke(services, "reset_impact"))
        if step is onboarding.RESET_IDENTITY:
            print("Reset your vault identity next: `servonaut vault reset-identity --reason compromised`.",
                  file=sys.stderr)
        else:
            print(f"{step.message} Next: `{step.command}`.", file=sys.stderr)


def _print_json(value: Any) -> None:
    # JSON is a machine boundary. ``json.dumps`` escapes control characters
    # itself, so retain non-secret metadata exactly rather than applying
    # terminal-oriented stripping before serialisation.
    print(json.dumps(_redact_revealed(_structured(value)), indent=2, sort_keys=True, default=str))


def _say(lines: Sequence[str]) -> None:
    for line in lines:
        print(line)


def _own_device_id(services: Any) -> Optional[str]:
    """This computer's device, so a list marks it whatever the service says."""
    device = getattr(getattr(getattr(services, "store", None), "identity", None), "device", None)
    found = getattr(device, "device_id", None)
    return str(found) if found else None


def _own_fingerprint(services: Any) -> Optional[str]:
    """The identity this computer holds keys of: the only source of "your safety number"."""
    store = getattr(services, "store", None)
    found = getattr(getattr(store, "identity", None), "fingerprint", None)
    if isinstance(found, str) and found:
        return found
    has_file = getattr(store, "has_persisted_identity", None)
    return vault_words.KEYS_LOCKED if callable(has_file) and has_file() is True else None


async def _own_shown(services: Any, status: Any = None) -> Numbers | str | None:
    """The numbers to show for this computer's identity where the newer format is on, else :func:`_own_fingerprint`."""
    fingerprint = _own_fingerprint(services)
    ask = getattr(services, "own_numbers", None)
    if fingerprint in (None, vault_words.KEYS_LOCKED) or ask is None or not release_switch().ready:
        return fingerprint
    remote = status.get("remote") if isinstance(status, Mapping) else None
    numbers = await _invoke(services, "own_numbers", remote=remote)
    return fingerprint if numbers is None else numbers


async def _keys_still_to_publish(services: Any) -> bool:
    """Whether the safety number is about to change, so that none is shown yet."""
    if not release_switch().ready or getattr(services, "keys_still_to_publish", None) is None:
        return False
    return await _invoke(services, "keys_still_to_publish") is True


async def _own_shown_after_check(services: Any, status: Any) -> Numbers | str | None:
    """:func:`_own_shown` once due keys are published, so that the number is the current one."""
    if release_switch().ready and getattr(getattr(services, "store", None), "identity", None) is not None:
        from servonaut.services.vault.background import check_own_keys

        checked = await check_own_keys(services, after_command=True)
        if getattr(checked, "state", None) is OwnKeysState.PUBLISHED and not _lists_keys(status):
            status = None  # read before the keys went up: ask again
    return await _own_shown(services, status)


def _lists_keys(status: Any) -> bool:
    remote = status.get("remote") if isinstance(status, Mapping) else None
    identity = remote.get("identity") if isinstance(remote, Mapping) else None
    return isinstance(identity, Mapping) and bool(identity.get("keys_v2"))


_RESET_DEVICE = ("This device belongs to the waiting reset of your vault identity, so there is nothing "
                 "to approve: the link in the e-mail finishes the reset, or cancels it.")


async def _belongs_to_a_reset(services: Any, device_id: str) -> bool:
    if getattr(services, "list_devices", None) is None:
        return False
    try:
        listed = await _invoke(services, "list_devices")
    except Exception as exc:  # the approval says for itself what is wrong
        logger.debug("Could not look the device up: %s", type(exc).__name__)
        return False
    return any(isinstance(row, Mapping) and row.get("device_id") == device_id
               and row.get("status") == AWAITING_RESET for row in listed or [])


_REPORTING_REASONS = ("lost", "compromised")
_REPORT_DOES = ("Reporting a device as {reason} also reports your vault identity: it then needs a reset. "
                "Until then you can't change a vault key, and the items this device could read count as exposed.")


async def _device_to_revoke(services: Any, device_id: str) -> tuple[str, bool]:
    """The device as a person knows it, and whether reporting it reports the identity.

    A device that still waits for its approval held nothing, so the service
    reports no identity for it; where the list does not say, assume it does.
    """
    listed: Any = []
    if getattr(services, "list_devices", None) is not None:
        try:
            listed = await _invoke(services, "list_devices")
        except Exception as exc:  # the report must work also where the list can't be read
            logger.debug("Could not look the device up: %s", type(exc).__name__)
    for row in listed or []:
        if isinstance(row, Mapping) and row.get("device_id") == device_id:
            named = (f'"{terminal_safe(row["name"])}" ({short_id(device_id)})'
                     if row.get("name") else terminal_safe(device_id))
            return named, row.get("status") not in ("pending", AWAITING_RESET)
    return terminal_safe(device_id), True


def _say_retired_device(services: Any) -> None:
    if getattr(services, "retired_unused_device", False) is True:
        print("Retired the unused device left by your reset.")


async def _print_step_after(services: Any, *, told_to_confirm: bool = False) -> None:
    """The next step, as `vault status` words it, after a command that changed it."""
    try:
        status = await _invoke(services, "status")
        step = await _next_step(services, status)
    except Exception as exc:  # the command is done whatever this says
        logger.debug("Could not work out the next step: %s", type(exc).__name__)
        return
    warning = vault_words.status_warning(status, _own_fingerprint(services))
    _say(warning)
    if step and step.get("code") == "ready" and not warning:
        print(step.get("message"))
    if not (told_to_confirm and step and step.get("code") == "confirm_identity"):
        _print_next_step(step)


async def _next_step(services: Any, status: Any) -> Optional[dict[str, Any]]:
    """The user's next vault step; a status read never fails because of it."""
    try:
        step = await _invoke(services, "next_step", status=status)
    except Exception as exc:  # noqa: BLE001 - the status is shown either way
        logger.warning("Could not work out the next step (%s)", type(exc).__name__)
        return None
    return dict(step) if isinstance(step, Mapping) else None


async def _listed_vaults(services: Any) -> Any:
    """For a note after a status read, which never fails because of it."""
    try:
        return await _invoke(services, "list_vaults")
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not list the vaults (%s)", type(exc).__name__)
        return []


def _print_next_step(step: Optional[Mapping[str, Any]]) -> None:
    if not step or step.get("code") == "ready":
        return
    print(f"Next step: {step.get('message')}")
    if step.get("command"):
        print(f"  Run: {step['command']}")


def _vault_kind(vault: Mapping[str, Any]) -> str:
    """"personal", or "team <slug>" for a team's vault."""
    team = vault.get("team")
    slug = team.get("slug") if isinstance(team, Mapping) else None
    if vault.get("kind") == "team" and slug:
        return f"team {terminal_safe(slug)}"
    return terminal_safe(vault.get("kind") or "")


_VAULT_STATE_WORDS = {
    "open": "open", "cannot_open": "cannot be opened", "recovery_key": "recovery key only",
    "held_by_member": "held by a member", "waiting": "waiting for access", "no_access": "no access",
    "needs_update": "needs an update", "service_fault": "service fault",
}


def _own_user_id(services: Any) -> Any:
    return getattr(getattr(getattr(services, "store", None), "identity", None), "user_id", None)


def _print_key_changes_required(vaults: Any, user_id: Any, switch: Any = None) -> None:
    for vault in vaults if isinstance(vaults, list) else []:
        # Who can't open the vault can't change its key: `vault status` says how to get access.
        line = (key_change_required_line(vault, user_id)
                if isinstance(vault, Mapping) and not key_change_out_of_reach(vault, switch) else None)
        if line:
            print(line)


def _switch_of(services: Any) -> Any:
    return client_switch(getattr(services, "vaults", None))


def _vault_records(vaults: Any, switch: Any = None) -> Any:
    """``vault list --json``: the rows, marking those this version does not open and why."""
    if not isinstance(vaults, list):
        return vaults
    return [_marked_row(vault, switch) if isinstance(vault, Mapping) else vault for vault in vaults]


def _marked_row(vault: Mapping[str, Any], switch: Any) -> Mapping[str, Any]:
    if asks_wrongly(vault, switch):  # an update would not help
        return {**vault, "service_fault": True}
    return {**vault, "needs_app_update": True} if needs_app_update(vault, switch) else vault


def _service_fault_line(vault: Mapping[str, Any]) -> str:
    """Said under the list where the service asks an app that reads a vault's format to update."""
    if vault.get("kind") == "personal":
        subject = "your personal vault"
    else:
        subject = f"the team vault \"{unquoted(shown_text(vault.get('name') or '', 'Unnamed vault'))}\""
    return (
        f"The Servonaut service describes {subject} in a way that does not fit this version of Servonaut. That is "
        "a fault of the service, not of this computer. Nothing was read or changed. Your other vaults work as "
        f"before. If this does not go away, contact support at {CONTACT_URL}."
    )


def _print_vaults(vaults: Any, user_id: Any = None, switch: Any = None) -> None:
    """``vault list`` for people: one line per vault, the columns the Vault screen shows."""
    rows = [vault for vault in vaults if isinstance(vault, Mapping)] if isinstance(vaults, list) else []
    if not rows:
        print("You have no vaults yet: run `servonaut vault create`.")
        return
    table = [("Name", "Kind", "State", "Items", "Open exposures", "Vault ID")]
    for vault in rows:
        counts = vault.get("counts") if isinstance(vault.get("counts"), Mapping) else {}
        table.append((
            shown_text(vault.get("name") or "", "Unnamed vault"), _vault_kind(vault),
            _VAULT_STATE_WORDS[vault_state(vault, switch, faults=True)],
            str(counts.get("items", 0)), str(counts.get("open_exposures", 0)),
            terminal_safe(vault.get("vault_id") or ""),
        ))
    widths = [max(len(row[column]) for row in table) for column in range(len(table[0]))]
    for row in table:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    for vault in rows:
        if asks_wrongly(vault, switch):
            print(_service_fault_line(vault))
        elif needs_app_update(vault, switch):
            print(onboarding.problem_step(NEEDS_UPDATE, vault).message)
    _print_key_changes_required(rows, user_id, switch)


def _print_created_vault(vault: Any) -> None:
    """``vault create`` for people: what was created and what to do next."""
    if not isinstance(vault, Mapping):
        print("The vault was created. `servonaut vault list` shows it.")
        return
    name = shown_text(vault.get("name") or "", "Unnamed vault")
    vault_id = terminal_safe(vault.get("vault_id") or "")
    kind = _vault_kind(vault)
    if kind.startswith("team "):
        print(f'Created the team vault "{name}" for {kind[len("team "):]} (ID {vault_id}).')
    else:
        print(f'Created your personal vault "{name}" (ID {vault_id}).')
    print(f"Next: import an SSH key with `servonaut vault import ssh --vault {vault_id} --path ~/.ssh/<key>`.")


def _print_confirmation(result: Any, *, after_setup: bool) -> bool:
    """Say whether the identity is confirmed, and how to confirm it if not.

    ``True`` when it said how to confirm, so that the next step does not ask for the same again.
    """
    confirmation = result.get("confirmation") if isinstance(result, Mapping) else None
    state = confirmation.get("state") if isinstance(confirmation, Mapping) else None
    if state == "confirmed":
        print("Your vault identity is confirmed.")
    elif state == "email_sent":
        expires = confirmation.get("expires_at")
        until = f" (valid until {when_label(expires)})" if isinstance(expires, str) and expires else ""
        print(f"We e-mailed you a new confirmation link{until}. Open it to confirm your vault identity.")
        print("  To confirm here instead, sign in again with two-factor (`servonaut login --force`) "
              "and run `servonaut vault identity confirm`.")
    elif state == "pending_confirmation" and after_setup:
        print("Confirm your vault identity: open the link we e-mailed to you, or run `servonaut login --force` "
              "(with two-factor) and then `servonaut vault identity confirm`.")
    elif not after_setup:
        said = terminal_safe(state).replace("_", " ") if state else "not given by the service"
        print(f"Your vault identity is not confirmed yet (state: {said}).")
    return state == "email_sent" or (state == "pending_confirmation" and after_setup)


def _confirm(args: argparse.Namespace, prompt: str) -> bool:
    if getattr(args, "yes", False):
        return True
    if not sys.stdin.isatty():
        print(f"Refusing in a non-interactive shell without --yes: {prompt}", file=sys.stderr)
        return False
    return read_line(yes_no(prompt)).strip().lower() in {"y", "yes"}


# Said for Ctrl+C at a question that can come after a command has already changed something.
_STOPPED_MIDWAY = "Stopped. Nothing more was changed."


def _ask_midway(ask: Callable[[str], str], prompt: str) -> str:
    try:
        return ask(prompt)
    except StoppedAtQuestion:
        raise StoppedAtQuestion(_STOPPED_MIDWAY) from None


def _ask_about_returned_key(question: ReturnedKey) -> bool:
    for line in question.lines:
        print(line, file=sys.stderr)
    return _ask_midway(read_line, f"{question.prompt} [y/N] ").strip().lower() in {"y", "yes"}


def _ask_about_key_change(question: Any) -> bool | str | None:
    """What a change of the vault key asks; an empty answer changes nothing."""
    for line in question.lines:
        print(line, file=sys.stderr)
    if question.type_to_keep:
        typed = _ask_midway(_ask_hidden, f"{question.prompt} ").strip()
        return False if typed.lower() in {"r", "remove"} else typed or None
    if not question.removes_on_no:
        return _ask_midway(read_line, f"{question.prompt} [y/N] ").strip().lower() in {"y", "yes"}
    keep = "k = keep, " if question.may_keep else ""
    remove = "r = remove, " if question.may_remove else ""
    answer = _ask_midway(read_line, f"{question.prompt} [{keep}{remove}Enter = not now] ").strip().lower()
    if question.may_keep and answer in {"k", "keep"}:
        return True
    return False if question.may_remove and answer in {"r", "remove"} else None


def _rotation_questions(output: bool) -> dict[str, Any]:
    """What a key change may ask: only somebody at a terminal is asked anything."""
    if output or not sys.stdin.isatty():
        return {}
    return {"recovery_key": _ask_about_returned_key, "ask": _ask_about_key_change}


def _setup_questions() -> dict[str, Any]:
    """A recovery key of the newer format is shown to a terminal only, and may ask."""
    if not release_switch().ready:
        return {}
    terminal = sys.stdin.isatty() and sys.stderr.isatty()
    return {"terminal": terminal, "ask": _ask_about_key_change if terminal else None}


def _say_made_recovery_key(made: Any, output: bool) -> None:
    """The result of a setup; a key of the newer format is not part of it."""
    if output:
        _print_json(made)
        return
    if not isinstance(made, Mapping) or "recovery_key" in made:  # the older format
        _say(vault_words.recovery_key_registered(made))
        return
    for note in made.get("notes") or ():
        print(note, file=sys.stderr)
    listed = made.get("listed_as_made", True)  # the older format says nothing of it
    if listed is None:
        print(
            "The service took the recovery key, but the vault could not be read afterwards. "
            "`servonaut vault status` shows whether it is listed.", file=sys.stderr)
    elif listed:  # else a note says what the service did
        print(f'The recovery key "{terminal_safe(made.get("label"))}" is registered '
              f'(id {terminal_safe(short_id(str(made.get("escrow_id"))))}).')
    if made.get("grant_error"):
        print(f"It did not get the vault key: {terminal_safe(made['grant_error'])}", file=sys.stderr)
    if made.get("recovery_keys_line"):
        print(made["recovery_keys_line"])


async def _recover(services: Any, args: argparse.Namespace, output: bool) -> int:
    newer = release_switch().ready
    for line in (await _invoke(services, "recovery_notice", vault_id=args.vault)) if newer else ():
        print(line, file=sys.stderr)
    if not _confirm(args, "Recover this vault with its recovery key"):
        return _EXIT_ABORTED
    escrow_key = _read_secret("Vault recovery key (starts with SVTR): ")
    asking = {"ask": _setup_questions()["ask"]} if newer else {}
    done = await _invoke(services, "recover_escrow", vault_id=args.vault, escrow_key=escrow_key, **asking)
    if not isinstance(done, Recovered):  # an older answer is printed as it came
        if output:
            _print_json(done)
        else:
            _say(vault_words.vault_recovered(done))
        return _EXIT_OK
    changed = done.get("vault_key_changed") is True
    if output:
        _print_json(done)
    else:
        _say_recovered(done)
    lost_key = changed and done.get("recovery_keys_removed") and not output
    if lost_key and sys.stdin.isatty():
        line = (done.get("rotation") or {}).get("recovery_keys_line")
        return await _offer_recovery_key(
            services, str(done["vault_id"]), ask=True, opens=line not in (None, NONE_OPENS))
    return _EXIT_OK if changed else _EXIT_ERROR


def _say_recovered(done: Mapping[str, Any]) -> None:
    for note in done.get("notes") or ():
        print(note, file=sys.stderr)
    if done.get("vault_key_changed") is not True:
        if not str(done.get("reason")).startswith("Recovered"):  # a reason that begins so says it itself
            print("Recovered, but changing the vault key did not finish.")
        print(f"{terminal_safe(done.get('reason'))}", file=sys.stderr)
        if done.get("next"):
            print(f"Change it with `{done['next']}`.", file=sys.stderr)
        return
    print("Recovered, and the vault key was changed.")
    rotated = done.get("rotation")
    if isinstance(rotated, Mapping) and rotated.get("earlier_change"):
        print(terminal_safe(rotated["earlier_change"]))
    print(rotation_summary(_plain(rotated)))


async def _offer_recovery_key(services: Any, vault_id: str, *, ask: bool, opens: bool = False) -> int:
    """After an upgrade or a recovery that took recovery keys away; *opens*: one still opens the vault."""
    command = f'`servonaut vault escrow setup --vault {terminal_safe(vault_id)} --label "Recovery key"`'
    wanted = ask and _ask_midway(read_line, "Make a new vault recovery key now? [y/N] ").strip().lower()
    if wanted not in {"y", "yes"}:
        left = "Make a new one with" if opens else "No recovery key opens this vault until one is made:"
        print(f"{left} {command}.", file=sys.stderr)
        return _EXIT_OK
    if not await _invoke(services, "others_can_read", vault_id=vault_id):
        print(_RECOVERY_KEY_LIMIT, file=sys.stderr)
    label = _ask_midway(read_line, "Name for the new recovery key [Recovery key]: ").strip() or "Recovery key"
    try:
        made = await _setup_escrow(services, vault_id, label)
    except StoppedAtQuestion:  # what was done before the offer stays done
        print(f"\nMake one with {command}.", file=sys.stderr)
        raise StoppedAtQuestion(_STOPPED_MIDWAY) from None
    except Exception as exc:  # the upgrade went through; this is said apart from it
        print(f"No new recovery key was made: {vault_failure_reason(exc)}", file=sys.stderr)
        print(f"Make one with {command}.", file=sys.stderr)
        return _EXIT_ERROR
    _say_made_recovery_key(made, False)
    return _EXIT_ERROR if made.get("can_open_vault") is False else _EXIT_OK


async def _say_recovery_reminders(services: Any, args: argparse.Namespace) -> None:
    """After a command at a terminal: what is owed about recovery keys (standard error only)."""
    if not release_switch().ready or bool(getattr(args, "json", False)):
        return
    # These two say it themselves.
    if args.vault_command == "upgrade" or getattr(args, "vault_escrow_command", None) == "setup":
        return
    remind = getattr(services, "recovery_reminders", None)
    try:
        if not (sys.stdin.isatty() and sys.stderr.isatty()) or not callable(remind):
            return
        said = await remind()
        named = getattr(args, "key_changes_named", ())
        for line in said if isinstance(said, list) else []:
            # The list said it already, for the same vault.
            if not any(NOT_CHANGED_WORDS in line and f"--vault {vault_id}`" in line for vault_id in named):
                print(line, file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - a note must not replace the command's own outcome
        logger.debug("Could not read what is owed about recovery keys (%s)", type(exc).__name__)


async def _then_remind(
    services: Any, args: argparse.Namespace, run: Callable[..., Awaitable[int]], /, *given: Any, **more: Any,
) -> int:
    """For a command that returns by itself: the reminder follows if it went through."""
    code = await run(*given, **more)
    if code == _EXIT_OK:
        await _say_recovery_reminders(services, args)
    return code


def _confirm_upgrade(args: argparse.Namespace, overview: Any) -> bool:
    """Show the review on standard error and ask; each grave warning needs its own yes.

    The code of a dry run is the yes to exactly the review it was printed with,
    and the only yes there is without a terminal.
    """
    print("\n".join(upgrade_rules.describe(overview)), file=sys.stderr)
    look_again = f"`servonaut vault upgrade --vault {terminal_safe(args.vault)} --dry-run`"
    if args.review is not None:
        if overview.agreed_by(args.review):
            return True
        print(
            "Not upgraded: something changed since that review, or the code is not its code. Look again with "
            f"{look_again} and pass the new code.", file=sys.stderr)
        return False
    if not sys.stdin.isatty():
        print(
            f"Not upgraded: there is nobody to ask. Look at the review with {look_again} and pass its code with "
            "`--review`.", file=sys.stderr)
        return False
    for _code, accepted in upgrade_rules.grave(overview):
        if not _confirm(args, f"{accepted} Go on anyway?"):
            return False
    return _confirm(args, "Upgrade this vault")


async def _upgrade(services: Any, args: argparse.Namespace, output: bool) -> int:
    try:
        return await _run_upgrade(services, args, output)
    except upgrade_rules.AlreadyUpgraded:
        if output:
            _print_json({"vault_id": args.vault, "upgraded": False, "already_upgraded": True})
        else:
            print("Nothing to do: this vault already uses the new vault format.")
        return _EXIT_OK


async def _run_upgrade(services: Any, args: argparse.Namespace, output: bool) -> int:
    if args.dry_run:
        overview = await _invoke(services, "review_upgrade", vault_id=args.vault)
        lines = upgrade_rules.describe(overview)
        blocked = bool(overview.review.blockers or overview.items_problem)
        code = None if blocked else overview.code()
        if output:
            _print_json({"vault_id": overview.review.vault_id, "dry_run": True, "can_upgrade": not blocked,
                    "warnings": list(overview.review.warnings), "review": lines,
                    "recipient_details": overview.recipients(),
                    "lost_access_user_ids": list(overview.review.loses_access),
                    "review_code": code})
        else:
            if code is not None:
                lines.append(f"Without a terminal, upgrade exactly this review with: --review {code}")
            print("\n".join([*lines, "Nothing was changed."]))
        return _EXIT_ERROR if blocked else _EXIT_OK
    # With a code nothing is asked: it is the yes to what the dry run showed.
    asking = {} if output or args.review is not None or not sys.stdin.isatty() else {"ask": _ask_about_key_change}
    result = await _invoke(
        services, "upgrade_vault", vault_id=args.vault,
        confirm=lambda overview: _confirm_upgrade(args, overview), **asking)
    if result is None:
        print("The vault was not upgraded.", file=sys.stderr)
        return _EXIT_ABORTED
    if output:
        _print_json(result)
    else:
        print("\n".join(upgrade_rules.describe_done(result)))
    if isinstance(result, Mapping) and result.get("recovery_key_owed") is True:
        return await _offer_recovery_key(services, args.vault, ask=bool(asking) and sys.stderr.isatty())
    return _EXIT_OK


def _noted(services: Any, name: str) -> Any:
    """What the service has on record for a note; a note never fails the command it follows."""
    try:
        read = getattr(services, name, None)
        return read() if callable(read) else ()
    except Exception as exc:  # noqa: BLE001
        logger.debug("Could not read %s (%s)", name, type(exc).__name__)
        return ()


def _say_owed_key_changes(services: Any, vaults: Any) -> list[str]:
    """Say that a change of a vault key is owed; nothing is started.  Returns the vaults named."""
    names = {
        str(row.get("vault_id")): row.get("name")
        for row in (vaults if isinstance(vaults, list) else []) if isinstance(row, Mapping)}
    named: list[str] = []
    for vault_id in _noted(services, "owed_key_changes"):
        called = f'"{terminal_safe(names[vault_id])}"' if names.get(vault_id) else "a vault"
        print(
            f"The key of {called} still has to be changed after a recovery key was removed: "
            f"`servonaut vault rotate --vault {terminal_safe(vault_id)}`.", file=sys.stderr)
        named.append(terminal_safe(vault_id))
    return named


def _say_unfinished_removal(services: Any) -> None:
    """Name a removal of the personal vault that got no answer; asks the service nothing."""
    noted = getattr(services, "start_over_unsettled", None)
    try:
        if not callable(noted) or noted() is not True:
            return
    except Exception as exc:  # a note must not replace the command's own outcome
        logger.debug("Could not read the note about a vault removal: %s", type(exc).__name__)
        return
    print("An earlier removal of your personal vault got no answer and is not finished on this computer: "
          "run `servonaut vault start-over` to finish it.", file=sys.stderr)


def _say_refused_removals(services: Any, vaults: Any) -> None:
    """Say which recovery keys the person wanted removed and could not."""
    names = {
        str(row.get("vault_id")): row.get("name")
        for row in (vaults if isinstance(vaults, list) else []) if isinstance(row, Mapping)}
    rows = _noted(services, "refused_removals")
    for vault_id, escrow_id, day in rows if isinstance(rows, list) else []:
        called = f'"{terminal_safe(names[vault_id])}"' if names.get(vault_id) else "a vault"
        key = terminal_safe(short_id(escrow_id))
        print(
            f"A recovery key of {called} is still to be removed (id {key}): the removal was refused on "
            f"{terminal_safe(day)}. Try again with `servonaut vault escrow remove --vault "
            f"{command_word(vault_id)} --key {command_word(key)}`.", file=sys.stderr)
    rows = _noted(services, "kept_removals")
    for vault_id, escrow_id, day in rows if isinstance(rows, list) else []:
        called = f'"{terminal_safe(names[vault_id])}"' if names.get(vault_id) else "a vault"
        print(
            f"A recovery key of {called} was kept after a removal, on {terminal_safe(day)} "
            f"(id {terminal_safe(short_id(escrow_id))}).", file=sys.stderr)


def _say_lost_answers(services: Any) -> None:
    """After every command: what became of a change of a vault key whose answer was lost."""
    untold = getattr(services, "untold_key_changes", None)
    try:
        told = untold() if callable(untold) else {}
        for vault_id, said in (told.items() if isinstance(told, Mapping) else ()):
            print(f"Vault {terminal_safe(vault_id)}: {said}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - a note must not replace the command's own outcome
        logger.debug("Could not say what became of a vault key change (%s)", type(exc).__name__)


def _say_recovery_keys(listed: Mapping[str, Any], output: bool) -> None:
    if output:  # without the codes a screen reads
        shown = {name: value for name, value in listed.items() if name != "may_remove"}
        if isinstance(shown.get("recovery_keys"), list):
            shown["recovery_keys"] = [
                {name: value for name, value in key.items() if name not in ("state_code", "day")}
                for key in shown["recovery_keys"]]
        _print_json(shown)
        return
    keys = listed.get("recovery_keys") or []
    if not keys:
        print("This vault has no vault recovery key.")
    for key in keys:
        line = f'{terminal_safe(key["id"])}  "{shown_text(key["label"] or "")}"'
        if key["added"]:
            line += f"  added {when_label(key['added'])}"
        if key["opens_current_vault_key"] is False:
            line += "  cannot open the current vault key"
        if key["state"] != "listed":
            line += f"  {key['state']}"
        print(line)


async def _say_first_recipients(services: Any, args: argparse.Namespace, output: bool) -> None:
    """Before a key change is confirmed: who gets the key from this computer for the first time.

    Said, not asked.  With ``--yes`` or ``--json`` it goes to standard error, so
    that the log of a script has it.
    """
    if not release_switch().ready:
        return
    try:
        people = await _invoke(services, "first_recipients", vault_id=args.vault)
    except Exception as exc:  # noqa: BLE001 - the change itself says what is wrong
        logger.debug("Could not look up who gets the key for the first time (%s)", type(exc).__name__)
        return
    if not people:
        return
    stream = sys.stderr if output or getattr(args, "yes", False) else sys.stdout
    print("These people get this vault's key from this computer for the first time:", file=stream)
    for person in people:
        line = f"  {first_recipient_label(person)}  safety number {terminal_safe(person.get('safety_number') or 'not shown')}"
        if person.get("new_since"):
            day = date.fromisoformat(person["new_since"])
            line += f"  new on this computer since {day.day} {day:%b}"
        print(line, file=stream)
    print(
        "Compare a safety number with the person if you don't expect them here: "
        "`servonaut vault verify-member <user id>`.", file=stream)


async def _setup_escrow(services: Any, vault_id: str, label: str) -> Any:
    """Make a recovery key; where that stops, what was done to other keys before is said first."""
    try:
        return await _invoke(
            services, "setup_escrow", vault_id=vault_id, label=label,
            recovery_confirmation=_confirm_recovery_key, **_setup_questions())
    except BaseException as exc:  # also Ctrl-C
        _say_done_before(exc)
        raise


def _say_done_before(exc: BaseException) -> None:
    """What a stopped command did before, said once; after it, Ctrl-C never means that nothing was changed."""
    said = done_before(exc)
    if not said:
        return
    exc.done_before = ()  # type: ignore[attr-defined]
    for number, note in enumerate(said):
        # A question left the cursor behind its prompt.
        print(f"\n{note}" if number == 0 and isinstance(exc, StoppedAtQuestion) else note, file=sys.stderr)
    if isinstance(exc, StoppedAtQuestion) and not str(exc):
        raise StoppedAtQuestion(_STOPPED_MIDWAY) from None


async def _remove_recovery_key(services: Any, args: argparse.Namespace, output: bool) -> int:
    """Remove a vault recovery key and change the vault key, after one question for both."""
    def confirm(label: str, key_id: str, others: bool, _asked_before: bool = False) -> bool:
        last = "" if others else " No vault recovery key will open this vault afterwards."
        return _confirm(
            args, f'The printed vault recovery key "{label}" (id {key_id}) stops working.{last} '
                  "Remove it and change the vault key now?")

    await _say_first_recipients(services, args, output)
    removed = await _invoke(services, "remove_recovery_key", vault_id=args.vault, key=args.key, confirm=confirm)
    if removed is None:
        return _EXIT_ABORTED
    vault_id = terminal_safe(args.vault)
    if not output:
        print(f'Removed the vault recovery key "{removed["removed"]}".', flush=True)
    if removed.get("state_note"):
        print(removed["state_note"], file=sys.stderr, flush=True)
    still_old = "The vault recovery key is removed, but the vault key is still the old one"
    repeat = f"Repeat with `servonaut vault rotate --vault {vault_id}`."
    try:
        asking = _rotation_questions(output)
        rotated = await _invoke(services, "rotate", vault_id=args.vault, **asking)
    except Exception as exc:
        how_far = key_change_of(exc)
        unsure = how_far is KeyChange.SENT
        if output:
            _print_json({**removed, "vault_key_changed": None if unsure else False})
        reason = vault_failure_reason(exc)
        # Somebody else may have changed it meanwhile: then it is not the old one either.
        lead = f"{still_old}:" if how_far is KeyChange.NOT_SENT else "The vault recovery key is removed."
        print(f"{lead} {reason}", file=sys.stderr)
        print(IF_KEY_NOT_CHANGED.format(vault=vault_id) if unsure else repeat, file=sys.stderr)
        return _EXIT_ERROR
    except BaseException as exc:
        how_far = key_change_of(exc)
        if how_far is KeyChange.NOT_SENT:
            print(f"{still_old}. {repeat}", file=sys.stderr)
        elif how_far is KeyChange.SENT:
            print("The vault recovery key is removed. It is not known whether the change of the vault key went "
                  f"through. {IF_KEY_NOT_CHANGED.format(vault=vault_id)}", file=sys.stderr)
        raise
    if output:
        _print_json({**removed, "vault_key_changed": True, "rotation": rotated})
    else:
        print(rotation_summary(rotated))
    print(f'To make a new vault recovery key: `servonaut vault escrow setup --vault {vault_id} --label '
          '"Recovery key"`.', file=sys.stderr)
    return _EXIT_OK


def _quoted(names: Any) -> str:
    """Names in quotes, so that one cannot read as part of the sentence around it."""
    return ", ".join(f'"{name}"' for name in names)


_DOUBTS = {
    "": "Its recovery key may not open it: it may not have the vault's current key yet.",
    "owner_only": "Only the owner of the vault can use its recovery key.",
    "own_keys": ("Its recovery key can be used only once your keys are published: `servonaut vault status` "
                 "publishes them."),
    "unconfirmed": "Its recovery key may not open it: this computer cannot confirm that it does.",
}


def _vault_lines(vault: Any) -> list[str]:
    team = f" (team {vault.team})" if vault.team else ""
    lines = [f'  "{vault.name}"{team}']
    if vault.others_reported:
        who = _quoted(vault.reported_holders) or "one other member"
        lines.append(f"    After the reset only {who} could still open it, and that vault identity was "
                     "reported compromised.")
    if vault.recovery_key_unsure:
        lines.append(f"    {_DOUBTS.get(vault.recovery_key_doubt, _DOUBTS[''])}")
    if vault.recovery_keys_at_risk:
        lines.append("    This reset can also remove the recovery keys you made.")
    lines.append(f"    Waiting for access: {_quoted(vault.waiting) or 'nobody'}")
    return lines


def _reset_warning(impact: Any) -> list[str]:
    """What the person loses with this reset, one line each; names are escaped already."""
    lines: list[str] = []
    lost = [vault for vault in impact.team_vaults
            if not (vault.others_reported or vault.recovery_key_unsure or vault.recovery_keys_at_risk)]
    if lost:
        lines.append("You are the only one who can open these team vaults. After the reset their items are "
                     "lost for the whole team:")
        for vault in lost:
            lines.extend(_vault_lines(vault))
    doubtful = [vault for vault in impact.team_vaults if vault not in lost]
    if doubtful:
        lines.append("You may be taking the last safe way into these team vaults with this reset:")
        for vault in doubtful:
            lines.extend(_vault_lines(vault))
    if impact.team_vaults:
        lines.append("To keep them, let somebody else in first: servonaut vault grants process")
    lines.extend(f'"{vault.name}": after the reset you can open it only with its recovery key. Have that '
                 "printed key at hand." for vault in impact.recovery_only)
    lines.extend(
        f'"{vault.name}": after the reset only members can open it. To get back in, make one of them an admin'
        f'{", or use its vault recovery key" if vault.recovery_key else ""}.' for vault in impact.members_only)
    if impact.unchecked:
        names = ", ".join(f'"{name}"' for name in impact.unchecked)
        lines.append(f"Could not check who else can open: {names}. Do not rely on anyone else having the key.")
    if not impact.complete:
        lines.append("Could not check all your team vaults. Where you are the only one who can open one, its "
                     "items are lost for the whole team.")
    if impact.personal_vault_needs_update:
        lines.append("Your personal vault uses the new vault format. Update Servonaut on this computer before "
                     "you reset: a newer version may still open it.")
    elif impact.has_personal_vault is not False:
        lines.append("Your personal vault: its items cannot be opened after the reset. "
                     "`servonaut vault start-over` then makes a new, empty one.")
    if impact.personal_vault_newer:
        lines.append(_NO_WAY_BACK_YET)
    return lines


async def _lost_devices_advice(services: Any) -> list[str]:
    """What to try before "I lost every device": the recovery key, and the devices that still work."""
    lines = ["If you still have your identity recovery key (it starts with SVRK1-), stop here and run "
             "`servonaut vault recover`: nothing is lost."]
    holding = None
    try:
        status = await _invoke(services, "status")
        remote = status.get("remote") if isinstance(status, Mapping) else None
        holding = identity_holders(remote.get("devices") if isinstance(remote, Mapping) else None)
    except Exception as exc:  # not knowing is said, and the reset can still be asked for
        logger.debug("Could not read the devices: %s", type(exc).__name__)
    if holding is None:
        return [*lines, "Could not read which devices still hold your vault identity."]
    if not holding:
        return [*lines, "No device holds your vault identity any more."]
    names = ", ".join(terminal_safe(device.get("name") or "unnamed") for device in holding[:3])
    if len(holding) > 3:
        names += f" and {len(holding) - 3} more"
    held = "device still holds" if len(holding) == 1 else "devices still hold"
    return [*lines, f"{len(holding)} {held} your vault identity: {names}.",
            "If one of them still works, stop here and run `servonaut vault devices add` on this computer: "
            "nothing is lost. The reset signs them out."]


def _confirm_reset(args: argparse.Namespace, impact: Any, advice: Sequence[str] = ()) -> bool:
    """A loss for a whole team is typed out, vault by vault; ``--yes`` never skips that."""
    for line in [*_reset_warning(impact), *advice]:
        print(line, file=sys.stderr)
    # A team vault that could not be checked counts like one that would be lost.
    blind = bool(impact.unchecked) or not impact.complete
    if not impact.team_vaults and not blind:
        return _confirm(args, "Reset your vault identity")
    if not sys.stdin.isatty():
        print("Nothing was reset: losing a team vault has to be confirmed by typing its name in a terminal, "
              "and --yes does not skip that.", file=sys.stderr)
        return False
    asked = [(vault.confirm_word, f'give up the team vault "{vault.name}"') for vault in impact.team_vaults]
    if blind:
        asked.append(("RESET", "reset although not every team vault could be checked"))
    for word, what in asked:
        try:
            typed = read_line(f"Type {word} to {what}, or press Enter to stop: ").rstrip("\r\n")
        except StoppedAtQuestion:
            raise StoppedAtQuestion(_NOTHING_RESET) from None
        if typed != word:
            print(_NOTHING_RESET, file=sys.stderr)
            return False
    return True


async def _with_new_recovery_key(
    services: Any, method: str, note: Callable[[BaseException], str], **kwargs: Any,
) -> Any:
    """Run *method*, which shows a new recovery key; *note* says what that key is worth if it then fails."""
    shown: list[bool] = []

    def confirm(recovery_key: str) -> bool:
        accepted = _confirm_recovery_key(recovery_key)
        shown.append(accepted)
        return accepted

    try:
        return await _invoke(services, method, recovery_confirmation=confirm, **kwargs)
    except Exception as exc:
        if any(shown):
            print(note(exc), file=sys.stderr)
        raise


async def _request_reset(services: Any, reason: str) -> Any:
    """Ask for the reset. A recovery key shown for a request that failed belongs to nothing."""
    return await _with_new_recovery_key(services, "reset_identity", spent_recovery_key_note, reason=reason)


_RESET_WAITING = (
    "Open the link in the e-mail and confirm it there. Leave this command running until then."
)
_RESET_CLOSED = (
    "If this command was closed, confirm the e-mail anyway, then run `servonaut vault recover` with the "
    "recovery key shown above."
)


_RESET_OVER = {
    reset_wait.OVER: "the reset is over: it was cancelled, expired or replaced",
    reset_wait.EXPIRED_UNREAD: (
        "the time to confirm the reset has passed; run `servonaut vault status` to see where it stands"),
    reset_wait.NOT_VERIFIED: (
        "The reset was confirmed, but its new identity could not be verified on this computer. Run `servonaut "
        "vault recover` and enter your new recovery key."),
    reset_wait.DEVICE_GONE: (
        "the reset's device is no longer active; run `servonaut vault recover` and enter your new recovery key"),
}


def _say_reset_trouble(troubled: bool) -> None:
    print("Cannot check the reset right now. Still trying." if troubled else "Checking the reset again.",
          file=sys.stderr, flush=True)


async def _finish_reset(services: Any, output: bool, recovery_only: tuple[Any, ...] = ()) -> None:
    """Wait for the e-mail to be confirmed; the new keys exist only in this process until then."""
    # On stderr, so that --json output stays clean.
    print(f"{_RESET_WAITING}\n{_RESET_CLOSED}", file=sys.stderr, flush=True)
    try:
        status = await reset_wait.wait_for_reset(
            lambda: _invoke(services, "poll_reset_identity"),
            delay=lambda attempt: _approval_poll_delay(services, attempt),
            waiting=lambda: getattr(services, "identity_reset_waiting", True) is not False,
            trouble=_say_reset_trouble,
        )
    except (asyncio.CancelledError, KeyboardInterrupt):
        print(f"\n{_RESET_CLOSED}", file=sys.stderr, flush=True)
        raise
    if status.get("state") == reset_wait.NOT_SAVED:
        raise VaultUserError(
            "The reset was confirmed, but the new identity could not be saved on this computer: "
            f"{vault_failure_reason(status['error']).rstrip('.')}. "
            "Run `servonaut vault recover` and enter your new recovery key.")
    if status.get("state") not in ("confirmed", "saved_already"):
        raise VaultUserError(_RESET_OVER.get(str(status.get("state")), _RESET_OVER[reset_wait.OVER]))
    await _print_reset_done(services, status, output, recovery_only)


async def _print_reset_done(
    services: Any, confirmed: Mapping[str, Any], output: bool, recovery_only: tuple[Any, ...] = (),
) -> None:
    """The result, and the next step as `vault status` words it."""
    if not output:
        _say(vault_words.reset_done(await _own_shown(services)))
        await _print_step_after(services)
        return
    try:
        step = await _next_step(services, await _invoke(services, "status"))
    except Exception as exc:  # the reset is done whatever this says
        logger.debug("Could not work out the next step: %s", type(exc).__name__)
        step = None
    if recovery_only:
        confirmed = {**confirmed, "opens_only_with_recovery_key": [
            {"vault_id": vault.vault_id, "name": vault.name} for vault in recovery_only]}
    _print_json(confirmed if step is None else {**confirmed, "next_step": step})


async def _recovery_key_limit(services: Any, vault_id: str) -> Optional[str]:
    """What a personal vault's recovery key cannot do yet; ``None`` where there is nothing to say."""
    # A vault that cannot be opened here is refused before anything about its recovery key is asked.
    await _invoke(services, "refuse_closed_vault", vault_id=vault_id)
    if await _invoke(services, "others_can_read", vault_id=vault_id):
        return None
    if await _invoke(services, "waits_for_update", vault_id=vault_id):
        return None  # refused next, and nothing is said about such a vault before that
    newer = release_switch().ready and not recovery_setup.new_key_helps({"kind": "personal"})
    return recovery_setup.PERSONAL_KEY_LIMIT if newer else _RECOVERY_KEY_LIMIT


async def _accepts_recovery_key_limit(services: Any, vault_id: str) -> bool:
    """Say what a personal vault's recovery key cannot do yet, before it is made."""
    limit = await _recovery_key_limit(services, vault_id)
    if limit is None:
        return True
    print(limit, file=sys.stderr)
    if not sys.stdin.isatty():
        return True
    return read_line("Set up the recovery key anyway? [y/N] ").strip().lower() in {"y", "yes"}


def _ask_hidden(prompt: str) -> str:
    """A hidden answer; Ctrl-D at a terminal stops the question like Ctrl-C."""
    try:
        return read_hidden(prompt, stream=sys.stderr)
    except EOFError:
        if sys.stdin is not None and sys.stdin.isatty():
            raise StoppedAtQuestion from None
        raise


class _NothingTyped(Exception):
    """A question for a secret got an empty answer."""


def _read_secret(prompt: str) -> str:
    value = _ask_hidden(prompt)
    if not value:
        raise _NothingTyped
    return value


async def _vault_id(services: Any, reference: str) -> str:
    """A vault id as given, or the id of the vault with that name."""
    try:
        uuid.UUID(reference)
    except ValueError:
        return await _invoke(services, "resolve_vault_id", reference=reference)
    return reference


def _wipe(buffer: bytearray) -> None:
    for index in range(len(buffer)):
        buffer[index] = 0


def _read_import_key(path: Path) -> Optional[bytearray]:
    """The private key at *path* as unencrypted OpenSSH text, or ``None`` when cancelled.

    Same normalisation as the TUI import, so PEM and passphrase-protected keys
    work too. The passphrase is asked for on the terminal and never stored.
    """
    from servonaut.services.bw_key_import import (
        KeyImportError, WrongPassphraseError, decrypt_private_key, is_encrypted_key,
        load_unencrypted_key, read_key_bytes,
    )

    raw = bytearray()
    try:
        raw = bytearray(read_key_bytes(path))
        if not is_encrypted_key(bytes(raw)):
            return bytearray(load_unencrypted_key(bytes(raw)).private_key.encode("utf-8"))
        if not sys.stdin.isatty():
            raise VaultUserError("this SSH key has a passphrase; run the import in a terminal to enter it")
        for _attempt in range(_PASSPHRASE_ATTEMPTS):
            try:
                passphrase = _ask_hidden(f"Passphrase for {path.name} (Enter to cancel): ")
            except StoppedAtQuestion:
                raise StoppedAtQuestion(_IMPORT_CANCELLED) from None
            if not passphrase:
                return None
            try:
                return bytearray(decrypt_private_key(bytes(raw), passphrase).private_key.encode("utf-8"))
            except WrongPassphraseError:
                print("Wrong passphrase.", file=sys.stderr)
        raise VaultUserError("the passphrase was wrong three times; nothing was imported")
    except KeyImportError as exc:
        raise VaultUserError(f"could not import {path.name}: {exc.message}") from exc
    finally:
        _wipe(raw)


_RECOVERY_GROUP_TRIES = 3
_IMPORT_CANCELLED = "Import cancelled; nothing was stored."
_ADD_AGAIN = "start `servonaut vault devices add` on the other computer again."
_REQUEST_REJECTED = f"Stopped. The request was rejected: {_ADD_AGAIN}"
_REJECTION_UNCONFIRMED = f"Stopped. The request was not confirmed as rejected: {_ADD_AGAIN}"
_NOTHING_RESET = "Stopped. Nothing was reset."


def _confirm_recovery_key(recovery_key: str) -> bool:
    """Display a generated recovery key once and prove the user recorded it."""
    if not sys.stdin.isatty():
        print("A terminal is required to record and confirm the recovery key.", file=sys.stderr)
        return False
    from servonaut.services.vault.crypto_v2 import RECOVERY_KEY_PREFIXES

    groups = [group for group in recovery_key.replace(" ", "-").split("-") if group]
    secret_indices = [
        index for index, group in enumerate(groups)
        if group.upper() not in RECOVERY_KEY_PREFIXES
    ]
    if len(secret_indices) < 2:
        print("Recovery key format could not be confirmed.", file=sys.stderr)
        return False
    first, second = sorted(secrets.SystemRandom().sample(secret_indices, 2))
    print("Record this recovery key offline. It will not be shown again:", file=sys.stderr)
    print(recovery_key, file=sys.stderr)
    print(f"Count the groups from the left: {groups[0]} is group 1.", file=sys.stderr)
    try:
        return all(_ask_recovery_group(number + 1, groups[number]) for number in (first, second))
    except StoppedAtQuestion:
        # Nothing was saved or sent with this key.
        print("\nThe recovery key shown above belongs to nothing: do not keep it.", file=sys.stderr)
        raise


def _ask_recovery_group(number: int, expected: str) -> bool:
    """Ask for one recovery group, telling the user when it does not match."""
    for attempt in range(_RECOVERY_GROUP_TRIES):
        entered = _ask_hidden(f"Re-enter recovery group {number}: ").strip().upper()
        if entered == expected.upper():
            return True
        if attempt + 1 < _RECOVERY_GROUP_TRIES:
            print(f"Group {number} does not match. Check what you wrote down and try again.", file=sys.stderr)
    return False


def _ask_about_conflicts(conflicts: Sequence[Any]) -> list[Any]:
    """Show each contradicting entry; only an explicit yes replaces what is stored here."""
    accepted = []
    for conflict in conflicts:
        print(_plain(conflict_words(conflict)), file=sys.stderr)
        if not conflict.askable:
            print("This stays as it is here.", file=sys.stderr)
            continue
        answer = _ask_midway(read_line, "Replace what is stored here with the handed-over value? [y/N] ")
        if answer.strip().lower() in {"y", "yes"}:
            accepted.append(conflict)
    return accepted


async def _finish_adding(services: Any, approval: Any, identity: Any, output: bool) -> Any:
    """Store what was handed over; an interruption after that says that the keys stay."""
    extra: dict[str, Any] = {}
    if not output and sys.stdin.isatty() and getattr(services, "asks_about_pins", False) is True:
        async def resolve(conflicts: Sequence[Any]) -> list[Any]:
            return _ask_about_conflicts(conflicts)

        extra["resolve"] = resolve
    try:
        return await _invoke(services, "finish_pending_device", approval=approval, identity=identity, **extra)
    except (KeyboardInterrupt, asyncio.CancelledError):
        saved = getattr(services, "computer_keys_saved", None)
        if saved == "owed":
            print(NOT_CONFIRMED_YET, file=sys.stderr)
        elif saved == "added":
            print("This computer is now a vault device.", file=sys.stderr)
        raise


def _say_left_out(added: Any) -> Any:
    """Say the entries that were not taken over, in words, and drop them from the fields."""
    if not isinstance(added, Mapping) or not added.get("conflicts"):
        return added
    count = added.get("entries_left_out")
    what = "entry contradicts what is stored here and was" if count == 1 else (
        "entries contradict what is stored here and were")
    print(f"{count} handed-over {what} not taken over:", file=sys.stderr)
    for entry in added["conflicts"]:
        print(f"  {_plain(entry)}", file=sys.stderr)
    return {key: value for key, value in added.items() if key not in ("conflicts", "entries_left_out")}


def _confirm_sas(sas: str) -> bool:
    """Ask only after the service has derived and displayed the SAS."""
    if not sys.stdin.isatty():
        print("A terminal is required to compare the device safety number.", file=sys.stderr)
        return False
    print(f"Safety number: {sas}", file=sys.stderr)
    answer = read_line("Does the other device show exactly this safety number? [y/N] ")
    return answer.strip().lower() in {"y", "yes"}


_NOTHING_APPROVED = (
    "Nothing was approved. Run `servonaut vault grants process` in a terminal to compare safety numbers."
)


def _identities_waiting(processed: Any) -> bool:
    """Whether any run still has a vault identity waiting for approval (never a failure)."""
    runs = _plain(processed)
    if not isinstance(runs, list):
        return False
    for run in runs:
        if not isinstance(run, Mapping):
            continue
        approvals = run.get("identity_approvals")
        if run.get("vault_blocked") is True or (isinstance(approvals, Mapping) and approvals.get("pending")):
            return True
    return False


def _vaults_failed(processed: Any) -> bool:
    """Whether any vault of a run could not be processed."""
    runs = _plain(processed)
    return isinstance(runs, list) and any(
        isinstance(run, Mapping) and isinstance(run.get("vault_failed"), Mapping) for run in runs
    )


_ITEM_TYPE_LABELS = {
    "ssh_key": "SSH key", "break_glass": "break-glass key", "secret": "secret",
    "memory_key": "Memory Sync key", "config_sync_key": "config sync key",
    "connection_extra": "connection settings", "host_pins": "pinned host keys",
}


def _item_type_label(item_type: Any) -> str:
    return _ITEM_TYPE_LABELS.get(str(item_type)) or terminal_safe(item_type or "item")


def _print_items(listed: Any, *, vault_id: str, with_names: bool) -> None:
    """``vault items`` for people: one line per item, without its encrypted record."""
    data = listed.get("data") if isinstance(listed, Mapping) else None
    rows = [row for row in data or [] if isinstance(row, Mapping)]
    if not rows:
        print("This vault has no items yet: add a key with "
              f"`servonaut vault import ssh --vault {terminal_safe(vault_id)} --path PATH`.")
        return
    table = [("Name", "Type", "Item ID", "Fingerprint")]
    for row in rows:
        deleted = row.get("deleted") or row.get("deleted_at")
        table.append((
            terminal_safe(row.get("name") or "-"),
            _item_type_label(row.get("type")) + (" (deleted)" if deleted else ""),
            terminal_safe(row.get("item_id") or ""), terminal_safe(row.get("public_fingerprint") or "-"),
        ))
    widths = [max(len(row[column]) for row in table) for column in range(len(table[0]))]
    for line in table:
        print("  ".join(cell.ljust(width) for cell, width in zip(line, widths)).rstrip())
    if not with_names and any(row.get("type") == "ssh_key" for row in rows):
        print("Add --names to decrypt and show the names of SSH keys.")


def _print_imported(result: Any) -> None:
    """``vault import`` for people: what was stored, without its encrypted record."""
    if not isinstance(result, Mapping):
        print("The key was imported. `servonaut vault items` shows it.")
        return
    print(f'Imported the {_item_type_label(result.get("type"))} "{terminal_safe(result.get("name") or "-")}" '
          f'(item ID {terminal_safe(result.get("item_id") or "")}, '
          f'fingerprint {terminal_safe(result.get("public_fingerprint") or "-")}).')


# Commands whose "not found" answer is about the vault or item they name.
_VAULT_COMMANDS = frozenset({"items", "import", "grants", "rotate", "exposures", "upgrade"})
_ITEM_COMMANDS = frozenset({"show", "rename", "delete"})


async def _not_found_message(services: Any, args: argparse.Namespace) -> Optional[str]:
    """The sentence for a "not found" answer, or None when the command names no device, vault or item."""
    command, vault_id = args.vault_command, getattr(args, "vault", None)
    if command == "devices" and getattr(args, "device_id", None):
        return "You have no device with this ID. Run `servonaut vault devices list` to see your devices."
    if not vault_id or command not in _VAULT_COMMANDS | _ITEM_COMMANDS:
        return None
    if getattr(args, "rotate_ssh", None):
        return None  # a server or team may be what was not found
    if command == "rotate" and await _is_plain_member(services, vault_id):
        return "Only an owner or admin of this vault can rotate its key."
    if command in _ITEM_COMMANDS:
        return ("You have no vault or item with this ID. Run `servonaut vault list` to see your vaults, "
                "and `servonaut vault items --vault <ID>` to see a vault's items.")
    return "You have no vault with this ID. Run `servonaut vault list` to see your vaults."


_WAITS_FOR_ACCESS = ("You are waiting for access to this vault. An owner or admin of the team can let you in, with "
                     "Process grants on their Vault screen or `servonaut vault grants process`.")


async def _waiting_message(services: Any, args: argparse.Namespace) -> Optional[str]:
    """Why reading was refused, when the list of vaults says that the reader still waits."""
    vault_id = getattr(args, "vault", None)
    if args.vault_command not in ("items", "show") or not vault_id:
        return None
    try:
        vaults = await _invoke(services, "list_vaults")
    except Exception:  # the first refusal is what gets reported
        logger.debug("Could not read the state of the vault", exc_info=True)
        return None
    waits = any(
        isinstance(row, Mapping) and row.get("vault_id") == vault_id
        and vault_state(row, _switch_of(services), faults=True) == "waiting"
        for row in (vaults if isinstance(vaults, list) else []))
    return _WAITS_FOR_ACCESS if waits else None


async def _is_plain_member(services: Any, vault_id: str) -> bool:
    try:
        vaults = await _invoke(services, "list_vaults")
    except Exception:  # the first refusal is what gets reported
        logger.debug("Could not read the role in the vault", exc_info=True)
        return False
    return any(
        isinstance(row, Mapping) and row.get("vault_id") == vault_id and row.get("my_role") == "member"
        for row in (vaults if isinstance(vaults, list) else [])
    )


def _confirm_member_sas(entry: Mapping[str, Any], safety_number: str, changed: bool) -> bool:
    """Ask on the terminal whether to let one team member's vault identity in; never by default."""
    if getattr(entry, "reported_grant", False) and not sys.stdin.isatty():
        return False
    for line in member_approval_lines(entry, safety_number, changed):
        print(terminal_safe(line), file=sys.stderr)
    return read_line(approval_question(entry)).strip().lower() in {"y", "yes"}


def _approval_poll_delay(services: Any, attempt: int) -> float:
    """Use the facade's validated exponential delay for approval and reset polling."""
    delay_for = getattr(services, "approval_poll_delay", None)
    if not callable(delay_for):
        raise RuntimeError("Vault approval polling is not configured.")
    delay = delay_for(attempt)
    if isinstance(delay, bool) or not isinstance(delay, (int, float)) or not math.isfinite(delay) or delay <= 0:
        raise RuntimeError("Vault approval polling is not configured.")
    return float(delay)


def _register_connectors() -> None:
    """Make the installed connectors known as providers."""
    from servonaut.config.manager import ConfigManager
    from servonaut.connectors import registration

    registration.sync(ConfigManager().get())


def _auto_bind_servers() -> list[dict[str, Any]]:
    """Every cached server of every account, and the custom servers."""
    from servonaut.config.manager import ConfigManager
    from servonaut.services.accounts.headless import CachedFleet
    from servonaut.services.custom_server_service import CustomServerService

    manager = ConfigManager()
    return CachedFleet.from_config(manager.get(), CustomServerService(manager), manager).instances()


def _auto_bind_provider(instance: Mapping[str, Any]) -> str:
    from servonaut.providers import is_aws_row

    if instance.get("is_custom"):
        return "custom"
    # EC2 rows carry no label; any other unlabelled row is not AWS.
    return str(instance.get("provider") or ("aws" if is_aws_row(instance) else "unknown")).lower()


def _auto_bind_record(row: Any) -> dict[str, Any]:
    from servonaut.services.vault import crypto

    instance = row.instance
    rec = {
        "server": instance.get("name") or instance.get("id"),
        "instance_id": instance.get("id"),
        "provider": _auto_bind_provider(instance),
        "vault_item_id": row.match.item_id if row.match is not None else None,
        "key_name": row.match.name if row.match is not None else None,
        "matched_by": row.match.matched_by if row.match is not None else None,
        "login": row.login,
        "login_source": getattr(row, "login_source", None),
        "host": row.host,
        "port": row.port,
        "host_key_fingerprints": [crypto.ssh_public_fingerprint(key) for key in row.host_keys],
        "verified": getattr(row, "verified", False),
        "verification_source": getattr(row, "verification_source", None),
        "fetch_error": getattr(row, "fetch_error", None),
        "mismatch_detail": getattr(row, "mismatch_detail", None),
        "team": getattr(row, "team", None),
        "status": row.status,
        "result": row.result,
        "notes": list(getattr(row, "notes", None) or []),
    }
    if getattr(row, "skipped", None) is not None:
        rec["skipped"] = row.skipped
    return rec


def _print_auto_bind(rows: Sequence[Any], *, results: bool) -> None:
    from servonaut.services.vault.auto_bind import FETCHED

    for row in rows:
        record = _auto_bind_record(row)
        name = terminal_safe(str(record["server"] or "server"))
        status = row.status_text if results or not row.ready else "ready"
        fetch_err = getattr(row, "fetch_error", None)
        mismatch_det = getattr(row, "mismatch_detail", None)
        if row.match is None or row.match.ambiguous:
            print(f"{name}: {status}")
            if fetch_err and str(fetch_err) not in status:
                print(f"    fetch error: {terminal_safe(str(fetch_err))}")
            if mismatch_det and str(mismatch_det) not in status:
                print(f"    mismatch: {terminal_safe(str(mismatch_det))}")
            _print_auto_bind_notes(record)
            continue
        parts = [f"{name}: {terminal_safe(str(record['key_name']))} (by {record['matched_by']})"]
        if record["login"] and record["host"]:
            parts.append(terminal_safe(f"{record['login']}@{record['host']}"))
            if record["login_source"]:
                parts.append(f"(login from {record['login_source']})")
        print(" ".join(parts) + f" - {status}")
        if fetch_err and str(fetch_err) not in status:
            print(f"    fetch error: {terminal_safe(str(fetch_err))}")
        if mismatch_det and str(mismatch_det) not in status:
            print(f"    mismatch: {terminal_safe(str(mismatch_det))}")
        _print_auto_bind_notes(record)
        if row.ready and not results:
            for fingerprint in record["host_key_fingerprints"]:
                if getattr(row, "verified", False):
                    source = getattr(row, "verification_source", None) or "verified by AWS console output"
                    print(f"    host key {fingerprint} ({source})")
                elif row.status == FETCHED:
                    source = getattr(row, "verification_source", None) or "not verified: compare with the server's console or your provider"
                    print(f"    host key {fingerprint} ({source})")
                else:
                    print(f"    host key {fingerprint}")


def _print_auto_bind_notes(record: Mapping[str, Any]) -> None:
    for note in record["notes"]:
        print(f"    note: {terminal_safe(str(note))}")


async def _load_team_shared_servers(
    services: Any, team: str
) -> tuple[int, list[dict[str, Any]], Optional[dict[str, Any]]]:
    team_svc = getattr(services, "teams", None) or getattr(services, "team_service", None)
    if team_svc is None:
        try:
            from servonaut.cli.team import _default_team_service
            team_svc = _default_team_service()
        except Exception:
            team_svc = None
    if team_svc is None:
        print("Team services are unavailable: sign in first.", file=sys.stderr)
        return _EXIT_ERROR, [], None
    try:
        teams = await team_svc.list_teams()
    except Exception as exc:
        print(f"Could not load your teams ({vault_failure_reason(exc)}).", file=sys.stderr)
        return _EXIT_ERROR, [], None

    from servonaut.cli.team import _find_team
    team_rec = _find_team(teams, team)
    if team_rec is None:
        print(f"You are not in a team called {terminal_safe(team)}.", file=sys.stderr)
        return _EXIT_ERROR, [], None

    role = str(team_rec.get("role") or "").lower()
    if role not in {"owner", "admin"}:
        name = terminal_safe(str(team_rec.get("name") or team))
        print(f"Only team owners and admins can bind vault keys for {name}.", file=sys.stderr)
        return _EXIT_ERROR, [], team_rec

    try:
        from servonaut.services.shared_servers import load_shared_servers
        res = await load_shared_servers(team_svc, teams=[team_rec])
        if res.problems:
            print(f"Could not load shared servers for {terminal_safe(team)}: {terminal_safe(res.problems[0])}.", file=sys.stderr)
            return _EXIT_ERROR, [], team_rec
        return _EXIT_OK, list(res.rows), team_rec
    except Exception as exc:
        print(f"Could not load shared servers for team {terminal_safe(team)} ({vault_failure_reason(exc)}).", file=sys.stderr)
        return _EXIT_ERROR, [], team_rec


async def _auto_bind(services: Any, args: argparse.Namespace, output: bool) -> int:
    """Plan, confirm and apply ``vault auto-bind``."""
    from servonaut.services.vault.auto_bind import (
        FETCHED,
        NO_HOST_KEYS,
        apply_auto_bind,
        fetch_host_keys_for_rows,
        plan_auto_bind,
    )

    vault_id = args.vault
    team = getattr(args, "team", None)
    team_rec = None
    servers = list(_auto_bind_servers())
    if team:
        exit_code, shared, team_rec = await _load_team_shared_servers(services, team)
        if exit_code != _EXIT_OK:
            return exit_code
        from servonaut.services.shared_servers import is_shared_row
        own_servers = [s for s in servers if not is_shared_row(s)]
        servers = own_servers + list(shared)

    try:
        vaults = await _invoke(services, "list_vaults")
    except Exception as exc:
        print(f"Could not load vaults ({vault_failure_reason(exc)}).", file=sys.stderr)
        return _EXIT_ERROR

    if vault_id:
        vault_id = await _vault_id(services, vault_id)
        if team:
            target = None
            for v in vaults:
                if isinstance(v, Mapping) and str(v.get("vault_id")) == vault_id:
                    target = v
                    break
            v_team = target.get("team") if isinstance(target, Mapping) and isinstance(target.get("team"), Mapping) else {}
            v_slug = v_team.get("slug") or (target.get("team_slug") if isinstance(target, Mapping) else None)
            if not target or target.get("kind") != "team" or v_slug != team:
                raw_vault = getattr(args, "_raw_vault", None) or getattr(args, "vault", None)
                print(
                    f'"{terminal_safe(raw_vault)}" is not {terminal_safe(team)}\'s team vault: '
                    "leave out --vault to use the team's vault.",
                    file=sys.stderr,
                )
                return _EXIT_ERROR
            if needs_app_update(target, _switch_of(services)):
                print(onboarding.problem_step(NEEDS_UPDATE, target).message, file=sys.stderr)
                return _EXIT_ERROR
    else:
        if team:
            team_vault = None
            for v in vaults:
                if isinstance(v, Mapping) and v.get("kind") == "team":
                    team_info = v.get("team") if isinstance(v.get("team"), Mapping) else {}
                    slug = team_info.get("slug") or v.get("team_slug")
                    if slug == team:
                        team_vault = v
                        break
            if not team_vault:
                team_name = terminal_safe(str((team_rec.get("name") if team_rec else None) or team))
                print(f"You have no team vault for {team_name} yet: run `servonaut vault create --team {terminal_safe(team)}`.", file=sys.stderr)
                return _EXIT_ERROR
            if needs_app_update(team_vault, _switch_of(services)):
                print(onboarding.problem_step(NEEDS_UPDATE, team_vault).message, file=sys.stderr)
                return _EXIT_ERROR
            if team_vault.get("my_grant") is None:
                team_name = terminal_safe(str((team_rec.get("name") if team_rec else None) or team))
                print(f"Your access to the team vault for {team_name} is still waiting for approval.", file=sys.stderr)
                return _EXIT_ERROR
            vault_id = str(team_vault["vault_id"])
        else:
            personal_id = await _invoke(services, "own_personal_vault_id", vaults=vaults)
            if personal_id is None:
                print("You have no personal vault yet: run `servonaut vault create` and import your SSH keys.", file=sys.stderr)
                return _EXIT_ERROR
            vault_id = personal_id

    keys = await _invoke(services, "ssh_key_choices", vault_id=vault_id, name_limit=None)
    rows = await plan_auto_bind(services, servers, keys, team=team)

    if getattr(args, "fetch_host_keys", False):
        to_fetch = [row for row in rows if row.status == NO_HOST_KEYS]
        if to_fetch:
            accounts = getattr(services, "accounts", None)
            if accounts is None:
                try:
                    from servonaut.config.manager import ConfigManager
                    from servonaut.services.accounts.headless import build_account_registry
                    accounts = build_account_registry(ConfigManager())
                except Exception as exc:
                    logger.debug("Failed to build account registry: %s", exc, exc_info=True)
                    accounts = None
            await fetch_host_keys_for_rows(
                services,
                to_fetch,
                accounts=accounts,
            )

    ready = [row for row in rows if row.ready]
    if output and (args.dry_run or not ready):
        _print_json({"vault_id": vault_id, "servers": [_auto_bind_record(row) for row in rows]})
        return _EXIT_OK
    if not output:
        _print_auto_bind(rows, results=False)
    if args.dry_run or not ready:
        if not output:
            print(f"{len(ready)} of {len(rows)} servers can get a vault key.", file=sys.stderr)
        return _EXIT_OK

    is_yes = getattr(args, "yes", False)
    if getattr(args, "fetch_host_keys", False) and not is_yes and not sys.stdin.isatty():
        print(
            "Refusing to bind fetched host keys without confirmation. Run interactively or pass --yes to bind only verified keys.",
            file=sys.stderr,
        )
        return _EXIT_ERROR

    unverified_fetched = [row for row in ready if row.status == FETCHED and not row.verified]
    if is_yes and unverified_fetched:
        for row in unverified_fetched:
            row.skipped = "not verified"
        to_bind = [row for row in ready if row not in unverified_fetched]
        if not output:
            n = len(unverified_fetched)
            word = "servers" if n > 1 else "server"
            print(f"Skipped {n} unverified {word}: run without --yes to check their fingerprints.", file=sys.stderr)
    else:
        to_bind = ready

    if not to_bind:
        if output:
            _print_json({"vault_id": vault_id, "servers": [_auto_bind_record(row) for row in rows]})
        else:
            print(f"0 of {len(rows)} servers can get a vault key.", file=sys.stderr)
        return _EXIT_OK

    if not _confirm(args, f"Pin the host keys shown and bind vault keys to {len(to_bind)} servers"):
        return _EXIT_ABORTED
    await apply_auto_bind(services, to_bind, vault_id=vault_id, team=team, reviewed_fetched=True)
    failed = [row for row in to_bind if row.result != "bound"]
    if output:
        _print_json({"vault_id": vault_id, "servers": [_auto_bind_record(row) for row in rows]})
    else:
        _print_auto_bind(to_bind, results=True)
        print(f"Bound vault keys to {len(to_bind) - len(failed)} of {len(to_bind)} servers.", file=sys.stderr)
    return _EXIT_ERROR if failed else _EXIT_OK


def _named_row(row: Mapping[str, Any], names: Mapping[str, Any]) -> dict[str, Any]:
    if row.get("type") in APP_KEY_LABELS:
        return {**row, "name": APP_KEY_LABELS[row["type"]]}
    if row.get("type") != "ssh_key":
        return dict(row)
    name = names.get(row.get("item_id"))
    return {**row, "name": terminal_safe(name) if name is not None else None}


async def _items_with_names(services: Any, args: argparse.Namespace) -> dict[str, Any]:
    listed = await _invoke(services, "list_items", vault_id=args.vault, include_deleted=args.include_deleted)
    if not args.names:
        # Servonaut's own keys always carry their fixed label; nothing is decrypted for it.
        return {**listed, "data": [_named_row(row, {}) if row.get("type") in APP_KEY_LABELS else row for row in listed["data"]]}
    choices = await _invoke(services, "ssh_key_choices", vault_id=args.vault, name_limit=None)
    names = {row["item_id"]: row.get("name") for row in choices}
    return {**listed, "data": [_named_row(row, names) for row in listed["data"]]}


def _print_key_usage(exc: VaultKeyInUse) -> None:
    for label, names in (("Team servers", exc.team_servers), ("Your servers", exc.own_servers),
                         ("Could not check", exc.unchecked)):
        if names:
            print(f"{label}: {', '.join(terminal_safe(name) for name in names)}", file=sys.stderr)
    if exc.other_servers > 0:
        print(f"Other members: {exc.other_servers} server(s) of {exc.other_members} member(s)", file=sys.stderr)


async def _warn_if_team_vault(services: Any, vault_id: str) -> None:
    """Tell the importer, on stderr, that members of a team vault can copy the key.

    The verified vault says who it belongs to. The note is left out only for
    your personal vault; when that cannot be checked it is shown, and the
    import goes on either way.
    """
    try:
        shared = await _invoke(services, "others_can_read", vault_id=vault_id)
    except Exception:
        logger.debug("Could not check who can read the vault", exc_info=True)
        shared = True
    if shared:
        print(TEAM_VAULT_KEY_NOTE, file=sys.stderr)


async def _import_key(services: Any, args: argparse.Namespace, output: bool, source: str, **kwargs: Any) -> int:
    """Import one key; a key the vault already holds is a skip, not a failure."""
    try:
        result = await _invoke(services, "import_keys", source=source, vault_id=args.vault, **kwargs)
    except VaultDuplicateKey as exc:
        logger.info("Vault key import (%s) into vault %s: %d imported, %d already in the vault, %d failed",
                    source, args.vault, 0, 1, 0)
        print(f"Skipped: this key is {exc.described()}; nothing was imported.", file=sys.stderr)
        if output:
            _print_json({"imported": False, "skipped": "already_in_vault", "item_id": exc.existing_item_id,
                         "existing_item_id": exc.existing_item_id, "existing_name": exc.existing_name})
        return _EXIT_OK
    except Exception:
        logger.info("Vault key import (%s) into vault %s: %d imported, %d already in the vault, %d failed",
                    source, args.vault, 0, 0, 1)
        raise
    logger.info("Vault key import (%s) into vault %s: %d imported, %d already in the vault, %d failed",
                source, args.vault, 1, 0, 0)
    if output:
        _print_json({**result, "imported": True} if isinstance(result, Mapping) else result)
    else:
        _print_imported(result)
    return _EXIT_OK


async def _delete_unverified(services: Any, args: argparse.Namespace, output: bool) -> int:
    """Remove an item that does not verify, after saying what is lost."""
    found = await _invoke(services, "unverified_item", vault_id=args.vault, item_id=args.item_id)
    author = f" and its author {terminal_safe(found['author'])}" if found.get("author") else ""
    said = ("could not be verified on this computer." if not found.get("why")
            else f"stops the next change of the vault key, or is asked about there: {found['why']}.")
    print(f"Vault item {terminal_safe(found['item_id'])} {said} "
          f"As listed in the vault, its type is {_item_type_label(found['type'])}{author}. "
          "Deleting it removes it from the vault, and its content is lost for everybody.", file=sys.stderr)
    if not _confirm(args, "Delete this item for everybody"):
        return _EXIT_ABORTED
    deleted = await _invoke(
        services, "delete_unverified_item", vault_id=args.vault, item_id=args.item_id,
        unbind=bool(args.unbind), servers=_auto_bind_servers(),
    )
    if output:
        _print_json(deleted)
    else:
        _say(vault_words.deleted(deleted))
    return _EXIT_OK


async def _delete_ssh_key(services: Any, args: argparse.Namespace, output: bool) -> int:
    servers = _auto_bind_servers()
    want_break_glass = bool(getattr(args, "break_glass", False))
    usage_kwargs: dict[str, Any] = {"vault_id": args.vault, "item_id": args.item_id, "servers": servers}
    if want_break_glass:
        usage_kwargs["allow_break_glass"] = True
    usage = await _invoke(services, "ssh_key_usage", **usage_kwargs)
    if want_break_glass and usage.get("type") != "break_glass":
        raise VaultUserError("this item is not a break-glass key; omit --break-glass to delete a regular SSH key")
    is_break_glass = want_break_glass or usage.get("type") == "break_glass"
    label = "Break-glass key" if is_break_glass else "Vault key"
    default_name = "Unnamed break-glass key" if is_break_glass else "Unnamed SSH key"
    print(f"{label}: {terminal_safe(usage.get('name') or default_name)} "
          f"({terminal_safe(usage.get('fingerprint') or args.item_id)})", file=sys.stderr)
    refusal = VaultKeyInUse.from_usage(usage)
    unbind = bool(getattr(args, "unbind", False))
    if refusal.unchecked or (refusal.in_use and not unbind):
        raise refusal
    if refusal.in_use and not refusal.can_unbind:
        _print_key_usage(refusal)
        raise VaultUserError(UNBIND_NOT_AVAILABLE)
    if refusal.in_use:
        if not _confirm_unbind(args, refusal):
            return _EXIT_ABORTED
        return await _delete_with(
            services, args, servers, output, unbind=True, confirmed=refusal, allow_break_glass=is_break_glass,
        )
    if is_break_glass:
        print(
            "This removes the emergency root break-glass key from the team vault so it can no longer be chosen "
            "during SSH CA enrollment. Enrolled hosts that already trust it in root's authorized_keys keep accepting "
            "it until CA enrollment is re-run or it is removed manually.",
            file=sys.stderr,
        )
        prompt = "Delete this emergency break-glass key from the team vault"
    else:
        print("This removes the key from the vault only. Servers that accept it keep accepting it "
              "until it is removed from their authorized_keys.", file=sys.stderr)
        prompt = "Delete this key from the vault"
    if not _confirm(args, prompt):
        return _EXIT_ABORTED
    try:
        return await _delete_with(
            services, args, servers, output, unbind=False, allow_break_glass=is_break_glass,
        )
    except VaultKeyInUse as exc:
        # Another device bound the key since the review: with --unbind the user may still choose to remove it.
        if not (unbind and exc.in_use and exc.can_unbind) or exc.unchecked:
            raise
        if not _confirm_unbind(args, exc):
            return _EXIT_ABORTED
        return await _delete_with(
            services, args, servers, output, unbind=True, confirmed=exc, allow_break_glass=is_break_glass,
        )


def _confirm_unbind(args: argparse.Namespace, usage: VaultKeyInUse) -> bool:
    """Show who uses the key and ask whether to unbind it everywhere and delete it."""
    _print_key_usage(usage)
    print("This removes those saved assignments for every member and deletes the key from the vault. "
          "Servers that accept it keep accepting it until it is removed from their authorized_keys.",
          file=sys.stderr)
    return _confirm(args, "Unbind this key everywhere and delete it")


async def _delete_with(
    services: Any, args: argparse.Namespace, servers: Any, output: bool, *, unbind: bool,
    confirmed: VaultKeyInUse | None = None, allow_break_glass: bool = False,
) -> int:
    extra: dict[str, Any] = {"unbind": True, "confirmed_usage": confirmed.usage()} if unbind and confirmed else {}
    if allow_break_glass:
        extra["allow_break_glass"] = True
    deleted = await _invoke(
        services, "delete_ssh_key", vault_id=args.vault, item_id=args.item_id, servers=servers, **extra)
    if output:
        _print_json(deleted)
    else:
        _say(vault_words.deleted(deleted))
    return _EXIT_OK


async def _after_command(services: Any) -> None:
    """Compare our published keys after a command that unlocked the identity.

    Best effort: the command's output and exit code are already decided. Only
    an alarm is said, on standard error.
    """
    from servonaut.services.vault.background import check_own_keys

    if getattr(getattr(services, "store", None), "identity", None) is None:
        return
    alarm = getattr(await check_own_keys(services, after_command=True), "alarm", None)
    if isinstance(alarm, Exception):
        print(vault_failure_reason(alarm), file=sys.stderr)


async def _close(services: Any) -> None:
    close = getattr(services, "close", None)
    if callable(close):
        try:
            result = close()
            if hasattr(result, "__await__"):
                await result
        except Exception:
            # Runtime cleanup is best effort and must not replace the
            # command's safe, user-facing outcome with local details.
            pass


def _as_reported(runs: Any) -> Any:
    """A grant run's entries without what is only kept to word the normal output."""
    if not isinstance(runs, list):
        return runs
    return [
        {key: value for key, value in run.items() if key != RECOVERY_KEY_ONLY} if isinstance(run, Mapping) else run
        for run in runs
    ]


def _say_reported_items(services: Any, vault_id: str, rows: Any) -> None:
    """While a key change is due: which listed items the reported member saved (standard error only)."""
    ask = getattr(services, "reported_items", None)
    labels = ask(vault_id=vault_id, rows=rows, names={}) if callable(ask) else []
    sentence = saved_under_sentence(labels) if isinstance(labels, list) else None
    if sentence:
        print(sentence, file=sys.stderr)


def _say_key_changes_due(services: Any, vault_id: str | None) -> None:
    """After every command: which vault keys still have to be changed (standard error only)."""
    due = getattr(services, "key_change_due_ids", None)
    try:
        ids = due() if callable(due) else []
        for found in ids if isinstance(ids, list) else []:
            if vault_id in (None, found):
                print(key_change_note(terminal_safe(found)), file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - a note must not replace the command's own outcome
        logger.debug("Could not read which vault keys are due (%s)", type(exc).__name__)


def _given_item_id(args: argparse.Namespace) -> Optional[str]:
    """What was typed where this command takes an item ID, or ``None`` when it takes none."""
    command = getattr(args, "vault_command", None)
    if command in ("show", "rename", "delete", "bind"):
        return args.item_id
    if command == "bind-personal":
        return args.item
    if command == "exposures":
        return getattr(args, "rotate_ssh", None)
    return None


def _not_an_item_id(args: argparse.Namespace, exc: Exception) -> Optional[str]:
    """What to say when the request was refused for a name typed where an item ID belongs."""
    typed = _given_item_id(args)
    # Only the refusal of the ID's shape is a plain ``ValueError``; other failures keep their own words.
    if typed is None or type(exc) is not ValueError:
        return None
    try:
        if str(uuid.UUID(typed)) == typed:
            return None
    except ValueError:
        pass
    vault = getattr(args, "_raw_vault", None) or getattr(args, "vault", None) or "<vault>"
    return (f'"{terminal_safe(typed)}" is not an item ID. List the item IDs with '
            f"`servonaut vault items --vault {shlex.quote(terminal_safe(vault))} --names`.")


def _needed_permission(args: argparse.Namespace) -> Optional[str]:
    """The vault permission this command needs, when it changes a vault or reads its exposures.

    None for ``grants process``: a member approves a changed identity on this computer with it.
    """
    command = args.vault_command
    if command == "escrow":
        return "manage" if args.vault_escrow_command == "setup" else None
    return {
        "import": "write_items", "rename": "write_items", "delete": "write_items",
        "rotate": "rotate", "exposures": "view_exposures",
    }.get(command)


async def _ruled_out_by_role(services: Any, args: argparse.Namespace) -> bool:
    """Whether the reader's role in the named vault rules the command out, asked before any question."""
    permission = _needed_permission(args)
    vault_id = getattr(args, "vault", None)
    if permission is None or not vault_id:
        return False
    try:
        vaults = await _invoke(services, "list_vaults")
    except Exception:  # the command itself reports what is wrong
        logger.debug("Could not read the role in the vault", exc_info=True)
        return False
    switch = _switch_of(services)
    return any(
        isinstance(row, Mapping) and row.get("vault_id") == vault_id and refused_by_role(row, permission, switch)
        for row in (vaults if isinstance(vaults, list) else [])
    )


async def _handle(args: argparse.Namespace) -> int:
    command = args.vault_command
    output = bool(getattr(args, "json", False))
    services: Any = None
    try:
        services = _services()
        if getattr(args, "vault", None):
            args._raw_vault = args.vault
            args.vault = await _vault_id(services, args.vault)
        if await _ruled_out_by_role(services, args):
            print(OWNER_OR_ADMIN_ONLY, file=sys.stderr)
            return _EXIT_ERROR
        if command == "status":
            status = await _invoke(services, "status")
            step = await _next_step(services, status)
            _say_unfinished_removal(services)
            if output:
                _print_json({**status, "next_step": step} if isinstance(status, Mapping) else status)
            else:
                warning = vault_words.status_warning(status, _own_fingerprint(services))
                _say(warning)
                if step and step.get("code") == "ready" and not warning:
                    print(step.get("message"))
                _print_next_step(step)
                listed_vaults = await _listed_vaults(services)
                _print_key_changes_required(listed_vaults, _own_user_id(services), _switch_of(services))
                args.key_changes_named = _say_owed_key_changes(services, _plain(listed_vaults))
                _say_refused_removals(services, _plain(listed_vaults))
                shown = await _own_shown_after_check(services, status)
                details = vault_words.status(
                    status, _own_device_id(services), _own_fingerprint(services),
                    numbers=None if isinstance(shown, str) else shown,
                    # The step has said whose keys these are.
                    number=not step or step.get("code") != "keys_other_account",
                    reset_named=bool(step) and step.get("code") == "confirm_reset",
                )
                if details:
                    _say(["", *details])
                _say_retired_device(services)
        elif command == "setup":
            result = await _invoke(
                services,
                "setup",
                device_name=args.device_name,
                platform=args.platform,
                recovery_confirmation=_confirm_recovery_key,
            )
            if output:
                _print_json(result)
            else:
                _say(vault_words.set_up(
                    result, await _own_shown(services), number_later=await _keys_still_to_publish(services)))
                told = _print_confirmation(result, after_setup=True)
                await _print_step_after(services, told_to_confirm=told)
        elif command == "recover":
            await _refuse_other_account_keys(services)
            recovery_key = _read_secret("Identity recovery key (starts with SVRK1-): ")
            result = await _invoke(services, "recover", recovery_key=recovery_key, device_name=args.device_name, platform=args.platform)
            if output:
                _print_json(result)
            else:
                if isinstance(result, Mapping) and result.get("already_here"):
                    print("Your vault identity is already on this computer.")
                else:
                    _say(vault_words.recovered(result, await _own_shown(services)))
                await _print_step_after(services)
                _say_retired_device(services)
        elif command == "identity":
            result = await _invoke(services, "confirm_identity")
            if output:
                _print_json(result)
            else:
                _print_confirmation(result, after_setup=False)
                _say(vault_words.identity_confirmed(await _own_shown(services)))
        elif command == "reset-identity":
            await _refuse_other_account_keys(services)
            impact = await _invoke(services, "reset_impact", reason=args.reason)
            advice = await _lost_devices_advice(services) if args.reason == "lost_all_devices" else []
            if not _confirm_reset(args, impact, advice):
                return _EXIT_ABORTED
            reset = await _request_reset(services, args.reason)
            if not output:
                _say(vault_words.reset_requested(reset))
            await _finish_reset(services, output, impact.recovery_only)
        elif command == "recovery-key":
            result = await _with_new_recovery_key(services, "rotate_recovery_key", replaced_recovery_key_note)
            if output:
                _print_json(result)
            else:
                _say(vault_words.recovery_key_rotated(result))
        elif command == "devices":
            if args.vault_devices_command == "list":
                found = await _invoke(services, "list_devices")
                if output:
                    _print_json(as_listed(found))
                else:
                    _say(vault_words.devices(found, _own_device_id(services)))
            elif args.vault_devices_command == "add":
                pending = await _invoke(services, "add_device", device_name=args.device_name, platform=args.platform)
                if not output:
                    _say(vault_words.device_requested(pending))
                identity = pending.get("identity") if isinstance(pending, Mapping) else None
                expires_at = pending.get("expires_at") if isinstance(pending, Mapping) else None
                if not identity or not expires_at:
                    raise RuntimeError("pending-device registration did not return approval state")
                attempt = 0
                shown = None
                unreachable = False
                while True:
                    approval = await _invoke(services, "poll_pending_device", identity=identity, expires_at=expires_at)
                    state = approval.get("state") if isinstance(approval, Mapping) else None
                    number = approval.get("safety_number") if isinstance(approval, Mapping) else None
                    if number and number != shown:
                        shown = number
                        print(f"Safety number: {_plain(number)}", file=sys.stderr)
                    if state == "unreachable" and not unreachable:
                        print(
                            "The service can't be reached at the moment. Still trying until the request expires.",
                            file=sys.stderr,
                        )
                    unreachable = state == "unreachable"
                    if state == "approved":
                        approved_payload = approval.get("approval") if isinstance(approval, Mapping) else None
                        if not isinstance(approved_payload, Mapping):
                            raise RuntimeError("pending-device approval payload is malformed")
                        added = await _finish_adding(services, approved_payload, identity, output)
                        # Saved, but not yet a vault device: not a success.
                        unconfirmed = isinstance(added, Mapping) and added.get("confirmed") is False
                        if output:
                            _print_json(added)
                        else:
                            _say_left_out(added)
                            if not unconfirmed:
                                _say(vault_words.device_joined(await _own_shown(services)))
                        if unconfirmed:
                            print(_plain(added.get("next_step")), file=sys.stderr)
                            return _EXIT_ERROR
                        break
                    retry_after = approval.get("retry_after") if isinstance(approval, Mapping) else None
                    await asyncio.sleep(max(_approval_poll_delay(services, attempt), retry_after or 0))
                    attempt += 1
            elif args.vault_devices_command == "approve":
                if await _belongs_to_a_reset(services, args.device_id):
                    print(_RESET_DEVICE, file=sys.stderr)
                    return _EXIT_ERROR
                stops: list[bool] = []

                def compare(sas: str) -> bool:
                    try:
                        return _confirm_sas(sas)
                    except StoppedAtQuestion:
                        stops.append(True)
                        return False  # counts like "no": the request is rejected

                try:
                    result = await _invoke(services, "approve_device", device_id=args.device_id, confirmation=compare)
                except Exception as exc:
                    if not stops:
                        raise
                    rejected = isinstance(exc, VaultDeviceRejected)
                    return stopped(_REQUEST_REJECTED if rejected else _REJECTION_UNCONFIRMED)
                if output:
                    _print_json(result)
                else:
                    left_out = result.get("pins_left_out") if isinstance(result, Mapping) else None
                    if type(left_out) is int:
                        what = "identity did not fit and was" if left_out == 1 else "identities did not fit and were"
                        print(f"{left_out} earlier trusted {what} not handed over.", file=sys.stderr)
                    _say(vault_words.device_approved(result))
            else:
                named, was_let_in = await _device_to_revoke(services, args.device_id)
                if was_let_in and args.reason in _REPORTING_REASONS:  # before the yes: it does more than remove one device
                    print(_REPORT_DOES.format(reason=args.reason), file=sys.stderr)
                if not _confirm(args, f"Revoke device {named} as {args.reason}"):
                    return _EXIT_ABORTED
                report = await _invoke(services, "revoke_device", device_id=args.device_id, reason=args.reason)
                if output:
                    _print_json(report)
                else:
                    _say(vault_words.device_revoked(report))
                await _print_report_advice(services, report)
        elif command == "create":
            created = await _invoke(services, "create_vault", team=args.team, name=args.name, grant_policy=args.grant_policy)
            if output:
                _print_json(created)
            else:
                _print_created_vault(created)
        elif command == "list":
            _say_unfinished_removal(services)
            vaults = await _invoke(services, "list_vaults")
            if output:
                _print_json(_vault_records(vaults, _switch_of(services)))
            else:
                _print_vaults(vaults, _own_user_id(services), _switch_of(services))
                args.key_changes_named = _say_owed_key_changes(services, _plain(vaults))
                _say_refused_removals(services, _plain(vaults))
        elif command == "items":
            listed = await _items_with_names(services, args)
            _say_reported_items(services, args.vault, listed.get("data") or [])
            if output:
                _print_json(listed)
            else:
                _print_items(listed, vault_id=args.vault, with_names=args.names)
        elif command == "show":
            if args.reveal and not _confirm(args, "Reveal this secret in your terminal"):
                return _EXIT_ABORTED
            item = await _invoke(services, "show_item", vault_id=args.vault, item_id=args.item_id, reveal=args.reveal)
            if output:
                _print_json(item)
            else:
                _say(vault_words.revealed_item(item) if args.reveal else vault_words.item(item))
        elif command == "rename":
            renamed = await _invoke(services, "rename_ssh_key", vault_id=args.vault, item_id=args.item_id, name=args.name)
            if output:
                _print_json(renamed)
            else:
                print(f"Renamed the key to {terminal_safe(renamed['name'])}.")
        elif command == "delete":
            if args.unverified:
                return await _then_remind(services, args, _delete_unverified, services, args, output)
            return await _then_remind(services, args, _delete_ssh_key, services, args, output)
        elif command == "import":
            await _warn_if_team_vault(services, args.vault)
            if args.vault_import_command == "bitwarden":
                from servonaut.services.bw_resolver import BwResolver
                key_text, item_name = await asyncio.to_thread(BwResolver(session_getter=None).resolve_ssh_item, args.item)
                private_key = bytearray(key_text.encode("utf-8"))
                del key_text
                try:
                    return await _then_remind(services, args, _import_key,
                        services, args, output, "bitwarden",
                        private_key=private_key, source_ref=args.item,
                        name=args.name if args.name is not None else item_name,
                    )
                finally:
                    _wipe(private_key)
            else:
                if args.from_cidr and not args.break_glass:
                    print("Error: --from-cidr is only used with --break-glass.", file=sys.stderr)
                    return _EXIT_USAGE
                if args.break_glass and not args.from_cidr:
                    print("Error: --break-glass needs at least one --from-cidr source network.", file=sys.stderr)
                    return _EXIT_USAGE
                key_path = Path(args.path).expanduser()
                private_key = _read_import_key(key_path)
                if private_key is None:
                    print(_IMPORT_CANCELLED, file=sys.stderr)
                    return _EXIT_ABORTED
                try:
                    return await _then_remind(services, args, _import_key,
                        services, args, output, "ssh", path=str(key_path),
                        private_key=private_key, name=args.name,
                        break_glass_from_cidrs=args.from_cidr if args.break_glass else None,
                    )
                finally:
                    _wipe(private_key)
        elif command == "bind":
            if not _host_keys_are_well_formed(args.host_key):
                return _EXIT_USAGE
            if (args.pin_host_key or args.host_key) and not _confirm(args, "Trust and pin the server's host keys"):
                return _EXIT_ABORTED
            # Connecting to a server of your own records its keys under its own name.
            own_rows = _auto_bind_servers() if args.pin_host_key and not args.host_key else []
            result = await _invoke(
                services, "bind", vault_id=args.vault, server=args.server, item_id=args.item_id, team=args.team,
                login=args.login, pin_host_key=args.pin_host_key, host_keys=tuple(args.host_key), own_rows=own_rows,
            )
            if output:
                _print_json(result)
            else:
                _say(vault_words.bound(result))
        elif command == "bind-personal":
            if not _host_keys_are_well_formed(args.host_key):
                return _EXIT_USAGE
            if not _confirm(args, "Trust and pin the supplied personal-server host keys"):
                return _EXIT_ABORTED
            _register_connectors()  # --provider may name an installed connector
            result = await _invoke(
                services,
                "bind_personal",
                vault_id=args.vault,
                item_id=args.item,
                provider=args.provider,
                instance_id=args.instance_id,
                hostname=args.hostname,
                port=args.port,
                login=args.login,
                host_keys=args.host_key,
            )
            if output:
                _print_json(result)
            else:
                _say(vault_words.bound(result))
        elif command == "auto-bind":
            return await _then_remind(services, args, _auto_bind, services, args, output)
        elif command == "upgrade":
            return await _upgrade(services, args, output)
        elif command == "rotate":
            await _say_first_recipients(services, args, output)
            if not _confirm(args, "Change the key of this vault"):
                return _EXIT_ABORTED
            asking = _rotation_questions(output)
            rotated = await _invoke(services, "rotate", vault_id=args.vault, **asking)
            if output:
                _print_json(rotated)
            else:
                print(rotation_summary(rotated))
        elif command == "exposures":
            if args.rotate_ssh:
                if not args.team or not args.server:
                    print("Error: --team and at least one --server are required with --rotate-ssh.", file=sys.stderr)
                    return _EXIT_USAGE
                if not _confirm(
                    args, "Rotate the exposed SSH key on every selected server (and the vault key first, if it is due)",
                ):
                    return _EXIT_ABORTED
                rotation = await _invoke(
                    services,
                    "rotate_ssh_key",
                    vault_id=args.vault,
                    item_id=args.rotate_ssh,
                    team=args.team,
                    servers=args.server,
                )
                if output:
                    _print_json(rotation)
                else:
                    _say(vault_words.ssh_rotation(rotation))
                first = vault_key_rotated_first(rotation) if isinstance(rotation, Mapping) else ""
                if not output and first:
                    print(first)
                if not (isinstance(rotation, Mapping) and rotation.get("rotated") is True):
                    _warn_incomplete_rotation(rotation)
                    return _EXIT_ERROR
                if not _report_exposure_resolution(rotation, args.vault):
                    return _EXIT_ERROR
            elif args.resolve:
                if not args.resolution:
                    print("Error: --resolution is required with --resolve.", file=sys.stderr)
                    return _EXIT_USAGE
                result = await _invoke(services, "resolve_exposure", vault_id=args.vault, exposure_id=args.resolve, resolution=args.resolution, note=args.note)
                if output:
                    _print_json(result)
                else:
                    _say(vault_words.exposure_resolved(result))
            else:
                listed = await _invoke(services, "list_exposures", vault_id=args.vault)
                if output:
                    _print_json(listed)
                else:
                    _say(vault_words.exposures(listed, args.vault))
                    _note_replaced_keys(listed)
        elif command == "grants":
            if not args.yes and sys.stdin.isatty():
                # Members who need a local approval are asked about one by one.
                processed = await _invoke(
                    services, "process_grants", vault_id=args.vault, approval=_confirm_member_sas,
                    **({"key_change": _ask_about_key_change} if release_switch().ready and not output else {}),
                )
            else:
                # Nobody to ask (or --yes): they stay pending, never approved.
                processed = await _invoke(services, "process_grants", vault_id=args.vault, interactive=not args.yes)
                if _identities_waiting(processed):
                    print(_NOTHING_APPROVED, file=sys.stderr)
            if output:
                _print_json(_as_reported(processed))
            else:
                print(grant_summary(_plain(processed)))
            if _vaults_failed(processed) or _recovery_keys_failed(processed):
                return _EXIT_ERROR
        elif command == "verify-member":
            member = await _invoke(services, "verify_member", member=args.member)
            if output:
                _print_json(member)
            else:
                _say(vault_words.member(_plain(member)))
        elif command == "escrow":
            if args.vault_escrow_command == "list":
                _say_recovery_keys(await _invoke(services, "list_recovery_keys", vault_id=args.vault), output)
            elif args.vault_escrow_command == "remove":
                return await _then_remind(services, args, _remove_recovery_key, services, args, output)
            elif args.vault_escrow_command == "setup" and getattr(args, "not_wanted", False):
                await _invoke(services, "keep_without_recovery_key", vault_id=args.vault)
                if output:
                    _print_json({"vault_id": args.vault, "recovery_key_wanted": False})
                else:
                    print("This vault stays without a recovery key.")
            elif args.vault_escrow_command == "setup":
                if not args.label:
                    limit = await _recovery_key_limit(services, args.vault)
                    if limit is not None:  # said first: a label would not change it
                        print(limit, file=sys.stderr)
                    print("Error: --label is required.", file=sys.stderr)
                    return _EXIT_USAGE
                if not await _accepts_recovery_key_limit(services, args.vault):
                    return _EXIT_ABORTED
                registered = await _setup_escrow(services, args.vault, args.label)
                _say_made_recovery_key(registered, output)
                if isinstance(registered, Mapping) and registered.get("can_open_vault") is False:
                    print(_RECOVERY_KEY_CANNOT_OPEN, file=sys.stderr)
                    return _EXIT_ERROR
            else:
                refusal = await _invoke(services, "escrow_recovery_refusal", vault_id=args.vault)
                if refusal:
                    print(refusal, file=sys.stderr)
                    return _EXIT_ERROR
                return await _recover(services, args, output)
        else:
            raise ValueError(f"Unknown vault command: {command}")
        # Reached only by a command that went through: the failures return or raise above.
        await _say_recovery_reminders(services, args)
    except (KeyboardInterrupt, asyncio.CancelledError) as exc:
        _say_done_before(exc)
        raise
    except HostKeysNeeded as exc:
        print(failed_line("Vault operation failed", vault_failure_reason(exc)), file=sys.stderr)
        print(
            "Connect once with `servonaut ssh` and check the fingerprint, then pass --pin-host-key; "
            "or pass verified keys with --host-key."
            if exc.looked_up_trusted_keys else
            "Pass --pin-host-key to pin the host keys this machine trusts, or --host-key with verified keys.",
            file=sys.stderr,
        )
        return _EXIT_ERROR
    except VaultKeyInUse as exc:
        _print_key_usage(exc)
        print(failed_line("Vault operation failed", vault_failure_reason(exc)), file=sys.stderr)
        if exc.in_use and exc.can_unbind and not getattr(args, "unbind", False):
            print("Pass --unbind to remove these assignments and delete the key.", file=sys.stderr)
        return _EXIT_ERROR
    except ClientUpdateRequiredError as exc:
        print(exc.message, file=sys.stderr)
        return _EXIT_ERROR
    except (PersonalVaultUnopenable, VaultRecoveryUnknown, VaultNoAccessError) as exc:
        print(str(exc), file=sys.stderr)
        return _EXIT_ERROR
    except VaultAppUpdateNeeded as exc:
        reason = str(exc)  # a sentence of its own stands alone
        print(failed_line("Vault operation failed", reason), file=sys.stderr)
        return _EXIT_ERROR
    except DeviceReportError as exc:
        if output:
            _print_json({
                "device_id": exc.device_id, "report": exc.outcome, "error": str(exc),
                "device_still_trusted": {"refused": True, "removed": False}.get(exc.outcome),
            })
        print(str(exc), file=sys.stderr)
        return _EXIT_ERROR
    except _NothingTyped:
        print("Nothing was typed, so nothing was changed.", file=sys.stderr)
        return _EXIT_ERROR
    except EOFError:
        print("A terminal is needed to answer this command's question.", file=sys.stderr)
        return _EXIT_ERROR
    except APIError as exc:
        message = await _not_found_message(services, args) if exc.status == 404 else None
        if exc.status == 403 and exc.code == "forbidden":
            message = await _waiting_message(services, args)
        print(message or failed_line("Vault request failed", vault_failure_reason(exc)), file=sys.stderr)
        if key_change_of(exc) is KeyChange.SENT and getattr(args, "vault", None):
            print("It is not known whether the vault key was changed. "
                  f"{IF_KEY_NOT_CHANGED.format(vault=terminal_safe(args.vault))}", file=sys.stderr)
        return _EXIT_ERROR
    except Exception as exc:  # avoid server/local exception text leaking secret material
        print(_not_an_item_id(args, exc)
              or failed_line("Vault operation failed", vault_failure_reason(exc)), file=sys.stderr)
        return _EXIT_ERROR
    finally:
        _say_key_changes_due(services, getattr(args, "vault", None))
        _say_lost_answers(services)
        try:
            # Somebody who cancelled is not made to wait for anything more.
            if not isinstance(sys.exc_info()[1], (KeyboardInterrupt, asyncio.CancelledError)):
                await _after_command(services)
        finally:
            await _close(services)
    return _EXIT_OK


def handle_vault_command(args: argparse.Namespace) -> int:
    """Run a parsed vault command and return a process exit code."""
    if platform_support.vault_unsupported():
        return refuse_unsupported_platform(bool(getattr(args, "json", False)))
    if args.vault_command == "start-over":
        # It reports every outcome itself, in text or as one JSON object.
        return vault_start_over.run_to_exit(args, _services)
    try:
        return _run(_handle(args))
    except StoppedAtQuestion as exc:
        return stopped(str(exc) or _STOPPED_AFTER.get(args.vault_command, NOTHING_CHANGED))


# Where "nothing was changed" could be untrue at a question of the command.
_STOPPED_AFTER = {
    # Access that needs no question is given while the run goes on.
    "grants": "Stopped. Nothing more was changed.",
    # Host keys may have been recorded before the question.
    "auto-bind": "Stopped. Nothing was bound.",
}


def refuse_unsupported_platform(json_output: bool) -> int:
    """Say that the vault can't work here; shared with the other commands that need it."""
    if json_output:
        print(json.dumps({
            "error": platform_support.VAULT_UNSUPPORTED_MESSAGE,
            "code": platform_support.VAULT_UNSUPPORTED_CODE,
        }))
    print(platform_support.VAULT_UNSUPPORTED_MESSAGE, file=sys.stderr)
    return _EXIT_ERROR
