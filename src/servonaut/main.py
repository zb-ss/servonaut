#!/usr/bin/env python3
"""Servonaut — Interactive TUI for managing AWS EC2 SSH connections."""
from __future__ import annotations

import argparse
import asyncio
import io
import logging
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

# Forwarded variables that reached this process as empty strings and were
# removed before any SDK could read them. Filled by _prune_empty_env() at the
# top of _main(); reported by _setup_logging() once a handler exists.
_PRUNED_ENV_NAMES: tuple[str, ...] = ()


def _prune_empty_env() -> None:
    """Drop empty forwarded environment variables before dispatching."""
    global _PRUNED_ENV_NAMES
    from servonaut.mcp.installer import prune_empty_forwarded_env
    _PRUNED_ENV_NAMES = prune_empty_forwarded_env()


def _setup_logging(debug: bool = False, *, mcp: bool = False) -> Path | None:
    """Configure logging to a size-rotated file (and optionally stderr).

    Args:
        debug: If True, also log to stderr and use DEBUG level.
        mcp: Suppress the optional file-log startup warning for MCP.

    Returns:
        Path to the active log file, if available.
    """
    from servonaut.utils.logging_setup import configure_rotating_log

    log_file = configure_rotating_log(
        Path.home() / '.servonaut' / 'logs', debug=debug, warn_on_failure=not mcp,
    )
    if log_file is not None:
        logging.getLogger(__name__).info("Servonaut started — log: %s", log_file)
    if _PRUNED_ENV_NAMES:
        logging.getLogger(__name__).info(
            "Ignoring empty environment variables: %s", ", ".join(_PRUNED_ENV_NAMES)
        )
    return log_file


def _run_update() -> None:
    """Check for updates and run upgrade from CLI."""
    from servonaut.runtime import detect_runtime
    from servonaut.services.update_service import UpdateService
    from servonaut.updates.apt import (
        APT_UPGRADE_COMMAND,
        is_apt_probe_candidate,
        refresh_apt_status,
    )

    runtime = detect_runtime()
    if is_apt_probe_candidate(runtime):
        apt_status = refresh_apt_status(runtime)
        if apt_status.managed:
            print(f"Current version: {runtime.product_version}")
            print("Updates are managed by apt.")
            if apt_status.suite_display:
                print(f"Release channel: {apt_status.suite_display} (set in your APT source)")
            print("To update now, run:")
            print(f"  {APT_UPGRADE_COMMAND}")
            return

    svc = UpdateService(runtime)
    print(f"Current version: {svc.current_version}")
    print("Checking for updates...")

    latest = svc.check_for_update()
    if not latest:
        if svc.update_status or svc.update_guidance:
            print(svc.update_status or svc.update_guidance)
            return
        print("Already up to date!")
        return

    print(f"New version available: {latest}")
    print(f"Install method: {svc.detect_install_method()}")
    command = svc.get_upgrade_command()
    if command is not None:
        pinned = svc.prerelease_target()
        limit = f" (limited to servonaut=={pinned})" if pinned else ""
        print(f"Running: {' '.join(command)}{limit}")
    elif svc.runtime.is_frozen:
        print("Downloading and verifying the update...")

    # run_upgrade explains itself when this runtime cannot update in place.
    success, message = asyncio.run(svc.run_upgrade())
    print(f"\n{message}")
    if not success:
        raise SystemExit(1)


def _desktop_exec_argument(argument: str) -> str:
    """Encode one argument using the Desktop Entry ``Exec`` grammar.

    Desktop entries are not shell commands: single quotes have no special
    meaning, and percent signs introduce field codes.  Quote each complete
    argument and apply the Desktop Entry escaping rules instead.
    """
    if "\x00" in argument:
        raise ValueError("Desktop entry arguments cannot contain null bytes.")
    escaped = (
        argument.replace("\\", "\\\\\\\\")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
        .replace('"', r'\\"')
        .replace("`", r"\\`")
        .replace("$", "\\\\$")
        .replace("%", "%%")
    )
    return f'"{escaped}"'


def _desktop_exec(argv: Sequence[str]) -> str:
    """Build a spec-compliant desktop-entry command line from argv."""
    if not argv:
        raise ValueError("Desktop entry command is empty.")
    if "=" in argv[0]:
        raise ValueError("Desktop entry executable cannot contain '='.")
    return " ".join(_desktop_exec_argument(argument) for argument in argv)


_DESKTOP_STRING_ESCAPES = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}


def _desktop_exec_argv(value: str) -> list[str]:
    """Decode a desktop-entry ``Exec`` value back into argv; the inverse of ``_desktop_exec``.

    The value is first a desktop-entry string (``\\\\``, ``\\s``, ``\\n``... escapes),
    then a space-separated command line in which a double-quoted argument
    escapes the double quote, backtick, dollar sign and backslash with a
    backslash, and finally ``%%`` stands for a literal percent sign.

    Raises:
        ValueError: The command line has an unterminated quote.
    """
    unescaped = re.sub(
        r"\\(.)",
        lambda match: _DESKTOP_STRING_ESCAPES.get(match.group(1), "\\" + match.group(1)),
        value,
    )
    return [argument.replace("%%", "%") for argument in _split_desktop_command(unescaped)]


def _split_desktop_command(command: str) -> list[str]:
    """Split a desktop-entry command line into its arguments."""
    arguments: list[str] = []
    current: list[str] = []
    in_argument = quoted = False
    index = 0
    while index < len(command):
        character = command[index]
        index += 1
        if quoted:
            if character == "\\" and index < len(command) and command[index] in '"`$\\':
                current.append(command[index])
                index += 1
            elif character == '"':
                quoted = False
            else:
                current.append(character)
        elif character == '"':
            quoted = in_argument = True
        elif character in " \t":
            if in_argument:
                arguments.append("".join(current))
                current, in_argument = [], False
        else:
            current.append(character)
            in_argument = True
    if quoted:
        raise ValueError("Desktop entry command has an unterminated quote.")
    if in_argument:
        arguments.append("".join(current))
    return arguments


def _write_macos_command_helper(path: Path, argv: Sequence[str]) -> None:
    """Write an executable POSIX-shell helper that preserves argv boundaries."""
    if not argv:
        raise ValueError("macOS launcher command is empty.")
    path.write_text(f"#!/bin/sh\nexec {shlex.join(argv)}\n", encoding="utf-8")
    path.chmod(0o755)


def _write_macos_launcher(path: Path, helper_name: str) -> None:
    """Write a bundle-relative launcher that asks Terminal to open a helper."""
    path.write_text(
        "#!/bin/sh\n"
        'script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)\n'
        f'exec open -a Terminal "$script_dir/{helper_name}"\n',
        encoding="utf-8",
    )
    path.chmod(0o755)


# Each prefix must take the app argv as separate arguments: xfce4-terminal's
# ``-e`` expects a single command string, so it uses ``-x`` instead.
_TERMINAL_PREFIXES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("kitty", ("kitty", "-e")),
    ("alacritty", ("alacritty", "-e")),
    ("gnome-terminal", ("gnome-terminal", "--")),
    ("konsole", ("konsole", "-e")),
    ("xfce4-terminal", ("xfce4-terminal", "-x")),
    ("xterm", ("xterm", "-e")),
)
# The shortcuts --install-desktop writes are named apart from the packaged
# desktop app: its Linux launcher is dev.servonaut.Servonaut.desktop, which a
# user launcher of the same file name would hide, and its macOS bundle is
# Servonaut.app with the identifier dev.servonaut.desktop.
_TERMINAL_LAUNCHER_FILE = "dev.servonaut.Servonaut.Terminal.desktop"
_TERMINAL_LAUNCHER_MARKER = "X-Servonaut-Launcher=terminal"
_TERMINAL_LAUNCHER_COMMENT = "Server Manager — SSH, SCP, AI Analysis, and more"
_MACOS_TERMINAL_BUNDLE = "Servonaut Terminal.app"
_MACOS_TERMINAL_NAME = "Servonaut Terminal"
_MACOS_TERMINAL_IDENTIFIER = "dev.servonaut.terminal"
_MACOS_TERMINAL_EXECUTABLE = "ServonautTerminal"
_MACOS_COMMAND_HELPER = "Servonaut.command"
# Earlier versions wrote the shortcuts under the desktop app's names.
_LEGACY_LINUX_LAUNCHER_FILE = "servonaut.desktop"
_LEGACY_TERMINAL_PREFIXES = frozenset(
    {prefix for _name, prefix in _TERMINAL_PREFIXES} | {("xfce4-terminal", "-e")}
)
_LEGACY_MACOS_BUNDLE = "Servonaut.app"
_LEGACY_MACOS_IDENTIFIER = "com.servonaut.app"
_LEGACY_MACOS_EXECUTABLE = "Contents/MacOS/Servonaut"
_LEGACY_MACOS_FILES = (
    "Contents/MacOS/Servonaut.command",
    _LEGACY_MACOS_EXECUTABLE,
    "Contents/Info.plist",
)
_LEGACY_MACOS_DIRECTORIES = ("Contents/MacOS", "Contents")


def _linux_applications_dir() -> Path:
    return Path.home() / ".local" / "share" / "applications"


def _macos_applications_dir() -> Path:
    return Path.home() / "Applications"


def _terminal_launcher_entry(desktop_exec: str) -> str:
    """The desktop entry of the Linux launcher that opens the TUI in a terminal."""
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Servonaut (terminal)\n"
        f"Comment={_TERMINAL_LAUNCHER_COMMENT}\n"
        f"Exec={desktop_exec}\n"
        "Icon=utilities-terminal\n"
        "Terminal=false\n"
        # Not TerminalEmulator: that category offers an entry as the default terminal.
        "Categories=System;\n"
        "Keywords=ssh;server;aws;ec2;\n"
        f"{_TERMINAL_LAUNCHER_MARKER}\n"
    )


def _is_generated_linux_launcher(path: Path) -> bool:
    """Whether *path* is a terminal launcher ``--install-desktop`` wrote.

    It carries the marker key, or, from earlier versions, their Comment line
    and an Exec line that runs servonaut in one of their terminals.
    """
    import stat

    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return False
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return False
    if _TERMINAL_LAUNCHER_MARKER in lines:
        return True
    if f"Comment={_TERMINAL_LAUNCHER_COMMENT}" not in lines:
        return False
    commands = [line.removeprefix("Exec=") for line in lines if line.startswith("Exec=")]
    return len(commands) == 1 and _runs_servonaut_in_a_terminal(commands[0])


def _runs_servonaut_in_a_terminal(command: str) -> bool:
    """Whether a desktop-entry command runs servonaut behind a known terminal prefix."""
    try:
        argv = shlex.split(command)
    except ValueError:
        return False
    return tuple(argv[:2]) in _LEGACY_TERMINAL_PREFIXES and any(
        "servonaut" in Path(argument).name for argument in argv[2:]
    )


def _is_generated_macos_shortcut(bundle: Path) -> bool:
    """Whether *bundle* is the terminal shortcut an earlier ``--install-desktop`` wrote.

    Those versions gave it the identifier com.servonaut.app and wrote nothing
    into it but its Info.plist, a launcher asking Terminal to open servonaut
    and, later, that launcher's command helper.
    """
    import plistlib
    from xml.parsers.expat import ExpatError

    entries = _macos_bundle_entries(bundle)
    if entries is None or not entries <= {*_LEGACY_MACOS_FILES, *_LEGACY_MACOS_DIRECTORIES}:
        return False
    try:
        info = plistlib.loads((bundle / "Contents" / "Info.plist").read_bytes())
        launcher = (bundle / _LEGACY_MACOS_EXECUTABLE).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, ValueError, ExpatError):
        return False
    return (
        isinstance(info, dict)
        and info.get("CFBundleIdentifier") == _LEGACY_MACOS_IDENTIFIER
        and info.get("CFBundleExecutable") == Path(_LEGACY_MACOS_EXECUTABLE).name
        and "open -a Terminal" in launcher
    )


def _macos_bundle_entries(bundle: Path) -> set[str] | None:
    """Everything under the directory *bundle*, relative to it; None if a link is involved."""
    if bundle.is_symlink() or not bundle.is_dir():
        return None
    entries: set[str] = set()
    for directory, subdirectories, files in os.walk(bundle):
        for name in (*subdirectories, *files):
            path = Path(directory) / name
            if path.is_symlink():
                return None
            entries.add(path.relative_to(bundle).as_posix())
    return entries


def _remove_legacy_linux_launcher(path: Path) -> None:
    """Remove the terminal launcher earlier versions wrote under the desktop app's name."""
    if not (path.exists() or path.is_symlink()):
        return
    if not _is_generated_linux_launcher(path):
        print(f"Left {path} unchanged: servonaut --install-desktop did not create it.")
        return
    try:
        path.unlink()
    except OSError as exc:
        print(f"Could not remove the previous terminal launcher {path}: {exc}")
        return
    print(f"Removed the previous terminal launcher {path}, which had the desktop app's name.")


def _remove_legacy_macos_shortcut(bundle: Path) -> None:
    """Remove the terminal shortcut earlier versions wrote as ~/Applications/Servonaut.app."""
    if not (bundle.exists() or bundle.is_symlink()):
        return
    if not _is_generated_macos_shortcut(bundle):
        print(f"Left {bundle} unchanged: servonaut --install-desktop did not create it.")
        return
    try:
        for name in _LEGACY_MACOS_FILES:
            (bundle / name).unlink(missing_ok=True)
        for name in _LEGACY_MACOS_DIRECTORIES:
            (bundle / name).rmdir()
        bundle.rmdir()
    except OSError as exc:
        print(f"Could not remove the previous terminal shortcut {bundle}: {exc}")
        return
    print(f"Removed the previous terminal shortcut {bundle}, which had the desktop app's name.")


def _generated_legacy_shortcut(os_type: str) -> Path | None:
    """The terminal shortcut an earlier ``--install-desktop`` left, if any."""
    if os_type == "linux":
        launcher = _linux_applications_dir() / _LEGACY_LINUX_LAUNCHER_FILE
        return launcher if _is_generated_linux_launcher(launcher) else None
    if os_type == "darwin":
        bundle = _macos_applications_dir() / _LEGACY_MACOS_BUNDLE
        return bundle if _is_generated_macos_shortcut(bundle) else None
    return None


def _install_linux_terminal_launcher(app_argv: Sequence[str]) -> None:
    """Write the launcher that opens the TUI in the first terminal found."""
    import shutil

    terminal_argv = next(
        (prefix for name, prefix in _TERMINAL_PREFIXES if shutil.which(name)), None
    )
    if terminal_argv is None:
        print("Error: No supported terminal emulator found.")
        return
    try:
        desktop_exec = _desktop_exec([*terminal_argv, *app_argv])
    except ValueError as exc:
        print(f"Error: could not create a desktop launcher: {exc}")
        return

    desktop_dir = _linux_applications_dir()
    desktop_dir.mkdir(parents=True, exist_ok=True)
    desktop_file = desktop_dir / _TERMINAL_LAUNCHER_FILE
    desktop_file.write_text(_terminal_launcher_entry(desktop_exec), encoding="utf-8")
    desktop_file.chmod(0o755)
    print(f"Terminal launcher created: {desktop_file}")
    print("Servonaut (terminal) should now appear in your application launcher.")
    _remove_legacy_linux_launcher(desktop_dir / _LEGACY_LINUX_LAUNCHER_FILE)


def _install_macos_terminal_shortcut(app_argv: Sequence[str]) -> None:
    """Write the app bundle that opens the TUI in Terminal."""
    import plistlib

    applications = _macos_applications_dir()
    bundle = applications / _MACOS_TERMINAL_BUNDLE
    app_dir = bundle / "Contents" / "MacOS"
    app_dir.mkdir(parents=True, exist_ok=True)

    command_helper = app_dir / _MACOS_COMMAND_HELPER
    _write_macos_command_helper(command_helper, app_argv)
    _write_macos_launcher(app_dir / _MACOS_TERMINAL_EXECUTABLE, command_helper.name)
    info = {
        "CFBundleDisplayName": _MACOS_TERMINAL_NAME,
        "CFBundleExecutable": _MACOS_TERMINAL_EXECUTABLE,
        "CFBundleIdentifier": _MACOS_TERMINAL_IDENTIFIER,
        "CFBundleName": _MACOS_TERMINAL_NAME,
        "CFBundlePackageType": "APPL",
        "CFBundleVersion": "1.0",
    }
    (bundle / "Contents" / "Info.plist").write_bytes(plistlib.dumps(info))
    print(f"App bundle created: {bundle}")
    print(f"{_MACOS_TERMINAL_NAME} should now appear in ~/Applications and Spotlight.")
    _remove_legacy_macos_shortcut(applications / _LEGACY_MACOS_BUNDLE)


@dataclass(frozen=True)
class ShortcutRepair:
    """A terminal shortcut whose Servonaut command was gone, and what became of it."""

    path: Path
    # None once the shortcut opens the running install; otherwise why not.
    error: str | None = None


def repair_terminal_shortcuts(app_argv: Sequence[str]) -> list[ShortcutRepair]:
    """Repoint the terminal shortcuts ``--install-desktop`` wrote whose command is gone.

    Only shortcuts Servonaut recognises as its own are read, and only their
    command changes. Working shortcuts, even ones that open another install,
    are left as they are.

    Args:
        app_argv: The validated command that opens the running install's TUI.
    """
    from servonaut.utils.platform_utils import get_os

    os_type = get_os()
    if os_type == "linux":
        return _repair_linux_launchers(app_argv)
    if os_type == "darwin":
        return _repair_macos_shortcuts(app_argv)
    return []


def _repair_linux_launchers(app_argv: Sequence[str]) -> list[ShortcutRepair]:
    repairs: list[ShortcutRepair] = []
    for name in (_TERMINAL_LAUNCHER_FILE, _LEGACY_LINUX_LAUNCHER_FILE):
        path = _linux_applications_dir() / name
        if not _is_generated_linux_launcher(path):
            continue
        repair = _repair_linux_launcher(path, app_argv)
        if repair is not None:
            repairs.append(repair)
    return repairs


def _repair_linux_launcher(path: Path, app_argv: Sequence[str]) -> ShortcutRepair | None:
    """Repoint one generated launcher if its terminal runs a command that is gone."""
    from servonaut.mcp.registration_repair import is_command_missing

    try:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    except (OSError, UnicodeDecodeError):
        return None
    exec_lines = [index for index, line in enumerate(lines) if line.startswith("Exec=")]
    if len(exec_lines) != 1:
        return None
    line = lines[exec_lines[0]]
    try:
        argv = _desktop_exec_argv(line.removeprefix("Exec=").rstrip("\r\n"))
    except ValueError:
        return None
    terminal = tuple(argv[:2])
    if len(argv) < 3 or terminal not in _LEGACY_TERMINAL_PREFIXES:
        return None
    if not is_command_missing(argv[2]):
        return None
    terminal = _available_terminal_prefix(terminal)
    if terminal is None:
        return ShortcutRepair(path, "no supported terminal emulator found")
    ending = line[len(line.rstrip("\r\n")):]
    try:
        lines[exec_lines[0]] = f"Exec={_desktop_exec([*terminal, *app_argv])}{ending}"
        path.write_text("".join(lines), encoding="utf-8")
    except (OSError, ValueError) as exc:
        return ShortcutRepair(path, str(exc))
    return ShortcutRepair(path)


def _available_terminal_prefix(current: tuple[str, ...]) -> tuple[str, ...] | None:
    """Keep the launcher's terminal while it is installed, else the first one found."""
    import shutil

    if shutil.which(current[0]):
        return current
    return next(
        (prefix for name, prefix in _TERMINAL_PREFIXES if shutil.which(name)), None
    )


def _repair_macos_shortcuts(app_argv: Sequence[str]) -> list[ShortcutRepair]:
    from servonaut.mcp.registration_repair import is_command_missing

    repairs: list[ShortcutRepair] = []
    applications = _macos_applications_dir()
    for bundle in (applications / _MACOS_TERMINAL_BUNDLE, applications / _LEGACY_MACOS_BUNDLE):
        if not _is_repairable_macos_shortcut(bundle):
            continue
        helper = bundle / "Contents" / "MacOS" / _MACOS_COMMAND_HELPER
        argv = _macos_helper_argv(helper)
        if not argv or not is_command_missing(argv[0]):
            continue
        try:
            _write_macos_command_helper(helper, app_argv)
        except (OSError, ValueError) as exc:
            repairs.append(ShortcutRepair(bundle, str(exc)))
            continue
        repairs.append(ShortcutRepair(bundle))
    return repairs


def _is_repairable_macos_shortcut(bundle: Path) -> bool:
    """Whether *bundle* is a terminal shortcut ``--install-desktop`` wrote."""
    import plistlib
    from xml.parsers.expat import ExpatError

    if bundle.name == _LEGACY_MACOS_BUNDLE:
        return _is_generated_macos_shortcut(bundle)
    if bundle.is_symlink() or not bundle.is_dir():
        return False
    try:
        info = plistlib.loads((bundle / "Contents" / "Info.plist").read_bytes())
    except (OSError, ValueError, ExpatError):
        return False
    return isinstance(info, dict) and info.get("CFBundleIdentifier") == _MACOS_TERMINAL_IDENTIFIER


def _macos_helper_argv(helper: Path) -> list[str] | None:
    """The command a ``_write_macos_command_helper`` script runs, if it is one."""
    if helper.is_symlink() or not helper.is_file():
        return None
    try:
        lines = helper.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    if len(lines) != 2 or lines[0] != "#!/bin/sh" or not lines[1].startswith("exec "):
        return None
    try:
        return shlex.split(lines[1].removeprefix("exec ")) or None
    except ValueError:
        return None


def _install_desktop() -> None:
    """Create a shortcut that opens the TUI in a terminal, for the current OS."""
    from servonaut.runtime import (
        DistributionKind,
        RuntimeCapabilityError,
        detect_runtime,
        validate_launch_argv,
    )
    from servonaut.utils.platform_utils import get_os

    runtime = detect_runtime()
    os_type = get_os()
    if runtime.kind is DistributionKind.PACKAGED_DESKTOP:
        print("This packaged desktop build already provides its GUI launcher.")
        legacy = _generated_legacy_shortcut(os_type)
        if legacy is not None:
            print(
                f"An older Servonaut terminal shortcut is at {legacy}; "
                "delete it if you no longer use it."
            )
        return
    try:
        app_argv = validate_launch_argv(runtime.current_app_argv(), runtime=runtime)
    except RuntimeCapabilityError as exc:
        print(f"Error: could not validate the Servonaut launch command: {exc}")
        return

    if os_type == "linux":
        _install_linux_terminal_launcher(app_argv)
    elif os_type == "darwin":
        _install_macos_terminal_shortcut(app_argv)
    else:
        print(f"Desktop shortcuts not yet supported on {os_type}.")
        print(f"You can launch Servonaut with: {shlex.join(app_argv)}")


# Exit status of `servonaut connect` once the server rejects the relay's
# credentials (session expired or revoked). Distinct from the generic 1 so a
# service manager can be told not to restart a listener that cannot sign in.
RELAY_EXIT_SESSION_EXPIRED = 4
# Exit status of `servonaut connect` when the server refuses this client version (426).
RELAY_EXIT_UPDATE_REQUIRED = 5


def _relay_session_expired_message(uses_env_token: bool) -> str:
    """Explain why the relay stopped and how to bring it back."""
    restart = (
        "then start the relay again with `servonaut connect` "
        "(or `servonaut connect --bg` to run it in the background)."
    )
    if uses_env_token:
        return (
            "Relay stopped: the server rejected SERVONAUT_RELAY_TOKEN "
            f"(expired or revoked). Set a valid token, {restart}"
        )
    return (
        "Relay stopped: your Servonaut session has expired or was revoked. "
        f"Run `servonaut login`, {restart}"
    )


def _print_waiting_ca_job(notice) -> None:
    """Tell the person running ``connect`` that SSH CA jobs wait for them.

    A job changes a host's sshd configuration, so it never runs from the
    relay: it needs the typed host-name confirmation of ``servonaut ca``.
    """
    print(notice["message"], flush=True)


def _report_relay_session_expired(uses_env_token: bool) -> None:
    """Report a rejected session where both run modes can see it.

    The foreground listener prints to the terminal. A ``--bg`` listener
    runs with its output discarded, so the same text also goes to the relay
    lifecycle log and the application log.
    """
    from servonaut.utils.relay_log import log_relay_event

    message = _relay_session_expired_message(uses_env_token)
    print(message, flush=True)
    logging.getLogger(__name__).error(message)
    log_relay_event("session_expired", mode="bg", message=message)


def _relay_url_preflight(relay_cfg) -> str:
    """Check every URL a relay listener will send tokens to; return the API base.

    Runs once the config manager has loaded the secrets env file. The API base
    serves session refresh, AI tool results and the relay URL defaults, and the
    listener sends the bearer to ``relay.base_url`` and the Mercure token to
    ``relay.mercure_url``. An empty relay URL is derived later from the checked
    API base. On a refused value this prints an error naming the variable or
    config key (never the URL, which could carry credentials) and exits 1,
    before anything is printed, saved, spawned or sent.
    """
    from servonaut.services.auth_service import _api_base
    from servonaut.utils.endpoints import (
        RELAY_BASE_URL_KEY,
        RELAY_MERCURE_URL_KEY,
        EndpointOverrideError,
        validate_endpoint_url,
    )

    try:
        api_base = _api_base()
        for key, url in (
            (RELAY_BASE_URL_KEY, relay_cfg.base_url),
            (RELAY_MERCURE_URL_KEY, relay_cfg.mercure_url),
        ):
            if url:
                validate_endpoint_url(url, source=key)
    except EndpointOverrideError as exc:
        print(f"Error: {exc}")
        sys.exit(1)
    return api_base


def _relay_vault_runtime(api_client, auth_service, config, ssh_service, connection_service):
    """The relay's vault runtime, or None where the vault can't work."""
    from servonaut.services.vault import platform_support

    if platform_support.vault_unsupported():
        logging.getLogger(__name__).info(platform_support.VAULT_UNSUPPORTED_MESSAGE)
        return None
    from servonaut.services.bw_ssh_config_service import BwSshConfigService
    from servonaut.services.ssh_ref_resolver import SshRefResolver
    from servonaut.services.vault.background import unlock_vault_for_startup
    from servonaut.services.vault.command_service import VaultCommandService

    runtime = VaultCommandService(
        api_client, auth_service, config,
        ssh_service=ssh_service, connection_service=connection_service,
    )
    runtime.ssh_ref_resolver = SshRefResolver(
        BwSshConfigService(api_client), runtime.teams, ssh_service,
        vault_runtime=runtime,
    )
    unlock_vault_for_startup(runtime)
    runtime.set_enrollment_requested_callback(_print_waiting_ca_job)
    return runtime


async def _run_relay(listener, vault_runtime, team_policy, load_config=None) -> None:
    """Run *listener* with its vault runtime, keeping the teams' agent rules fresh
    and the installed connectors looked after."""
    from servonaut.connectors import upkeep
    from servonaut.services.team_policy_refresh import kept_fresh
    from servonaut.services.vault.background import run_relay_with_vault

    async with kept_fresh(team_policy), upkeep.kept_up(load_config):
        await run_relay_with_vault(listener, vault_runtime)


def _effective_auto_approve(value) -> str:
    """The tier a headless listener applies: an unset or invalid value is read-only."""
    tier = value.strip().lower() if isinstance(value, str) else ""
    return tier if tier in ("readonly", "standard", "dangerous") else "readonly"


def _relay_run_foreground() -> None:
    """Run the relay listener in the foreground.

    Blocks until interrupted. If the server rejects the session, the
    listener stops, the reason is reported, and the process exits with
    :data:`RELAY_EXIT_SESSION_EXPIRED`. ``connect --bg`` runs this same
    path in a detached process.

    Guarded by :class:`RelayLock` so a TUI in-process listener and this
    foreground listener cannot both talk to Mercure at the same time.
    """
    import asyncio

    from servonaut.config.manager import ConfigManager
    from servonaut.runtime import detect_runtime
    from servonaut.services.accounts.headless import (
        account_labels, build_account_registry, usable_providers,
    )
    from servonaut.services.ssh_service import SSHService
    from servonaut.services.connection_service import ConnectionService
    from servonaut.services.scp_service import SCPService
    from servonaut.services.custom_server_service import CustomServerService
    from servonaut.services.relay_executors import RelayExecutors
    from servonaut.services.relay_listener import RelayListener
    from servonaut.services.relay_lock import (
        RelayAlreadyActiveError, RelayLock, RelayLockUnavailableError,
    )
    from servonaut.utils.relay_log import log_relay_event

    runtime = detect_runtime()
    from servonaut.services.client_identity import configure_client_identity

    configure_client_identity(kind="relay", runtime=runtime)
    from servonaut.runtime import is_linux_packaged_desktop

    if is_linux_packaged_desktop(runtime):
        from servonaut.updates.apt import warm_apt_status_in_background

        warm_apt_status_in_background(runtime)
    lock_path = runtime.data_root / "relay.lock"
    # Headless service init (same pattern as MCP server)
    config_manager = ConfigManager()
    config = config_manager.get()
    relay_cfg = config.relay

    api_base = _relay_url_preflight(relay_cfg)

    auth_token = os.environ.get('SERVONAUT_RELAY_TOKEN', '')
    user_id = os.environ.get('SERVONAUT_USER_ID', '')

    # The stored OAuth session (`servonaut login`) is the primary auth
    # source; the env-var pair is the legacy/CI override and wins when
    # BOTH are set. The session is also what enables AI tool execution —
    # tool results POST to the API with the bearer.
    auth_service = None
    try:
        from servonaut.services.auth_service import AuthService
        candidate = AuthService()
        if candidate.is_authenticated:
            auth_service = candidate
    except Exception as exc:
        logging.getLogger(__name__).debug(
            "AuthService unavailable for relay: %s", exc,
        )

    uses_env_token = bool(auth_token and user_id)
    token_source = auth_token  # str (legacy) or callable (OAuth session)
    refresh_callback = None
    # Without a probe (env-token mode) a rejected heartbeat is final.
    session_alive = None
    if not uses_env_token:
        if auth_service is None:
            print(
                "Error: no Servonaut session found. Run `servonaut login` "
                "first, or set both SERVONAUT_RELAY_TOKEN and "
                "SERVONAUT_USER_ID."
            )
            sys.exit(1)
        from servonaut.services.relay_manager import _extract_user_id
        token_source = lambda: auth_service.access_token  # noqa: E731
        refresh_callback = auth_service.refresh_token
        # A failed refresh ends the relay only once the session is really
        # gone; a transient failure leaves it authenticated and retrying.
        session_alive = lambda: auth_service.is_authenticated  # noqa: E731
        user_id = _extract_user_id(auth_service) or ''
        if not user_id:
            print(
                "Error: could not determine your user id from the stored "
                "session. Re-run `servonaut login`."
            )
            sys.exit(1)

    # Auto-fill relay URLs from the API base if missing (same logic the TUI
    # runs at mount), so a bg listener launched before the user has ever
    # opened the TUI doesn't dead-end on a config block they never edited.
    if not relay_cfg.base_url or not relay_cfg.mercure_url:
        from servonaut.services.relay_manager import derive_relay_urls
        from servonaut.utils.endpoints import RELAY_BASE_URL_KEY, RELAY_MERCURE_URL_KEY
        try:
            derived_base, derived_mercure = derive_relay_urls(api_base)
        except ValueError:
            print("Error: cannot derive relay URLs from SERVONAUT_API_URL.")
            sys.exit(1)
        # Only these derived values are printed: they come from the checked
        # API base. A value the user set is never echoed.
        filled = []
        if not relay_cfg.base_url:
            relay_cfg.base_url = derived_base
            filled.append(f"{RELAY_BASE_URL_KEY}={derived_base}")
        if not relay_cfg.mercure_url:
            relay_cfg.mercure_url = derived_mercure
            filled.append(f"{RELAY_MERCURE_URL_KEY}={derived_mercure}")
        try:
            config_manager.save(config)
        except Exception as exc:
            print(f"Error: failed to persist relay URLs to config.json: {exc}")
            sys.exit(1)
        print(f"Auto-populated {' '.join(filled)}")

    try:
        lock = RelayLock(mode="bg", path=lock_path).acquire()
    except RelayAlreadyActiveError as e:
        owner = e.owner
        if owner.mode == "tui":
            print(
                "A TUI session is already holding the relay connection "
                f"(PID {owner.pid}). Close the TUI first, or use "
                "'servonaut connect --force-bg' to detach it."
            )
        else:
            print(
                f"Another relay listener is already active "
                f"(mode={owner.mode}, PID={owner.pid}). Close it first."
            )
        sys.exit(2)
    except RelayLockUnavailableError as e:
        print(
            f"Could not open the relay lock ({e.strerror}). "
            "Check the permissions of the Servonaut data directory."
        )
        sys.exit(1)

    # Every provider account: relay commands and AI tool calls can target
    # the servers of any of them.
    accounts = build_account_registry(config_manager)
    custom_server_service = CustomServerService(config_manager)
    ssh_service = SSHService(config_manager)
    connection_service = ConnectionService(config_manager)
    scp_service = SCPService(
        ssh_config=config.ssh,
        transfer_timeout_seconds=config.mcp.transfer_timeout_seconds,
    )

    executors = RelayExecutors(
        config_manager, accounts.default_service('aws'), custom_server_service,
        ssh_service, connection_service, scp_service, accounts=accounts,
    )

    # AI chat tool executor — lets headless sessions answer tool calls the
    # hosted AI dispatches on /cli/{uid}/ai-tool-calls. Needs the OAuth
    # session (tool results POST to the API); in env-token-only mode it
    # stays disabled and tool dispatches time out server-side as before.
    ai_tool_executor = None
    probe_bridge = None
    vault_runtime = None
    # Fetches the teams' agent rules for this relay (set once signed in).
    team_policy = None
    ai_tool_note = "disabled (run `servonaut login` to enable)"
    if auth_service is not None:
        try:
            from servonaut.services.api_client import APIClient
            from servonaut.services.ai_tool_bridge import AIToolBridge
            from servonaut.services.ip_ban_service import IPBanService
            from servonaut.services.relay_tool_executor import (
                RelayAIToolExecutor, build_headless_confirm,
            )
            from servonaut.services.relay_listener import build_probe_confirm
            from servonaut.mcp.audit import AuditTrail
            from servonaut.mcp.server import build_headless_tools

            api_client = APIClient(auth_service)
            vault_runtime = _relay_vault_runtime(
                api_client, auth_service, config, ssh_service, connection_service,
            )
            executors.set_vault_runtime(vault_runtime)
            mcp_audit = AuditTrail(config.mcp.audit_path)
            headless_tools = build_headless_tools(
                config_manager, accounts=accounts, vault_runtime=vault_runtime,
            )
            team_policy = headless_tools.team_policy
            executors.set_team_policy(team_policy)
            executors.set_memory_service(getattr(headless_tools, "_memory_service", None))
            ip_ban_service = IPBanService(config_manager, accounts=accounts)

            bridge = AIToolBridge(
                api_client=api_client,
                relay_executors=executors,
                mcp_audit=mcp_audit,
                confirm_callback=build_headless_confirm(config_manager),
                auth_service=auth_service,
                servonaut_tools=headless_tools,
                ip_ban_service=ip_ban_service,
                audit_origin="relay",
                readonly_commands=lambda: (
                    config_manager.get().ai_provider.readonly_command_allowlist
                ),
            )
            ai_tool_executor = RelayAIToolExecutor(bridge)
            # Separate bridge for proactive-monitoring probes: fixed
            # probe policy (readonly + in-DB introspection, never a
            # prompt) regardless of relay.ai_tool_auto_approve, and
            # audit rows tagged source="proactive". Results POST to the
            # command-result route (the listener owns that).
            probe_bridge = AIToolBridge(
                api_client=api_client,
                relay_executors=executors,
                mcp_audit=mcp_audit,
                confirm_callback=build_probe_confirm(),
                auth_service=auth_service,
                servonaut_tools=headless_tools,
                ip_ban_service=ip_ban_service,
                audit_source="proactive",
                audit_origin="proactive",
            )
            ai_tool_note = (
                f"enabled (auto-approve up to: "
                f"{_effective_auto_approve(config.relay.ai_tool_auto_approve)})"
            )
        except ImportError as exc:
            ai_tool_note = f"disabled (missing dependency: {exc})"
        except Exception as exc:
            ai_tool_note = f"disabled (init failed: {exc})"
            logging.getLogger(__name__).exception(
                "AI tool executor init failed",
            )

    session_expired = False
    update_required = False

    async def on_session_expired() -> None:
        # The server rejected the credentials. Say so and stop, rather than
        # idle on a subscription the server will no longer serve.
        nonlocal session_expired
        session_expired = True
        _report_relay_session_expired(uses_env_token)
        listener.stop()

    async def on_update_required(message: str) -> None:
        # The server refused this client version (HTTP 426). Log once and stop
        # without retrying.
        nonlocal update_required
        update_required = True
        print(message, file=sys.stderr)
        listener.stop()

    listener = RelayListener(
        executors=executors,
        base_url=relay_cfg.base_url,
        mercure_url=relay_cfg.mercure_url,
        auth_token=token_source,
        user_id=user_id,
        heartbeat_interval=relay_cfg.heartbeat_interval,
        heartbeat_rejection_alert_after=relay_cfg.heartbeat_rejection_alert_after,
        on_session_expired=on_session_expired,
        on_update_required=on_update_required,
        refresh_callback=refresh_callback,
        session_alive=session_alive,
        ai_tool_executor=ai_tool_executor,
        probe_bridge=probe_bridge,
        # Read on every handshake and heartbeat.
        providers_configured=lambda: usable_providers(accounts),
        accounts=lambda: account_labels(accounts),
        vault_event_handler=(
            vault_runtime.handle_event if vault_runtime is not None else None
        ),
    )

    print(f"Starting Servonaut relay listener (user: {user_id})")
    print(f"  Hub: {relay_cfg.mercure_url}")
    print(f"  API: {relay_cfg.base_url}")
    print(f"  AI chat tools: {ai_tool_note}")
    print("Press Ctrl+C to stop.")
    log_relay_event("starting", mode="bg", client_id=listener.client_id)

    try:
        asyncio.run(_run_relay(
            listener, vault_runtime, team_policy, config_manager.get,
        ))
    finally:
        reason = (
            "update_required"
            if update_required
            else "session_expired" if session_expired else "shutdown"
        )
        log_relay_event(
            "stopped", mode="bg",
            reason=reason,
        )
        lock.release()
    if update_required:
        sys.exit(RELAY_EXIT_UPDATE_REQUIRED)
    if session_expired:
        sys.exit(RELAY_EXIT_SESSION_EXPIRED)


def _relay_paths(runtime) -> tuple[Path, Path, Path]:
    """Return the relay PID, lock, and control paths owned by one runtime."""
    data_root = runtime.data_root
    return (
        data_root / "relay.pid",
        data_root / "relay.lock",
        data_root / "relay-control.json",
    )


def _read_background_pid(pid_path: Path) -> int | None:
    """Read a positive PID from an advisory background-listener record."""
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    return pid if pid > 0 else None


def _relay_start_background(runtime=None) -> None:
    """Launch a verified runtime command as a detached relay listener."""
    from servonaut.runtime import (
        RuntimeCapabilityError,
        validate_launch_argv,
    )
    from servonaut.services.process_control import is_process_alive, spawn_detached
    from servonaut.services.relay_control import configured_control_timeout_seconds
    from servonaut.services.relay_lock import active_owner, is_active_owner

    if runtime is None:
        from servonaut.runtime import detect_runtime

        runtime = detect_runtime()

    # The detached child runs the same check, but its output goes nowhere:
    # refuse here so a bad URL is reported instead of a PID that exits at once.
    from servonaut.config.manager import ConfigManager
    _relay_url_preflight(ConfigManager().get().relay)

    pid_path, lock_path, _ = _relay_paths(runtime)
    owner = active_owner(lock_path)
    if owner is not None:
        if owner.mode == "tui" and is_process_alive(owner.pid):
            print(
                "A TUI session is already holding the relay connection "
                f"(PID {owner.pid}). Use 'servonaut connect --force-bg' to detach it."
            )
        elif owner.mode == "bg" and owner.pid is not None:
            print(
                f"Relay listener already running (PID {owner.pid}). "
                "Use 'servonaut connect --stop' first."
            )
        else:
            print("A relay lock is active; refusing to start another listener.")
        return

    if pid_path.exists():
        existing_pid = _read_background_pid(pid_path)
        if (
            existing_pid is not None
            and is_process_alive(existing_pid)
            and is_active_owner(existing_pid, "bg", lock_path)
        ):
            print(
                f"Relay listener already running (PID {existing_pid}). "
                "Use 'servonaut connect --stop' first."
            )
            return
        pid_path.unlink(missing_ok=True)

    try:
        command = validate_launch_argv(
            runtime.current_app_argv("connect"), runtime=runtime
        )
    except RuntimeCapabilityError as exc:
        print(f"Could not launch the relay listener: {exc}")
        raise SystemExit(1)
    try:
        pid_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"Could not prepare relay listener storage: {exc}")
        raise SystemExit(1)
    try:
        process = spawn_detached(command, cwd=runtime.data_root)
    except OSError as exc:
        print(f"Could not start relay listener: {exc}")
        raise SystemExit(1)
    try:
        pid_path.write_text(str(process.pid), encoding="utf-8")
    except OSError as exc:
        cleanup_error: OSError | subprocess.TimeoutExpired | None = None
        try:
            process.terminate()
            process.wait(timeout=configured_control_timeout_seconds())
        except subprocess.TimeoutExpired:
            try:
                process.kill()
                process.wait(timeout=configured_control_timeout_seconds())
            except (OSError, subprocess.TimeoutExpired) as kill_error:
                cleanup_error = kill_error
        except OSError as terminate_error:
            cleanup_error = terminate_error
        if cleanup_error is not None:
            print(f"Could not clean up unrecorded relay listener: {cleanup_error}")
        print(f"Could not record relay listener PID: {exc}")
        raise SystemExit(1)
    from servonaut.services.ssh_host_keys import home_relative

    print(f"Relay listener started in background (PID {process.pid})")
    print(f"PID file: {home_relative(str(pid_path))}")


def _relay_stop(runtime=None) -> bool:
    """Stop only a live background listener proven to own the active lock."""
    from servonaut.services.process_control import (
        is_process_alive,
        terminate_process,
        wait_for_process_exit,
    )
    from servonaut.services.relay_control import configured_control_timeout_seconds
    from servonaut.services.relay_lock import is_active_owner

    if runtime is None:
        from servonaut.runtime import detect_runtime

        runtime = detect_runtime()
    pid_path, lock_path, _ = _relay_paths(runtime)
    if not pid_path.exists():
        print("No relay listener PID file found. Is it running?")
        return True
    pid = _read_background_pid(pid_path)
    if pid is None:
        print("PID file contains invalid content — removing.")
        pid_path.unlink(missing_ok=True)
        return True
    if not is_process_alive(pid):
        print(f"Process {pid} not found — cleaning up stale PID file.")
        pid_path.unlink(missing_ok=True)
        return True
    if not is_active_owner(pid, "bg", lock_path):
        print("Relay lock ownership could not be confirmed; refusing to terminate PID.")
        return False
    try:
        terminate_process(pid)
    except OSError as exc:
        print(f"Error stopping relay listener: {exc}")
        return False
    if not wait_for_process_exit(pid, configured_control_timeout_seconds()):
        print(f"Relay listener (PID {pid}) did not stop before the bounded wait elapsed.")
        return False
    pid_path.unlink(missing_ok=True)
    print(f"Stopped relay listener (PID {pid})")
    return True


def _relay_status() -> None:
    """Show both the local process view and the backend's view of the listener.

    Local view: is the PID file there, is the process alive, what mode does the
    lock file claim (tui vs bg).
    Backend view: ``/api/cli/status`` — connected / last_heartbeat_at / client_ids.
    If the two disagree, print a divergence warning so the user knows heartbeats
    aren't actually landing.
    """
    from servonaut.runtime import detect_runtime
    from servonaut.services.process_control import is_process_alive
    from servonaut.services.relay_lock import active_owner

    # --- Local view ---------------------------------------------------------
    runtime = detect_runtime()
    pid_path, lock_path, _ = _relay_paths(runtime)
    owner = active_owner(lock_path)
    lock_alive = owner is not None and is_process_alive(owner.pid)
    pidfile_pid = None
    pidfile_alive = False
    if pid_path.exists():
        pidfile_pid = _read_background_pid(pid_path)
        pidfile_alive = pidfile_pid is not None and is_process_alive(pidfile_pid)

    local_running = lock_alive or pidfile_alive
    if owner is not None and owner.mode and lock_alive:
        local_summary = f"running (mode={owner.mode}, PID {owner.pid})"
    elif pidfile_alive:
        local_summary = f"running (bg, PID {pidfile_pid}; lock file empty)"
    elif pidfile_pid is not None:
        local_summary = f"not running (stale PID file, PID {pidfile_pid})"
    else:
        local_summary = "not running"
    print(f"Local view:   {local_summary}")

    # --- Backend view -------------------------------------------------------
    backend = _fetch_backend_status()
    if backend is None:
        print("Backend view: unavailable (not logged in or httpx missing).")
        return
    if "error" in backend:
        print(f"Backend view: error — {backend['error']}")
        return

    from servonaut.utils.formatting import format_time_ago

    connected = bool(backend.get("connected"))
    last_hb = backend.get("last_heartbeat_at")
    details = [f"last heartbeat {format_time_ago(str(last_hb))}" if last_hb else "no heartbeat yet"]
    clients = [str(client) for client in backend.get("client_ids") or []]
    if clients:
        details.append(f"listening: {', '.join(clients)}")
    print(f"Backend view: {'connected' if connected else 'disconnected'} ({'; '.join(details)})")

    if local_running and not connected:
        print(
            "WARNING: listener is running locally but the backend does not see "
            "it. Heartbeats may not be reaching Servonaut. Try "
            "'servonaut connect --reconnect'."
        )
    elif connected and not local_running:
        print(
            "NOTE: backend still reports a recent connection, but no local "
            "listener is running. This resolves in ~60s once the heartbeat "
            "TTL expires."
        )


def _fetch_backend_status():
    """Synchronously call /api/cli/status via the same MCP pipeline the agents use.

    Returns the parsed body dict, a dict with ``error`` on failure, or ``None``
    if we simply don't have credentials or httpx.
    """
    try:
        from servonaut.services.auth_service import AuthService
    except ImportError:
        return None

    auth = AuthService()
    if not auth.is_authenticated:
        return None

    try:
        from servonaut.mcp.tools import ServonautTools
        from servonaut.mcp.guards import CommandGuard
        from servonaut.mcp.audit import AuditTrail
        from servonaut.config.manager import ConfigManager
    except ImportError:
        return None

    import asyncio
    import json
    config_manager = ConfigManager()
    cfg = config_manager.get()
    tools = ServonautTools(
        config_manager=config_manager,
        aws_service=_NoopAws(),
        custom_server_service=_NoopCustom(),
        cache_service=_NoopCache(),
        ssh_service=None,
        connection_service=None,
        scp_service=None,
        guard=CommandGuard(cfg.mcp, config_manager),
        audit=AuditTrail(cfg.mcp.audit_path, default_origin="cli"),
        auth_service=auth,
        memory_service=None,
    )
    try:
        raw = asyncio.run(tools.relay_status())
        return json.loads(raw)
    except Exception as e:
        return {"error": str(e)}


class _NoopAws:  # helpers: the status call never touches these
    async def fetch_instances_cached(self):
        return []


class _NoopCustom:
    def list_as_instances(self):
        return []


class _NoopCache:
    pass


def _relay_force_bg() -> None:
    """Force-hand over the relay from an in-process TUI listener to a bg listener.

    An authenticated loopback control acknowledgement proves that the TUI
    stopped its listener and released the authoritative lock before spawning.
    """
    from servonaut.runtime import detect_runtime
    from servonaut.services.process_control import is_process_alive
    from servonaut.services.relay_control import request_relay_release
    from servonaut.services.relay_lock import active_owner

    runtime = detect_runtime()
    _, lock_path, record_path = _relay_paths(runtime)
    owner = active_owner(lock_path)
    if owner is not None and owner.mode == "tui":
        if not is_process_alive(owner.pid):
            print("The active TUI relay lock has no live owner; refusing handover.")
            raise SystemExit(3)
        response = asyncio.run(
            request_relay_release(record_path=record_path, lock_path=lock_path)
        )
        if not response.ok or not response.released:
            print(response.error or "TUI relay handover was not acknowledged.")
            raise SystemExit(3)
    _relay_start_background(runtime)


def _relay_reconnect() -> None:
    """Stop any running background listener and launch a fresh one.

    Why: `--status` only confirms the local process exists — it can't see a
    stale SSE socket that looks alive to the OS but the backend no longer sees
    traffic on. A simple stop+start is the least-astonishing recovery.
    """
    from servonaut.runtime import detect_runtime

    runtime = detect_runtime()
    if _relay_stop(runtime):
        _relay_start_background(runtime)


# ``--restore-backup`` given without a number: pick from a prompt.
_PROMPT_FOR_BACKUP = -1


def _backup_number(value: str) -> int:
    """argparse type for ``--restore-backup N``: a 1-based backup number."""
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError(
            f"expected a backup number from --list-backups (1 = newest), got {value!r}"
        )
    return number


def _format_backup_size(size: int) -> str:
    """Render a backup's size for the backup tables."""
    return f"{size} B" if size < 1024 else f"{size / 1024:.1f} KB"


def _list_backups_cli(config_path: Path | None = None) -> None:
    """Print the local config backup list and exit.

    Args:
        config_path: Config file given with ``--config``; None for the default.
    """
    from servonaut.config.manager import ConfigManager, describe_backup
    cm = ConfigManager(config_path)
    backups = cm.list_backups()
    if not backups:
        print("No local backups yet.")
        return
    print(f"{'#':>3}  {'Timestamp':<19}  {'Size':>8}  {'Kind':<16}  Path")
    print("-" * 88)
    for idx, entry in enumerate(backups, start=1):
        ts = entry['timestamp'].strftime("%Y-%m-%d %H:%M:%S")
        size_str = _format_backup_size(entry['size_bytes'])
        print(f"{idx:>3}  {ts:<19}  {size_str:>8}  {describe_backup(entry):<16}  {entry['path']}")


def _prompt_for_backup(backups: list) -> str:
    """Show the backups and read the user's choice ("" when they cancel)."""
    from servonaut.config.manager import describe_backup

    print("Available backups (newest first):")
    print(f"{'#':>3}  {'Timestamp':<19}  {'Size':>8}  Kind")
    print("-" * 50)
    for idx, entry in enumerate(backups, start=1):
        ts = entry['timestamp'].strftime("%Y-%m-%d %H:%M:%S")
        size_str = _format_backup_size(entry['size_bytes'])
        print(f"{idx:>3}  {ts:<19}  {size_str:>8}  {describe_backup(entry)}")
    try:
        return input("Enter number to restore (or Enter to cancel): ").strip()
    except EOFError:
        return ""


def _restore_backup_cli(index: int | None, config_path: Path | None = None) -> int:
    """Restore a local config backup by 1-based number; prompt when none is given.

    Args:
        index: Backup number from ``--list-backups`` (1 = newest).
        config_path: Config file given with ``--config``; None for the default.

    Returns:
        Process exit code: 0 once restored, 1 when nothing was restored.
    """
    from servonaut.config.manager import ConfigManager
    cm = ConfigManager(config_path)
    backups = cm.list_backups()
    if not backups:
        print("No local backups to restore.", file=sys.stderr)
        return 1

    if index is None or index == _PROMPT_FOR_BACKUP:
        choice = _prompt_for_backup(backups)
        if not choice:
            print("Cancelled; nothing was restored.", file=sys.stderr)
            return 1
        try:
            index = int(choice)
        except ValueError:
            print(
                f"Invalid choice {choice!r}: enter a number from 1 to {len(backups)}.",
                file=sys.stderr,
            )
            return 1

    if index < 1 or index > len(backups):
        count = f"{len(backups)} backup{'s' if len(backups) != 1 else ''}"
        print(
            f"No backup #{index}: there {'is' if len(backups) == 1 else 'are'} {count} "
            f"(1-{len(backups)}). Run 'servonaut --list-backups' to see them.",
            file=sys.stderr,
        )
        return 1

    entry = backups[index - 1]
    try:
        cm.restore_backup(entry['path'])
    except (OSError, ValueError) as exc:
        print(f"Restore failed: {exc}", file=sys.stderr)
        return 1
    print(f"Restored from {entry['path']}")
    print("Your previous config was backed up; launch Servonaut to continue.")
    return 0


def _run_connect(args: argparse.Namespace) -> None:
    """Handle the `connect` subcommand."""
    if args.stop:
        _relay_stop()
        return
    if args.status:
        _relay_status()
        return
    if args.reconnect:
        _relay_reconnect()
        return
    if getattr(args, "force_bg", False):
        _relay_force_bg()
        return
    if args.bg:
        _relay_start_background()
    else:
        _relay_run_foreground()


_TEXT_SUBCOMMANDS = frozenset({
    'ai', 'hetzner', 'secrets', 'vault', 'ca', 'ssh', 'servers', 'team',
    'db', 'memory', 'login', 'logout', 'connect', 'mcp', 'connector',
})


def _configure_stdio() -> None:
    """Ensure standard streams use UTF-8 encoding across all platforms.

    Changing only the encoding would reset each stream's error handler to
    ``strict``, so a lone surrogate from an undecodable file name could then
    kill the TUI's writer. Each stream keeps the handler it started with.
    """
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors=stream.errors)
            except (AttributeError, io.UnsupportedOperation, ValueError, OSError):
                continue


def main() -> None:
    """Entry point for the ``servonaut`` command.

    Thin wrapper that turns an unhandled Ctrl+C anywhere in the CLI into
    a one-line "Cancelled." and exit code 130 (128+SIGINT) instead of a
    traceback. Handlers that want a friendlier outcome catch
    KeyboardInterrupt themselves before it reaches this backstop.

    A refused endpoint override (``SERVONAUT_API_URL``, ``SERVONAUT_MCP_URL``
    and the like) that no handler reported becomes a one-line error naming
    the variable, with exit code 1. The URL is never printed.
    """
    from servonaut.cli.prompting import NOTHING_CHANGED, StoppedAtQuestion, stopped
    from servonaut.utils.endpoints import EndpointOverrideError

    _configure_stdio()
    streams = (sys.stdout, sys.stderr)
    try:
        _main()
    except StoppedAtQuestion as exc:
        sys.exit(stopped(str(exc) or NOTHING_CHANGED))
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        sys.exit(130)
    except EndpointOverrideError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    finally:
        sys.stdout, sys.stderr = streams


def _restart_tui_arguments(args: argparse.Namespace) -> list[str]:
    """Keep only options that define the next interactive TUI session."""
    preserved = []
    if args.config:
        preserved.extend(["--config", str(Path(args.config).absolute())])
    if args.demo:
        preserved.append("--demo")
    if args.debug:
        preserved.append("--debug")
    return preserved


def _main() -> None:
    """Parse arguments and dispatch to the selected command."""
    if sys.platform == "darwin" and len(sys.argv) == 3 and sys.argv[1] == "--_macos-install-update":
        from servonaut.runtime import detect_runtime
        from servonaut.updates.macos_install import run_helper

        raise SystemExit(run_helper(detect_runtime(), sys.argv[2]))
    if sys.argv[1:] == ["--_artifact-selftest"]:
        from servonaut.runtime import DistributionKind, detect_runtime

        runtime = detect_runtime()
        if (
            runtime.kind is DistributionKind.FROZEN_CLI
            and runtime.is_frozen
            and runtime.build_revision is not None
        ):
            from servonaut._artifact_selftest import run_artifact_selftest

            raise SystemExit(run_artifact_selftest(runtime))
    _prune_empty_env()
    parser = argparse.ArgumentParser(
        prog='servonaut',
        description='Servonaut — Interactive TUI for managing AWS EC2 SSH connections'
    )
    from servonaut import get_version
    parser.add_argument('--version', action='version',
                        version=f'servonaut {get_version()}')
    parser.add_argument('--debug', action='store_true',
                        help='Enable debug logging (also prints to stderr)')
    parser.add_argument('--config', type=str, default=None,
                        help='Config file for the TUI (default: ~/.servonaut/config.json); '
                             'other runtime files keep their usual location')
    parser.add_argument('--update', action='store_true',
                        help='Check for updates and upgrade if available')
    parser.add_argument('--install-desktop', action='store_true',
                        help='Create a desktop shortcut for your OS')
    parser.add_argument('--demo', action='store_true',
                        help='Demo mode: redact IPs, names, and identifiers for screenshots. '
                             'Toggle at runtime with Ctrl+Shift+D. See docs/demo-mode.md for details.')
    parser.add_argument('--mcp', action='store_true',
                        help='Start MCP server (stdio transport)')
    parser.add_argument('--mcp-install', type=str, nargs='?', const='claude',
                        metavar='TARGET',
                        help='Install MCP server into a coding agent '
                             '(claude, opencode, cursor, windsurf, vscode, '
                             'codex, agy, gemini, all)')
    parser.add_argument('--mcp-repair', action='store_true',
                        help='Repoint coding-agent MCP entries and the terminal shortcut '
                             'that still name a removed Servonaut install')
    parser.add_argument('--list-backups', action='store_true',
                        help='List local config backups and exit')
    parser.add_argument('--restore-backup', type=_backup_number, metavar='N', nargs='?',
                        const=_PROMPT_FOR_BACKUP,
                        help='Restore a local config backup by index (1=newest). '
                             'With no argument, prompts interactively. Exit codes: '
                             '0 restored, 1 nothing restored, 2 bad argument, '
                             '130 interrupted.')
    parser.add_argument('--ai-provider', type=str, default=None,
                        metavar='NAME',
                        help='Override AI provider for this process '
                             '(servonaut/openai/anthropic/ollama/gemini). '
                             'Bypasses ai.provider_preference; not persisted.')
    parser.add_argument('--no-tools', action='store_true',
                        help='Disable tool execution for AI chat '
                             '(sets allow_tools:false).')

    subparsers = parser.add_subparsers(dest='subcommand')
    connect_parser = subparsers.add_parser(
        'connect',
        help=('Keep your CLI online so AI agents and team-mates can dispatch '
              'MCP tool calls to this machine. Stays running until stopped; '
              'use --bg to detach.'),
    )
    connect_group = connect_parser.add_mutually_exclusive_group()
    connect_group.add_argument('--bg', action='store_true',
                               help='Run relay listener in the background')
    connect_group.add_argument('--stop', action='store_true',
                               help='Stop a background relay listener')
    connect_group.add_argument('--status', action='store_true',
                               help='Show local + backend view of the relay listener')
    connect_group.add_argument('--reconnect', action='store_true',
                               help='Stop a stale background listener (if any) and '
                                    'start a fresh one')
    connect_group.add_argument('--force-bg', dest='force_bg', action='store_true',
                               help=("Detach the TUI's in-process listener (if any) "
                                     'and start a background listener in its place'))

    # ---- memory subcommand ----
    memory_parser = subparsers.add_parser(
        'memory',
        help='Manage per-server memory (probe, show, pin, annotate, export, clear).',
    )
    memory_sub = memory_parser.add_subparsers(dest='memory_command')
    memory_sub.required = True

    # memory build
    mem_build = memory_sub.add_parser(
        'build',
        help='Probe and store server facts for an instance (or all instances with --all).',
    )
    mem_build.add_argument('instance', nargs='?', help='Instance name or ID.')
    mem_build.add_argument('--all', action='store_true',
                           help='Probe all known instances (up to 5 concurrent).')
    mem_build.add_argument('--modules', nargs='+', metavar='MODULE',
                           help='Specific modules to probe (default: all).')
    mem_build.add_argument('--json', action='store_true',
                           help='Output results as JSON.')

    # memory refresh
    mem_refresh = memory_sub.add_parser(
        'refresh',
        help='Re-probe all (or selected) modules for an instance. '
             'Always re-probes regardless of TTL freshness.',
    )
    mem_refresh.add_argument('instance', help='Instance name or ID.')
    mem_refresh.add_argument('--modules', nargs='+', metavar='MODULE',
                             help='Specific modules to refresh (default: all).')

    # memory show
    mem_show = memory_sub.add_parser(
        'show',
        help='Display stored memory for an instance.',
    )
    mem_show.add_argument('instance', help='Instance name or ID.')
    mem_show.add_argument('--format', choices=['summary', 'markdown', 'json'],
                          default='summary',
                          help='Output format (default: summary).')
    mem_show.add_argument('--stale', action='store_true',
                          help='With --format json: emit only stale modules. '
                               'With summary/markdown: same as full output (all modules shown).')
    mem_show.add_argument('--module', metavar='NAME',
                          help='Show a single named module only.')

    # memory export
    mem_export = memory_sub.add_parser(
        'export',
        help='Write the memory summary to a Markdown file.',
    )
    mem_export.add_argument('instance', help='Instance name or ID.')
    mem_export.add_argument('--out', metavar='PATH',
                            help='Output path (default: ~/.servonaut/memory/<provider>/<id>/summary.md).')

    # memory annotate
    mem_annotate = memory_sub.add_parser(
        'annotate',
        help='Open the annotations file for an instance in $VISUAL/$EDITOR/vi.',
    )
    mem_annotate.add_argument('instance', help='Instance name or ID.')

    # memory pin
    mem_pin = memory_sub.add_parser(
        'pin',
        help='Pin a declared value for a field in a memory module.',
    )
    mem_pin.add_argument('instance', help='Instance name or ID.')
    mem_pin.add_argument('dot_expr', metavar='module.field',
                         help='Dot-separated module and field, e.g. "os.arch".')
    mem_pin.add_argument('value', help='Value to pin.')

    # memory clear
    mem_clear = memory_sub.add_parser(
        'clear',
        help='Delete stored memory for an instance.',
    )
    mem_clear.add_argument('instance', help='Instance name or ID.')
    mem_clear.add_argument('--modules', nargs='+', metavar='MODULE',
                           help='Specific modules to clear (default: all).')
    mem_clear.add_argument('--all', action='store_true',
                           help='Clear all modules (same as omitting --modules).')

    # memory purge — wipes module files + index entries across the whole
    # store (or for one instance).  Distinct from `memory clear` which
    # only clears module data for one instance and leaves the index row.
    mem_purge = memory_sub.add_parser(
        'purge',
        help='Wipe locally-stored memory + index entries (irreversible).',
    )
    purge_target = mem_purge.add_mutually_exclusive_group(required=True)
    purge_target.add_argument(
        '--instance',
        metavar='ID_OR_NAME',
        help='Purge memory + index entry for this instance only.',
    )
    purge_target.add_argument(
        '--all', action='store_true',
        help='Purge memory + index for EVERY instance (use with care).',
    )
    mem_purge.add_argument(
        '--yes', '-y', action='store_true',
        help='Skip the typed-confirmation prompt.',
    )

    # memory pull
    mem_pull = memory_sub.add_parser(
        'pull',
        help='Pull annotations from Memory Sync server and write back to local store.',
    )
    mem_pull.add_argument('instance', help='Instance name or ID.')

    # memory reset-prompts — T11
    memory_sub.add_parser(
        'reset-prompts',
        help=(
            'Reset the first-connect memory-build prompt counter so the '
            'TUI banner re-appears after your next successful SSH connect.'
        ),
    )

    # memory move-key-to-vault
    mem_move = memory_sub.add_parser(
        'move-key-to-vault',
        help='Move your Memory Sync key (and config sync key) into your vault. Cannot be undone.',
    )
    mem_move.add_argument('--skip-config', action='store_true',
                          help='Move only the Memory Sync key.')
    mem_move.add_argument('--skip-memory', action='store_true',
                          help='Move only the config sync key.')
    mem_move.add_argument('--yes', action='store_true', help='Do not ask for confirmation.')
    mem_move.add_argument('--passphrase-stdin', action='store_true',
                          help='Read the Memory Sync passphrase from a line of stdin.')
    mem_move.add_argument('--recovery-key-stdin', action='store_true',
                          help='Read the identity recovery key from a line of stdin '
                               '(with both flags: recovery key first, passphrase second).')
    mem_move.add_argument('--json', action='store_true', help='Print the result as JSON.')

    # ---- ai subcommand ----
    from servonaut.cli.ai import add_ai_parser, handle_ai_command
    from servonaut.utils.terminal_output import protect_cli_output
    add_ai_parser(subparsers)

    # ---- hetzner subcommand ----
    from servonaut.cli.hetzner import add_hetzner_parser, handle_hetzner_command
    add_hetzner_parser(subparsers)

    # ---- secrets subcommand ----
    from servonaut.cli.secrets import add_secrets_parser, handle_secrets_command
    add_secrets_parser(subparsers)

    from servonaut.cli.vault import add_vault_parser, handle_vault_command
    from servonaut.cli.ca import add_ca_parser, handle_ca_command
    add_vault_parser(subparsers)
    add_ca_parser(subparsers)

    # ---- ssh subcommand (BW Password Manager SSH integration) ----
    from servonaut.cli.ssh import add_ssh_parser, handle_ssh_command
    add_ssh_parser(subparsers)

    # ---- servers subcommand (verify, etc.) ----
    from servonaut.cli.servers import add_servers_parser, handle_servers_command
    add_servers_parser(subparsers)

    # ---- team subcommand (agent rules, read-only) ----
    from servonaut.cli.team import add_team_parser, handle_team_command
    add_team_parser(subparsers)

    # ---- db subcommand (DB credential setup for db_processlist/db_top_queries) ----
    from servonaut.cli.db import add_db_parser
    add_db_parser(subparsers)

    # ---- theme subcommand (list, export and check colour themes) ----
    from servonaut.cli.theme import add_theme_parser, handle_theme_command
    add_theme_parser(subparsers)

    # ---- mcp subcommand (local MCP / agent activity audit logs) ----
    from servonaut.cli.mcp_audit import add_mcp_parser, handle_mcp_command
    add_mcp_parser(subparsers)

    # ---- login / logout subcommands (headless device-flow sign-in) ----
    from servonaut.cli.login import add_login_parser, add_logout_parser
    add_login_parser(subparsers)
    add_logout_parser(subparsers)

    # ---- connector subcommand (add a server provider from a folder) ----
    from servonaut.cli.connector import add_connector_parser
    add_connector_parser(subparsers)

    args = parser.parse_args()

    # Top-level --ai-provider / --no-tools flags propagate via env vars so
    # the chat-panel TUI (and any subcommand) reads them without a side
    # channel. ``setdefault`` ensures the user can pre-set these in their
    # shell environment without the CLI flags overriding them silently.
    if getattr(args, 'ai_provider', None):
        os.environ.setdefault('SERVONAUT_AI_PROVIDER', args.ai_provider)
    if getattr(args, 'no_tools', False):
        os.environ.setdefault('SERVONAUT_AI_NO_TOOLS', '1')

    if getattr(args, 'subcommand', None) in _TEXT_SUBCOMMANDS:
        # These commands only print text. The TUI and the MCP server own
        # the terminal or a protocol on stdout, so they are left alone.
        protect_cli_output()

    subcommand = getattr(args, 'subcommand', None)
    if subcommand in {
        'ai', 'hetzner', 'secrets', 'vault', 'ca', 'ssh',
        'servers', 'team', 'db', 'theme', 'memory', 'login', 'logout', 'mcp',
        'connector',
    }:
        from servonaut.runtime import detect_runtime
        from servonaut.services.client_identity import configure_client_identity

        try:
            cli_runtime = detect_runtime()
            configure_client_identity(
                kind="cli",
                runtime=cli_runtime,
                allow_lazy_apt_probe=True,
            )
        except Exception:  # noqa: BLE001 — fall back to version-only identity
            configure_client_identity(kind="cli", allow_lazy_apt_probe=False)

    if subcommand == 'ai':
        _setup_logging(debug=args.debug)
        sys.exit(handle_ai_command(args))

    if getattr(args, 'subcommand', None) == 'hetzner':
        _setup_logging(debug=args.debug)
        sys.exit(handle_hetzner_command(args))

    if getattr(args, 'subcommand', None) == 'secrets':
        _setup_logging(debug=args.debug)
        sys.exit(handle_secrets_command(args))

    if getattr(args, 'subcommand', None) == 'vault':
        _setup_logging(debug=args.debug)
        sys.exit(handle_vault_command(args))

    if getattr(args, 'subcommand', None) == 'ca':
        _setup_logging(debug=args.debug)
        sys.exit(handle_ca_command(args))

    if getattr(args, 'subcommand', None) == 'ssh':
        _setup_logging(debug=args.debug)
        sys.exit(handle_ssh_command(args))

    if getattr(args, 'subcommand', None) == 'servers':
        _setup_logging(debug=args.debug)
        sys.exit(handle_servers_command(args))

    if getattr(args, 'subcommand', None) == 'team':
        _setup_logging(debug=args.debug)
        sys.exit(handle_team_command(args))

    if getattr(args, 'subcommand', None) == 'db':
        _setup_logging(debug=args.debug)
        from servonaut.cli.db import handle_db_command
        sys.exit(handle_db_command(args))

    if getattr(args, 'subcommand', None) == 'theme':
        _setup_logging(debug=args.debug)
        sys.exit(handle_theme_command(args))

    if getattr(args, 'subcommand', None) == 'mcp':
        _setup_logging(debug=args.debug)
        sys.exit(handle_mcp_command(args))

    if getattr(args, 'subcommand', None) == 'connector':
        _setup_logging(debug=args.debug)
        from servonaut.cli.connector import handle_connector_command
        sys.exit(handle_connector_command(args))

    if getattr(args, 'subcommand', None) == 'memory':
        _setup_logging(debug=args.debug)
        from servonaut.cli.memory import run_memory
        sys.exit(run_memory(args))

    if getattr(args, 'subcommand', None) == 'login':
        _setup_logging(debug=args.debug)
        from servonaut.cli.login import handle_login_command
        sys.exit(handle_login_command(args))

    if getattr(args, 'subcommand', None) == 'logout':
        _setup_logging(debug=args.debug)
        from servonaut.cli.login import handle_logout_command
        sys.exit(handle_logout_command(args))

    if args.subcommand == 'connect':
        _setup_logging(debug=args.debug)
        _run_connect(args)
        return

    if args.update:
        # The command prints its own result; log records such as the cause of
        # a failed update request belong in the log file, not on stderr.
        _setup_logging(debug=args.debug)
        _run_update()
        return

    if args.install_desktop:
        _install_desktop()
        return

    if args.mcp_install:
        from servonaut.mcp.installer import install_mcp_server
        install_mcp_server(args.mcp_install)
        return

    if args.mcp_repair:
        from servonaut.mcp.registration_repair import run_repair_command
        raise SystemExit(run_repair_command())

    if args.mcp:
        import asyncio
        _setup_logging(debug=args.debug, mcp=True)
        from servonaut.utils.login_path import merge_login_path
        # The MCP client chose this PATH; only add what it lacks.
        merge_login_path(prefer_current=True)
        from servonaut.mcp.server import run_server
        asyncio.run(run_server())
        return

    backup_config = Path(args.config) if args.config else None
    if args.list_backups:
        _list_backups_cli(backup_config)
        return

    if args.restore_backup is not None:
        raise SystemExit(_restore_backup_cli(args.restore_backup, backup_config))

    _setup_logging(debug=args.debug)

    # Only the interactive screens are translated. The CLI, --mcp and relay stay
    # English on purpose: scripts, agents and audit logs read that text.
    # Screens translate text as they load, so this runs before the app import.
    from servonaut.i18n import install_configured_language
    install_configured_language(Path(args.config) if args.config else None)

    from servonaut.app import ServonautApp
    from servonaut.runtime import detect_runtime
    from servonaut.utils.native_stderr import redirect_native_stderr
    runtime_layout = detect_runtime()
    app = ServonautApp(
        config_path=Path(args.config) if args.config else None,
        runtime_layout=runtime_layout,
    )
    if args.demo:
        app.demo_mode = True
    # Native libraries (speech synthesis, PortAudio/ALSA) write straight
    # to fd 2 from C code, which Textual cannot capture — without this
    # their diagnostics scribble over the interface. Skipped under
    # --debug, where seeing everything on the terminal is the point.
    if args.debug:
        app.run()
    else:
        native_log = runtime_layout.data_root / "logs" / "native_stderr.log"
        with redirect_native_stderr(native_log):
            app.run()
    from servonaut.services.apt_runtime import APT_RESTART_EXIT_CODE, exec_apt_restart

    if getattr(app, "return_code", None) == APT_RESTART_EXIT_CODE:
        try:
            exec_apt_restart(runtime_layout.executable, _restart_tui_arguments(args))
        except (OSError, ValueError) as error:
            print(f"Servonaut could not restart: {error}", file=sys.stderr)
            raise SystemExit(1) from None

if __name__ == '__main__':
    main()
