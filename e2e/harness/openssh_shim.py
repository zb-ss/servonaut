"""Run the real OpenSSH ``ssh`` / ``scp`` against the suite's loopback servers.

Journeys that use :mod:`e2e.harness.sshd` replace the fake ``ssh`` and
``scp`` on the journey's PATH with a two-line script that runs::

    <python> -s openssh_shim.py <shim-dir> <tool> <real-tool> <real-ssh> <config> <root> [args...]

The shim records the call in ``<shim-dir>/argv.jsonl`` (the same log the
scripted fakes write) and then decides whether the call may run:

* The arguments are parsed exactly as OpenSSH parses them (clustered flags,
  options after the destination). The only config file allowed is the
  sandbox config; ``ssh -E`` (a log file) is allowed only inside the test
  root, ``-S`` (a control socket) is refused, and so are scp's local SFTP
  server (``-D``), its own ``-S``, its server modes and purely local copies.
* For ``ssh``, OpenSSH itself (``ssh -G``) reports the settings the call
  would use, command-line ``-o`` options included, with ``~`` and ``%d``
  already expanded. The host must be a loopback address (or be reached
  through jump hosts that are, each checked the same way); every file the
  settings name must be ``none``, ``/dev/null`` or inside the test root
  *<root>*; and nothing may run or load local code or reach an arbitrary agent
  (``PermitLocalCommand``, ``KnownHostsCommand``, ``PKCS11Provider``,
  ``SecurityKeyProvider``, ``ForwardAgent``, X11,
  ``ssh-keysign``, GSSAPI, DNS look-ups). A ProxyCommand must be a plain
  ``ssh ...`` command line, which PATH brings back through this shim; quoted
  words are allowed, and the only expansion is Servonaut's own ssh-log
  parameter (``SSH_LOG_EXPANSION``). Servonaut's own hop comes wrapped as
  ``/bin/sh -c '<command>'`` (``POSIX_WRAP``), and the command inside is
  checked the same way.
* ``scp`` is run with ``-S <shim-dir>/ssh``, so every connection it makes
  goes through the ``ssh`` checks above.

The shim then replaces itself with the real client, ``-F <config>`` first.
It refuses to run without the e2e guard (installed by ``child_site``), and it
is the only process that asks the guard to allow the real clients
(``allow_ssh_clients``), for exactly the programs and config named on its
own command line. Standard library only.
"""

from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import time
from typing import Any, Optional

REFUSED = 255
GUARD_MODULE = "_servonaut_e2e_netguard"
MAX_JUMP_DEPTH = 3

# Options refused on the command line, per client.
REFUSED_OPTIONS = {
    "ssh": {"S": "a control socket (-S)"},
    "scp": {
        "D": "a local SFTP server program (-D)",
        "S": "another ssh program (-S)",
        "d": "scp server mode (-d)",
        "f": "scp server mode (-f)",
        "t": "scp server mode (-t)",
    },
}
# ``ssh -G`` keys whose values are local files (several may be listed).
PATH_KEYS = (
    "identityfile",
    "certificatefile",
    "userknownhostsfile",
    "globalknownhostsfile",
    "controlpath",
    "revokedhostkeys",
)
# Settings that must have one of these values. A key ``ssh -G`` leaves out
# has its OpenSSH default, which is the safe value for each of these.
REQUIRED_SETTINGS = {
    "permitlocalcommand": {"no"},
    "knownhostscommand": {"none"},
    "pkcs11provider": {"none"},
    "securitykeyprovider": {"internal", "none"},
    "forwardagent": {"no"},
    "forwardx11": {"no"},
    "enablesshkeysign": {"no"},
    "gssapiauthentication": {"no"},
    "canonicalizehostname": {"false", "no"},
    "verifyhostkeydns": {"false", "no"},
    "gatewayports": {"no"},
}
_NO_FILE = {"none", "/dev/null"}
_VAULT_AGENT_DIRECTORY = (".servonaut", "vault", "tmp")
_VAULT_AGENT_SOCKET = re.compile(r"agent-\d+-[0-9a-f]{16}\.sock\Z")
_PUBLIC_KEY_PREFIXES = ("ssh-", "ecdsa-", "sk-")
# Characters that would make a ProxyCommand more than one plain command
# (outside quotes, and inside double quotes respectively).
_SHELL_METACHARACTERS = frozenset("$`;|&<>()\\!*?[]{}\n\r")
_DOUBLE_QUOTED_METACHARACTERS = frozenset("$`\\\n\r")
# The one expansion Servonaut's bastion hop uses: it logs to the parent's
# private ssh log when one is set. It becomes nothing or ``-E <path>`` (one
# double-quoted word), and that hop's ssh comes back through this shim, where
# the -E path is checked like any other.
SSH_LOG_EXPANSION = '${SERVONAUT_SSH_LOG:+-E "$SERVONAUT_SSH_LOG"}'
# Servonaut runs that hop with sh whatever the login shell: "/bin/sh -c" and
# one quoted word, which holds the command.
POSIX_WRAP = ["/bin/sh", "-c"]


def _record(shim_dir: str, tool: str, args: list[str], rule: str) -> None:
    entry = {
        "tool": tool,
        "argv": args,
        "cwd": os.getcwd(),
        "time": time.time(),
        "rule": rule,
        "sequence": time.monotonic_ns(),
    }
    with open(os.path.join(shim_dir, "argv.jsonl"), "a", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            handle.write(json.dumps(entry) + "\n")
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _refuse(message: str) -> int:
    sys.stderr.write(f"e2e: {message}\n")
    return REFUSED


# A host outside the sandbox stands for an unreachable one.
_NOT_LOOPBACK = "is not a loopback address"


def _log_unreachable(guard: Any, args: list[str], problem: str) -> None:
    """Write ssh's own message for an unreachable host to its log (``-E``).

    Real ssh writes its connection errors there instead of to stderr, and
    Servonaut tells ssh's failures from a remote command's by that log. The
    path was already checked to be inside the test root.
    """
    try:
        options, _operands = guard.parse_openssh_argv("ssh", args)
    except ValueError:
        return
    path = next((value for letter, value in options if letter == "E"), None)
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"ssh: connect to host port 22: Connection refused (e2e: {problem})\n")


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return host == "localhost"


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _log_roots(guard: Any, root: str) -> list[str]:
    """Where ssh may write its log (-E): the test root and this process's write roots.

    A QA sandbox with a long root gives its children a short temp directory
    outside that root (a private SSH agent's socket needs the room), and the
    product puts ssh's private log in the temp directory.
    """
    extra = os.environ.get(guard.ENV_WRITE_ROOTS, "")
    return [root, *(os.path.realpath(path) for path in extra.split(os.pathsep) if path)]


def _argv_problem(guard: Any, tool: str, args: list[str], config: str, root: str) -> str:
    """Why the command line itself is not allowed ("" when it is)."""
    try:
        options, operands = guard.parse_openssh_argv(tool, args)
    except ValueError as exc:
        return str(exc)
    for letter, value in options:
        if letter == "F" and value != config:
            return "only the sandbox ssh config may be used"
        if tool == "ssh" and letter == "E" and not (
            os.path.isabs(value)
            and any(_within(os.path.realpath(value), log_root) for log_root in _log_roots(guard, root))
        ):
            return f"a log file (-E) outside the test root ({value!r}) is not allowed"
        if letter in REFUSED_OPTIONS[tool]:
            return f"{REFUSED_OPTIONS[tool][letter]} is not allowed"
    # The product asks for usage with no arguments to learn protocol support.
    # With no operands the real client only prints help; it cannot copy.
    if tool == "scp" and args and not any(_is_remote_operand(o) for o in operands):
        return "scp needs a remote side (local copies are not allowed)"
    return ""


def _is_remote_operand(operand: str) -> bool:
    """scp's own rule: ``scp://...``, or a ``:`` before the first ``/``."""
    if operand.startswith("scp://"):
        return True
    if operand.startswith("["):
        return "]:" in operand.split("/", 1)[0]
    return ":" in operand.split("/", 1)[0]


# ---------------------------------------------------------------------------
# Effective settings (ssh -G)
# ---------------------------------------------------------------------------


def _effective(real_ssh: str, config: str, args: list[str]) -> Optional[dict[str, list[str]]]:
    """OpenSSH's own view of the settings *args* would use (``ssh -G``)."""
    result = subprocess.run(
        [real_ssh, "-F", config, "-G", *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if result.returncode != 0:
        return None
    settings: dict[str, list[str]] = {}
    for line in result.stdout.splitlines():
        key, _, value = line.partition(" ")
        settings.setdefault(key.lower(), []).append(value)
    return settings


def _first(settings: dict[str, list[str]], key: str, default: str = "none") -> str:
    return settings.get(key, [default])[0]


def _socket_roots(root: str) -> list[str]:
    """Where a shared connection's socket may be: the test root and this
    process's write roots. A QA sandbox with a long root has a short temp
    directory outside it, the only place such a socket fits."""
    extra = os.environ.get("SERVONAUT_E2E_WRITE_ROOTS", "")
    return [root, *(os.path.realpath(path) for path in extra.split(os.pathsep) if path)]


def _file_problem(settings: dict[str, list[str]], root: str) -> str:
    for key in PATH_KEYS:
        roots = _socket_roots(root) if key == "controlpath" else [root]
        for value in settings.get(key, []):
            for path in value.split():
                if path in _NO_FILE:
                    continue
                if not os.path.isabs(path) or not any(
                    _within(os.path.realpath(path), allowed) for allowed in roots
                ):
                    return f"{key} {path!r} is outside the test root"
    return ""


def _settings_problem(settings: dict[str, list[str]]) -> str:
    for key, allowed in REQUIRED_SETTINGS.items():
        values = settings.get(key)
        if values is not None and values[0].lower() not in allowed:
            return f"{key} {values[0]!r} is not allowed"
    return ""


def _vault_agent_problem(settings: dict[str, list[str]], root: str) -> str:
    """Validate the one private Vault agent the hermetic client may use.

    The agent owns private key material, so an expected-looking filename is
    insufficient. The socket and every custody-directory component are
    inspected with ``lstat`` before OpenSSH can connect.
    """
    agent = _first(settings, "identityagent")
    if agent.lower() == "none":
        return ""
    if not os.path.isabs(agent):
        return f"identityagent {agent!r} is not an absolute Vault agent socket"

    raw_home = os.environ.get("HOME", "")
    home = os.path.normpath(raw_home) if raw_home else ""
    if not home or not os.path.isabs(home) or home != os.path.realpath(home) or not _within(home, root):
        return "HOME is outside the hermetic test root"
    directory = os.path.join(home, *_VAULT_AGENT_DIRECTORY)
    candidate = os.path.normpath(agent)
    if candidate != agent or os.path.dirname(candidate) != directory:
        return f"identityagent {agent!r} is outside the Vault custody directory"
    if _VAULT_AGENT_SOCKET.fullmatch(os.path.basename(candidate)) is None:
        return f"identityagent {agent!r} is not a Vault agent socket"
    if os.path.realpath(candidate) != candidate:
        return f"identityagent {agent!r} contains a symbolic link"

    current = home
    try:
        for part in _VAULT_AGENT_DIRECTORY:
            current = os.path.join(current, part)
            info = os.lstat(current)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                return "Vault custody directory is not a real directory"
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return "Vault custody directory has unsafe ownership or permissions"
        socket = os.lstat(candidate)
    except OSError:
        return "Vault agent socket could not be inspected"
    if stat.S_ISLNK(socket.st_mode) or not stat.S_ISSOCK(socket.st_mode):
        return "identityagent is not an owned Unix socket"
    if socket.st_uid != os.getuid():
        return "identityagent is not owned by this user"
    return _public_identity_file_problem(settings)


def _public_identity_file_problem(settings: dict[str, list[str]]) -> str:
    """Require an agent-backed call to select only an existing public key file."""
    found_public_identity = False
    for value in settings.get("identityfile", []):
        for path in value.split():
            if path in _NO_FILE:
                continue
            try:
                info = os.lstat(path)
            except FileNotFoundError:
                # The sandbox's deliberate no-default identity cannot make an
                # agent offer a key from an ambient SSH configuration.
                continue
            except OSError:
                return f"identityfile {path!r} could not be inspected"
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                return "IdentityAgent requires a real public IdentityFile"
            try:
                with open(path, "r", encoding="ascii") as handle:
                    contents = handle.read(16384)
            except (OSError, UnicodeError):
                return "IdentityAgent requires a readable public IdentityFile"
            if not _is_public_identity(contents):
                return "IdentityAgent may only use a public IdentityFile"
            found_public_identity = True
    if not found_public_identity:
        return "IdentityAgent requires an existing public IdentityFile"
    return ""


def _is_public_identity(contents: str) -> bool:
    """Recognise a one-line OpenSSH public key without parsing private material."""
    lines = [line for line in contents.splitlines() if line.strip()]
    if len(lines) != 1:
        return False
    fields = lines[0].split(maxsplit=2)
    return len(fields) >= 2 and fields[0].startswith(_PUBLIC_KEY_PREFIXES) and bool(fields[1])


def _shell_syntax_problem(command: str) -> bool:
    """True if *command* is more to ``sh`` than quoted and unquoted words."""
    quote = ""
    for char in command:
        if quote == "'":
            if char == "'":
                quote = ""
            elif char in "\n\r":
                return True
        elif quote == '"':
            if char == '"':
                quote = ""
            elif char in _DOUBLE_QUOTED_METACHARACTERS:
                return True
        elif char in "'\"":
            quote = char
        elif char in _SHELL_METACHARACTERS:
            return True
    return bool(quote)  # an unterminated quote


def _posix_wrapped(command: str) -> str | None:
    """The command inside a ``/bin/sh -c '<command>'`` wrap, or None if it is not one."""
    # The wrap writes a backslash as "\\" (one backslash for sh and for fish);
    # that exact token is the only escape it may hold.
    if _shell_syntax_problem(command.replace('"\\\\"', "''")):
        return None
    words = shlex.split(command)
    if len(words) == 3 and words[:2] == POSIX_WRAP:
        return words[2]
    return None


def _proxy_command_problem(command: str) -> str:
    inner = _posix_wrapped(command)
    if inner is not None:
        command = inner
    command = command.replace(SSH_LOG_EXPANSION, "", 1)
    if _shell_syntax_problem(command):
        return "ProxyCommand may not use shell syntax"
    words = shlex.split(command)
    if words[:1] == ["exec"]:
        words = words[1:]
    # Servonaut's fail-closed proxy for commands bound to a shared connection:
    # it runs nothing and always fails.
    if words == ["false"]:
        return ""
    # A bare "ssh" is found on PATH, i.e. this shim again, and checked there.
    if words[:1] != ["ssh"]:
        return f"ProxyCommand {words[0] if words else ''!r} is not allowed"
    return ""


def _jump_hops(value: str) -> list[list[str]]:
    """``ssh`` arguments for each hop of a ProxyJump value (``[user@]host[:port],...``)."""
    hops = []
    for hop in value.split(","):
        hop = hop.strip().removeprefix("ssh://")
        user, _, rest = hop.rpartition("@")
        host, port = rest, ""
        if rest.startswith("["):
            host, _, tail = rest[1:].partition("]")
            port = tail[1:]
        elif rest.count(":") == 1:
            host, port = rest.split(":")
        hops.append((["-l", user] if user else []) + (["-p", port] if port else []) + [host])
    return hops


def _connection_problem(real_ssh: str, config: str, root: str, args: list[str],
                        depth: int = 0) -> str:
    """Why *args* could reach or touch something outside the sandbox ("" when not)."""
    settings = _effective(real_ssh, config, args)
    if settings is None:
        return "OpenSSH could not evaluate the connection"
    problem = (
        _file_problem(settings, root)
        or _settings_problem(settings)
        or _vault_agent_problem(settings, root)
    )
    if problem:
        return problem
    command = _first(settings, "proxycommand")
    if command != "none":
        return _proxy_command_problem(command)
    jump = _first(settings, "proxyjump")
    if jump != "none":
        # OpenSSH runs each hop with its own binary (not through PATH), so the
        # hops are checked here. The final destination is reached from the
        # last hop, which only forwards to loopback.
        if depth >= MAX_JUMP_DEPTH:
            return "too many jump hosts"
        for hop in _jump_hops(jump):
            problem = _connection_problem(real_ssh, config, root, hop, depth + 1)
            if problem:
                return f"jump host {hop[-1]!r}: {problem}"
        return ""
    host = _first(settings, "hostname", "")
    return "" if _is_loopback(host) else f"{host!r} {_NOT_LOOPBACK}"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    shim_dir, tool, real_tool, real_ssh, config, root = argv[1:7]
    args = argv[7:]
    _record(shim_dir, tool, args, "openssh")
    guard = sys.modules.get(GUARD_MODULE)
    if guard is None:
        return _refuse("the e2e guard is not installed in this process")
    guard.allow_ssh_clients({real_ssh: "ssh", real_tool: tool}, config)
    problem = _argv_problem(guard, tool, args, config, os.path.realpath(root))
    if not problem and tool == "ssh":
        problem = _connection_problem(real_ssh, config, os.path.realpath(root), args)
        if problem.endswith(_NOT_LOOPBACK):
            _log_unreachable(guard, args, problem)
    if problem:
        return _refuse(f"refused to connect: {problem}")
    extra = ["-S", os.path.join(shim_dir, "ssh")] if tool == "scp" else []
    sys.stdout.flush()
    sys.stderr.flush()
    os.execv(real_tool, [real_tool, "-F", config, *extra, *args])
    return REFUSED  # not reached


if __name__ == "__main__":
    sys.exit(main(sys.argv))
