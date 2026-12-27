"""Guard system for MCP server command safety."""
from __future__ import annotations

import re
import logging
import shlex
from typing import Callable, Dict, FrozenSet, List, Sequence, Tuple
from servonaut.utils.remote_shell import shell_quote

logger = logging.getLogger(__name__)

# The standard tier runs single read-only commands, optionally piped into
# other allowlisted commands. These sequences start a command substitution or
# end the command line, so they are refused anywhere in the string, including
# inside quotes.
_FORBIDDEN_SEQUENCES: Tuple[str, ...] = ("\n", "\r", "\x00", "`", "$(", "${")
_PIPE = "|"
_REPORTED_NAME_LIMIT = 64

# Options that turn an otherwise read-only allowlisted command into one that
# writes files, runs other programs or changes system state. They apply to the
# default allowlist; commands a user adds to the allowlist only get the
# operator checks.
_FIND_ACTIONS: FrozenSet[str] = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete",
    "-fprint", "-fprint0", "-fprintf", "-fls", "-rm",
})
# ``ip OBJECT [VERB ...]``: only these full verbs are accepted, because ip
# resolves abbreviated verbs itself (a one-letter verb can mean delete).
_IP_READ_VERBS: FrozenSet[str] = frozenset({"show", "list", "lst", "ls", "get", "help"})
# Global ip options that consume the next word as their value.
_IP_VALUE_OPTIONS: FrozenSet[str] = frozenset({
    "-f", "-family", "-n", "-netns", "-l", "-loops", "-rc", "-rcvbuf",
})
# Global ip options that only change what is displayed.
_IP_READ_OPTIONS: FrozenSet[str] = frozenset({
    "-4", "-6", "-0", "-B", "-M", "-s", "-stats", "-statistics", "-d", "-details",
    "-h", "-human", "-human-readable", "-iec", "-j", "-json", "-p", "-pretty",
    "-o", "-oneline", "-r", "-resolve", "-a", "-all", "-c", "-color", "-br",
    "-brief", "-t", "-timestamp", "-ts", "-tshort", "-N", "-Numeric", "-V",
    "-Version",
})
_IFCONFIG_READ_FLAGS: FrozenSet[str] = frozenset({"-a", "-s", "-v"})
_HOSTNAME_READ_FLAGS: FrozenSet[str] = frozenset({
    "-s", "--short", "-f", "--fqdn", "--long", "-d", "--domain",
    "-i", "--ip-address", "-I", "--all-ip-addresses", "-A", "--all-fqdns",
    "-a", "--alias", "-y", "--yp", "--nis", "-V", "--version", "-h", "--help",
})
_DATE_SET_OPERAND = re.compile(r"^[0-9.]{6,}$")


def _short_flags(arg: str) -> str:
    """Letters of a bundled short-option token such as ``-tK``, else ''."""
    if arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
        return arg[1:]
    return ""


def _long_option_matches(arg: str, name: str) -> bool:
    """GNU tools accept any unambiguous prefix of a long option (``--outp``)."""
    if not arg.startswith("--") or len(arg) <= 2:
        return False
    return name.startswith(arg.split("=", 1)[0])


def _has_option(args: Sequence[str], short: str, long: str) -> bool:
    return any(
        _long_option_matches(arg, long) or (short and short in _short_flags(arg))
        for arg in args
    )


def _find_reason(args: Sequence[str]) -> str:
    if any(arg in _FIND_ACTIONS for arg in args):
        return "find actions that run programs, delete or write files are not allowed"
    return ""


def _sort_reason(args: Sequence[str]) -> str:
    if _has_option(args, "o", "--output"):
        return "sort output files are not allowed"
    if _has_option(args, "", "--compress-program"):
        return "sort helper programs are not allowed"
    return ""


# What ``date`` accepts when it runs without asking: options that change how
# the time is shown, and at most one operand, the ``+FORMAT``.
_DATE_FLAG_LETTERS = frozenset("uRj")
_DATE_VALUE_LETTERS = frozenset("dr")
_DATE_PLAIN_LONG_OPTIONS: FrozenSet[str] = frozenset({
    "utc", "universal", "rfc-email", "rfc-2822", "debug", "resolution",
    "help", "version",
})
_DATE_VALUE_LONG_OPTIONS: FrozenSet[str] = frozenset({"date", "reference"})
_DATE_OPTIONAL_VALUE_LONG_OPTIONS: FrozenSet[str] = frozenset({"iso-8601", "rfc-3339"})
_DATE_REFUSED = "date may only print the time: display options and one +FORMAT are allowed"


def _date_scan(args: Sequence[str]) -> Tuple[str, int]:
    """``(reason, index of the +FORMAT operand)``; the index is -1 for none."""
    format_index = -1
    skip_value = False
    for index, arg in enumerate(args):
        if skip_value:
            skip_value = False
            if _DATE_SET_OPERAND.match(arg):
                return _DATE_REFUSED, -1
            continue
        if _DATE_SET_OPERAND.match(arg):
            return _DATE_REFUSED, -1
        if arg.startswith("--"):
            name, has_value, _ = arg[2:].partition("=")
            if name in _DATE_VALUE_LONG_OPTIONS:
                skip_value = not has_value
            elif not (
                name in _DATE_PLAIN_LONG_OPTIONS
                or name in _DATE_OPTIONAL_VALUE_LONG_OPTIONS
            ):
                return _DATE_REFUSED, -1
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            for position, letter in enumerate(letters):
                if letter in _DATE_FLAG_LETTERS:
                    continue
                if letter == "I":
                    break  # the rest of the word names the precision
                if letter in _DATE_VALUE_LETTERS:
                    skip_value = position == len(letters) - 1
                    break
                return _DATE_REFUSED, -1
        elif arg.startswith("+") and format_index < 0:
            format_index = index
        else:
            return _DATE_REFUSED, -1
    if skip_value:
        return _DATE_REFUSED, -1
    return "", format_index


def _date_reason(args: Sequence[str]) -> str:
    reason, _ = _date_scan(args)
    return reason


def _ss_reason(args: Sequence[str]) -> str:
    if _has_option(args, "K", "--kill"):
        return "closing sockets is not allowed"
    if _has_option(args, "D", "--diag"):
        return "writing socket dumps is not allowed"
    return ""


def _file_reason(args: Sequence[str]) -> str:
    if _has_option(args, "C", "--compile"):
        return "compiling magic files is not allowed"
    return ""


def _ping_reason(args: Sequence[str]) -> str:
    if any("f" in _short_flags(arg) for arg in args):
        return "flood ping is not allowed"
    return ""


def _ip_reason(args: Sequence[str]) -> str:
    words: List[str] = []
    skip_value = False
    for arg in args:
        if skip_value:
            skip_value = False
            continue
        if words or not arg.startswith("-"):
            words.append(arg)  # ip stops reading options at the object
            continue
        # ip reads ``--x`` as ``-x``, and accepts abbreviations of long options.
        option = arg[1:] if arg.startswith("--") and len(arg) > 2 else arg
        name = option.split("=", 1)[0]
        if name in _IP_VALUE_OPTIONS:
            skip_value = True
        elif name not in _IP_READ_OPTIONS:
            return "only ip display options are allowed"
    if len(words) >= 2 and words[1] not in _IP_READ_VERBS:
        return "only ip show, list and get are allowed"
    return ""


def _ifconfig_reason(args: Sequence[str]) -> str:
    operands = [arg for arg in args if arg not in _IFCONFIG_READ_FLAGS]
    if len(operands) > 1 or any(arg.startswith("-") for arg in operands):
        return "ifconfig may only show interfaces"
    return ""


def _hostname_reason(args: Sequence[str]) -> str:
    if any(arg not in _HOSTNAME_READ_FLAGS for arg in args):
        return "hostname may only print names and addresses"
    return ""


_ARGUMENT_RULES: Dict[str, Callable[[Sequence[str]], str]] = {
    "find": _find_reason,
    "sort": _sort_reason,
    "date": _date_reason,
    "ss": _ss_reason,
    "file": _file_reason,
    "ping": _ping_reason,
    "ip": _ip_reason,
    "ifconfig": _ifconfig_reason,
    "hostname": _hostname_reason,
}


# Tokens made only of these characters reach the remote shell unquoted, so
# paths, globs and a leading ``~`` keep working. Every other token is quoted.
_PLAIN_TOKEN = re.compile(r"^[A-Za-z0-9_@%+=:,./*?~\[\]-]+$")


def _tokenize(command: str) -> List[str]:
    """Split like a POSIX shell, keeping operators outside quotes as tokens."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


def _pipeline_segments(tokens: Sequence[str]) -> List[List[str]]:
    segments: List[List[str]] = [[]]
    for token in tokens:
        if token == _PIPE:
            segments.append([])
        else:
            segments[-1].append(token)
    return segments


def _unquoted_pipe_count(command: str) -> int:
    """How many ``|`` in *command* are outside quotes and not escaped."""
    count, quote, escaped = 0, "", False
    for char in command:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == _PIPE:
            count += 1
    return count


# A command that runs without asking runs only where the server's shell is
# known to be a POSIX shell (see ``check_readonly_command``): single quotes
# then keep every character of a word inert. ``!`` and the typographic quote
# characters stay refused, because some shells give them a meaning of their
# own inside quotes.
_SHELL_HISTORY_CHAR = "!"
# Why a read-only command asks when nothing says what the server's shell is.
UNKNOWN_SHELL_REASON = (
    "Servonaut does not know this server's shell yet; "
    "build its memory to let read-only commands run without asking"
)
# Entries below /proc/<anything>/ that lead out of the process's own files.
_PROC_PRIVATE_ENTRIES = frozenset({"root", "cwd", "task", "fd"})
# Streams below /proc that never end or hold kernel memory.
_PROC_STREAMS = frozenset({"kmsg", "kcore"})
# Per-process files that may be read for every process at once (/proc/*/NAME).
_PROC_PROCESS_FILES = frozenset({
    "status", "cmdline", "stat", "statm", "comm", "limits", "io", "schedstat",
    "smaps_rollup", "oom_score", "cgroup",
})
_TRAILING_FOLLOW_OPERAND = re.compile(r"^\+\d*[bcl]?[fF]$")


def _has_glob(part: str) -> bool:
    return bool(_GLOB_CHARS & set(part))


def _path_candidates(word: str) -> List[str]:
    """The strings of *word* that can name a path: the word, the value after
    ``=``, and in an option word everything from its first ``/`` (an option
    may carry its value attached, as in ``-Tvalue``)."""
    candidates = [word]
    if word.startswith("-") and "/" in word:
        candidates.append(word[word.index("/"):])
        if not word.startswith("--"):
            candidates.extend(word[start:] for start in range(2, len(word)) if "/" in word[start:])
    if "=" in word:
        candidates.append(word.split("=", 1)[1])
    return candidates


def _proc_path_is_special(rest: List[str]) -> bool:
    """*rest* are the components below /proc."""
    if rest[0] in _PROC_STREAMS:
        return True
    if _has_glob(rest[0]) and (
        rest[0] != "*" or len(rest) < 2 or rest[1] not in _PROC_PROCESS_FILES
    ):
        return True
    if len(rest) > 1:
        if rest[1] in _PROC_PRIVATE_ENTRIES:
            return True
        if _has_glob(rest[1]):
            return True
    return False


def _is_special_path(path: str) -> bool:
    """Is *path* one the read-only list does not read without asking?

    Paths with a ``..`` component or a ``~user`` start, anything under /dev,
    the entries of /proc that lead out of a process's own files, /proc streams,
    and globs that may expand to such a path.
    """
    parts = path.split("/")
    if ".." in parts:
        return True
    if any(part.startswith(".") and _has_glob(part) for part in parts):
        return True  # a pattern that starts with a dot can match ".."
    if any("**" in part for part in parts):
        return True  # some shells expand ** through every directory below
    if path.startswith("~") and path != "~" and not path.startswith("~/"):
        return True
    components = [part for part in parts if part not in ("", ".")]
    if not components or "/" not in path:
        return False
    first = components[0]
    if not path.startswith("/"):
        # Relative to a working directory that may be the root directory.
        return first in ("dev", "sys", "proc") or _has_glob(first)
    if _has_glob(first):
        return first != "*" or len(components) > 1
    if first == "dev":
        return True
    return first == "proc" and len(components) > 1 and _proc_path_is_special(components[1:])


_LOG_PATH_CHARS = re.compile(r"[A-Za-z0-9_./-]+")


def log_path_problem(path: object) -> str:
    """Why *path* may not be read as a log without asking, or ''.

    The rule every tool that reads a log file by a model-given path uses: an
    absolute path of letters, digits and ``_ . / -``, not one of the paths
    the read-only list leaves out.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return "the log path must be an absolute path"
    if not _LOG_PATH_CHARS.fullmatch(path):
        return "the log path may only hold letters, digits and _ . / -"
    if _is_special_path(path):
        return "this path is not read without asking"
    return ""


def _names_special_path(word: str) -> bool:
    return any(_is_special_path(candidate) for candidate in _path_candidates(word))


_GREP_REFUSED = "recursive reads and device reads are not allowed"


_GREP_DIRECTORY_ACTIONS = frozenset({"skip", "read"})


def _grep_unasked_reason(args: Sequence[str]) -> str:
    words = list(args)
    for index, arg in enumerate(words):
        if arg == "--":
            break
        following = words[index + 1] if index + 1 < len(words) else ""
        if arg.startswith("--"):
            name, has_value, value = arg.partition("=")
            if any(
                _long_option_matches(name, option)
                for option in ("--recursive", "--dereference-recursive", "--devices")
            ):
                return _GREP_REFUSED
            if "--directories".startswith(name) and len(name) > 2:
                if (value if has_value else following) not in _GREP_DIRECTORY_ACTIONS:
                    return _GREP_REFUSED
        elif arg.startswith("-") and len(arg) > 1:
            flags = _short_flags(arg)
            if {"r", "R", "D"} & set(flags):
                return _GREP_REFUSED
            if "d" in flags:
                attached = flags[flags.index("d") + 1:]
                if (attached or following) not in _GREP_DIRECTORY_ACTIONS:
                    return _GREP_REFUSED
    return ""


def _tail_unasked_reason(args: Sequence[str]) -> str:
    if any(
        _long_option_matches(arg, "--follow")
        or {"f", "F"} & set(_short_flags(arg))
        or _TRAILING_FOLLOW_OPERAND.match(arg)
        for arg in args
    ):
        return "following a file is not allowed"
    return ""


_UNBOUNDED = "commands that keep running are not allowed"


def _top_unasked_reason(args: Sequence[str]) -> str:
    counted = any(
        arg == "-n" or _long_option_matches(arg, "--iterations")
        or (arg.startswith("-") and not arg.startswith("--") and "n" in _short_flags(arg))
        for arg in args
    )
    return "" if counted else "top needs an iteration count (-n) to end by itself"


def _free_unasked_reason(args: Sequence[str]) -> str:
    repeating = any(
        _long_option_matches(arg, "--seconds") or _long_option_matches(arg, "--count")
        or {"s", "c"} & set(_short_flags(arg))
        for arg in args
    )
    return _UNBOUNDED if repeating else ""


def _netstat_unasked_reason(args: Sequence[str]) -> str:
    if any(
        _long_option_matches(arg, "--continuous") or {"c", "z", "w"} & set(_short_flags(arg))
        or arg.isdigit()
        for arg in args
    ):
        return _UNBOUNDED
    return ""


def _ss_unasked_reason(args: Sequence[str]) -> str:
    if any(_long_option_matches(arg, "--events") or "E" in _short_flags(arg) for arg in args):
        return _UNBOUNDED
    return ""


def _uname_unasked_reason(args: Sequence[str]) -> str:
    if any("S" in _short_flags(arg) for arg in args):
        return "uname may only print system facts"
    return ""


def _ip_unasked_reason(args: Sequence[str]) -> str:
    words = [arg for arg in args if not arg.startswith("-")]
    if any(len(word) >= 2 and "monitor".startswith(word) for word in words):
        return _UNBOUNDED
    return ""


_UNASKED_ARGUMENT_RULES: Dict[str, Callable[[Sequence[str]], str]] = {
    "grep": _grep_unasked_reason,
    "tail": _tail_unasked_reason,
    "top": _top_unasked_reason,
    "free": _free_unasked_reason,
    "netstat": _netstat_unasked_reason,
    "ss": _ss_unasked_reason,
    "uname": _uname_unasked_reason,
    "ip": _ip_unasked_reason,
}


def _unasked_word_reason(segment: Sequence[str]) -> str:
    """Why a command that would run without asking must ask, or ''."""
    command, args = segment[0], list(segment[1:])
    for word in [command] + args:
        if _SHELL_HISTORY_CHAR in word or any("\u2018" <= char <= "\u201f" for char in word):
            return "words that other shells treat specially are not allowed"
        if _names_special_path(word):
            return "this path is not read without asking"
    rule = _UNASKED_ARGUMENT_RULES.get(command)
    return rule(args) if rule else ""


def _is_operator(token: str) -> bool:
    return bool(token) and all(char in "();<>|&" for char in token)


def _reported(name: str) -> str:
    return name[:_REPORTED_NAME_LIMIT]


def _check_segment(
    segment: List[str], allowlist: Sequence[str], *, allow_sudo: bool = True,
) -> Tuple[bool, str]:
    if not segment:
        return False, "Empty pipeline segment is not allowed in standard mode"
    if segment[0] == "sudo" and not allow_sudo:
        return False, "sudo is not on the read-only command list"
    words = segment[1:] if segment[0] == "sudo" else segment
    if not words:
        return False, "sudo must be followed by an allowlisted command"
    if words[0].startswith("-"):
        return False, "sudo options are not allowed in standard mode"
    command, args = words[0], words[1:]
    if command not in allowlist:
        return False, f"Command '{_reported(command)}' not in allowlist for standard mode"
    rule = _ARGUMENT_RULES.get(command)
    reason = rule(args) if rule else ""
    if reason:
        return False, f"Not allowed in standard mode: {reason}"
    return True, "OK"


_GLOB_CHARS = frozenset("*?[")
# A glob may expand only when every result starts the same way, so it can
# never become an option or a bare operand of a command with argument rules.
_GLOB_ANCHORS = ("/", "./", "../", "~")


def _render_token(token: str, literal_globs: bool = False) -> str:
    if not _PLAIN_TOKEN.match(token):
        return shell_quote(token)
    if literal_globs and _GLOB_CHARS & set(token) and not token.startswith(_GLOB_ANCHORS):
        return shell_quote(token)
    return token


def _word_quoting(command: str) -> List[bool]:
    """One flag per word of *command*: was any part of it quoted or escaped?"""
    flags: List[bool] = []
    in_word = touched = escaped = False
    quote = ""

    def end() -> None:
        nonlocal in_word, touched
        if in_word:
            flags.append(touched)
        in_word = touched = False

    for char in command:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = in_word = touched = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
            in_word = touched = True
        elif char in " \t" or char == _PIPE:
            end()
        else:
            in_word = True
    end()
    return flags


def render_standard_command(command: str) -> str:
    """Rebuild an accepted standard-tier command from its checked tokens.

    A POSIX remote login shell then sees exactly the words that were checked:
    pipes between segments and literal arguments. A
    word the model quoted stays quoted when it holds a glob character, and a
    glob in a command with argument rules expands only behind a path anchor
    (a file name the shell expanded into an option would skip those rules).
    """
    tokens = _tokenize(command)
    words = [token for token in tokens if token != _PIPE]
    quoted = _word_quoting(command)
    if len(quoted) != len(words):
        quoted = [True] * len(words)  # cannot line them up: keep every glob literal
    was_quoted = iter(quoted)
    rendered = []
    for segment in _pipeline_segments(tokens):
        head = segment[1:] if segment and segment[0] == "sudo" else segment
        literal_globs = bool(head) and head[0] in _ARGUMENT_RULES
        parts = []
        for token in segment:
            if next(was_quoted):
                parts.append(shell_quote(token))
            else:
                parts.append(_render_token(token, literal_globs))
        rendered.append(" ".join(parts))
    return " | ".join(rendered)


def standard_command_names(command: str) -> List[str]:
    """The name each pipeline segment of *command* runs (after one ``sudo``).

    The names the standard tier checks against the allowlist; empty when
    the command cannot be split into words.
    """
    try:
        segments = _pipeline_segments(_tokenize(command))
    except ValueError:
        return []
    names = []
    for segment in segments:
        words = segment[1:] if segment and segment[0] == "sudo" else segment
        if words:
            names.append(words[0])
    return names


def check_standard_command(
    command: str, allowlist: Sequence[str], *, allow_sudo: bool = True,
    unasked: bool = False,
) -> Tuple[bool, str]:
    """Allow read-only allowlisted commands, optionally piped, and nothing else.

    With ``allow_sudo=False`` a segment that starts with ``sudo`` is refused.
    With ``unasked=True`` (a command that would run without asking the user)
    ``!``, paths that are not read without asking, and following a file are
    refused too.
    """
    if any(sequence in command for sequence in _FORBIDDEN_SEQUENCES):
        return False, "Command substitution and multiple lines are not allowed in standard mode"
    try:
        tokens = _tokenize(command)
    except ValueError:
        return False, "Command has unbalanced quotes"
    if not tokens:
        return False, "Empty command is not allowed"
    for token in tokens:
        if _is_operator(token) and token != _PIPE:
            return False, (
                "Only single pipes between allowlisted commands are allowed in standard mode; "
                "use the dangerous tier for command lists, redirects or subshells"
            )
    if tokens.count(_PIPE) != _unquoted_pipe_count(command):
        # A quoted or escaped ``|`` is a word, but the rebuilt command line
        # would turn it into a real pipe.
        return False, "A quoted or escaped pipe character is not allowed in standard mode"
    for segment in _pipeline_segments(tokens):
        allowed, reason = _check_segment(segment, allowlist, allow_sudo=allow_sudo)
        if not allowed:
            return False, reason
        if unasked:
            words = segment[1:] if segment[0] == "sudo" else segment
            extra = _unasked_word_reason(words)
            if extra:
                return False, f"Not allowed without asking: {extra}"
    return True, "OK"


class GuardLevel:
    READONLY = "readonly"
    STANDARD = "standard"
    DANGEROUS = "dangerous"


class CommandGuard:
    """Validates commands against guard level and blocklist/allowlist."""

    def __init__(self, config, config_manager=None) -> None:
        """config is MCPConfig instance. config_manager enables live config reload."""
        self._level = config.guard_level
        self._blocklist = [re.compile(p) for p in config.command_blocklist]
        self._allowlist = config.command_allowlist
        self._config_manager = config_manager

    @property
    def level(self) -> str:
        """The guard level this guard enforces."""
        return self._level

    @property
    def allowlist(self) -> List[str]:
        """The current command allowlist (re-read from config when live)."""
        return list(self._get_allowlist())

    @property
    def blocklist(self) -> List[str]:
        """The blocklist patterns, as configured."""
        return [pattern.pattern for pattern in self._blocklist]

    def _get_allowlist(self) -> List[str]:
        """Get current allowlist, re-reading from config if manager available."""
        if self._config_manager:
            return self._config_manager.get().mcp.command_allowlist
        return self._allowlist

    def check_command(self, command: str) -> Tuple[bool, str]:
        """Check if command is allowed. Returns (allowed: bool, reason: str)."""
        # Blocklist ALWAYS enforced, even in dangerous mode
        for pattern in self._blocklist:
            if pattern.search(command):
                return False, f"Command matches blocklist pattern: {pattern.pattern}"

        if self._level == GuardLevel.READONLY:
            return False, "Command execution not allowed in readonly mode"

        if self._level == GuardLevel.STANDARD:
            return check_standard_command(command, self._get_allowlist())

        # Dangerous mode: allowed (passed blocklist check)
        return True, "OK"

    def command_for_execution(self, command: str) -> str:
        """The string to run after ``check_command`` accepted ``command``.

        At the standard tier the command is rebuilt from its checked tokens so
        the remote shell cannot parse it differently; other tiers run it as is.
        """
        if self._level == GuardLevel.STANDARD:
            return render_standard_command(command)
        return command

    def check_tool(self, tool_name: str) -> Tuple[bool, str]:
        """Check if a tool is allowed at current guard level. Returns (allowed, reason)."""
        readonly_tools = {
            'list_instances', 'check_status', 'get_server_info',
            'ovh_list_ips', 'ovh_firewall_rules',
            'ovh_ssh_keys', 'ovh_snapshots', 'ovh_dns_records',
            'ovh_billing', 'ovh_invoices',
            # Session / backend introspection — never mutates anything and
            # never reveals the OAuth bearer, so it's safe at every level.
            'whoami', 'relay_status',
            # Server memory — reads from disk cache only; no SSH round-trip.
            'get_server_memory', 'list_server_memories',
            # recall_server_findings: reads persisted findings from disk; no SSH.
            'recall_server_findings',
            # What a connector says about one of its tools; changes nothing.
            'connector_tool_info',
            # Pseudo-tool for a connector's tool that the signed list of
            # connectors marks as reading only. Which tools those are is decided
            # by the connector tools themselves, at each use.
            'connector_tool_read',
            # Hetzner — readonly catalogue / inventory queries.
            'hetzner_list_servers', 'hetzner_list_server_types',
            'hetzner_list_ssh_keys',
            'hetzner_list_images', 'hetzner_get_image',
            'hetzner_get_snapshot_status', 'hetzner_get_clone_status', 'hetzner_get_rebuild_status',
            'hetzner_preview_disposable_cleanup',
            'hetzner_get_image_action_status',
            'hetzner_list_networks', 'hetzner_get_network', 'hetzner_get_network_action_status',
            'hetzner_list_placement_groups', 'hetzner_get_placement_group',
            'hetzner_get_placement_group_action_status',
            'hetzner_get_grouped_server_create_status',
            'hetzner_list_volumes', 'hetzner_get_volume',
            'hetzner_get_volume_action_status', 'hetzner_list_pending_volume_actions',
            'hetzner_list_load_balancers', 'hetzner_get_load_balancer', 'hetzner_list_load_balancer_types',
            'hetzner_list_load_balancer_certificates', 'hetzner_list_pending_load_balancer_actions',
            'hetzner_get_load_balancer_action_status',
            'hetzner_list_firewalls', 'hetzner_get_firewall', 'hetzner_get_firewall_action_status',
            'hetzner_list_floating_ips', 'hetzner_get_floating_ip',
            'hetzner_list_pending_floating_ip_actions', 'hetzner_get_floating_ip_action_status',
            'hetzner_list_dns_zones', 'hetzner_get_dns_zone', 'hetzner_list_dns_rrsets',
            'hetzner_get_dns_rrset', 'hetzner_list_pending_dns_actions', 'hetzner_get_dns_action_status',
            'hetzner_list_storage_boxes', 'hetzner_get_storage_box', 'hetzner_list_storage_box_types',
            'hetzner_list_storage_box_snapshots', 'hetzner_list_storage_box_subaccounts',
            'hetzner_list_pending_storage_box_actions', 'hetzner_get_storage_box_action_status',
            'hetzner_robot_list_servers', 'hetzner_robot_get_server',
            'hetzner_robot_get_reset_methods', 'hetzner_robot_get_reset_status',
            'hetzner_robot_review_reset', 'hetzner_robot_list_pending_resets',
            # AWS CloudWatch Logs / CloudTrail — purely read-only AWS API
            # queries (describe / filter / lookup); they mutate nothing.
            'cloudwatch_list_log_groups', 'cloudwatch_get_log_events',
            'cloudwatch_top_ips', 'cloudwatch_insights', 'cloudtrail_lookup_events',
            # Generic AWS read passthrough — verb-allowlisted to Describe/Get/
            # List/Filter/Lookup at the tool layer, IAM is the real backstop.
            # Read posture, so available at readonly tier like cloudwatch_*.
            # The mutating path is gated separately via 'aws_call_mutate'.
            'aws_call',
            # IP ban inventory — reads existing WAF/SG/NACL state only.
            'ip_ban_list_configs', 'ip_ban_list_banned',
            # AWS — readonly catalogue / inventory queries.
            'aws_list_regions', 'aws_list_amis', 'aws_list_instance_types',
            'aws_list_key_pairs', 'aws_list_subnets', 'aws_list_security_groups',
            # S3 — read tools (provider-parameterised).
            's3_list_buckets', 's3_list_objects', 's3_get_bucket_policy', 's3_get_public_object_url',
            # Incident-response read-only probes. web_traffic_summary and
            # fleet_health_snapshot run SSH info-gathering commands — same
            # read-only posture as get_server_info (also readonly). enrich_ips
            # is network-only (rDNS / ASN / abuse lookups).
            'web_traffic_summary', 'fleet_health_snapshot', 'enrich_ips',
            # describe_ingress_path is boto3 elbv2/wafv2/ec2 Describe — pure
            # read-only AWS topology, same posture as cloudwatch_* / cloudtrail_*.
            'describe_ingress_path',
            # rds_metrics is boto3 cloudwatch:GetMetricStatistics — read-only.
            'rds_metrics',
            # Docker container probes — read-only `docker ps/stats/logs/
            # events` over SSH (sudo -n fallback, never prompts). Same
            # posture as fleet_health_snapshot; feeds container-aware
            # proactive monitoring.
            'docker_ps', 'docker_stats', 'docker_logs',
            'docker_events_summary', 'docker_log_summary',
            # System-health probes — journald error/OOM/restart
            # aggregation, TLS cert expiry discovery, and SSH auth-log
            # summaries. Read-only over SSH with sudo -n fallback.
            'journal_errors', 'tls_cert_check', 'auth_log_summary',
            'disk_usage', 'pending_updates', 'security_audit',
            'service_state',
        }
        standard_tools = readonly_tools | {
            'run_command', 'get_logs',
            # Authenticated REST calls go through the backend's own authz,
            # so "standard" is the right level: run_command equivalent but
            # targeting the servonaut.dev API. Not readonly because agents
            # could POST state-changing payloads through it.
            'api_request', 'mcp_tool_call', 'relay_reconnect',
            # build/refresh_server_memory trigger SSH probing — side-effectful.
            'build_server_memory', 'refresh_server_memory',
            # remember_server_finding writes to disk + queues for sync — standard tier.
            'remember_server_finding',
            # Hetzner — registers an SSH key but spawns no servers, so
            # "standard" is the appropriate floor.
            'hetzner_create_ssh_key',
            # Hetzner power management — boots / halts an existing server.
            # No data destruction, no new billing entity. Standard mode is
            # the right tier so an agent can recover a stuck server
            # without escalating to "dangerous".
            'hetzner_power_on', 'hetzner_power_off',
            'hetzner_shutdown', 'hetzner_reboot',
            # OVH lifecycle on existing instances — analogous to Hetzner
            # power management. start_instance is the most "expensive"
            # of the three (resumes Cloud billing) but doesn't allocate
            # a new server, so standard is still appropriate.
            'ovh_start_instance', 'ovh_stop_instance', 'ovh_reboot_instance',
            # AWS power management on existing instances.
            'aws_start_instance', 'aws_stop_instance', 'aws_reboot_instance',
            # The same for servers of registered providers.
            'server_start', 'server_stop', 'server_reboot',
            # S3 read-to-local — analogous to get_logs / transfer_file (download).
            's3_download_object',
            # DB introspection — read-only queries, but they execute a DB
            # client on the box using stored credentials, so they sit at the
            # standard tier (alongside run_command) rather than readonly.
            'db_processlist', 'db_top_queries',
            # DB credential setup: scan reads secrets on the box (side-effectful
            # SSH); save writes the secret store + local config. Neither touches
            # a cloud resource, so standard (not dangerous) — the staging-token
            # design keeps the plaintext out of the model context regardless.
            'db_setup_scan', 'db_setup_save', 'db_setup_remove',
        }
        dangerous_tools = standard_tools | {
            'transfer_file',
            # IP ban mutation — adds/removes a deny rule in WAF, a security
            # group, or a NACL. Security-sensitive and immediately affects
            # live traffic, so it stays at the dangerous tier.
            'ip_ban_set',
            # Group C WAF mitigation — mutate live WebACL rules / firewall.
            'waf_rate_rule_set', 'block_ip',
            # Mutating tools that cost money / cannot be undone without
            # re-creating from scratch. Reserved for dangerous mode.
            'hetzner_create_server', 'hetzner_delete_server',
            'hetzner_create_snapshot', 'hetzner_update_image', 'hetzner_set_image_protection',
            'hetzner_delete_image', 'hetzner_convert_backup', 'hetzner_clone_snapshot', 'hetzner_rebuild_server',
            # Network topology and membership changes can affect live traffic.
            'hetzner_create_network', 'hetzner_delete_network',
            'hetzner_add_network_subnet', 'hetzner_remove_network_subnet',
            'hetzner_add_network_route', 'hetzner_remove_network_route',
            'hetzner_attach_network', 'hetzner_detach_network',
            # Volume writes change billing, attachment, or deletion state.
            'hetzner_create_volume', 'hetzner_attach_volume', 'hetzner_detach_volume',
            'hetzner_grow_volume', 'hetzner_rename_volume', 'hetzner_set_volume_protection',
            'hetzner_delete_volume',
            'hetzner_create_load_balancer', 'hetzner_delete_load_balancer',
            'hetzner_add_load_balancer_service', 'hetzner_update_load_balancer_service', 'hetzner_delete_load_balancer_service',
            'hetzner_add_load_balancer_target', 'hetzner_remove_load_balancer_target',
            'hetzner_attach_load_balancer_network', 'hetzner_detach_load_balancer_network',
            # Cloud firewalls can immediately change live traffic.
            'hetzner_create_firewall', 'hetzner_set_firewall_rules',
            'hetzner_apply_firewall', 'hetzner_remove_firewall', 'hetzner_delete_firewall',
            # Floating IP writes can incur charges or change live traffic.
            'hetzner_allocate_floating_ip', 'hetzner_assign_floating_ip', 'hetzner_unassign_floating_ip',
            'hetzner_move_floating_ip', 'hetzner_set_floating_ip_protection', 'hetzner_release_floating_ip',
            'hetzner_apply_dns_action',
            'hetzner_apply_storage_box_action',
            'hetzner_robot_reset_software', 'hetzner_robot_reset_hardware',
            'ovh_create_instance', 'ovh_delete_instance',
            # Removing an SSH key from the project registry: the
            # asymmetric counterpart to ``create_ssh_key`` (standard
            # tier) — kept at dangerous because losing the registry
            # entry means future create_server calls referencing it
            # by name will fail and the key has to be re-uploaded.
            'hetzner_delete_ssh_key',
            # Placement changes are separately approved and affect scheduling.
            'hetzner_create_placement_group', 'hetzner_delete_placement_group',
            'hetzner_add_server_to_placement_group', 'hetzner_remove_server_from_placement_group',
            # AWS — costs money / irreversible.
            'aws_terminate_instance', 'aws_run_instances',
            # Generic AWS mutate passthrough — the write half of aws_call.
            # Pseudo-tool checked only when aws_call is invoked with mutate=true,
            # so arbitrary state changes require the dangerous tier (destructive
            # delete/terminate verbs are still hard-refused at the tool layer).
            'aws_call_mutate',
            # S3 — every mutation + presigned URL (URL is a bearer secret).
            's3_create_bucket', 's3_delete_bucket', 's3_upload_object',
            's3_delete_object', 's3_copy_object', 's3_move_object',
            's3_generate_presigned_url', 's3_set_bucket_policy',
            # Pseudo-tool checked for every tool of a connector: third-party
            # code, so what it changes can't be known.
            'connector_tool_write',
        }

        if self._level == GuardLevel.READONLY:
            if tool_name not in readonly_tools:
                return False, f"Tool '{tool_name}' not available in readonly mode"
        elif self._level == GuardLevel.STANDARD:
            if tool_name not in standard_tools:
                return False, f"Tool '{tool_name}' not available in standard mode"
        # Dangerous: all tools allowed

        return True, "OK"
