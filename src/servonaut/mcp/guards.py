"""Guard system for MCP server command safety."""
from __future__ import annotations

import re
import logging
import posixpath
import shlex
from fnmatch import fnmatchcase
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


# Words that other shells treat specially, even inside single quotes. The
# rebuilt command line is only inert for POSIX shells, so a command that runs
# without asking may not contain them. ``%`` is allowed in the one
# ``date +FORMAT`` operand, where it is how the format is written.
_NON_POSIX_SHELL_CHARS = frozenset('&!^%"')
# Directories whose files are devices or kernel settings, not data to read.
_SPECIAL_ROOTS = ("dev", "sys")


def _path_parts(word: str) -> List[str]:
    """Components of the path *word* names, ``.`` and ``..`` folded away."""
    parts = [part for part in posixpath.normpath(word).split("/") if part and part != "."]
    while parts and parts[0] == "..":
        parts.pop(0)  # the path climbs out of the directory: judge the rest as rooted
    return parts


def _is_special_path(word: str) -> bool:
    """Is *word* a path under /dev, /sys or /proc/sys?

    Reached directly, through ``..``, through a glob (a bare ``*`` as in
    ``/proc/*/status`` is allowed) or through /proc/PID/root.
    """
    if not word.startswith("/") and not posixpath.normpath(word).startswith(".."):
        return False  # relative to the working directory, not a system path
    parts = _path_parts(word)
    while len(parts) >= 3 and parts[0] == "proc" and parts[2] == "root":
        parts = parts[3:]  # /proc/PID/root/... is the root directory again
    if not parts:
        return False
    if any(fnmatchcase(root, parts[0]) for root in _SPECIAL_ROOTS):
        return True
    return (
        parts[0] == "proc" and len(parts) > 1
        and parts[1] != "*" and fnmatchcase("sys", parts[1])
    )


def _names_special_path(word: str) -> bool:
    """Does *word*, or the value of a ``--option=VALUE`` in it, name such a path?"""
    values = [word]
    if word.startswith("-") and "=" in word:
        values.append(word.split("=", 1)[1])
    return any(_is_special_path(value) for value in values)


def _unasked_word_reason(segment: Sequence[str]) -> str:
    """Why a command that would run without asking must ask, or ''."""
    command, args = segment[0], list(segment[1:])
    format_word = -1
    if command == "date":
        _, format_word = _date_scan(args)
    for index, word in enumerate([command] + args):
        banned = _NON_POSIX_SHELL_CHARS & set(word)
        if "%" in banned and index - 1 == format_word and word.startswith("+"):
            banned = banned - {"%"}
        if banned:
            return "words that other shells treat specially are not allowed"
        if _names_special_path(word):
            return "device and kernel setting paths are not allowed"
    if command == "tail" and any(
        _long_option_matches(arg, "--follow") or {"f", "F"} & set(_short_flags(arg))
        for arg in args
    ):
        return "following a file is not allowed"
    return ""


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

    The remote login shell then sees exactly the words that were checked:
    pipes between segments and literal arguments, whatever shell it is. A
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
    words that other shells treat specially, device and kernel setting paths,
    and following a file are refused too.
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
            # Hetzner — readonly catalogue / inventory queries.
            'hetzner_list_servers', 'hetzner_list_server_types',
            'hetzner_list_ssh_keys',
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
            'ovh_create_instance', 'ovh_delete_instance',
            # Removing an SSH key from the project registry: the
            # asymmetric counterpart to ``create_ssh_key`` (standard
            # tier) — kept at dangerous because losing the registry
            # entry means future create_server calls referencing it
            # by name will fail and the key has to be re-uploaded.
            'hetzner_delete_ssh_key',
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
        }

        if self._level == GuardLevel.READONLY:
            if tool_name not in readonly_tools:
                return False, f"Tool '{tool_name}' not available in readonly mode"
        elif self._level == GuardLevel.STANDARD:
            if tool_name not in standard_tools:
                return False, f"Tool '{tool_name}' not available in standard mode"
        # Dangerous: all tools allowed

        return True, "OK"
