"""Standard-tier command rules: read-only allowlisted commands, optionally piped."""
from __future__ import annotations

import pytest

from servonaut.config.schema import MCPConfig
from servonaut.mcp.guards import CommandGuard, GuardLevel


def _guard(level: str = GuardLevel.STANDARD, **overrides) -> CommandGuard:
    return CommandGuard(MCPConfig(guard_level=level, **overrides))


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "tail -n 100 /var/log/syslog",
        "tail -n 100 -- '/var/log/app one.log'",
        "grep error /var/log/syslog | head -20",
        "ps aux | grep nginx | wc -l",
        "sudo tail -n 50 /var/log/syslog",
        "grep 'a;b' /etc/hosts",
        "grep -E 'x|y' /etc/hosts",
        "grep '$HOME' /etc/profile",
        "find /var/log -name '*.gz'",
        "ip addr show",
        "ip -s link",
        "ip route",
        "date +%s",
        "date -Iseconds",
        "hostname",
        "hostname -f",
        "ifconfig",
        "ifconfig eth0",
        "ifconfig -a",
        "ss -tlnp",
        "ping -c 3 9.9.9.9",
        "sort -n /etc/hosts",
        "df -h",
        "uname -a",
    ],
)
def test_standard_tier_allows_read_only_commands(command):
    allowed, reason = _guard().check_command(command)
    assert allowed, reason


@pytest.mark.parametrize(
    "command",
    [
        "tail -n 1 /var/log/syslog; id",
        "tail -n 1 /var/log/syslog && id",
        "tail -n 1 /var/log/syslog || id",
        "tail -n 1 /var/log/syslog | sh",
        "tail -n 1 /var/log/syslog &",
        "tail -n 1 $(id)",
        "tail -n 1 ${HOME}",
        "tail -n 1 `id`",
        "tail -n 1 /var/log/syslog\nid",
        "tail -n 1 /var/log/syslog\rid",
        "tail -n 1 /var/log/syslog > /tmp/out",
        "tail -n 1 /var/log/syslog 2>&1",
        "tail < /etc/hosts",
        "( id )",
        "tail -n 1 'unbalanced",
        "tail -n 1 /var/log/syslog | ",
        "FOO=1 tail /var/log/syslog",
        "echo hello",
        "sudo",
        "sudo -s",
        "sudo -u root tail /var/log/syslog",
    ],
)
def test_standard_tier_refuses_shell_operators_and_other_commands(command):
    allowed, _ = _guard().check_command(command)
    assert not allowed


@pytest.mark.parametrize(
    "command",
    [
        "find / -exec id {} +",
        "find /tmp -execdir id {} ;",
        "find /tmp -delete",
        "find /tmp -fprint /tmp/list",
        "sort -o /tmp/out /etc/hosts",
        "sort -uo /tmp/out /etc/hosts",
        "sort --output=/tmp/out /etc/hosts",
        "sudo ip route del default",
        "ip link set eth0 down",
        "ip addr flush dev eth0",
        "ip netns exec other id",
        "ip -batch /tmp/commands",
        "ifconfig eth0 down",
        "ifconfig eth0 10.0.0.2 netmask 255.255.255.0",
        "ss -K dst 9.9.9.9",
        "ss -tK",
        "date -s '2020-01-01'",
        "date --set=2020-01-01",
        "date 010112002026",
        "hostname other-name",
        "hostname -F /tmp/name",
        "hostname -b",
        "file -C -m /tmp/magic",
        "ping -f 9.9.9.9",
    ],
)
def test_standard_tier_refuses_state_changing_forms(command):
    allowed, reason = _guard().check_command(command)
    assert not allowed
    assert "standard mode" in reason


def test_refusal_reason_never_echoes_the_full_command():
    command = "tail -n 1 /var/log/syslog; " + "x" * 200
    allowed, reason = _guard().check_command(command)
    assert not allowed
    assert "x" * 50 not in reason


def test_unknown_command_reason_is_bounded():
    allowed, reason = _guard().check_command("y" * 500)
    assert not allowed
    assert len(reason) < 200


def test_added_allowlist_command_gets_operator_checks_only():
    guard = _guard(command_allowlist=["myapp"])
    assert guard.check_command("myapp --anything goes")[0]
    assert not guard.check_command("myapp --status; id")[0]
    assert not guard.check_command("myapp --status | sh")[0]


@pytest.mark.parametrize("command", ["ls -la", "tail -n 1 /var/log/syslog"])
def test_readonly_tier_refuses_every_command(command):
    allowed, reason = _guard(GuardLevel.READONLY).check_command(command)
    assert not allowed
    assert "readonly" in reason


def test_dangerous_tier_allows_operators_but_keeps_the_blocklist():
    guard = _guard(GuardLevel.DANGEROUS)
    assert guard.check_command("tail -n 1 /var/log/syslog; id")[0]
    assert not guard.check_command("ls; rm -rf /tmp/x")[0]


@pytest.mark.parametrize(
    "command",
    [
        "sort --outp=/tmp/out /etc/hosts",
        "sort --compress-program=gzip /etc/hosts",
        "sort --comp=gzip /etc/hosts",
        "date --se=2020-01-01",
        "ss --ki dst 9.9.9.9",
        "ss -D /tmp/dump",
        "ss --diag=/tmp/dump",
        "file --comp -m /tmp/magic",
        "ip a d 10.0.0.1/24 dev eth0",
        "ip link s eth0 down",
        "ip r flush all",
        "ip -ba /tmp/commands",
    ],
)
def test_standard_tier_refuses_abbreviated_and_extra_state_changing_forms(command):
    allowed, _ = _guard().check_command(command)
    assert not allowed


@pytest.mark.parametrize(
    "command",
    ["ip -f inet addr show", "ip route get 1.1.1.1", "ip netns list", "ip -4 route"],
)
def test_ip_accepts_read_verbs_after_value_options(command):
    assert _guard().check_command(command)[0]


@pytest.mark.parametrize(
    ("command", "rendered"),
    [
        ("ls -la /var/log/*.log", "ls -la /var/log/*.log"),
        ("cat ~/.bashrc", "cat ~/.bashrc"),
        ("grep 'a;b' /etc/hosts | head -20", "grep 'a;b' /etc/hosts | head -20"),
        ("tail -n 5 -- '/var/log/app one.log'", "tail -n 5 -- '/var/log/app one.log'"),
        ("grep \"$HOME\" /etc/profile", "grep '$HOME' /etc/profile"),
        ("grep '#x' /etc/hosts", "grep '#x' /etc/hosts"),
    ],
)
def test_standard_commands_are_rebuilt_from_checked_tokens(command, rendered):
    guard = _guard()
    assert guard.check_command(command)[0]
    assert guard.command_for_execution(command) == rendered


def test_dangerous_commands_run_unchanged():
    command = "tail -n 1 /var/log/syslog; uptime"
    assert _guard(GuardLevel.DANGEROUS).command_for_execution(command) == command


_DEFAULTS = MCPConfig().command_allowlist


@pytest.mark.parametrize("command", [
    "ip --batch -",
    "ip -batch -",
    "ip --b /etc/hostname",
    "ip --force --batch -",
    "ip -force -batch x",
    "ip -- link set lo down",
    "date '+netns exec x sh -c id' | ip --batch -",
    "find /dev/null -printf 'link set dev eth0 down\\n' | ip --batch -",
    "sudo ip --batch -",
    "ip -b -",
])
def test_ip_batch_in_any_spelling_is_refused(command):
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command(command, _DEFAULTS)[0] is False


@pytest.mark.parametrize("command", [
    "ip -br addr", "ip --netns ns addr list", "ip -s link", "ip -4 addr show",
    "ip --json addr",
])
def test_ip_display_options_are_accepted(command):
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command(command, _DEFAULTS)[0] is True


@pytest.mark.parametrize("command", [
    "date 12:30", "date @0", "date '2020-01-01 00:00'", "date 1200",
    "date -f %s 0", "date -s now", "date --set=now", "sudo date 12:30",
])
def test_date_with_a_bare_operand_is_refused(command):
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command(command, _DEFAULTS)[0] is False


@pytest.mark.parametrize("command", [
    "date", "date +%s", "date -u", "date -d '1 day ago' +%F", "date -I",
    "date -r /etc/hostname",
])
def test_date_that_only_prints_is_accepted(command):
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command(command, _DEFAULTS)[0] is True


@pytest.mark.parametrize("command", ["grep '|' f", "ls \\| sort", "cat 'a' '|' sort"])
def test_a_quoted_or_escaped_pipe_word_is_refused(command):
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command(command, _DEFAULTS)[0] is False


def test_find_rm_is_refused():
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command("find / -rm", _DEFAULTS)[0] is False


@pytest.mark.parametrize("command", [
    "grep 'a b' f", 'grep "a  b"   f', "grep '' f", "ls '*.log'",
    "grep 'x;y' f", "grep a\\|b f", "echo_not cat", "ls -la | sort | head -3",
])
def test_rebuilt_text_parses_back_to_the_same_words(command):
    import shlex
    import subprocess

    from servonaut.mcp.guards import check_standard_command, render_standard_command

    allowlist = [*_DEFAULTS, "echo_not"]
    if not check_standard_command(command, allowlist)[0]:
        pytest.skip("refused by the matcher")
    rendered = render_standard_command(command)
    assert render_standard_command(rendered) == rendered
    original = [shlex.split(part) for part in command.split(" | ")]
    rebuilt = [shlex.split(part) for part in rendered.split(" | ")]
    assert original == rebuilt


def test_rebuilt_text_reaches_a_real_shell_as_the_same_argument():
    import subprocess

    from servonaut.mcp.guards import render_standard_command

    text = render_standard_command("cat x 'a b' '$HOME' '' 'x;y' 'a\"b'")
    rendered = text.replace("cat", "printf '[%s]'", 1)
    out = subprocess.run(
        ["sh", "-c", rendered], capture_output=True, text=True, check=True,
    ).stdout
    assert out == '[x][a b][$HOME][][x;y][a"b]'


@pytest.mark.parametrize("command,expected", [
    ("find -d*", "find '-d*'"),
    ("find . -name '*.log'", "find . -name '*.log'"),
    ("find . -name *.log", "find . -name '*.log'"),
    ("sudo find -d*", "sudo find '-d*'"),
    ("sort *.txt", "sort '*.txt'"),
    ("sort ./*.txt", "sort ./*.txt"),
    ("find /var/log/*.d -type f", "find /var/log/*.d -type f"),
    ("find ./su* -type f", "find ./su* -type f"),
    ("ls *.log", "ls *.log"),
    ("ls /var/log/*.log", "ls /var/log/*.log"),
    ("grep --include=*.txt x .", "grep --include=*.txt x ."),
    ("cat ./*.csv | sort ~/x*", "cat ./*.csv | sort ~/x*"),
])
def test_globs_expand_only_where_they_cannot_become_options(command, expected):
    from servonaut.mcp.guards import render_standard_command

    got = render_standard_command(command)
    assert got == expected
    assert render_standard_command(got) == got


_PLANTED_HOLES = [
    ("find -d*", ["-delete"]),
    ("find notes.txt ?exec sh -c 'touch MARKER' sh {} +", ["-exec"]),
    ("find notes.txt [-]execdir sh -c 'touch MARKER' sh {} +", ["-execdir"]),
    ("cat notes.txt | sort ?onew-file", ["-onew-file"]),
    ("find notes.txt ?fprint written-by-find", ["-fprint"]),
]


@pytest.mark.parametrize("command,planted", _PLANTED_HOLES)
def test_a_planted_file_name_never_becomes_an_option(command, planted, tmp_path):
    import subprocess

    from servonaut.mcp.guards import check_standard_command, render_standard_command

    allowlist = [*_DEFAULTS]
    if not check_standard_command(command, allowlist)[0]:
        pytest.skip("refused by the matcher")
    for name in ["notes.txt", "data.csv", *planted]:
        (tmp_path / name).write_text("precious\n")
    before = sorted(p.name for p in tmp_path.rglob("*"))
    for shell in ("/bin/sh", "/bin/bash"):
        subprocess.run(
            [shell, "-c", render_standard_command(command)], cwd=tmp_path,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
        )
        assert sorted(p.name for p in tmp_path.rglob("*")) == before


@pytest.mark.parametrize("command,stdout", [
    ("ls *.txt", "a.txt\nb.txt\n"),
    ("ls ./*.txt", "./a.txt\n./b.txt\n"),
    ("find . -name '*.txt' -type f", None),
    ("sort ./*.txt", "x\ny\n"),
    ("grep --include=*.txt -r x .", None),
])
def test_legitimate_globs_still_work(command, stdout, tmp_path):
    import subprocess

    from servonaut.mcp.guards import check_standard_command, render_standard_command

    (tmp_path / "a.txt").write_text("x\n")
    (tmp_path / "b.txt").write_text("y\n")
    assert check_standard_command(command, _DEFAULTS)[0]
    out = subprocess.run(
        ["/bin/sh", "-c", render_standard_command(command)], cwd=tmp_path,
        capture_output=True, text=True, timeout=20,
    ).stdout
    if stdout is not None:
        assert out == stdout
    elif command.startswith("find"):
        assert sorted(out.split()) == ["./a.txt", "./b.txt"]
    else:
        assert "a.txt" in out


_QUOTED_CASES = [
    ("grep '[0-9]' notes.txt", "grep '[0-9]' notes.txt"),
    ("grep 'a*' notes.txt", "grep 'a*' notes.txt"),
    ("ls '[0-9]'", "ls '[0-9]'"),
    ("find . -name '~*'", "find . -name '~*'"),
    ("find . -name \\~\\*", "find . -name '~*'"),
    ("grep \"x?\" notes.txt", "grep 'x?' notes.txt"),
]


@pytest.mark.parametrize("command,expected", _QUOTED_CASES)
def test_a_word_the_model_quoted_stays_quoted(command, expected):
    from servonaut.mcp.guards import render_standard_command

    got = render_standard_command(command)
    assert got == expected
    assert render_standard_command(got) == got


@pytest.mark.parametrize("planted", [True, False])
@pytest.mark.parametrize("command", [
    "grep '[0-9]' notes.txt", "grep 'a*' notes.txt", "ls '[0-9]'",
])
def test_a_quoted_pattern_reaches_the_program_as_written(command, planted, tmp_path):
    import shlex
    import subprocess

    from servonaut.mcp.guards import render_standard_command

    (tmp_path / "notes.txt").write_text("a1\n")
    if planted:
        for name in ("1", "5", "a"):
            (tmp_path / name).write_text("")
    rendered = render_standard_command(command)
    words = subprocess.run(
        ["/bin/sh", "-c", 'for w in ' + rendered.split(" ", 1)[1] + '; do printf "[%s]" "$w"; done'],
        cwd=tmp_path, capture_output=True, text=True, check=True,
    ).stdout
    expected = "".join(f"[{w}]" for w in shlex.split(command)[1:])
    assert words == expected


def test_an_unquoted_glob_in_a_command_without_rules_still_expands(tmp_path):
    import subprocess

    from servonaut.mcp.guards import render_standard_command

    (tmp_path / "a.txt").write_text("x\n")
    out = subprocess.run(
        ["/bin/sh", "-c", render_standard_command("ls *.txt")], cwd=tmp_path,
        capture_output=True, text=True,
    ).stdout
    assert out == "a.txt\n"


@pytest.mark.parametrize("command", [
    "grep '~' notes.txt", "grep '~user' notes.txt", "grep '$HOME' notes.txt",
    "grep \"~\" notes.txt",
])
def test_a_quoted_word_without_glob_characters_stays_quoted(command, tmp_path):
    import shlex
    import subprocess

    from servonaut.mcp.guards import render_standard_command

    rendered = render_standard_command(command)
    assert render_standard_command(rendered) == rendered
    home = tmp_path / "home"
    home.mkdir()
    words = subprocess.run(
        ["/bin/sh", "-c", "for w in " + rendered.split(" ", 1)[1]
         + '; do printf "[%s]" "$w"; done'],
        cwd=tmp_path, env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, check=True,
    ).stdout
    assert words == "".join(f"[{w}]" for w in shlex.split(command)[1:])


@pytest.mark.parametrize("command", [
    "date -D +%Y%m%d%H%M +x +202001010000",
    "date -D -%Y%m%d%H%M -- -202001010000",
    "date -f +%Y%m%d%H%M +x +202001010000",
    "date +%s +x",
    "date -- +%s",
    "date -u -D %s",
    "date +%s -f x",
    "date --unknown",
    "date -d",
])
def test_date_takes_one_format_and_display_options_only(command):
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command(command, _DEFAULTS)[0] is False


@pytest.mark.parametrize("command", [
    "date", "date -u", "date +%s", "date -I", "date -R", "date -Iseconds",
    "date -u +%FT%T", "date --utc", "date --iso-8601=seconds",
    "date --date='1 day ago' +%F", "date -r /etc/hostname",
    "date --reference /etc/hostname", "date +%s -u",
])
def test_common_date_read_forms_stay_accepted(command):
    from servonaut.mcp.guards import check_standard_command

    assert check_standard_command(command, _DEFAULTS)[0] is True


_CHAT_READONLY = (
    "ls", "cat", "grep", "ps", "df", "du", "top", "free", "uptime", "whoami",
    "hostname", "uname", "date", "w", "netstat", "ss", "ip", "ifconfig",
    "head", "tail", "wc", "sort", "find", "file", "stat",
)


def _unasked_ok(command: str) -> bool:
    from servonaut.services.ai_tool_bridge import check_readonly_command

    return check_readonly_command(command, list(_CHAT_READONLY))[0]


@pytest.mark.parametrize("command", [
    "whoami 'x & y'",
    "cat 'a!b'",
    "cat 'a^b'",
    "cat 'a\"b'",
    "stat -c %s /etc/hosts",
    "cat '%x%'",
    "date -d '%s' +%s",
    "date +%s '&'",
    "date '+%s&x'",
    "date '+%s!'",
])
def test_unasked_commands_refuse_words_other_shells_treat_specially(command):
    assert _unasked_ok(command) is False


@pytest.mark.parametrize("command", [
    "date +%s", "date -u +%FT%T", "date -d '1 day ago' +%F", "date -Iseconds",
    "ls -la /var/log", "grep -E 'a|b' /etc/hosts", "cat /proc/loadavg",
    "cat /proc/meminfo", "tail -n 50 /var/log/syslog", "df -h | sort -n",
    "cat /proc/*/status", "ls dev/notes", "cat /var/log/*.log",
])
def test_unasked_common_read_commands_stay_accepted(command):
    assert _unasked_ok(command) is True


@pytest.mark.parametrize("command", [
    "cat /dev/urandom | sort",
    "cat /dev/watchdog",
    "ls /dev",
    "cat /sys/kernel/x",
    "cat /proc/sys/vm/swappiness",
    "cat /proc/../dev/null",
    "cat //dev/zero",
    "cat /./dev/zero",
    "cat /etc/../dev/zero",
    "cat ../../dev/zero",
    "cat /d*/urandom",
    "cat /de?/urandom",
    "cat /proc/s*/vm/x",
    "cat /proc/1/root/dev/zero",
    "find / -path /sys",
    "grep --file=/dev/zero x",
])
def test_unasked_commands_may_not_name_device_or_kernel_setting_paths(command):
    assert _unasked_ok(command) is False


@pytest.mark.parametrize("command", [
    "tail -f /var/log/syslog", "tail -F /var/log/syslog", "tail --follow x",
    "tail --follow=name x", "tail -n 5 -f x", "tail -fn5 x", "tail --foll x",
])
def test_unasked_tail_does_not_follow(command):
    assert _unasked_ok(command) is False


def test_the_standard_tier_keeps_its_wider_word_rules():
    from servonaut.mcp.guards import check_standard_command

    for command in ("tail -f /var/log/syslog", "cat /dev/null", "stat -c %s x"):
        assert check_standard_command(command, list(_CHAT_READONLY))[0] is True
