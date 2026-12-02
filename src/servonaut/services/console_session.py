"""Working-folder, prompt and exit-line logic for the Console Run tab.

Pure functions, no Textual imports. Every remote command is run as its own SSH
run, so the working folder is kept here and prefixed to each command. Only the
folder is quoted (through ``utils.remote_shell``); the command text is the
user's own and passes through untouched.
"""
from __future__ import annotations

import shlex
from typing import List, Optional, Tuple

from servonaut.utils.remote_shell import shell_path

FULL_SCREEN_PROGRAMS = frozenset({
    'top', 'htop', 'vim', 'vi', 'nvim', 'nano', 'emacs', 'less', 'more',
    'man', 'watch', 'tmux', 'screen', 'mc', 'nmon', 'iftop',
    'nethogs', 'cfdisk', 'ncdu', 'ranger', 'mutt', 'lynx',
})
FULL_SCREEN_SUBCOMMANDS = ('pm2 monit', 'pm2 dash', 'docker exec -it', 'docker run -it')

_SUDO_OPTIONS_WITH_VALUE = frozenset({'-u', '-g', '-h', '-p', '-C', '-D', '-R', '-T', '-U'})
_UNQUOTED_FORBIDDEN = set(";&|<>`()\n\r{}*?$\\#")
_DOUBLE_QUOTED_FORBIDDEN = set("$`\\\n\r")


def _is_env_assignment(word: str) -> bool:
    name, sep, _ = word.partition('=')
    return bool(sep) and name.isidentifier()


def _leading_words(command: str) -> List[str]:
    """Words of *command* without leading env assignments and ``sudo`` (+ options)."""
    words = command.split()
    while words and _is_env_assignment(words[0]):
        words.pop(0)
    if words and words[0] == 'sudo':
        words.pop(0)
        while words and (words[0].startswith('-') or _is_env_assignment(words[0])):
            option = words.pop(0)
            if option in _SUDO_OPTIONS_WITH_VALUE and words:
                words.pop(0)
    return words


def full_screen_program(command: str) -> Optional[str]:
    """Return the program name when *command* needs a real terminal, else None."""
    words = _leading_words(command)
    if not words:
        return None
    if words[0] in FULL_SCREEN_PROGRAMS:
        return words[0]
    rest = ' '.join(words)
    for pattern in FULL_SCREEN_SUBCOMMANDS:
        if rest.startswith(pattern):
            return pattern
    return None


def _is_plain_word_line(text: str) -> bool:
    """True when *text* has no unquoted shell syntax and no expansion in quotes."""
    quote = ''
    for ch in text:
        if quote == "'":
            if ch == "'":
                quote = ''
        elif quote == '"':
            if ch == '"':
                quote = ''
            elif ch in _DOUBLE_QUOTED_FORBIDDEN:
                return False
        elif ch in ("'", '"'):
            quote = ch
        elif ch in _UNQUOTED_FORBIDDEN:
            return False
    return quote == ''


def parse_cd(command: str) -> Optional[str]:
    """Return the target of a plain ``cd``; '' for bare ``cd``; None otherwise."""
    text = command.strip()
    if text != 'cd' and not text.startswith(('cd ', 'cd\t')):
        return None
    if not _is_plain_word_line(text):
        return None
    try:
        words = shlex.split(text)
    except ValueError:
        return None
    if words[0] != 'cd' or len(words) > 2:
        return None
    return words[1] if len(words) == 2 else ''


def cd_probe_command(working_folder: Optional[str], target: str) -> str:
    """Command that enters the folder, then *target*, and prints the result."""
    steps = []
    if working_folder:
        steps.append(f'cd -- {shell_path(working_folder)}')
    steps.append(f'cd -- {shell_path(target)}' if target else 'cd')
    steps.append('pwd')
    return ' && '.join(steps)


def wrap_command(working_folder: Optional[str], command: str) -> str:
    """Prefix *command* with a cd into the working folder when one is set."""
    if not working_folder:
        return command
    return f'cd -- {shell_path(working_folder)} && {command}'


def prompt_text(server_name: str, working_folder: Optional[str]) -> str:
    return f'{server_name}:{working_folder or "~"} $'


class WorkingFolder:
    """The Run tab's current folder; None means the login home."""

    def __init__(self) -> None:
        self.path: Optional[str] = None

    def set(self, absolute_path: str) -> str:
        self.path = absolute_path
        return self.changed_message()

    def changed_message(self) -> str:
        return f'working folder is now {self.path or "~"}'


def exit_line(returncode: Optional[int], duration: float, stopped: bool) -> Tuple[str, str]:
    """Return ``(text, kind)`` for a finished command; kind is ok/error/stopped."""
    if stopped:
        return f'■ stopped · {duration:.1f} s', 'stopped'
    if returncode is None:  # nobody stopped it and it has no exit code: it failed
        return f'✗ failed · {duration:.1f} s', 'error'
    if returncode == 0:
        return f'✓ exit 0 · {duration:.1f} s', 'ok'
    return f'✗ exit {returncode} · {duration:.1f} s', 'error'
