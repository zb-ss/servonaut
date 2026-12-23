"""Tests for the Console working-folder logic."""
import subprocess

import pytest

from servonaut.screens.console import exit_line
from servonaut.services.console_session import (
    WorkingFolder,
    cd_probe_command,
    full_screen_program,
    parse_cd,
    prompt_text,
    wrap_command,
)


@pytest.mark.parametrize('command, expected', [
    ('cd', ''),
    ('cd /var/www', '/var/www'),
    ('  cd   /var/www  ', '/var/www'),
    ('cd ~', '~'),
    ('cd ~/site', '~/site'),
    ('cd -', '-'),
    ('cd ..', '..'),
    ("cd 'my dir'", 'my dir'),
    ('cd "my dir"', 'my dir'),
    ("cd 'a;b'", 'a;b'),
    ('cd x && ls', None),
    ('cd x; ls', None),
    ('cd x | cat', None),
    ('cd x > f', None),
    ('cd $(pwd)', None),
    ('cd `pwd`', None),
    ('cd "$HOME"', None),
    ('cd $HOME', None),
    ('cd a b', None),
    ("cd 'unterminated", None),
    ('cdx', None),
    ('ls', None),
    ('echo cd x', None),
])
def test_parse_cd(command, expected):
    assert parse_cd(command) == expected


@pytest.mark.parametrize('command, expected', [
    ('vim x', 'vim'),
    ('sudo vim x', 'vim'),
    ('sudo -u www vim x', 'vim'),
    ('EDITOR=x nano f', 'nano'),
    ('htop', 'htop'),
    ('top', 'top'),
    ('less /var/log/syslog', 'less'),
    ('man ls', 'man'),
    ('emacs f', 'emacs'),
    ('docker exec -it web bash', 'docker exec -it'),
    ('vimdiff a b', None),
    ('cat vim.txt', None),
    ('ls -la', None),
    ('', None),
])
def test_full_screen_program(command, expected):
    assert full_screen_program(command) == expected


@pytest.mark.parametrize('name', ['vim', 'vi', 'nano', 'emacs', 'htop', 'top', 'less',
                                  'more', 'man', 'watch', 'tmux', 'screen', 'mc'])
def test_required_programs_are_listed(name):
    assert full_screen_program(f'{name} x') == name


def _sh(command, cwd):
    return subprocess.run(['/bin/sh', '-c', command], cwd=cwd, capture_output=True, text=True)


HOSTILE = ['plain', 'with space', "it's", 'dollar$HOME', '-dash', 'back`tick`', 'semi;touch pwned']


@pytest.mark.parametrize('name', HOSTILE)
def test_wrap_and_probe_with_hostile_folder_names(tmp_path, name):
    folder = tmp_path / name
    folder.mkdir()
    (folder / 'marker').write_text('x')
    result = _sh(wrap_command(str(folder), 'ls'), tmp_path)
    assert result.returncode == 0
    assert result.stdout.strip() == 'marker'
    assert not (tmp_path / 'pwned').exists()
    probe = _sh(cd_probe_command(str(tmp_path), name), tmp_path)
    assert probe.stdout.strip() == str(folder.resolve())
    assert probe.returncode == 0


def test_probe_relative_to_working_folder_and_dash_target(tmp_path):
    (tmp_path / '-x').mkdir()
    probe = _sh(cd_probe_command(None, '-x'), tmp_path)
    assert probe.stdout.strip() == str((tmp_path / '-x').resolve())


def test_probe_missing_folder_fails_with_server_message(tmp_path):
    probe = _sh(cd_probe_command(None, 'nope'), tmp_path)
    assert probe.returncode != 0
    assert probe.stdout == ''
    assert 'nope' in probe.stderr


def test_probe_bare_cd_goes_home(tmp_path):
    home = tmp_path / 'home'
    home.mkdir()
    probe = subprocess.run(['/bin/sh', '-c', cd_probe_command(str(tmp_path), '')],
                           env={'HOME': str(home), 'PATH': '/usr/bin:/bin'},
                           capture_output=True, text=True)
    assert probe.stdout.strip() == str(home.resolve())


def test_wrap_command_without_folder_is_unchanged():
    assert wrap_command(None, 'ls; echo $HOME') == 'ls; echo $HOME'
    assert wrap_command('', 'ls') == 'ls'


def test_wrap_command_passes_user_text_untouched():
    assert wrap_command('/srv', 'echo $HOME | wc -c').endswith(' && echo $HOME | wc -c')


def test_wrap_command_keeps_home_expansion():
    assert wrap_command('~/site', 'ls').startswith('cd -- "$HOME"/site && ')


def test_prompt_text():
    assert prompt_text('web-1', '/var/www/html') == 'web-1:/var/www/html $'
    assert prompt_text('web-1', None) == 'web-1:~ $'


def test_working_folder():
    folder = WorkingFolder()
    assert folder.path is None
    assert folder.set('/srv/app') == 'working folder is now /srv/app'
    assert folder.path == '/srv/app'


def test_exit_line():
    assert exit_line(0, 0.2, False) == ('✓ exit 0 · 0.2 s', 'ok')
    assert exit_line(1, 0.25, False) == ('✗ exit 1 · 0.2 s', 'error')
    assert exit_line(None, 3.14, True) == ('■ stopped · 3.1 s', 'stopped')
    assert exit_line(130, 3.14, True)[1] == 'stopped'
