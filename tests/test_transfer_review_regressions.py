"""Copy paths, portable listings and errors remain literal and predictable."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from textual.app import App, ComposeResult
from textual.widgets import Static
from textual.content import Content

from servonaut.config.schema import AppConfig, SSHConfig
from servonaut.services.remote_session import build_remote_session
from servonaut.services.scp_service import SCPService
from servonaut.services.transfer_queue import TransferItem
from servonaut.widgets.transfer_queue_panel import TransferQueuePanel
from tests._async_bounds import wait_until
from tests.test_remote_tree_sudo_fallback import _make_tree
from tests.test_remote_tree_workers import TreeApp


class _Manager:
    """Just what the queue panel reads from the app-level transfer manager."""

    def __init__(self) -> None:
        self.items = []
        self.paused = False
        self.listeners = []

    def subscribe(self, callback):
        self.listeners.append(callback)
        return lambda: self.listeners.remove(callback)

    def summary(self):
        count = lambda state: sum(1 for item in self.items if item.state == state)  # noqa: E731
        return SimpleNamespace(
            running=count('running'), queued=count('queued'), done=count('done'),
            failed=count('failed'), percent=None, direction='upload',
        )


class _PanelApp(App):
    def __init__(self) -> None:
        super().__init__()
        self.transfer_manager = _Manager()

    def compose(self) -> ComposeResult:
        yield TransferQueuePanel(id='queue')


def _failed_item(error: str) -> TransferItem:
    return TransferItem(
        id='t-1', direction='upload', instance={'id': 'i-1', 'name': 'web-1'}, server_name='web-1',
        source='/home/user/a.bin', destination_dir='/srv/', name='a.bin', is_dir=False,
        total_bytes=10, state='failed', error=error, error_details=error,
    )


def _status(app) -> str:
    return app.query_one('.transfer-status', Static).render().plain


@pytest.mark.asyncio
@pytest.mark.parametrize('stderr', ['scp: [/b', 'scp: [link=x'])
async def test_failed_copy_status_accepts_unterminated_markup(stderr, monkeypatch):
    app = _PanelApp()
    async with app.run_test(size=(160, 50)) as pilot:
        original = Content.from_markup

        def reject_server_markup(text, *args, **kwargs):
            # Server bytes must reach the literal-content sink, even where a
            # particular renderer happens to tolerate this unfinished tag.
            assert stderr not in text, 'server stderr was passed to the markup parser'
            return original(text, *args, **kwargs)

        monkeypatch.setattr(Content, 'from_markup', reject_server_markup)
        app.transfer_manager.items = [_failed_item(stderr)]
        for callback in list(app.transfer_manager.listeners):
            callback()
        await wait_until(lambda: bool(app.query('.transfer-status')) and stderr in _status(app))
        assert app._exception is None


@pytest.mark.asyncio
async def test_transfer_status_is_redrawn_from_raw_text_on_demo_toggle():
    raw = 'scp: 1.1.1.1 failed'
    app = _PanelApp()
    async with app.run_test(size=(160, 50)) as pilot:
        item = _failed_item(raw)
        app.transfer_manager.items = [item]
        panel = app.query_one(TransferQueuePanel)
        panel.refresh_items()
        await wait_until(lambda: bool(app.query('.transfer-status')) and raw in _status(app))
        app.redact_display_text = lambda text: text.replace('1.1.1.1', '<address>')
        panel.refresh_items()
        assert '1.1.1.1' not in _status(app)
        del app.redact_display_text
        panel.refresh_items()
        assert raw in _status(app)
        assert item.error == raw


def _local_shell_listing(monkeypatch, tree, *, path_prefix: Path | None = None, home: Path | None = None):
    environment = dict(os.environ)
    if path_prefix is not None:
        environment['PATH'] = str(path_prefix) + os.pathsep + os.environ['PATH']
    if home is not None:
        environment['HOME'] = str(home)

    def run(command, **kwargs):
        result = subprocess.run(['/bin/sh', '-c', command], env=environment, capture_output=True, check=False)
        return result.stdout.decode('utf-8', 'surrogateescape'), result.stderr.decode('utf-8', 'replace') if result.returncode else None

    monkeypatch.setattr(tree._session, 'run', run)


@pytest.mark.parametrize('home_alias', [False, True])
def test_literal_listing_follows_a_symlinked_root(tmp_path, monkeypatch, home_alias):
    target = tmp_path / 'release'
    target.mkdir()
    (target / 'payload.txt').write_bytes(b'fixture')
    link = tmp_path / 'current'
    link.symlink_to(target, target_is_directory=True)
    tree = _make_tree()
    tree._literal_paths = tree._listing.literal_paths = True
    _local_shell_listing(monkeypatch, tree, home=link)
    path = '~' if home_alias else str(link)
    entries = tree._listing.list(path)
    assert [(entry['name'], entry['type']) for entry in entries] == [('payload.txt', 'file')]
    assert entries[0]['path'] == path.rstrip('/') + '/payload.txt'


@pytest.mark.skipif(shutil.which('busybox') is None, reason='requires BusyBox ls')
def test_busybox_listing_preserves_literal_names_and_child_link_types(tmp_path, monkeypatch):
    root = tmp_path / 'listing'
    root.mkdir()
    names = ['space name', "it's [1]", 'line\nname', 'back\\slash', 'trailing ']
    for name in names:
        (root / name).write_bytes(b'fixture')
    (root / 'folder').mkdir()
    (root / 'file link').symlink_to(root / names[0])
    (root / 'folder link').symlink_to(root / 'folder', target_is_directory=True)
    (root / 'broken').symlink_to(root / 'missing')
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    wrapper = bin_dir / 'ls'
    wrapper.write_text('#!/bin/sh\nexec ' + shutil.which('busybox') + ' ls "$@"\n')
    wrapper.chmod(0o755)
    tree = _make_tree()
    tree._literal_paths = tree._listing.literal_paths = True
    _local_shell_listing(monkeypatch, tree, path_prefix=bin_dir)
    entries = {entry['name']: entry for entry in tree._listing.list(str(root))}
    assert set(entries) == set(names + ['folder', 'file link', 'folder link', 'broken'])
    assert entries['file link']['type'] == 'file'
    assert entries['folder link']['type'] == 'directory'
    assert entries['broken']['type'] == 'other'


def test_portable_listing_fallback_does_not_hide_a_permission_error(monkeypatch):
    tree = _make_tree()
    tree._literal_paths = tree._listing.literal_paths = True
    run = Mock(side_effect=[('', "ls: invalid option -- 'b'"), ('', 'Permission denied'), ('', 'Permission denied')])
    monkeypatch.setattr(tree._session, 'run', run)
    with pytest.raises(RuntimeError, match='Permission denied'):
        tree._listing.list('/srv/folder')


@pytest.mark.parametrize('direction', ['upload', 'download'])
@pytest.mark.parametrize('path', ['$HOME/path [1]', '${HOME}/path [1]'])
def test_copy_normalizes_the_same_home_alias_as_the_remote_probe(monkeypatch, direction, path):
    monkeypatch.setattr('servonaut.utils.scp_client._answers', {'scp': True})
    service = SCPService()
    build = service.build_upload_command if direction == 'upload' else service.build_download_command
    command = build(local_path='/tmp/file', remote_path=path, host='web-1', username='deploy')
    assert next(arg for arg in command if arg.startswith('deploy@web-1:')).startswith('deploy@web-1:~/')


@pytest.mark.parametrize('path', ['~other/path', '~other'])
def test_copy_rejects_named_user_home_expansion(path):
    with pytest.raises(ValueError, match='home'):
        SCPService().build_upload_command('/tmp/file', path, 'web-1', 'deploy')


@pytest.mark.parametrize('value', [-1, float('nan'), float('inf'), True, 'invalid'])
def test_listing_allowance_rejects_unbounded_or_invalid_values(value):
    assert SSHConfig(listing_allowance_seconds=value).listing_allowance_seconds == SSHConfig().listing_allowance_seconds


@pytest.mark.parametrize('name', ['x/..', r'x\057..', r'x\000y'])
def test_literal_directory_parser_drops_invalid_basename_records(name):
    tree = _make_tree()
    tree._literal_paths = tree._listing.literal_paths = True
    assert tree._listing._parse_ls_output(f'total 1\n-rw-r--r-- 1 root root 1 Jan 1 00:00 {name}\n', '/srv') == []


@pytest.mark.asyncio
async def test_error_rows_retain_data_and_redraw_on_demo_change(monkeypatch):
    raw = 'Unexpected response for 1.1.1.1'
    tree = _make_tree()
    monkeypatch.setattr(tree, '_fetch_directory_async', AsyncMock(side_effect=RuntimeError(raw)))
    app = TreeApp(tree)
    async with app.run_test() as pilot:
        tree.navigate('/srv')
        await wait_until(lambda: not tree.is_listing)
        error = tree.root.children[0].children[0]
        tree._scrub = lambda text: text.replace('1.1.1.1', '<address>')
        tree.refresh_labels()
        assert '1.1.1.1' not in error.label.plain
        assert error.data and error.data.get('error') == raw


def test_listing_deadline_adds_a_configured_allowance(monkeypatch):
    config = AppConfig()
    config.ssh.connect_timeout = 7
    config.ssh.listing_allowance_seconds = 19
    config_manager = Mock()
    config_manager.get.return_value = config
    ssh_service = Mock()
    ssh_service.get_key_path.return_value = None
    from servonaut.services.connection_service import ConnectionService
    app = SimpleNamespace(
        config_manager=config_manager, ssh_service=ssh_service,
        connection_service=ConnectionService(config_manager),
    )
    assert asdict(config.ssh)['listing_allowance_seconds'] == 19
    instance = {'id': 'i-1', 'name': 'web-1', 'public_ip': '9.9.9.9', 'provider': 'aws'}
    tree = build_remote_session(app, instance)
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout='total 0\n', stderr=''))
    monkeypatch.setattr('servonaut.services.remote_session.run_ssh', run)
    tree.run('ls -la /srv')
    assert run.call_args.kwargs['timeout'] == 26


def test_listing_allowance_survives_a_configuration_round_trip(tmp_path):
    from servonaut.config.manager import ConfigManager

    manager = ConfigManager(config_path=tmp_path / 'config.json')
    config = manager.get()
    config.ssh.listing_allowance_seconds = 19
    manager.save(config)
    assert ConfigManager(config_path=tmp_path / 'config.json').load().ssh.listing_allowance_seconds == 19


@pytest.mark.parametrize('direction', ['upload', 'download'])
def test_relative_local_colon_paths_remain_local_operands(direction):
    service = SCPService()
    build = service.build_upload_command if direction == 'upload' else service.build_download_command
    command = build(local_path='backup:1/', remote_path='/srv/file', host='web-1', username='deploy')
    assert command[-2 if direction == 'upload' else -1] == './backup:1/'
