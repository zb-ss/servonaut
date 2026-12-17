"""Recovery handles are committed before a billed Hetzner submission."""

import asyncio
import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from threading import Barrier, Event
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.config.accounts import hetzner_accounts
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, HetznerAccount, HetznerConfig
from servonaut.services.hetzner_image_recovery import ImageRecoveryError, ImageRecoveryHoldUnverified
from servonaut.services.hetzner_service import HetznerError, HetznerService


@pytest.fixture
def recovery_config(tmp_path, monkeypatch):
    pytest.importorskip('hcloud')
    monkeypatch.delenv('SERVONAUT_HETZNER_API_URL', raising=False)
    monkeypatch.setattr('servonaut.config.manager.CONFIG_DIR', tmp_path)
    return HetznerConfig(
        api_token='test-token', recovery_project_id='1' * 32, cache_path=str(tmp_path / 'cache.json'),
        audit_path=str(tmp_path / 'audit.jsonl'),
    )


def _service(config, client, monkeypatch):
    service = HetznerService(config, allow_ambient_token=False)
    monkeypatch.setattr(service, '_get_image_action_client', lambda **_: client)
    return service


@pytest.mark.asyncio
async def test_cancelled_submit_can_be_recovered_and_replayed_without_post(recovery_config, monkeypatch):
    from requests.exceptions import ConnectionError

    client = MagicMock()
    client.images.get_all.return_value = []
    entered, release = Event(), Event()

    def interrupted_post(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        raise ConnectionError

    client.servers.create_image.side_effect = interrupted_post
    service = _service(recovery_config, client, monkeypatch)
    marker = await service.prepare_image_recovery('create', server_id=7)
    alternate = await service.prepare_image_recovery('create', server_id=7)
    assert alternate != marker
    task = asyncio.create_task(service.create_snapshot(7, 'Before upgrade', marker=marker))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        restarted = _service(recovery_config, client, monkeypatch)
        assert await restarted.prepare_image_recovery('create', server_id=7, marker=marker) == marker
        discovered = await restarted.get_snapshot_status(7)
        assert (discovered['marker'], discovered['status']) == (marker, 'unknown')
        replayed = await restarted.create_snapshot(7, 'Before upgrade', marker=marker)
        assert replayed['marker'] == marker
        assert replayed['status'] == 'unknown'
        with pytest.raises(HetznerError, match='unresolved'):
            await restarted.prepare_image_recovery('create', server_id=7)
        with pytest.raises(HetznerError, match='unresolved'):
            await restarted.create_snapshot(7, 'Different review', marker=alternate)
        with pytest.raises(HetznerError, match='different submission'):
            await restarted.create_snapshot(7, 'After upgrade', marker=marker)
    finally:
        release.set()
    client.servers.create_image.assert_called_once()


@pytest.mark.asyncio
async def test_recovery_handle_is_bound_to_a_credential_and_target(recovery_config, monkeypatch):
    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    marker = await service.prepare_image_recovery('create', server_id=7)
    wrong = _service(replace(
        recovery_config, api_token='other-test-token', recovery_project_id='2' * 32,
    ), client, monkeypatch)
    with pytest.raises(HetznerError, match='does not belong'):
        await wrong.create_snapshot(7, 'Before upgrade', marker=marker)
    with pytest.raises(HetznerError, match='does not belong'):
        await service.create_snapshot(8, 'Before upgrade', marker=marker)
    with pytest.raises(HetznerError, match='does not belong'):
        await wrong.get_snapshot_status(7, marker=marker)
    monkeypatch.setenv('SERVONAUT_HETZNER_API_URL', 'http://127.0.0.1:9000/v1')
    other_endpoint = _service(recovery_config, client, monkeypatch)
    with pytest.raises(HetznerError, match='could not be verified'):
        await other_endpoint.get_snapshot_status(7, marker=marker)
    client.servers.create_image.assert_not_called()


def test_unavailable_journal_blocks_submission(recovery_config, monkeypatch):
    client = MagicMock()
    Path(recovery_config.audit_path).with_name('hetzner-image-recovery').touch()
    service = _service(recovery_config, client, monkeypatch)

    with pytest.raises(HetznerError, match='recovery journal'):
        asyncio.run(service.create_snapshot(7, 'Before upgrade'))

    client.servers.create_image.assert_not_called()


def test_clone_claim_survives_exit_inside_provider_post(recovery_config, monkeypatch, tmp_path):
    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    marker = asyncio.run(service.prepare_image_recovery('clone', image_id=51, name='web-1'))
    child = subprocess.run(
        [sys.executable, '-c', '''
import asyncio
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from servonaut.config import manager
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_service import HetznerService

config = HetznerConfig(api_token='test-token', recovery_project_id='1' * 32, audit_path=sys.argv[1])
manager.CONFIG_DIR = Path(sys.argv[3])
service = HetznerService(config, allow_ambient_token=False)
client = MagicMock()
client.images.get_by_id.return_value = SimpleNamespace(type='snapshot', status='available', architecture='x86', disk_size=40)
client.server_types.get_by_name.return_value = SimpleNamespace(name='cx23', disk=80, architecture='x86')
client.servers.create.side_effect = lambda **_kwargs: os._exit(42)
service._get_image_action_client = lambda **_: client
asyncio.run(service.clone_from_snapshot(51, 'web-1', marker=sys.argv[2], ssh_keys=[], allow_no_ssh_keys=True))
''', recovery_config.audit_path, marker, str(tmp_path)],
        capture_output=True, text=True, timeout=10,
    )
    assert child.returncode == 42, child.stderr

    restarted = _service(recovery_config, client, monkeypatch)
    pending = asyncio.run(restarted.list_pending_image_actions())
    assert pending == [{
        'operation': 'clone', 'name': 'web-1', 'image_id': 51, 'server_id': None,
        'action_id': None, 'marker': marker, 'status': 'unknown', 'accepted': None,
    }]
    client.servers.get_all.return_value = []
    result = asyncio.run(restarted.get_clone_status('web-1'))
    assert result['marker'] == marker
    assert result['image_id'] == 51
    assert result['status'] == 'unknown'
    replay = asyncio.run(restarted.clone_from_snapshot(
        51, 'web-1', marker=marker, ssh_keys=[], allow_no_ssh_keys=True,
    ))
    assert replay['status'] == 'unknown'
    client.servers.create.assert_not_called()
    client.servers.get_all.assert_called_with(
        name='web-1', label_selector=f'servonaut-clone-request={marker}',
    )
    database = Path(recovery_config.audit_path).with_name('hetzner-image-recovery') / 'receipts.sqlite3'
    if os.name == 'posix':
        assert stat.S_IMODE(database.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(database.stat().st_mode) == 0o600
    assert b'test-token' not in database.read_bytes()


def test_failed_snapshot_stays_pending_until_its_image_is_confirmed_absent(recovery_config, monkeypatch):
    from hcloud import APIException

    client = MagicMock()
    action = SimpleNamespace(
        id=87, status='error', command='create_image', error={'code': 'snap_failure'},
        resources=[{'id': 7, 'type': 'server'}, {'id': 51, 'type': 'image'}],
    )
    # An errored action can still include the billed image ID.
    client.servers.create_image.return_value = SimpleNamespace(image=None, action=action)
    client.servers.actions.get_by_id.return_value = action
    service = _service(recovery_config, client, monkeypatch)
    marker = asyncio.run(service.prepare_image_recovery('create', server_id=7))
    asyncio.run(service.create_snapshot(7, 'Before upgrade', marker=marker))
    status = asyncio.run(service.get_snapshot_status(7, marker=marker))
    assert (status['status'], status['image_id']) == ('failed', 51)
    assert asyncio.run(service.list_pending_image_actions())[0]['marker'] == marker
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.prepare_image_recovery('create', server_id=7))

    client.images.get_by_id.side_effect = APIException('not_found', 'No such image', {})
    status = asyncio.run(service.get_snapshot_status(7, marker=marker))
    assert status['status'] == 'failed'
    assert status['failure_reconciled'] is True
    assert asyncio.run(service.list_pending_image_actions()) == []
    assert asyncio.run(service.prepare_image_recovery('create', server_id=7)) != marker
    client.servers.create_image.assert_called_once()


def test_target_only_status_and_wait_discover_unique_submitted_receipt(recovery_config, monkeypatch):
    from hcloud import APIException

    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    asyncio.run(service.prepare_image_recovery('create', server_id=7))
    with pytest.raises(HetznerError, match='No submitted'):
        asyncio.run(service.get_snapshot_status(7))

    client.servers.create_image.side_effect = APIException('invalid_input', 'Rejected', {})
    first = asyncio.run(service.prepare_image_recovery('create', server_id=7))
    with pytest.raises(HetznerError, match='Hetzner rejected'):
        asyncio.run(service.create_snapshot(7, 'First snapshot', marker=first))
    assert asyncio.run(service.wait_for_snapshot(7))['marker'] == first

    second = asyncio.run(service.prepare_image_recovery('create', server_id=7))
    with pytest.raises(HetznerError, match='Hetzner rejected'):
        asyncio.run(service.create_snapshot(7, 'Second snapshot', marker=second))
    with pytest.raises(HetznerError, match=rf'Multiple submitted.*{second}, {first}'):
        asyncio.run(service.get_snapshot_status(7))
    assert asyncio.run(service.get_snapshot_status(7, marker=first))['status'] == 'failed'
    assert client.servers.create_image.call_count == 2


def _snapshot(marker, *, status='available'):
    return SimpleNamespace(
        id=51, type='snapshot', status=status, description='Before upgrade',
        labels={'servonaut-snapshot-request': marker}, architecture='x86', image_size=2.5,
        disk_size=40, protection={}, created_from=SimpleNamespace(data_model=SimpleNamespace(id=7, name=None)),
    )


def _action(status, *, command='create_image', resources=()):
    return SimpleNamespace(id=87, status=status, command=command, resources=resources, error=None)


def test_unresolved_claim_survives_project_alias_and_audit_path_change(recovery_config, monkeypatch, tmp_path):
    from requests.exceptions import ConnectionError

    client = MagicMock()
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []
    service = _service(replace(recovery_config, label='before'), client, monkeypatch)
    result = asyncio.run(service.create_snapshot(7, 'Before upgrade'))
    # The SDK's default endpoint and its explicit canonical equivalent are the same origin.
    monkeypatch.setenv('SERVONAUT_HETZNER_API_URL', 'https://API.HETZNER.CLOUD:443/v1/')
    alias = _service(replace(
        recovery_config, label='after', audit_path=str(tmp_path / 'different' / 'audit.jsonl'),
    ), client, monkeypatch)

    assert asyncio.run(alias.get_snapshot_status(7))['marker'] == result['marker']
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(alias.create_snapshot(7, 'Second snapshot'))
    client.servers.create_image.assert_called_once()


def test_post_hoc_snapshot_ids_cannot_bind_to_a_lost_submission(recovery_config, monkeypatch):
    from requests.exceptions import ConnectionError

    client = MagicMock()
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []
    service = _service(recovery_config, client, monkeypatch)
    marker = asyncio.run(service.create_snapshot(7, 'Before upgrade'))['marker']

    client.servers.actions.get_by_id.return_value = _action('error', resources=[
        {'type': 'server', 'id': 7}, {'type': 'image', 'id': 51},
    ])
    client.images.get_by_id.return_value = _snapshot('a' * 32)
    status = asyncio.run(service.get_snapshot_status(7, marker=marker, action_id=87, image_id=51))
    assert status['status'] == 'unknown' and status.get('observed_image_id') is None
    pending = asyncio.run(service.list_pending_image_actions())[0]
    assert (pending['status'], pending['action_id'], pending['image_id']) == ('unknown', None, None)

    client.servers.actions.get_by_id.return_value = _action('success', resources=[
        {'type': 'server', 'id': 7}, {'type': 'image', 'id': 51},
    ])
    client.images.get_all.return_value = [_snapshot(marker)]
    status = asyncio.run(service.get_snapshot_status(7, marker=marker, action_id=87))
    assert (status['status'], status['action_id'], status['image_id']) == ('unknown', None, None)
    assert status['observed_image_id'] == 51
    restarted = _service(recovery_config, client, monkeypatch)
    assert asyncio.run(restarted.get_snapshot_status(7, marker=marker))['action_id'] is None
    client.images.get_by_id.assert_not_called()
    client.servers.actions.get_by_id.assert_not_called()
    client.servers.create_image.assert_called_once()


def test_post_hoc_clone_ids_cannot_bind_to_a_lost_submission(recovery_config, monkeypatch):
    from requests.exceptions import ConnectionError

    client = MagicMock()
    client.images.get_by_id.return_value = _snapshot('a' * 32)
    client.server_types.get_by_name.return_value = SimpleNamespace(name='cx23', disk=80, architecture='x86')
    client.servers.create.side_effect = ConnectionError
    client.servers.get_all.return_value = []
    service = _service(recovery_config, client, monkeypatch)
    marker = asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[], allow_no_ssh_keys=True))['marker']
    client.servers.actions.get_by_id.return_value = _action(
        'success', command='create_server', resources=[{'type': 'server', 'id': 55}],
    )
    clone = SimpleNamespace(
        id=55, name='web-1', status='running', labels={}, image=SimpleNamespace(data_model=SimpleNamespace(id=51)),
        public_net=None, location=None, datacenter=None, server_type=None, created=None,
    )
    client.servers.get_by_id.return_value = clone
    status = asyncio.run(service.get_clone_status('web-1', marker=marker, server_id=55, action_id=87))
    assert status['status'] == 'unknown' and status.get('observed_server_id') is None
    pending = asyncio.run(service.list_pending_image_actions())[0]
    assert (pending['status'], pending['action_id'], pending['server_id']) == ('unknown', None, None)

    clone.labels = {'servonaut-clone-request': marker}
    clone.name = 'renamed-web-1'
    client.servers.get_all.return_value = [clone]
    status = asyncio.run(service.get_clone_status('web-1', marker=marker, server_id=55, action_id=87))
    assert (status['status'], status['action_id'], status['server_id']) == ('unknown', None, None)
    assert status['observed_server_id'] == 55
    assert status['observed_name'] == 'renamed-web-1'
    restarted = _service(recovery_config, client, monkeypatch)
    assert asyncio.run(restarted.get_clone_status('web-1'))['action_id'] is None
    client.servers.get_by_id.assert_not_called()
    client.servers.actions.get_by_id.assert_not_called()
    client.servers.create.assert_called_once()


def test_known_clone_id_can_resolve_after_rename_and_marker_removal(recovery_config, monkeypatch):
    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    journal = service._image_recovery_journal()
    receipt = journal.prepare("clone", "web-1", marker=None, name="web-1", image_id=51, server_id=None)
    assert journal.claim(receipt, "reviewed")
    journal.remember(receipt, {"status": "pending", "accepted": True, "server_id": 55}, from_submission=True)
    client.servers.get_by_id.return_value = SimpleNamespace(
        id=55, name="renamed-web-1", status="running", labels={},
        image=SimpleNamespace(data_model=SimpleNamespace(id=52)),
        public_net=None, location=None, datacenter=None, server_type=None, created=None,
    )
    status = asyncio.run(service.get_clone_status("web-1", marker=receipt["marker"]))
    assert (status["status"], status["server_id"], status["image_id"]) == ("success", 55, 51)
    assert status["server"]["name"] == "renamed-web-1"


def test_recreated_snapshot_is_observed_without_releasing_the_claim(recovery_config, monkeypatch):
    from requests.exceptions import ConnectionError

    client = MagicMock()
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []
    service = _service(recovery_config, client, monkeypatch)
    marker = asyncio.run(service.create_snapshot(7, 'Before upgrade'))['marker']
    original = _snapshot(marker)
    client.images.get_all.return_value = [original]
    assert asyncio.run(service.get_snapshot_status(7, image_id=51))['observed_image_id'] == 51
    # Recreating a snapshot with the same source and copied label proves only inventory.
    recreated = _snapshot(marker)
    recreated.id = 52
    recreated.description = 'Different snapshot'
    client.images.get_all.return_value = [recreated]
    status = asyncio.run(service.get_snapshot_status(7, image_id=52))
    assert (status['status'], status['marker'], status['accepted']) == ('unknown', marker, None)
    assert status['image_id'] is status['image'] is None
    assert status['observed_image_id'] == 52
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.prepare_image_recovery('create', server_id=7))
    client.servers.create_image.assert_called_once()


def test_snapshot_id_only_rechecks_recorded_action_before_marking_receipt_complete(recovery_config, monkeypatch):
    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    client.servers.create_image.return_value = SimpleNamespace(image=None, action=_action('running'))
    submitted = asyncio.run(service.create_snapshot(7, 'Before upgrade'))
    assert (submitted['status'], submitted['image_id']) == ('pending', None)
    client.images.get_by_id.return_value = _snapshot(submitted['marker'])

    def read_action(_action_id):
        with pytest.raises(HetznerError, match='unresolved'):
            asyncio.run(service.prepare_image_recovery('create', server_id=7))
        return _action('error', resources=[{'type': 'server', 'id': 7}, {'type': 'image', 'id': 51}])

    client.servers.actions.get_by_id.side_effect = read_action
    status = asyncio.run(service.get_snapshot_status(7, image_id=51))
    assert (status['status'], status['action_id'], status['image_id']) == ('failed', 87, 51)
    assert status['requires_reconciliation']
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.create_snapshot(7, 'Second snapshot'))
    client.servers.create_image.assert_called_once()


def test_clone_id_only_rechecks_recorded_action_before_marking_receipt_complete(recovery_config, monkeypatch):
    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    client.images.get_by_id.return_value = _snapshot('a' * 32)
    client.server_types.get_by_name.return_value = SimpleNamespace(name='cx23', disk=80, architecture='x86')
    client.servers.create.return_value = SimpleNamespace(server=None, action=_action('running', command='create_server'))
    submitted = asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[], allow_no_ssh_keys=True))
    assert (submitted['status'], submitted['server_id']) == ('pending', None)
    client.servers.get_by_id.return_value = SimpleNamespace(
        id=55, name='web-1', status='running', labels={'servonaut-clone-request': submitted['marker']},
        image=SimpleNamespace(data_model=SimpleNamespace(id=51)), public_net=None, location=None,
        datacenter=None, server_type=None, created=None,
    )

    def read_action(_action_id):
        with pytest.raises(HetznerError, match='unresolved'):
            asyncio.run(service.prepare_image_recovery('clone', image_id=51, name='web-1'))
        return _action('error', command='create_server', resources=[{'type': 'server', 'id': 55}])

    client.servers.actions.get_by_id.side_effect = read_action
    status = asyncio.run(service.get_clone_status('web-1', server_id=55))
    assert (status['status'], status['action_id'], status['server_id']) == ('failed', 87, 55)
    assert status['requires_reconciliation']
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[], allow_no_ssh_keys=True))
    client.servers.create.assert_called_once()


def test_snapshot_action_failure_without_image_id_stays_blocking_until_exact_image_absence(recovery_config, monkeypatch):
    from hcloud import APIException

    client = MagicMock()
    action = _action('error', resources=[{'id': 7, 'type': 'server'}])
    client.servers.create_image.return_value = SimpleNamespace(image=None, action=action)
    client.servers.actions.get_by_id.return_value = action
    client.images.get_all.return_value = []
    service = _service(recovery_config, client, monkeypatch)
    result = asyncio.run(service.create_snapshot(7, 'Before upgrade'))
    assert result['requires_reconciliation']
    marker = result['marker']
    status = asyncio.run(service.get_snapshot_status(7, marker=marker))
    assert status['status'] == 'failed' and status['requires_reconciliation']
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.prepare_image_recovery('create', server_id=7))

    client.images.get_all.return_value = [_snapshot(marker, status='creating')]
    status = asyncio.run(service.get_snapshot_status(7, marker=marker))
    assert (status['status'], status['image_id'], status['observed_image_id']) == ('failed', None, 51)
    assert status['requires_reconciliation']
    client.images.get_by_id.side_effect = APIException('not_found', 'No such image', {})
    assert asyncio.run(service.get_snapshot_status(7, marker=marker))['requires_reconciliation']
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.prepare_image_recovery('create', server_id=7))


def test_clone_action_failure_without_server_id_stays_blocking_after_empty_marker_search(recovery_config, monkeypatch):
    client = MagicMock()
    action = _action('error', command='create_server')
    client.images.get_by_id.return_value = _snapshot('a' * 32)
    client.server_types.get_by_name.return_value = SimpleNamespace(name='cx23', disk=80, architecture='x86')
    client.servers.create.return_value = SimpleNamespace(server=None, action=action)
    client.servers.actions.get_by_id.return_value = action
    client.servers.get_all.return_value = []
    service = _service(recovery_config, client, monkeypatch)
    result = asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[], allow_no_ssh_keys=True))

    assert result['requires_reconciliation']
    status = asyncio.run(service.get_clone_status('web-1', marker=result['marker']))
    assert status['status'] == 'failed' and status['requires_reconciliation']
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.prepare_image_recovery('clone', name='web-1', image_id=51))
    client.servers.create.assert_called_once()


def test_locked_response_is_a_definite_refusal(recovery_config, monkeypatch):
    from hcloud import APIException

    client = MagicMock()
    client.servers.create_image.side_effect = APIException('locked', 'Source server locked', {})
    service = _service(recovery_config, client, monkeypatch)
    marker = asyncio.run(service.prepare_image_recovery('create', server_id=7))

    with pytest.raises(HetznerError, match='Hetzner rejected.*locked'):
        asyncio.run(service.create_snapshot(7, 'Before upgrade', marker=marker))
    assert asyncio.run(service.list_pending_image_actions()) == []
    assert asyncio.run(service.prepare_image_recovery('create', server_id=7)) != marker
    client.images.get_all.assert_not_called()


@pytest.mark.parametrize('change', ['token', 'endpoint'])
def test_changed_credential_cannot_use_a_copied_marker_as_receipt_proof(recovery_config, monkeypatch, change):
    from requests.exceptions import ConnectionError

    original_client = MagicMock()
    original_client.servers.create_image.side_effect = ConnectionError
    original_client.images.get_all.return_value = []
    original = _service(recovery_config, original_client, monkeypatch)
    submitted = asyncio.run(original.create_snapshot(7, 'Before upgrade'))
    assert submitted['status'] == 'unknown'
    marker = submitted['marker']

    if change == 'token':
        recovery_config = replace(recovery_config, api_token='rotated-test-token')
    else:
        monkeypatch.setenv('SERVONAUT_HETZNER_API_URL', 'http://localhost:9000/v1')
    new_client = MagicMock()
    new_client.images.get_all.return_value = [_snapshot(marker)]
    rotated = _service(recovery_config, new_client, monkeypatch)

    with pytest.raises(HetznerError, match="current token can't check") as hold:
        asyncio.run(rotated.create_snapshot(7, 'Different review'))
    assert 'snapshot' in str(hold.value) and 'hetzner' in str(hold.value)
    assert marker not in str(hold.value)
    for attempt in (
        lambda: rotated.get_snapshot_status(7),
        lambda: rotated.get_snapshot_status(7, marker=marker),
        lambda: rotated.get_snapshot_status(7, image_id=51, action_id=87),
    ):
        with pytest.raises(HetznerError, match='could not be verified') as error:
            asyncio.run(attempt())
        assert 'snapshot-status SERVER_ID' in str(error.value)
        assert marker not in str(error.value)
    listed = asyncio.run(rotated.list_pending_image_actions())
    assert [(row['marker'], row['operation'], row['status'], row['credential_verified']) for row in listed] == [
        (marker, 'create', 'unknown', False),
    ]
    new_client.images.get_by_id.assert_not_called()
    new_client.images.get_all.assert_not_called()
    new_client.servers.actions.get_by_id.assert_not_called()
    new_client.servers.create_image.assert_not_called()

    assert asyncio.run(rotated.prepare_image_recovery('create', server_id=8)) != marker
    with pytest.raises(HetznerError, match='could not be verified'):
        asyncio.run(rotated.create_snapshot(7, 'Before upgrade', marker=marker))
    original_client.servers.create_image.assert_called_once()
    new_client.servers.create_image.assert_not_called()


def test_replacement_token_cannot_clear_previous_failure_using_404(recovery_config, monkeypatch):
    from hcloud import APIException

    original_client = MagicMock()
    action = _action('error', resources=[{'type': 'server', 'id': 7}, {'type': 'image', 'id': 51}])
    original_client.servers.create_image.return_value = SimpleNamespace(image=None, action=action)
    original = _service(recovery_config, original_client, monkeypatch)
    submitted = asyncio.run(original.create_snapshot(7, 'Before upgrade'))
    assert submitted['requires_reconciliation']

    other_client = MagicMock()
    other_client.images.get_by_id.side_effect = APIException('not_found', 'No such image', {})
    other_client.images.get_all.return_value = []
    replaced = _service(replace(recovery_config, api_token='foreign-test-token'), other_client, monkeypatch)
    with pytest.raises(HetznerError, match='could not be verified'):
        asyncio.run(replaced.get_snapshot_status(7, marker=submitted['marker']))
    with pytest.raises(HetznerError, match="not been checked with the current token"):
        asyncio.run(replaced.create_snapshot(7, 'Second snapshot'))
    other_client.images.get_by_id.assert_not_called()
    other_client.servers.actions.get_by_id.assert_not_called()
    other_client.servers.create_image.assert_not_called()


def test_access_to_one_returned_resource_verifies_only_its_receipt(recovery_config, monkeypatch):
    client_a = MagicMock()
    client_b = MagicMock()
    first = _service(recovery_config, client_a, monkeypatch)
    second = _service(replace(recovery_config, api_token='second-test-token'), client_b, monkeypatch)
    marker_a = asyncio.run(first.prepare_image_recovery('create', server_id=7))
    marker_b = asyncio.run(second.prepare_image_recovery('create', server_id=8))
    image_a = _snapshot(marker_a, status='creating')
    image_b = _snapshot(marker_b, status='creating')
    image_b.id = 52
    image_b.created_from.data_model.id = 8
    for client, image in ((client_a, image_a), (client_b, image_b)):
        client.servers.create_image.return_value = SimpleNamespace(image=image, action=None)
    assert asyncio.run(first.create_snapshot(7, 'First target', marker=marker_a))['image_id'] == 51
    assert asyncio.run(second.create_snapshot(8, 'Second target', marker=marker_b))['image_id'] == 52
    client_c = MagicMock()
    copied = _snapshot(marker_a)
    copied.id = 53
    client_c.images.get_all.return_value = [copied, image_b]
    client_c.images.get_by_id.side_effect = {51: image_a, 52: image_b}.__getitem__
    third = _service(replace(recovery_config, api_token='third-test-token'), client_c, monkeypatch)

    assert asyncio.run(third.get_snapshot_status(8))['marker'] == marker_b
    assert [receipt['marker'] for receipt in asyncio.run(third.list_pending_image_actions())] == [marker_b, marker_a]
    with pytest.raises(HetznerError, match='could not be verified') as error:
        asyncio.run(third.get_snapshot_status(7))
    assert marker_a not in str(error.value)
    client_c.images.get_by_id.assert_called_once_with(52)
    client_c.images.get_all.return_value = [image_a, image_b]
    assert asyncio.run(third.get_snapshot_status(7))['marker'] == marker_a
    client_c.images.get_all.side_effect = AssertionError('A proved credential needs no new inventory probe.')
    assert asyncio.run(third.get_snapshot_status(8, marker=marker_b))['image_id'] == 52
    assert asyncio.run(third.get_snapshot_status(7, marker=marker_a))['image_id'] == 51
    with pytest.raises(HetznerError, match='could not be verified'):
        asyncio.run(second.get_snapshot_status(7, marker=marker_a))
    client_b.images.get_by_id.return_value = image_a
    client_b.images.get_all.return_value = [image_a]
    assert asyncio.run(second.get_snapshot_status(7, marker=marker_a))['image_id'] == 51
    client_c.servers.create_image.assert_not_called()


def test_unopened_configured_alias_keeps_fence_after_rotation(recovery_config, monkeypatch):
    from requests.exceptions import ConnectionError

    alias_id = '2' * 32
    recovery_config.observe_recovery_aliases((alias_id,), recovery_config.api_token)
    client = MagicMock()
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []
    original = _service(recovery_config, client, monkeypatch)
    result = asyncio.run(original.create_snapshot(7, 'Before upgrade'))

    alias = _service(replace(recovery_config, recovery_project_id=alias_id, api_token='rotated-token'), client, monkeypatch)
    with pytest.raises(HetznerError, match="current token can't check") as error:
        asyncio.run(alias.create_snapshot(7, 'Another review'))
    assert result['marker'] not in str(error.value)
    client.servers.create_image.assert_called_once()


@pytest.mark.asyncio
async def test_concurrent_alias_openings_share_one_paid_claim(recovery_config, monkeypatch):
    from requests.exceptions import ConnectionError

    client = MagicMock()
    preflight = Barrier(2)
    client.servers.get_by_id.side_effect = lambda _server_id: preflight.wait(timeout=5)
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []
    first = _service(recovery_config, client, monkeypatch)
    second = _service(replace(recovery_config, recovery_project_id='2' * 32), client, monkeypatch)
    first_marker, second_marker = await asyncio.gather(
        first.prepare_image_recovery('create', server_id=7), second.prepare_image_recovery('create', server_id=7),
    )
    results = await asyncio.gather(
        first.create_snapshot(7, 'First review', marker=first_marker),
        second.create_snapshot(7, 'Second review', marker=second_marker),
        return_exceptions=True,
    )
    assert sum(isinstance(result, dict) and result['status'] == 'unknown' for result in results) == 1
    assert sum(isinstance(result, HetznerError) and 'unresolved' in str(result) for result in results) == 1
    client.servers.create_image.assert_called_once()


@pytest.mark.parametrize(("identity", "guidance"), [
    ("", "Save this Hetzner project in settings"),
    (None, "restore a trusted local configuration backup"),
], ids=["unsaved", "unverified"])
def test_unassigned_configuration_cannot_prepare_paid_write(recovery_config, monkeypatch, identity, guidance):
    client = MagicMock()
    service = _service(replace(recovery_config, recovery_project_id=identity), client, monkeypatch)

    with pytest.raises(HetznerError, match=guidance):
        asyncio.run(service.create_snapshot(7, 'Before upgrade'))
    client.servers.get_by_id.assert_not_called()
    client.servers.create_image.assert_not_called()


def test_stale_alias_metadata_blocks_paid_paths_but_allows_trusted_status(recovery_config, monkeypatch):
    from requests.exceptions import ConnectionError

    client = MagicMock()
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []
    service = _service(recovery_config, client, monkeypatch)
    receipt = asyncio.run(service.create_snapshot(7, 'Before upgrade'))
    monkeypatch.setattr(recovery_config, 'recovery_aliases_match_credential', lambda _: False)

    with pytest.raises(HetznerError, match='Reload Hetzner project settings'):
        asyncio.run(service.create_snapshot(7, 'Before upgrade', marker=receipt['marker']))
    with pytest.raises(HetznerError, match='Reload Hetzner project settings'):
        asyncio.run(service.prepare_image_recovery('create', server_id=8))
    assert asyncio.run(service.get_snapshot_status(7))['marker'] == receipt['marker']
    client.servers.create_image.assert_called_once()


def test_replacement_token_cannot_report_unrelated_resource_as_historical_target_status(recovery_config, monkeypatch):
    client = MagicMock()

    def submit(_server, **kwargs):
        return SimpleNamespace(image=_snapshot(kwargs['labels']['servonaut-snapshot-request']), action=None)

    client.servers.create_image.side_effect = submit
    original = _service(recovery_config, client, monkeypatch)
    receipt = asyncio.run(original.create_snapshot(7, 'Before upgrade'))
    assert receipt['status'] == 'success'
    foreign = MagicMock()
    replacement = _service(replace(recovery_config, api_token='foreign-test-token'), foreign, monkeypatch)
    foreign_image = _snapshot('a' * 32)
    foreign_image.id = 52
    foreign.images.get_by_id.return_value = foreign_image

    with pytest.raises(HetznerError, match='could not be verified'):
        asyncio.run(replacement.get_snapshot_status(7, image_id=52))
    with pytest.raises(HetznerError, match='could not be verified'):
        asyncio.run(replacement.get_snapshot_status(7, image_id=52, marker='a' * 32))
    foreign.images.get_by_id.assert_not_called()

    foreign_image.created_from.data_model.id = 8
    assert asyncio.run(replacement.get_snapshot_status(8, image_id=52))['status'] == 'success'
    assert asyncio.run(replacement.prepare_image_recovery('create', server_id=7)) != receipt['marker']


def test_unassigned_legacy_receipt_is_not_reassociated_by_new_token(recovery_config, monkeypatch, tmp_path):
    original = _service(recovery_config, MagicMock(), monkeypatch)
    directory = tmp_path / 'hetzner-image-recovery'
    directory.mkdir(mode=0o700)
    database = directory / 'receipts.sqlite3'
    marker = 'b' * 32
    fd = os.open(database, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with sqlite3.connect(database) as connection:
        connection.execute('''CREATE TABLE receipts (
            marker TEXT PRIMARY KEY, scope TEXT NOT NULL, operation TEXT NOT NULL, target TEXT NOT NULL,
            name TEXT, server_id INTEGER, image_id INTEGER, action_id INTEGER, intent TEXT,
            resource_missing INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL
        )''')
        connection.execute(
            """INSERT INTO receipts (marker, scope, operation, target, server_id, image_id, action_id, status)
               VALUES (?, ?, 'create', '7', 7, 51, 87, 'success')""",
            (marker, original._image_recovery_digest('project', 'https://api.hetzner.cloud/v1')),
        )

    rotated_client = MagicMock()
    rotated = _service(replace(recovery_config, api_token='rotated-token'), rotated_client, monkeypatch)
    with pytest.raises(HetznerError, match='another project on this device') as error:
        asyncio.run(rotated.create_snapshot(7, 'Another review'))
    assert marker not in str(error.value)
    rotated_client.servers.create_image.assert_not_called()

    original._get_image_action_client().images.get_all.return_value = []
    migrated = asyncio.run(original.get_snapshot_status(7))
    assert (migrated['marker'], migrated['status']) == (marker, 'unknown')
    assert migrated['accepted'] is migrated['image_id'] is migrated['action_id'] is None
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(original.prepare_image_recovery('create', server_id=7))


@pytest.mark.parametrize('kind', ['snapshot', 'clone'])
@pytest.mark.parametrize('replaced_slot', ['primary', 'secondary'])
def test_lost_project_identity_and_token_rotation_cannot_resubmit(
    recovery_config, monkeypatch, tmp_path, kind, replaced_slot,
):
    from requests.exceptions import ConnectionError

    config_path = tmp_path / 'config.json'
    config = AppConfig(hetzner=replace(
        recovery_config, enabled=True, recovery_project_id='',
        accounts=[HetznerAccount(label='additional', api_token='additional-fixture')],
    ))
    manager = ConfigManager(config_path=config_path)
    manager.save(config)
    selected = 0 if replaced_slot == 'primary' else 1
    original_config = hetzner_accounts(manager.load())[selected][1]
    client = MagicMock()
    client.images.get_all.return_value = []
    client.images.get_by_id.return_value = _snapshot('a' * 32)
    client.server_types.get_by_name.return_value = SimpleNamespace(name='cx23', disk=80, architecture='x86')
    client.servers.get_all.return_value = []
    client.servers.create.side_effect = client.servers.create_image.side_effect = ConnectionError

    def submit(service):
        if kind == 'snapshot':
            return asyncio.run(service.create_snapshot(7, 'Before upgrade'))
        return asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[], allow_no_ssh_keys=True))

    original = _service(original_config, client, monkeypatch)
    first = submit(original)
    assert first['status'] == 'unknown'
    data = json.loads(config_path.read_text())
    target = data['hetzner'] if selected == 0 else data['hetzner']['accounts'][0]
    target.pop('recovery_project_id')
    target['api_token'] = 'rotated-fixture'
    if selected == 0:
        config_path.with_name('.config.json.hetzner-project').unlink()
    config_path.write_text(json.dumps(data))
    replacement = hetzner_accounts(ConfigManager(config_path=config_path).load())[selected][1]
    assert replacement.recovery_scope_id and replacement.recovery_scope_id != original_config.recovery_scope_id

    fresh = _service(replacement, MagicMock(), monkeypatch)
    with pytest.raises(HetznerError, match='another project on this device') as failure:
        submit(fresh)
    assert first['marker'] not in str(failure.value)
    fresh._get_image_action_client().servers.create_image.assert_not_called()
    fresh._get_image_action_client().servers.create.assert_not_called()
    mutation = client.servers.create_image if kind == 'snapshot' else client.servers.create
    mutation.assert_called_once()
    if kind == 'clone':
        sdk = MagicMock()
        monkeypatch.setattr(fresh, '_get_client', lambda: sdk)
        with pytest.raises(HetznerError, match='another project on this device'):
            asyncio.run(fresh.create_server('Web-1', allow_no_ssh_keys=True))
        assert sdk.mock_calls == []


@pytest.mark.parametrize('established_before_claim', [True, False])
def test_prior_success_in_another_scope_cannot_prove_provider_project_disjointness(
    recovery_config, monkeypatch, established_before_claim,
):
    first = _service(recovery_config, MagicMock(), monkeypatch)._image_recovery_journal()
    second_config = replace(recovery_config, api_token='other-fixture', recovery_project_id='2' * 32)
    second_service = _service(second_config, MagicMock(), monkeypatch)
    second = second_service._image_recovery_journal()
    proof = second.prepare('create', '8', marker=None, server_id=8, image_id=None, name=None)
    second.claim(proof, 'independent-original-claim')
    receipt = first.prepare('clone', 'web-1', marker=None, server_id=None, image_id=51, name='web-1')
    accepted = {'status': 'success', 'accepted': True, 'image_id': 54}
    if established_before_claim:
        second.remember(proof, accepted, from_submission=True)
    first.claim(receipt, 'first-same-name-claim')
    if not established_before_claim:
        second.remember(proof, accepted, from_submission=True)

    with pytest.raises(HetznerError, match='another project on this device') as failure:
        second_service._refuse_unresolved_server_launch('Web-1')
    assert receipt['marker'] not in str(failure.value)
    with pytest.raises(HetznerError, match='another project on this device'):
        asyncio.run(second_service.prepare_image_recovery('clone', name='Web-1', image_id=51))
    assert asyncio.run(second_service.prepare_image_recovery('clone', name='web-2', image_id=51))

    first.remember(receipt, {'status': 'failed', 'accepted': False, '_resource_missing': True}, from_submission=True)
    assert asyncio.run(second_service.prepare_image_recovery('clone', name='Web-1', image_id=51))
    second_service._refuse_unresolved_server_launch('Web-1')


@pytest.mark.parametrize('operation', ['clone', 'grouped_server_create'])
def test_server_launch_operations_share_one_same_name_write_fence(recovery_config, monkeypatch, operation):
    service = _service(recovery_config, MagicMock(), monkeypatch)
    journal = service._image_recovery_journal()
    receipt = journal.prepare(operation, 'web-1', marker=None, server_id=None, image_id=None, name='web-1')
    other_operation = 'grouped_server_create' if operation == 'clone' else 'clone'
    alternate = journal.prepare(other_operation, 'Web-1', marker=None, server_id=None, image_id=None, name='Web-1')
    journal.claim(receipt, 'original')
    with pytest.raises(HetznerError, match='unresolved'):
        service._refuse_unresolved_server_launch('Web-1')
    with pytest.raises(HetznerError, match='unresolved'):
        service._journal_call(journal.claim, alternate, 'competing')
    service._refuse_unresolved_server_launch('web-2')


@pytest.mark.parametrize('first_operation', ['clone', 'grouped'])
def test_grouped_and_clone_claims_share_casefolded_fence_across_credentials(
    recovery_config, monkeypatch, first_operation,
):
    from servonaut.services.hetzner_image_recovery import ImageRecoveryCredentialUnverified

    original = _service(recovery_config, MagicMock(), monkeypatch)
    other_config = replace(recovery_config, api_token='other-fixture', recovery_project_id='2' * 32)
    alternate = _service(other_config, MagicMock(), monkeypatch)
    grouped = original._grouped_launch_journal()
    images = alternate._image_recovery_journal()
    grouped_receipt = grouped.prepare_launch('web-1', 'web-1', 13, 'grouped-review')
    clone_receipt = images.prepare(
        'clone', 'WEB-1', marker=None, server_id=None, image_id=51, name='WEB-1',
    )
    first, second = ((grouped, grouped_receipt, 'grouped-review'), (images, clone_receipt, 'clone-review'))
    if first_operation == 'clone':
        first, second = second, first

    first_journal, first_receipt, first_intent = first
    second_journal, second_receipt, second_intent = second
    assert first_journal.claim(first_receipt, first_intent)
    with pytest.raises(ImageRecoveryCredentialUnverified) as refused:
        second_journal.claim(second_receipt, second_intent)
    assert first_receipt['marker'] not in str(refused.value)

    unrelated = grouped.prepare_launch('web-2', 'web-2', 13, 'unrelated-review')
    assert grouped.claim(unrelated, 'unrelated-review')


@pytest.mark.parametrize('kind', ['prepared_clone', 'rejected_clone', 'successful_clone', 'numeric_snapshot'])
def test_ordinary_server_launch_preserves_unrelated_and_resolved_cases(recovery_config, monkeypatch, kind):
    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    monkeypatch.setattr(service, '_get_client', lambda: client)
    monkeypatch.setattr(service, '_server_to_dict', lambda _: {'id': 55})
    journal = service._image_recovery_journal()
    if kind == 'numeric_snapshot':
        claim = journal.prepare('create', '7', marker=None, server_id=7, image_id=None, name=None)
        journal.claim(claim, 'snapshot')
        name = '7'
    else:
        name = 'web-1'
        claim = journal.prepare('clone', name, marker=None, server_id=None, image_id=51, name=name)
        if kind != 'prepared_clone':
            journal.claim(claim, 'clone')
            if kind == 'successful_clone':
                journal.remember(claim, {'status': 'success', 'accepted': True, 'server_id': 54}, from_submission=True)
            else:
                journal.remember(claim, {'status': 'failed', 'accepted': False, '_resource_missing': True},
                                 from_submission=True)
    client.servers.create.return_value = SimpleNamespace(server=SimpleNamespace(id=55, name=name))
    assert asyncio.run(service.create_server(name, allow_no_ssh_keys=True, wait_until_running=False)) == {'id': 55}
    client.servers.create.assert_called_once()


@pytest.mark.asyncio
async def test_pending_images_excludes_grouped_launches_kept_in_the_shared_journal(recovery_config, monkeypatch):
    service = _service(recovery_config, MagicMock(), monkeypatch)
    journal = service._image_recovery_journal()
    grouped = journal.prepare(
        'grouped_server_create', 'web-1', marker=None, server_id=None, image_id=None, name='web-1',
    )
    assert journal.claim(grouped, 'grouped-launch')
    assert await service.list_pending_image_actions() == []

    snapshot = journal.prepare('create', '7', marker=None, server_id=7, image_id=None, name=None)
    assert journal.claim(snapshot, 'snapshot')
    (receipt,) = await service.list_pending_image_actions()
    assert (receipt['operation'], receipt['marker']) == ('create', snapshot['marker'])


@pytest.mark.asyncio
async def test_ordinary_inflight_server_post_prevents_a_parallel_clone_of_its_name(recovery_config, monkeypatch):
    client = MagicMock()
    service = _service(recovery_config, client, monkeypatch)
    monkeypatch.setattr(service, '_get_client', lambda: client)
    monkeypatch.setattr(service, '_server_to_dict', lambda _: {'id': 55})
    client.images.get_by_id.return_value = _snapshot('a' * 32)
    client.server_types.get_by_name.return_value = SimpleNamespace(name='cx23', disk=80, architecture='x86')
    entered, release = Event(), Event()

    def submit(**_):
        entered.set()
        assert release.wait(5)
        return SimpleNamespace(server=SimpleNamespace(id=55, name='web-1'))

    client.servers.create.side_effect = submit
    ordinary = asyncio.create_task(service.create_server('web-1', allow_no_ssh_keys=True, wait_until_running=False))
    try:
        assert await asyncio.to_thread(entered.wait, 5)
        with pytest.raises(ValueError, match='already in progress'):
            await service.clone_from_snapshot(51, 'Web-1', ssh_keys=[], allow_no_ssh_keys=True)
        client.servers.create.assert_called_once()
    finally:
        release.set()
        assert await ordinary == {'id': 55}


def _rotated_hold(recovery_config, monkeypatch):
    """Leave one unknown snapshot receipt, then rotate the token."""
    from requests.exceptions import ConnectionError

    client = MagicMock()
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []
    original = _service(recovery_config, client, monkeypatch)
    marker = asyncio.run(original.create_snapshot(7, 'Before upgrade'))['marker']
    rotated = _service(replace(recovery_config, api_token='rotated-test-token'), MagicMock(), monkeypatch)
    return original, rotated, marker


def _hold_row(journal, marker):
    return journal.find_unverified('create', '7', marker)


def _release(journal, row, audit_path):
    return journal.acknowledge(
        row,
        lambda current: {
            'marker': current['marker'], 'recorded_at': 1.0, 'operation': current['operation'],
            'disposition': 'operator_released_without_provider_evidence',
        },
        audit_path=str(audit_path), release_unverified=True,
    )


def test_find_unverified_returns_only_the_rotated_hold(recovery_config, monkeypatch):
    original, rotated, marker = _rotated_hold(recovery_config, monkeypatch)

    assert _hold_row(rotated._image_recovery_journal(), marker)['marker'] == marker
    assert _hold_row(original._image_recovery_journal(), marker) is None
    foreign = _service(
        replace(recovery_config, api_token='other-test-token', recovery_project_id='2' * 32), MagicMock(), monkeypatch,
    )
    with pytest.raises(ImageRecoveryError):
        _hold_row(foreign._image_recovery_journal(), marker)
    unverified = _service(replace(recovery_config, api_token='rotated-test-token', recovery_project_id=''),
                          MagicMock(), monkeypatch)
    with pytest.raises(ImageRecoveryError):
        _hold_row(unverified._image_recovery_journal(), marker)
    with pytest.raises(ImageRecoveryError):
        rotated._project_recovery_journal('volume').find_unverified('create', '7', marker)


def test_release_unverified_needs_a_rotated_verified_project(recovery_config, monkeypatch, tmp_path):
    audit = tmp_path / 'release-audit.jsonl'
    original, rotated, marker = _rotated_hold(recovery_config, monkeypatch)
    journal = rotated._image_recovery_journal()
    row = _hold_row(journal, marker)

    with pytest.raises(ImageRecoveryError):
        _release(original._image_recovery_journal(), row, audit)
    with pytest.raises(ImageRecoveryError):
        _release(rotated._project_recovery_journal('volume'), row, audit)
    unverified = _service(replace(recovery_config, api_token='rotated-test-token', recovery_project_id=''),
                          MagicMock(), monkeypatch)
    with pytest.raises(ImageRecoveryError):
        _release(unverified._image_recovery_journal(), row, audit)
    with pytest.raises(HetznerError, match="current token can't check"):
        asyncio.run(rotated.create_snapshot(7, 'Different review'))
    with pytest.raises(ImageRecoveryError):
        journal.pending()

    assert _release(journal, row, audit)['marker'] == marker
    assert _hold_row(journal, marker) is None
    assert asyncio.run(rotated.list_pending_image_actions()) == []
    assert asyncio.run(rotated.prepare_image_recovery('create', server_id=7))
    with pytest.raises(ImageRecoveryError):
        _release(journal, row, audit)


def test_pending_lists_unverified_grouped_launch_after_rotation(recovery_config, monkeypatch):
    original = _service(recovery_config, MagicMock(), monkeypatch)
    journal = original._grouped_launch_journal()
    receipt = journal.prepare_launch('web-1', 'web-1', 23, 'review')
    assert journal.claim(receipt, 'review')
    rotated = _service(replace(recovery_config, api_token='rotated-test-token'), MagicMock(), monkeypatch)

    assert original._image_recovery_journal().pending(include_unverified=True) == []
    rows = rotated._image_recovery_journal().pending(include_unverified=True)
    assert [(row['operation'], row['credential_verified']) for row in rows] == [('grouped_server_create', False)]
    assert 'grouped launch' in str(
        _expect_hold(lambda: rotated._grouped_launch_journal().prepare_launch('web-1', 'web-1', 23, 'again')),
    )


def _expect_hold(call):
    with pytest.raises(ImageRecoveryHoldUnverified) as hold:
        call()
    return hold.value


def test_a_hold_does_not_expire(recovery_config, monkeypatch):
    _, rotated, marker = _rotated_hold(recovery_config, monkeypatch)
    ten_years = time.time() + 10 * 365 * 86400
    monkeypatch.setattr('servonaut.services.hetzner_image_recovery.time', lambda: ten_years)

    hold = _expect_hold(lambda: rotated._image_recovery_journal().prepare(
        'create', '7', marker=None, server_id=7, image_id=None, name=None,
    ))
    assert hold.operation is not None and marker not in str(hold)


def test_unresolved_refusal_points_to_the_release_without_the_marker(recovery_config, monkeypatch):
    _original, rotated, marker = _rotated_hold(recovery_config, monkeypatch)

    with pytest.raises(HetznerError, match='could not be verified') as error:
        asyncio.run(rotated.get_snapshot_status(7, marker=marker))
    assert 'snapshot-status SERVER_ID' in str(error.value)
    assert '--release-unverified --marker MARKER' in str(error.value)
    assert marker not in str(error.value)


def test_released_receipt_is_readable_with_the_rotated_token(recovery_config, monkeypatch, tmp_path):
    _original, _rotated, marker = _rotated_hold(recovery_config, monkeypatch)
    client = MagicMock()
    rotated = _service(replace(recovery_config, api_token='rotated-test-token'), client, monkeypatch)
    journal = rotated._image_recovery_journal()
    _release(journal, _hold_row(journal, marker), tmp_path / 'audit.jsonl')

    result = asyncio.run(rotated.get_snapshot_status(7, marker=marker))

    assert result['status'] == 'unknown'
    assert set(result) == {'status', 'disposition', 'next_step'}
    assert 'released without provider evidence' in result['next_step']
    assert result['disposition'] == 'operator_released_without_provider_evidence'
    assert client.mock_calls == []
