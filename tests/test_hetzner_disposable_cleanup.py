"""Disposable creation and deletion receipts over the hcloud transport."""

import asyncio
import json
import sqlite3
from datetime import datetime
from threading import Event
from urllib.parse import urlsplit

import pytest
from requests import Response
from requests.adapters import HTTPAdapter
from requests.exceptions import ConnectionError, ReadTimeout
from urllib3.exceptions import MaxRetryError, NewConnectionError

from servonaut.config.schema import HetznerConfig
from servonaut.services import hetzner_disposable_cleanup
from servonaut.services.hetzner_disposable_cleanup import DISPOSABLE_SERVER_LABEL
from servonaut.services.hetzner_service import HetznerCreateIncomplete, HetznerError, HetznerService

pytestmark = pytest.mark.asyncio

_CREATED = '2025-01-01T00:00:00Z'


class Provider:
    def __init__(self):
        self.servers = {}
        self.writes = []
        self.create_status = 201
        self.malformed_create = False
        self.delete_status = 200
        self.delete_code = 'not_found'
        self.action_status = 'running'
        self.extra_action_resources = []

    @property
    def server(self) -> dict | None:
        return self.servers.get(11)

    def send(self, request, **kwargs):
        url = urlsplit(request.url)
        assert url.netloc == 'fixture.invalid' and url.path.startswith('/v1/')
        operation = (request.method, url.path)
        if operation == ('POST', '/v1/servers'):
            body = json.loads(request.body)
            self.writes.append(operation)
            if self.create_status != 201:
                code = 'bad_gateway' if self.create_status == 502 else 'uniqueness_error'
                return self.error(self.create_status, code)
            server_id = 11 + len(self.servers)
            server = {'id': server_id, 'name': body['name'], 'created': _CREATED, 'status': 'running',
                      'labels': body.get('labels', {}), 'protection': {'delete': False}}
            self.servers[server_id] = server
            if self.malformed_create:
                return self.response(201, {'server': server})
            return self.response(201, {
                'server': server, 'action': {**self.action(server_id), 'command': 'create_server'},
                'next_actions': [], 'root_password': None,
            })
        if operation == ('GET', '/v1/servers'):
            rows = list(self.servers.values())
            return self.response(200, {'servers': rows, 'meta': {'pagination': {
                'page': 1, 'next_page': None, 'last_page': 1, 'total_entries': len(rows),
            }}})
        prefix, _, resource_id = url.path.rpartition('/')
        if resource_id.isdecimal():
            identifier = int(resource_id)
            if operation[0] == 'GET' and prefix == '/v1/servers/actions':
                return self.response(200, {'action': self.action(identifier - 62)})
            if prefix == '/v1/servers':
                if operation[0] == 'GET':
                    if identifier not in self.servers:
                        return self.error(404, 'not_found')
                    return self.response(200, {'server': self.servers[identifier]})
                if operation[0] == 'DELETE':
                    self.writes.append(operation)
                    if self.delete_status != 200:
                        return self.error(self.delete_status, self.delete_code)
                    return self.response(200, {'action': self.action(identifier)})
        raise AssertionError('Unexpected fixture operation')

    def action(self, server_id: int) -> dict:
        return {
            'id': server_id + 62, 'command': 'delete_server', 'status': self.action_status,
            'resources': [{'id': server_id, 'type': 'server'}, *self.extra_action_resources],
            'progress': 0, 'started': _CREATED,
        }

    @staticmethod
    def response(status, body):
        response = Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        return response

    def error(self, status, code):
        return self.response(status, {'error': {'code': code, 'message': 'fixture only', 'details': {}}})


@pytest.fixture
def setup(tmp_path, monkeypatch):
    pytest.importorskip('hcloud')
    wire = Provider()
    monkeypatch.setattr('servonaut.config.manager.CONFIG_DIR', tmp_path)
    monkeypatch.setenv('SERVONAUT_HETZNER_API_URL', 'https://fixture.invalid/v1')
    monkeypatch.setattr(HTTPAdapter, 'send', lambda _, request, **kwargs: wire.send(request, **kwargs))
    service = HetznerService(HetznerConfig(
        api_token='fixture-only', recovery_project_id='3' * 32, require_ssh_keys_on_create=False,
        cache_path=str(tmp_path / 'inventory.json'), audit_path=str(tmp_path / 'audit.jsonl'),
    ), allow_ambient_token=False)
    return service, wire


async def test_information_only_preview_never_creates_a_local_review(setup, tmp_path):
    service, wire = setup
    assert await service.preview_disposable_cleanup() == {'account': 'hetzner', 'candidates': [], 'skipped': []}
    assert wire.writes == []
    assert not (tmp_path / 'hetzner-disposable-cleanup').exists()


@pytest.mark.parametrize('disposable', [False, True], ids=['stock', 'disposable'])
async def test_cancelled_creation_still_records_accepted_server(setup, tmp_path, monkeypatch, disposable: bool) -> None:
    service, wire = setup
    request_started, release_response, recorded = Event(), Event(), Event()
    send, audit = wire.send, service._audit
    cached = tmp_path / 'inventory.json'
    cached.write_text('{}')

    def delayed(request, **kwargs):
        if request.method == 'POST':
            request_started.set()
            assert release_response.wait(5)
        return send(request, **kwargs)

    def observed(action, target, **fields):
        audit(action, target, **fields)
        if action == 'create_server':
            recorded.set()

    monkeypatch.setattr(wire, 'send', delayed)
    monkeypatch.setattr(service, '_audit', observed)
    create = asyncio.create_task(service.create_server('scratch-1', wait_until_running=False, disposable=disposable))
    try:
        assert await asyncio.to_thread(request_started.wait, 5)
        create.cancel()
        with pytest.raises(asyncio.CancelledError):
            await create
    finally:
        release_response.set()
    assert await asyncio.to_thread(recorded.wait, 5)
    assert wire.writes == [('POST', '/v1/servers')]
    rows = [json.loads(line) for line in (tmp_path / 'audit.jsonl').read_text().splitlines()]
    assert (rows[-1]['disposition'], rows[-1]['server_id'], rows[-1]['success']) == ('accepted', 11, True)
    assert not cached.exists()
    if disposable:
        assert (await service.preview_disposable_cleanup())['candidates'] == [{'id': 11, 'name': 'scratch-1'}]


async def test_accepted_disposable_create_preserves_id_when_sdk_cannot_decode_action(setup, tmp_path) -> None:
    service, wire = setup
    wire.malformed_create = True
    with pytest.raises(HetznerCreateIncomplete, match='Server 11 was created'):
        await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    assert (await service.preview_disposable_cleanup())['candidates'] == [{'id': 11, 'name': 'scratch-1'}]
    assert json.loads((tmp_path / 'audit.jsonl').read_text().splitlines()[-1])['server_id'] == 11
    assert wire.writes == [('POST', '/v1/servers')]


@pytest.mark.parametrize(
    ('http_status', 'disposable', 'error', 'message', 'disposition'),
    [
        (409, True, HetznerError, 'already in use', 'rejected'),
        (502, False, HetznerCreateIncomplete, 'creation is unverified', 'unverified'),
        (504, True, HetznerCreateIncomplete, 'creation is unverified', 'unverified'),
    ],
)
async def test_create_uses_observed_status_and_single_attempt(
    setup, tmp_path, http_status: int, disposable: bool, error: type[HetznerError], message: str, disposition: str,
) -> None:
    service, wire = setup
    wire.create_status = http_status
    with pytest.raises(error, match=message) as failure:
        await service.create_server('scratch-1', wait_until_running=False, disposable=disposable)
    assert type(failure.value) is error
    assert 'fixture only' not in str(failure.value)
    assert wire.writes == [('POST', '/v1/servers')]
    audit = (tmp_path / 'audit.jsonl').read_text()
    assert 'fixture only' not in audit
    assert json.loads(audit.splitlines()[-1])['disposition'] == disposition


@pytest.mark.parametrize('failure_type', ['connect', 'read', 'disconnect'])
async def test_create_classifies_only_proven_connect_failure_as_not_sent(
    setup, tmp_path, monkeypatch, failure_type: str,
) -> None:
    service, _ = setup
    reason = NewConnectionError(None, 'fixture transport detail')
    connect_failure = ConnectionError(MaxRetryError(None, '/v1/servers', reason))
    errors = {'connect': connect_failure, 'read': ReadTimeout('fixture read detail'), 'disconnect': ConnectionError()}
    calls = []

    def fail(_, request, **kwargs):
        calls.append(request.method)
        raise errors[failure_type]

    monkeypatch.setattr(HTTPAdapter, 'send', fail)
    expected = 'not_sent' if failure_type == 'connect' else 'unverified'
    with pytest.raises(HetznerError, match='was not sent' if expected == 'not_sent' else 'creation is unverified'):
        await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    assert calls == ['POST']
    audit = (tmp_path / 'audit.jsonl').read_text()
    assert json.loads(audit.splitlines()[-1])['disposition'] == expected
    assert 'fixture transport detail' not in audit and 'fixture read detail' not in audit
    observed = []
    client = service._get_image_action_client(observe_write_not_sent=lambda: observed.append(True))
    with pytest.raises(type(errors[failure_type])):
        client.request('GET', '/servers/11')
    assert observed == []


async def test_creation_time_normalizes_rfc3339_before_legacy_parser(monkeypatch):
    class LegacyDatetime(datetime):
        @classmethod
        def fromisoformat(cls, value):
            if value.endswith('Z'):
                raise ValueError('Python 3.10 requires an explicit UTC offset.')
            return super().fromisoformat(value)

    monkeypatch.setattr(hetzner_disposable_cleanup, 'datetime', LegacyDatetime)
    parse = hetzner_disposable_cleanup._creation_time
    assert parse(_CREATED) == '2025-01-01T00:00:00+00:00'
    assert parse('2025-01-01T01:00:00+01:00') == '2025-01-01T00:00:00+00:00'
    assert parse('2025-01-01T00:00:00') is None
    assert parse('invalidZ') is None


async def test_expired_confirmation_write_none_and_fresh_resume_can_continue(setup, monkeypatch):
    service, wire = setup
    created = await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    assert created['disposable'] is True
    assert DISPOSABLE_SERVER_LABEL not in created['labels']
    plan = await service.prepare_disposable_cleanup()
    monkeypatch.setattr('servonaut.services.hetzner_cleanup_receipts.time.time', lambda: plan['expires_at'] + 1)
    with pytest.raises(HetznerError, match='expired'):
        await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    assert len(wire.writes) == 1
    resume = await service.prepare_disposable_cleanup_resume(plan['plan_id'])
    wire.servers.pop(11)
    result = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=resume['confirmation'])
    assert result['results'][0]['reason'] == 'already_missing'
    assert len(wire.writes) == 1


async def test_error_body_cannot_turn_a_500_into_confirmed_absence(setup):
    service, wire = setup
    await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    plan = await service.prepare_disposable_cleanup()
    wire.delete_status = 500
    result = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    assert result['results'][0]['status'] == 'unknown'
    assert (await service.get_disposable_cleanup_status(plan['plan_id']))['results'][0]['status'] == 'unknown'
    next_review = await service.prepare_disposable_cleanup()
    assert next_review['candidates'] == []
    assert next_review['skipped'][0]['reason'] == 'previous_deletion_unverified'
    assert wire.writes == [('POST', '/v1/servers'), ('DELETE', '/v1/servers/11')]


async def test_acknowledged_action_failure_releases_server_for_a_fresh_review(setup, tmp_path):
    service, wire = setup
    await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    plan = await service.prepare_disposable_cleanup()
    result = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    assert (result['results'][0]['status'], result['results'][0]['action_id']) == ('unknown', 73)
    wire.action_status = 'error'
    result = await service.get_disposable_cleanup_status(plan['plan_id'])
    assert result['results'][0]['status'] == 'failed'
    assert (await service.prepare_disposable_cleanup())['candidates'] == [{'id': 11, 'name': 'scratch-1'}]
    assert len(wire.writes) == 2
    marker = wire.server['labels'][DISPOSABLE_SERVER_LABEL]
    audit = (tmp_path / 'audit.jsonl').read_text()
    assert marker not in audit and plan['confirmation'] not in audit and 'fixture only' not in audit


@pytest.mark.parametrize('expires_during_batch', [False, True], ids=['full-batch', 'resume'])
async def test_pending_delete_does_not_block_other_reviewed_ids(setup, monkeypatch, expires_during_batch: bool) -> None:
    service, wire = setup
    for name in ('scratch-1', 'scratch-2', 'scratch-3'):
        await service.create_server(name, wait_until_running=False, disposable=True)
    plan = await service.prepare_disposable_cleanup()
    now = plan['expires_at'] - 1
    send = wire.send

    def expire_after_first_delete(request, **kwargs):
        nonlocal now
        result = send(request, **kwargs)
        if expires_during_batch and request.method == 'DELETE' and request.url.endswith('/servers/11'):
            now = plan['expires_at'] + 1
        return result

    monkeypatch.setattr(wire, 'send', expire_after_first_delete)
    monkeypatch.setattr(hetzner_disposable_cleanup.time, 'time', lambda: now)
    applied = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    if expires_during_batch:
        assert [row['status'] for row in applied['results']] == ['unknown', 'ready', 'ready']
        resumed = await service.prepare_disposable_cleanup_resume(plan['plan_id'])
        assert [row['id'] for row in resumed['candidates']] == [12, 13]
        applied = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=resumed['confirmation'])
    assert [(row['id'], row['status'], row['action_id']) for row in applied['results']] == [
        (11, 'unknown', 73), (12, 'unknown', 74), (13, 'unknown', 75),
    ]
    assert [path for method, path in wire.writes if method == 'DELETE'] == [
        '/v1/servers/11', '/v1/servers/12', '/v1/servers/13',
    ]
    assert 'confirmation' not in await service.prepare_disposable_cleanup_resume(plan['plan_id'])
    assert (await service.prepare_disposable_cleanup())['candidates'] == []


async def test_review_signature_covers_exact_server_ids(setup, tmp_path):
    service, wire = setup
    await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    plan = await service.prepare_disposable_cleanup()
    journal = tmp_path / 'hetzner-disposable-cleanup' / 'receipts.sqlite3'
    with sqlite3.connect(journal) as db:
        db.execute('UPDATE members SET server_id = 12 WHERE plan_id = ?', (plan['plan_id'],))
    with pytest.raises(HetznerError, match='invalid'):
        await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    assert len(wire.writes) == 1


async def test_stale_creation_time_is_skipped_even_with_original_marker(setup):
    service, wire = setup
    await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    plan = await service.prepare_disposable_cleanup()
    wire.server['created'] = '2025-02-01T00:00:00+00:00'
    result = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    assert result['results'][0]['reason'] == 'creation_time_changed'
    assert len(wire.writes) == 1


async def test_protection_enabled_between_final_read_and_provider_delete_is_skipped(setup):
    service, wire = setup
    await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    plan = await service.prepare_disposable_cleanup()
    wire.delete_status = 403
    wire.delete_code = 'protected'
    result = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    assert (result['results'][0]['status'], result['results'][0]['reason']) == ('skipped', 'delete_protected')
    assert wire.server is not None and len(wire.writes) == 2


@pytest.mark.parametrize('extra', [
    {'id': 11, 'type': 'server'},
    {'id': 41, 'type': 'volume'},
    None,
], ids=['duplicate', 'unsupported', 'malformed'])
async def test_extra_action_links_are_unverified_on_refresh(setup, extra):
    service, wire = setup
    await service.create_server('scratch-1', wait_until_running=False, disposable=True)
    plan = await service.prepare_disposable_cleanup()
    applied = await service.apply_disposable_cleanup(plan['plan_id'], confirmation=plan['confirmation'])
    assert (applied['results'][0]['status'], applied['results'][0]['action_id']) == ('unknown', 73)
    wire.action_status = 'error'
    wire.extra_action_resources = [extra]
    result = await service.get_disposable_cleanup_status(plan['plan_id'])
    assert result['results'][0]['status'] == 'unknown'
    assert (await service.prepare_disposable_cleanup())['candidates'] == []
    assert len(wire.writes) == 2
