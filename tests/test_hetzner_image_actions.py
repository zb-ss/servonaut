"""Exercise project-bound image writes, receipts and the SDK transport."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import pytest

from servonaut.config.schema import AppConfig, HetznerConfig
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.hetzner_service import HetznerError, HetznerService

SNAPSHOT_MARKER = 'servonaut-snapshot-request'
CLONE_MARKER = 'servonaut-clone-request'


@pytest.fixture
def service(tmp_path, monkeypatch):
    pytest.importorskip('hcloud')
    monkeypatch.delenv('SERVONAUT_HETZNER_API_URL', raising=False)
    monkeypatch.setattr('servonaut.config.manager.CONFIG_DIR', tmp_path)
    return HetznerService(HetznerConfig(
        api_token='unused',
        recovery_project_id='3' * 32,
        require_ssh_keys_on_create=False,
        cache_path=str(tmp_path / 'instances.json'),
        audit_path=str(tmp_path / 'audit.jsonl'),
    ), allow_ambient_token=False)


@pytest.fixture
def client(service, monkeypatch):
    sdk = MagicMock()
    monkeypatch.setattr(service, '_get_image_action_client', lambda **_: sdk)
    return sdk


def _image(*, image_id=51, source_id=7, kind='snapshot', status='available', **kwargs):
    fields = {
        'id': image_id,
        'type': kind,
        'architecture': 'x86',
        'status': status,
        'description': 'Before upgrade',
        'image_size': 2.5,
        'disk_size': 40,
        'created_from': SimpleNamespace(data_model=SimpleNamespace(id=source_id, name=None)),
        'protection': {'delete': False},
        'labels': {},
    }
    return SimpleNamespace(**(fields | kwargs))


def _action(status, *, action_id=87, command='create_image', resources=None):
    return SimpleNamespace(
        id=action_id, status=status, command=command,
        resources=resources or [{'type': 'server', 'id': 7}, {'type': 'image', 'id': 51}],
        error={'code': 'snapshot_failed'} if status == 'error' else None,
    )


def _server(name='web-1', *, status='running', labels=None, image_id=None):
    image = SimpleNamespace(data_model=SimpleNamespace(id=image_id)) if image_id else None
    return SimpleNamespace(
        id=7, name=name, status=status, labels=labels or {},
        public_net=None, location=None, datacenter=None, server_type=None, created=None,
        image=image,
    )


def _type(*, architecture='x86', disk=80):
    return SimpleNamespace(name='cx23', disk=disk, architecture=architecture)


def test_snapshot_retains_ids_when_action_fails(service, client):
    source = _server()
    client.servers.get_by_id.return_value = source
    client.servers.create_image.return_value = SimpleNamespace(
        action=_action('running'), image=_image(status='creating'),
    )
    client.servers.actions.get_by_id.return_value = _action('error')

    result = asyncio.run(service.create_snapshot(7, 'Before upgrade'))
    assert (result['status'], result['image_id'], result['action_id']) == ('pending', 51, 87)
    write = client.servers.create_image.call_args
    assert write.args == (source,)
    assert write.kwargs == {
        'description': 'Before upgrade', 'type': 'snapshot',
        'labels': {SNAPSHOT_MARKER: result['marker']},
    }
    failure = asyncio.run(service.get_snapshot_status(
        7, action_id=result['action_id'], image_id=result['image_id'], marker=result['marker'],
    ))
    assert (failure['status'], failure['image_id'], failure['action_id']) == ('failed', 51, 87)
    assert 'snapshot_failed' in failure['error']
    client.servers.actions.get_by_id.assert_called_once_with(87)
    client.servers.create_image.assert_called_once()


def test_lost_snapshot_reply_observes_exact_source_marker_and_type(service, client):
    from requests.exceptions import ReadTimeout

    def find_images(*, type, label_selector):
        assert type == ['snapshot']
        marker = label_selector.removeprefix(f'{SNAPSHOT_MARKER}=')
        labels = {SNAPSHOT_MARKER: marker}
        return [
            _image(image_id=50, source_id=8, labels=labels),
            _image(image_id=52, kind='backup', labels=labels),
            _image(image_id=53, labels={SNAPSHOT_MARKER: 'other'}),
            _image(image_id=55, labels=labels),
        ]

    client.servers.get_by_id.return_value = _server()
    client.servers.create_image.side_effect = ReadTimeout
    client.images.get_all.side_effect = find_images

    result = asyncio.run(service.create_snapshot(7, 'Before upgrade', labels={'purpose': 'upgrade'}))
    assert (result['status'], result['image_id'], result['action_id']) == ('unknown', None, None)
    assert result['image'] is result['accepted'] is None
    assert result['observed_image_id'] == 55
    client.servers.create_image.assert_called_once()
    client.images.get_all.assert_called_once_with(
        type=['snapshot'], label_selector=f"{SNAPSHOT_MARKER}={result['marker']}",
    )


def test_snapshot_unknown_retains_audited_marker_without_retry(service, client):
    from requests.exceptions import ConnectionError

    client.servers.get_by_id.return_value = _server()
    client.servers.create_image.side_effect = ConnectionError
    client.images.get_all.return_value = []

    result = asyncio.run(service.create_snapshot(7, 'Before upgrade'))
    assert result['status'] == 'unknown'
    assert result['server_id'] == 7
    assert result['marker'] and 'Check status' in result['error']
    rows = [json.loads(line) for line in Path(service._config.audit_path).read_text().splitlines()]
    assert [row['status'] for row in rows] == ['submitting', 'unknown']
    assert {row['marker'] for row in rows} == {result['marker']}
    assert all('description' not in row for row in rows)
    client.servers.create_image.assert_called_once()


def test_snapshot_recovery_refuses_multiple_exact_matches(service, client):
    marker = 'a' * 32
    client.images.get_all.return_value = [
        _image(image_id=51, labels={SNAPSHOT_MARKER: marker}),
        _image(image_id=52, labels={SNAPSHOT_MARKER: marker}),
    ]

    with pytest.raises(HetznerError, match='Multiple resources'):
        asyncio.run(service.get_snapshot_status(7, marker=marker))

    client.servers.create_image.assert_not_called()


def test_snapshot_status_rejects_action_for_another_source(service, client):
    client.servers.actions.get_by_id.return_value = _action(
        'running', resources=[{'type': 'server', 'id': 8}],
    )

    with pytest.raises(HetznerError, match='does not belong'):
        asyncio.run(service.get_snapshot_status(7, action_id=87))

    client.images.get_by_id.assert_not_called()


def test_watch_pending_snapshot_reads_fresh_image_by_id(service, client):
    service._config.image_action_poll_interval_seconds = 0.001
    marker = 'a' * 32
    labels = {SNAPSHOT_MARKER: marker}
    client.servers.actions.get_by_id.side_effect = [_action('running'), _action('success')]
    client.images.get_by_id.side_effect = [
        _image(status='creating', labels=labels),
        _image(description='Recovered', labels=labels),
    ]

    result = asyncio.run(service.wait_for_snapshot(7, action_id=87, image_id=51, marker=marker))

    assert result['status'] == 'success'
    assert result['image']['description'] == 'Recovered'
    assert client.images.get_by_id.call_count == 2
    client.servers.create_image.assert_not_called()


def test_watch_marker_only_preserves_an_observation_without_success(service, client):
    service._config.image_action_wait_seconds = 0.1
    service._config.image_action_poll_interval_seconds = 0.01
    marker = 'a' * 32
    labels = {SNAPSHOT_MARKER: marker}
    client.images.get_all.return_value = [_image(labels=labels)]
    client.images.get_by_id.return_value = _image(description='Latest', labels=labels)

    result = asyncio.run(service.wait_for_snapshot(7, marker=marker))

    assert result['status'] == 'unknown'
    assert result['image_id'] is result['image'] is None
    assert result['observed_image_id'] == 51
    client.images.get_by_id.assert_not_called()
    client.servers.create_image.assert_not_called()


def test_watch_timeout_preserves_pending_receipt(service, client):
    service._config.image_action_wait_seconds = 0.03
    service._config.image_action_poll_interval_seconds = 0.01
    marker = 'a' * 32
    client.servers.actions.get_by_id.return_value = _action('running')
    client.images.get_by_id.return_value = _image(status='creating', labels={SNAPSHOT_MARKER: marker})
    pending = asyncio.run(service.get_snapshot_status(7, action_id=87, marker=marker))

    result = asyncio.run(service.wait_for_snapshot(7, initial=pending))

    assert result['status'] == 'pending'
    assert result['action_id'] == 87
    assert result['image_id'] == 51
    assert result['marker'] == marker
    assert 'timed out' in result['error']
    client.servers.create_image.assert_not_called()


def test_watch_caps_each_sdk_request_to_remaining_budget(service, monkeypatch):
    import httpx

    service._config.image_action_wait_seconds = 2
    marker = 'a' * 32
    calls = []

    async def respond(_transport, request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path, request.extensions['timeout']['read']))
        if request.url.path.endswith('/actions/87'):
            payload = {'action': {
                'id': 87,
                'status': 'success',
                'command': 'create_image',
                'resources': [{'id': 7, 'type': 'server'}, {'id': 51, 'type': 'image'}],
            }}
        else:
            payload = {'image': {
                'id': 51,
                'type': 'snapshot',
                'status': 'available',
                'labels': {SNAPSHOT_MARKER: marker},
                'created_from': {'id': 7},
            }}
        return httpx.Response(200, json=payload)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', respond)

    result = asyncio.run(service.wait_for_snapshot(7, action_id=87, image_id=51, marker=marker))

    assert result['status'] == 'success'
    assert [(method, path) for method, path, _ in calls] == [
        ('GET', '/v1/servers/actions/87'), ('GET', '/v1/images/51'),
    ]
    assert all(0 < timeout <= 1 for _, _, timeout in calls)


def test_watch_stops_on_successful_action_that_omits_image_id(service, monkeypatch):
    import httpx

    calls = []

    async def respond(_transport, request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        return httpx.Response(200, json={'action': {
            'id': 87,
            'status': 'success',
            'command': 'create_image',
            'resources': [{'id': 7, 'type': 'server'}],
        }})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', respond)

    result = asyncio.run(service.wait_for_snapshot(7, action_id=87))

    assert result['status'] == 'success'
    assert result['action_id'] == 87
    assert result['image_id'] is None
    assert result['image'] is None
    assert 'image ID or request marker' in result['next_step']
    assert calls == [('GET', '/v1/servers/actions/87')]


def test_image_action_uses_reviewed_connection_until_registry_rebuild(service, monkeypatch):
    from requests import Response, Session

    config = AppConfig()
    config.hetzner = service._config
    config.hetzner.enabled = True
    config.hetzner.api_token = '$TEST_HETZNER_ACTION_TOKEN'
    requests = []

    def respond(_session, *, method, url, headers, **_kwargs):
        requests.append((urlsplit(url).hostname, headers['Authorization']))
        response = Response()
        response.status_code = 200
        response._content = b'{}'
        return response

    monkeypatch.setattr(Session, 'request', respond)
    monkeypatch.setenv('TEST_HETZNER_ACTION_TOKEN', 'fixture-original')
    monkeypatch.setenv('SERVONAUT_HETZNER_API_URL', 'https://first.example.test/v1')
    registry = AccountRegistry(config)
    reviewed = registry.service('hetzner')
    reviewed.client.request('GET', '/images')

    monkeypatch.setenv('TEST_HETZNER_ACTION_TOKEN', 'fixture-rotated')
    monkeypatch.setenv('SERVONAUT_HETZNER_API_URL', 'https://second.example.test/v1')
    reviewed._get_image_action_client().request('GET', '/images')
    registry.rebuild(config)
    registry.service('hetzner')._get_image_action_client().request('GET', '/images')

    assert requests == [
        ('first.example.test', 'Bearer fixture-original'),
        ('first.example.test', 'Bearer fixture-original'),
        ('second.example.test', 'Bearer fixture-rotated'),
    ]


@pytest.mark.parametrize('failure', ['timeout', 'rate_limit_exceeded'])
def test_sdk_write_uses_one_attempt_on_timeout_or_rate_limit(service, monkeypatch, failure):
    from requests import Response, Session
    from requests.exceptions import ReadTimeout

    requests = []

    def respond(_session, *, method, url, **kwargs):
        requests.append((method, urlsplit(url).path, kwargs))
        response = Response()
        response.status_code = 200
        payload = {'server': {'id': 7, 'name': 'web-1', 'status': 'running'}}
        if method == 'POST':
            if failure == 'timeout':
                raise ReadTimeout
            response.status_code = 429
            payload = {'error': {'code': failure, 'message': 'Rate limited', 'details': {}}}
        elif url.endswith('/images'):
            payload = {'images': []}
        response._content = json.dumps(payload).encode()
        return response

    monkeypatch.setattr(Session, 'request', respond)
    if failure == 'timeout':
        assert asyncio.run(service.create_snapshot(7, 'Copy'))['status'] == 'unknown'
    else:
        with pytest.raises(HetznerError, match='rate_limit_exceeded'):
            asyncio.run(service.create_snapshot(7, 'Copy'))

    posts = [request for request in requests if request[0] == 'POST']
    assert len(posts) == 1
    assert posts[0][1] == '/v1/servers/7/actions/create_image'
    assert posts[0][2]['timeout'] == service._config.image_request_timeout()
    assert posts[0][2]['allow_redirects'] is False


@pytest.mark.parametrize('known_id', [None, 51])
def test_http_acknowledgment_survives_an_unreadable_snapshot_receipt(service, monkeypatch, known_id):
    from requests import Response, Session

    calls = []
    marker = asyncio.run(service.prepare_image_recovery('create', server_id=7))

    def respond(_session, *, method, url, **_kwargs):
        path = urlsplit(url).path
        calls.append((method, path))
        response = Response()
        response.status_code = 200
        if method == 'POST':
            response.status_code = 201
            response._content = b'{' if known_id is None else b'{"image":{"id":51},"action":null}'
            return response
        if path.endswith('/images/51'):
            response.status_code = 404
            payload = {'error': {'code': 'not_found', 'message': 'Missing', 'details': {}}}
        elif path.endswith('/images'):
            payload = {'images': [{
                'id': 52, 'type': 'snapshot', 'status': 'available', 'created_from': {'id': 7},
                'labels': {SNAPSHOT_MARKER: marker},
            }]}
        else:
            payload = {'server': {'id': 7, 'name': 'web-1', 'status': 'running'}}
        response._content = json.dumps(payload).encode()
        return response

    monkeypatch.setattr(Session, 'request', respond)
    result = asyncio.run(service.create_snapshot(7, 'Before upgrade', marker=marker))
    assert (result['accepted'], result['status'], result['image_id']) == (True, 'pending', known_id)
    pending = asyncio.run(service.list_pending_image_actions())[0]
    assert (pending['accepted'], pending['status'], pending['image_id']) == (True, 'pending', known_id)
    later = asyncio.run(service.get_snapshot_status(7, marker=marker))
    assert (later['status'], later['image_id']) == ('pending', known_id)
    if known_id is None:
        assert later['observed_image_id'] == 52
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.prepare_image_recovery('create', server_id=7))
    assert [call for call in calls if call[0] == 'POST'] == [('POST', '/v1/servers/7/actions/create_image')]


@pytest.mark.parametrize(('resource_id', 'action_id', 'action_target'), [
    (None, None, None), (True, True, None), (0, 0, None), (53, 87, 54),
])
@pytest.mark.parametrize('operation', ['create', 'clone'])
def test_sdk_success_with_invalid_submission_ids_stays_pending(
    service, monkeypatch, resource_id, action_id, action_target, operation,
):
    from requests import Response, Session

    snapshot = operation == 'create'
    target = 7 if snapshot else 'web-1'
    kind = 'image' if snapshot else 'server'
    marker_key = SNAPSHOT_MARKER if snapshot else CLONE_MARKER
    review = {'server_id': target} if snapshot else {'image_id': 51, 'name': target}
    marker = asyncio.run(service.prepare_image_recovery(operation, **review))
    calls = []

    def respond(_session, *, method, url, **_kwargs):
        path = urlsplit(url).path
        calls.append((method, path))
        response = Response()
        response.status_code = 200
        if method == 'POST':
            response.status_code = 201
            resource = {'id': resource_id, 'labels': {marker_key: marker}}
            resource.update(
                {'type': 'snapshot', 'status': 'available', 'created_from': {'id': 7}}
                if snapshot else {'name': target, 'status': 'running'},
            )
            resources = [{'type': kind, 'id': action_target}] if action_target is not None else []
            if snapshot and action_target is not None:
                resources.append({'type': 'server', 'id': 7})
            payload = {kind: resource, 'action': {
                'id': action_id, 'status': 'success',
                'command': 'create_image' if snapshot else 'create_server', 'resources': resources,
            }, 'next_actions': [], 'root_password': None}
        elif path.endswith('/images/51'):
            payload = {'image': {'id': 51, 'type': 'snapshot', 'status': 'available', 'architecture': 'x86'}}
        elif path.endswith('/server_types'):
            payload = {'server_types': [{'id': 8, 'name': 'cx23', 'disk': 80, 'architecture': 'x86'}]}
        elif path.endswith('/servers/7'):
            payload = {'server': {'id': 7, 'name': 'web-1', 'status': 'running'}}
        else:
            payload = {'images': [], 'servers': []}
        response._content = json.dumps(payload).encode()
        return response

    monkeypatch.setattr(Session, 'request', respond)
    if snapshot:
        submit = lambda: service.create_snapshot(target, 'Before upgrade', marker=marker)
    else:
        submit = lambda: service.clone_from_snapshot(51, target, ssh_keys=[], marker=marker)

    result = asyncio.run(submit())
    object_id = f'{kind}_id'
    expected_id = resource_id if action_target is not None else None
    assert (result['accepted'], result['status'], result[object_id], result['action_id']) == (
        True, 'pending', expected_id, None,
    )
    pending = asyncio.run(service.list_pending_image_actions())[0]
    assert (pending['accepted'], pending['status'], pending[object_id], pending['action_id']) == (
        True, 'pending', expected_id, None,
    )
    assert asyncio.run(submit())['status'] == 'pending'
    with pytest.raises(HetznerError, match='unresolved'):
        asyncio.run(service.prepare_image_recovery(operation, **review))
    expected_path = '/v1/servers/7/actions/create_image' if snapshot else '/v1/servers'
    assert [call for call in calls if call[0] == 'POST'] == [('POST', expected_path)]


def test_update_can_clear_user_labels_but_keeps_provider_marker(service, client):
    marker = 'a' * 32
    image = _image(labels={SNAPSHOT_MARKER: marker, 'purpose': 'upgrade'})
    client.images.get_by_id.return_value = image
    client.images.update.return_value = _image(description='', labels={SNAPSHOT_MARKER: marker})

    result = asyncio.run(service.update_server_image(51, description='', labels={}))
    client.images.update.assert_called_once_with(
        image, description='', labels={SNAPSHOT_MARKER: marker},
    )
    assert result['image']['description'] == ''
    assert result['image']['labels'] == {}
    with pytest.raises(ValueError, match='reserved'):
        asyncio.run(service.update_server_image(51, labels={SNAPSHOT_MARKER: 'replacement'}))
    client.images.update.assert_called_once()


def test_cannot_delete_protected_snapshot(service, client):
    client.images.get_by_id.return_value = _image(protection={'delete': True})

    with pytest.raises(HetznerError, match='protected'):
        asyncio.run(service.delete_server_image(51))

    client.images.delete.assert_not_called()


def test_delete_redirect_is_not_followed_or_reported_as_success(service, monkeypatch):
    from requests import Response, Session

    calls = []

    def respond(_session, *, method, url, **kwargs):
        calls.append((method, urlsplit(url).path, kwargs['allow_redirects']))
        response = Response()
        response.status_code = 307 if method == 'DELETE' else 200
        response.headers['Location'] = 'https://redirect.example.test/v1/images/51'
        response._content = b'' if method == 'DELETE' else json.dumps({
            'image': {'id': 51, 'type': 'snapshot', 'status': 'available'},
        }).encode()
        return response

    monkeypatch.setattr(Session, 'request', respond)

    result = asyncio.run(service.delete_server_image(51))

    assert result['status'] == 'unknown'
    assert result['image']['id'] == 51
    assert calls == [
        ('GET', '/v1/images/51', False),
        ('DELETE', '/v1/images/51', False),
        ('GET', '/v1/images/51', False),
    ]


def test_delete_after_lost_reply_succeeds_only_when_image_is_gone(service, client):
    from hcloud import APIException
    from requests.exceptions import ConnectionError

    client.images.get_by_id.side_effect = [_image(), APIException('not_found', 'Missing', {})]
    client.images.delete.side_effect = ConnectionError

    result = asyncio.run(service.delete_server_image(51))

    assert result['status'] == 'success'
    assert result['image_id'] == 51
    assert client.images.get_by_id.call_count == 2
    client.images.delete.assert_called_once()


def test_protection_change_has_read_only_status(service, client):
    resources = [{'type': 'image', 'id': 51}]
    client.images.get_by_id.side_effect = [_image(), _image(protection={'delete': True})]
    client.images.change_protection.return_value = _action(
        'running', command='change_protection', resources=resources,
    )
    client.images.actions.get_by_id.return_value = _action(
        'success', command='change_protection', resources=resources,
    )

    pending = asyncio.run(service.set_server_image_protection(51, delete=True))
    assert pending['status'] == 'pending'
    result = asyncio.run(service.get_image_action_status(51, pending['action_id']))
    assert result['status'] == 'success'
    assert result['image']['delete_protected'] is True
    client.images.change_protection.assert_called_once()


def test_convert_requires_backup_and_submits_only_type_change(service, client):
    image = _image(kind='backup')
    client.images.get_by_id.side_effect = [image, _image()]
    client.images.update.return_value = _image()

    result = asyncio.run(service.convert_backup_to_snapshot(51))
    assert result['image']['type'] == 'snapshot'
    with pytest.raises(HetznerError, match='requires a backup'):
        asyncio.run(service.convert_backup_to_snapshot(51))

    client.images.update.assert_called_once_with(image, type='snapshot')


@pytest.mark.parametrize(
    ('server_type', 'error'),
    [(_type(architecture='arm'), 'architectures'), (_type(disk=20), 'disk space')],
)
def test_clone_refuses_incompatible_type_before_write(service, client, server_type, error):
    client.images.get_by_id.return_value = _image()
    client.server_types.get_by_name.return_value = server_type

    with pytest.raises(HetznerError, match=error):
        asyncio.run(service.clone_from_snapshot(51, 'web-1'))

    client.servers.create.assert_not_called()


def test_clone_keys_preview_uses_default_only_when_omitted(service, client):
    service._config.default_hetzner_ssh_key = 'project-default'
    client.ssh_keys.get_by_name.return_value = SimpleNamespace(id=13, name='project-default')
    client.images.get_by_id.return_value = _image()
    client.server_types.get_by_name.return_value = _type()
    client.servers.create.side_effect = lambda **kwargs: SimpleNamespace(
        server=_server(labels=kwargs['labels']), action=_action('success', command='create_server'),
    )

    assert asyncio.run(service.get_clone_ssh_keys(None)) == [{'id': 13, 'name': 'project-default'}]
    assert asyncio.run(service.get_clone_ssh_keys([])) == []
    assert asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[]))['status'] == 'success'
    client.ssh_keys.get_by_name.assert_called_once_with('project-default')
    assert client.servers.create.call_args.kwargs['ssh_keys'] == []


def test_clone_missing_reviewed_key_id_does_not_fall_back_to_name(service, client):
    from hcloud import APIException

    client.images.get_by_id.return_value = _image()
    client.server_types.get_by_name.return_value = _type()
    client.ssh_keys.get_by_id.side_effect = APIException('not_found', 'Missing', {})

    with pytest.raises(HetznerError, match='Reviewed SSH key 13'):
        asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[13]))

    client.ssh_keys.get_by_id.assert_called_once_with(13)
    client.ssh_keys.get_by_name.assert_not_called()
    client.servers.create.assert_not_called()


def test_clone_after_lost_reply_only_observes_the_name_and_marker(service, client):
    from requests.exceptions import ConnectionError

    service._config.default_local_ssh_key = 'file:/fixture/clone-login-key'

    def find_servers(*, name, label_selector):
        marker = label_selector.removeprefix(f'{CLONE_MARKER}=')
        labels = {CLONE_MARKER: marker}
        return [
            _server('other', labels=labels),
            _server(name),
            _server(name, labels=labels, image_id=51),
        ]

    image = _image()
    key = SimpleNamespace(id=13, name='reviewed-key')
    client.images.get_by_id.return_value = image
    client.server_types.get_by_name.return_value = _type()
    client.ssh_keys.get_by_id.return_value = key
    client.servers.create.side_effect = ConnectionError
    client.servers.get_all.side_effect = find_servers

    result = asyncio.run(service.clone_from_snapshot(51, 'web-1', ssh_keys=[13]))
    assert (result['status'], result['server_id'], result['image_id']) == ('unknown', None, 51)
    assert result['server'] is result['accepted'] is None
    assert result['observed_server_id'] == 7
    assert client.servers.create.call_args.kwargs['image'] is image
    assert client.servers.create.call_args.kwargs['server_type'].id_or_name == 'cx23'
    assert client.servers.create.call_args.kwargs['ssh_keys'] == [key]
    assert client.servers.create.call_args.kwargs['labels'] == {CLONE_MARKER: result['marker']}
    client.servers.create.assert_called_once()
    client.ssh_keys.get_by_name.assert_not_called()


def test_clone_status_derives_source_from_embedded_image(service, client):
    marker = 'a' * 32
    client.servers.get_by_id.return_value = _server(
        labels={CLONE_MARKER: marker}, image_id=51,
    )

    result = asyncio.run(service.get_clone_status('web-1', server_id=7, marker=marker))
    assert result['image_id'] == 51
    with pytest.raises(HetznerError, match='another source image'):
        asyncio.run(service.get_clone_status('web-1', server_id=7, marker=marker, image_id=52))
    client.images.get_by_id.assert_not_called()


def test_clone_status_does_not_assume_source_when_provider_omits_it(service, client):
    marker = 'a' * 32
    client.servers.get_by_id.return_value = _server(labels={CLONE_MARKER: marker})

    result = asyncio.run(service.get_clone_status(
        'web-1', server_id=7, marker=marker, image_id=51,
    ))

    assert result['status'] == 'success'
    assert result['image_id'] is None
    client.images.get_by_id.assert_not_called()


@pytest.mark.parametrize('action_id', [87, None])
def test_completed_clone_stays_complete_after_power_off(service, client, action_id):
    marker = 'a' * 32
    server = _server(status='off', labels={CLONE_MARKER: marker}, image_id=51)
    client.servers.get_by_id.return_value = server
    client.servers.get_all.return_value = [server]
    client.servers.actions.get_by_id.return_value = _action(
        'success', command='create_server', resources=[{'type': 'server', 'id': 7}],
    )

    result = asyncio.run(service.get_clone_status(
        'web-1', action_id=action_id, server_id=7 if action_id is None else None, marker=marker,
    ))

    assert result['status'] == 'success'
    assert result['server']['state'] == 'stopped'
    client.servers.create.assert_not_called()


def test_image_prices_use_project_currency_and_exact_location(service, client):
    client.request.return_value = {
        'pricing': {
            'currency': 'USD',
            'image': {'price_per_gb_month': {'gross': '0.023800'}},
            'primary_ips': [
                {
                    'type': 'ipv6',
                    'prices': [{'location': 'nbg1', 'price_monthly': {'gross': '0'}}],
                },
                {
                    'type': 'ipv4',
                    'prices': [
                        {
                            'location': 'nbg1',
                            'price_hourly': {'gross': '0.003'},
                            'price_monthly': {'gross': '1.200'},
                        },
                    ],
                },
            ],
        },
    }
    client.server_types.get_by_name.return_value = SimpleNamespace(name='cx23', prices=[
        {'location': 'fsn1', 'price_monthly': {'gross': '9.000'}},
        {'location': 'nbg1', 'price_monthly': {'gross': '8.000'}, 'price_hourly': {'gross': '0.01'}},
    ])

    assert asyncio.run(service.get_snapshot_price()) == {
        'currency': 'USD', 'monthly_price_per_gb_gross': '0.0238',
    }
    assert asyncio.run(service.get_clone_price('cx23', 'nbg1')) == {
        'location': 'nbg1', 'currency': 'USD',
        'monthly_price_gross': '8', 'hourly_price_gross': '0.01',
        'primary_ipv4_hourly_price_gross': '0.003', 'primary_ipv4_monthly_price_gross': '1.2',
    }
    fsn1 = asyncio.run(service.get_clone_price('cx23', 'fsn1'))
    assert fsn1['monthly_price_gross'] == '9'
    assert fsn1['primary_ipv4_hourly_price_gross'] is None
    assert fsn1['primary_ipv4_monthly_price_gross'] is None
    assert asyncio.run(service.get_clone_price('cx23', 'hel1')) is None
