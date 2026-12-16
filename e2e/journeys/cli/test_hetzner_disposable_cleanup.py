"""Disposable cleanup against a local fake using the installed SDK."""

import json
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest

from e2e.harness import fleet
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL, token_for
from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_cleanup import CLEANUP_KEY, seed_cleanup_projects
from e2e.journeys.hetzner_images import STAGING
from servonaut.config.accounts import account_cache_path
from servonaut.config.schema import HetznerConfig
from servonaut.services.hetzner_disposable_cleanup import DISPOSABLE_SERVER_LABEL

pytestmark = pytest.mark.e2e_pr


def _json(result, code=0):
    assert result.returncode == code, result.describe()
    return json.loads(result.stdout)


def _create(cli, sandbox, name, *options):
    return cli(sandbox, 'hetzner', 'create', name, '--account', STAGING,
               '--no-wait', '--yes', '--json', '--ssh-key', CLEANUP_KEY, *options)


def _cleanup(cli, sandbox, command, *options, account=STAGING):
    return cli(sandbox, 'hetzner', 'cleanup', command, *options, '--account', account, '--json')


def _result_map(result):
    return {item['id']: (item['status'], item['reason']) for item in result['results']}


def test_review_includes_only_verified_creation_and_rechecks_protection(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    project = seed_cleanup_projects(seed, providers)
    project.server_page_size = 1
    disposable = _json(_create(cli, sandbox, 'scratch-1', '--disposable'))
    ordinary = _json(_create(cli, sandbox, 'service-1'))
    server_id = int(disposable['id'])
    marker = project.server(server_id)['labels'][DISPOSABLE_SERVER_LABEL]
    assert disposable['disposable'] and not ordinary['disposable']
    assert DISPOSABLE_SERVER_LABEL not in disposable['labels']
    server = project.server(server_id)
    server['created'] = server['created'].removesuffix('+00:00') + 'Z'
    ordinary_id = int(ordinary['id'])
    project.server(ordinary_id)['labels'][DISPOSABLE_SERVER_LABEL] = marker
    cache_name = Path(account_cache_path(HetznerConfig.cache_path, STAGING)).name
    (seed.data_dir / cache_name).write_text(json.dumps({
        'timestamp': datetime.now().isoformat(),
        'instances': [{'id': str(ordinary_id), 'name': 'cached', 'disposable': True,
                       'owned_by_servonaut': True}],
    }))

    plan = _json(_cleanup(cli, sandbox, 'preview'))
    assert plan['candidates'] == [{'id': server_id, 'name': 'scratch-1'}]
    skipped = {row['id']: row['reason'] for row in plan['skipped']}
    assert skipped[ordinary_id] == skipped[fleet.HZ_SECOND_WEB_1.server_id] == 'no_creation_receipt'
    assert marker not in json.dumps(plan)

    late = _json(_create(cli, sandbox, 'scratch-late', '--disposable'))
    project.server(server_id)['protection']['delete'] = True
    applied = _json(_cleanup(cli, sandbox, 'apply', plan['plan_id'], '--confirm', plan['confirmation']))
    assert _result_map(applied) == {server_id: ('skipped', 'delete_protected')}
    assert project.server(int(late['id'])) is not None
    assert providers.requests('hetzner', method='DELETE') == []
    assert marker not in json.dumps(applied)


def test_lost_delete_response_does_not_pause_other_reviewed_ids(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    project = seed_cleanup_projects(seed, providers)
    first = int(_json(_create(cli, sandbox, 'scratch-1', '--disposable'))['id'])
    second = int(_json(_create(cli, sandbox, 'scratch-2', '--disposable'))['id'])
    plan = _json(_cleanup(cli, sandbox, 'preview'))
    project.lose_next_server_delete_response = True
    result = _json(_cleanup(cli, sandbox, 'apply', plan['plan_id'], '--confirm', plan['confirmation']), 1)
    assert _result_map(result) == {first: ('unknown', 'deletion_unverified'), second: ('deleted', 'confirmed_absent')}
    assert project.server(first) is None and project.server(second) is None
    status = _json(_cleanup(cli, sandbox, 'status', plan['plan_id']))
    assert _result_map(status)[first] == ('deleted', 'confirmed_absent')
    resume = _json(_cleanup(cli, sandbox, 'resume', plan['plan_id']))
    assert resume['candidates'] == [] and 'confirmation' not in resume
    refused = _cleanup(cli, sandbox, 'apply', plan['plan_id'], '--confirm', plan['confirmation'])
    assert refused.returncode == 1
    assert [(row['account'], row['api_path']) for row in providers.requests('hetzner', method='DELETE')] == [
        (STAGING, f'/servers/{first}'), (STAGING, f'/servers/{second}'),
    ]


def test_project_rename_keeps_receipt_but_changed_credential_cannot_use_it(journey, providers, cli):
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed_cleanup_projects(seed, providers)
    server_id = int(_json(_create(cli, sandbox, 'scratch-rename', '--disposable'))['id'])
    plan = _json(_cleanup(cli, sandbox, 'preview'))
    config = seed.read_config()
    account = next(row for row in config['hetzner']['accounts'] if row['label'] == STAGING)
    account['label'] = 'renamed'
    seed.config_path.write_text(json.dumps(config))
    renamed = _json(_cleanup(cli, sandbox, 'preview', account='renamed'))
    assert renamed['candidates'] == [{'id': server_id, 'name': 'scratch-rename'}]
    assert _cleanup(cli, sandbox, 'status', plan['plan_id'], account='renamed').returncode == 0

    foreign = providers.hetzner_projects.get(PRIMARY_LABEL)
    foreign.seed_servers([replace(fleet.HZ_CACHE_1, server_id=server_id, name='foreign-1')])
    origin = providers.hetzner_projects.get(STAGING)
    foreign.server(server_id)['labels'] = dict(origin.server(server_id)['labels'])
    foreign.server(server_id)['created'] = origin.server(server_id)['created']
    account['api_token'] = token_for(PRIMARY_LABEL)
    seed.config_path.write_text(json.dumps(config))
    wrong = _cleanup(cli, sandbox, 'apply', plan['plan_id'], '--confirm', plan['confirmation'], account='renamed')
    assert wrong.returncode == 1
    assert 'unavailable in the selected project and credential' in wrong.stderr
    preview = _json(_cleanup(cli, sandbox, 'preview', account='renamed'))
    assert preview['candidates'] == []
    assert providers.requests('hetzner', method='DELETE') == []


def test_lost_create_response_requires_individual_review(journey, providers, cli):
    sandbox = journey.new_sandbox()
    project = seed_cleanup_projects(HomeSeeder(sandbox.home), providers)
    project.lose_next_server_create_response = True
    launch = _create(cli, sandbox, 'scratch-lost', '--disposable')
    assert launch.returncode == 1 and 'requires individual review' in launch.stderr
    orphan = project.server_named('scratch-lost')
    assert orphan is not None
    plan = _json(_cleanup(cli, sandbox, 'preview'))
    assert plan['candidates'] == []
    assert {row['id']: row['reason'] for row in plan['skipped']}[orphan['id']] == 'no_creation_receipt'
    assert len(providers.requests('hetzner', method='POST', path='/servers')) == 1
    assert providers.requests('hetzner', method='DELETE') == []


def test_ambiguous_delete_action_cannot_allow_reissue_across_processes(journey, providers, cli):
    sandbox = journey.new_sandbox()
    project = seed_cleanup_projects(HomeSeeder(sandbox.home), providers)
    first = int(_json(_create(cli, sandbox, 'scratch-mixed', '--disposable'))['id'])
    plan = _json(_cleanup(cli, sandbox, 'preview'))
    project.next_server_delete_extra_links = [{'id': 41, 'type': 'volume'}]

    applied = _json(_cleanup(cli, sandbox, 'apply', plan['plan_id'], '--confirm', plan['confirmation']), 1)
    assert _result_map(applied)[first] == ('unknown', 'deletion_unverified')
    assert applied['results'][0]['action_id'] is None
    status = _json(_cleanup(cli, sandbox, 'status', plan['plan_id']), 1)
    assert status['results'][0]['status'] == 'unknown'
    paused = _json(_cleanup(cli, sandbox, 'resume', plan['plan_id']), 1)
    assert 'confirmation' not in paused
    assert project.server(first) is not None

    second = int(_json(_create(cli, sandbox, 'scratch-clear', '--disposable'))['id'])
    fresh = _json(_cleanup(cli, sandbox, 'preview'))
    assert [item['id'] for item in fresh['candidates']] == [second]
    assert {row['id']: row['reason'] for row in fresh['skipped']}[first] == 'previous_deletion_unverified'
    completed = _json(_cleanup(cli, sandbox, 'apply', fresh['plan_id'], '--confirm', fresh['confirmation']))
    assert _result_map(completed)[second] == ('deleted', 'confirmed_absent')
    assert [row['api_path'] for row in providers.requests('hetzner', method='DELETE')] == [
        f'/servers/{first}', f'/servers/{second}',
    ]


def test_transient_read_skips_only_affected_id_and_can_resume_it(journey, providers, cli):
    sandbox = journey.new_sandbox()
    project = seed_cleanup_projects(HomeSeeder(sandbox.home), providers)
    first = int(_json(_create(cli, sandbox, 'scratch-1', '--disposable'))['id'])
    second = int(_json(_create(cli, sandbox, 'scratch-2', '--disposable'))['id'])
    plan = _json(_cleanup(cli, sandbox, 'preview'))
    late = int(_json(_create(cli, sandbox, 'scratch-late', '--disposable'))['id'])
    project.fail_next_server_read.add(first)

    partial = _json(_cleanup(cli, sandbox, 'apply', plan['plan_id'], '--confirm', plan['confirmation']), 1)
    assert _result_map(partial) == {first: ('ready', 'server_unverified'), second: ('deleted', 'confirmed_absent')}
    assert [row['api_path'] for row in providers.requests('hetzner', method='DELETE')] == [f'/servers/{second}']

    resume = _json(_cleanup(cli, sandbox, 'resume', plan['plan_id']))
    assert [item['id'] for item in resume['candidates']] == [first]
    refused = _cleanup(cli, sandbox, 'apply', plan['plan_id'], '--confirm', plan['confirmation'])
    assert refused.returncode == 1
    complete = _json(_cleanup(cli, sandbox, 'resume', plan['plan_id'], '--confirm', resume['confirmation']))
    assert _result_map(complete) == {
        first: ('deleted', 'confirmed_absent'), second: ('deleted', 'confirmed_absent'),
    }
    assert [row['api_path'] for row in providers.requests('hetzner', method='DELETE')] == [
        f'/servers/{second}', f'/servers/{first}',
    ]
    assert project.server(late) is not None
