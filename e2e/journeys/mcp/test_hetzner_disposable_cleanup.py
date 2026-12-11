"""Read-only disposable cleanup discovery over MCP."""

import json

import pytest

from e2e.harness.seed import HomeSeeder
from e2e.journeys.hetzner_cleanup import CLEANUP_KEY, seed_cleanup_projects
from e2e.journeys.hetzner_images import STAGING

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]


async def test_cleanup_preview_cannot_issue_local_confirmation_or_delete(mcp, journey, fake_cloud, providers, cli):
    sandbox = journey.new_sandbox()
    seed_cleanup_projects(HomeSeeder(sandbox.home, api_url=fake_cloud.url), providers)
    created = cli(sandbox, 'hetzner', 'create', 'scratch-mcp', '--disposable',
                  '--account', STAGING, '--no-wait', '--yes', '--json', '--ssh-key', CLEANUP_KEY)
    assert created.returncode == 0, created.describe()
    server_id = int(json.loads(created.stdout)['id'])
    async with mcp(sandbox) as session:
        result = json.loads(await session.call('hetzner_preview_disposable_cleanup', {'account': STAGING}))
        assert set(result) == {'account', 'candidates', 'skipped'}
        assert result['account'] == STAGING
        assert result['candidates'] == [{'id': server_id, 'name': 'scratch-mcp'}]
        names = await session.tool_names()
        assert 'hetzner_preview_disposable_cleanup' in names
        assert 'hetzner_apply_disposable_cleanup' not in names
        assert 'hetzner_resume_disposable_cleanup' not in names
    assert providers.requests('hetzner', method='DELETE') == []
