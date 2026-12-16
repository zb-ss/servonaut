"""Placement operations through the real command-line entry point."""
from __future__ import annotations

import json
import signal
import subprocess

import pytest

from e2e.harness import placement_fleet as pf
from e2e.harness.fake_providers.hetzner import token_for
from e2e.harness.fake_providers.hetzner_placement import ADD, REMOVE, PlacementOutcome
from e2e.harness.hetzner_images import SECOND_SNAPSHOT
from e2e.harness.processes import require_armed
from e2e.harness.seed import HomeSeeder

pytestmark = pytest.mark.e2e_pr

DEPLOY_KEY = pf.DEPLOY_KEY
LAUNCH_MARKER = "servonaut-placement-launch"


def _sandbox(journey, providers):
    pf.seed_placement_projects(providers)
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home)
    seed.config(hetzner=seed.hetzner_config(accounts=[seed.hetzner_account(pf.STAGING)]))
    return sandbox, providers.hetzner_projects.get(pf.STAGING)


def _command(cli, sandbox, *args, project=pf.STAGING):
    return cli(sandbox, "hetzner", "placement-groups", *args, "--account", project, "--json")


def _json(result, expected=0):
    assert result.returncode == expected, result.describe()
    return json.loads(result.stdout)


def _review(cli, sandbox, *args):
    return _approval(_command(cli, sandbox, *args))


def _approval(preview):
    return _review_json(preview)["confirmation"]


def _review_json(preview):
    assert preview.returncode == 3, preview.describe()
    metadata, _ = json.JSONDecoder().raw_decode(preview.stderr[preview.stderr.index("{"):])
    return metadata


def test_placement_inventory_is_paginated_and_project_scoped(cli, journey, providers):
    sandbox, staging = _sandbox(journey, providers)
    staging.placement_groups.page_size = 1
    primary = _json(_command(cli, sandbox, "list", project=pf.PRIMARY))
    second = _json(_command(cli, sandbox, "list"))
    assert {item["id"] for item in primary} == {pf.PRIMARY_GROUP.group_id, pf.PRIMARY_EMPTY.group_id}
    assert {item["id"] for item in second} == {pf.STAGING_TARGET.group_id, pf.STAGING_SOURCE.group_id}
    assert next(group for group in primary if group["name"] == pf.COLLIDING_GROUP_NAME)["server_ids"]
    assert not next(group for group in second if group["name"] == pf.COLLIDING_GROUP_NAME)["server_ids"]
    detail = _json(_command(cli, sandbox, "show", str(pf.STAGING_SOURCE.group_id)))
    assert [member["id"] for member in detail["members"]] == [pf.STOPPED_GROUPED.server_id]
    assert providers.mutations("hetzner") == []
    reads = providers.requests("hetzner", path="/placement_groups", account=pf.STAGING)
    assert [entry["query"].get("page") for entry in reads] == ["1", "2"]


def test_membership_completion_and_empty_only_delete(cli, journey, providers):
    sandbox, staging = _sandbox(journey, providers)
    target_id = str(pf.STAGING_TARGET.group_id)
    for name in (pf.RUNNING.name, pf.STOPPED_GROUPED.name):
        refused = _command(cli, sandbox, "add-server", target_id, name)
        assert refused.returncode not in {0, 3}, refused.describe()
    already = _command(cli, sandbox, "add-server", str(pf.STAGING_SOURCE.group_id), pf.STOPPED_GROUPED.name)
    assert already.returncode not in {0, 3}, already.describe()
    occupied = _command(cli, sandbox, "delete", str(pf.STAGING_SOURCE.group_id))
    assert occupied.returncode not in {0, 3}, occupied.describe()
    assert providers.mutations("hetzner") == []

    staging.script_placement_outcome(ADD, PlacementOutcome(pending=True))
    add = ("add-server", target_id, pf.STOPPED_FREE.name)
    approved = _review(cli, sandbox, *add)
    pending = _json(_command(cli, sandbox, *add, "--confirm", approved))
    assert pending["status"] == "pending"
    path = sandbox.home / "receipt.json"
    path.write_text(json.dumps(pending))
    checked = _json(_command(cli, sandbox, "status", "--receipt", str(path)))
    assert checked["status"] == "pending"
    assert staging.server(pf.STOPPED_FREE.server_id)["placement_group"] is None
    staging.finish_placement_action(pending["action_id"])
    path.write_text(json.dumps(checked))
    finished = _json(_command(cli, sandbox, "status", "--receipt", str(path)))
    assert finished["status"] == "success"
    assert staging.server(pf.STOPPED_FREE.server_id)["placement_group"]["id"] == int(target_id)

    remove = ("remove-server", target_id, str(pf.STOPPED_FREE.server_id))
    removed = _json(_command(cli, sandbox, *remove, "--confirm", _review(cli, sandbox, *remove)))
    assert removed["status"] == "success"
    delete = ("delete", target_id)
    deleted = _json(_command(cli, sandbox, *delete, "--confirm", _review(cli, sandbox, *delete)))
    assert deleted["status"] == "success"
    writes = providers.mutations("hetzner")
    assert [(entry["account"], entry["method"], entry["api_path"], entry["body"]) for entry in writes] == [
        (pf.STAGING, "POST", f"/servers/{pf.STOPPED_FREE.server_id}/actions/{ADD}",
         {"placement_group": int(target_id)}),
        (pf.STAGING, "POST", f"/servers/{pf.STOPPED_FREE.server_id}/actions/{REMOVE}", None),
        (pf.STAGING, "DELETE", f"/placement_groups/{target_id}", None),
    ]


def test_group_creation_lost_response_does_not_replay(cli, journey, providers):
    sandbox, staging = _sandbox(journey, providers)
    staging.script_placement_outcome("create", PlacementOutcome(lose_response=True))
    create = ("create", "spread-lost")
    confirmation = _review(cli, sandbox, *create)
    uncertain = _json(_command(cli, sandbox, *create, "--confirm", confirmation), expected=1)
    assert uncertain["status"] == "unknown"
    assert uncertain["group_id"] is None
    path = sandbox.home / "receipt.json"
    path.write_text(json.dumps(uncertain))
    recovered = _json(_command(cli, sandbox, "status", "--receipt", str(path)))
    assert recovered["status"] == "reconciled" and recovered["resolution"] == "provider_state"
    assert recovered["group_id"] is None
    accepted = next(group for group in staging.placement_groups.groups.values() if group["name"] == "spread-lost")
    assert recovered["observed_group_id"] == accepted["id"]
    replay = _command(cli, sandbox, *create, "--confirm", confirmation)
    assert replay.returncode != 0
    writes = providers.mutations("hetzner")
    assert [(entry["account"], entry["api_path"], entry["body"]) for entry in writes] == [
        (pf.STAGING, "/placement_groups", {"name": "spread-lost", "type": "spread",
         "labels": {"servonaut-placement-group-request": uncertain["marker"]}}),
    ]


def test_server_create_sends_only_group_from_its_selected_project(cli, journey, providers):
    sandbox, staging = _sandbox(journey, providers)
    key = staging.seed_ssh_key(*DEPLOY_KEY)
    staging.pricing_currency = "USD"
    args = (
        "hetzner", "create", "web-new", "--ssh-key", DEPLOY_KEY[0],
        "--type", "cx23", "--image", "debian-12", "--location", "fsn1", "--yes", "--json",
    )
    foreign = cli(
        sandbox, *args, "--account", pf.STAGING, "--placement-group", str(pf.PRIMARY_GROUP.group_id),
    )
    assert foreign.returncode != 0
    assert providers.mutations("hetzner") == []

    args += ("--placement-group", str(pf.STAGING_TARGET.group_id))
    staging_args = (*args, "--account", pf.STAGING)
    review = _review_json(cli(sandbox, *staging_args))
    assert (review["currency"], review["monthly_price_gross"]) == ("USD", "3.79")
    original = review["confirmation"]
    wrong = cli(sandbox, *args, "--account", pf.PRIMARY, "--confirm", original)
    assert wrong.returncode != 0
    assert providers.mutations("hetzner") == []
    approval = _approval(cli(sandbox, *staging_args))
    instance = _json(cli(sandbox, *staging_args, "--confirm", approval))
    replay = cli(sandbox, *staging_args, "--confirm", approval)
    assert replay.returncode != 0
    posts = providers.requests("hetzner", method="POST", path="/servers")
    assert len(posts) == 1
    assert posts[0]["account"] == pf.STAGING
    assert posts[0]["body"]["placement_group"] == pf.STAGING_TARGET.group_id
    assert posts[0]["body"]["ssh_keys"] == [key["id"]]
    assert staging.server_named(instance["name"])["placement_group"]["id"] == pf.STAGING_TARGET.group_id


def test_server_creation_reports_billed_server_without_confirmed_membership(cli, journey, providers):
    sandbox, staging = _sandbox(journey, providers)
    staging.seed_ssh_key(*DEPLOY_KEY)
    group_id = pf.STAGING_TARGET.group_id
    args = (
        "hetzner", "create", "web-partial", "--account", pf.STAGING, "--ssh-key", DEPLOY_KEY[0],
        "--type", "cx23", "--image", "debian-12", "--location", "nbg1", "--yes", "--json",
        "--placement-group", str(group_id),
    )
    challenge = _approval(cli(sandbox, *args))
    staging.placement_groups.omit_next_server_membership = True
    result = _json(cli(sandbox, *args, "--confirm", challenge), expected=1)
    server = staging.server_named("web-partial")
    assert server is not None and server["placement_group"] is None
    assert (result["status"], result["group_id"], result["server_id"]) == (
        "partial", group_id, server["id"],
    )
    assert "membership was not confirmed" in result["error"]
    assert "Check grouped launch status" in result["error"]
    assert staging.placement_groups.get(group_id)["servers"] == []

    replay = cli(sandbox, *args, "--confirm", challenge)
    assert replay.returncode != 0
    posts = providers.requests("hetzner", method="POST", path="/servers")
    assert [(item["account"], item["status"], item["body"]["placement_group"]) for item in posts] == [
        (pf.STAGING, 201, group_id),
    ]


def _interrupt_launch(journey, sandbox, command, args, staging, *, deliver):
    pause = staging.pause_grouped_launch(deliver=deliver)
    process = subprocess.Popen(
        [*command, *args], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, env=journey.child_env(sandbox), cwd=sandbox.base,
    )
    try:
        assert pause.arrived.wait(25), "fixture did not reach the grouped launch boundary"
        require_armed(journey.armed_log, pid=process.pid)
        assert process.poll() is None
        process.kill()
        assert process.wait(timeout=10) == -signal.SIGKILL
    finally:
        pause.release()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


@pytest.mark.parametrize("first_launch", ["clone", "grouped"])
def test_clone_and_stock_and_grouped_launch_share_recovery_fence(
    cli, journey, providers, servonaut_cmd, first_launch,
):
    sandbox, staging = _sandbox(journey, providers)
    staging.seed_images((SECOND_SNAPSHOT,))
    staging.seed_ssh_key(*DEPLOY_KEY)
    name = "cross-route-launch"
    stock = (
        "hetzner", "create", name, "--account", pf.STAGING, "--ssh-key", DEPLOY_KEY[0],
        "--type", "cx23", "--image", "debian-12", "--location", "nbg1", "--yes", "--json",
    )
    grouped = (*stock, "--placement-group", str(pf.STAGING_TARGET.group_id))
    approval = _approval(cli(sandbox, *grouped))
    independently_approved = _approval(cli(sandbox, *grouped))
    clone = (
        "hetzner", "images", "clone", str(SECOND_SNAPSHOT.image_id), name, "--account", pf.STAGING,
        "--type", "cax11", "--location", "fsn1", "--allow-no-ssh-keys", "--json",
        "--confirm", f"{pf.STAGING}/image/{SECOND_SNAPSHOT.image_id}/clone/{name}",
    )
    if first_launch == "clone":
        staging.lose_next_server_create_response = True
        result = _json(cli(sandbox, *clone), expected=1)
        assert result["status"] == "unknown"
    else:
        _interrupt_launch(
            journey, sandbox, servonaut_cmd, (*grouped, "--confirm", approval), staging, deliver=True,
        )
    server = staging.server_named(name)
    assert server is not None
    staging.rename_server(server["id"], "externally-renamed")

    for command in (stock, grouped, (*grouped, "--confirm", independently_approved), clone):
        refused = cli(sandbox, *command)
        assert refused.returncode == 1, refused.describe()
    posts = providers.requests("hetzner", method="POST", path="/servers")
    assert [(entry["account"], entry["body"]["name"]) for entry in posts] == [(pf.STAGING, name)]


@pytest.mark.asyncio
async def test_inflight_grouped_launch_fences_cli_and_mcp_under_second_project_credential(
    cli, mcp, journey, providers, servonaut_cmd,
):
    from servonaut.config.schema import MCPConfig

    sandbox, staging = _sandbox(journey, providers)
    alias = 'second-profile'
    alternative = token_for(alias)
    seed = HomeSeeder(sandbox.home)
    seed.config(
        hetzner=seed.hetzner_config(
            accounts=[seed.hetzner_account(pf.STAGING), seed.hetzner_account(alias, api_token=alternative)],
            image_request_timeout_seconds=35,
        ),
        mcp=MCPConfig(guard_level='dangerous'),
    )
    providers.hetzner_projects.add_token(pf.STAGING, alternative)
    staging.seed_ssh_key(*DEPLOY_KEY)
    staging.seed_images([SECOND_SNAPSHOT])
    name = 'cross-interface'
    group = ('--placement-group', str(pf.STAGING_TARGET.group_id))
    original = (*_launch_args(name, pf.STAGING), *group)
    approval = _approval(cli(sandbox, *original))
    classic = (*_launch_args(name.upper(), alias), '--no-wait')
    previous = _approval(cli(sandbox, *classic, *group, '--disposable'))
    clone = (
        'hetzner', 'images', 'clone', str(SECOND_SNAPSHOT.image_id), name.upper(),
        '--account', alias, '--type', 'cax11', '--location', 'fsn1',
        '--allow-no-ssh-keys', '--json', '--confirm',
        f'{alias}/image/{SECOND_SNAPSHOT.image_id}/clone/{name.upper()}',
    )
    mcp_arguments = {
        'name': name.upper(), 'account': alias, 'placement_group_id': pf.STAGING_TARGET.group_id,
        'server_type': 'cx23', 'image': 'debian-12', 'location': 'nbg1',
        'ssh_keys': [DEPLOY_KEY[0]], 'wait_until_running': False,
    }

    async with mcp(sandbox) as session:
        review = json.loads(await session.call('hetzner_create_server', mcp_arguments))
        assert review['status'] == 'confirmation_required'
        pause = staging.pause_grouped_launch(deliver=True)
        process = subprocess.Popen(
            [*servonaut_cmd, *original, '--confirm', approval], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=journey.child_env(sandbox), cwd=sandbox.base,
        )
        try:
            assert pause.arrived.wait(25), 'the original CLI never reached the provider'
            require_armed(journey.armed_log, pid=process.pid)
            server = staging.server_named(name)
            assert server is not None
            marker = server['labels'][LAUNCH_MARKER]
            staging.rename_server(server['id'], 'renamed-externally')

            for command in (classic, (*classic, '--disposable'), (
                *classic, *group, '--disposable', '--confirm', previous,
            ), clone):
                result = cli(sandbox, *command)
                assert result.returncode == 1, result.describe()
                assert marker not in result.stdout + result.stderr
            receipt = await session.call('hetzner_create_server', {**mcp_arguments, 'confirm': review['confirm']})
            assert receipt.startswith('Error:') and marker not in receipt
            forbidden = await session.call('hetzner_get_grouped_server_create_status', {
                'name': name, 'account': alias, 'marker': marker,
            })
            assert marker not in forbidden and 'renamed-externally' not in forbidden
            assert str(server['id']) not in forbidden

            unrelated = _json(cli(sandbox, *_launch_args('ordinary-other', alias), '--no-wait'))
            assert unrelated['name'] == 'ordinary-other'
            assert process.poll() is None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            pause.release()

    # The process lock has been released. A fresh process must still
    # honor the durable same-name claim.
    for command in ((*classic, '--disposable'), clone):
        result = cli(sandbox, *command)
        assert result.returncode == 1, result.describe()
        assert marker not in result.stdout + result.stderr

    # Authenticated read-back after the first process dies also gives the fake
    # time to record the original POST whose reply was withheld.
    recovered = _json(_command(cli, sandbox, 'launch-status', name), expected=1)
    assert recovered['marker'] == marker and recovered['server_id'] is None
    assert recovered['observed_server_id'] == server['id']
    posts = providers.requests('hetzner', method='POST', path='/servers')
    colliding = [row for row in posts if row['body']['name'].casefold() == name]
    assert [(row['account'], row['status']) for row in colliding] == [(pf.STAGING, 201)]
    assert len(_posts_for_name(providers, 'ordinary-other')) == 1


@pytest.mark.parametrize("deliver", [True, False], ids=["renamed-after-acceptance", "not-delivered"])
def test_interrupted_grouped_launch_is_recovered_without_a_second_post(
    cli, journey, providers, servonaut_cmd, deliver,
):
    sandbox, staging = _sandbox(journey, providers)
    staging.seed_ssh_key(*DEPLOY_KEY)
    original, renamed = "web-interrupted", "web-renamed"
    group_id = pf.STAGING_TARGET.group_id
    base = (
        "hetzner", "create", original, "--account", pf.STAGING, "--ssh-key", DEPLOY_KEY[0],
        "--type", "cx23", "--image", "debian-12", "--location", "nbg1", "--yes", "--json",
    )
    grouped = (*base, "--placement-group", str(group_id))
    first = _approval(cli(sandbox, *grouped))
    unused = _approval(cli(sandbox, *grouped))
    assert unused != first
    _interrupt_launch(journey, sandbox, servonaut_cmd, (*grouped, "--confirm", first), staging, deliver=deliver)

    server = staging.server_named(original)
    if deliver:
        assert server is not None
        marker = server["labels"][LAUNCH_MARKER]
        staging.rename_server(server["id"], renamed)
    else:
        assert server is None
    assert staging.server_named(original) is None
    staging.server_page_size = 1

    retry = cli(sandbox, *grouped, "--confirm", unused)
    assert retry.returncode == 1, retry.describe()
    fresh = cli(sandbox, *grouped)
    assert fresh.returncode == 1, fresh.describe()
    assert "launch" in fresh.stderr.lower()
    ungrouped = cli(sandbox, *base)
    assert ungrouped.returncode == 1, ungrouped.describe()
    status_result = _command(cli, sandbox, "launch-status", original)
    status = _json(status_result, expected=1)
    assert status["status"] == "unknown" and status["server_id"] is None and status["action_id"] is None
    if deliver:
        assert (status["observed_server_id"], status["group_id"]) == (server["id"], group_id)
        assert status["name"] == original and status["observed_name"] == renamed
        assert status["marker"] == marker
    else:
        assert not status.get("observed_name")
        assert not status.get("observed_server_id")
    retry_again = cli(sandbox, *grouped)
    assert retry_again.returncode == 1, retry_again.describe()

    posts = providers.requests("hetzner", method="POST", path="/servers")
    assert [(item["account"], item["status"], item["body"]["placement_group"]) for item in posts] == [
        (pf.STAGING, 201 if deliver else 503, group_id),
    ]
    assert posts[0]["body"]["labels"].get(LAUNCH_MARKER)


def test_invalid_or_readonly_provider_token_is_distinct_from_user_refusal(cli, journey, providers):
    sandbox, staging = _sandbox(journey, providers)
    staging.fail_with = "unauthorized"
    unavailable = _command(cli, sandbox, "list")
    assert unavailable.returncode != 0
    assert providers.mutations("hetzner") == []

    staging.fail_with = None
    staging.read_only = True
    create = ("create", "spread-readonly")
    confirmed = _review(cli, sandbox, *create)
    result = _json(_command(cli, sandbox, *create, "--confirm", confirmed), expected=1)
    assert result["status"] == "failed"
    posts = providers.requests("hetzner", method="POST", path="/placement_groups")
    assert len(posts) == 1 and posts[0]["account"] == pf.STAGING and posts[0]["status"] == 403
    assert {group["name"] for group in staging.placement_groups.groups.values()} == {
        pf.STAGING_TARGET.name, pf.STAGING_SOURCE.name,
    }


def test_rotated_unverified_project_cannot_retry_grouped_launch_through_classic_create(
    cli, journey, providers, servonaut_cmd,
):
    sandbox, staging = _sandbox(journey, providers)
    staging.seed_ssh_key(*DEPLOY_KEY)
    original, renamed = 'web-interrupted', 'web-renamed'
    providers.hetzner.seed_ssh_key(*DEPLOY_KEY)
    establish = (*_launch_args('web-established', pf.PRIMARY), '--placement-group', str(pf.PRIMARY_EMPTY.group_id))
    approved = _approval(cli(sandbox, *establish))
    assert _json(cli(sandbox, *establish, '--confirm', approved))['name'] == 'web-established'
    base = _launch_args(original, pf.STAGING)
    grouped = (*base, '--placement-group', str(pf.STAGING_TARGET.group_id))
    reviewed = _review_json(cli(sandbox, *grouped))
    _interrupt_launch(journey, sandbox, servonaut_cmd, (*grouped, '--confirm', reviewed['confirmation']), staging, deliver=True)
    server = staging.server_named(original)
    assert server is not None
    staging.rename_server(server['id'], renamed)

    seed = HomeSeeder(sandbox.home)
    config = seed.read_config()
    slot = next(account for account in config['hetzner']['accounts'] if account['label'] == pf.STAGING)
    assert slot['recovery_project_id']
    staging.token = slot['api_token'] = token_for('rotated-placement-fixture')
    slot['recovery_project_id'] = None
    seed.config_path.write_text(json.dumps(config), encoding='utf-8')
    assert _json(_command(cli, sandbox, 'list'))

    for args in (grouped, base):
        refused = cli(sandbox, *args)
        assert refused.returncode == 1, refused.describe()
        assert 'placement-groups launch-status' in refused.stderr
        assert server['labels'][LAUNCH_MARKER] not in refused.stdout + refused.stderr
        assert renamed not in refused.stdout + refused.stderr
    posts = _posts_for_name(providers, original)
    assert [(post['account'], post['status']) for post in posts] == [(pf.STAGING, 201)]

    independent_retry = cli(sandbox, *_launch_args(original, pf.PRIMARY))
    assert independent_retry.returncode == 1, independent_retry.describe()
    assert 'placement-groups launch-status' in independent_retry.stderr
    assert _json(cli(sandbox, *_launch_args('web-independent', pf.PRIMARY)))['name'] == 'web-independent'
    assert [(post['account'], post['status']) for post in _posts_for_name(providers, original)] == [(pf.STAGING, 201)]


def test_new_primary_identity_cannot_retry_grouped_launch_when_local_config_is_lost(
    cli, journey, providers, servonaut_cmd,
):
    sandbox, _ = _sandbox(journey, providers)
    primary = providers.hetzner
    primary.seed_ssh_key(*DEPLOY_KEY)
    original, renamed = 'web-primary-interrupted', 'web-primary-renamed'
    base = _launch_args(original, pf.PRIMARY)
    grouped = (*base, '--placement-group', str(pf.PRIMARY_EMPTY.group_id))
    approved = _approval(cli(sandbox, *grouped))
    _interrupt_launch(journey, sandbox, servonaut_cmd, (*grouped, '--confirm', approved), primary, deliver=True)
    server = primary.server_named(original)
    assert server is not None
    primary.rename_server(server['id'], renamed)

    seed = HomeSeeder(sandbox.home)
    previous = seed.read_config()['hetzner']['recovery_project_id']
    assert previous
    identity_file = seed.config_path.with_name(f'.{seed.config_path.name}.hetzner-project')
    seed.config_path.unlink()
    identity_file.unlink()
    replacement = token_for('replacement-primary-fixture')
    primary.token = replacement
    seed.config(hetzner=seed.hetzner_config(api_token=replacement))
    current = seed.read_config()['hetzner']['recovery_project_id']
    assert len(current) == len(previous) and current != previous
    assert _json(_command(cli, sandbox, 'list', project=pf.PRIMARY))

    for args in (base, grouped):
        refused = cli(sandbox, *args)
        assert refused.returncode == 1, refused.describe()
        assert 'placement-groups launch-status' in refused.stderr
        assert server['labels'][LAUNCH_MARKER] not in refused.stdout + refused.stderr
        assert renamed not in refused.stdout + refused.stderr
    assert [(post['account'], post['status']) for post in _posts_for_name(providers, original)] == [(pf.PRIMARY, 201)]


@pytest.mark.parametrize('prior_success', [True, False], ids=['prior-completion', 'late-completion'])
def test_second_profile_for_the_same_project_cannot_retry_the_lost_launch(
    cli, journey, providers, servonaut_cmd, prior_success,
):
    sandbox, staging = _sandbox(journey, providers)
    staging.seed_ssh_key(*DEPLOY_KEY)
    alias = 'second-profile'
    alternative = token_for(alias)
    seed = HomeSeeder(sandbox.home)
    seed.config(hetzner=seed.hetzner_config(accounts=[
        seed.hetzner_account(pf.STAGING), seed.hetzner_account(alias, api_token=alternative),
    ]))
    providers.hetzner_projects.add_token(pf.STAGING, alternative)
    group = ('--placement-group', str(pf.STAGING_TARGET.group_id))
    other = (*_launch_args('web-separate', alias), *group)
    reviewed = _approval(cli(sandbox, *other))
    if prior_success:
        assert _json(cli(sandbox, *other, '--confirm', reviewed))['name'] == 'web-separate'

    original, renamed = 'web-interrupted', 'web-renamed'
    grouped = (*_launch_args(original, pf.STAGING), *group)
    approved = _approval(cli(sandbox, *grouped))
    _interrupt_launch(journey, sandbox, servonaut_cmd, (*grouped, '--confirm', approved), staging, deliver=True)
    first = staging.server_named(original)
    assert first is not None
    staging.rename_server(first['id'], renamed)
    if not prior_success:
        assert _json(cli(sandbox, *other, '--confirm', reviewed))['name'] == 'web-separate'

    classic = _launch_args(original, alias)
    for args in ((*classic, *group), classic):
        refused = cli(sandbox, *args)
        assert refused.returncode == 1, refused.describe()
        assert 'placement-groups launch-status' in refused.stderr
        assert first['labels'][LAUNCH_MARKER] not in refused.stdout + refused.stderr
        assert renamed not in refused.stdout + refused.stderr
    assert [(post['account'], post['status']) for post in _posts_for_name(providers, original)] == [(pf.STAGING, 201)]


def _launch_args(name, project):
    return (
        'hetzner', 'create', name, '--account', project, '--ssh-key', DEPLOY_KEY[0],
        '--type', 'cx23', '--image', 'debian-12', '--location', 'nbg1', '--yes', '--json',
    )


def _posts_for_name(providers, name):
    return [post for post in providers.requests('hetzner', method='POST', path='/servers') if post['body']['name'] == name]
