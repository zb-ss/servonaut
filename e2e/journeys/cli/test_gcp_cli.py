"""Journey: ``servonaut ssh`` to Google Cloud servers.

The command line finds a server by ``<account>/<name>`` or by its id, asks
with both references when two share a name, and connects as the user of the
server's account. A second command answers from each account's cache, also
after the logins expired. A machine login named by
``GOOGLE_APPLICATION_CREDENTIALS`` signs in too.
"""

from __future__ import annotations

import pytest

from e2e.harness import fleet, gcp_fleet, remote_fleet
from e2e.harness.fake_providers import gcp
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd]

RUNNER_ID = "4700000000000000005"
RUNNER_IP = "10.0.0.72"
RUNNER = f"{gcp_fleet.SECOND}/runner-1"


def _home(journey, fake_cloud, providers, sshd, *, machine_login: bool = True):
    gcp.seed_fleet(providers.gcp)
    providers.gcp.projects[gcp.TOOLS_PROJECT].add(
        gcp.GcpInstance(RUNNER_ID, "runner-1", "europe-west1-b", private_ip=RUNNER_IP)
    )
    sandbox = journey.new_sandbox()
    gcp_fleet.write_key_file(sandbox.home, providers)
    if machine_login:
        gcp_fleet.write_machine_login(sandbox.home, providers)
    gcp_fleet.install_ssh(sshd, sandbox.home)
    sshd.route(RUNNER_IP)
    settings = gcp_fleet.ssh_config()
    settings["instance_keys"][gcp_fleet.row_id(RUNNER_ID)] = remote_fleet.WEB_1_KEY_PATH
    HomeSeeder(sandbox.home, api_url=fake_cloud.url).config(
        gcp=gcp_fleet.gcp_config(), **settings
    )
    return sandbox


def _listings(providers) -> list[str]:
    return sorted(
        e["api_path"].split("/")[2]
        for e in providers.requests("gcp", method="GET", path=r"/projects/.*/instances")
    )


ALL_PROJECTS = sorted([gcp.SHOP_PROJECT, gcp.LAB_PROJECT, gcp.TOOLS_PROJECT])


def _target(journey) -> list[str]:
    """Every ``user@host`` the SSH client was started with."""
    return [arg for call in journey.shims.calls("ssh") for arg in call.argv if "@" in arg]


def test_references_users_and_a_cached_server(journey, fake_cloud, providers, sshd, cli):
    sandbox = _home(journey, fake_cloud, providers, sshd)

    ambiguous = cli(sandbox, "ssh", gcp_fleet.WEB_1, "--", "hostname")

    assert ambiguous.returncode == 5, ambiguous.describe()
    assert gcp_fleet.SHOP_WEB_1 in ambiguous.stderr
    assert gcp_fleet.LAB_WEB_1 in ambiguous.stderr
    assert sshd.target.sessions() == []
    # A reference with an account reads that account only.
    assert _listings(providers) == sorted([gcp.SHOP_PROJECT, gcp.LAB_PROJECT])

    by_name = cli(sandbox, "ssh", RUNNER, "--", "hostname")

    assert by_name.returncode == 0, by_name.describe()
    assert by_name.stdout.strip() == "web-1"
    assert f"{gcp_fleet.SECOND_SSH_USER}@{RUNNER_IP}" in _target(journey)

    # A new process acts on a cached server, even with the logins gone.
    for account in providers.gcp.accounts.values():
        account.invalid_grant = True
    by_id = cli(sandbox, "ssh", gcp_fleet.SHOP_WEB_1, "--", "hostname")

    assert by_id.returncode == 0, by_id.describe()
    assert f"{gcp_fleet.PRIMARY_SSH_USER}@{gcp.SHOP_WEB_1_PRIVATE_IP}" in _target(journey)
    assert [s["user"] for s in sshd.target.sessions("exec")] == [
        gcp_fleet.SECOND_SSH_USER, gcp_fleet.PRIMARY_SSH_USER,
    ]
    assert _listings(providers) == ALL_PROJECTS
    assert providers.requests("gcp", method="POST", path=r".*/instances/.*") == []


def test_the_login_named_by_the_environment_signs_in(journey, fake_cloud, providers, sshd, cli):
    sandbox = _home(journey, fake_cloud, providers, sshd, machine_login=False)
    named = gcp_fleet.write_machine_login(
        journey.new_sandbox("elsewhere").home, providers, gcp.PRIMARY_ACCOUNT
    )
    journey.env_overrides["GOOGLE_APPLICATION_CREDENTIALS"] = str(named)

    reached = cli(sandbox, "ssh", gcp_fleet.SHOP_WEB_1, "--", "hostname")

    assert reached.returncode == 0, reached.describe()
    assert reached.stdout.strip() == "web-1"
    assert _listings(providers) == ALL_PROJECTS
