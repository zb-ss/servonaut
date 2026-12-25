"""Journey: ``servonaut ssh`` to Azure servers.

The command line finds a server by ``<account>/<name>`` or by its id, asks
with the ids when two servers of one account share a name, and reads only the
account a reference names. It connects as the administrator the machine names,
else as the account's SSH user. A later command answers from the cache, also
after the logins stopped working. An account that was never listed and cannot
sign in is said to be unchecked, with the reason and without the secret.
"""

from __future__ import annotations

import pytest

from e2e.harness import azure_fleet, remote_fleet
from e2e.harness.fake_providers import azure
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd]

BUILD_IP = "10.0.0.95"
NOT_FOUND = 1
AMBIGUOUS = 5


def _home(journey, fake_cloud, providers, sshd):
    azure.seed_fleet(providers.azure)
    # The administrator wins over the account's user; without one, that user.
    _vm(providers, azure.SHOP_SUBSCRIPTION, "web-1").admin_username = "ec2-user"
    build = _vm(providers, azure.TOOLS_SUBSCRIPTION, "build-1")
    build.admin_username, build.power = "", "running"
    sandbox = journey.new_sandbox()
    azure_fleet.install_az(journey.shims)
    azure_fleet.install_ssh(sshd, sandbox.home)
    sshd.route(BUILD_IP)
    settings = azure_fleet.ssh_config()
    settings["instance_keys"][azure_fleet.TOOLS_BUILD_1] = remote_fleet.WEB_1_KEY_PATH
    HomeSeeder(sandbox.home, api_url=fake_cloud.url).config(
        azure=azure_fleet.azure_config(), **settings
    )
    return sandbox


def _vm(providers, subscription: str, name: str):
    return providers.azure.subscriptions[subscription].vm_named(name)


def _queried(providers) -> list[list[str]]:
    """The subscriptions of each Resource Graph query."""
    return [sorted(query["subscriptions"]) for query in providers.azure.queries]


def _target(journey) -> list[str]:
    """Every ``user@host`` the SSH client was started with."""
    return [arg for call in journey.shims.calls("ssh") for arg in call.argv if "@" in arg]


def _power_requests(providers) -> list:
    return providers.requests(
        "azure", method="POST", path=r".*/virtualMachines/[^/]+/(start|deallocate|restart)"
    )


PRIMARY_SUBSCRIPTIONS = sorted([azure.SHOP_SUBSCRIPTION, azure.LAB_SUBSCRIPTION])


def test_references_accounts_users_and_a_cached_server(
    journey, fake_cloud, providers, sshd, cli
):
    sandbox = _home(journey, fake_cloud, providers, sshd)

    by_name = cli(sandbox, "ssh", azure_fleet.BUILD_1, "--", "hostname")

    assert by_name.returncode == 0, by_name.describe()
    assert f"{azure_fleet.SECOND_SSH_USER}@{BUILD_IP}" in _target(journey)
    # A reference with an account reads that account only.
    assert _queried(providers) == [[azure.TOOLS_SUBSCRIPTION]]
    assert journey.shims.calls("az") == []

    ambiguous = cli(sandbox, "ssh", "web-1", "--", "hostname")

    assert ambiguous.returncode == AMBIGUOUS, ambiguous.describe()
    assert azure_fleet.SHOP_WEB_1 in ambiguous.stderr
    assert azure_fleet.LAB_WEB_1 in ambiguous.stderr
    # An id alone tells nobody which server it is.
    assert azure.SHOP_SUBSCRIPTION in ambiguous.stderr
    assert azure.LAB_SUBSCRIPTION in ambiguous.stderr
    assert _queried(providers) == [[azure.TOOLS_SUBSCRIPTION], PRIMARY_SUBSCRIPTIONS]
    assert len(sshd.target.sessions("exec")) == 1

    # A new process acts on a cached server, even with the logins gone.
    providers.azure.machine_login.logged_out = True
    providers.azure.logins[azure.SECOND_APP].secret_expired = True
    by_id = cli(sandbox, "ssh", azure_fleet.SHOP_WEB_1, "--", "hostname")

    assert by_id.returncode == 0, by_id.describe()
    assert by_id.stdout.strip() == "web-1"
    assert f"ec2-user@{azure.SHOP_WEB_1_PRIVATE_IP}" in _target(journey)
    assert len(_queried(providers)) == 2
    assert _power_requests(providers) == []


@pytest.mark.parametrize("reference,broken,said", [
    (azure_fleet.BUILD_1, "secret_expired", "The client secret has expired."),
    (azure_fleet.DB_1, "logged_out", "Run az login, then test again."),
])
def test_an_account_that_cannot_sign_in_is_said_to_be_unchecked(
    journey, fake_cloud, providers, sshd, cli, reference, broken, said
):
    sandbox = _home(journey, fake_cloud, providers, sshd)
    login = (
        providers.azure.logins[azure.SECOND_APP]
        if broken == "secret_expired" else providers.azure.machine_login
    )
    setattr(login, broken, True)

    failed = cli(sandbox, "ssh", reference, "--", "hostname")

    assert failed.returncode == NOT_FOUND, failed.describe()
    assert said in failed.stderr, failed.describe()
    assert f"No instance found matching '{reference}'" in failed.stderr
    assert azure.secret_for(azure.SECOND_APP) not in failed.stdout + failed.stderr
    assert sshd.target.sessions() == []
    assert _queried(providers) == []
