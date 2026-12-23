"""Journey: ``servonaut ssh`` to a server of a provider added at run time.

``examplecloud`` is a fake provider registered through the provider contract,
with two accounts that each hold a server named ``web-1``. The command line
reads each account once, refuses the bare shared name with a reference per
server, and ``<account>/web-1`` connects with the host name, user and port the
provider suggests. A process that cannot register the fake stops rather than
run without it.
"""

from __future__ import annotations

import pytest

from e2e.harness import remote_fleet
from e2e.harness.child_guard import ENV_CONTRACT_PROVIDER, EXIT_UNGUARDED
from e2e.harness.fake_providers import contract
from e2e.harness.seed import HomeSeeder

pytestmark = [pytest.mark.e2e_pr, pytest.mark.needs_sshd]

MAIN = f"{contract.PRIMARY_ACCOUNT}/web-1"
LAB = f"{contract.SECOND_ACCOUNT}/web-1"


def _home(journey, sshd, fake_cloud):
    sandbox = journey.new_sandbox()
    sshd.install_client_key(sandbox.home, remote_fleet.WEB_1_KEY)
    HomeSeeder(sandbox.home, api_url=fake_cloud.url).config(
        instance_keys={f"examplecloud-{contract.LAB_WEB_1_ID}": remote_fleet.WEB_1_KEY_PATH},
    )
    return sandbox


def _listed_accounts(providers) -> list[str]:
    return sorted(
        e["account"] for e in providers.requests("contract", method="GET", path="/servers")
    )


def test_a_shared_name_lists_both_and_a_qualified_one_connects(
    journey, fake_cloud, providers, sshd, cli, contract_provider
):
    sandbox = _home(journey, sshd, fake_cloud)

    ambiguous = cli(sandbox, "ssh", "web-1", "--", "hostname")

    assert ambiguous.returncode == 5, ambiguous.describe()
    assert f"{MAIN} (examplecloud-{contract.MAIN_WEB_1_ID}, " in ambiguous.stderr
    assert f"{LAB} (examplecloud-{contract.LAB_WEB_1_ID}, " in ambiguous.stderr
    assert sshd.target.sessions() == []
    assert _listed_accounts(providers) == [contract.SECOND_ACCOUNT, contract.PRIMARY_ACCOUNT]

    reached = cli(sandbox, "ssh", LAB, "--", "hostname")

    assert reached.returncode == 0, reached.describe()
    assert reached.stdout.strip() == "web-1"
    argv = journey.shims.calls("ssh")[-1].argv
    assert argv[-2:] == ["deploy@localhost", "hostname"]
    assert argv[argv.index("-p") + 1] == str(sshd.target.port)
    assert [s["user"] for s in sshd.target.sessions("exec")] == ["deploy"]
    # The second command answered from each account's cache.
    assert _listed_accounts(providers) == [contract.SECOND_ACCOUNT, contract.PRIMARY_ACCOUNT]
    assert providers.mutations() == []


def test_a_process_that_cannot_register_the_provider_stops(journey, fake_cloud, sshd, cli):
    sandbox = _home(journey, sshd, fake_cloud)
    journey.env_overrides[ENV_CONTRACT_PROVIDER] = "{}"

    result = cli(sandbox, "ssh", LAB)

    assert result.returncode == EXIT_UNGUARDED, result.describe()
    assert "e2e contract provider could not be registered" in result.stderr
    assert sshd.target.sessions() == []
