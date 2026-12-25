"""Journey: add a connector from a folder, see its servers, remove it.

The connector is a real one, written with the MCP SDK and run in a virtual
environment of its own against the local fake provider. ``connector run``
checks it and saves nothing; ``--keep`` adds it with one account at a time;
``list`` shows both. The app then lists the accounts' servers, and quitting it
while their connectors run leaves no connector process. ``remove`` takes the
accounts and the record away and leaves the author's folder alone.
"""

from __future__ import annotations

import pytest

from e2e.harness import fake_connector, fleet
from e2e.harness.fake_connector import forget_connectors  # noqa: F401 (fixture)
from e2e.harness.fake_providers import contract

pytestmark = [pytest.mark.e2e_pr, pytest.mark.asyncio]

MAIN = f"{contract.PRIMARY_ACCOUNT}/web-1"
LAB = f"{contract.SECOND_ACCOUNT}/web-1"


def _names(t) -> set[str]:
    return {row[1] for row in t.table_rows("InstanceTable")}


async def test_run_keep_list_fleet_and_remove(
    tui, seed, cli, servonaut_cmd, moto, providers, journey, forget_connectors  # noqa: F811
):
    from servonaut.screens.instance_list import FleetChip

    moto.seed_fleet([fleet.APP_1])
    seed.cache(fleet.cache_rows(fleet.APP_1), fresh=True)
    seed.config(aws=seed.aws_config(regions=[fleet.APP_1.region]))
    contract.seed_fleet(providers.contract, ssh_port=22)
    sandbox = journey.ctx.sandbox
    python = fake_connector.install(journey.directory, journey.child_env(sandbox))
    main = providers.contract.get(contract.PRIMARY_ACCOUNT)
    lab = providers.contract.get(contract.SECOND_ACCOUNT)

    token = sandbox.home / "check.token"
    token.write_text(main.token, encoding="utf-8")
    checked = cli(
        sandbox, "connector", "run", str(fake_connector.FOLDER), "--python", str(python),
        "--set", f"api_url={providers.contract_url}", "--set", f"token=file:{token}",
    )
    assert checked.returncode == 0, checked.describe()
    assert "Servers: 1" in checked.stdout and "No findings." in checked.stdout
    assert "Contacts, by its own account: 127.0.0.1\n" in checked.stdout
    assert main.token not in checked.stdout + checked.stderr
    nothing = cli(sandbox, "connector", "list")
    assert "No connector is added." in nothing.stdout, nothing.describe()

    for account in (main, lab):
        kept = fake_connector.add_account(
            servonaut_cmd, journey, sandbox, python, providers.contract_url, account
        )
        assert "Added Journey Cloud (unreviewed)." in kept.text, kept.text

    listed = cli(sandbox, "connector", "list")
    assert f"account {main.label}: ready" in listed.stdout, listed.describe()
    assert f"account {lab.label}: ready" in listed.stdout, listed.describe()

    before = len(fake_connector.started(journey.armed_log))
    async with tui() as t:
        await t.wait_until(
            lambda: _names(t) == {fleet.APP_1.name, MAIN, LAB},
            desc="AWS and both accounts' servers",
        )
        assert [chip for chip in t.find(FleetChip)
                if (chip.group, chip.value) == ("provider", fake_connector.FAMILY)]
        # Each account's connector and its supervisor are alive when the user quits.
        ours = fake_connector.started(journey.armed_log)[before:]
        assert len(fake_connector.running(ours, journey.ctx.root)) == 4, ours
        await t.focus_instance_table()
        await t.press("q")
        await t.wait_until(lambda: not t.app.is_running or t.app._exit, desc="the app quitting")
    # This process lives on, so only the app's own shutdown can have ended them.
    fake_connector.wait_until_gone(journey.armed_log, journey.ctx.root)

    removed = cli(sandbox, "connector", "remove", fake_connector.FAMILY, "--yes")
    assert removed.returncode == 0, removed.describe()
    assert (fake_connector.FOLDER / "connector.toml").is_file()
    after = cli(sandbox, "connector", "list")
    assert "No connector is added." in after.stdout, after.describe()

    async with tui() as t:
        await t.wait_until(lambda: _names(t) == {fleet.APP_1.name}, desc="only AWS's server")
    assert providers.mutations() == []
