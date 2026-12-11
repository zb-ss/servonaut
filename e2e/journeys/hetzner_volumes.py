"""Shared shell entry points for guarded volume journeys."""

from __future__ import annotations

import json
import signal
import subprocess
from decimal import Decimal
from typing import Any

from e2e.harness import fleet
from e2e.harness.controls import table_text
from e2e.harness.fake_providers.hetzner import PRIMARY_LABEL
from e2e.harness.hetzner_volumes import seed_volume_projects
from e2e.harness.pilot import TuiDriver
from e2e.harness.processes import require_armed
from e2e.harness.seed import HomeSeeder

STAGING = fleet.HETZNER_SECOND_ACCOUNT
WORKSPACE = "HetznerVolumesScreen"
TABLE = "#hetzner_volumes_table"
PROJECT_PICKER = "#hetzner_volumes_project_select"
MANAGE = "#btn_hetzner_volumes_manage"


async def open_workspace(t: TuiDriver) -> None:
    await t.nav("nav_hetzner_manage")
    await t.wait_for_screen("HetznerManagerScreen")
    await t.click("#btn_hetzner_mgr_volumes")
    await t.wait_for_screen(WORKSPACE)


def displayed_ids(t: TuiDriver) -> set[int]:
    return {int(row[0]) for row in table_text(t, TABLE)}


def volume_home(journey, providers, *, guard_level: str = "readonly", api_url: str | None = None):
    sandbox = journey.new_sandbox()
    seed = HomeSeeder(sandbox.home, **({"api_url": api_url} if api_url is not None else {}))
    seed_volume_projects(seed, providers, guard_level=guard_level)
    return sandbox


def command(cli, sandbox, *args: str, account: str = PRIMARY_LABEL):
    return cli(sandbox, "hetzner", "volumes", *args, "--account", account, "--json")


def payload(result, expected: int = 0) -> dict[str, Any]:
    assert result.returncode == expected, result.describe()
    return json.loads(result.stdout)


def review(cli, sandbox, *args: str, account: str = PRIMARY_LABEL) -> dict[str, Any]:
    return payload(command(cli, sandbox, *args, "--preview", account=account))


def apply(cli, sandbox, *args: str, account: str = PRIMARY_LABEL) -> dict[str, Any]:
    preview = review(cli, sandbox, *args, account=account)
    return payload(command(cli, sandbox, *args, "--confirm", preview["confirm"], account=account))


def assert_quote(
    review: dict[str, Any], *, location: str, size: int, increase: int, currency: str, gross: str,
) -> None:
    pricing = review["pricing"]
    assert (pricing["location"], pricing["allocated_gb"], pricing["additional_gb"], pricing["currency"]) == (
        location, size, increase, currency,
    )
    rate = Decimal(pricing["monthly_price_per_gb_gross"])
    assert rate == Decimal(gross)
    assert Decimal(pricing["estimated_monthly_total_gross"]) == rate * size
    assert Decimal(pricing["estimated_monthly_increase_gross"]) == rate * increase


def interrupt_committed_post(journey, sandbox, providers, servonaut_cmd, *args: str, account: str, path: str) -> dict:
    before = len(providers.mutations("hetzner"))
    hold = providers.hold_next_accepted_post("hetzner", account=account, path=path)
    try:
        argv = [*servonaut_cmd, "hetzner", "volumes", *args, "--account", account, "--json"]
        with subprocess.Popen(
            argv, env=journey.child_env(sandbox), cwd=sandbox.base,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as process:
            try:
                accepted = hold.accepted.wait(15)
            finally:
                if process.poll() is None:
                    process.kill()
                stdout, stderr = process.communicate(timeout=10)
                journey.children.append(f"Interrupted volume submission exit {process.returncode}\n{stdout}\n{stderr}")
    finally:
        hold.release.set()
    require_armed(journey.armed_log, pid=process.pid)
    assert accepted, stderr
    assert process.returncode == -signal.SIGKILL
    assert not stdout
    (event,) = providers.mutations("hetzner")[before:]
    assert (event["account"], event["method"], event["api_path"], event["status"]) == (
        account, "POST", path, 201,
    )
    return event
