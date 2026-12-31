"""A second computer is added although the answer with its approval is lost on the way."""
from __future__ import annotations

import pytest

from e2e.harness.interactive import InteractiveCli
from tests.format2_position import SWITCHED_ON

from .test_cli_vault import (
    _approve_device_with_sas,
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _json,
    _setup_with_recovery_confirmation,
)

pytestmark = [pytest.mark.e2e_pr]


@pytest.mark.timeout(300)  # dozens of commands, each with its own limit
def test_a_lost_approval_answer_does_not_cost_the_new_computer_its_keys(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    if SWITCHED_ON:
        # The service knows the newer format before any app with it is released.
        fake_cloud.vault.set_format2()
    _configure_test_custody(journey)
    primary = account_home("vault-primary")
    setup, _ = _setup_with_recovery_confirmation(journey, primary, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)

    secondary = account_home("vault-secondary")
    env = {**journey.child_env(secondary), "PYTHONUNBUFFERED": "1"}
    with InteractiveCli.start(
        servonaut_cmd, "vault", "devices", "add", "--device-name", "second-device", "--platform", "linux",
        env=env, cwd=secondary.base, armed_log=journey.armed_log, log=journey.children,
    ) as added:
        device_id = added.expect(r"devices approve ([0-9a-f-]{36})").group(1)
        fake_cloud.vault.lose_approval_answers()
        approved = _approve_device_with_sas(journey, primary, servonaut_cmd, device_id)
        assert approved.returncode == 0, approved.text

    assert added.result is not None and added.result.returncode == 0, added.result.describe()
    assert "can't be reached at the moment" in added.result.stderr, added.result.describe()
    first, second = (_json(cli(home, "vault", "status", "--json")) for home in (primary, secondary))
    assert second["local_identity"] == first["local_identity"]
