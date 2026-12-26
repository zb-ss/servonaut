"""Reporting a computer a second time, and reporting from one that is already removed."""
from __future__ import annotations

import pytest

from .test_cli_vault import (
    _assert_only_getpass_tty_access,
    _configure_test_custody,
    _json,
    _setup_with_recovery_confirmation,
)

pytestmark = [pytest.mark.e2e_pr]

_OTHER = "22222222-2222-4222-8222-222222222222"


def test_a_device_report_says_whether_it_was_stored(journey, fake_cloud, cli, account_home, servonaut_cmd):
    _configure_test_custody(journey)
    home = account_home("vault-primary")
    setup, _ = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)
    (device,) = _json(cli(home, "vault", "devices", "list", "--json"))
    own = device["device_id"]
    report = ("vault", "devices", "revoke", own, "--reason", "retired", "--yes")
    assert cli(home, *report).returncode == 0

    again = cli(home, *report)
    assert again.returncode == 0 and "the report was stored" in again.stderr, again.describe()

    status = cli(home, "vault", "status")
    assert "Next step: This computer is no longer one of your vault devices" in status.stdout, status.describe()
    assert "Run: servonaut vault recover" in status.stdout, status.describe()

    other = cli(home, "vault", "devices", "revoke", _OTHER, "--reason", "lost", "--yes")
    assert other.returncode == 1 and "This device is still trusted" in other.stderr, other.describe()
