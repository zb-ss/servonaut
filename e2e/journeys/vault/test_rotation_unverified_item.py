"""A due key rotation that stops at an item which cannot be verified, and the way past it."""
from __future__ import annotations

import json

import pytest

from e2e.journeys.vault.test_key_delete_service import _cli_vault_with_key

pytestmark = [pytest.mark.e2e_pr]


def test_cli_removes_an_item_that_cannot_be_verified_and_then_rotates(
    journey, fake_cloud, cli, account_home, servonaut_cmd,
):
    home, vault_id, item_id = _cli_vault_with_key(
        journey, fake_cloud, cli, account_home, servonaut_cmd, "rotate-unverified",
    )
    fake_cloud.vault.break_item_signature(vault_id, item_id)
    fake_cloud.vault.require_rotation(vault_id)
    rotate = ("vault", "rotate", "--vault", vault_id, "--yes", "--json")

    refused = cli(home, *rotate)

    assert refused.returncode != 0, refused.describe()
    assert f"vault item {item_id} could not be verified" in refused.stderr
    assert f"vault delete {item_id} --vault {vault_id} --unverified" in refused.stderr

    removed = cli(home, "vault", "delete", item_id, "--vault", vault_id, "--unverified", "--yes", "--json")

    assert removed.returncode == 0, removed.describe()
    assert json.loads(removed.stdout) == {"item_id": item_id, "deleted": True}
    assert "lost for everybody" in removed.stderr

    rotated = cli(home, *rotate)

    assert rotated.returncode == 0, rotated.describe()
    # The documented answer, and the vault this client changed; the newer format adds whom it met first.
    assert sorted(set(json.loads(rotated.stdout)) - {"first_recipients"}) == [
        "current_version", "grants_created", "items_rewrapped", "retired_version", "rotation",
        "skipped_recipients", "vault"]
    shown = cli(home, "vault", "list", "--json")
    assert shown.returncode == 0, shown.describe()
    assert [row["current_version"] for row in json.loads(shown.stdout)] == [2]
