"""What the normal output of the vault commands says about items and about a vault that cannot be opened."""
from __future__ import annotations

import argparse
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import vault, vault_words
from servonaut.services.vault.display import grant_summary
from servonaut.services.vault.team_vault_client import VaultStateError
from servonaut.services.vault.items import APP_KEY_LABELS
from servonaut.services.vault.vault_runs import failed_run

_VAULT_ID = "5a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"


@pytest.mark.parametrize("kind", sorted(APP_KEY_LABELS))
def test_a_servonaut_key_is_named_and_never_offered_for_reveal(kind):
    said = "\n".join(vault_words.item({"type": kind, "item_id": "item-1"}))

    assert said.startswith(APP_KEY_LABELS[kind])
    assert "--reveal" not in said and "never shown" in said


def test_a_deleted_item_is_not_offered_for_reveal():
    said = "\n".join(vault_words.item({"type": "secret", "item_id": "item-1", "deleted_at": "2026-01-02T03:04:05Z"}))

    assert "deleted on 2026-01-02 03:04 UTC" in said and "--reveal" not in said


def test_reveal_shows_every_stored_field():
    lines = vault_words.revealed_item({
        "metadata": {"type": "host_pins", "item_id": "item-1"},
        "plaintext": {
            "name": "pins", "host_keys": ["ssh-ed25519 AAAA", "ssh-rsa BBBB\x1b[31m"],
            "a_later_field": "kept", "source": {"kind": "typed"}, "lines": "one\ntwo", "empty": None,
        },
    })

    assert lines[1:] == [
        "host_keys:", "  ssh-ed25519 AAAA", "  ssh-rsa BBBB[31m",
        "a_later_field: kept", "source kind: typed", "lines:", "one", "two",
        "(1 character that steers a terminal was left out above: this is not the stored text exactly.)",
    ]


@pytest.mark.asyncio
async def test_an_unverified_item_is_named_by_its_kind(capsys):
    services = SimpleNamespace(unverified_item=AsyncMock(return_value={"item_id": "item-1", "type": "ssh_key"}))

    await vault._delete_unverified(
        services, argparse.Namespace(vault=_VAULT_ID, item_id="item-1", yes=False, unbind=False), False)

    assert "its type is SSH key." in capsys.readouterr().err


def _closed_vault(state: str | None, kind: str = "team") -> dict:
    row = {"vault_id": _VAULT_ID, "kind": kind, "name": "Team vault", "my_role": "owner", "my_grant": None,
           "team": {"name": "Example team", "slug": "example-team"}}
    if state:
        row["access_recovery"] = {"state": state}
    return row


def test_a_vault_that_only_its_recovery_key_opens_names_that_command():
    run = failed_run(_closed_vault("escrow"), VaultStateError("unavailable"))

    said = grant_summary([run])

    assert "Run this again" not in said
    assert f"recovery key only; run `servonaut vault escrow recover --vault {_VAULT_ID}`." in said
    assert "recovery_key_only" not in vault._as_reported([run])[0]


def test_another_failure_still_says_to_run_again():
    run = failed_run(_closed_vault(None), VaultStateError("unavailable"))

    assert "Run this again to retry it." in grant_summary([run])
    assert vault._as_reported([run]) == [run]
