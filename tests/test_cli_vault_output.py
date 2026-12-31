"""What ``servonaut vault`` prints for people: no encrypted records, sentences for unknown ids."""
from __future__ import annotations

import argparse
import json
from unittest.mock import MagicMock

import pytest

from servonaut.cli import vault
from servonaut.services.api_client import APIError, NotFoundError
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault.role_limits import refused_by_role

_VAULT = "11111111-1111-1111-1111-111111111111"
_RECORD = {"nonce": "made-up-nonce", "ciphertext": "made-up-ciphertext",
           "wrapped_item_key": "made-up-wrap", "content_signature": "made-up-signature"}
_ROWS = [
    {"item_id": "item-1", "type": "ssh_key", "public_fingerprint": "SHA256:aaa", **_RECORD},
    {"item_id": "item-2", "type": "secret", "public_fingerprint": None, "deleted": True, **_RECORD},
]


def _run(service_class: type, *argv: str) -> int:
    parser = argparse.ArgumentParser()
    vault.add_vault_parser(parser.add_subparsers(dest="subcommand"))
    vault.set_vault_service_factory(service_class)
    try:
        return vault.handle_vault_command(parser.parse_args(["vault", *argv]))
    finally:
        vault.set_vault_service_factory(None)


class _Listing:
    async def list_items(self, *, vault_id, include_deleted=False):
        return {"data": [dict(row) for row in _ROWS]}

    async def ssh_key_choices(self, **_kwargs):
        return [{"item_id": "item-1", "name": "web\x1b[31m"}]


def _secret_free(text: str) -> None:
    assert not [value for value in _RECORD.values() if value in text]


def test_items_are_one_readable_line_each(capsys):
    assert _run(_Listing, "items", "--vault", _VAULT) == 0

    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[0].split() == ["Name", "Type", "Item", "ID", "Fingerprint"]
    assert lines[1].split() == ["-", "SSH", "key", "item-1", "SHA256:aaa"]
    assert lines[2].split() == ["-", "secret", "(deleted)", "item-2", "-"]
    assert lines[3] == "Add --names to decrypt and show the names of SSH keys."
    _secret_free(out)


def test_items_with_names_are_terminal_safe(capsys):
    assert _run(_Listing, "items", "--vault", _VAULT, "--names") == 0

    out = capsys.readouterr().out
    assert "web[31m" in out and "\x1b" not in out
    assert "Add --names" not in out


def test_items_as_json_keep_the_whole_record(capsys):
    assert _run(_Listing, "--json", "items", "--vault", _VAULT) == 0

    rows = json.loads(capsys.readouterr().out)["data"]
    assert rows[0]["ciphertext"] == "made-up-ciphertext"


def test_an_empty_vault_says_how_to_add_a_key(capsys):
    class Service:
        async def list_items(self, **_kwargs):
            return {"data": []}

    assert _run(Service, "items", "--vault", _VAULT) == 0

    assert "servonaut vault import ssh" in capsys.readouterr().out


class _Importing:
    async def others_can_read(self, **_kwargs):
        return False

    async def import_keys(self, **_kwargs):
        return {"item_id": "item-1", "name": "web", "type": "ssh_key",
                "public_fingerprint": "SHA256:aaa", "item": dict(_RECORD)}


@pytest.fixture
def key_file(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_read_import_key", lambda _path: bytearray(b"made-up key"))
    return str(tmp_path / "key")


def test_an_import_says_what_was_stored(capsys, key_file):
    assert _run(_Importing, "import", "ssh", "--vault", _VAULT, "--path", key_file) == 0

    out = capsys.readouterr().out
    assert out == 'Imported the SSH key "web" (item ID item-1, fingerprint SHA256:aaa).\n'


def test_an_import_as_json_keeps_the_whole_record(capsys, key_file):
    assert _run(_Importing, "--json", "import", "ssh", "--vault", _VAULT, "--path", key_file) == 0

    result = json.loads(capsys.readouterr().out)
    assert result["imported"] is True and result["item"]["nonce"] == "made-up-nonce"


def _unknown(role: str | None = None):
    missing = NotFoundError(code="not_found", message="server text", status=404)

    class Service:
        close = MagicMock()

        async def list_items(self, **_kwargs):
            raise missing

        async def show_item(self, **_kwargs):
            raise missing

        async def rotate(self, **_kwargs):
            raise missing

        async def list_vaults(self):
            return [{"vault_id": _VAULT, "my_role": role}] if role else []

    return Service


@pytest.mark.parametrize(("argv", "said"), [
    (("items", "--vault", _VAULT), "You have no vault with this ID. Run `servonaut vault list`"),
    (("show", "item-9", "--vault", _VAULT), "You have no vault or item with this ID."),
    (("rotate", "--vault", _VAULT, "--yes"), "You have no vault with this ID."),
])
def test_an_unknown_id_is_a_sentence_with_the_next_step(capsys, argv, said):
    assert _run(_unknown(), *argv) == 1

    err = capsys.readouterr().err
    assert err.startswith(said)
    assert "404" not in err and "server text" not in err


def test_a_plain_member_is_told_who_can_rotate(capsys):
    assert _run(_unknown("member"), "rotate", "--vault", _VAULT, "--yes") == 1

    assert capsys.readouterr().err == "Only an owner or admin of this vault can rotate its key.\n"


def test_other_refusals_keep_their_reason(capsys):
    class Service:
        close = MagicMock()

        async def list_items(self, **_kwargs):
            raise APIError(code="invalid", message="server text", status=403)

    assert _run(Service, "items", "--vault", _VAULT) == 1

    assert capsys.readouterr().err == "Vault request failed (HTTP 403, invalid).\n"


def test_no_answer_from_the_service_is_said_in_words(capsys):
    httpx = pytest.importorskip("httpx")

    class Service:
        close = MagicMock()

        async def list_items(self, **_kwargs):
            raise httpx.ConnectTimeout("")

    assert _run(Service, "items", "--vault", _VAULT) == 1

    assert capsys.readouterr().err == "Vault operation failed (the Servonaut service did not answer).\n"


def _team_vault(role: str, called: list[str]) -> type:
    """A service whose only vault is a team vault the reader has *role* in; it notes what is asked of it."""
    allowed = role != "member"

    class Service:
        close = MagicMock()
        key_change_due_ids = None
        untold_key_changes = None

        async def list_vaults(self):
            return [{"vault_id": _VAULT, "my_role": role, "permissions": {
                "read_items": True, "write_items": allowed, "grant": allowed, "rotate": allowed,
                "manage": allowed, "view_exposures": allowed,
            }}]

        def __getattr__(self, name):
            async def operation(*_args, **_kwargs):
                called.append(name)
                raise APIError(code="invalid", message="server text", status=403)

            return operation

    return Service


_GUARDED_COMMANDS = [
    ("import", "ssh", "--path", "no-such-file", "--vault", _VAULT),
    ("import", "bitwarden", "--item", "item-1", "--vault", _VAULT),
    ("rename", "item-1", "--vault", _VAULT, "--name", "web"),
    ("delete", "item-1", "--vault", _VAULT),
    ("rotate", "--vault", _VAULT),
    ("exposures", "--vault", _VAULT),
    ("escrow", "setup", "--vault", _VAULT, "--label", "safe"),
]


@pytest.mark.parametrize("argv", _GUARDED_COMMANDS, ids=lambda argv: " ".join(argv[:2]))
def test_a_plain_member_is_told_before_anything_is_asked(capsys, monkeypatch, argv):
    def asked(*_args, **_kwargs):
        raise AssertionError("asked a question")

    monkeypatch.setattr("builtins.input", asked)
    monkeypatch.setattr("getpass.getpass", asked)
    called: list[str] = []

    assert _run(_team_vault("member", called), *argv) == 1

    assert capsys.readouterr() == ("", "Only an owner or admin of the team can do this.\n")
    assert called == []


@pytest.mark.parametrize("role", ["owner", "admin"])
def test_an_owner_or_admin_reaches_the_service(capsys, role):
    called: list[str] = []

    _run(_team_vault(role, called), "exposures", "--vault", _VAULT)

    assert called == ["list_exposures"]
    assert "Only an owner or admin" not in capsys.readouterr().err


@pytest.mark.parametrize("vault, by_role", [
    ({"kind": "team", "my_role": "member"}, True),
    ({"kind": "team", "my_role": "admin"}, False),
    ({"kind": "personal"}, False),
    ({"kind": "personal", "my_role": "owner"}, False),
    ({"kind": "team", "my_role": "member", "format": 99}, False),
    ({"kind": "team", "my_role": "member", "my_grant": {"update_required": True}}, False),
], ids=["member", "admin", "personal", "personal-owner", "newer-format", "update-asked-for"])
def test_only_a_team_role_is_named_as_the_reason(vault, by_role):
    refused = {**vault, "permissions": {"rotate": False}}
    released = Format2Switch(False)

    assert refused_by_role(refused, "rotate", released) is by_role
    assert refused_by_role({**vault, "permissions": {"rotate": True}}, "rotate", released) is False


def test_a_member_can_still_approve_a_changed_identity(capsys):
    called: list[str] = []

    _run(_team_vault("member", called), "grants", "process", "--vault", _VAULT)

    assert called == ["process_grants"]
    assert "Only an owner or admin" not in capsys.readouterr().err


@pytest.mark.parametrize("opens_newer", [True, False], ids=["opens it", "needs an update"])
def test_the_role_is_the_reason_in_a_newer_vault_this_version_opens(opens_newer):
    vault = {"kind": "team", "my_role": "member", "format": 2, "permissions": {"rotate": False}}

    assert refused_by_role(vault, "rotate", Format2Switch(opens_newer, usable=lambda: True)) is opens_newer
