"""What ``servonaut vault`` prints for people: no encrypted records, sentences for unknown ids."""
from __future__ import annotations

import argparse
import json
from unittest.mock import MagicMock

import pytest

from servonaut.cli import vault
from servonaut.services.api_client import APIError, NotFoundError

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
