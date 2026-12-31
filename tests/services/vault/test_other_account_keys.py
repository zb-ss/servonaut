"""The vault key file of one account is never replaced on behalf of another."""
from __future__ import annotations

import asyncio
import base64
import json
import stat
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.services.vault import crypto
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.identity_store import IdentityStore, IdentityStoreError
from servonaut.services.vault.errors import VaultUserError
from tests.services.vault.test_command_service import _config
from tests.test_cli_vault import _parser

_KEK = base64.b64encode(b"k" * 32).decode()
_FIRST, _SECOND = 7, 8
_RECOVERY = crypto.format_recovery_key(b"r" * 32)
_REFUSED = "belong to another Servonaut account, so they were not replaced"


def _store(path: Path) -> IdentityStore:
    return IdentityStore(path, environment_key=_KEK)


def _identity(user_id: int):
    return IdentityStore.generate_identity(identity_id=str(uuid.uuid4()), user_id=user_id)


def _key_file(tmp_path: Path, user_id: int = _FIRST) -> Path:
    path = tmp_path / "vault" / "vault_keys.json"
    _store(path).save_new(_identity(user_id))
    return path


def _as_it_was(path: Path) -> tuple[bytes, int]:
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)


@pytest.mark.parametrize("write", ["save", "save_new"])
def test_the_store_leaves_another_accounts_file_as_it_is(tmp_path, write) -> None:
    path = _key_file(tmp_path)
    before = _as_it_was(path)
    store = _store(path)

    with pytest.raises(IdentityStoreError) as refused:
        getattr(store, write)(_identity(_SECOND))

    assert _REFUSED in str(refused.value) and str(path) in str(refused.value)
    assert _as_it_was(path) == before
    assert store.identity is None
    assert [entry.name for entry in path.parent.iterdir() if entry.suffix == ".tmp"] == []


def test_the_file_is_named_below_the_home_directory(tmp_path, monkeypatch) -> None:
    path = _key_file(tmp_path)
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: tmp_path))

    with pytest.raises(IdentityStoreError, match="or move ~/vault/vault_keys.json somewhere safe"):
        _store(path).save(_identity(_SECOND))


def test_the_store_replaces_the_file_of_the_same_account(tmp_path) -> None:
    path = _key_file(tmp_path)
    replacement = _identity(_FIRST)

    _store(path).save(replacement)

    assert _store(path).load().identity_id == replacement.identity_id


@pytest.mark.parametrize("content", ["not json", "[]", "{}", '{"user_id": "7"}', '{"user_id": 0}'])
def test_a_file_that_names_no_account_is_replaced(tmp_path, content) -> None:
    path = _key_file(tmp_path)
    path.write_text(content, encoding="utf-8")

    _store(path).save(_identity(_SECOND))

    assert _store(path).stored_user_id() == _SECOND


def _service(path: Path, *, account: int, api: object | None = None) -> VaultCommandService:
    service = VaultCommandService(
        api or MagicMock(), SimpleNamespace(user_id=account), _config(), store=_store(path),
    )
    service.store.check_can_keep_key = MagicMock()
    return service


def _never(_recovery_key: str) -> bool:
    raise AssertionError("a question was asked")


_COMMANDS = {
    "setup": lambda s: s.setup(device_name=None, platform=None, recovery_confirmation=_never),
    "recover": lambda s: s.recover(recovery_key=_RECOVERY, device_name=None, platform=None),
    "add_device": lambda s: s.add_device(device_name=None, platform=None),
    "reset_identity": lambda s: s.reset_identity(reason="rotate", recovery_confirmation=_never),
}


@pytest.mark.parametrize("command", _COMMANDS)
def test_each_command_stops_before_anything_is_asked_or_sent(tmp_path, command) -> None:
    path = _key_file(tmp_path)
    before = _as_it_was(path)
    api = MagicMock()
    service = _service(path, account=_SECOND, api=api)
    service.identity = MagicMock()
    service.new_computer = MagicMock()

    with pytest.raises(VaultUserError, match=_REFUSED):
        asyncio.run(_COMMANDS[command](service))

    assert api.method_calls == [] and service.identity.method_calls == []
    assert service.new_computer.method_calls == []
    service.store.check_can_keep_key.assert_not_called()
    assert _as_it_was(path) == before


@pytest.mark.parametrize("command", ["recover", "reset-identity"])
def test_the_command_line_asks_nothing_first(tmp_path, capsys, monkeypatch, command) -> None:
    def asked(*_args, **_kwargs):
        raise AssertionError("a question was asked")

    monkeypatch.setattr(cli_vault, "_read_secret", asked)
    monkeypatch.setattr(cli_vault, "_confirm_reset", asked)
    api = MagicMock()
    service = _service(_key_file(tmp_path), account=_SECOND, api=api)
    argv = ["vault", command, *(["--reason", "rotate"] if command == "reset-identity" else [])]
    cli_vault.set_vault_service_factory(lambda: service)
    try:
        code = cli_vault.handle_vault_command(_parser().parse_args(argv))
    finally:
        cli_vault.set_vault_service_factory(None)

    assert code == 1
    assert _REFUSED in capsys.readouterr().err
    assert api.method_calls == []


def _wire(user_id: int):
    """An identity of *user_id* as the service sends it, with the secrets behind it."""
    source = _identity(user_id)
    signature = crypto.self_signature(
        bytes(source.signing_seed), source.identity_id, user_id,
        source.signing_public_key, source.encryption_public_key,
    )
    return source, {
        "identity_id": source.identity_id, "user_id": user_id, "fingerprint": source.fingerprint,
        "sig_public_key": _b64(source.signing_public_key),
        "enc_public_key": _b64(source.encryption_public_key), "self_signature": _b64(signature),
    }


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _sign_in_changes(tmp_path: Path):
    """A service of the first account whose device registration is answered for the second."""
    path = _key_file(tmp_path)
    api = MagicMock()
    api.request_signed = AsyncMock(return_value={"device": {}})
    service = _service(path, account=_FIRST, api=api)
    service.new_computer = None  # its own flow: test_device_flow2.py
    source, wire = _wire(_SECOND)

    async def register(**_kwargs):
        service.auth.user_id = _SECOND
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        return {"identity": wire, "approval": {"state": "pending", "expires_at": expires}, "approval_possible": True}

    service.identity.register_pending_device = register
    return path, api, service, source, wire


def _paths(api: MagicMock) -> list[str]:
    return [call.args[1].rsplit("/", 1)[-1] for call in api.request_signed.await_args_list]


def test_recovery_is_refused_when_the_sign_in_changed_and_takes_its_device_back(tmp_path) -> None:
    path, api, service, source, wire = _sign_in_changes(tmp_path)
    before = _as_it_was(path)
    bundle = crypto.seal_wrap(
        crypto.recovery_kek(b"r" * 32, source.identity_id),
        crypto.encode_bundle(bytes(source.signing_seed), bytes(source.encryption_secret_key)),
        crypto.wrap_aad("recovery", source.identity_id, _SECOND, source.fingerprint_raw),
    )
    service.identity.fetch_recovery_wrap = AsyncMock(return_value={"blob": _b64(bundle)})

    with pytest.raises(VaultUserError, match=_REFUSED):
        asyncio.run(service.recover(recovery_key=_RECOVERY, device_name=None, platform=None))

    assert _paths(api) == ["activate", "reject"]
    assert _as_it_was(path) == before


def test_approval_is_refused_when_the_sign_in_changed_and_takes_its_device_back(tmp_path) -> None:
    path, api, service, source, wire = _sign_in_changes(tmp_path)
    before = _as_it_was(path)

    async def run() -> None:
        pending = await service.add_device(device_name=None, platform=None)
        device = service.identity._pending.device
        approval = {
            "state": "approved",
            "sealed_bundle": _b64(crypto.seal(
                crypto.encode_bundle(bytes(source.signing_seed), bytes(source.encryption_secret_key)),
                device.encryption_public_key,
            )),
            "endorsement_signature": _b64(crypto.sign(bytes(source.signing_seed), crypto.endorsement_message(
                source.identity_id, _SECOND, device.device_id,
                device.signing_public_key, device.encryption_public_key,
            ))),
        }
        await service.finish_pending_device(approval=approval, identity=pending["identity"])

    with pytest.raises(VaultUserError, match=_REFUSED):
        asyncio.run(run())

    assert _paths(api) == ["reject"]
    assert _as_it_was(path) == before


def test_the_same_account_passes_the_check(tmp_path) -> None:
    service = _service(_key_file(tmp_path), account=_FIRST)

    asyncio.run(service.refuse_other_account_keys())

    assert asyncio.run(service.keys_belong_to_another_account()) is False


@pytest.mark.parametrize("content", [None, "not json"], ids=["no file", "names no account"])
def test_nothing_is_refused_when_no_account_is_named(tmp_path, content) -> None:
    path = _key_file(tmp_path)
    if content is None:
        path.unlink()
    else:
        path.write_text(content, encoding="utf-8")

    asyncio.run(_service(path, account=_SECOND).refuse_other_account_keys())


def test_status_names_the_file_to_move(tmp_path) -> None:
    path = _key_file(tmp_path)
    service = _service(path, account=_SECOND)
    status = {"remote": {"identity": None}, "local_identity": None}

    step = asyncio.run(service.next_step(status))

    assert step["code"] == "keys_other_account" and not step["command"]
    assert f"or move {path} somewhere safe to use this account here." in step["message"]
    assert json.dumps(step)
