"""What the vault commands say about safety numbers, stops, secrets and exposures."""

from __future__ import annotations

import asyncio
import threading

import json

import pytest

from servonaut.services.vault.display import safety_number
from servonaut.cli import vault as cli_vault
from servonaut.cli import vault_words
from servonaut.services.memory import custody_move
from servonaut.services.vault.display import EXPOSURE_RESOLUTIONS
from servonaut.services.vault.removed_keys import ReturnedKey

OWN = "11" * 32
OTHER = "ab" * 32


def _claimed() -> dict:
    """An answer that names another identity everywhere an answer can name one."""
    return {
        "fingerprint": OTHER, "local_identity": OTHER,
        "identity": {"fingerprint": OTHER},
        "remote": {"identity": {"fingerprint": OTHER, "trust_status": "confirmed"}},
        "device": {"name": "laptop"},
    }


_SAYS_OWN = [
    lambda own: vault_words.status({"remote": {"identity": {"identity_id": "i"}}, "local_identity": OTHER}, None, own),
    lambda own: vault_words.set_up(_claimed(), own),
    lambda own: vault_words.recovered(_claimed(), own),
    vault_words.identity_confirmed,
    vault_words.device_joined,
    vault_words.reset_done,
]


@pytest.mark.parametrize("said", _SAYS_OWN)
def test_your_safety_number_is_the_number_of_the_keys_held_here(said):
    text = "\n".join(said(OWN))

    assert safety_number(OWN) in text
    assert safety_number(OTHER) not in text


@pytest.mark.parametrize("said", _SAYS_OWN)
def test_without_keys_no_number_is_shown(said):
    text = "\n".join(said(None))

    assert safety_number(OTHER) not in text
    assert "holds no vault keys, so it cannot show" in text


def test_another_identity_at_the_service_is_said():
    assert vault_words.status_warning(_claimed(), OWN)
    assert not vault_words.status_warning(_claimed(), OTHER)
    assert not vault_words.status_warning(_claimed(), None)


def test_recover_does_not_promise_that_the_vaults_open():
    text = "\n".join(vault_words.recovered(_claimed(), OWN))

    assert "holds your vault identity again" in text
    assert "open your vaults" not in text


@pytest.mark.parametrize("state, said", [("queued_for_review", "queued for review"), (None, "not given")])
def test_identity_confirm_names_a_state_it_does_not_know(capsys, state, said):
    cli_vault._print_confirmation({"confirmation": {"state": state}}, after_setup=False)

    assert f"not confirmed yet (state: {said}" in capsys.readouterr().out


def test_a_binding_the_service_calls_not_valid_is_not_announced_as_in_use():
    answer = {"server_kind": "custom", "server_name": "web-1", "login_user": "deploy", "valid": False}

    text = "\n".join(vault_words.bound(answer))

    assert "not valid" in text and "now use this vault key" not in text


def test_every_resolution_offered_is_one_the_command_takes():
    listed = "\n".join(vault_words.exposures(
        {"data": [{"exposure_id": "e1", "resolved_at": None, "item_id": "i1", "public_fingerprint": "SHA256:old"}]},
        "v1",
    ))

    assert "|".join(EXPOSURE_RESOLUTIONS) in listed
    assert "SHA256:old" in listed
    for resolution, words in EXPOSURE_RESOLUTIONS.items():
        args = _parser().parse_args(
            ["vault", "exposures", "--vault", "v1", "--resolve", "e1", "--resolution", resolution]
        )
        assert args.resolution == resolution
        assert words in "\n".join(vault_words.exposure_resolved({"resolution": resolution}))
    assert vault_words.exposures({"data": []}, "v1") == ["No open exposures in this vault."]


def _listed(**row):
    base = {"exposure_id": "e1", "item_id": "i1", "reason": "member_removed", "resolved_at": None,
            "resolution": None, "opened_at": "2026-05-04T09:30:00+00:00",
            "subject": {"user_id": 77, "display_name": "Sam Roe"}}
    return vault_words.exposures({"data": [{**base, **row}]}, "v1")


def test_an_open_exposure_says_who_why_and_since_when():
    header, line, *hints = _listed()

    assert header.split()[:2] == ["Exposure", "ID"]
    for words in ("open", "a member was removed", "Sam Roe", "2026-05-04 09:30 UTC"):
        assert words in line
    assert "{" not in line
    assert hints and "--resolve" in "\n".join(hints)


@pytest.mark.parametrize(("subject", "who"), [
    ({"user_id": 77, "display_name": ""}, "user 77"),
    ({"user_id": 77, "display_name": None}, "user 77"),
    ({"user_id": 77}, "user 77"),
    ("Deploy key for web-1", "Deploy key for web-1"),
    (None, "-"),
    ({}, "-"),
])
def test_who_an_exposure_is_about(subject, who):
    assert f"  {who}  " in _listed(subject=subject)[1]


def test_a_closed_exposure_says_how_and_offers_nothing():
    lines = _listed(resolved_at="2026-05-05T10:00:00+00:00", resolution="accepted_risk")

    assert len(lines) == 2 and EXPOSURE_RESOLUTIONS["accepted_risk"] in lines[1]


def test_a_reason_without_words_is_shown_as_it_reads():
    assert "something new" in _listed(reason="something_new")[1]


def test_the_rotation_service_takes_exactly_these_resolutions():
    from servonaut.services.vault.rotation import RotationService

    class Vaults:
        async def _signed(self, *_args):
            return {}

    service = RotationService.__new__(RotationService)
    service._vaults = Vaults()
    for resolution in EXPOSURE_RESOLUTIONS:
        asyncio.run(service.resolve_exposure("v1", "e1", resolution=resolution))
    with pytest.raises(ValueError):
        asyncio.run(service.resolve_exposure("v1", "e1", resolution="removed"))


def _parser():
    import argparse

    parser = argparse.ArgumentParser()
    cli_vault.add_vault_parser(parser.add_subparsers())
    return parser


def test_a_revealed_secret_keeps_its_tabs_and_line_ends():
    value = "user\tpa\u001css\u2028word\nsecond"

    lines = vault_words.revealed_item({"metadata": {"type": "secret"}, "plaintext": {"value": value}})

    assert lines[1] == "user\tpass\u2028word\nsecond"  # only "\\n" ends a line
    assert lines[-1].startswith("(1 character that steers a terminal was left out")


def test_nothing_is_said_when_nothing_was_left_out():
    lines = vault_words.revealed_item({"metadata": {"type": "secret"}, "plaintext": {"value": "a\tb\nc\n"}})

    assert not any("left out" in line for line in lines)


def test_a_coroutine_secret_provider_is_asked_on_the_calling_thread():
    async def asked() -> str:
        return threading.current_thread().name

    async def both() -> tuple[str, str]:
        return (await custody_move._ask_secret(asked),
                await custody_move._ask_secret(lambda: threading.current_thread().name))

    on_loop, off_loop = asyncio.run(both())

    assert on_loop == threading.current_thread().name != off_loop


def test_ctrl_c_at_a_recovery_group_says_the_shown_key_belongs_to_nothing(monkeypatch, capsys):
    from servonaut.cli.prompting import StoppedAtQuestion

    def stop(*_args, **_kwargs):
        raise StoppedAtQuestion

    monkeypatch.setattr(cli_vault.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli_vault, "read_hidden", stop)

    with pytest.raises(StoppedAtQuestion):
        cli_vault._confirm_recovery_key("SVRK1-AAAA-BBBB-CCCC")

    assert "belongs to nothing" in capsys.readouterr().err


def _locked_services(remote: dict):
    """A computer whose vault key file is there but could not be opened."""
    from types import SimpleNamespace

    store = SimpleNamespace(identity=None, has_persisted_identity=lambda: True)
    status = {"fingerprint": None, "local_identity": None, "custody_missing": False, "remote": remote}

    class Service:
        def __init__(self) -> None:
            self.store = store

        async def status(self):
            return status

    return Service


def test_status_with_locked_keys_says_locked_and_nothing_about_missing_keys(capsys):
    cli_vault.set_vault_service_factory(_locked_services({"identity": {"fingerprint": OTHER}}))
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", "status"])) == 0
    finally:
        cli_vault.set_vault_service_factory(None)

    out = capsys.readouterr().out
    assert "The vault keys on this computer are locked, so your safety number cannot be shown." in out
    assert "holds no vault keys" not in out and "another vault identity" not in out
    assert safety_number(OTHER) not in out


def test_identity_confirm_with_locked_keys_says_locked():
    own = cli_vault._own_fingerprint(_locked_services({})())

    assert vault_words.identity_confirmed(own) == [
        "The vault keys on this computer are locked, so your safety number cannot be shown."
    ]


@pytest.mark.parametrize("has_file, code", [(True, "keys_locked"), (False, "add_device")])
def test_the_next_step_does_not_ask_to_add_a_computer_that_holds_keys(has_file, code):
    from types import SimpleNamespace

    from servonaut.services.vault.command_service import VaultCommandService

    service = VaultCommandService.__new__(VaultCommandService)
    service.store = SimpleNamespace(has_persisted_identity=lambda: has_file)
    status = {"remote": {"identity": {"trust_status": "confirmed"}}, "local_identity": None}

    assert asyncio.run(service.next_step(status))["code"] == code


@pytest.mark.parametrize("seen, code, approval", [
    (None, "recover_device", False), ("2026-01-01T10:00:00Z", "add_device", True),
], ids=["no-device-used-it", "a-device-used-it"])
def test_the_next_step_asks_for_an_approval_only_where_a_device_could_give_it(seen, code, approval):
    from types import SimpleNamespace

    from servonaut.services.vault.command_service import VaultCommandService

    service = VaultCommandService.__new__(VaultCommandService)
    service.store = SimpleNamespace(has_persisted_identity=lambda: False)
    status = {"remote": {"identity": {"trust_status": "confirmed"},
                         "devices": [{"status": "active", "last_seen_at": seen}]}, "local_identity": None}

    step = asyncio.run(service.next_step(status))

    assert step["code"] == code and ("approve" in step["message"]) is approval


@pytest.mark.parametrize("seen", [None, "2026-01-01T10:00:00Z"], ids=["no-device-used-it", "a-device-used-it"])
@pytest.mark.parametrize("has_file, code", [(False, "confirm_reset"), (True, "keys_locked")])
def test_the_next_step_of_a_reset_asked_for_elsewhere_names_the_email_and_recover(seen, has_file, code):
    from types import SimpleNamespace

    from servonaut.services.vault.command_service import VaultCommandService

    async def signed_in():
        return 1

    service = VaultCommandService.__new__(VaultCommandService)
    service.store = SimpleNamespace(has_persisted_identity=lambda: has_file, stored_user_id=lambda: None)
    service.auth = SimpleNamespace(user_id=1)
    status = {"remote": {"identity": {"trust_status": "confirmed"},
                         "devices": [{"status": "active", "last_seen_at": seen}],
                         "pending_reset": {"requested_at": "2026-01-01T10:00:00Z"}}, "local_identity": None}

    step = asyncio.run(service.next_step(status))

    assert step["code"].startswith(code)
    if not has_file:
        assert "requested on" in step["message"] and "cancel it there" in step["message"]
        assert "`servonaut vault recover` and enter your new recovery key" in step["message"]
        assert "approve" not in step["message"]


def test_a_command_that_asks_without_a_terminal_says_so(capsys, monkeypatch):
    def nothing_to_read(*_args, **_kwargs):
        raise EOFError

    class Service:
        pass

    monkeypatch.setattr(cli_vault, "read_hidden", nothing_to_read)
    cli_vault.set_vault_service_factory(Service)
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", "recover"])) == 1
    finally:
        cli_vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "A terminal is needed" in error and "EOFError" not in error


def _store(tmp_path, *, key_file: bool):
    from servonaut.services.vault.identity_store import IdentityStore

    store = IdentityStore(tmp_path / "identity.json")
    if key_file:
        (tmp_path / "identity.json").write_text("{}")
    return store


@pytest.mark.parametrize("key_file, words", [
    (True, "run `servonaut vault status`"), (False, "has no vault identity yet"),
])
def test_commands_that_need_the_keys_tell_a_locked_file_from_none(tmp_path, key_file, words):
    from servonaut.services.vault.identity_store import IdentityStoreError
    from servonaut.services.vault.team_vault_client import current_identity
    from servonaut.services.vault.errors import VaultUserError

    store = _store(tmp_path, key_file=key_file)

    for ask in (store.signer, lambda: current_identity(store)):
        with pytest.raises((IdentityStoreError, VaultUserError), match=words):
            ask()


def test_the_locked_step_names_the_way_out_of_a_lost_key():
    from servonaut.services.vault import onboarding

    message = onboarding.KEYS_LOCKED.message

    assert "vault devices add" in message and "vault recover" in message


@pytest.mark.parametrize("method, extra", [
    ("add_device", {}), ("recover", {"recovery_key": "SVRK1-AAAA"}),
])
def test_no_device_is_asked_for_where_its_key_could_not_be_kept(tmp_path, monkeypatch, method, extra):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock

    from servonaut.services.vault import command_service, identity_store

    monkeypatch.delenv("SERVONAUT_VAULT_DEVICE_KEY", raising=False)
    monkeypatch.setattr(identity_store, "_keyring_module", lambda: None)
    monkeypatch.setattr(command_service, "_check_recovery_key", lambda _key: None)
    service = command_service.VaultCommandService.__new__(command_service.VaultCommandService)
    service.store = _store(tmp_path, key_file=True)
    service.identity = MagicMock(register_pending_device=AsyncMock())
    service._apply_key_store_setting = lambda: None
    service.auth = SimpleNamespace(user_id=7)

    with pytest.raises(identity_store.IdentityStoreError, match="no trusted OS keyring"):
        asyncio.run(getattr(service, method)(device_name=None, platform=None, **extra))

    service.identity.register_pending_device.assert_not_awaited()


def test_a_key_that_is_gone_from_the_keyring_is_replaced_by_adding_the_device_again(tmp_path, monkeypatch):
    """The way out the locked step names: saving a new identity over the unreadable file works."""
    from types import SimpleNamespace

    from servonaut.services.vault import identity_store

    kept: dict = {}
    ring = SimpleNamespace(
        set_password=lambda service, account, value: kept.__setitem__(account, value),
        get_password=lambda service, account: kept.get(account),
        delete_password=lambda service, account: kept.pop(account, None),
    )
    monkeypatch.delenv("SERVONAUT_VAULT_DEVICE_KEY", raising=False)
    monkeypatch.setattr(identity_store, "_keyring_module", lambda: ring)
    path = tmp_path / "private" / "identity.json"
    identity_id = "11111111-1111-4111-8111-111111111111"
    first = identity_store.IdentityStore(path)
    first.save_new(first.create(identity_id=identity_id, user_id=7))
    kept.clear()

    store = identity_store.IdentityStore(path)
    with pytest.raises(identity_store.IdentityStoreError):
        store.load()
    store.check_can_keep_key(7)
    assert not kept  # the probe leaves nothing behind
    store.save(identity_store.IdentityStore.generate_identity(identity_id=identity_id, user_id=7))

    assert identity_store.IdentityStore(path).load().user_id == 7


def test_after_a_reset_the_replaced_number_is_not_shown_as_yours():
    lines = vault_words.status(_claimed(), None, OWN)
    warning = " ".join(vault_words.status_warning(_claimed(), OWN))

    assert not any("safety number" in line for line in lines)
    assert "expected after a reset" in warning and "did not reset your vault identity yourself" in warning


_NEVER_FOR_ANOTHER_ACCOUNT = ("devices add", "recover", "keyring", "Unlock")


def _signed_in_over(tmp_path, content: str, *, account: int, remote_identity):
    """A facade signed in as *account* over a key file holding *content*, locked."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from servonaut.services.vault import command_service

    path = tmp_path / "identity.json"
    path.write_text(content)
    path.chmod(0o600)
    service = command_service.VaultCommandService.__new__(command_service.VaultCommandService)
    service.store = _store(tmp_path, key_file=False)
    service.auth = SimpleNamespace(user_id=account)
    service.status = AsyncMock(return_value={
        "fingerprint": None, "local_identity": None, "custody_missing": False,
        "remote": {"identity": remote_identity, "devices": []},
    })
    service.list_vaults = AsyncMock(return_value=[])
    return service


def _status_output(service, capsys, *extra):
    cli_vault.set_vault_service_factory(lambda: service)
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", "status", *extra])) == 0
    finally:
        cli_vault.set_vault_service_factory(None)
    return capsys.readouterr().out


@pytest.mark.parametrize("remote_identity", [{"identity_id": "i"}, None], ids=["has_identity", "has_none"])
def test_another_accounts_key_file_only_names_signing_in(tmp_path, capsys, remote_identity):
    service = _signed_in_over(tmp_path, '{"user_id": 1}', account=2, remote_identity=remote_identity)

    text = _status_output(service, capsys)
    step = json.loads(_status_output(service, capsys, "--json"))["next_step"]

    assert step["code"] == "keys_other_account" and step["command"] in ("", None)
    assert "belong to another Servonaut account" in text and "belong to another" in step["message"]
    for word in (*_NEVER_FOR_ANOTHER_ACCOUNT, "vault setup"):
        assert word not in text and word not in step["message"]


def test_the_own_key_file_keeps_the_way_out_of_a_lost_key(tmp_path, capsys):
    service = _signed_in_over(tmp_path, '{"user_id": 2}', account=2, remote_identity={"identity_id": "i"})

    step = json.loads(_status_output(service, capsys, "--json"))["next_step"]

    assert step["code"] == "keys_locked"
    assert "vault devices add" in step["message"] and "vault recover" in step["message"]


@pytest.mark.parametrize("content", ["not json", "{}", '{"user_id": "2"}'])
def test_a_key_file_of_unknown_owner_only_asks_to_unlock(tmp_path, capsys, content):
    service = _signed_in_over(tmp_path, content, account=2, remote_identity={"identity_id": "i"})

    text = _status_output(service, capsys)
    step = json.loads(_status_output(service, capsys, "--json"))["next_step"]

    assert step["code"] == "keys_locked" and "Unlock your system keyring" in text
    assert "devices add" not in text + step["message"] and "recover" not in step["message"]


@pytest.mark.parametrize("content", ['{"user_id": 1}', '{"user_id": 2}', "not json"])
def test_listing_with_a_locked_key_file_sends_to_status(tmp_path, capsys, content):
    from types import SimpleNamespace

    from servonaut.services.vault.team_vault_client import current_identity

    service = _signed_in_over(tmp_path, content, account=2, remote_identity=None)

    async def list_vaults():
        return current_identity(SimpleNamespace(
            identity=None, has_persisted_identity=service.store.has_persisted_identity))

    service.list_vaults = list_vaults
    for extra in ([], ["--json"]):
        cli_vault.set_vault_service_factory(lambda: service)
        try:
            assert cli_vault.handle_vault_command(_parser().parse_args(["vault", "list", *extra])) == 1
        finally:
            cli_vault.set_vault_service_factory(None)
        error = capsys.readouterr().err
        assert "vault status" in error
        assert "devices add" not in error and "recover" not in error


def test_the_printed_recovery_key_says_which_group_is_the_first(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli_vault, "_ask_recovery_group", lambda *_args: True)

    assert cli_vault._confirm_recovery_key("SVRK1-AAAA-BBBB-CCCC")

    said = capsys.readouterr().err
    assert "SVRK1-AAAA-BBBB-CCCC\nCount the groups from the left: SVRK1 is group 1.\n" in said


@pytest.mark.parametrize("state, asked", [("email_sent", 1), ("pending_confirmation", 1), (None, 1)])
def test_setup_asks_once_to_confirm_the_identity(capsys, monkeypatch, state, asked):
    from unittest.mock import AsyncMock

    from servonaut.services.vault import onboarding

    class Service:
        setup = AsyncMock(return_value={"confirmation": {"state": state}})
        status = AsyncMock(return_value={"remote": {}})
        next_step = AsyncMock(return_value=onboarding.CONFIRM_IDENTITY.to_dict())

    cli_vault.set_vault_service_factory(Service)
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", "setup"])) == 0
    finally:
        cli_vault.set_vault_service_factory(None)

    out = capsys.readouterr().out
    assert out.count("Confirm your vault identity") + out.count("Open it to confirm") == asked


_WITH_AN_ITEM = [
    ["show", "web1_deploy", "--vault", "Ops"],
    ["show", "web1_deploy", "--vault", "Ops", "--reveal", "--yes"],
    ["rename", "web1_deploy", "--vault", "Ops", "--name", "new"],
    ["delete", "web1_deploy", "--vault", "Ops"],
    ["delete", "web1_deploy", "--vault", "Ops", "--unverified"],
    ["bind", "web-1", "web1_deploy", "--vault", "Ops", "--team", "ops", "--yes"],
    ["bind-personal", "--vault", "Ops", "--item", "web1_deploy", "--provider", "custom", "--instance-id", "web-1",
     "--hostname", "web-1.example.com", "--login", "deploy", "--host-key", "ssh-ed25519 AAAA", "--yes"],
    ["exposures", "--vault", "Ops", "--rotate-ssh", "web1_deploy", "--team", "ops", "--server", "web-1", "--yes"],
]


@pytest.mark.parametrize("command", _WITH_AN_ITEM, ids=lambda command: " ".join(command[:2]))
def test_a_name_where_an_item_id_belongs_says_how_to_find_the_id(capsys, command):
    from servonaut.services.vault.team_vault_client import _uuid

    class Service:
        """Refuses the item as the real item requests do, whatever the command asks first."""

        async def list_vaults(self):
            return [{"vault_id": "11111111-1111-4111-8111-111111111111", "name": "Ops"}]

        def __getattr__(self, name):
            async def ask(**kwargs):
                _uuid(kwargs.get("item_id", "web1_deploy"), "item_id")

            return ask

    cli_vault.set_vault_service_factory(Service)
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", *command])) == 1
    finally:
        cli_vault.set_vault_service_factory(None)

    assert capsys.readouterr().err.strip().splitlines()[-1] == (
        '"web1_deploy" is not an item ID. List the item IDs with `servonaut vault items --vault Ops --names`.'
    )


def test_an_unconfirmed_recovery_key_is_not_tied_to_the_next_key_change():
    from servonaut.screens._vault_reset import _vault_lines
    from servonaut.services.vault.reset_impact import VaultAtStake

    at_stake = VaultAtStake("v-1", "Ops", "Ops", "ops", (), False, recovery_key_unsure=True)
    expected = "Its recovery key may not open it: it may not have the vault's current key yet."

    assert "    " + expected in cli_vault._vault_lines(at_stake)
    assert expected in _vault_lines(at_stake, lambda text: text)


@pytest.mark.parametrize("command", [["devices", "list"], ["devices", "approve", "d-1"], ["identity", "confirm"]],
                         ids=" ".join)
def test_commands_without_open_keys_say_why_and_name_no_way_to_add_them(tmp_path, capsys, command):
    from unittest.mock import MagicMock

    from servonaut.services.vault.identity_client import IdentityClient

    service = _signed_in_over(tmp_path, '{"user_id": 1}', account=2, remote_identity=None)
    service.identity = IdentityClient.__new__(IdentityClient)
    service.identity._store = service.store
    service.identity._pending = None
    service.identity._api, service.identity._timeout = MagicMock(), 1
    service.store._identity = None

    cli_vault.set_vault_service_factory(lambda: service)
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", *command])) == 1
    finally:
        cli_vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "run `servonaut vault status`" in error
    assert "NoLocalIdentityError" not in error and "devices add" not in error and "recover" not in error


@pytest.mark.parametrize("ask", [
    lambda service: service.device_signer(),
    lambda service: service._ca("ops"),
    lambda service: asyncio.run(service.verify_recovery_key("SVRK1-AAAA")),
    lambda service: service.store.store_device_ssh_private_key(b"key"),
])
def test_every_refusal_over_an_unopened_key_file_sends_to_status(tmp_path, ask):
    from servonaut.services.vault.errors import VaultUserError

    service = _signed_in_over(tmp_path, '{"user_id": 1}', account=2, remote_identity=None)

    with pytest.raises(VaultUserError, match="run `servonaut vault status`"):
        ask(service)


@pytest.mark.parametrize("content", ['{"user_id": 2}', "not json"])
def test_setup_over_a_key_file_sends_to_status(tmp_path, content):
    from servonaut.services.vault.errors import VaultUserError

    service = _signed_in_over(tmp_path, content, account=2, remote_identity=None)
    service._apply_key_store_setting = lambda: None

    with pytest.raises(VaultUserError, match="already has vault keys: run `servonaut vault status`"):
        asyncio.run(service.setup(device_name=None, platform=None, recovery_confirmation=lambda _key: True))


def test_another_accounts_status_says_nothing_about_a_safety_number(tmp_path, capsys):
    service = _signed_in_over(tmp_path, '{"user_id": 1}', account=2, remote_identity={"identity_id": "i"})

    assert "safety number" not in _status_output(service, capsys)


@pytest.mark.parametrize("fetched, code", [(1, "keys_locked"), (2, "keys_other_account"), (None, "keys_locked")])
def test_the_next_step_asks_for_the_account_when_none_is_stored(tmp_path, capsys, fetched, code):
    from unittest.mock import AsyncMock

    service = _signed_in_over(tmp_path, '{"user_id": 1}', account=None, remote_identity={"identity_id": "i"})
    service.auth.fetch_user_id = AsyncMock(
        return_value=fetched, side_effect=None if fetched else OSError("offline"))

    step = json.loads(_status_output(service, capsys, "--json"))["next_step"]

    assert step["code"] == code


def test_ctrl_d_at_a_hidden_question_stops_like_ctrl_c(capsys, monkeypatch):
    def end_of_input(*_args, **_kwargs):
        raise EOFError

    class Service:
        pass

    monkeypatch.setattr(cli_vault, "read_hidden", end_of_input)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    cli_vault.set_vault_service_factory(Service)
    try:
        assert cli_vault.handle_vault_command(_parser().parse_args(["vault", "recover"])) == 130
    finally:
        cli_vault.set_vault_service_factory(None)

    error = capsys.readouterr().err
    assert "Stopped. Nothing was changed." in error and "terminal is needed" not in error


def test_the_command_line_prints_a_returned_key_question_as_before(monkeypatch, capsys) -> None:
    prompts: list = []
    monkeypatch.setattr(cli_vault, "read_line", lambda prompt: prompts.append(prompt) or "y")
    question = ReturnedKey(("First line.", "Second line."), "Keep it?", "back", "key", "safe", "", "", True)

    assert cli_vault._ask_about_returned_key(question) is True
    assert capsys.readouterr().err == "First line.\nSecond line.\n"
    assert prompts == ["Keep it? [y/N] "]


def test_the_listed_recovery_keys_are_printed_without_the_added_codes(capsys) -> None:
    key = {"id": "1", "escrow_id": "e", "label": "safe", "added": None, "opens_current_vault_key": True,
           "state": "listed"}
    listed = {"vault_id": "v", "recovery_keys": [{**key, "state_code": "listed", "day": None}], "may_remove": True}

    cli_vault._say_recovery_keys(listed, True)

    assert json.loads(capsys.readouterr().out) == {"vault_id": "v", "recovery_keys": [key]}
