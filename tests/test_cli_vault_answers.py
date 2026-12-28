"""What the vault commands say about safety numbers, stops, secrets and exposures."""

from __future__ import annotations

import asyncio
import threading

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.cli import vault_words
from servonaut.services.memory import custody_move
from servonaut.services.vault.display import EXPOSURE_RESOLUTIONS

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
    lambda own: vault_words.status(_claimed(), None, own),
    lambda own: vault_words.set_up(_claimed(), own),
    lambda own: vault_words.recovered(_claimed(), own),
    vault_words.identity_confirmed,
    vault_words.device_joined,
    vault_words.reset_done,
]


@pytest.mark.parametrize("said", _SAYS_OWN)
def test_your_safety_number_is_the_number_of_the_keys_held_here(said):
    text = "\n".join(said(OWN))

    assert vault_words.safety_number(OWN) in text
    assert vault_words.safety_number(OTHER) not in text


@pytest.mark.parametrize("said", _SAYS_OWN)
def test_without_keys_no_number_is_shown(said):
    text = "\n".join(said(None))

    assert vault_words.safety_number(OTHER) not in text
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
        {"data": [{"exposure_id": "e1", "status": "open", "item_id": "i1", "public_fingerprint": "SHA256:old"}]},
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
    assert vault_words.safety_number(OTHER) not in out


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
