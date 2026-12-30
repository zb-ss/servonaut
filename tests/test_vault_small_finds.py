"""Small things the vault says: after a failure, before a reset, about prompts and recovery keys."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from textual.widgets import Static
from textual.widgets._toast import Toast

from servonaut.cli import vault
from servonaut.screens._vault_upgrade_words import Words
from servonaut.services.api_client import APIError
from servonaut.services.vault import upgrade
from servonaut.services.vault.command_service import VaultCommandService
from servonaut.services.vault.display import failed_line
from servonaut.services.vault import recovery_reminder
from servonaut.services.vault.errors import VaultUserError
from tests._async_bounds import wait_until
from tests._vault_upgrade_views import ESCROW, overview
from tests.test_cli_vault import VAULT_ID, _parser
from tests.test_vault_newer_status import _NewerService, _line, _loaded
from tests.test_vault_screen import _StyledVaultHost


def _run(service, *command: str) -> int:
    vault.set_vault_service_factory(lambda: service)
    try:
        return vault.handle_vault_command(_parser().parse_args(["vault", *command]))
    finally:
        vault.set_vault_service_factory(None)


@pytest.mark.parametrize(("own", "said"), [(158, "you, user 7"), (7, "user 158, you"), (None, "user 158, user 7")])
def test_the_upgrade_result_calls_the_reader_you(own, said) -> None:
    done = upgrade.describe_done({
        "vault": "Ops", "version": 2, "own_user_id": own, "recipients": ["user 158", "user 7"]})

    assert f"Can open it: {said}." in done


@pytest.mark.parametrize("personal", [True, False], ids=["personal", "team"])
def test_the_upgrade_result_of_a_personal_vault_names_the_identity_recovery_key(personal) -> None:
    result = upgrade._done(SimpleNamespace(overview=overview(removed=(), personal=personal)), 2)

    done = upgrade.describe_done(result)

    assert ("Your identity recovery key opens it if you lose every device." in done) is personal
    assert ("No vault recovery key can open it." in done) is not personal


@pytest.mark.parametrize(("reason", "line"), [
    ("The key of Ops can.", "The key of Ops can."),
    ("HTTP 403, forbidden", "Failed (HTTP 403, forbidden)."),
    ("could not import one: Could not read file.", "Failed (could not import one: Could not read file)."),
])
def test_a_failure_line_has_one_full_stop(reason, line) -> None:
    assert failed_line("Failed", reason) == line


def test_the_command_prints_a_whole_sentence_as_one(capsys) -> None:
    service = SimpleNamespace(list_devices=AsyncMock(side_effect=VaultUserError("The list can't be read now.")))

    assert _run(service, "devices", "list") == 1

    assert capsys.readouterr().err.strip() == "The list can't be read now."


def _reset_service(devices: object) -> SimpleNamespace:
    status = AsyncMock(side_effect=RuntimeError("unread")) if devices is None else AsyncMock(
        return_value={"remote": {"devices": devices}})
    return SimpleNamespace(status=status, reset_identity=AsyncMock(), reset_impact=AsyncMock(
        side_effect=AssertionError("replaced below")))


@pytest.mark.parametrize(("devices", "said"), [
    ([{"status": "active", "name": "desk"}, {"status": "revoked", "name": "gone"}],
     "1 device still holds your vault identity: desk."),
    ([{"status": "active", "name": "desk"}, {"status": "active", "name": "laptop"}],
     "2 devices still hold your vault identity: desk, laptop."),
    ([], "No device holds your vault identity any more."),
    (None, "Could not read which devices still hold your vault identity."),
])
def test_before_every_device_is_given_up_the_command_says_what_to_try(devices, said, capsys, monkeypatch) -> None:
    service = _reset_service(devices)
    service.reset_impact = AsyncMock(return_value=vault_impact())
    monkeypatch.setattr(vault.sys.stdin, "isatty", lambda: False)

    _run(service, "reset-identity", "--reason", "lost_all_devices", "--json")

    captured = capsys.readouterr()
    assert said in captured.err and "identity recovery key" in captured.err and captured.out == ""
    assert service.status.await_count == 1
    service.reset_identity.assert_not_awaited()


def vault_impact():
    from servonaut.services.vault.reset_impact import ResetImpact

    return ResetImpact(complete=True, has_personal_vault=False)


def test_the_hint_after_a_report_names_the_whole_reset_command(capsys) -> None:
    service = SimpleNamespace(
        list_devices=AsyncMock(return_value=[]), reset_impact=AsyncMock(return_value=vault_impact()),
        revoke_device=AsyncMock(return_value={"identity_reset_recommended": True}))

    assert _run(service, "devices", "revoke", "dev-1", "--reason", "lost", "--yes") == 0

    assert "`servonaut vault reset-identity --reason compromised`" in capsys.readouterr().err


@pytest.mark.parametrize(("command", "method", "prompt"), [
    (["recover"], "recover", "Identity recovery key (starts with SVRK1-): "),
    (["escrow", "recover", "--vault", VAULT_ID], "recover_escrow", "Vault recovery key (starts with SVTR): "),
])
def test_each_prompt_names_the_key_it_wants(command, method, prompt, monkeypatch) -> None:
    asked: list[str] = []

    def secret(text: str) -> str:
        asked.append(text)
        raise EOFError

    monkeypatch.setattr(vault, "_read_secret", secret)
    service = SimpleNamespace(**{
        method: AsyncMock(), "escrow_recovery_refusal": AsyncMock(return_value=None),
        "recovery_notice": AsyncMock(return_value=[])})

    _run(service, *command, *(["--yes"] if "escrow" in command else []))

    assert asked == [prompt]


def _facade(vault_answer: dict, *, waiting: bool = False) -> SimpleNamespace:
    facade = SimpleNamespace(
        vaults=SimpleNamespace(fetch_vault=AsyncMock(return_value=vault_answer),
                               get_vault=AsyncMock(return_value=vault_answer), _switch=None),
        items=SimpleNamespace(is_own_personal_vault=lambda _row: False),
        recovery_waiting=lambda _vault_id: waiting,
        store=SimpleNamespace(identity=SimpleNamespace(identity_id="me")))
    facade._opens_already = lambda *given: VaultCommandService._opens_already(facade, *given)
    return facade


_OPEN = {"kind": "team", "current_version": 2, "my_grant": {"version": 2}, "format": 1}
#: Recovered on another computer: our own grant for a key somebody else made. This computer has no note of it.
_OWED_ELSEWHERE = {**_OPEN, "my_grant": {"version": 2, "granter_identity_id": "me"},
                   "versions": [{"version": 2, "creator_identity_id": "before"}]}


@pytest.mark.asyncio
@pytest.mark.parametrize(("answer", "waiting", "refused"), [
    (_OPEN, False, True),
    (_OPEN, True, False),
    (_OWED_ELSEWHERE, False, False),
    ({**_OPEN, "my_grant": {"version": 1}}, False, False),
    ({**_OPEN, "my_grant": None}, False, False),
], ids=["opens", "recovery unfinished", "owed from another computer", "old key only", "no grant"])
async def test_somebody_who_can_open_is_not_asked_for_the_key(answer, waiting, refused) -> None:
    said = await VaultCommandService.escrow_recovery_refusal(_facade(answer, waiting=waiting), VAULT_ID)

    assert (said == "You can already open this vault; no recovery is needed.") is refused

    if refused:
        with pytest.raises(VaultUserError, match="already open this vault"):
            await VaultCommandService.recovery_notice(_facade(answer), VAULT_ID)


class _Resetting(_NewerService):
    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.confirmed = False

    async def reset_impact(self, reason=None):
        return vault_impact()

    async def reset_identity(self, *, reason, recovery_confirmation):
        return {"state": "pending_reset"}

    async def poll_reset_identity(self):
        if not self.confirmed:
            return {"state": "pending_reset"}
        raise APIError(code="expired", message="expired", status=410)


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
async def test_while_its_own_reset_waits_the_next_step_is_the_email(on, monkeypatch) -> None:
    monkeypatch.setattr("servonaut.screens.vault._approval_poll_delay", lambda *_given: 0.02)
    service = _Resetting(on=on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _loaded(app, pilot)
        line = screen.query_one("#vault_next_step", Static)
        before = str(line.render()) if line.has_class("-shown") else ""

        screen.run_worker(screen._reset_identity(AsyncMock(return_value=True), "lost_all_devices"))
        wanted = "Next: Confirm the reset in the e-mail"
        await wait_until(lambda: line.has_class("-shown") and str(line.render()) == wanted)

        service.confirmed = True  # the request runs out: the screen's own step comes back
        await wait_until(lambda: not screen._own_reset_waits and not screen._busy_work)
        assert (str(line.render()) if line.has_class("-shown") else "") == before


@pytest.mark.asyncio
@pytest.mark.usefixtures("navigation_open")
@pytest.mark.parametrize("on", [True, False], ids=["newer", "older"])
async def test_leaving_while_the_own_reset_waits_says_how_to_go_on(on, monkeypatch) -> None:
    monkeypatch.setattr("servonaut.screens.vault._approval_poll_delay", lambda *_given: 0.02)
    app = _StyledVaultHost(_Resetting(on=on))
    async with app.run_test(size=(100, 30), notifications=True) as pilot:
        screen = await _loaded(app, pilot)
        screen.run_worker(screen._reset_identity(AsyncMock(return_value=True), "lost_all_devices"))
        await wait_until(lambda: screen._own_reset_waits and "keep this screen open" in _line(screen))

        screen.action_back()

        await wait_until(lambda: app.screen is not screen)
        # Seen where the person lands, not only sent, and whole: a short terminal has two rows for it.
        await wait_until(lambda: any("with the new recovery key." in str(toast.render())
                                     for toast in app.screen.query(Toast)))
        await wait_until(lambda: 0 < app.screen.query(Toast).last().content_size.height <= 2)


def test_the_upgrade_line_about_recovery_keys() -> None:
    def said(*, personal: bool = False, removed: tuple[str, ...] = ()) -> list[str]:
        words = SimpleNamespace(overview=SimpleNamespace(personal=personal),
                                review=SimpleNamespace(removed_recovery_keys=removed))
        return [str(shown.content) for shown in Words.no_recovery_key(words)]

    assert said() == ["After the upgrade no vault recovery key opens this vault."]
    identity = ["Your identity recovery key opens it if you lose every device."]
    assert said(personal=True) == said(personal=True, removed=("office safe",)) == identity
    assert said(removed=("office safe",)) == []  # "You get a new one in the next step."


@pytest.mark.parametrize(("removed", "said"), [
    ((), "After the upgrade no vault recovery key opens this vault."),
    ((("Office safe", ESCROW),), "until a new one is made"),
], ids=["none before", "a new one follows"])
def test_the_command_says_once_that_no_recovery_key_opens_the_vault(removed, said) -> None:
    lines = [line for line in upgrade.describe(overview(removed=removed, sole=False))
             if "recovery key opens th" in line]

    assert len(lines) == 1 and said in lines[0]


def test_the_dry_run_of_a_personal_vault_names_the_identity_recovery_key() -> None:
    said = upgrade.describe(overview(removed=(), sole=False, personal=True))
    assert said.count("Your identity recovery key opens it if you lose every device.") == 1
    assert not any("no vault recovery key opens" in line for line in said)


def test_the_words_that_mark_an_owed_key_change_are_in_its_reminder() -> None:
    assert recovery_reminder.NOT_CHANGED_WORDS in recovery_reminder._NOT_CHANGED


@pytest.mark.parametrize("switch", [None, SimpleNamespace(ready=True)], ids=["older app", "newer app"])
@pytest.mark.asyncio
async def test_access_given_while_the_key_was_typed_is_said_the_same_way(switch, monkeypatch) -> None:
    from servonaut.services.vault import command_service

    monkeypatch.setattr(command_service, "_verified_newer", lambda *_given: False)
    monkeypatch.setattr(command_service, "needs_app_update", lambda *_given: False)
    monkeypatch.setattr(command_service, "current_identity", lambda _store: SimpleNamespace())
    monkeypatch.setattr(command_service.crypto, "parse_recovery_key", lambda *_given, **_named: b"k" * 32)
    monkeypatch.setattr(command_service.crypto, "x25519_public", lambda _key: b"p" * 32)
    refused = APIError(code="already_granted", message="You already hold the current key", status=409)
    facade = _facade({**_OPEN, "my_grant": None})
    facade.escrow_recovery_refusal = AsyncMock(return_value=None)
    facade.store = SimpleNamespace()
    facade.vaults._switch = switch
    facade.vaults.require_own_not_reported = lambda *_given: None
    facade.vaults._signed = AsyncMock(side_effect=refused)
    facade._matching_escrow = lambda *_given: {"escrow_id": "e-1"}

    with pytest.raises(VaultUserError, match="already open this vault"):
        await VaultCommandService.recover_escrow(facade, vault_id=VAULT_ID, escrow_key="SVTR1-anything")
