"""The start over screen: what it shows, when it sends, and what it says afterwards."""
from __future__ import annotations

import asyncio
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest
from textual.widgets import Button, Input, Static

from servonaut.screens.vault_start_over import VaultStartOverScreen, _uses_sync_passphrase
from servonaut.services.vault.errors import EarlierRemovalFinished, StartOverRefused
from servonaut.services.vault.start_over import RemovalCounts, StartOverResult, StartOverReview

from tests._async_bounds import wait_until
from tests.test_vault_blocked_screen import _personal
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost

VAULT_ID = "v-1"
SIZES = [pytest.param((160, 50), id="wide"), pytest.param((100, 30), id="narrow")]
# Where the focus goes when a step is shown.
FOCUS = {"review": "vso_cancel", "failed": "vso_cancel", "give_up": "vso_keep", "name": "vso_name",
         "done": "vso_close", "unknown": "vso_retry"}


def review(**changes: Any) -> StartOverReview:
    fields = dict(
        vault_id=VAULT_ID, vault_name="Personal", confirm_word="Personal", version=1, record_hash="hash",
        give_up=(), mfa_required=False, would_remove=RemovalCounts(7, 1, 2, 5, True),
        items_by_type={"ssh_key": 4, "secret": 1, "memory_key": 1, "config_sync_key": 1},
        ssh_key_fingerprints=("SHA256:abc",), servers=("web-1 [prod]",), can_create_new_vault=True,
        servers_may_be_incomplete=False, recovery_key_labels=(), earlier_request_unanswered=None,
    )
    return StartOverReview(**{**fields, **changes})


def result(**changes: Any) -> StartOverResult:
    fields = dict(vault_id=VAULT_ID, outcome="removed", removed=RemovalCounts(7, 1, 2, 5, True),
                  new_vault="not_asked")
    return StartOverResult(**{**fields, **changes})


class _Service(_OnboardingService):
    """The command service as the screen uses it."""

    def __init__(self, *reviews: Any, removal: Any = None, new_vault: str = "created") -> None:
        super().__init__(vaults=[_personal()])
        self.reviews = list(reviews) or [review()]
        self.removal = removal
        self.new_vault = new_vault
        self.read = 0
        self.confirmations: list[Any] = []
        self.hold: asyncio.Event | None = None

    async def start_over_review(self, vault_id: str, *, servers: Any = ()) -> StartOverReview:
        answer = self.reviews[min(self.read, len(self.reviews) - 1)]
        self.read += 1
        if isinstance(answer, BaseException):
            raise answer
        return answer

    async def start_over(self, confirmation: Any) -> StartOverResult:
        self.confirmations.append(confirmation)
        if self.hold is not None:
            await self.hold.wait()
        if isinstance(self.removal, BaseException):
            raise self.removal
        return result()

    async def create_vault_after_start_over(self, done: StartOverResult) -> StartOverResult:
        error = None if self.new_vault == "created" else "no answer"
        return replace(done, new_vault=self.new_vault, new_vault_error=error)


def _text(screen: Any) -> str:
    parts = (screen.query_one(selector, Static) for selector in ("#vso_text", "#vso_side_text", "#vso_step"))
    return " ".join(" ".join(str(part.render()).split()) for part in parts)


async def shows_step(screen: Any, pilot: Any, step: str) -> None:
    """Wait for *step* and its focus, which the screen moves only after its next refresh."""
    await wait_until(lambda: getattr(screen, "_step", "") == step)
    await wait_until(lambda: screen.focused is not None and screen.focused.id == FOCUS[step])
    await pilot.pause()


async def _opened(app: Any, pilot: Any, step: str = "review") -> VaultStartOverScreen:
    await wait_until(lambda: getattr(app.screen, "_identity_state", "") == "ready" and not app.screen._busy_work)
    screen = VaultStartOverScreen(VAULT_ID)
    app.push_screen(screen)
    await shows_step(screen, pilot, step)
    return screen


async def _reach(screen: Any, pilot: Any, button: str, step: str) -> None:
    await pilot.click(f"#{button}")
    await shows_step(screen, pilot, step)


def _shown(screen: Any) -> list[str]:
    return [button.id for button in screen.query("#vso_actions Button") if button.display]


def _in_view(app: Any, screen: Any) -> None:
    for button_id in _shown(screen):
        region = screen.query_one(f"#{button_id}", Button).region
        assert region.width and region.bottom <= app.size.height and region.right <= app.size.width, button_id


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_whole_way_reads_again_and_sends_only_for_the_typed_name(size) -> None:
    service = _Service()
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _opened(app, pilot)
        said = _text(screen)
        assert "no device and no recovery key holds its key" in said and "web-1 [prod]" in said
        assert "Items (7)" in said and "SSH keys: 4" in said
        assert screen.focused.id == "vso_cancel"
        _in_view(app, screen)

        await _reach(screen, pilot, "vso_continue", "name")
        assert service.read == 2 and screen.focused.id == "vso_name"
        _in_view(app, screen)
        remove = screen.query_one("#vso_remove", Button)
        screen.query_one("#vso_name", Input).value = "Persona"
        await pilot.pause()
        assert remove.disabled and not service.confirmations

        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.press("enter")
        await wait_until(lambda: screen.focused is remove)
        await pilot.pause()
        # Enter moved to the button and sent nothing.
        assert screen.focused is remove and not service.confirmations

        await pilot.press("enter")
        await shows_step(screen, pilot, "done")
        sent = service.confirmations[0]
        assert (sent.typed_name, sent.gives_up, sent.create_new_vault) == ("Personal", False, False)
        assert "New vault: Personal (empty)" in _text(screen)
        assert screen.focused.id == "vso_close"
        assert {"vso_import", "vso_memory", "vso_close"} == set(_shown(screen))
        _in_view(app, screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_a_key_that_may_exist_is_given_up_in_a_step_of_its_own(size) -> None:
    service = _Service(review(give_up=("recovery_key", "recovered"), recovery_key_labels=("paper [copy]",)))
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _opened(app, pilot)
        await _reach(screen, pilot, "vso_continue", "give_up")

        said = _text(screen)
        assert "starts with SVTR1-" in said and "paper [copy]" in said and "recovered with a recovery key" in said
        assert screen.focused.id == "vso_keep"
        assert str(screen.query_one("#vso_without", Button).label) == "Start over without it"
        _in_view(app, screen)

        await _reach(screen, pilot, "vso_without", "name")
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        await pilot.click("#vso_remove")
        await wait_until(lambda: screen._step == "done")
        assert service.confirmations[0].gives_up is True


@pytest.mark.asyncio
async def test_a_change_between_reading_and_continuing_goes_back_to_the_first_step() -> None:
    service = _Service(review(), review(version=2))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        await pilot.click("#vso_continue")
        await wait_until(lambda: service.read == 2 and screen._step == "review")
        await pilot.pause()

        assert "changed while you were reading" in _text(screen)
        assert not service.confirmations


@pytest.mark.asyncio
async def test_a_change_seen_by_the_removal_goes_back_to_the_first_step() -> None:
    service = _Service(removal=StartOverRefused("version_conflict"))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        await _reach(screen, pilot, "vso_continue", "name")
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        await pilot.click("#vso_remove")
        await wait_until(lambda: service.read == 3 and screen._step == "review")
        await pilot.pause()

        assert "changed while you were reading" in _text(screen)


@pytest.mark.asyncio
async def test_a_failed_read_says_why_and_can_be_tried_again() -> None:
    service = _Service(OSError("no route"), review())
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _opened(app, pilot, "failed")
        assert "Could not read what would be removed" in _text(screen)
        _in_view(app, screen)

        await _reach(screen, pilot, "vso_retry", "review")


@pytest.mark.asyncio
async def test_while_the_removal_runs_the_screen_cannot_be_left() -> None:
    service = _Service()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        await _reach(screen, pilot, "vso_continue", "name")
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        service.hold = asyncio.Event()
        await pilot.click("#vso_remove")
        await wait_until(lambda: bool(service.confirmations))

        assert screen.navigation_hold_reason()
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is screen and _shown(screen) == []

        service.hold.set()
        await wait_until(lambda: screen._step == "done")
        assert screen.navigation_hold_reason() is None


@pytest.mark.asyncio
@pytest.mark.parametrize("removal, new_vault, step, says", [
    (None, "failed", "not_created", "not created yet (no answer)"),
    (StartOverRefused("outcome_unknown"), "created", "unknown", "could not tell whether your vault was removed"),
    (OSError("gone"), "created", "unknown", "Could not tell what happened"),
    (StartOverRefused("vault_read_only"), "created", "failed", "not accepting vault changes"),
])
async def test_every_end_has_its_own_words(removal, new_vault, step, says) -> None:
    service = _Service(removal=removal, new_vault=new_vault)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        await _reach(screen, pilot, "vso_continue", "name")
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        await pilot.click("#vso_remove")
        await wait_until(lambda: screen._step == step)
        await pilot.pause()

        assert says in _text(screen)
        _in_view(app, screen)


@pytest.mark.asyncio
async def test_an_earlier_removal_is_finished_and_told() -> None:
    service = _Service(EarlierRemovalFinished(result(outcome="already_removed", removed=None)))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot, "done")

        said = _text(screen)
        assert said.count("already removed") == 1 and "Finishing on this computer" in said
        assert not service.confirmations


@pytest.mark.asyncio
async def test_what_could_not_be_read_is_said() -> None:
    service = _Service(review(servers=None, earlier_request_unanswered=0.0, can_create_new_vault=False))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        said = _text(await _opened(app, pilot))

        assert "their names could not be read" in said
        assert "that request may still be carried out" in said
        assert "your plan does not include a personal vault" in said


def _sync(*, source: str = "", disabled: bool = False, enrolled: bool = False) -> SimpleNamespace:
    config = SimpleNamespace(memory=SimpleNamespace(sync_disabled=disabled))
    return SimpleNamespace(
        config_manager=SimpleNamespace(get=lambda: config),
        memory_sync_service=SimpleNamespace(
            is_configured=bool(source), key_source=source or None, is_enrolled_locally=lambda: enrolled,
        ),
    )


@pytest.mark.parametrize("app, warns", [
    (_sync(source="passphrase"), True),
    (_sync(enrolled=True), True),
    (_sync(source="vault"), False),
    (_sync(enrolled=True, disabled=True), False),
    (_sync(), False),
])
def test_only_a_passphrase_is_forgotten_by_signing_out(app, warns) -> None:
    assert _uses_sync_passphrase(app) is warns


@pytest.mark.asyncio
@pytest.mark.parametrize("passphrase", [True, False])
async def test_a_missing_second_factor_names_the_steps(passphrase) -> None:
    service = _Service(review(give_up=("recovery_key",), mfa_required=True))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        memory = _sync(source="passphrase" if passphrase else "vault")
        app.memory_sync_service, app.config_manager = memory.memory_sync_service, memory.config_manager
        screen = await _opened(app, pilot)

        said = _text(screen)
        assert "Open Account / login, choose Logout, then Login with servonaut.dev" in said
        assert ("forget your Memory Sync passphrase" in said) is passphrase
        assert screen.query_one("#vso_continue", Button).disabled


@pytest.mark.asyncio
async def test_demo_mode_hides_names_and_takes_the_word_as_shown() -> None:
    from servonaut.services.redaction_service import RedactionService

    given = review(
        vault_name="Alice things", confirm_word="Alice things", give_up=("recovery_key",),
        recovery_key_labels=("safe at home",), ssh_key_fingerprints=("SHA256:" + "q7" * 21 + "q",),
    )
    service = _Service(given)
    app = _StyledVaultHost(service)
    app.demo_mode = True
    app.redaction_service = RedactionService()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        app.auth_service = SimpleNamespace(account_email="member@example.com")
        screen.refresh_after_demo_toggle()
        await pilot.pause()

        def said() -> str:
            account = str(screen.query_one("#vso_account", Static).render())
            return f"{account} {_text(screen)}"

        shown = said()
        for real in ("Alice things", "web-1", "SHA256:q7q7q7q7q7q7q7", "member@example.com"):
            assert real not in shown, real
        assert "[prod]" in shown and "SHA256:" in shown
        await _reach(screen, pilot, "vso_continue", "give_up")
        assert "safe at home" not in said()
        await _reach(screen, pilot, "vso_without", "name")
        word = screen._confirm_word()
        assert word != "Alice things" and word in said() and "Alice things" not in said()

        screen.query_one("#vso_name", Input).value = word
        await pilot.pause()
        await pilot.click("#vso_remove")
        await wait_until(lambda: screen._step == "done")

    (sent,) = service.confirmations
    assert sent.typed_name == "Alice things"


async def _to_name(app: Any, pilot: Any) -> Any:
    screen = await _opened(app, pilot)
    await _reach(screen, pilot, "vso_continue", "name")
    return screen


@pytest.mark.asyncio
@pytest.mark.parametrize("size", SIZES)
async def test_the_name_step_repeats_what_a_short_screen_may_have_hidden(size) -> None:
    service = _Service(review(can_create_new_vault=False, earlier_request_unanswered=1000.0))
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        screen = await _to_name(app, pilot)

        below = " ".join(str(screen.query_one("#vso_more", Static).render()).split())
        assert "Memory Sync: its key is retired." in below
        assert "no new one is made" in below and "may still be carried out" in below
        _in_view(app, screen)


@pytest.mark.asyncio
async def test_on_a_short_terminal_the_review_box_is_the_larger_and_says_there_is_more() -> None:
    app = _StyledVaultHost(_Service(review(servers=("web-1", "web-2", "web-3"))))
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _opened(app, pilot)
        await pilot.pause(0.2)
        main, side = screen.query_one("#vso_main"), screen.query_one("#vso_side")

        assert main.region.height > side.region.height
        assert main.border_subtitle == "Scroll for all details"


@pytest.mark.asyncio
async def test_a_second_press_of_create_vault_does_nothing() -> None:
    service = _Service(new_vault="failed")
    app = _StyledVaultHost(service)
    created: list[Any] = []
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _to_name(app, pilot)
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        await pilot.click("#vso_remove")
        await wait_until(lambda: screen._step == "not_created")

        release = asyncio.Event()

        async def create(done):
            created.append(done)
            await release.wait()
            return replace(done, new_vault="created", new_vault_id="v-new")

        service.create_vault_after_start_over = create
        button = screen.query_one("#vso_create", Button)
        screen.post_message(Button.Pressed(button))
        await wait_until(lambda: len(created) == 1)
        screen.post_message(Button.Pressed(button))  # the second press, already on its way
        await pilot.pause(0.2)
        release.set()
        await wait_until(lambda: screen._step == "done")
        await pilot.pause(0.2)

        assert len(created) == 1


@pytest.mark.asyncio
async def test_a_vault_removed_elsewhere_is_not_called_a_lost_answer() -> None:
    service = _Service()

    async def already(confirmation):
        return result(outcome="already_removed", removed=None)

    service.start_over = already
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _to_name(app, pilot)
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        await pilot.click("#vso_remove")
        await wait_until(lambda: screen._step == "done")

        assert "already removed" in _text(screen) and "answer was lost" not in _text(screen)


@pytest.mark.asyncio
@pytest.mark.parametrize("changed", [
    {"servers": ("db-9",)}, {"can_create_new_vault": False}, {"vault_name": "Other", "confirm_word": "Other"},
    {"servers_may_be_incomplete": True},
], ids=["servers", "plan", "name", "list-complete"])
async def test_continue_says_when_what_was_read_changed(changed) -> None:
    service = _Service(review(), review(**changed))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _opened(app, pilot)
        await pilot.click("#vso_continue")
        await wait_until(lambda: service.read == 2 and screen._step != "loading")
        await pilot.pause()

        assert screen._step == "review" and "changed while you were reading" in _text(screen)


@pytest.mark.asyncio
async def test_looking_again_and_still_not_knowing_stays_on_that_step() -> None:
    service = _Service(review(), review(), StartOverRefused("outcome_unknown"),
                       removal=StartOverRefused("outcome_unknown"))
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _to_name(app, pilot)
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        await pilot.click("#vso_remove")
        await shows_step(screen, pilot, "unknown")
        assert screen.focused.id == "vso_retry"

        await pilot.press("enter")
        await wait_until(lambda: service.read == 3 and screen._step != "loading")
        await pilot.pause()

        assert screen._step == "unknown" and _shown(screen) == ["vso_close", "vso_retry"]
        assert "Could not read what would be removed" not in _text(screen)


@pytest.mark.asyncio
async def test_demo_mode_switched_on_at_the_name_step_clears_the_field() -> None:
    from servonaut.services.redaction_service import RedactionService

    app = _StyledVaultHost(_Service())
    app.redaction_service = RedactionService()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _to_name(app, pilot)
        field = screen.query_one("#vso_name", Input)
        field.value = "Personal"
        await pilot.pause()

        app.demo_mode = True
        screen.refresh_after_demo_toggle()
        await pilot.pause()

        assert field.value == "" and screen.query_one("#vso_remove", Button).disabled


def test_keys_are_still_filtered_by_the_shared_guard(monkeypatch) -> None:
    from servonaut.widgets.workspace.screen import WorkspaceScreen

    monkeypatch.setattr(WorkspaceScreen, "check_action", lambda self, action, parameters: False)

    assert VaultStartOverScreen("v-1").check_action("back", ()) is False


def _keys(app: Any) -> set[str]:
    return {key for key, active in app.screen.active_bindings.items() if active.binding.action.startswith("scroll_")}


@pytest.mark.asyncio
async def test_the_review_can_be_read_to_the_end_with_the_focus_on_cancel() -> None:
    app = _StyledVaultHost(_Service(review(servers=("web-1", "web-2", "web-3"))))
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _opened(app, pilot)
        await pilot.pause(0.2)
        main = screen.query_one("#vso_main")
        assert screen.focused.id == "vso_cancel" and {"up", "down"} <= _keys(app)

        await pilot.press("down")
        assert main.scroll_y == 2
        await pilot.press("pagedown")
        assert main.scroll_y > 2
        await pilot.press("end")
        assert main.scroll_y == main.max_scroll_y > 0
        await pilot.press("home")
        assert main.scroll_y == 0 and screen.focused.id == "vso_cancel"


@pytest.mark.asyncio
async def test_the_scroll_keys_reach_the_second_box_after_the_first() -> None:
    app = _StyledVaultHost(_Service())
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _opened(app, pilot)
        main, side = screen.query_one("#vso_main"), screen.query_one("#vso_side")
        screen.query_one("#vso_side_text", Static).update("\n".join(f"line {number}" for number in range(20)))
        await pilot.pause(0.2)

        for _ in range(40):
            await pilot.press("down")
        assert main.scroll_y == main.max_scroll_y and side.scroll_y == side.max_scroll_y > 0
        for _ in range(40):
            await pilot.press("up")
        assert main.scroll_y == 0 and side.scroll_y == 0


@pytest.mark.asyncio
async def test_no_scroll_keys_while_everything_is_shown() -> None:
    app = _StyledVaultHost(_Service())
    async with app.run_test(size=(160, 50)) as pilot:
        await _opened(app, pilot)
        await pilot.pause(0.2)

        assert _keys(app) == set()


@pytest.mark.asyncio
async def test_home_and_end_stay_with_the_name_field() -> None:
    app = _StyledVaultHost(_Service())
    async with app.run_test(size=(100, 30)) as pilot:
        screen = await _to_name(app, pilot)
        screen.query_one("#vso_side_text", Static).update("\n".join(f"line {number}" for number in range(20)))
        await pilot.pause(0.2)
        field = screen.query_one("#vso_name", Input)

        await pilot.press(*"Persnal", "home", "right", "right", "right", "right", "o", "end")

        assert field.value == "Personal" and field.cursor_position == len("Personal")
        assert screen.query_one("#vso_side").scroll_y == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("closed", [False, True], ids=["open", "closed"])
async def test_create_vault_finds_one_that_was_made_meanwhile(closed) -> None:
    service = _Service(new_vault="failed")
    app = _StyledVaultHost(service)
    answers: list[Any] = []
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _to_name(app, pilot)
        screen.query_one("#vso_name", Input).value = "Personal"
        await pilot.pause()
        await pilot.click("#vso_remove")
        await wait_until(lambda: screen._step == "not_created")

        async def found(done):
            return replace(done, new_vault="exists", new_vault_id="v-other", new_vault_name="Made elsewhere",
                           new_vault_closed=closed)

        service.create_vault_after_start_over = found
        dismiss = screen.dismiss
        screen.dismiss = lambda result=None: (answers.append(result), dismiss(result))[1]
        await pilot.click("#vso_create")
        await wait_until(lambda: screen._step == "done")
        await pilot.pause()

        assert 'You already have a new personal vault: "Made elsewhere".' in _text(screen)
        assert screen.query_one("#vso_import", Button).display is not closed
        await pilot.press("p")
        await pilot.pause(0.2)
        assert [(then.action, then.vault_id) for then in answers] == ([] if closed else [("import_ssh", "v-other")])
