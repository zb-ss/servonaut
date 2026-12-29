"""Adding a computer with the newer format: the two dialogs, what they answer and say."""
from __future__ import annotations

import asyncio

import pytest
from textual.widgets import Button, Checkbox, Static

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.screens.vault import VaultSasConfirmModal
from servonaut.screens.vault_add_computer import VaultAddComputerConfirmModal, VaultDifferencesScreen, two_lines
from servonaut.services.api_client import VaultFormatRequiredError
from servonaut.services.vault import crypto_v2
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.device_approval import DeviceRefused
from servonaut.services.vault.display import safety_number
from servonaut.services.vault.errors import VaultUserError
from servonaut.services.vault.pins_blob import Conflict, LocalAnchors, merge_pins
from tests._async_bounds import wait_until
from tests.test_vault_newer_status import _NewerService, _line
from tests.test_vault_newer_switch_off import _switch
from tests.test_vault_screen import _StyledVaultHost
from tests.test_vault_workspace_views import _ready

pytestmark = pytest.mark.usefixtures("navigation_open")

_SIZES = [(160, 50), (100, 30)]
_NUMBER = "48213 07765 91402 33856 12094 67731 50218 84470 23915 76602 41389 09957"
_DEVICE = {"device_id": "d-2", "name": "build workstation", "platform": "linux", "status": "pending"}
_HERE, _THEIRS = "ab" * 32, "cd" * 32
_VAULT = "22222222-2222-4222-8222-222222222222"


def _conflicts() -> list[Conflict]:
    return [
        Conflict("identity", "42", _HERE, _THEIRS, earlier=2),
        Conflict("ca", "example-team", "SHA256:" + "a" * 43, "SHA256:" + "b" * 43,
                 host_here="SHA256:" + "c" * 43, host_handed_over="SHA256:" + "d" * 43),
        Conflict("vault", _VAULT, f"version 4, format 2, record {_HERE}",
                 f"version 3, format 2, record {_THEIRS}", askable=False),
        Conflict("keys", "57", _HERE, _THEIRS, askable=False),
    ]


class _Teams:
    """The ordinary team read, recording what was asked."""

    def __init__(self, *, delay: float = 0.0, fails: bool = False) -> None:
        self.read: list[str] = []
        self.delay, self.fails = delay, fails
        self.teams = {
            "ops": [{"user": {"id": 42, "name": "Sam Roe", "email": "sam@example.com"}}],
            "web": [{"user": {"id": 57, "name": "Jo Park", "email": "jo@example.com"}}],
            "extra": [],
        }

    async def list_teams(self):
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.fails:
            raise RuntimeError("no list")
        return [{"slug": slug} for slug in self.teams]

    async def get_team(self, slug):
        self.read.append(slug)
        return {"members": self.teams[slug]}


class _NewcomerService(_NewerService):
    """What the question about differing entries reads."""

    name_lookup_seconds = 5.0


def _new_computer(service=None, teams=None) -> _StyledVaultHost:
    app = _StyledVaultHost(service or _NewcomerService())
    app.team_service = teams if teams is not None else _Teams()
    return app


class _DeviceService(_NewerService):
    """A computer that approves another one."""

    def __init__(self, *, once: bool = True, on: bool = True, left_out: int = 0) -> None:
        super().__init__()
        self.vaults = _switch(on)
        self.approves_once = once
        self.left_out = left_out
        self.answers: list[bool] = []

    async def list_devices(self):
        return [dict(_DEVICE)]

    async def approve_device(self, *, device_id, confirmation):
        self.answers.append(await confirmation(_NUMBER))
        if not self.answers[-1]:
            raise VaultUserError("not confirmed")
        return {"pins_left_out": self.left_out} if self.left_out else {}


class _AddingService(_NewerService):
    """A computer that is being added, stopped where the test asks."""

    def __init__(self, failure: Exception) -> None:
        super().__init__()
        self.failure = failure

    async def add_device(self, **_kwargs):
        raise self.failure

    async def cancel_pending_device(self, **_kwargs):
        return None


def _toasts(app, monkeypatch) -> list[str]:
    said: list[str] = []
    monkeypatch.setattr(app, "notify", lambda message, **_kwargs: said.append(str(message)))
    return said


def _text(node) -> str:
    return node.render().plain


async def _comparison(app, screen):
    await screen._load_devices()
    screen.action_approve()
    await wait_until(lambda: isinstance(app.screen, (VaultAddComputerConfirmModal, VaultSasConfirmModal))
                     and app.screen.focused is not None)
    return app.screen


def _inside(app, node) -> bool:
    region = node.region
    return region.height > 0 and region.bottom <= app.size.height and region.right <= app.size.width


# The computer that approves ----------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_the_number_is_compared_before_anything(size) -> None:
    service = _DeviceService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=size) as pilot:
        dialog = await _comparison(app, await _ready(app))
        await pilot.pause()
        assert isinstance(dialog, VaultAddComputerConfirmModal)
        number = dialog.query_one("#vault_add_number", Static)
        assert _text(number) == two_lines(_NUMBER) and _text(number).count("\n") == 1
        assert "“build workstation” (linux)" in _text(dialog.query_one("#vault_add_name", Static))
        assert dialog.focused.id == "vault_add_differ"
        for node in (number, dialog.query_one("#vault_add_differ"), dialog.query_one("#vault_add_match")):
            assert _inside(app, node), node


@pytest.mark.asyncio
@pytest.mark.parametrize("key", ["n", "escape", "enter"])
async def test_every_key_says_they_differ(key) -> None:
    service = _DeviceService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(100, 30)) as pilot:
        await _comparison(app, await _ready(app))
        await pilot.press("y")
        assert service.answers == []  # nothing accepts by itself
        await pilot.press(key)
        await wait_until(lambda: service.answers == [False])


@pytest.mark.asyncio
async def test_only_the_button_says_they_match() -> None:
    service = _DeviceService()
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        dialog = await _comparison(app, await _ready(app))
        dialog.query_one("#vault_add_match", Button).press()
        await wait_until(lambda: service.answers == [True])


@pytest.mark.asyncio
@pytest.mark.parametrize(("once", "on"), [(False, True), (True, False)])
async def test_the_screens_own_comparison_stays(once, on) -> None:
    service = _DeviceService(once=once, on=on)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        assert isinstance(await _comparison(app, await _ready(app)), VaultSasConfirmModal)
        await pilot.press("escape")


@pytest.mark.asyncio
@pytest.mark.parametrize("left_out", [1, 2])
async def test_what_was_not_handed_over_stays_in_the_status_line(left_out, monkeypatch) -> None:
    service = _DeviceService(left_out=left_out)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        dialog = await _comparison(app, screen)
        said = _toasts(app, monkeypatch)
        dialog.query_one("#vault_add_match", Button).press()
        verb = "identity did not fit and was" if left_out == 1 else "identities did not fit and were"
        await wait_until(lambda: f"{left_out} earlier trusted {verb}" in _line(screen))
        assert _line(screen).startswith("Device approved: it can open your vaults now.")
        assert not any("earlier trusted" in message for message in said), said


@pytest.mark.asyncio
async def test_the_name_is_redrawn_for_demo_mode() -> None:
    app = _StyledVaultHost(_DeviceService())
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        dialog = await _comparison(app, screen)
        screen.scrub_text = lambda value: "hidden"
        dialog._scrub = screen.scrub_text
        dialog.refresh_after_demo_toggle()
        await pilot.pause()
        assert "build workstation" not in _text(dialog.query_one("#vault_add_name", Static))
        await pilot.press("escape")


# The new computer --------------------------------------------------------


async def _asked(app, screen, conflicts):
    """The question as the adding asks it; gives the dialog and the running work."""
    work = screen.run_worker(screen._resolve_conflicts(tuple(conflicts)), group="vault")
    await wait_until(lambda: isinstance(app.screen, VaultDifferencesScreen) and app.screen.focused is not None)
    return app.screen, work


async def _answered(work):
    await wait_until(lambda: work.is_finished)
    return work.result


async def _tick(pilot, dialog, *indexes, read: bool = True) -> None:
    for index in indexes:
        box = dialog.query_one(f"#vdf_take_{index}", Checkbox)
        box.value = True
    await pilot.pause(0.2)
    if read:
        await _read_through(pilot, dialog)


async def _read_through(pilot, dialog) -> None:
    """Page down to the end, so that every row was on screen."""
    box = dialog.query_one("#vdf_main")
    while box.scroll_y < box.max_scroll_y:
        await pilot.press("pagedown")
        await pilot.pause()
    await pilot.pause(0.2)


def _replace(dialog) -> Button:
    return dialog.query_one("#vdf_replace", Button)


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_every_entry_is_on_one_screen(size) -> None:
    app = _new_computer()
    async with app.run_test(size=size) as pilot:
        dialog, work = await _asked(app, await _ready(app), _conflicts())
        await pilot.pause(0.2)
        heading = _text(dialog.query_one("#vdf_heading", Static))
        assert heading == "This computer was added. 4 entries differ from what it trusts"
        intro = _text(dialog.query_one("#vdf_intro", Static))
        assert "2 can be replaced. 2 can't be replaced. You are asked once." in intro
        assert [box.id for box in dialog.query(Checkbox)] == ["vdf_take_0", "vdf_take_1"]
        titles = [str(entry.border_title) for entry in dialog.query(".vdf-entry")]
        assert titles[0] == '"Sam Roe <sam@example.com>" · trusted identity'
        assert titles[3] == '"Jo Park <jo@example.com>" · newer keys · can\'t be replaced'
        assert "Names are what the service says: compare the safety number with the person." in intro
        assert titles[2].endswith("latest state · can't be replaced")
        identity = _text(dialog.query_one(".vdf-values", Static))
        assert two_lines(safety_number(_HERE)) in identity and two_lines(safety_number(_THEIRS)) in identity
        assert _HERE not in identity
        assert dialog.focused.id == "vdf_keep" and not _replace(dialog).display
        assert _inside(app, dialog.query_one("#vdf_keep")) and _inside(app, dialog.query_one("#vdf_advice"))
        dialog.query_one("#vdf_keep", Button).press()
        assert await _answered(work) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("size", _SIZES)
async def test_the_ticked_entries_are_replaced_and_no_others(size) -> None:
    conflicts = _conflicts()
    app = _new_computer()
    async with app.run_test(size=size) as pilot:
        dialog, work = await _asked(app, await _ready(app), conflicts)
        await _tick(pilot, dialog, 0)
        button = _replace(dialog)
        assert button.display and str(button.label) == "Replace the 1 ticked entry"
        assert _inside(app, button), button.region
        await _tick(pilot, dialog, 1)
        assert str(button.label) == "Replace the 2 ticked entries"
        dialog.query_one("#vdf_take_0", Checkbox).value = False
        await pilot.pause(0.2)
        button.press()
        assert await _answered(work) == [conflicts[1]]


@pytest.mark.asyncio
async def test_nothing_is_replaced_before_the_list_was_read_to_its_end() -> None:
    app = _new_computer()
    async with app.run_test(size=(100, 30)) as pilot:
        dialog, work = await _asked(app, await _ready(app), _conflicts())
        await _tick(pilot, dialog, 0, read=False)
        button, box = _replace(dialog), dialog.query_one("#vdf_main")
        assert button.display and button.disabled
        assert box.border_subtitle == "Scroll through the whole list before you continue."
        box.scroll_end(animate=False)  # a jump leaves the rows in between unread
        await pilot.pause(0.2)
        assert button.disabled
        box.scroll_home(animate=False)
        await pilot.pause()
        await _read_through(pilot, dialog)
        await wait_until(lambda: not button.disabled)
        box.scroll_home(animate=False)  # once read, it stays read
        await pilot.pause(0.2)
        assert not button.disabled
        await pilot.press("escape")
        assert await _answered(work) == []


@pytest.mark.asyncio
async def test_the_sidebar_waits_for_the_answer() -> None:
    app = _new_computer()
    async with app.run_test(size=(160, 50)) as pilot:
        dialog, work = await _asked(app, await _ready(app), _conflicts())
        assert dialog.navigation_hold_reason()
        await pilot.press("escape")
        assert await _answered(work) == []


@pytest.mark.asyncio
async def test_stopped_work_closes_the_question() -> None:
    app = _new_computer()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        _dialog, work = await _asked(app, screen, _conflicts())
        work.cancel()
        await wait_until(lambda: app.screen is screen)
        await pilot.pause()


@pytest.mark.asyncio
async def test_keys_still_owed_to_the_service_are_not_called_added() -> None:
    service = _NewcomerService()
    service.computer_keys_saved = "owed"
    app = _new_computer(service)
    async with app.run_test(size=(160, 50)) as pilot:
        dialog, work = await _asked(app, await _ready(app), _conflicts()[:1])
        assert _text(dialog.query_one("#vdf_heading", Static)) == (
            "This computer's keys are saved. 1 entry differs from what it trusts")
        await pilot.press("escape")
        await _answered(work)


class _NamedVaults(_NewcomerService):
    listed = None  # set once the screen has loaded its own list

    async def list_vaults(self):
        if self.listed is None:
            return await super().list_vaults()
        if not self.listed:
            raise RuntimeError("no list")
        return [{"vault_id": _VAULT, "name": "Platform", "kind": "team"}]


@pytest.mark.asyncio
@pytest.mark.parametrize(("fails", "title"), [
    (False, "Vault “Platform” · latest state · can't be replaced"),
    (True, f"Vault {_VAULT} · latest state · can't be replaced"),
])
async def test_a_vault_is_named_where_its_name_can_be_read(fails, title) -> None:
    service = _NamedVaults()
    app = _new_computer(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        service.listed = not fails
        dialog, work = await _asked(app, screen, _conflicts())
        assert str(list(dialog.query(".vdf-entry"))[2].border_title) == title
        await pilot.press("escape")
        await _answered(work)


@pytest.mark.asyncio
async def test_demo_mode_hides_the_values_and_redraws() -> None:
    app = _new_computer()
    async with app.run_test(size=(160, 50)) as pilot:
        dialog, work = await _asked(app, await _ready(app), _conflicts())
        app.demo_mode = True
        dialog.refresh_after_demo_toggle()
        await pilot.pause()
        shown = " ".join(_text(node) for node in dialog.query(".vdf-values"))
        assert "(hidden)" in shown and "SHA256:" not in shown and safety_number(_HERE)[:11] not in shown
        app.demo_mode = False
        await pilot.press("escape")
        await _answered(work)


@pytest.mark.asyncio
async def test_without_the_newer_format_each_entry_is_still_asked_on_its_own() -> None:
    service = _NewerService()
    service.vaults = _switch(False)
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        screen = await _ready(app)
        work = screen.run_worker(screen._resolve_conflicts(tuple(_conflicts()[:1])), group="vault")
        await wait_until(lambda: isinstance(app.screen, ConfirmActionScreen) and app.screen.focused is not None)
        await pilot.press("escape")
        assert await _answered(work) == []


# What stays, and why -----------------------------------------------------


_BUNDLE = bytes(32)
_OLDER_OR_AGAINST = ("what was handed over is older than what this computer has already checked, "
                     "or contradicts it.")
_OLDER = "what was handed over is older than what this computer has already checked."
_COUNTED = "both computers know the same authority, but count its changes differently."


def _merged(here: LocalAnchors, **handed) -> list[Conflict]:
    """The conflicts the real merge finds between what is here and what is handed over."""
    return list(merge_pins(here, crypto_v2.Pins(False, **handed), bundle_fingerprint=_BUNDLE).conflicts)


def _vault_case(here: tuple[int, int], theirs: tuple[int, int]) -> list[Conflict]:
    """A vault at (version, format) here and another one handed over."""
    version, form = here
    stored = {"version": version, "record_hash": _HERE}
    anchors = LocalAnchors(
        vault_heads={_VAULT: stored} if form == 1 else {},
        vault_heads_v2={_VAULT: {**stored, "format": form}})
    head = crypto_v2.VaultHeadPin(_VAULT, theirs[0], bytes.fromhex(_THEIRS), theirs[1])
    return _merged(anchors, vault_heads=(head,))


def _ca_case(here: tuple, theirs: tuple, retired: tuple = ()) -> list[Conflict]:
    """A team's CA as (user, host, generation) here and handed over."""
    user, host, generation = here
    anchors = LocalAnchors(ca_teams={"example-team": {
        "user_ca_fingerprint": user, "host_ca_fingerprint": host, "user_ca_generation": generation,
        "retired_user_ca_fingerprints": list(retired)}})
    return _merged(anchors, ca_pins=(crypto_v2.CaPin("example-team", *theirs),))


async def _entry_shown(conflicts) -> tuple[str, list[str], int, str, bool]:
    """The one entry's values, its reasons, its checkboxes, the subtitle and whether advice stands."""
    app = _new_computer()
    async with app.run_test(size=(160, 50)) as pilot:
        dialog, work = await _asked(app, await _ready(app), conflicts)
        entry = dialog.query_one(".vdf-entry")
        reasons = [node.render() for node in entry.query(".vdf-fixed")]
        assert all([str(span.style) for span in reason.spans] == ["$text-warning"] for reason in reasons)
        shown = (
            _text(entry.query_one(".vdf-values", Static)), [reason.plain for reason in reasons],
            len(entry.query(Checkbox)), _text(dialog.query_one("#vdf_intro", Static)),
            bool(dialog.query("#vdf_advice")))
        await pilot.press("escape")
        await _answered(work)
        return shown


@pytest.mark.asyncio
@pytest.mark.parametrize(("here", "theirs", "values", "askable"), [
    ((6, 1), (5, 2), ("version 6, older format", "version 5, newer format"), False),
    ((5, 2), (6, 1), ("version 5, newer format", "version 6, older format"), False),
    ((5, 2), (5, 1), ("version 5, newer format", "version 5, older format"), False),
    ((5, 1), (5, 2), ("version 5, older format", "version 5, newer format"), True),
    ((5, 2), (5, 2), ("version 5 (record", "version 5 (record"), True),
])
async def test_a_vault_state_says_its_format_where_they_differ(here, theirs, values, askable) -> None:
    (conflict,) = _vault_case(here, theirs)
    assert conflict.askable is askable
    text, reasons, boxes, _intro, _advice = await _entry_shown([conflict])
    first, second = text.split("\n")
    assert first.startswith(f"Here: {values[0]}") and second.startswith(f"Handed over: {values[1]}")
    assert boxes == int(askable)
    assert reasons == ([] if askable else [f"Stays as it is here: {_OLDER_OR_AGAINST}"])


@pytest.mark.asyncio
@pytest.mark.parametrize(("here", "theirs", "retired", "kind", "reason"), [
    (("u1", "h", 3), ("u1", "h", 4), (), "ca", _COUNTED),
    (("u1", "h", 3), ("u2", "h", 3), (), "ca", _OLDER_OR_AGAINST),
    (("u1", "h", 3), ("u2", "h", 2), (), "ca", _OLDER_OR_AGAINST),
    (("u1", "h", 3), ("u0", "h2", 2), ("u0",), "ca_host", _OLDER),
    (("u1", "h", 3), ("u2", "h", 4), (), "ca", None),
])
async def test_an_authority_that_stays_says_why(here, theirs, retired, kind, reason) -> None:
    (conflict,) = _ca_case(here, theirs, retired)
    assert (conflict.kind, conflict.askable) == (kind, reason is None)
    _values, reasons, boxes, _intro, _advice = await _entry_shown([conflict])
    assert boxes == int(reason is None)
    assert reasons == ([] if reason is None else [f"Stays as it is here: {reason}"])


@pytest.mark.asyncio
async def test_where_nothing_can_be_ticked_no_ticking_is_talked_about() -> None:
    conflicts = _vault_case((6, 1), (5, 2))
    _values, _reasons, _boxes, intro, advice = await _entry_shown(conflicts)
    assert "Nothing here is replaced. 1 can't be replaced." in intro
    assert "tick" not in intro and "asked once" not in intro and not advice
    _values, _reasons, _boxes, intro, advice = await _entry_shown(_vault_case((5, 2), (5, 2)))
    assert "unless you tick it" in intro and advice


# The names ----------------------------------------------------------------


async def _titles_and_intro(app, pilot, screen, conflicts) -> tuple[list[str], str]:
    dialog, work = await _asked(app, screen, conflicts)
    titles = [str(entry.border_title) for entry in dialog.query(".vdf-entry")]
    intro = _text(dialog.query_one("#vdf_intro", Static))
    await pilot.press("escape")
    await _answered(work)
    return titles, intro


@pytest.mark.asyncio
async def test_the_teams_are_read_only_until_every_name_is_there() -> None:
    teams = _Teams()
    app = _new_computer(teams=teams)
    async with app.run_test(size=(160, 50)) as pilot:
        titles, _intro = await _titles_and_intro(app, pilot, await _ready(app), _conflicts()[:1])
        assert titles == ['"Sam Roe <sam@example.com>" · trusted identity']
        assert teams.read == ["ops"]


@pytest.mark.asyncio
@pytest.mark.parametrize("teams", [_Teams(fails=True), _Teams(delay=30)])
async def test_a_failed_or_slow_read_never_holds_the_question(teams) -> None:
    service = _NewcomerService()
    service.name_lookup_seconds = 0.2
    app = _new_computer(service, teams)
    async with app.run_test(size=(160, 50)) as pilot:
        titles, _intro = await _titles_and_intro(app, pilot, await _ready(app), _conflicts()[:1])
        assert titles == ["A team member (account 42) · trusted identity"]


@pytest.mark.asyncio
async def test_without_an_identity_entry_nothing_is_said_about_names() -> None:
    teams = _Teams()
    app = _new_computer(teams=teams)
    async with app.run_test(size=(160, 50)) as pilot:
        _titles, intro = await _titles_and_intro(app, pilot, await _ready(app), _conflicts()[1:2])
        assert "Names are what the service says" not in intro
        assert teams.read == []


# A refused adding --------------------------------------------------------


def _wrapped(cause: Exception) -> Exception:
    error = VaultUserError("refused")
    error.__cause__ = cause
    return error


def _newer_needed(reason: str, **kwargs) -> VaultFormatRequiredError:
    return VaultFormatRequiredError(details={"required_vault_format": 2, "reason": reason}, **kwargs)


_NOT_YET = "This computer can't be added from this version of Servonaut yet."
_UPDATE_THERE = "The computer you approve on needs a newer Servonaut."
_UPDATE_HERE = "Update Servonaut on this computer first, then start again."
_CHANGED = "what the approving computer sent was incomplete or changed. Start again."


@pytest.mark.asyncio
@pytest.mark.parametrize(("failure", "says"), [
    (DeviceRefused("approval_not_offered"), _NOT_YET),
    (DeviceRefused("approval_unavailable"), _NOT_YET),
    (DeviceRefused("format1_approval"), _UPDATE_THERE),
    (_newer_needed("approver_outdated"), _UPDATE_THERE),
    (_newer_needed("new_device_outdated"), _UPDATE_HERE),
    (_wrapped(_newer_needed("vault_format_2")), _UPDATE_HERE),
    (DeviceRefused("approval_invalid"), _CHANGED),
    (_wrapped(DeviceRefused("approval_changed")), _CHANGED),
    (VaultRefused("pins_invalid"), _CHANGED),
])
async def test_a_refused_adding_says_what_helps(failure, says, monkeypatch) -> None:
    app = _StyledVaultHost(_AddingService(failure))
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        said = _toasts(app, monkeypatch)
        await screen._add_device("laptop")
        await wait_until(lambda: says in _line(screen))
        assert not said, said


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [
    DeviceRefused("approval_over"), _newer_needed("vault_format_2", missing_library=True), RuntimeError("no"),
])
async def test_any_other_failure_keeps_its_own_words(failure, monkeypatch) -> None:
    app = _StyledVaultHost(_AddingService(failure))
    async with app.run_test(size=(160, 50)):
        screen = await _ready(app)
        said = _toasts(app, monkeypatch)
        await screen._add_device("laptop")
        await wait_until(lambda: said)
        assert "Choose Add device to try again" in _line(screen)
