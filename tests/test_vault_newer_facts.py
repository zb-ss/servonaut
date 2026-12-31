"""One word per vault about its encryption, and sentences that are true for the team they are about."""
from __future__ import annotations

from dataclasses import replace

import pytest

from servonaut.cli import vault as cli_vault
from servonaut.cli import vault_words
from servonaut.screens._vault_upgrade_words import Words
from servonaut.services.format2_switch import Format2Switch
from servonaut.services.vault import upgrade
from tests._vault_upgrade_views import overview
from tests.test_vault_newer_status import _NewerService, _facts, _loaded
from tests.test_vault_screen import _StyledVaultHost

pytestmark = pytest.mark.usefixtures("navigation_open")


class _Service(_NewerService):
    def __init__(self, *, newer: bool = False, role: str = "member", **options) -> None:
        super().__init__(**options)
        self.newer, self.role = newer, role

    async def status(self):
        status = await super().status()
        status["remote"]["settings"] = {"format2": {"upgrades_enabled": True}}
        return status

    async def list_vaults(self):
        rows = await super().list_vaults()
        more = {"format": 2} if self.newer else {}
        if self.role == "owner" and not self.newer:
            more = {"permissions": {"rotate": True}}
        return [{**row, **more, "my_role": self.role, "my_grant": {"version": 1}} for row in rows]


async def _said(service) -> str:
    app = _StyledVaultHost(service)
    async with app.run_test(size=(160, 50)) as pilot:
        return _facts(await _loaded(app, pilot))


@pytest.mark.asyncio
@pytest.mark.parametrize(("options", "word"), [
    ({"newer": True}, "Encryption: stronger"),
    ({"role": "owner"}, "Encryption: standard. Stronger encryption is available (U)."),
    ({"role": "member"}, "Encryption: standard"),
], ids=["upgraded", "can upgrade", "cannot upgrade"])
async def test_each_vault_has_one_fact_about_its_encryption(options, word) -> None:
    service = _Service(**options)
    said = await _said(service)

    assert [line for line in said.splitlines() if "ncryption" in line] == [word]
    assert "quantum" not in said.lower()


@pytest.mark.asyncio
async def test_keys_that_are_not_ready_are_still_said() -> None:
    said = await _said(_Service(usable=False))

    assert "Stronger encryption keys: not possible on this installation" in said


@pytest.mark.asyncio
async def test_without_the_newer_format_nothing_is_said_of_encryption() -> None:
    assert "ncryption" not in await _said(_Service(on=False))


def _words(seen, own_id: int = 1) -> Words:
    return Words(seen, show=str, hide_name=str, own_id=own_id, demo=False, said=str)


def _people(*roles: str) -> dict[int, tuple[str, str, str]]:
    return {index + 1: ("", "", role) for index, role in enumerate(roles)}


def _seen(*roles: str, recipients=(1,), without=()):
    return overview(
        people=_people(*roles), recipients=recipients, without=without, awaiting=(), unusable=(), loses=(),
        devices=(), member_devices=(), secrets=0, emergency=0, removed=(), differs=False)


def _plain(lines) -> str:
    return "\n".join(str(getattr(entry, "content", entry)) for entry in lines)


@pytest.mark.parametrize(("roles", "without", "alone"), [
    (("owner",), (), True),
    (("owner", "member"), (2,), True),
    (("owner", "admin"), (2,), False),
], ids=["nobody else", "a member", "another admin"])
def test_the_only_owner_is_not_told_to_wait_for_another(roles, without, alone) -> None:
    said = _plain(_words(_seen(*roles, without=without))._sole_holder())

    assert ("You are the only owner or admin." in said) is alone
    assert ("has updated" in said or "have updated" in said) is not alone


@pytest.mark.parametrize(("roles", "recipients", "without", "warning"), [
    (("owner",), (1,), (), "WARNING: you are the only owner or admin. Nobody else can open this vault after this."),
    (("owner", "member"), (1, 2), (), "WARNING: you are the only owner or admin. After the upgrade"),
    (("owner", "admin"), (1,), (2,), "WARNING: you would be the only person who can open this vault. Better wait"),
    (("owner", "admin", "member"), (1, 3), (2,), "WARNING: you would be the only owner or admin who can open"),
], ids=["alone", "with a member", "admin not ready", "admin not ready, member is"])
def test_the_command_says_who_is_left(roles, recipients, without, warning) -> None:
    seen = _seen(*roles, recipients=recipients, without=without)

    assert any(line.startswith(warning) for line in upgrade.describe(seen)), upgrade.describe(seen)


def test_a_person_without_a_name_reads_as_you() -> None:
    seen = overview(
        people={4242: ("", "", "owner")}, recipients=(4242,), without=(), awaiting=(), unusable=(), loses=(),
        devices=(), member_devices=(), personal=True)
    seen = replace(seen, own=4242)
    words = _words(seen, own_id=4242)

    assert str(words.person(4242, words._marks_of(seen.review.recipients[0]))) == "You · Owner"
    assert "  [cannot open it today] You" not in upgrade.describe(seen) and "  You" in upgrade.describe(seen)


@pytest.mark.parametrize(("ready", "label"), [(True, "Identity recovery key"), (False, "Recovery key")])
def test_the_key_of_the_identity_is_named_as_such(ready, label, monkeypatch) -> None:
    monkeypatch.setattr(vault_words, "release_switch", lambda: Format2Switch(ready, usable=lambda: True))
    answer = {"remote": {"identity": {"identity_id": "i"}, "recovery_wrap": {"present": False}}}

    assert f"{label}: none is stored." in vault_words.status(answer)


@pytest.mark.asyncio
@pytest.mark.parametrize(("ready", "starts"), [
    (True, "A recovery key can't open your personal vault after an identity reset yet."),
    (False, "What this key can do today:"),
], ids=["newer", "older"])
async def test_the_command_says_the_limit_before_it_asks(ready, starts, monkeypatch, capsys) -> None:
    async def nothing(**kwargs):
        return None

    async def no(**kwargs):
        return False

    services = {"refuse_closed_vault": nothing, "others_can_read": no, "waits_for_update": no}
    monkeypatch.setattr(cli_vault, "release_switch", lambda: Format2Switch(ready, usable=lambda: True))
    monkeypatch.setattr(cli_vault.sys.stdin, "isatty", lambda: False, raising=False)

    assert await cli_vault._accepts_recovery_key_limit(services, "v-1") is True
    assert capsys.readouterr().err.startswith(starts)
