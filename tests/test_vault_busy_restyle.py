"""Starting and ending work on the Vault screen restyles only what a style rule needs."""
from __future__ import annotations

import re

import pytest

from servonaut.styles import CSS_FILES

from tests._async_bounds import wait_until
from tests.test_vault_blocked_screen import _personal
from tests.test_vault_screen import _OnboardingService, _StyledVaultHost, _VaultStatusService


def _selectors() -> list[str]:
    selectors = []
    for path in CSS_FILES:
        with open(path, encoding="utf-8") as styles:
            text = re.sub(r"/\*.*?\*/", "", styles.read(), flags=re.S)
        for head in re.findall(r"([^{}]+)\{", text):
            selectors += [" ".join(part.split()) for part in head.split(",")]
    return selectors


def test_the_rules_need_no_other_restyle() -> None:
    selectors = _selectors()
    busy = [selector for selector in selectors if ".-vault-busy" in selector]

    assert busy and all(".-identity-pending" in selector for selector in busy)
    assert not [selector for selector in selectors if "VaultScreen.-update-required" in selector]


@pytest.mark.asyncio
async def test_work_on_a_ready_screen_does_not_restyle_all_of_it(monkeypatch) -> None:
    app = _StyledVaultHost(_OnboardingService(vaults=[_personal("open")]))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "ready" and not screen._busy_work)
        await pilot.pause()
        restyled = []
        update_styles = app.update_styles
        monkeypatch.setattr(app, "update_styles", lambda node, animate=True: (
            restyled.append(node), update_styles(node, animate=animate)))

        async with screen._busy("Working…"):
            assert screen.has_class("-vault-busy")
            assert restyled and screen not in restyled
        assert not screen.has_class("-vault-busy") and screen not in restyled


@pytest.mark.asyncio
async def test_work_hides_the_steps_of_an_identity_that_is_not_ready() -> None:
    app = _StyledVaultHost(_VaultStatusService(remote_identity={"identity_id": "i"}, local_identity=None))
    async with app.run_test(size=(160, 50)) as pilot:
        screen = app.screen
        await wait_until(lambda: screen._identity_state == "remote_identity" and not screen._busy_work)
        await pilot.pause()
        steps = screen.query_one("#vault_action_scroll")
        assert steps.display

        async with screen._busy("Working…"):
            assert not steps.display
        assert steps.display
