"""A settings page is loaded once when it opens.

Textual calls ``on_mount`` of every class of a widget by itself, so a subclass
that also calls ``super().on_mount()`` runs the base class's handler twice.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from servonaut.config.schema import AppConfig
from servonaut.screens.settings.accounts import AccountsSection
from servonaut.screens.settings.registry import PANELS
from tests.test_settings_panels_roundtrip import _PanelHost, _temp_config_manager

_SOURCE = Path(__file__).resolve().parent.parent / "src" / "servonaut"


def _repeated_mount_calls() -> list[str]:
    found = []
    for path in sorted(_SOURCE.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Attribute) and node.attr in ("on_mount", "_on_mount")
                and isinstance(node.value, ast.Call)
                and isinstance(node.value.func, ast.Name) and node.value.func.id == "super"
                # ``super(Base, self)`` names a class to skip: a handler replaced on purpose.
                and not node.value.args
            ):
                found.append(f"{path.relative_to(_SOURCE.parent.parent).as_posix()}:{node.lineno}")
    return found


def test_no_mount_handler_calls_its_base_class_handler():
    found = _repeated_mount_calls()

    assert not found, "Textual already calls the base class's on_mount; drop super().on_mount():\n" + "\n".join(found)


@pytest.mark.asyncio
@pytest.mark.parametrize("spec", PANELS, ids=lambda spec: spec.id)
async def test_each_page_loads_once(spec, tmp_path, monkeypatch):
    panel_cls = spec.factory()
    calls = {"load": 0, "accounts": []}
    load = panel_cls.load
    mounted = AccountsSection.on_mount

    def counted_load(panel):
        calls["load"] += 1
        load(panel)

    def counted_accounts(section):
        calls["accounts"].append(section)
        mounted(section)

    monkeypatch.setattr(panel_cls, "load", counted_load)
    monkeypatch.setattr(AccountsSection, "on_mount", counted_accounts)
    app = _PanelHost(panel_cls, _temp_config_manager(tmp_path, AppConfig()))
    app.user_themes = {}
    app.user_theme_errors = []
    app.reserved_theme_names = frozenset()

    async with app.run_test(size=(160, 50)) as pilot:
        await pilot.pause()
        await pilot.pause()

        assert calls["load"] == 1
        assert len(calls["accounts"]) == len(set(calls["accounts"]))
