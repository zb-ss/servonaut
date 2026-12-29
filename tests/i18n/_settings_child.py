"""Mount every settings page in a fresh interpreter and print its text.

Run as a child process: see ``tests/i18n/_child.py``.
"""

from __future__ import annotations

import asyncio
import json
from importlib import metadata
from unittest.mock import MagicMock, patch

from tests.i18n._child import page_texts, screen_texts, warnings

from textual.app import App

from servonaut.config.schema import AppConfig
from servonaut.screens.settings import SettingsScreen
from servonaut.screens.settings.registry import PANELS
from servonaut.screens.settings.shell import DiscardChangesModal
from servonaut.services.object_storage_regions import AWS_S3_REGIONS
from servonaut.services.voice_engines import ENGINES
from servonaut.styles.themes import theme_label

# Shown as they are in every language: names and ids, and the texts of the
# services, which stay English for now.
PRODUCTS = ["CloudWatch", "CloudTrail", "AWS", "OVHcloud", "Hetzner", "Google Cloud", "Azure", "EC2"]
SERVICE_TEXTS = [
    *(label for label, _ in AWS_S3_REGIONS),
    *(text for spec in ENGINES.values() for text in (spec.label, spec.summary)),
]
EXAMPLES = ["sample-1", "sample-2", "ssh -W %h:%p bastion"]
ACCOUNTS = ["aws", "ovh", "ovh-eu", "hetzner", "hetzner-robot", "gcp"]
PROVIDERS = ["servonaut", "openai", "anthropic", "gemini", "ollama"]
PAGE_LOAD_SECONDS = 60
# The pages run as a release candidate: unlike "2.0.0", its version has letters in it,
# which must not count as a word that nobody translated.
CANDIDATE = "2.0.0rc1"
_package_version = metadata.version


def _candidate_version(package: str) -> str:
    return CANDIDATE if package == "servonaut" else _package_version(package)


class _Host(App):
    """The parts of the real app that the pages read without any service."""

    demo_mode = False
    redaction_service = None

    def __init__(self) -> None:
        super().__init__()
        self.config_manager = MagicMock()
        self.config_manager.get.return_value = AppConfig()
        self.auth_service = MagicMock()
        self.auth_service.is_authenticated = False
        self.auth_service.has_feature.return_value = False
        self.user_themes: dict = {}
        self.user_theme_errors = ()


def _unfound_words(screen: SettingsScreen) -> list[tuple[str, str]]:
    """Search words that do not lead to the page they belong to."""
    return [
        (spec.id, word) for spec in PANELS for word in [spec.title, *spec.keywords]
        if not screen._spec_matches(spec, word.lower())
    ]


async def _collect() -> dict[str, object]:
    app = _Host()
    async with app.run_test(size=(160, 50)) as pilot:
        screen = SettingsScreen()
        await app.push_screen(screen)
        pages = {}
        for spec in PANELS:
            screen._switch_to(spec.id)
            await pilot.pause()
            # Some pages read their state first and show only a spinner until then.
            await asyncio.wait_for(app.workers.wait_for_complete(), PAGE_LOAD_SECONDS)
            await pilot.pause()
            pages[spec.id] = page_texts(screen._panels[spec.id])
        navigation = page_texts(screen.query_one("#settings-nav"))
        unfound = _unfound_words(screen)
        await app.push_screen(DiscardChangesModal(PANELS[0].title))
        await pilot.pause()
        discard = screen_texts(app.screen)
        await app.pop_screen()
    return {
        "pages": pages, "navigation": navigation, "discard": discard,
        "keywords": {spec.id: spec.keywords for spec in PANELS}, "unfound": unfound,
        "warnings": warnings,
        "values": [
            *PRODUCTS, *SERVICE_TEXTS, *PROVIDERS, *EXAMPLES, *ACCOUNTS, CANDIDATE,
            *(code for _, code in AWS_S3_REGIONS),
            *(theme_label(name) for name in app.available_themes),
        ],
    }


with patch.object(metadata, "version", _candidate_version):
    print(json.dumps(asyncio.run(_collect())))
