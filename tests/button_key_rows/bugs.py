"""Keys added while fixing hints that advertised a key which did not work."""

from __future__ import annotations

from tests.button_key_rows import KeyRow

_FLEET = "servonaut.screens.instance_list:InstanceListScreen"
_BANNER = "servonaut.widgets.memory_prompt"

ROWS = [
    KeyRow(_FLEET, "memory_prompt_accept", "B", source_module=_BANNER),
    KeyRow(_FLEET, "memory_prompt_dismiss", "N", source_module=_BANNER),
    # The Secrets action buttons get their ids from the key at run time, so the
    # source has no literal id to find; a Pilot test covers the keycap.
    KeyRow(
        "servonaut.screens.secrets:SecretsScreen", "secrets_action_d", "d",
        action="open_docs",
        covered_by="tests/test_secrets_screen.py::test_docs_button_carries_d_and_both_open_the_docs",
    ),
]

KEYLESS: dict[tuple[str, str], str] = {}
