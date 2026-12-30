"""No agent may remove a vault: no tool, chat call, relay command or relay event reaches it.

The check reads the source. It follows names, so a new tool or caller is
covered without listing it here. Reading source has a limit: a name put together
from parts at run time is not noticed.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Sequence
from functools import lru_cache
from pathlib import Path

import pytest

from servonaut.mcp.tool_schemas import TOOL_SCHEMAS
from servonaut.mcp.tools import ServonautTools
from servonaut.services.ai_tool_bridge import _TOOL_GUARDS

SOURCE = Path(__file__).parents[1] / "src" / "servonaut"
SERVICE = "services/vault/command_service.py"
# Everything that leads to a removal, by the name code would use.
ENTRY_POINTS = frozenset({
    "start_over", "start_over_review", "finish_pending_start_over", "create_vault_after_start_over", "add_new_vault", "StartOverFlow",
    "start_over_owes_finishing",
    "StartOverConfirmation", "discard_message", "vault_start_over", "forget_removed_vault",
    "discard_vault", "discard_preview",
})
# The removal itself and the one command a person runs at a terminal.
MAY_REACH = frozenset({
    SERVICE,
    "services/vault/removal.py",
    "services/vault/start_over.py",
    "services/vault/crypto.py",
    "services/vault/team_vault_client.py",
    "cli/vault.py",
    "cli/vault_start_over.py",
    # The Vault screen opens the review and finishes an unanswered removal; the
    # start over screen is the app's counterpart of the command. Both act only
    # on a person's own key presses, and no agent surface names either.
    "screens/vault.py",
    "screens/vault_start_over.py",
})
# The command and the screen, where a person types the vault's name.
BUILDS_CONFIRMATION = frozenset({"cli/vault_start_over.py", "screens/vault_start_over.py"})
REMOVAL_WORDS = ("start_over", "start-over", "startover", "discard")
# Inside a string on the agent side, any of these is a way in.
AGENT_STRINGS = ("start_over", "start-over", "startover", "/discard")
# Where agents come in. Only here does a plain string count: elsewhere
# "start_over" is also the name of a vault status.
AGENT_SIDE = ("mcp/", "services/relay", "services/ai_", "services/chat", "widgets/chat")


def _tree(path: str) -> ast.Module:
    return ast.parse((SOURCE / path).read_text(encoding="utf-8"))


@lru_cache(maxsize=None)
def _findings() -> tuple[frozenset[str], frozenset[str]]:
    """The modules that name a way in, and those that build a confirmation.

    One tree at a time: keeping all of them takes more memory than some machines have left.
    """
    reaching, builders = set(), set()
    for file in sorted(SOURCE.rglob("*.py")):
        path = file.relative_to(SOURCE).as_posix()
        nodes = list(ast.walk(_tree(path)))
        if _reaches(path, nodes):
            reaching.add(path)
        if any(
            isinstance(node, ast.Call)
            and getattr(node.func, "id", getattr(node.func, "attr", None)) == "StartOverConfirmation"
            for node in nodes
        ):
            builders.add(path)
    return frozenset(reaching), frozenset(builders)


def _used_names(nodes: Iterable[ast.AST], *, strings: bool = False) -> set[str]:
    """Every identifier and imported name in *nodes*; with *strings*, one-word strings too (``getattr``)."""
    names: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(part for alias in node.names for part in alias.name.split("."))
            # The module of records shares its name with the method; importing it offers nothing.
            names.update(set((getattr(node, "module", None) or "").split(".")) - {"start_over"})
        elif strings and isinstance(node, ast.Constant) and isinstance(node.value, str):
            names.add(node.value)
    return names


def _strings(nodes: Iterable[ast.AST]) -> list[str]:
    return [node.value for node in nodes if isinstance(node, ast.Constant) and isinstance(node.value, str)]


def _reaches(path: str, nodes: Sequence[ast.AST]) -> bool:
    """Whether the module at *path* names a way into the removal."""
    agent_side = path.startswith(AGENT_SIDE)
    if _used_names(nodes, strings=agent_side) & ENTRY_POINTS:
        return True
    parts = AGENT_STRINGS if agent_side else ("/discard",)
    return any(part in value for value in _strings(nodes) for part in parts)


def test_only_the_removal_and_its_command_name_a_way_in():
    reaching, _builders = _findings()
    assert reaching - MAY_REACH == set()
    assert "cli/vault_start_over.py" in reaching  # the walk sees what it has to see


def test_only_the_command_and_the_screen_build_a_confirmation():
    _reaching, builders = _findings()
    assert builders == BUILDS_CONFIRMATION


def test_no_agent_surface_offers_a_removal_by_name():
    offered = {*TOOL_SCHEMAS, *_TOOL_GUARDS, *(name for name in dir(ServonautTools) if not name.startswith("__"))}
    assert [name for name in offered if any(word in name.lower() for word in REMOVAL_WORDS)] == []


def test_relay_events_and_other_service_calls_never_reach_it():
    """Follow ``self.x`` calls from every other method of the command service."""
    [service] = [
        node for node in _tree(SERVICE).body
        if isinstance(node, ast.ClassDef) and node.name == "VaultCommandService"
    ]
    methods = {
        node.name: node for node in service.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    def reached(start: str) -> set[str]:
        seen: set[str] = set()
        waiting = [start]
        while waiting:
            name = waiting.pop()
            if name in seen or name not in methods:
                continue
            seen.add(name)
            waiting.extend(
                node.attr for node in ast.walk(methods[name])
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id == "self"
            )
        return seen | {used for name in seen for used in _used_names(ast.walk(methods[name]))}

    assert "handle_event" in methods
    entries = ENTRY_POINTS & set(methods)
    assert "start_over" in entries
    leaking = {name for name in methods if name not in entries and reached(name) & ENTRY_POINTS}
    assert leaking == set()


@pytest.mark.parametrize("path, source", [
    ("mcp/tools.py", "async def tidy(self, vaults):\n    await vaults.discard_vault('id')"),
    ("mcp/tools.py", "async def tidy(api, vault_id):\n    await api.post(f'/api/v1/vaults/{vault_id}/discard')"),
    ("mcp/tools.py", "importlib.import_module('servonaut.cli.vault_start_over')"),
    ("services/relay_listener.py", "run(['servonaut', 'vault', 'start-over'])"),
    ("services/other.py", "PATH = '/api/v1/vaults/{}/discard'"),
])
def test_the_ways_round_the_names_are_noticed(path, source):
    assert _reaches(path, list(ast.walk(ast.parse(source))))
