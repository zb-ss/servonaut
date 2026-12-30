"""The reviewed build warnings name the same importers as the source.

Each approval of a build warning lists the files that import the module. Moving
such an import to another file makes the build check fail; this test says so
before the change is uploaded, and names the approvals to renew.
"""
from __future__ import annotations

import ast
import json
from functools import lru_cache
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_SOURCE = _ROOT / "src"
_POLICY = _ROOT / "packaging" / "standalone_cli"


def _imports(tree: ast.AST) -> set[str]:
    """Every absolute module name a file imports, wherever the import stands."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            found.add(node.module)
    return found


@lru_cache(maxsize=None)
def _source_imports() -> dict[str, frozenset[str]]:
    modules = {}
    for path in _SOURCE.rglob("*.py"):
        parts = path.relative_to(_SOURCE).with_suffix("").parts
        name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        modules[name] = frozenset(_imports(ast.parse(path.read_text(encoding="utf-8"))))
    return modules


def _left_out(target: str) -> tuple[str, ...]:
    """The parts of the source the program of *target* is built without."""
    policy = json.loads((_POLICY / "target-policy.json").read_text(encoding="utf-8"))
    return tuple(
        name
        for name in policy["targets"][target]["forbidden_modules"]
        if _within(name, "servonaut")
    )


def _within(name: str, package: str) -> bool:
    return name == package or name.startswith(package + ".")


def _differences(target: str, entries: list[dict]) -> list[str]:
    found = []
    left_out = _left_out(target)
    for entry in entries:
        module = entry["module"]
        # Dotted names are attributes and submodules, not modules of one system.
        if "." in module:
            continue
        importers = entry["importers"]
        listed = {
            item["module"]
            for item in (importers if isinstance(importers, list) else [])
            if _within(item.get("module", ""), "servonaut")
        }
        actual = {
            name
            for name, imported in _source_imports().items()
            if not any(_within(name, package) for package in left_out)
            and any(_within(other, module) for other in imported)
        }
        changes = [f"now also imported by {name}" for name in sorted(actual - listed)]
        changes += [f"no longer imported by {name}" for name in sorted(listed - actual)]
        if changes:
            found.append(f"{target}: {entry['code']} {module}: {'; '.join(changes)}")
    return found


def _targets() -> dict[str, list[dict]]:
    text = (_POLICY / "warnings-allowlist.json").read_text(encoding="utf-8")
    return json.loads(text)["targets"]


def test_every_reviewed_warning_names_the_files_that_import_its_module():
    found = [line for target, entries in _targets().items() for line in _differences(target, entries)]

    assert not found, (
        "Renew these approvals in packaging/standalone_cli/warnings-allowlist.json from a "
        "qualification run (python -m scripts.standalone_cli.warning_allowlist "
        "--importers-changed <module>):\n" + "\n".join(found)
    )


def test_a_moved_import_is_named_with_its_target():
    entries = [{
        "code": "missing-module", "module": "fcntl",
        "importers": [{"module": "servonaut.services.gone", "qualifiers": ["delayed"]}],
    }]

    [line] = _differences("windows-x64", entries)

    assert line.startswith("windows-x64: missing-module fcntl: now also imported by servonaut.")
    assert "no longer imported by servonaut.services.gone" in line
