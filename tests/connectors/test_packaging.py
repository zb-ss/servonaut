"""What a build of the app needs so that connectors run in it."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]


def _imports(path: Path) -> set:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.update(f"{node.module}.{alias.name}" for alias in node.names)
    return found


def test_connectors_import_nothing_the_command_line_build_leaves_out():
    policy = json.loads(
        (_ROOT / "packaging/standalone_cli/target-policy.json").read_text(encoding="utf-8")
    )
    left_out = {
        module for target in policy["targets"].values()
        for module in target["forbidden_modules"]
    }
    source = _ROOT / "src" / "servonaut"
    files = [*(source / "connectors").glob("*.py"), source / "utils" / "windows_job.py"]

    wrong = {
        f"{path.name}: {name}" for path in files for name in _imports(path)
        if any(name == module or name.startswith(f"{module}.") for module in left_out)
    }

    assert "servonaut.desktop" in left_out and not wrong


def test_the_template_of_a_new_connector_is_in_every_build():
    package = _ROOT / "src" / "servonaut"
    template = package / "connectors" / "kit" / "template"
    files = sorted(path for path in template.iterdir())
    assert files
    for build in ("desktop_shell", "standalone_cli"):
        hook = (_ROOT / f"packaging/{build}/hooks/hook-servonaut.py").read_text(encoding="utf-8")
        assert '"connectors/kit/template/*.tmpl"' in hook
    assert set(files) == set(package.glob("connectors/kit/template/*.tmpl"))


def test_the_wheel_holds_the_template():
    wheel = pytest.importorskip("hatchling.builders.wheel")
    built = {
        item.distribution_path.replace("\\", "/")
        for item in wheel.WheelBuilder(str(_ROOT)).recurse_included_files()
    }
    template = _ROOT / "src/servonaut/connectors/kit/template"
    wanted = {f"servonaut/connectors/kit/template/{path.name}" for path in template.iterdir()}
    assert wanted <= built
