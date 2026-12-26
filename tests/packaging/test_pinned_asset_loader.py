"""The build scripts use the pinned-asset code without the package installed."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "src" / "servonaut" / "utils" / "pinned_asset.py"

# Run with -I -S: no site packages and no PYTHONPATH, so only the checkout.
_PROBE = """
import sys
sys.path.insert(0, sys.argv[1])
import importlib.util
assert importlib.util.find_spec("servonaut") is None
from scripts.standalone_cli import pinned_asset
from scripts.desktop_shell import voice_bundle
assert voice_bundle.AssetRules is pinned_asset.AssetRules
assert pinned_asset.__file__ == sys.argv[2]
assert "servonaut" not in sys.modules
"""


def test_the_scripts_import_without_the_package_installed(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", _PROBE, str(ROOT), str(MODULE)],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
    )

    assert result.returncode == 0, result.stderr


def test_the_loaded_file_imports_nothing_of_the_package() -> None:
    imported = []
    for node in ast.walk(ast.parse(MODULE.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append("." * node.level + (node.module or ""))

    assert imported
    assert not [name for name in imported if name.startswith((".", "servonaut"))]
