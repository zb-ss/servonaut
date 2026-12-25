"""A connector written with the helper package passes the checks as it is."""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
import sysconfig
import venv
from pathlib import Path

import pytest

from servonaut.connectors.suite.runner import run_checks

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="the helper needs 3.11")

KIT = Path(__file__).resolve().parents[3] / "connector-kit"
EXAMPLE = "servonaut_examplecloud"


def project(folder: Path) -> Path:
    shutil.copytree(KIT / "tests" / "examples" / EXAMPLE, folder / "src" / EXAMPLE)
    (folder / "tests").mkdir()
    shutil.copy(KIT / "tests" / "fake_examplecloud.py", folder / "tests" / "fake_api.py")
    root = folder / ".venv"
    venv.EnvBuilder(with_pip=False, symlinks=os.name != "nt").create(root)
    paths = {"base": str(root), "platbase": str(root)}
    site = Path(sysconfig.get_path("purelib", vars=paths))
    # The helper from this folder, its libraries from the tests' environment.
    libraries = [pytest.importorskip(name) for name in ("httpx", "mcp", "anyio")]
    found = dict.fromkeys(str(Path(item.__file__).parents[1]) for item in libraries)
    lines = [str(folder / "src"), str(KIT / "src"), *found]
    (site / "example.pth").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder


@pytest.mark.timeout(180)  # the whole suite, with its waits
def test_the_example_passes_every_check(tmp_path):
    report = asyncio.run(run_checks(project(tmp_path)))
    assert not report.error, report.error
    wrong = [(item.name, item.status) for item in report.results if item.status != "passed"]
    # It declares all three actions, so there is no undeclared one to try.
    # Its host ends in .test, as a made-up provider's has to.
    assert wrong == [
        ("package.version", "skipped"), ("package.placeholders", "warning"),
        ("power.undeclared", "skipped"),
    ], report.lines()
