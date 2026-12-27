"""A connector written with the helper package passes the checks as it is."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import venv
from pathlib import Path

import pytest

from servonaut.connectors.kit import new
from servonaut.connectors.suite.bench import default_limits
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


@pytest.mark.parametrize("constant, limit", [
    ("_CALL_SECONDS", "call_timeout_seconds"), ("_POWER_SECONDS", "power_timeout_seconds"),
])
def test_the_helper_answers_before_the_app_gives_up(constant, limit):
    """The app ends a connector that is late, so the helper has to be first."""
    code = (KIT / "src" / "servonaut_connector" / "_calls.py").read_text(encoding="utf-8")
    seconds = float(re.search(rf"^{constant} = ([\d.]+)$", code, re.MULTILINE)[1])
    assert seconds + 3 <= getattr(default_limits(), limit)


@pytest.mark.timeout(180)  # the whole suite, with its waits
def test_the_example_passes_every_check(tmp_path):
    report = asyncio.run(run_checks(project(tmp_path)))
    assert not report.error, report.error
    wrong = [(item.name, item.status) for item in report.results if item.status != "passed"]
    # It declares all three actions, so there is no undeclared one to try.
    # Its host ends in .test, as a made-up provider's has to.
    assert wrong == [
        ("package.version", "skipped"), ("package.placeholders", "warning"),
        ("power.undeclared", "skipped"), ("error.good-status", "skipped"),
    ], report.lines()


# A check that reads the answer as if it were the data: it never refuses anything.
_DEAD_CHECK = """def check(answer):
    if isinstance(answer, dict) and False in (answer.get("is_ok"), answer.get("Success")):
        raise ProviderError("internal", "The provider refused the request.")


"""
_CHECK = _DEAD_CHECK.replace("answer, dict", "answer.data, dict").replace(
    "answer.get", "answer.data.get",
)


def checking(folder: Path, check: str, refusal: bool) -> Path:
    """The example, with *check* handed to ``connector.api``."""
    project(folder)
    source = folder / "src" / EXAMPLE / "__init__.py"
    text = source.read_text(encoding="utf-8")
    text = text.replace("api = connector.api(", check + "api = connector.api(")
    text = text.replace("per_page=100),\n", "per_page=100),\n    check=check,\n")
    text = text.replace(
        "from servonaut_connector import ", "from servonaut_connector import ProviderError, ",
    )
    source.write_text(text, encoding="utf-8")
    if refusal:
        fake = folder / "tests" / "fake_api.py"
        text = fake.read_text(encoding="utf-8")
        head = "class FakeExampleCloud(FakeProvider):\n"
        fake.write_text(
            text.replace(head, head + '    good_status_refusal = {"Success": False}\n'),
            encoding="utf-8",
        )
    return folder


@pytest.mark.timeout(120)
@pytest.mark.parametrize("check, refusal, status, message", [
    (_DEAD_CHECK, True, "failed",
     'The provider refused with status 200, and the connector answered "accepted" to start.'),
    (_CHECK, True, "passed", ""),
    (_DEAD_CHECK, False, "warning",
     "check= is used, but the stand-in never gives such an answer."),
], ids=["dead", "working", "never-tried"])
def test_a_check_for_refusals_is_tried(tmp_path, check, refusal, status, message):
    report = asyncio.run(run_checks(
        checking(tmp_path, check, refusal), only=["error.good-status"],
    ))
    assert not report.error, report.error
    (result,) = report.results
    assert result.status == status, result.message
    assert result.message.startswith(message)


@pytest.mark.parametrize("auth", new.AUTHS)
def test_a_new_project_passes_its_own_tests(tmp_path, auth):
    """What ``connector new`` writes, run against the helper of this repository."""
    answers = new.answers("acme", {"auth": auth}, yes=True, ask=None, tell=print)
    new.write_project(tmp_path, new.project_files(answers, new.helper_requirement()))
    paths = os.pathsep.join([str(tmp_path / "src"), str(KIT / "src")])
    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "tests"],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": paths},
        capture_output=True, text=True, timeout=50,
    )
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]
