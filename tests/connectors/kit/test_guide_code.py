"""The Python the connector pages show runs with the helper of this repository."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from urllib.parse import quote

import pytest

from servonaut.connectors.kit import new

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="the helper needs 3.11")

ROOT = Path(__file__).resolve().parents[3]
DOCS = ROOT / "docs" / "connectors"
HELPER = ROOT / "connector-kit" / "src"
_BLOCK = re.compile(r"^([ \t]*)```python\n(.*?)^\1```$", re.M | re.S)


def blocks(page: str) -> list:
    text = next(DOCS.glob(f"{page}-*.md")).read_text(encoding="utf-8")
    return [textwrap.dedent(found[1]) for found in _BLOCK.findall(text)]


def block(page: str, start: str) -> str:
    return next(code for code in blocks(page) if code.startswith(start))


class Project:
    """What ``connector new`` writes, with the pages' code put into it."""

    def __init__(self, folder: Path, family: str) -> None:
        answers = new.answers(family, {}, yes=True, ask=None, tell=print)
        new.write_project(folder, new.project_files(answers, new.helper_requirement()))
        self.folder = folder
        package = "servonaut_" + family.replace("-", "_")
        self.connector = folder / "src" / package / "__init__.py"
        self.fake = folder / "tests" / "fake_api.py"
        self.tests = folder / "tests" / "test_connector.py"

    def edit(self, path: Path, old: str, new_text: str) -> None:
        text = path.read_text(encoding="utf-8")
        assert old in text, old
        path.write_text(text.replace(old, new_text), encoding="utf-8")

    def stand_in(self, code: str) -> None:
        """Methods of a page, at the top of the stand-in's class."""
        marker = "    def render(self, server):"
        self.edit(self.fake, marker, textwrap.indent(code, "    ") + "\n" + marker)

    def run(self, *words: str) -> None:
        paths = os.pathsep.join([str(self.folder / "src"), str(HELPER)])
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "tests", *words],
            cwd=self.folder, env={**os.environ, "PYTHONPATH": paths},
            capture_output=True, text=True, timeout=50,
        )
        assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-2000:]


def test_every_block_of_the_pages_is_run_here():
    """A new block needs a test of its own in this file."""
    assert (len(blocks("2")), len(blocks("3"))) == (4, 3)


def test_the_connector_file_of_page_2(tmp_path):
    project = Project(tmp_path, "acme-cloud")
    project.connector.write_text(block("2", "from servonaut_connector"), encoding="utf-8")
    for old, word in (("up", "active"), ("down", "off"), ("booting", "new"),
                      ("halting", "stopping"), ("boot", "power_on"), ("halt", "shutdown"),
                      ("restart", "reboot")):
        project.edit(project.fake, f'"{old}"', f'"{word}"')
    project.run()


def test_the_check_of_page_2(tmp_path):
    project = Project(tmp_path, "acme")
    code = block("2", "def check(answer)")
    text = project.connector.read_text(encoding="utf-8")
    start, end = text.index("api = connector.api("), text.index("state = connector.states(")
    project.connector.write_text(
        "from servonaut_connector import ProviderError\n" + text[:start] + code + text[end:],
        encoding="utf-8",
    )
    project.stand_in(
        'refused_status = 200\n\ndef error(self, status, text):\n'
        '    return FakeReply(200, {"errors": "bad_token"})\n'
    )
    project.run("-k", "refused or starts")


def test_the_split_of_page_2():
    class ProviderError(Exception):
        pass

    names = {"ZONES": ("north",), "ProviderError": ProviderError, "quote": quote}
    exec(block("2", "def split(id)"), names)
    assert names["split"]("north.a/b") == ("north", "a%2Fb")
    for wrong in ("south.1", "north."):
        with pytest.raises(ProviderError):
            names["split"](wrong)


def test_the_loop_of_page_2():
    class Api:
        pages = [[{"key": 1}, {"key": 2}], [{"key": 3}], []]

        def get(self, path):
            assert path.startswith("/servers?")
            return {"entries": self.pages.pop(0)}

    import json

    names = {"api": Api(), "json": json, "quote": quote, "ProviderError": RuntimeError}
    exec(block("2", "def every_server()"), names)
    assert [item["key"] for item in names["every_server"]()] == [1, 2, 3]


def test_the_error_codes_of_page_3(tmp_path):
    project = Project(tmp_path, "acme")
    project.stand_in(block("3", "codes = "))
    project.run()


def test_the_ids_of_page_3(tmp_path):
    project = Project(tmp_path, "acme")
    project.stand_in(block("3", "def new_id"))
    project.edit(project.fake, '"id": int(server.id)', '"id": server.id')
    project.edit(project.fake, "from servonaut_connector", "import uuid\n\nfrom servonaut_connector")
    project.run()


def test_the_tests_of_page_3(tmp_path):
    project = Project(tmp_path, "acme")
    example = block("3", "def test_a_refused_credential")
    empty = (
        "def test_a_provider_without_servers(kit):\n"
        "    kit.fake.provider.count = 0\n"
        "    kit.fake.provider.reset()\n"
        '    assert kit.list_servers()["servers"] == []\n'
        "    with pytest.raises(AttributeError):\n"
        "        kit.fake.count = 1\n"
    )
    with project.tests.open("a", encoding="utf-8") as tests:
        tests.write(f"\n\n{example}\n\n{empty}")
    project.run()
