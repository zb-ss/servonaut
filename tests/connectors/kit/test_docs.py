"""The connector pages name only commands, checks and names that exist."""

from __future__ import annotations

import argparse
import importlib
import re
import shlex
import sys
from pathlib import Path

import pytest

from servonaut.cli.connector import add_connector_parser
from servonaut.connectors import rules
from servonaut.connectors.suite.runner import CHECKS, find_check

ROOT = Path(__file__).resolve().parents[3]
DOCS = ROOT / "docs" / "connectors"
HELPER = ROOT / "connector-kit" / "src"

_PREFIXES = {check.name.partition(".")[0] for check in CHECKS}
_FILE_ENDINGS = {"json", "md", "py", "toml", "txt", "yml"}
_FENCE = re.compile(r"^[ \t]*```[^\n]*\n(.*?)^[ \t]*```[ \t]*$", re.M | re.S)
_SPAN = re.compile(r"`([^`\n]+)`")
_COMMAND = re.compile(r"(?:\$ )?(servonaut connector\b.*)")
_REPORT_LINE = re.compile(r"^[ \t]*(?:passed|failed|warning|skipped)[ \t]+([a-z]+\.[\w-]+)", re.M)
_IMPORT = re.compile(
    r"^[ \t]*from (servonaut_connector[\w.]*) import (\([^)]*\)|[^\n#]+)", re.M,
)
_END_OF_COMMAND = {"|", "||", "&&", ";", ">", ">>", "2>&1"}

pages_needed = pytest.mark.skipif(
    not DOCS.is_dir(), reason="docs/connectors is not written yet",
)


def blocks(text: str) -> list:
    return [block.replace("\\\n", " ") for block in _FENCE.findall(text)]


def spans(text: str) -> list:
    return _SPAN.findall(_FENCE.sub("", text))


def commands(text: str) -> list:
    """Every ``servonaut connector`` command line, in a block or in backticks."""
    lines = [line for block in blocks(text) for line in block.splitlines()]
    found = (_COMMAND.fullmatch(line.strip()) for line in [*lines, *spans(text)])
    return [match[1] for match in found if match]


def arguments(command: str) -> list:
    """The words after ``servonaut``; ``<folder>``, ``[...]`` and ``N`` filled in."""
    command = re.sub(r"<([^<>]*)>", lambda item: item[1].replace(" ", "-"), command)
    command = command.replace("[", " ").replace("]", " ").replace("…", " ")
    words = []
    for word in shlex.split(command, comments=True)[1:]:
        if word in _END_OF_COMMAND:
            break
        words.append("1" if word == "N" else word)
    return words


def command_problem(command: str) -> str:
    parser = argparse.ArgumentParser(exit_on_error=False)
    add_connector_parser(parser.add_subparsers())
    words = arguments(command)
    if words == ["connector"]:
        return ""
    try:
        given, unknown = parser.parse_known_args(words)
    except (argparse.ArgumentError, SystemExit) as exc:
        return f"{command}: {exc}"
    if unknown:
        return f"{command}: no such option {' '.join(unknown)}"
    named = [*getattr(given, "only", []), getattr(given, "explain", None)]
    wrong = [name for name in named if name and name.upper() != name and not find_check(name)]
    return f"{command}: no check {wrong[0]}" if wrong else ""


def check_names(text: str) -> set:
    """What reads like the name of a check, in backticks or in a shown report."""
    found = set(_REPORT_LINE.findall("\n".join(blocks(text))))
    for word in spans(text):
        prefix, dot, rest = word.partition(".")
        if (
            dot and prefix in _PREFIXES and re.fullmatch(r"[a-z0-9_-]+", rest)
            and rest not in _FILE_ENDINGS and word not in rules.CAPABILITIES
        ):
            found.add(word)
    return found


def imports(text: str) -> set:
    """``(module, name)`` of everything a block takes from the helper."""
    return {
        (module, part.split()[0])
        for block in blocks(text) for module, names in _IMPORT.findall(block)
        for part in names.strip("()").split(",") if part.strip()
    }


def is_public(module: str, name: str) -> bool:
    try:
        found = importlib.import_module(module)
    except ModuleNotFoundError as exc:
        if exc.name and exc.name.startswith("servonaut_connector"):
            return False
        raise
    public = getattr(found, "__all__", None)
    return name in public if public else not name.startswith("_") and hasattr(found, name)


def pages() -> dict:
    return {path.name: path.read_text(encoding="utf-8") for path in sorted(DOCS.glob("*.md"))}


@pages_needed
def test_every_command_of_the_pages_is_accepted():
    wrong = [
        f"{name}: {problem}" for name, text in pages().items()
        for problem in map(command_problem, commands(text)) if problem
    ]
    assert not wrong, "\n".join(wrong)


@pages_needed
def test_every_check_the_pages_name_exists():
    wrong = {
        (name, check) for name, text in pages().items()
        for check in check_names(text) if not find_check(check)
    }
    assert not wrong, sorted(wrong)


@pages_needed
def test_page_3_names_every_check():
    third = [text for name, text in pages().items() if name.startswith("3-")]
    assert len(third) == 1, "There must be one page 3 (3-*.md)."
    missing = [
        check.name for check in CHECKS
        if not re.search(rf"(?<![\w.-]){re.escape(check.name)}(?![\w-]|\.\w)", third[0])
    ]
    assert not missing, ", ".join(missing)


@pages_needed
def test_every_name_the_pages_import_from_the_helper_is_public(monkeypatch):
    if sys.version_info < (3, 11):
        pytest.skip("the helper needs Python 3.11")
    monkeypatch.syspath_prepend(str(HELPER))
    pytest.importorskip("servonaut_connector")
    wrong = sorted(
        (name, *item) for name, text in pages().items()
        for item in imports(text) if not is_public(*item)
    )
    assert not wrong


SAMPLE = """Run `servonaut connector test . --explain list.pages`, see `list.nothing`,
`power.start`, `connector.toml` and `runtime.python`.

```bash
$ servonaut connector new <family> [--yes]   # a comment
servonaut connector test . --live \\
    --expect-servers N | tee out
servonaut connector test . --nonsense
passed   state.matches
failed   error.gone
```

```python
from servonaut_connector import (
    Connector, secret_of,
)
```
"""


def test_the_collectors_find_what_a_page_says():
    assert commands(SAMPLE) == [
        "servonaut connector new <family> [--yes]   # a comment",
        "servonaut connector test . --live      --expect-servers N | tee out",
        "servonaut connector test . --nonsense",
        "servonaut connector test . --explain list.pages",
    ]
    assert [bool(command_problem(line)) for line in commands(SAMPLE)] == [
        False, False, True, False,
    ]
    for wrong in ("servonaut connector nothing", "servonaut connector test --only no.check"):
        assert command_problem(wrong), wrong
    assert check_names(SAMPLE) == {"list.nothing", "state.matches", "error.gone"}
    assert imports(SAMPLE) == {
        ("servonaut_connector", "Connector"), ("servonaut_connector", "secret_of"),
    }


def test_the_reference_has_a_section_for_every_author_command():
    text = (ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
    section = text.split("## `servonaut connector`\n", 1)[1].split("\n## ", 1)[0]
    for name in ("new", "run", "test", "build", "list", "remove"):
        assert f"| `{name}" in section, name
    assert not [problem for problem in map(command_problem, commands(section)) if problem]
