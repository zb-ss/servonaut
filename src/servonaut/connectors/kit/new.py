"""The questions of ``connector new``, their rules and the writing of the folder.

Nothing is installed, no environment is made and nothing is asked over the
network.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Sequence

from servonaut.connectors import rules
from servonaut.connectors.guide import GUIDE_URL, OWN_NAME_URL, SUBMIT_URL
from servonaut.connectors.titles import title_problem

AUTHS = ("bearer", "header", "basic", "signed")
ADDRESSES = ("fixed", "own")
_TITLE_MAX = 64
#: The helper a new project needs: its current minor version, up to the next major.
HELPER_MINOR = "1.0"
_HELPER = "servonaut-connector"
_TEMPLATE = Path(__file__).parent / "template"
# Template file to the path in the new project. The names end in .tmpl so that
# no tool reads them as code.
_FILES = (
    ("pyproject.toml", "pyproject.toml"),
    ("README.md", "README.md"),
    ("LICENSE", "LICENSE"),
    ("AGENTS.md", "AGENTS.md"),
    ("CLAUDE.md", "CLAUDE.md"),
    ("evidence.md", "docs/evidence.md"),
    ("gitignore", ".gitignore"),
    ("gitattributes", ".gitattributes"),
    ("workflow.yml", ".github/workflows/test.yml"),
    ("init.py", "src/{{package}}/__init__.py"),
    ("main.py", "src/{{package}}/__main__.py"),
    ("connector.toml", "src/{{package}}/connector.toml"),
    ("fake_api.py", "tests/fake_api.py"),
    ("test_connector.py", "tests/test_connector.py"),
    ("servers.json", "tests/fixtures/servers.json"),
    ("server.json", "tests/fixtures/server.json"),
)
_TAG = re.compile(r"\{\{([#^/])([a-z]+)\}\}")
_MARK = re.compile(r"\{\{([a-z_]+)\}\}")
_MARKDOWN = re.compile(r"([\\`*_\[\]<>#|&])")


class NewError(Exception):
    """Why no project was made, in words for the author.

    Attributes:
        lines: What more there is to say, one line each.
    """

    def __init__(self, message: str, lines: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.lines = tuple(lines)


def family_problem(family: str) -> Optional[str]:
    if not rules.is_name(family):
        return (
            "A name is lower-case letters and digits, with single dashes between, at "
            "most 32 characters."
        )
    if rules.is_reserved_family(family):
        return f"The name {family!r} is reserved, so no connector can be called that."
    return None


def _title_problem(title: str) -> Optional[str]:
    if not rules.is_text(title, _TITLE_MAX):
        return (
            f"A title is one line of 1 to {_TITLE_MAX} characters, without control "
            "characters or double spaces."
        )
    return title_problem(title)


def _one_of(choices: tuple) -> Callable[[str], Optional[str]]:
    def problem(value: str) -> Optional[str]:
        return None if value in choices else f"Answer one of: {', '.join(choices)}."

    return problem


def _publisher_problem(value: str) -> Optional[str]:
    if rules.is_name(value):
        return None
    return "A publisher name has the same form as a connector's name."


def _license_problem(value: str) -> Optional[str]:
    if rules.is_license(value):
        return None
    return "Give one licence identifier, for example MIT or Apache-2.0."


@dataclass(frozen=True)
class Question:
    key: str
    option: str
    text: str
    default: Callable[[str], str]  # from the connector's name
    problem: Callable[[str], Optional[str]]
    short: str = ""  # for the help, where the question is too long
    meaning: str = ""  # without a terminal: what it is and where to change it


QUESTIONS = (
    Question(
        "title", "--title", "Title the user sees",
        lambda family: " ".join(word.capitalize() for word in family.split("-")),
        _title_problem,
        meaning="What the user sees. Later: title in connector.toml.",
    ),
    Question(
        "publisher", "--publisher",
        f"Publisher name (what it means: {OWN_NAME_URL})",
        lambda family: "community", _publisher_problem,
        "Publisher name; `connector new` says what it means when it asks.",
        meaning=f"community, unless it is your own or your company's name ({OWN_NAME_URL}). "
        "Later: id in connector.toml.",
    ),
    Question(
        "auth", "--auth",
        "How the API signs in: bearer (a token), header, basic or signed",
        lambda family: "bearer", _one_of(AUTHS),
        meaning="How the API signs in: bearer (a token, the default), header, basic or signed. "
        "Later: auth= and [[settings]].",
    ),
    Question(
        "address", "--address",
        "API address: fixed, or own (each user enters theirs)",
        lambda family: "fixed", _one_of(ADDRESSES),
        meaning="fixed: one address for everyone (the default). own: each user enters theirs. "
        "Later: connector.api(...) and hosts.",
    ),
    Question(
        "power", "--power", "Start, stop and reboot servers: yes or no",
        lambda family: "yes", _one_of(("yes", "no")),
        meaning="Start, stop and reboot (the default is yes). Ask the person. "
        "Later: capabilities and the power function.",
    ),
    Question(
        "license", "--license", "Licence", lambda family: "MIT", _license_problem,
        meaning="MIT unless the person says otherwise. Later: connector.toml and LICENSE.",
    ),
)


def answers(
    family: str, given: Mapping[str, Optional[str]], *, yes: bool,
    ask: Optional[Callable[[str], str]], tell: Callable[[str], None],
) -> Dict[str, str]:
    """Every answer, checked. *ask* is None when there is no terminal.

    Raises:
        NewError: A value is refused, or nobody can be asked for one.
    """
    problem = family_problem(family)
    if problem:
        raise NewError(problem)
    missing = [item for item in QUESTIONS if given.get(item.key) is None]
    if missing and ask is None and not yes:
        raise NewError(
            "There is no terminal to ask at. Add --yes to take the defaults, or give: "
            f"{', '.join(item.option for item in missing)}.",
            [
                *(f"{item.option}: {item.meaning}" for item in missing),
                "Every answer can be changed in the files later. For an agent: make the "
                "project now with --yes, plus the options you are sure of, then read "
                "AGENTS.md in it.",
            ],
        )
    found = {"family": family}
    for question in QUESTIONS:
        value = given.get(question.key)
        if value is None and not yes:
            value = _asked(question, family, ask, tell)
        elif value is None:
            value = question.default(family)
        problem = question.problem(value)
        if problem:
            raise NewError(f"{question.option}: {problem}")
        found[question.key] = value
    return found


def _asked(
    question: Question, family: str, ask: Callable[[str], str],
    tell: Callable[[str], None],
) -> str:
    """Until the answer can be used; an empty one takes the default."""
    default = question.default(family)
    while True:
        value = ask(f"{question.text} [{default}]: ").strip() or default
        problem = question.problem(value)
        if problem is None:
            return value
        tell(problem)


def helper_requirement(given: Optional[str] = None) -> str:
    """The line for the helper: from PyPI, or from a path or address (*given*).

    Raises:
        NewError: *given* is neither a folder of the helper nor an address.
    """
    if given is None:
        major = int(HELPER_MINOR.partition(".")[0])
        return f"{_HELPER}>={HELPER_MINOR},<{major + 1}"
    if not given.isprintable():
        raise NewError("--helper: give a folder or an address, on one line.")
    if "://" in given:
        if " " in given:
            raise NewError("--helper: an address holds no space.")
        return f"{_HELPER} @ {given}"
    folder = Path(given).expanduser()
    if not (folder / "pyproject.toml").is_file():
        raise NewError(f"--helper: there is no pyproject.toml in {folder}.")
    return f"{_HELPER} @ {folder.resolve().as_uri()}"


def source_address(given: str) -> str:
    """Where the source code is, as the manifest takes it.

    Raises:
        NewError: *given* is not a plain https address.
    """
    if rules.is_link(given):
        return given
    raise NewError("--source: give a plain https address, without port or query.")


def _env_prefix(family: str) -> str:
    """The first part of the settings' variables, one the app can pass on."""
    prefix = family.upper().replace("-", "_")
    if prefix[0].isdigit() or rules.is_env_name_denied(f"{prefix}_X"):
        return f"CONNECTOR_{prefix}"
    return prefix


def _values(found: Mapping[str, str], helper: str) -> Dict[str, str]:
    """What the marks stand for, each written for the file it goes into.

    A JSON string is also a TOML string, which is how free text gets into TOML.
    """
    family, title = found["family"], found["title"]
    servers = f"{title} servers"
    summary = (
        f"Lists {servers} and starts, stops and reboots them."
        if found["power"] == "yes" else f"Lists {servers} and shows their state."
    )
    return {
        "family": family, "publisher": found["publisher"], "license": found["license"],
        "package": "servonaut_" + family.replace("-", "_"),
        "class": "Fake" + "".join(word.capitalize() for word in family.split("-")),
        "env": _env_prefix(family),
        "title_toml": json.dumps(title, ensure_ascii=False),
        "title_md": _MARKDOWN.sub(r"\\\1", title),
        "summary_toml": json.dumps(summary, ensure_ascii=False),
        "helper_toml": json.dumps(helper, ensure_ascii=False),
        "source": found.get("source") or f"https://example.com/servonaut-{family}",
        "year": str(datetime.date.today().year),
        "guide": GUIDE_URL, "submit_url": SUBMIT_URL, "own_name_url": OWN_NAME_URL,
    }


def _flags(found: Mapping[str, str], helper: str) -> set:
    chosen = {
        found["auth"]: True, found["address"]: True,
        "power": found["power"] == "yes", "mit": found["license"] == "MIT",
        "token": found["auth"] in ("bearer", "header"), "direct": " @ " in helper,
        "sourced": bool(found.get("source")),
    }
    return {name for name, on in chosen.items() if on}


def render(text: str, values: Mapping[str, str], flags: set) -> str:
    """*text* with its marks filled, once, and the blocks of other choices left out.

    A block stands between ``{{#name}}`` and ``{{/name}}`` (``{{^name}}``: when
    not chosen), each alone on a line.
    """
    kept: List[str] = []
    open_blocks: List[bool] = []
    for line in text.splitlines(keepends=True):
        tag = _TAG.fullmatch(line.strip())
        if tag is None:
            if all(open_blocks):
                kept.append(_MARK.sub(lambda mark: values[mark[1]], line))
        elif tag[1] == "/":
            open_blocks.pop()
        else:
            open_blocks.append((tag[2] in flags) == (tag[1] == "#"))
    return "".join(kept)


def project_files(found: Mapping[str, str], helper: str) -> Dict[str, str]:
    """The files of the new project: relative path to text."""
    values, flags = _values(found, helper), _flags(found, helper)
    return {
        render(target, values, flags): render(
            (_TEMPLATE / f"{source}.tmpl").read_text(encoding="utf-8"), values, flags,
        )
        for source, target in _FILES
    }


def check_folder(folder: Path) -> None:
    """Refuse what is in the way, before anything is asked or written.

    Raises:
        NewError: *folder* can't take a new project.
    """
    if folder.is_symlink():
        raise NewError(f"{folder} is a link. Name a real folder.")
    if folder.exists():
        if not folder.is_dir():
            raise NewError(f"{folder} is a file. Name a folder.")
        # A fresh clone of an empty repository is as good as empty.
        if any(item.name != ".git" for item in folder.iterdir()):
            raise NewError(f"{folder} is not empty. Name a new or an empty folder.")
    elif not folder.parent.is_dir():
        raise NewError(f"There is no folder {folder.parent}. Make it first.")


def write_project(folder: Path, files: Mapping[str, str]) -> None:
    """All of *files* (relative path: text) into *folder*, or nothing.

    Raises:
        NewError: The folder is in the way or can't be written.
    """
    try:
        check_folder(folder)
        # Beside the target, so that moving it in place is one step.
        parent = folder.parent if folder.name else folder.resolve().parent
        staging = parent / f".servonaut-new-{secrets.token_hex(8)}"
        _make_staging(staging, folder)
        try:
            _write(staging, files)
            _move(staging, folder)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    except OSError as exc:
        raise NewError(f"{folder} could not be written: {exc.strerror or exc}.") from None


def _make_staging(staging: Path, folder: Path) -> None:
    try:
        staging.mkdir()
    except OSError as exc:
        raise NewError(
            f"{folder} could not be written: the project is first put together in "
            f"{staging.parent}, and that failed: {exc.strerror or exc}."
        ) from None


def _write(root: Path, files: Mapping[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))


def _move(staging: Path, folder: Path) -> None:
    if not folder.exists():
        os.rename(staging, folder)
        return
    # An empty folder stays: a shell may be standing in it.
    moved: List[Path] = []
    try:
        for item in list(staging.iterdir()):
            target = folder / item.name
            os.rename(item, target)
            moved.append(target)
    except BaseException:
        for target in moved:
            shutil.rmtree(target) if target.is_dir() else target.unlink()
        raise


def next_commands(folder: Path, os_name: str = os.name) -> List[str]:
    """What the author types next, as it works when copied."""
    if os_name == "nt":
        return [
            f'cd "{folder}"',
            "py -m venv .venv",
            '.venv\\Scripts\\python -m pip install -e ".[test]"',
            "servonaut connector test .",
        ]
    return [
        f"cd {shlex.quote(str(folder))}",
        "python3 -m venv .venv",
        ".venv/bin/python -m pip install -e '.[test]'",
        "servonaut connector test .",
    ]
