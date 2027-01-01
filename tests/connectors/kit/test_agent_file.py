"""What the files of a new project tell their reader exists in the code."""

from __future__ import annotations

import argparse
import keyword
import re
import shlex
import sys
from pathlib import Path

import pytest

from servonaut.cli.connector import add_connector_parser
from servonaut.connectors import rules
from servonaut.connectors.kit import new
from servonaut.connectors.suite.runner import find_check

pytestmark = pytest.mark.skipif(sys.version_info < (3, 11), reason="the helper needs 3.11")

_HELPER = Path(__file__).resolve().parents[3] / "connector-kit" / "src"

_DOCUMENTS = ("AGENTS.md", "README.md", "docs/evidence.md")
_BLOCK = re.compile(r"^```\n(.*?)^```$", re.M | re.S)
_SPAN = re.compile(r"`([^`]+)`")
# Words of the made-up API, of the files and of the writing itself.
_OTHER = {
    "community", "pytest", "print", "help", "source", "0 failed", "src/", ".test",
    "10.0.0.1", "10.0.0.9", "--set KEY=VALUE", "Authorization: Bearer", "X-Api-Key",
    "X-Access-Key", "X-Timestamp", "X-Signature", "GET /servers?region=&page=&per_page=",
    "GET /servers/{id}", "POST /servers/{id}/actions", "Retry-After", "limit_says_wait = False", "zone.id", "auth=", "2001:db8::1", "2001:db8::9", "timeout=", "headers=", "api.post(path, form={...})", "params={...}", '{"error": "..."}',
    "servers", "server", "id", "name", "status", "size", "region", "ipv4",
    "private_ipv4", "up", "down", "booting", "halting", "north", "south", "type",
    "boot", "halt", "restart", "/v1", "https://api.acme.test/v1",
}


@pytest.fixture(autouse=True)
def helper_of_this_repository(monkeypatch):
    monkeypatch.syspath_prepend(str(_HELPER))


def documents() -> dict:
    """``{(choice, file): text}`` for every way of signing in and of the address."""
    found = {}
    for auth in new.AUTHS:
        for address in new.ADDRESSES:
            given = {"auth": auth, "address": address}
            answers = new.answers("acme", given, yes=True, ask=None, tell=print)
            made = new.project_files(answers, new.helper_requirement())
            for name in _DOCUMENTS:
                found[(f"{auth}-{address}", name)] = made[name]
    return found


def commands(text: str) -> list:
    lines = [line for block in _BLOCK.findall(text) for line in block.splitlines()]
    lines += _SPAN.findall(_BLOCK.sub("", text))
    return [line for line in lines if line.startswith("servonaut ")]


def spans(text: str) -> list:
    return [span for span in _SPAN.findall(_BLOCK.sub("", text)) if span not in commands(text)]


def parser() -> argparse.ArgumentParser:
    made = argparse.ArgumentParser(exit_on_error=False)
    add_connector_parser(made.add_subparsers())
    return made


def is_helper_name(word: str) -> bool:
    import servonaut_connector
    from servonaut_connector import Api, Connector
    from servonaut_connector.testing import FakeProvider

    asked = re.fullmatch(r"help\((.*)\)", word)
    call = re.fullmatch(r"(?:with )?([\w.]+)(?:\(.*\):?)?", asked[1] if asked else word)
    if call is None:
        return False
    owner, _, name = call[1].rpartition(".")
    owners = {"": [servonaut_connector, FakeProvider], "connector": [Connector],
              "Connector": [Connector], "api": [Api]}
    if any(hasattr(item, name) for item in owners.get(owner, [])):
        return True
    # An option of the client.
    return not owner and name in Connector.api.__code__.co_varnames


def is_known(word: str, files: set) -> bool:
    if word in _OTHER or word in rules.CAPABILITIES or find_check(word):
        return True
    if word in ("running", "stopped", "pending", "shutting-down", "terminated", "unknown"):
        return True
    folder = word.endswith("/")
    if any(
        name == word or name.endswith(f"/{word}") or (folder and name.startswith(word))
        for name in files
    ):
        return True
    return not keyword.iskeyword(word) and is_helper_name(word)


def test_every_command_and_option_it_names_is_accepted():
    said = {line for text in documents().values() for line in commands(text)}
    assert {
        "servonaut connector test .", "servonaut connector test . --live",
        "servonaut connector run . --keep",
        "servonaut connector test --explain list.pages",
    } <= said
    for line in said:
        arguments = shlex.split(line)[1:]
        given = parser().parse_args(arguments)
        if given.connector_command == "test" and given.explain:
            assert find_check(given.explain), line


def test_every_other_name_in_backticks_exists():
    files = set(new.project_files(
        new.answers("acme", {}, yes=True, ask=None, tell=print), new.helper_requirement(),
    ))
    unknown = {
        (choice, name, word) for (choice, name), text in documents().items()
        for word in spans(text) if not is_known(word, files)
    }
    assert not unknown, sorted(unknown)


def test_the_check_of_names_finds_a_wrong_one():
    for word in ("connector.secret", "by_number", "list.nothing", "tests/other.py"):
        assert not is_known(word, {"tests/fake_api.py"}), word


def test_the_instruction_file_stays_short():
    assert len(documents()[("bearer-fixed", "AGENTS.md")].splitlines()) <= 140
