"""The questions of ``connector new`` and what happens to the folder."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import pytest

from servonaut.cli.connector import add_connector_parser, handle_connector_command
from servonaut.connectors.kit import new
from servonaut.connectors.kit.new import (
    NewError, answers, helper_requirement, next_commands, project_files, write_project,
)

FILES = {"a.txt": "a", "src/pkg/b.txt": "b"}


def defaults(family: str = "acme-cloud", **given):
    return answers(family, given, yes=True, ask=None, tell=print)


def test_yes_takes_every_default():
    assert defaults() == {
        "family": "acme-cloud", "title": "Acme Cloud", "publisher": "community",
        "auth": "bearer", "address": "fixed", "power": "yes", "license": "MIT",
    }


@pytest.mark.parametrize("family, said", [
    ("Acme", "A name is lower-case letters"),
    ("a b", "A name is lower-case letters"),
    ("x" * 33, "at most 32 characters"),
    ("../acme", "A name is lower-case letters"),
    ("aws", "The name 'aws' is reserved, so no connector can be called that."),
    ("aws-west", "The name 'aws-west' is reserved"),
    ("connector", "The name 'connector' is reserved"),
])
def test_a_name_no_connector_may_take(family, said):
    with pytest.raises(NewError, match=said):
        defaults(family)


@pytest.mark.parametrize("key, value, said", [
    ("title", "Acme Official",
     "--title: The title 'Acme Official' claims a review or an origin it does not have."),
    ("title", "AWS Tools",
     "--title: The title 'AWS Tools' begins with the name of a provider of Servonaut."),
    ("title", "two\nlines", "--title: A title is one line"),
    ("title", "x" * 65, "--title: A title is one line"),
    ("publisher", "Acme Inc", "--publisher: A publisher name"),
    ("auth", "oauth", "--auth: Answer one of: bearer, header, basic, signed."),
    ("address", "mine", "--address: Answer one of: fixed, own."),
    ("power", "maybe", "--power: Answer one of: yes, no."),
    ("license", "my licence", "--license: Give one licence identifier"),
])
def test_a_value_that_is_refused(key, value, said):
    with pytest.raises(NewError) as caught:
        defaults(**{key: value})
    assert said in str(caught.value)


def test_without_a_terminal_it_names_what_is_missing():
    with pytest.raises(NewError) as caught:
        answers("acme", {"title": "Acme", "auth": "basic"}, yes=False, ask=None, tell=print)
    assert str(caught.value) == (
        "There is no terminal to ask at. Add --yes to take the defaults, or give: "
        "--publisher, --address, --power, --license."
    )


def test_without_a_terminal_nothing_is_missing_when_all_is_given():
    given = {item.key: item.default("acme") for item in new.QUESTIONS}
    assert answers("acme", given, yes=False, ask=None, tell=print)["family"] == "acme"


def test_it_asks_again_until_the_answer_can_be_used():
    typed = iter(["Acme Official", "  Tidy  ", "", "oauth", "basic", "own", "no", ""])
    said, asked = [], []

    def ask(prompt):
        asked.append(prompt)
        return next(typed)

    found = answers("acme", {}, yes=False, ask=ask, tell=said.append)
    assert (found["title"], found["publisher"], found["auth"], found["power"]) == (
        "Tidy", "community", "basic", "no",
    )
    assert asked[0] == "Title the user sees [Acme]: "
    assert len(said) == 2 and "claims a review" in said[0]


def tree(folder: Path) -> set:
    return {path.relative_to(folder).as_posix() for path in folder.rglob("*")}


@pytest.mark.parametrize("make", [lambda p: None, lambda p: p.mkdir()])
def test_a_new_or_empty_folder_takes_the_project(tmp_path, make):
    target = tmp_path / "project"
    make(target)
    write_project(target, FILES)
    assert tree(target) == {"a.txt", "src", "src/pkg", "src/pkg/b.txt"}
    assert [item.name for item in tmp_path.iterdir()] == ["project"]


def test_the_folder_one_stands_in_stays_the_same_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    before = os.stat(".").st_ino
    write_project(Path("."), FILES)
    assert os.stat(".").st_ino == before and Path("a.txt").read_text() == "a"


def _in_the_way(tmp_path: Path, what: str) -> Path:
    target = tmp_path / "project"
    if what == "full":
        target.mkdir()
        (target / "mine").write_text("keep")
    elif what == "file":
        target.write_text("keep")
    elif what == "link":
        (tmp_path / "real").mkdir()
        try:
            target.symlink_to(tmp_path / "real", target_is_directory=True)
        except OSError:
            pytest.skip("links need a right this user does not have")
    else:
        target = tmp_path / "nowhere" / "project"
    return target


@pytest.mark.parametrize("what, said", [
    ("full", "is not empty"), ("file", "is a file"), ("link", "is a link"),
    ("orphan", "There is no folder"),
])
def test_what_is_in_the_way_is_left_as_it_is(tmp_path, what, said):
    target = _in_the_way(tmp_path, what)
    before = tree(tmp_path)
    with pytest.raises(NewError, match=said):
        write_project(target, FILES)
    assert tree(tmp_path) == before


@pytest.mark.parametrize("exists", [False, True])
def test_an_error_leaves_nothing_half_written(tmp_path, monkeypatch, exists):
    target = tmp_path / "project"
    if exists:
        target.mkdir()
    real, calls = os.rename, []

    def failing(source, destination):
        calls.append(source)
        if len(calls) > (1 if exists else 0):
            raise PermissionError(13, "Permission denied")
        real(source, destination)

    monkeypatch.setattr(os, "rename", failing)
    with pytest.raises(NewError, match="could not be written: Permission denied."):
        write_project(target, FILES)
    assert tree(tmp_path) == ({"project"} if exists else set())


def test_an_interrupt_leaves_nothing_behind(tmp_path, monkeypatch):
    def interrupted(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "rename", interrupted)
    with pytest.raises(KeyboardInterrupt):
        write_project(tmp_path / "project", FILES)
    assert tree(tmp_path) == set()


def test_the_commands_for_this_system_and_for_windows():
    assert next_commands(Path("my project"), "posix") == [
        "cd 'my project'", "python3 -m venv .venv",
        ".venv/bin/python -m pip install -e '.[test]'", "servonaut connector test .",
    ]
    assert next_commands(Path("my project"), "nt") == [
        'cd "my project"', "py -m venv .venv",
        '.venv\\Scripts\\python -m pip install -e ".[test]"', "servonaut connector test .",
    ]


def command(monkeypatch, tmp_path, *arguments: str, typed=None) -> int:
    monkeypatch.chdir(tmp_path)
    parser = argparse.ArgumentParser()
    add_connector_parser(parser.add_subparsers())
    terminal = typed is not None
    monkeypatch.setattr(sys, "stdin", type("In", (), {"isatty": lambda self: terminal})())
    if terminal:
        monkeypatch.setattr("builtins.input", lambda prompt: next(typed))
    return handle_connector_command(parser.parse_args(["connector", "new", *arguments]))


def test_the_command_makes_the_project_and_says_what_is_next(monkeypatch, tmp_path, capsys):
    assert command(monkeypatch, tmp_path, "acme", "--yes") == 0
    assert (tmp_path / "servonaut-acme" / "src" / "servonaut_acme" / "connector.toml").is_file()
    assert not (tmp_path / "servonaut-acme" / ".venv").exists()
    said = capsys.readouterr().out
    assert all(f"  {line}\n" in said for line in next_commands(Path("servonaut-acme")))


def test_the_command_asks_at_a_terminal(monkeypatch, tmp_path):
    typed = iter(["My Cloud", "", "", "", "", ""])
    assert command(monkeypatch, tmp_path, "acme", "--folder", "here", typed=typed) == 0
    assert 'title = "My Cloud"' in (tmp_path / "here/src/servonaut_acme/connector.toml").read_text()


@pytest.mark.parametrize("arguments, said", [
    (["aws", "--yes"], "Error: The name 'aws' is reserved"),
    (["acme"], "Error: There is no terminal to ask at. Add --yes"),
    (["acme", "--yes", "--title", "Official"], "Error: --title: The title 'Official' claims"),
    (["acme", "--yes", "--helper", "nowhere"], "Error: --helper: there is no pyproject.toml"),
])
def test_the_command_refuses_and_makes_nothing(monkeypatch, tmp_path, capsys, arguments, said):
    assert command(monkeypatch, tmp_path, *arguments) == 2
    assert said in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_a_folder_in_use_is_said_before_any_question(monkeypatch, tmp_path, capsys):
    (tmp_path / "servonaut-acme").write_text("mine")
    assert command(monkeypatch, tmp_path, "acme", typed=iter(())) == 2
    assert "is a file" in capsys.readouterr().err


def test_connector_without_a_command_shows_the_commands(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    parser = argparse.ArgumentParser()
    add_connector_parser(parser.add_subparsers())
    assert "Write, test and add connectors." in parser.format_help()
    assert handle_connector_command(parser.parse_args(["connector"])) == 2
    said = capsys.readouterr().err
    assert all(f"  {name}" in said or f" {name} " in said for name in
               ("new", "run", "test", "list", "remove"))


def test_nothing_promises_a_place_to_submit_to():
    made = new.project_files(defaults(), new.helper_requirement())
    asked = " ".join(question.text for question in new.QUESTIONS)
    for text in (asked, made["README.md"], made["AGENTS.md"]):
        assert "submit it" not in text.lower() and "needs proof" not in text
    assert "/7-publish-under-your-own-name.md" in asked
    assert "/4-submit-a-connector.md" in made["README.md"]


def test_the_printed_line_names_the_folder(monkeypatch, tmp_path, capsys):
    assert command(monkeypatch, tmp_path, "acme", "--yes", "--folder", "my cloud") == 0
    assert capsys.readouterr().out.splitlines()[0] == (
        "Made my cloud. AGENTS.md in it says how to build the connector."
    )


def test_the_licence_names_who_holds_it():
    made = new.project_files(defaults(publisher="acme-corp"), new.helper_requirement())
    assert "the authors of servonaut-acme-cloud\n" in made["LICENSE"]


def test_source_goes_into_the_manifest(monkeypatch, tmp_path):
    address = "https://example.net/servonaut-acme"
    assert command(monkeypatch, tmp_path, "acme", "--yes", "--source", address) == 0
    manifest = tmp_path / "servonaut-acme" / "src" / "servonaut_acme" / "connector.toml"
    text = manifest.read_text(encoding="utf-8")
    assert f'source = "{address}"' in text
    assert "Change this to the address" not in text


def test_a_source_that_is_no_address_makes_nothing(monkeypatch, tmp_path, capsys):
    assert command(monkeypatch, tmp_path, "acme", "--yes", "--source", 'x" y') != 0
    assert "--source: give a plain https address" in capsys.readouterr().err
    assert not (tmp_path / "servonaut-acme").exists()


def test_a_helper_from_elsewhere_is_said_with_what_to_put_back(monkeypatch, tmp_path, capsys):
    address = "git+https://example.net/helper.git"
    assert command(monkeypatch, tmp_path, "acme", "--yes", "--helper", address) == 0
    said = capsys.readouterr().out
    assert f"Written into pyproject.toml: servonaut-connector @ {address}" in said
    assert f"put {helper_requirement()} there instead" in said
    assert "allow-direct-references" not in said and "[tool.hatch.metadata]" in said


def test_without_a_terminal_each_missing_option_is_explained(monkeypatch, tmp_path, capsys):
    assert command(monkeypatch, tmp_path, "acme", "--auth", "basic") != 0
    said = capsys.readouterr().err.splitlines()
    for option in ("--title", "--publisher", "--address", "--power", "--license"):
        assert sum(line.startswith(f"  {option}: ") for line in said) == 1
    assert not any(line.startswith("  --auth:") for line in said)
    assert "make the project now with --yes" in said[-1]
    assert not (tmp_path / "servonaut-acme").exists()


def test_a_folder_that_holds_only_git_takes_the_project(tmp_path):
    (tmp_path / "project" / ".git").mkdir(parents=True)
    write_project(tmp_path / "project", FILES)
    assert tree(tmp_path / "project") == {".git", "a.txt", "src", "src/pkg", "src/pkg/b.txt"}


@pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="needs a folder that can't be written",
)
def test_a_parent_that_can_not_be_written_is_named(tmp_path):
    (tmp_path / "parent" / "project").mkdir(parents=True)
    (tmp_path / "parent").chmod(0o500)
    try:
        with pytest.raises(NewError) as caught:
            write_project(tmp_path / "parent" / "project", FILES)
    finally:
        (tmp_path / "parent").chmod(0o700)
    assert f"first put together in {tmp_path / 'parent'}" in str(caught.value)


def test_a_new_project_keeps_its_line_ends_and_leaves_system_files_out():
    files = project_files(answers("acme", {}, yes=True, ask=None, tell=print), "helper>=1")
    assert files[".gitattributes"] == "* text=auto eol=lf\n"
    assert ".DS_Store\n" in files[".gitignore"]
