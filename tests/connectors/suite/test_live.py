"""``connector test --live``: what it sends, what it says and what it reads."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request

import pytest

from servonaut.cli.connector import add_connector_parser, handle_connector_command

from .projects import TOKEN, Sloppy


class Provider:
    """The stand-in, run by the test, as the "real" provider of a connector."""

    def __init__(self, project: Sloppy) -> None:
        self.process = subprocess.Popen(
            [sys.executable, str(project.folder / "tests" / "fake_api.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        self.url = json.loads(self.process.stdout.readline())["url"]

    def requests(self) -> list:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(self.url + "/__kit__/requests", timeout=10) as reply:
            return json.load(reply)["requests"]

    def stop(self) -> None:
        self.process.communicate(timeout=10)


@pytest.fixture
def live(tmp_path, monkeypatch, capsys):
    """Run ``test --live`` against a provider, with the token from a variable."""
    monkeypatch.setenv("MADE_UP_TOKEN", TOKEN)
    project = Sloppy(tmp_path / "project")
    provider = Provider(project)
    project.fault("good", provider.url)

    def run(*words: str, fault: str = "good"):
        project.fault(fault, provider.url)
        parser = argparse.ArgumentParser()
        add_connector_parser(parser.add_subparsers(dest="subcommand"))
        code = handle_connector_command(parser.parse_args([
            "connector", "test", str(project.folder), "--live",
            "--set", "token=$MADE_UP_TOKEN", *words,
        ]))
        printed = capsys.readouterr()
        return code, printed.out, printed.err

    run.provider = provider
    run.project = project
    yield run
    provider.stop()


def test_it_only_reads_and_never_signs_in_wrongly(live):
    code, out, err = live()
    assert code == 0, out + err
    assert "skipped  error.credentials" in out and "--try-wrong-credential" in out
    sent = live.provider.requests()
    assert sent and {item["method"] for item in sent} == {"GET"}
    assert {item["account"] for item in sent} == {0}


def test_a_wrong_credential_only_when_asked(live):
    code, out, err = live("--try-wrong-credential", "--only", "error.credentials")
    assert code == 0, out + err
    sent = live.provider.requests()
    assert None in {item["account"] for item in sent}
    assert {item["method"] for item in sent} == {"GET"}


@pytest.mark.parametrize("fault, code, said", [
    # What a connector answers when its provider refuses a wrong key with 403.
    ("401_denied", 0, "This provider refuses a wrong credential with 403"),
    ("401_unavailable", 1, "Answer auth_failed"),
])
def test_a_real_provider_may_refuse_a_wrong_credential_as_a_missing_right(
    live, fault, code, said,
):
    result, out, _ = live(
        "--try-wrong-credential", "--only", "error.credentials", fault=fault,
    )
    assert result == code, out
    assert said in out


def test_without_a_secret_setting_there_is_no_wrong_credential_to_try(live):
    live.project.manifest('kind = "secret"', 'kind = "text"')
    code, out, err = live(
        "--set", f"token={TOKEN}", "--try-wrong-credential", "--only", "error.credentials",
    )
    assert code == 0, out + err
    assert "skipped  error.credentials" in out and "It has no secret setting." in out
    assert live.provider.requests() == []


@pytest.mark.parametrize("number, code", [("4", 0), ("7", 1)])
def test_the_number_of_servers_the_author_expects(live, number, code):
    result, out, _ = live("--expect-servers", number, "--only", "list.live-count")
    assert result == code, out
    if code:
        assert "You said the account has 7 servers; 4 were listed." in out


def test_the_json_holds_counts_only(live):
    code, out, _ = live("--json", fault="name_id")
    data = json.loads(out)
    assert (code, data["mode"]) == (0, "live")
    code, out, _ = live("--json", fault="bad_record")
    data = json.loads(out)
    assert code == 1
    assert "web-0" not in out and "1000" not in out
    failed = [item for item in data["checks"] if item["status"] == "failed"]
    assert [item["message"] for item in failed] == [
        "What it found is in the error output.",
    ]


def test_the_person_reads_the_messages_beside_the_json(live):
    code, out, err = live("--json", fault="bad_record")
    assert json.loads(out)["result"] == "failed" and code == 1
    assert "failed   list.records" in err and "1 failed" in err
    assert "failed   " not in out


def test_a_secret_typed_on_the_command_line_is_code_2(live):
    code, _, err = live("--set", f"token={TOKEN}")
    assert code == 2 and "Don't put the secret" in err and TOKEN not in err


@pytest.mark.parametrize("words", [
    ("--account", "lab"), ("--set", "token=$X"), ("--expect-servers", "1"),
    ("--try-wrong-credential",),
])
def test_options_of_live_without_it_are_code_2(tmp_path, capsys, words):
    parser = argparse.ArgumentParser()
    add_connector_parser(parser.add_subparsers(dest="subcommand"))
    args = parser.parse_args(["connector", "test", str(tmp_path), *words])
    assert handle_connector_command(args) == 2
    assert "go with --live" in capsys.readouterr().err


def test_a_secret_of_a_real_account_is_named_not_shown(live):
    code, out, _ = live("--only", "secret.fields", fault="leak_name")
    assert code == 1
    assert "         The API token is in the tags of a server." in out.splitlines()
    assert TOKEN not in out
