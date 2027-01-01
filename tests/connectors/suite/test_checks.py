"""Every check, against a connector that passes it and one that fails it."""

from __future__ import annotations

import asyncio
import base64
import os
from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from servonaut.connectors.suite import bench as bench_module
from servonaut.connectors.suite.bench import default_limits
from servonaut.connectors.suite.checks import CHECKS, errors, ids, listing, power, secrets
from servonaut.connectors.suite.checks.base import FAKE
from servonaut.connectors.suite.project import find_project
from servonaut.connectors.suite.runner import run_checks
from servonaut.connectors.suite.stand import Stand

from .projects import TOKEN, Sloppy

NAMES = [check.name for check in CHECKS if FAKE in check.modes]


def run(project: Sloppy, *only: str):
    report = asyncio.run(run_checks(project.folder, only=only))
    assert not report.error, report.error
    return {item.name: item for item in report.results}


def one(project: Sloppy, name: str):
    return run(project, name)[name]


def test_a_good_connector_passes_every_check(tmp_path, short_waits):
    results = run(Sloppy(tmp_path))
    assert list(results) == NAMES
    assert {name: item.status for name, item in results.items()} == dict.fromkeys(NAMES, "passed")


@pytest.mark.parametrize("fault, name, message", [
    ("version", "start.describe",
     "It describes itself as version 9.9.9; connector.toml says 1.0.0."),
    ("capabilities", "start.describe",
     "It describes the capabilities list, tools; connector.toml says list, power.start, "
     "power.stop, state, tools."),
    ("family", "start.describe", "Sloppy says it is another connector."),
    ("extra_tool", "start.tools",
     "It offers the tool wipe, which connector.toml does not list. Agents will not get it."),
    ("no_tool", "start.tools", "connector.toml lists the tool resize, which it does not offer."),
    ("schema", "start.tools", "A tool declares an output schema."),
    ("junk", "start.stdout",
     "It wrote 2 lines to standard output that are not MCP messages."),
    ("optional", "start.optional",
     "With the optional setting zone not set, listing failed."),
    ("shared", "process.twice",
     "Two copies ran at the same time and one failed afterwards: RuntimeError"),
    ("drop_page", "list.all-servers",
     "The provider has 1203 servers and the connector listed 200. Missing, for example: "
     "1200, 1201, 1202. A further page of the provider's list was probably not fetched."),
    ("twice_listed", "list.once", "The server 1000 is listed twice."),
    ("big_page", "list.pages",
     "One answer held 1203 servers. At most 500 are allowed; give the rest with "
     "`next_cursor`."),
    ("cursor_repeat", "list.pages", "A page cursor was used twice."),
    ("no_complete", "list.complete-stated",
     'A page of the server list has no "complete" that is true or false.'),
    ("partial", "list.partial-is-said",
     "The provider failed while the servers were listed, but the connector answered "
     '"complete" with 200 of 1203. The app would then forget the missing servers. Fail '
     'the listing, or answer "complete": false with a problem.'),
    ("part_lost", "list.part-fails",
     "The region part-a failed and the connector lost the servers of the other regions "
     "as well. List each part separately."),
    ("bad_record", "list.records",
     "The app would leave out the server 1000: Not listed because its public_ip is not "
     "valid."),
    ("chatty", "list.quiet", None),
    ("name_id", "list.ids-stable",
     "The server named web-0 had the id web-0 and, after it was renamed, web-0-renamed. "
     "An id must never change: keys, notes and memory are stored under it. Use the "
     "provider's permanent id."),
    ("local_id", "list.ids-accounts",
     "Two accounts both have a server with the id 1000. Make the id unique, for example "
     "with the project in front."),
    ("active", "list.states",
     'The state "active" is not one of: running, stopped, pending, shutting-down, '
     "terminated, unknown."),
    ("wrong_state", "list.states",
     '1001 is stopped at the provider; the connector says "running".\n'
     '1007 is stopped at the provider; the connector says "running".'),
    ("state_differs", "state.matches",
     "Asked for 1000, the connector says terminated; the listing said running."),
    ("unknown_id", "state.unknown-id",
     "Asked for a server that does not exist, it answered unknown. Answer not_found."),
    ("dead_check", "error.good-status",
     "The provider refused with status 200, and the connector answered the refused "
     "listing with a list."),
    ("unchecked_change", "error.good-status",
     'The provider refused with status 200, and the connector answered "accepted" to start.'),
    ("stays", "process.ends",
     "It was still running 2 s after the app closed the connection."),
])
def test_a_fault_fails_its_check(tmp_path, fault, name, message):
    result = one(Sloppy(tmp_path, fault), name)
    assert result.status == "failed", result.message
    if message is None:  # the count depends on where the app stopped it
        assert result.message.startswith("It sent ")
        assert result.message.endswith("Above 600 a minute the app stops the connector.")
    else:
        assert result.message == message
    assert result.why and result.fix


def test_an_optional_setting_the_stand_in_gives_is_named(tmp_path):
    project = Sloppy(tmp_path, "optional")
    fake = project.folder / "tests" / "fake_api.py"
    project.fake(fake.read_text().replace(
        '{"SLOPPY_TOKEN": TOKEN}', '{"SLOPPY_TOKEN": TOKEN, "SLOPPY_ZONE": "z1"}',
    ))
    result = one(project, "start.optional")
    assert result.message == "With the optional setting zone not set, listing failed."


def test_a_listing_that_always_fails_is_not_blamed_on_a_setting(tmp_path):
    result = one(Sloppy(tmp_path, "broken_listing"), "start.optional")
    assert (result.status, result.message) == (
        "skipped", "Listing fails with the optional settings set, too.",
    )


def test_a_connector_that_does_not_start(tmp_path):
    project = Sloppy(tmp_path, "exit")
    results = run(project)
    python = project.folder / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    assert results["start.runs"].message == (
        f"The connector did not start. The app starts it as `{python} -I -X utf8 -u -B "
        "-m sloppy` in an empty folder with only its declared settings. Its last lines: "
        "missing a library: acme-sdk"
    )
    skipped = NAMES[NAMES.index("start.runs") + 1:]
    assert len(skipped) > 20
    assert {results[name].status for name in skipped} == {"skipped"}


_GIVES_UP = (
    "The provider did not answer and the connector was still waiting after 4 s, when the "
    "app gives up. Put a time limit on every request."
)
_SAID = 'The provider said "come back in 60 seconds". The connector answered '


@pytest.fixture
def short_waits(monkeypatch):
    """The checks' waits, made short for a stand-in and a connector that are quick."""
    monkeypatch.setattr(errors, "_patience", lambda bench: 4.0)
    monkeypatch.setattr(power, "_SLOW_SECONDS", 3.0)


@pytest.mark.parametrize("fault, name, message", [
    ("retry_power", "power.once",
     "For one call the provider got the start request 2 times. Never repeat a request "
     "that changes something: a second reboot is a second outage."),
    ("power_lies", "power.effect",
     'The connector answered "accepted", but the provider got no request to start 1000.'),
    ("accept_refused", "power.refused",
     'The provider refused, and the connector answered "accepted". Answer conflict with '
     "a short sentence."),
    ("does_reboot", "power.undeclared",
     "connector.toml does not declare power.reboot, but the connector rebooted 1000."),
    ("401_internal", "error.credentials",
     "With a wrong credential it answered internal. Answer auth_failed, so that the "
     "user is asked to sign in again."),
    ("403_auth", "error.forbidden",
     "The provider said the credential may not do this (403); the connector answered "
     "auth_failed."),
    ("down_internal", "error.down",
     "The provider was down; the connector answered internal. Answer "
     "provider_unavailable, so that the app tries again soon."),
    ("no_timeout", "error.hangs", _GIVES_UP),
    ("endless_listing", "error.hangs", _GIVES_UP),
    ("empty_ok", "error.garbage",
     "The provider sent something that is not JSON, and the connector answered with an "
     "empty, complete list."),
    ("bad_shape", "error.shape",
     'A failure must be a normal answer with isError and {"error": {"code", '
     '"message"}}. This one had no error object.'),
    ("no_wait", "limit.reported", _SAID + "rate_limited without retry_after_seconds."),
    ("forgetful", "limit.respected",
     "The connector asked the provider 1 more times before the time it was told to wait."),
    ("hammer", "limit.calm",
     'One call made 6 requests while the provider kept saying "too many".'),
    ("leak_errors", "secret.errors",
     "The API token is in an error message."),
    ("leak_stderr", "secret.errors", "The API token is in the error output."),
    ("leak_name", "secret.fields", "The API token is in the tags of a server."),
    ("follows", "secret.redirect",
     "The provider redirected to another address and the connector sent the credential "
     "there."),
    ("other_host", "hosts.declared",
     "It contacts stats.example.net, which connector.toml does not list under hosts."),
])
def test_a_wrong_answer_to_a_fault_fails_its_check(tmp_path, short_waits, fault, name, message):
    result = one(Sloppy(tmp_path, fault), name)
    assert (result.status, result.message) == ("failed", message)
    assert "made-up-token" not in str(result)


def test_a_credential_in_the_address_is_a_warning(tmp_path):
    result = one(Sloppy(tmp_path, "in_query"), "secret.address")
    assert result.status == "warning"
    assert result.message.startswith("The credential is sent in the address")


@pytest.mark.parametrize("fault, name", [
    ("retry_power", "power.once"),
    ("leak_errors", "secret.errors"),
    ("forgetful", "limit.respected"),
])
def test_one_wrong_answer_fails_one_check(tmp_path, short_waits, fault, name):
    report = asyncio.run(run_checks(Sloppy(tmp_path, fault).folder))
    assert not report.error, report.error
    assert [item.name for item in report.results if item.status == "failed"] == [name]
    assert "made-up-token" not in "\n".join(report.lines()) + str(report.data())


def test_a_check_ends_only_when_the_stand_in_is_done(tmp_path, short_waits, monkeypatch):
    """A request the connector gave up on must not act in the next check's world."""
    running, reset = [], Stand.reset

    def noted(stand):
        sent = [item for item in stand.record() if item["method"] != "GET"]
        running.append(len(sent) - len(stand.actions()))
        reset(stand)

    monkeypatch.setattr(Stand, "reset", noted)
    assert one(Sloppy(tmp_path), "power.once").status == "passed"
    assert running and not any(running)


def test_only_the_action_that_was_asked_for_counts_as_undeclared(tmp_path, monkeypatch):
    late = [{"id": "1000", "action": "start"}, {"id": "1001", "action": "reboot"}]
    monkeypatch.setattr(Stand, "actions", lambda stand: late)
    assert one(Sloppy(tmp_path), "power.undeclared").status == "passed"


def test_a_slow_first_answer_is_a_warning(tmp_path):
    result = one(Sloppy(tmp_path, "slow"), "start.time")
    assert result.status == "warning"
    assert result.message.startswith("The first answer took 5.")


def test_a_file_written_into_the_package_is_found(tmp_path):
    result = one(Sloppy(tmp_path, "writes"), "process.package")
    assert result.message == "It wrote cache.json into its own package folder."


@pytest.mark.skipif(os.name == "nt", reason="the app's job object ends children on Windows")
def test_a_program_left_behind_is_found(tmp_path):
    result = one(Sloppy(tmp_path, "child"), "process.ends")
    assert result.message == "A program it had started was still running after it ended."


@pytest.mark.parametrize("name, change, message", [
    ("package.layout", "no_main", "There is no __main__.py next to connector.toml in {package}."),
    ("package.manifest", ('version = "1.0.0"', 'version = "one"'),
     "The field 'version' in connector.toml is missing or wrong."),
    ("package.names", ('module = "sloppy"', 'module = "other"'),
     "connector.toml names the module other and the package is sloppy."),
    ("package.names", "project", "The project is called tidy-cloud and the package sloppy."),
    ("package.version", "version",
     "pyproject.toml says version 1.0.1 and connector.toml says 1.0.0."),
    ("package.title", ('title = "Sloppy"', 'title = "Sloppy Official"'),
     "The title 'Sloppy Official' claims a review or an origin it does not have."),
])
def test_a_wrong_package_fails_before_anything_runs(tmp_path, name, change, message):
    project = Sloppy(tmp_path)
    assert one(project, name).status == "passed"
    if change == "no_main":
        (project.package / "__main__.py").unlink()
    elif change == "project":
        project.write(project.folder / "pyproject.toml", '[project]\nname = "tidy-cloud"\n')
    elif change == "version":
        project.write(
            project.folder / "pyproject.toml",
            '[project]\nname = "sloppy"\nversion = "1.0.1"\n',
        )
    else:
        project.manifest(*change)
    result = one(project, name)
    assert (result.status, result.message) == ("failed", message.format(package=project.package))
    assert project.started() == []


@pytest.mark.parametrize("fault, name", [
    ("drop_page", "list.all-servers"),
    ("name_id", "list.ids-stable"),
    ("active", "list.states"),
])
def test_one_mistake_fails_one_check(tmp_path, fault, name):
    results = run(Sloppy(tmp_path, fault))
    assert [key for key, item in results.items() if item.status == "failed"] == [name]


@pytest.mark.parametrize("fault, name, message", [
    ("odd_id", "list.ids-plain",
     "The id srv:1000 holds characters outside A-Z a-z 0-9 . _ -, or is too long. The "
     "app will show a hash instead."),
    ("no_address", "list.addresses",
     "No server has an address, so Servonaut can't connect to any of them over SSH."),
])
def test_what_is_only_a_warning(tmp_path, fault, name, message):
    result = one(Sloppy(tmp_path, fault), name)
    assert (result.status, result.message) == ("warning", message)


def test_a_listing_that_is_too_large(tmp_path):
    limits = replace(default_limits(), max_listing_bytes=200_000)
    report = asyncio.run(run_checks(
        Sloppy(tmp_path, "huge").folder, only=["list.size"], limits=limits,
    ))
    (result,) = report.results
    assert result.status == "failed"
    assert result.message == (
        "The listing of 1203 servers is larger than 0.2 MB. Leave out what Servonaut "
        "has no field for."
    )


def test_a_stand_in_without_the_control_address(command_free_fake):
    report = asyncio.run(run_checks(command_free_fake, only=["list.all-servers"]))
    assert report.exit_code == 2
    assert "does not answer /__kit__/" in report.error


@pytest.fixture
def command_free_fake(tmp_path):
    project = Sloppy(tmp_path)
    fake = project.folder / "tests" / "fake_api.py"
    project.fake(fake.read_text().replace('"/__kit__/"', '"/other/"'))
    return project.folder


def test_a_listing_that_fails_is_said_once(tmp_path):
    results = run(Sloppy(tmp_path, "broken_listing"))
    assert results["list.all-servers"].message == "Listing 0 servers failed: RuntimeError"


def test_a_secret_is_not_shown(tmp_path):
    report = asyncio.run(run_checks(Sloppy(tmp_path, "leak").folder, only=["start.runs"]))
    said = "\n".join(report.lines()) + str(report.data())
    assert "missing a library" in said and "<redacted>" in said
    assert "made-up-token" not in said and "bWFkZS11cC10b2tlbi" not in said


@pytest.mark.parametrize("fault, cause", [
    ("big_page", "list.pages"), ("cursor_repeat", "list.pages"),
    ("chatty", "list.quiet"), ("huge", "list.size"),
])
def test_a_stopped_listing_points_to_the_check_that_says_why(tmp_path, fault, cause):
    limits = default_limits()
    if fault == "huge":
        limits = replace(limits, max_listing_bytes=200_000)
    report = asyncio.run(run_checks(
        Sloppy(tmp_path, fault).folder, only=["list.all-servers"], limits=limits,
    ))
    (result,) = report.results
    assert result.message == f"Listing 1203 servers failed. See {cause}."


@pytest.mark.parametrize("change, message", [
    (("api.example.net", "api.sloppy.test"),
     "The host api.sloppy.test in connector.toml is a made-up one (.test)."),
    (("https://example.net/sloppy", "https://example.com/sloppy"),
     "source in connector.toml is still at example.com."),
    ("evidence", "docs/evidence.md still has rows whose source is made up."),
])
def test_what_is_left_of_the_template_is_a_warning(tmp_path, change, message):
    project = Sloppy(tmp_path)
    evidence = project.folder / "docs" / "evidence.md"
    evidence.parent.mkdir()
    evidence.write_text("A made up intro.\n| Claim | the API reference |\n", encoding="utf-8")
    assert one(project, "package.placeholders").status == "passed"
    if change == "evidence":
        evidence.write_text("| Claim | Made up | |\n", encoding="utf-8")
    else:
        project.manifest(*change)
    result = one(project, "package.placeholders")
    assert (result.status, result.message) == ("warning", message)
    assert project.started() == []


@pytest.mark.parametrize("line", [
    "made-up-helper @ file:///tmp/helper",
    "made-up-helper @ git+https://example.net/helper.git",
])
def test_a_dependency_from_a_path_or_an_address_is_a_warning(tmp_path, line):
    project = Sloppy(tmp_path)
    project.write(
        project.folder / "pyproject.toml",
        f'[project]\nname = "sloppy"\nversion = "1.0.0"\ndependencies = ["{line}"]\n',
    )
    result = one(project, "package.placeholders")
    assert (result.status, result.message) == ("warning", (
        "The dependency made-up-helper in pyproject.toml comes from a path or an "
        "address. Give its version on PyPI."
    ))


@pytest.mark.parametrize("table", ['dynamic = ["version"]', ""])
def test_a_version_that_comes_from_elsewhere_is_not_compared(tmp_path, table):
    project = Sloppy(tmp_path)
    project.write(project.folder / "pyproject.toml", f'[project]\nname = "sloppy"\n{table}\n')
    result = one(project, "package.version")
    assert (result.status, result.message) == (
        "skipped", "pyproject.toml gives no version itself, so none can be compared.",
    )


def test_the_manifest_remedy_gives_the_address_of_the_rules(tmp_path):
    project = Sloppy(tmp_path)
    project.manifest('version = "1.0.0"', 'version = "one"')
    fix = one(project, "package.manifest").fix
    assert fix.endswith("/docs/connectors/2-write-a-connector.md#connectortoml-the-rule-of-every-field")
    assert fix.split()[-1].startswith("https://")


@pytest.mark.parametrize("fault, name, blocker", [
    ("exit", "list.states", "start.runs"),
    ("exit", "process.ends", "start.runs"),
    ("exit", "start.describe", "start.runs"),
])
def test_a_check_asked_for_that_cannot_run_is_not_a_pass(tmp_path, fault, name, blocker):
    report = asyncio.run(run_checks(Sloppy(tmp_path, fault).folder, only=[name]))
    (result,) = report.results
    assert (result.status, result.message) == ("skipped", f"Not run: {blocker} fails first.")
    assert (report.result, report.exit_code) == ("not_run", 2)


def test_a_broken_manifest_blocks_what_is_asked_for(tmp_path):
    project = Sloppy(tmp_path)
    project.manifest('version = "1.0.0"', 'version = "one"')
    report = asyncio.run(run_checks(project.folder, only=["start.runs"]))
    assert report.results[0].message == "Not run: package.manifest fails first."
    assert report.exit_code == 2


def test_the_check_that_fails_is_still_a_failure_when_asked_for(tmp_path):
    report = asyncio.run(run_checks(Sloppy(tmp_path, "exit").folder, only=["start.runs"]))
    assert (report.result, report.exit_code) == ("failed", 1)


def test_a_skip_for_a_reason_of_its_own_still_passes(tmp_path):
    project = Sloppy(tmp_path)
    project.write(project.folder / "pyproject.toml", '[project]\nname = "sloppy"\n')
    report = asyncio.run(run_checks(project.folder, only=["package.version"]))
    assert (report.results[0].status, report.exit_code) == ("skipped", 0)


def test_a_provider_that_documents_no_waiting_time_needs_the_code_only(tmp_path, short_waits):
    project = Sloppy(tmp_path)
    fake = (project.folder / "tests" / "fake_api.py").read_text(encoding="utf-8")
    fake = fake.replace('{"Retry-After": str(fault["seconds"])}', "{}")
    project.fake(fake.replace('"parts": list(PARTS),', '"parts": list(PARTS), "limit_says_wait": False,'))
    report = asyncio.run(run_checks(project.folder, only=["limit.reported", "limit.respected"]))
    reported, respected = report.results
    assert (reported.status, respected.status) == ("passed", "skipped")
    assert "documents no waiting time: only the code" in reported.message
    assert "only the code was checked" in "\n".join(report.lines())


@pytest.mark.parametrize("fault", ["good", "403_auth"])
def test_a_provider_that_refuses_a_wrong_key_with_403(tmp_path, short_waits, fault):
    project = Sloppy(tmp_path, fault)
    fake = (project.folder / "tests" / "fake_api.py").read_text(encoding="utf-8")
    fake = fake.replace('"unauthorized": 401', '"unauthorized": 403')
    project.fake(fake.replace('"parts": list(PARTS),', '"parts": list(PARTS), "refused_status": 403,'))
    results = run(project, "error.credentials")
    results.update(run(project, "error.forbidden"))
    assert [item.status for item in results.values()] == ["passed", "passed"]


@pytest.mark.parametrize("fault", ["token", "rpc"])
@pytest.mark.parametrize("name", ["power.once", "power.effect", "power.refused"])
def test_other_posts_are_not_power_requests(tmp_path, short_waits, fault, name):
    result = one(Sloppy(tmp_path, fault), name)
    assert result.status == "passed", result.message


def test_a_repeated_action_is_counted_behind_a_token_request(tmp_path, short_waits):
    result = one(Sloppy(tmp_path, "token_retry"), "power.once")
    assert (result.status, result.message) == ("failed", (
        "For one call the provider got the start request 2 times. Never repeat a "
        "request that changes something: a second reboot is a second outage."
    ))


class _Record:
    """A stand-in whose record changes once it was asked a number of times."""

    def __init__(self, before, after, asked: int = 3):
        self.before, self.after, self.left = before, after, asked

    def record(self):
        self.left -= 1
        return self.before if self.left > 0 else self.after

    def actions(self):
        return []


def _post(**more):
    return {"method": "POST", **more}


@pytest.mark.parametrize("before, after, waits", [
    ([_post(status=200), {"method": "GET", "status": None}], [], False),
    ([_post(status=None)], [_post(status=202)], True),
    ([_post()], [], True),  # no "status" in the record: wait for the action
])
def test_the_wait_is_for_requests_not_yet_answered(monkeypatch, before, after, waits):
    monkeypatch.setattr(power, "_SETTLE_SECONDS", 0.3)
    stand = _Record(before, after)
    asyncio.run(power._settled(stand, 0))
    assert (stand.left <= 0) is waits


def test_a_provider_that_hangs_taken_for_an_empty_list(tmp_path, short_waits):
    result = one(Sloppy(tmp_path, "empty_on_timeout"), "error.hangs")
    assert (result.status, result.message) == ("failed", (
        "The provider did not answer in time, and the connector answered with an empty, "
        "complete list. The app would forget every server that is not in it."
    ))


_HIDDEN = [(
    '"state": words.get(item["state"], item["state"]), "public_ip": item["public_ip"],',
    '"state": words.get(item["state"], item["state"]), "private_ip": item["public_ip"],',
), (
    '"name": item["name"],', '"name": item["name"] + " (" + item["part"] + ")",',
)]


@pytest.mark.parametrize("name", ["list.ids-stable", "list.states"])
def test_servers_that_can_not_be_matched_are_not_a_pass(tmp_path, name):
    project = Sloppy(tmp_path, "name_id")
    code = project.package / "__init__.py"
    text = code.read_text(encoding="utf-8")
    for old, new in _HIDDEN:
        assert old in text
        text = text.replace(old, new)
    project.write(code, text)
    result = one(project, name)
    assert (result.status, result.message) == ("skipped", (
        "The stand-in's servers could not be matched with the listed ones by name, "
        "address or host name, so nothing was compared. Give each listed server the "
        "provider's name or one of its addresses."
    ))


@pytest.mark.parametrize("field", ["name", "public_ip", "private_ip", "hostname"])
def test_a_server_is_matched_by_what_it_shares_with_the_stand_in(field):
    server = {"name": "web-1", "public_ip": "10.0.0.1", "private_ip": "192.168.0.1",
              "hostname": "web-1.internal"}
    entry = {field: server[field]}
    assert listing.matching([entry], server) == entry
    assert listing.matching([{}], {"name": "web-1"}) is None


# Its base64 holds "+", so that the URL-safe form differs.
_ODD = "made-up~??>> token"


@pytest.mark.parametrize("form", [
    base64.urlsafe_b64encode(_ODD.encode()).decode(), _ODD.encode().hex(),
    quote(_ODD, safe=""),
], ids=["url-safe base64", "hex", "url-encoded"])
def test_a_secret_is_found_in_every_form(form):
    searched = SimpleNamespace(secret_forms={"API token": set(bench_module._forms(_ODD))})
    assert secrets._in(searched, f"the provider said {form}") == ["API token"]


def test_a_run_against_the_stand_in_passes_no_proxy_on(tmp_path):
    assert not bench_module.Bench(find_project(Sloppy(tmp_path).folder)).limits.pass_proxy_settings


def test_a_server_repeated_at_every_page_is_found_in_the_long_list(tmp_path):
    result = one(Sloppy(tmp_path, "repeat_at_page"), "list.once")
    assert result.status == "failed", result.message
    assert result.message.startswith("The server 1198 is listed twice.") or (
        "is listed twice." in result.message
    )


def test_the_time_of_the_first_answer_is_not_the_time_of_the_listing(tmp_path):
    result = one(Sloppy(tmp_path, "slow_list"), "start.time")
    assert result.status == "passed", result.message


@pytest.mark.parametrize("fault", ["leak_basic", "leak_pair"])
def test_a_secret_inside_a_basic_pair_is_found_and_hidden(tmp_path, short_waits, fault):
    project = Sloppy(tmp_path, fault)
    fake = project.folder / "tests" / "fake_api.py"
    project.fake(fake.read_text(encoding="utf-8").replace(
        '{"SLOPPY_TOKEN": token}', '{"SLOPPY_TOKEN": token, "SLOPPY_ZONE": "zone-a"}',
    ))
    report = asyncio.run(run_checks(project.folder, only=["secret.errors", "error.down"]))
    said = "\n".join(report.lines()) + str(report.data())
    results = {item.name: item for item in report.results}
    assert results["secret.errors"].message == "The API token is in an error message."
    assert "bWFkZS11cC10b2tlbi" not in said
    for user in ("someone", "zone-a"):
        assert base64.b64encode(f"{user}:{TOKEN}".encode()).decode() not in said


def test_a_basic_value_with_an_unknown_user_is_hidden(tmp_path):
    pair = base64.b64encode(b"someone:made-up-secret-0123").decode()
    hidden = bench_module._without_basic(f"sent Basic {pair} and Basic bm90aGluZw==", {"made-up-secret-0123"})
    assert hidden == "sent Basic <redacted> and Basic bm90aGluZw=="


@pytest.mark.parametrize("text", [
    "The address 10.0.0.1 and the names are made up.\n",
    "| A server's address | /reference, the values are made up examples of our own | |\n",
])
def test_saying_which_values_are_examples_is_no_placeholder(tmp_path, text):
    project = Sloppy(tmp_path)
    (project.folder / "docs").mkdir()
    (project.folder / "docs" / "evidence.md").write_text(text, encoding="utf-8")
    assert one(project, "package.placeholders").status == "passed"


def test_a_changed_id_is_seen_when_the_server_can_not_be_matched_again(tmp_path):
    """Matched by its name only, and a longer name is shown cut off."""
    project = Sloppy(tmp_path, "name_id")
    code = project.package / "__init__.py"
    text = code.read_text(encoding="utf-8")
    for old, new in (_HIDDEN[0], ('"name": item["name"],', '"name": item["name"][:7],')):
        assert old in text
        text = text.replace(old, new)
    project.write(code, text)
    result = one(project, "list.ids-stable")
    assert result.status == "failed", result.message
    assert result.message.startswith(
        "After it was renamed, the id web-0 is gone and the id web-0-renamed is listed "
        "instead."
    )


@pytest.mark.parametrize("then, now, gone_and_new", [
    (["1", "2"], ["2", "1"], False), (["1", "2"], ["1"], False),
    (["1"], ["1", "2"], False), (["1", "2"], ["1", "3"], True),
])
def test_only_an_id_replaced_by_another_counts_as_changed(then, now, gone_and_new):
    before, after = ([{"id": item} for item in ids_of] for ids_of in (then, now))
    message = ids._replaced(SimpleNamespace(clean=lambda value, _: value),
                            SimpleNamespace(entries=before), SimpleNamespace(entries=after),
                            "after a restart")
    assert bool(message) is gone_and_new
