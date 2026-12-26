"""The command and environment of one account's connector process."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import venv
from dataclasses import replace
from pathlib import Path

import pytest

from servonaut.config.schema import AppConfig, ConnectorAccount
from servonaut.connectors.launch import LaunchError, build_spec
from servonaut.connectors.limits import limits_from
from servonaut.connectors.manifest import Manifest, Setting
from servonaut.connectors.store import ConnectorStore, Record
from servonaut.connectors.transport import ProcessInfo, open_transport

_LIMITS = limits_from(AppConfig())
_UID = "0123456789abcdef0123456789abcdef"
_TOKEN = "made-up-token"
_PROXY = "http://someone:made%20up@10.0.0.9:3128"  # leak-guard:allow, a made-up address

_SETTINGS = (
    Setting("api", "API address", "url", "EXAMPLE_API", required=True),
    Setting("token", "API token", "secret", "EXAMPLE_TOKEN", required=True),
    Setting("note", "Note", "text", "EXAMPLE_NOTE"),
    Setting("region", "Region", "choice", "EXAMPLE_REGION", choices=("north", "south")),
    Setting("projects", "Projects", "list", "EXAMPLE_PROJECTS"),
    Setting("stopped", "Include stopped", "bool", "EXAMPLE_STOPPED"),
    Setting("ca", "CA file", "file", "EXAMPLE_CA"),
)


# A program that is not the app's own Python; it is only named, never run.
_OTHER_PYTHON = shutil.which("cmd" if os.name == "nt" else "sh")


def _manifest(**changes) -> Manifest:
    values = {
        "contract": 1, "id": "acme/examplecloud", "family": "examplecloud",
        "title": "ExampleCloud", "version": "1.0.0", "summary": "An example.",
        "license": "MIT", "source": "https://example.test/x",
        "capabilities": frozenset({"list", "state"}), "python_requires": ">=3.10",
        "module": "example_connector", "settings": _SETTINGS, "tools": (),
        "hosts": ("{api}", "status.example.test"), "sha256": "a" * 64,
    }
    return Manifest(**{**values, **changes})


def _record(**changes) -> Record:
    values = {
        "family": "examplecloud", "id": "acme/examplecloud", "title": "ExampleCloud",
        "version": "1.0.0", "origin": "folder", "path": "/srv/examplecloud",
        "python": _OTHER_PYTHON, "module": "example_connector",
        "manifest_sha256": "a" * 64, "added_at": "2026-01-01T00:00:00Z",
    }
    return Record(**{**values, **changes})


def _account(**changes) -> ConnectorAccount:
    values = {
        "uid": _UID, "label": "lab",
        "settings": {
            "api": "https://api.example.test:8443/v1", "note": "plain $HOME",
            "region": "north", "projects": ["web", "shop"], "stopped": False,
        },
        "secrets": {"token": _TOKEN},
        "paths": {"ca": "/srv/ca.pem"},
    }
    return ConnectorAccount(**{**values, **changes})


def _spec(tmp_path, account=None, parent=None, *, limits=_LIMITS, os_name="posix",
          record=None, manifest=None):
    return build_spec(
        record or _record(), manifest or _manifest(), account or _account(),
        limits, parent or {}, tmp_path / "home", os_name=os_name,
    )


def _refused(tmp_path, code: str, **kwargs) -> str:
    with pytest.raises(LaunchError) as caught:
        _spec(tmp_path, **kwargs)
    assert caught.value.code == code
    return str(caught.value)


# The app's environment as a test stands in for it: much that must not travel.
_PARENT = {
    "PATH": "/made/up/bin", "HOME": "/srv/real-home", "USER": "someone",
    "LANG": "en_GB.UTF-8", "LC_CTYPE": "C.UTF-8", "TMPDIR": "/made/up/tmp",
    "SSH_AUTH_SOCK": "/made/up/agent", "AWS_ACCESS_KEY_ID": "made-up",
    "AWS_PROFILE": "made-up", "BW_SESSION": "made-up", "PYTHONPATH": "/made/up",
    "SERVONAUT_API_URL": "https://example.test", "LD_PRELOAD": "/made/up.so",
    "EXAMPLE_TOKEN": "of-another-account", "OTHER_MARKER": "marker",
}

_EXPECTED_KEYS = {
    "PATH", "HOME", "TMPDIR", "LANG", "LC_CTYPE", "EXAMPLE_API", "EXAMPLE_TOKEN",
    "EXAMPLE_NOTE", "EXAMPLE_REGION", "EXAMPLE_PROJECTS", "EXAMPLE_STOPPED", "EXAMPLE_CA",
}


# -- command and environment -----------------------------------------------


def test_the_command_comes_from_the_record(tmp_path):
    spec = _spec(tmp_path)
    assert spec.argv == (
        _OTHER_PYTHON, "-I", "-X", "utf8", "-u", "-B", "-m", "example_connector",
    )
    assert spec.cwd == tmp_path / "home"
    assert (spec.family, spec.account, spec.uid) == ("examplecloud", "lab", _UID)
    assert spec.notices == ()


def test_the_environment_holds_the_listed_keys_only(tmp_path):
    env = _spec(tmp_path, parent=_PARENT).env
    home = tmp_path / "home"
    assert set(env) == _EXPECTED_KEYS
    assert env["PATH"] == os.defpath
    assert (env["HOME"], env["TMPDIR"]) == (str(home), str(home / "tmp"))
    assert env["EXAMPLE_TOKEN"] == _TOKEN
    assert env["EXAMPLE_NOTE"] == "plain $HOME", "only a secret is a reference"
    assert json.loads(env["EXAMPLE_PROJECTS"]) == ["web", "shop"]
    assert env["EXAMPLE_STOPPED"] == "false"
    assert env["EXAMPLE_CA"] == "/srv/ca.pem"


def test_another_accounts_values_never_travel(tmp_path):
    other = _account(label="other", secrets={"token": "other-token"},
                     settings={"api": "https://other.example.test"})
    first, second = _spec(tmp_path), _spec(tmp_path, other)
    assert "other-token" not in json.dumps(dict(first.env))
    assert _TOKEN not in json.dumps(dict(second.env))
    assert "EXAMPLE_NOTE" not in second.env


def test_undeclared_values_are_not_passed_on(tmp_path):
    account = _account()
    account.settings["extra"] = "extra-value"
    account.secrets["old"] = "old-token"
    spec = _spec(tmp_path, account)
    assert not {"extra-value", "old-token"} & set(spec.env.values())
    assert "old-token" in spec.secrets


def test_an_optional_setting_without_a_value_is_left_out(tmp_path):
    account = _account(settings={"api": "https://api.example.test", "note": "",
                                 "projects": []}, paths={})
    env = _spec(tmp_path, account).env
    assert {k for k in env if k.startswith("EXAMPLE_")} == {"EXAMPLE_API", "EXAMPLE_TOKEN"}


def test_windows_environment(tmp_path):
    parent = {**_PARENT, "SYSTEMROOT": r"D:\Win", "COMSPEC": "cmd", "USERNAME": "someone",
              "HTTPS_PROXY": "http://10.0.0.9:3128"}
    env = _spec(tmp_path, parent=parent, os_name="nt").env
    home = tmp_path / "home"
    assert env["PATH"] == r"D:\Win\System32;D:\Win"
    assert env["USERPROFILE"] == str(home)
    assert env["TEMP"] == env["TMP"] == str(home / "tmp")
    assert env["HOMEDRIVE"] + env["HOMEPATH"] == str(home)
    assert env["APPDATA"] == str(home / "AppData" / "Roaming")
    assert env["USERNAME"] == "someone" and env["COMSPEC"] == "cmd"
    assert "https_proxy" not in env and "AWS_PROFILE" not in env


# -- secrets ----------------------------------------------------------------


@pytest.mark.parametrize("kind", ["variable", "file"])
def test_a_secret_reference_is_read(tmp_path, monkeypatch, kind):
    stored = tmp_path / "token"
    stored.write_text("from-outside\n")
    monkeypatch.setenv("MADE_UP_REFERENCE", "from-outside")
    reference = "$MADE_UP_REFERENCE" if kind == "variable" else f"file:{stored}"
    spec = _spec(tmp_path, _account(secrets={"token": reference}))
    assert spec.env["EXAMPLE_TOKEN"] == "from-outside"
    assert spec.secrets == ("from-outside",)


def test_secrets_stay_out_of_the_command_and_the_repr(tmp_path):
    spec = _spec(tmp_path, parent={"HTTPS_PROXY": _PROXY},
                 account=_account(allow_proxy_password=True))
    text = f"{spec.argv} {spec.cwd} {spec!r} {spec.notices}"
    assert _TOKEN not in text and "made%20up" not in text


@pytest.mark.parametrize("secrets", [
    {}, {"token": ""}, {"token": "$MADE_UP_UNSET"}, {"token": "file:/made/up/missing"},
])
def test_a_required_secret_that_is_not_there(tmp_path, monkeypatch, secrets):
    monkeypatch.delenv("MADE_UP_UNSET", raising=False)
    message = _refused(tmp_path, "setting_invalid", account=_account(secrets=secrets))
    assert "API token" in message and "'lab'" in message


@pytest.mark.parametrize("key,value", [
    ("note", 7), pytest.param("note", "x" * 3000, id="note-too-long"), ("note", "a\0b"),
    ("region", "west-made-up"),
    ("projects", "web"), ("projects", ["a"] * 65), ("projects", [1]),
    ("projects", ["x" * 3000]), ("stopped", "made-up-yes"),
])
def test_a_value_that_can_not_be_passed_on(tmp_path, key, value):
    account = _account()
    account.settings[key] = value
    message = _refused(tmp_path, "setting_invalid", account=account)
    for part in ("made-up", "xxx", _TOKEN):
        assert part not in message


def test_an_unreadable_secret_file_is_not_named_in_the_error(tmp_path):
    binary = tmp_path / "made-up-name"
    binary.write_bytes(b"\xff\xfe\x81")  # no text in UTF-8 nor in cp1252
    account = _account(secrets={"token": f"file:{binary}"})
    message = _refused(tmp_path, "setting_invalid", account=account)
    assert "made-up-name" not in message


def test_a_file_setting_is_a_full_path(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", "/srv/me")
    monkeypatch.setenv("USERPROFILE", "/srv/me")  # what Windows expands "~" to
    spec = _spec(tmp_path, _account(paths={"ca": "~/ca.pem"}))
    assert spec.env["EXAMPLE_CA"] == "/srv/me/ca.pem"
    _refused(tmp_path, "setting_invalid", account=_account(paths={"ca": "ca.pem"}))


@pytest.mark.parametrize("value", [
    "https://api.example.test:8443/v1", "HTTPS://api.example.test",
    "http://10.0.0.5:8006/api", "https://[2001:db8::1]:8443",
])
def test_an_address_setting_takes_an_address(tmp_path, value):
    assert _spec(tmp_path, _account(settings={"api": value}))


@pytest.mark.parametrize("value", [
    "api.example.test", "api.example.test:8443", "ftp://api.example.test", "https://?x",
    "https:///v1", "https://[broken", "https://api.example.test:port", "https://api.example test",
    "https://api.example.test\n",
])
def test_an_address_setting_takes_nothing_else(tmp_path, value):
    message = _refused(tmp_path, "setting_invalid", account=_account(settings={"api": value}))
    assert "is not an address starting with https:// or http://" in message
    assert value not in message


# -- what no system can take ---------------------------------------------------

_LONE = "made-up\ud800"  # half of a surrogate pair, which a JSON file can hold


@pytest.mark.parametrize("changes", [
    {"settings": {"api": "https://api.example.test", "note": _LONE}},
    {"settings": {"api": "https://api.example.test", "projects": ["web", _LONE]}},
    {"secrets": {"token": _LONE}},
    {"secrets": {"token": "$MADE_UP" + _LONE}},
])
def test_a_value_that_can_not_be_encoded(tmp_path, changes):
    with pytest.raises(LaunchError) as caught:
        _spec(tmp_path, _account(**changes))
    assert "made-up" not in str(caught.value)
    # Nothing that holds the value may travel with the error.
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None or caught.value.__suppress_context__


@pytest.mark.parametrize("kind", ["file", "plain"])
def test_a_secret_too_large_for_one_variable(tmp_path, kind):
    value = "x" * 200_000
    if kind == "file":
        stored = tmp_path / "big"
        stored.write_text(value)
        value = f"file:{stored}"
    message = _refused(tmp_path, "setting_invalid", account=_account(secrets={"token": value}))
    assert "API token" in message and "too large" in message and "xxx" not in message


def test_the_limit_is_on_the_encoded_name_and_value(tmp_path):
    room = 32_000 - len("EXAMPLE_TOKEN=")
    fits = _account(secrets={"token": "x" * room})
    assert len(_spec(tmp_path, fits).env["EXAMPLE_TOKEN"]) == room
    for value in ("x" * (room + 1), "é" * (room // 2 + 1)):
        _refused(tmp_path, "setting_invalid", account=_account(secrets={"token": value}))


def test_all_variables_together_have_a_limit(tmp_path):
    settings = tuple(
        Setting(f"key{number}", "Key", "secret", f"EXAMPLE_{number}") for number in range(20)
    )
    manifest = _manifest(settings=settings, hosts=("status.example.test",))
    account = _account(secrets={item.key: "x" * 30_000 for item in settings})
    message = _refused(tmp_path, "setting_invalid", account=account, manifest=manifest)
    assert "together too large" in message


@pytest.mark.parametrize("value", [_LONE, pytest.param("x" * 40_000, id="too-long")])
def test_a_copied_variable_that_can_not_be_passed_on(tmp_path, value):
    spec = _spec(tmp_path, parent={"SSL_CERT_FILE": value, "NO_PROXY": "localhost"})
    assert "SSL_CERT_FILE" not in spec.env and spec.env["NO_PROXY"] == "localhost"
    (notice,) = spec.notices
    assert "SSL_CERT_FILE" in notice and "made-up" not in notice and "xxx" not in notice


# -- proxies ------------------------------------------------------------------

_NETWORK = {
    "HTTP_PROXY": "http://10.0.0.9:3128", "https_proxy": _PROXY, "NO_PROXY": "localhost",
    "SSL_CERT_FILE": "/srv/ca.pem",
}


def _network(env) -> set:
    return set(env) & {*_NETWORK, "HTTPS_PROXY", "ALL_PROXY"}


def test_a_proxy_with_a_password_needs_the_accounts_permission(tmp_path):
    spec = _spec(tmp_path, parent=_NETWORK)
    assert _network(spec.env) == {"HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE"}
    (notice,) = spec.notices
    assert "https_proxy" in notice and "'lab'" in notice
    for part in ("someone", "made", "10.0.0.9", "3128"):
        assert part not in notice
    assert "made up" in spec.secrets and "made%20up" in spec.secrets


def test_a_permitted_proxy_password_is_passed_and_scrubbed(tmp_path):
    spec = _spec(tmp_path, parent=_NETWORK, account=_account(allow_proxy_password=True))
    assert spec.env["https_proxy"] == _PROXY
    assert spec.notices == ()
    assert {_PROXY, "made up", "made%20up", "someone:made%20up"} <= set(spec.secrets)


def test_a_proxy_without_a_scheme(tmp_path):
    spec = _spec(tmp_path, parent={"ALL_PROXY": "someone:word@10.0.0.9:1"})  # leak-guard:allow, made up
    assert "ALL_PROXY" not in spec.env and "word" in spec.secrets


def test_the_proxy_switch_of_the_section(tmp_path):
    spec = _spec(tmp_path, parent=_NETWORK, limits=replace(_LIMITS, pass_proxy_settings=False))
    assert _network(spec.env) == set() and spec.notices == ()


# -- record, hosts, fingerprint ---------------------------------------------


@pytest.mark.parametrize("changes", [
    {"module": "another"}, {"family": "other"}, {"id": "other/examplecloud"},
    {"sha256": "b" * 64},
])
def test_a_manifest_that_is_no_longer_the_recorded_one(tmp_path, changes):
    _refused(tmp_path, "record_outdated", manifest=_manifest(**changes))


@pytest.mark.parametrize("python", ["python3", "/made/up/python", "/etc/hostname"])
def test_a_missing_interpreter(tmp_path, python):
    message = _refused(tmp_path, "interpreter_missing", record=_record(python=python))
    assert "ExampleCloud" in message


def test_the_message_for_a_changed_manifest_says_what_to_run(tmp_path):
    message = _refused(tmp_path, "record_outdated", manifest=_manifest(sha256="b" * 64))
    assert "`servonaut connector run /srv/examplecloud --keep`" in message


def _environment_at(root: Path) -> Path:
    """What makes a folder a virtual environment, with its interpreter."""
    (root / "bin").mkdir(parents=True)
    (root / "pyvenv.cfg").write_text("home = /usr/bin\n")
    python = root / "bin" / "python"
    python.symlink_to(_OTHER_PYTHON)
    return python


@pytest.mark.skipif(os.name != "posix", reason="links")
def test_the_apps_own_interpreter_is_never_started(tmp_path, monkeypatch):
    python = _environment_at(tmp_path / "app")
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "app"))
    outside = tmp_path / "python"
    outside.symlink_to(python)
    for path in (python, outside):
        message = _refused(tmp_path, "interpreter_own", record=_record(python=str(path)))
        assert "Python of Servonaut itself" in message
    # An environment of its own is fine, although its interpreter is the same file.
    other = _environment_at(tmp_path / "other")
    assert _spec(tmp_path, record=_record(python=str(other))).argv[0] == str(other)


def test_the_apps_own_interpreter_outside_an_environment(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "executable", _OTHER_PYTHON)
    monkeypatch.setattr(sys, "prefix", sys.base_prefix)
    _refused(tmp_path, "interpreter_own")


def test_hosts_follow_the_accounts_address(tmp_path):
    assert _spec(tmp_path).hosts == ("api.example.test", "status.example.test")
    account = _account(settings={"api": "http://10.0.0.5:8006"})
    assert _spec(tmp_path, account).hosts == ("10.0.0.5", "status.example.test")


def test_the_fingerprint_follows_what_would_be_started(tmp_path):
    same = _spec(tmp_path).fingerprint
    assert _spec(tmp_path).fingerprint == same
    reordered = frozenset(["state", "list"])
    assert _spec(tmp_path, manifest=_manifest(capabilities=reordered)).fingerprint == same
    other_python = tmp_path / "python"  # named and checked, never run
    other_python.write_bytes(b"")
    other_python.chmod(0o755)
    changed = [
        _spec(tmp_path, record=_record(path="/srv/elsewhere")),
        _spec(
            tmp_path, record=_record(manifest_sha256="b" * 64),
            manifest=_manifest(sha256="b" * 64),
        ),
        _spec(tmp_path, record=_record(python=str(other_python))),
        _spec(tmp_path, manifest=_manifest(version="1.0.1")),
        _spec(tmp_path, _account(secrets={"token": "another"})),
        _spec(tmp_path, parent={"LANG": "C"}),
    ]
    assert len({same, *(spec.fingerprint for spec in changed)}) == len(changed) + 1
    assert _TOKEN not in same


# -- the real child ---------------------------------------------------------

_CONNECTOR = """
import json, os, sys
fds = []
for number in range(3, 64):
    try:
        os.fstat(number)
        fds.append(number)
    except OSError:
        pass
with open("seen.tmp", "w") as handle:
    json.dump({"env": dict(os.environ), "cwd": os.getcwd(), "fds": fds,
               "argv": sys.argv}, handle)
os.replace("seen.tmp", "seen.json")
sys.stdin.read()
"""


@pytest.mark.skipif(os.name != "posix", reason="builds a POSIX virtual environment")
def test_what_a_started_connector_sees(tmp_path, monkeypatch):
    environment = tmp_path / "environment"
    venv.EnvBuilder(symlinks=True).create(environment)
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    site = environment / "lib" / version / "site-packages"
    (site / "example_connector.py").write_text(_CONNECTOR)
    for name, value in _PARENT.items():
        if name not in ("HOME", "PATH", "TMPDIR", "LD_PRELOAD", "PYTHONPATH"):
            monkeypatch.setenv(name, value)
    store = ConnectorStore(tmp_path / "data" / "connectors", 1.0)
    home = store.private_home("examplecloud", _UID)
    spec = build_spec(
        _record(python=str(environment / "bin" / "python")), _manifest(), _account(),
        _LIMITS, {**os.environ, "LANG": "C", "LC_CTYPE": "C.UTF-8"}, home,
    )
    seen = home / "seen.json"

    async def run() -> None:
        opened = open_transport(
            spec, _LIMITS.transport, ProcessInfo(), supervisor=store.supervisor_file(),
        )
        async with opened:
            for _ in range(500):
                if seen.exists():
                    return
                await asyncio.sleep(0.02)

    asyncio.run(run())
    report = json.loads(seen.read_text())
    # macOS adds these of its own accord.
    for name in ("__CF_USER_TEXT_ENCODING", "__PYVENV_LAUNCHER__"):
        report["env"].pop(name, None)
    assert report["env"] == dict(spec.env)
    assert report["fds"] == []
    assert Path(report["cwd"]) == home.resolve()
    assert _TOKEN not in json.dumps(report["argv"])
