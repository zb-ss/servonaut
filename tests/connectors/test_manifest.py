"""The reader of ``connector.toml``."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from servonaut.connectors import rules
from servonaut.connectors.manifest import (
    MANIFEST_MAX_BYTES,
    ManifestError,
    Setting,
    ToolDecl,
    load_manifest,
    parse_manifest,
)

_DATA = json.loads(
    (Path(__file__).parent / "data" / "manifest_cases.json").read_text(encoding="ascii")
)
_SRC = Path(__file__).resolve().parents[2] / "src"

_HEAD = {
    "contract": "1",
    "id": '"community/examplecloud"',
    "family": '"examplecloud"',
    "title": '"Example Cloud"',
    "version": '"1.0.0"',
    "summary": '"Lists servers."',
    "license": '"MIT"',
    "source": '"https://github.com/example/connector"',
    "capabilities": '["list"]',
    "hosts": '["api.example.test"]',
}
_RUNTIME = {"python": '">=3.12"', "module": '"examplecloud_connector"'}
_SETTING = {
    "key": '"token"', "label": '"API token"', "kind": '"secret"', "env": '"EXAMPLE_TOKEN"',
}


def _lines(table: dict) -> str:
    return "".join(f"{key} = {value}\n" for key, value in table.items() if value is not None)


def _toml(setting: dict | None = None, runtime: dict | None = None,
          extra: str = "", **head: str | None) -> bytes:
    """A valid manifest with the given values replaced; None leaves a key out."""
    text = _lines({**_HEAD, **head})
    text += "[runtime]\n" + _lines({**_RUNTIME, **(runtime or {})})
    if setting is not None:
        text += "[[settings]]\n" + _lines({**_SETTING, **setting})
    return (text + extra).encode("utf-8")


def _outcome(data: bytes) -> dict:
    try:
        parse_manifest(data)
    except ManifestError as exc:
        refused = {"result": "refused", "error": exc.code}
        return {**refused, "field": exc.field} if exc.field else refused
    return {"result": "valid"}


def _refused_field(data: bytes) -> str | None:
    with pytest.raises(ManifestError) as raised:
        parse_manifest(data)
    assert raised.value.code == "manifest_invalid"
    return raised.value.field


@pytest.mark.parametrize("case", _DATA["cases"], ids=lambda case: case["name"])
def test_shared_case(case, tmp_path):
    path = tmp_path / "connector.toml"
    path.write_bytes(base64.b64decode(case["toml"]))
    try:
        load_manifest(path)
        outcome = {"result": "valid"}
    except ManifestError as exc:
        outcome = {"result": "refused", "error": exc.code}
        if exc.field:
            outcome["field"] = exc.field
    assert outcome == case["expect"], case["proves"]


def test_case_count():
    assert len(_DATA["cases"]) == 136


def test_lists_match_the_shared_ones():
    config = _DATA["config"]
    assert rules.RESERVED_FAMILIES == set(config["reserved_families"])
    assert len(config["reserved_families"]) == 53
    assert rules.ENV_DENIED == set(config["env_denied"])
    assert set(rules.ENV_DENIED_PREFIXES) == set(config["env_denied_prefixes"])


def test_result_is_typed_and_frozen():
    manifest = parse_manifest(_toml(
        setting={"required": "true", "help": '"Read access."'},
        capabilities='["list", "tools"]',
        extra='[[tools]]\nname = "resize"\neffect = "write"\n',
    ))
    assert manifest.contract == 1
    assert manifest.family == "examplecloud"
    assert manifest.capabilities == frozenset({"list", "tools"})
    assert manifest.python_requires == ">=3.12"
    assert manifest.module == "examplecloud_connector"
    assert manifest.settings == (Setting(
        key="token", label="API token", kind="secret", env="EXAMPLE_TOKEN",
        required=True, help="Read access.",
    ),)
    assert manifest.tools == (ToolDecl(name="resize", effect="write"),)
    assert manifest.hosts == ("api.example.test",)
    with pytest.raises(AttributeError):
        manifest.title = "Other"  # type: ignore[misc]


def _quoted(value: str) -> str:
    return f'"{value}"'


@pytest.mark.parametrize(("key", "longest", "too_long"), [
    ("title", "t" * 64, "t" * 65),
    ("summary", "s" * 200, "s" * 201),
    ("license", "L" * 64, "L" * 65),
    ("version", "999999.999999.999999", "1000000.0.0"),
    ("source", "https://example.test/" + "a" * 179, "https://example.test/" + "a" * 180),
])
def test_head_length_limits(key, longest, too_long):
    assert _outcome(_toml(**{key: _quoted(longest)})) == {"result": "valid"}
    assert _refused_field(_toml(**{key: _quoted(too_long)})) == key


@pytest.mark.parametrize(("key", "value"), [
    ("id", '"community/examplecloud\\n"'),
    ("title", '"Example\\n"'),
    ("title", '"Two  spaces"'),
    ("version", '"1.0.0\\n"'),
    ("version", '"\\u0661.0.0"'),
    ("license", '"MIT\\n"'),
    ("source", '"https://example.test/a\\n"'),
    ("source", '"https://example.test/../a"'),
    ("source", '"https://example.test/a/"'),
    ("source", '"https://user@example.test/a"'),  # leak-guard:allow, a made-up address
    ("source", '"https://9.9.9.9/a"'),
    ("contract", "true"),
    ("contract", "-1"),
    ("hosts", '["api.example.test\\n"]'),
    ("capabilities", '["list", 1]'),
    ("capabilities", '["list", ["state"]]'),
    ("capabilities", '["list", {a = 1}]'),
])
def test_head_values_are_matched_whole(key, value):
    assert _refused_field(_toml(**{key: value})) == key


def test_longest_name_parts():
    name = "a" * 32
    valid = _toml(id=_quoted(f"{name}/{name}"), family=_quoted(name))
    assert _outcome(valid) == {"result": "valid"}
    assert _refused_field(_toml(id=_quoted(f"{name}a/examplecloud"))) == "id"
    assert _refused_field(_toml(id=_quoted(f"community/{name}a"))) == "id"


@pytest.mark.parametrize("family", ["aws", "docker", "hetzner-x", "web-traffic"])
def test_reserved_families(family):
    data = _toml(id=_quoted(f"community/{family}"), family=_quoted(family))
    assert _refused_field(data) == "family"


def test_longest_host_name():
    label = "a" * 63
    longest = ".".join([label, label, label, "a" * 61])
    assert len(longest) == 253
    assert _outcome(_toml(hosts=f'["{longest}"]')) == {"result": "valid"}
    assert _refused_field(_toml(hosts=f'["{longest}a"]')) == "hosts"


@pytest.mark.parametrize(("key", "longest", "too_long"), [
    ("python", '">=3.99"', '">=3.100"'),
    ("module", _quoted("m" * 64), _quoted("m" * 65)),
])
def test_runtime_limits(key, longest, too_long):
    assert _outcome(_toml(runtime={key: longest})) == {"result": "valid"}
    assert _refused_field(_toml(runtime={key: too_long})) == f"runtime.{key}"
    with_line_feed = longest[:-1] + '\\n"'
    assert _refused_field(_toml(runtime={key: with_line_feed})) == f"runtime.{key}"


@pytest.mark.parametrize(("key", "longest", "too_long"), [
    ("key", _quoted("k" * 32), _quoted("k" * 33)),
    ("env", _quoted("E" * 64), _quoted("E" * 65)),
    ("label", _quoted("l" * 64), _quoted("l" * 65)),
    ("help", _quoted("h" * 200), _quoted("h" * 201)),
])
def test_setting_limits(key, longest, too_long):
    assert _outcome(_toml(setting={key: longest})) == {"result": "valid"}
    assert _refused_field(_toml(setting={key: too_long})) == "settings"
    with_line_feed = longest[:-2] + '\\n"'
    assert _refused_field(_toml(setting={key: with_line_feed})) == "settings"


@pytest.mark.parametrize("setting", [
    {"kind": '["text"]'},
    {"kind": None},
    {"label": None},
    {"required": "1"},
    {"env": '"LD_PRELOAD"'},
    {"choices": "[]"},
    {"kind": '"choice"', "choices": '["a", ["b"]]'},
    {"kind": '"choice"', "choices": '["' + "c" * 65 + '"]'},
])
def test_wrong_setting(setting):
    assert _refused_field(_toml(setting=setting)) == "settings"


def test_longest_choice():
    setting = {"kind": '"choice"', "choices": '["' + "c" * 64 + '"]'}
    assert parse_manifest(_toml(setting=setting)).settings[0].choices == ("c" * 64,)


@pytest.mark.parametrize("name", sorted(rules.ENV_DENIED) + [
    f"{prefix}X" for prefix in rules.ENV_DENIED_PREFIXES
])
def test_every_denied_variable(name):
    assert _refused_field(_toml(setting={"env": _quoted(name)})) == "settings"


@pytest.mark.parametrize("key", ["settings", "tools"])
def test_array_of_tables_holds_tables_only(key):
    assert _refused_field(_toml(**{key: "[1]"})) == key


@pytest.mark.parametrize("tool", [
    'name = "a\\n"\neffect = "read"',
    'name = "a"\neffect = ["read"]',
    'effect = "read"',
])
def test_wrong_tool(tool):
    data = _toml(capabilities='["list", "tools"]', extra=f"[[tools]]\n{tool}\n")
    assert _refused_field(data) == "tools"


def test_64_tools_are_allowed():
    tools = "".join(f'[[tools]]\nname = "t{n}"\neffect = "read"\n' for n in range(64))
    data = _toml(capabilities='["list", "tools"]', extra=tools)
    assert len(parse_manifest(data).tools) == 64


def test_size_limit_is_checked_before_parsing():
    data = _toml()
    at_limit = data + b"#" * (MANIFEST_MAX_BYTES - len(data))
    assert MANIFEST_MAX_BYTES == 65_536
    assert _outcome(at_limit) == {"result": "valid"}
    assert _outcome(at_limit + b"#") == {"result": "refused", "error": "manifest_too_large"}


@pytest.mark.parametrize("data", [
    b"title = ",
    b"\xff\xfe",
    b"\xef\xbb\xbf" + _toml(),
    b"a = " + b"[" * 30_000,
    b"a = " + b"{a=" * 16_000,
    b"a = " + b"1" * 60_000,
    b"a = 2027-13-45",
], ids=["broken", "utf8", "bom", "arrays", "tables", "digits", "date"])
def test_unreadable(data):
    assert _outcome(data) == {"result": "refused", "error": "manifest_unreadable"}


def test_very_long_dotted_key_is_refused():
    # It depends on the Python release whether its TOML reader takes this many
    # parts, and so whether the file or then its content is what gets refused.
    outcome = _outcome(b"a." * 32_000 + b"a = 1")
    assert outcome["result"] == "refused"
    assert outcome["error"] in ("manifest_unreadable", "manifest_invalid")


def test_parser_messages_do_not_quote_the_file():
    with pytest.raises(ManifestError) as raised:
        parse_manifest(b'"\x1b[31m" = 1\n"\x1b[31m" = 2\n')
    assert "31m" not in str(raised.value)
    with pytest.raises(ManifestError, match=r"at line 2, column"):
        parse_manifest(b"a = 1\nb = \n")


@pytest.mark.parametrize("make", [
    lambda path: None,
    lambda path: path.mkdir(),
    lambda path: path.symlink_to(path),
], ids=["missing", "folder", "link-loop"])
def test_no_readable_file(tmp_path, make):
    path = tmp_path / "connector.toml"
    make(path)
    with pytest.raises(ManifestError) as raised:
        load_manifest(path)
    assert raised.value.code == "manifest_unreadable"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_named_pipe_does_not_block(tmp_path):
    path = tmp_path / "connector.toml"
    os.mkfifo(path)
    with pytest.raises(ManifestError, match="regular file"):
        load_manifest(path)


def test_link_out_of_the_folder_is_refused(tmp_path):
    outside = tmp_path / "outside.toml"
    outside.write_bytes(_toml())
    folder = tmp_path / "connector"
    folder.mkdir()
    (folder / "connector.toml").symlink_to(outside)
    with pytest.raises(ManifestError, match="link out of its folder"):
        load_manifest(folder / "connector.toml")


def test_link_inside_the_folder_is_read(tmp_path):
    (tmp_path / "real.toml").write_bytes(_toml())
    (tmp_path / "connector.toml").symlink_to(tmp_path / "real.toml")
    assert load_manifest(tmp_path / "connector.toml").title == "Example Cloud"


def test_importing_the_app_does_not_load_connectors(tmp_path):
    script = (
        "import sys, servonaut\n"
        "print(sorted(m for m in sys.modules if m.startswith('servonaut.connectors')))\n"
    )
    env = {**os.environ, "PYTHONPATH": str(_SRC), "HOME": str(tmp_path)}
    done = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True,
    )
    assert done.stdout.strip() == "[]"
