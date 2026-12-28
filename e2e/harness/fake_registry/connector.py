"""The journeys' connector as the marketplace publishes it.

The code is the one ``e2e/harness/fake_connector`` runs from a folder, with a
tool that only reads added, written into a wheel by hand. ``1.1.0`` may do more
than ``1.0.0``: one more address, one more tool that changes things and one
more setting.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from e2e.harness import fake_connector
from e2e.harness.fake_package_index import WHEELS, zipped
from e2e.harness.market_switches import NEW, OLD

CONNECTOR_ID = "journey/journeycloud"
FAMILY = fake_connector.FAMILY
TITLE = fake_connector.TITLE
MODULE = fake_connector.MODULE
SUMMARY = "A stand-in provider for the end-to-end journeys."
SOURCE = "https://example.test/journey-cloud"
LICENSE = "MIT"
PYTHON = ">=3.10"
CAPABILITIES = ("list", "state", "power.start", "power.stop", "power.reboot", "tools")
NEW_ADDRESS = "status.example.test"
NOTES = "Adds a tool that deletes snapshots."


@dataclass(frozen=True)
class Setting:
    key: str
    label: str
    kind: str
    env: str
    required: bool


@dataclass(frozen=True)
class Tool:
    name: str
    effect: str


_SETTINGS = (
    Setting("api_url", "API address", "url", "JOURNEY_CLOUD_URL", True),
    Setting("token", "Token", "secret", "JOURNEY_CLOUD_TOKEN", True),
)
_REGION = Setting("region", "Region", "text", "JOURNEY_CLOUD_REGION", False)
_TOOLS = (Tool("hard_restart", "write"), Tool("list_snapshots", "read"))
_DELETE = Tool("delete_snapshot", "write")


def settings_of(version: str) -> tuple[Setting, ...]:
    return _SETTINGS if version == OLD else (*_SETTINGS, _REGION)


def tools_of(version: str) -> tuple[Tool, ...]:
    return _TOOLS if version == OLD else (*_TOOLS, _DELETE)


def hosts_of(version: str) -> tuple[str, ...]:
    return ("{api_url}",) if version == OLD else ("{api_url}", NEW_ADDRESS)


def manifest_of(version: str) -> str:
    """``connector.toml``, saying what the signed list says about *version*."""
    quoted = json.dumps  # a TOML basic string and array look the same
    lines = [
        "contract = 1", f"id = {quoted(CONNECTOR_ID)}", f"family = {quoted(FAMILY)}",
        f"title = {quoted(TITLE)}", f"version = {quoted(version)}",
        f"summary = {quoted(SUMMARY)}", f"license = {quoted(LICENSE)}",
        f"source = {quoted(SOURCE)}", f"capabilities = {quoted(list(CAPABILITIES))}",
        f"hosts = {quoted(list(hosts_of(version)))}",
    ]
    for tool in tools_of(version):
        lines += ["", "[[tools]]", f"name = {quoted(tool.name)}", f"effect = {quoted(tool.effect)}"]
    lines += ["", "[runtime]", f"python = {quoted(PYTHON)}", f"module = {quoted(MODULE)}"]
    for setting in settings_of(version):
        lines += [
            "", "[[settings]]", f"key = {quoted(setting.key)}",
            f"label = {quoted(setting.label)}", f"kind = {quoted(setting.kind)}",
            f"env = {quoted(setting.env)}", f"required = {quoted(setting.required)}",
        ]
    return "\n".join(lines) + "\n"


_READ_TOOL = '''

@server.tool(name="list_snapshots", description="List the snapshots.")
async def list_snapshots() -> str:
    return "snap-1 of web-1, made by the pretend connector"
'''
_DELETE_TOOL = '''

@server.tool(name="delete_snapshot", description="Delete a snapshot.")
async def delete_snapshot(id: str) -> str:
    return f"deleted {id}"
'''


def _source(version: str) -> str:
    source = (fake_connector.FOLDER / "__init__.py").read_text(encoding="utf-8")
    source = source.replace(f'VERSION = "{OLD}"', f"VERSION = {version!r}")
    extra = _READ_TOOL + (_DELETE_TOOL if version == NEW else "")
    return f"{source}{extra}"


def _code(version: str) -> str:
    # The lock file's requirements have to be there, or the connector fails.
    needs = "".join(f"import {wheel.name.replace('-', '_')}\n" for wheel in WHEELS)
    return f"{_source(version)}\n{needs}"


def _starter() -> str:
    return f"from {MODULE} import main\n\nmain()\n"


def write_folder_copy(directory: Path) -> Path:
    """The first version as a folder of source below *directory*, as somebody would add it by hand."""
    folder = directory / MODULE
    folder.mkdir(parents=True)
    (folder / "connector.toml").write_text(manifest_of(OLD), encoding="utf-8")
    (folder / "__init__.py").write_text(_source(OLD), encoding="utf-8")
    (folder / "__main__.py").write_text(_starter(), encoding="utf-8")
    return folder


def wheel_of(version: str) -> bytes:
    info = f"{MODULE}-{version}.dist-info"
    return zipped({
        f"{MODULE}/__init__.py": _code(version).encode("utf-8"),
        f"{MODULE}/__main__.py": _starter().encode("utf-8"),
        f"{MODULE}/connector.toml": manifest_of(version).encode("utf-8"),
        f"{info}/METADATA": f"Name: {MODULE}\nVersion: {version}\n".encode(),
        f"{info}/RECORD": b"",
    })
