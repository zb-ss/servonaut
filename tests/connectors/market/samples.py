"""A made-up connector: its index entry, and its wheel written in the test."""

from __future__ import annotations

import io
import json
import zipfile
from dataclasses import replace

from servonaut.connectors.manifest import ToolDecl
from servonaut.connectors.market.model import (
    Connector,
    IndexSetting,
    Publisher,
    Release,
    Version,
)

MODULE = "made_up_cloud"
ORIGIN = "https://connectors.example.test"
_FOLDER = f"{ORIGIN}/packages/community/madecloud/1.0.0/"

MANIFEST = f"""\
contract = 1
id = "community/madecloud"
family = "madecloud"
title = "Made Cloud"
version = "1.0.0"
summary = "A made-up provider."
license = "MIT"
source = "https://git.example.test/x/madecloud"
capabilities = ["list", "tools"]
hosts = ["api.example.test", "{{panel}}"]

[runtime]
python = ">=3.12"
module = "{MODULE}"

[[settings]]
key = "panel"
label = "Address"
kind = "url"
env = "MADE_URL"
required = true

[[settings]]
key = "token"
label = "Token"
kind = "secret"
env = "MADE_TOKEN"

[[tools]]
name = "look"
effect = "read"
"""

RELEASE = Release(
    contract=1, min_app_version="2.39.0", source_commit="c" * 40,
    capabilities=frozenset(("list", "tools")),
    settings=(
        IndexSetting("panel", "Address", "url", True),
        IndexSetting("token", "Token", "secret", False),
    ),
    tools=(ToolDecl("look", "read"),), hosts=("api.example.test", "{panel}"),
    reviewed_at="2027-01-19T15:00:00Z", published_at="2027-01-20T09:00:00Z", notes="",
    module=MODULE, wheel_url=f"{_FOLDER}{MODULE}-1.0.0-py3-none-any.whl", wheel_size=1,
    lock_url=f"{_FOLDER}requirements.lock", lock_size=1,
)
VERSION = Version("1.0.0", "a" * 64, "b" * 64, RELEASE)
CONNECTOR = Connector(
    id="community/madecloud", family="madecloud", title="Made Cloud",
    summary="A made-up provider.",
    publisher=Publisher("Example Author", "https://git.example.test/x", None),
    label="reviewed", source="https://git.example.test/x/madecloud", license="MIT",
    successor=None, versions=(VERSION,),
)


def version(number: str = "1.0.0", **release) -> Version:
    return Version(number, "a" * 64, "b" * 64, replace(RELEASE, **release))


def files(manifest: str = MANIFEST) -> dict:
    return {
        f"{MODULE}/__init__.py": b"",
        f"{MODULE}/__main__.py": b"print('made up')\n",
        f"{MODULE}/connector.toml": manifest.encode("utf-8"),
        f"{MODULE}-1.0.0.dist-info/METADATA": b"Name: made-up-cloud\nVersion: 1.0.0\n",
        f"{MODULE}-1.0.0.dist-info/RECORD": b"",
    }


def entry(name: str, mode: int = 0o100644, **changes) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo("x", (2027, 1, 1, 0, 0, 0))
    info.filename = name  # as given: the constructor cuts and rewrites some
    info.external_attr = mode << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    for key, value in changes.items():
        setattr(info, key, value)
    return info


def wheel(contents: dict | None = None, *more: tuple) -> bytes:
    """A wheel of *contents* and then each ``(name or ZipInfo, bytes)`` of *more*."""
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in [*(files() if contents is None else contents).items(), *more]:
            info = name if isinstance(name, zipfile.ZipInfo) else entry(name)
            archive.writestr(info, content)
    return stream.getvalue()


def as_json(value) -> str:
    return json.dumps(value, sort_keys=True, default=str)
