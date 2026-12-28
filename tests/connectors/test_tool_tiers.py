"""Which level a connector's tool needs, and who may lower it.

A tool is used as one that only reads when the signed list says so for exactly
the installed version. Everything else needs the dangerous guard level and a
confirmation.
"""

from __future__ import annotations

import json
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest

from servonaut.config.schema import MCPConfig
from servonaut.connectors import tools as tools_module
from servonaut.connectors.market import gate
from servonaut.connectors.market.index_store import IndexStore
from servonaut.connectors.store import ConnectorStore, default_root
from servonaut.connectors.tools import ConnectorTools
from servonaut.mcp.audit import AuditTrail
from servonaut.mcp.guards import CommandGuard
from servonaut.mcp.server import _dispatch_tool

from .market.test_gate import _block, _publish
from .market.test_reader import _NOW, _ORIGIN, _SETTINGS, _connector, _when
from .test_index_records import (  # noqa: F401 - the fixture is used by name
    _LOCK,
    _MANIFEST,
    _WHEEL,
    _clean,
    _config,
    _install_info,
    _record,
    _release,
)
from .test_tools import _Audit, _token

_LOOK, _WIPE = "hostile_resize", "hostile_wipe"
_AS_REVIEWED = (("resize", "read"), ("wipe", "write"))


@pytest.fixture(autouse=True)
def _list_of_this_test(monkeypatch):
    monkeypatch.setattr(gate, "reader_settings", lambda: _SETTINGS)
    monkeypatch.setattr(time, "time", lambda: _NOW)
    gate._reads.clear()
    gate._stopped.clear()
    yield
    gate._reads.clear()
    gate._stopped.clear()


def _manifest(tools) -> str:
    text = _MANIFEST.format(version="1.0.0").replace('"state"]', '"state", "tools"]')
    return text + "".join(
        f'[[tools]]\nname = "{name}"\neffect = "{effect}"\n' for name, effect in tools
    )


def _install(tools=_AS_REVIEWED, case="own_ok", **changes):
    """An install from the list whose connector has the tool ``resize``."""
    manifest = _manifest(tools)
    record = _record(manifest, _install_info(**changes) if changes else None)
    ConnectorStore(default_root(), 5).add(record)
    _release(record, manifest, case=case)
    return record


def _signed(tools=_AS_REVIEWED, label="reviewed", module="hostile", version="1.0.0") -> dict:
    """The list's entry, with everything it says about the version."""
    folder = f"{_ORIGIN}/packages/community/hostile/{version}/"
    domain = "example.test" if label == "verified" else None
    return _connector(
        "hostile",
        {
            "version": version, "contract": 1, "min_app_version": "1.0.0",
            "source_commit": "d" * 40, "capabilities": ["list", "state", "tools"],
            "hosts": ["example.test"], "settings": [],
            "tools": [{"name": name, "effect": effect} for name, effect in tools],
            "reviewed_at": "2027-01-19T15:00:00Z", "published_at": "2027-01-20T09:00:00Z",
            "notes": "Made-up notes.",
            "wheel": {"url": f"{folder}{module}-{version}-py3-none-any.whl",
                      "sha256": _WHEEL, "size": 100},
            "lock": {"url": f"{folder}requirements.lock", "sha256": _LOCK, "size": 100},
        },
        label=label,
        publisher={"name": "Example Author", "url": "https://git.example.test/x",
                   "verified_domain": domain},
    )


class _Session:
    def __init__(self, level="readonly", **guard) -> None:
        self.config = _config()
        self.audit = _Audit()
        self.tools = ConnectorTools(
            lambda: self.config, CommandGuard(MCPConfig(guard_level=level, **guard)),
            self.audit,
        )

    async def call(self, name=_LOOK, **parameters) -> str:
        content = await _dispatch_tool(
            SimpleNamespace(connector_tools=self.tools, _audit=self.audit),
            name, parameters,
        )
        return content[0].text

    def offered(self) -> dict:
        return {tool.name: tool for tool in self.tools.offered()}

    def row(self) -> tuple:
        row = self.audit.rows[-1]
        return row.reason, row.extras.get("effect"), row.extras.get("effect_source")

    def about(self) -> tuple:
        """Of a row that is about a tool and is not a call of it."""
        row = self.audit.rows[-1]
        assert "effect" not in row.extras and "effect_source" not in row.extras
        return row.reason, row.extras["tool_effect"], row.extras["tool_effect_source"]


_ASKS = ("confirmation_required", "write", "default")
_REFUSED = ("guard_denied", "write", "default")


async def _needs_the_dangerous_level() -> None:
    """The tool is neither offered nor run below it, and asks at it."""
    low, high = _Session("standard"), _Session("dangerous")
    assert _LOOK not in low.offered()
    assert (await low.call()).startswith("Blocked: ")
    assert low.row() == _REFUSED
    assert "confirm=" in await high.call()
    assert high.row() == _ASKS
    assert len(low.audit.rows) == len(high.audit.rows) == 1


# -- a tool the list marks as read ---------------------------------------------


@pytest.mark.parametrize("level", ["readonly", "standard", "dangerous"])
@pytest.mark.asyncio
async def test_a_reviewed_read_tool_runs_at_every_level_without_a_question(level):
    _install()
    _publish(entry=_signed())
    session = _Session(level)

    offered = session.offered()
    output = await session.call(arguments={"size": "large"})

    assert set(offered) == ({_LOOK, _WIPE} if level == "dangerous" else {_LOOK})
    assert (
        "Its review marked it as only reading; Servonaut does not check that when "
        "it runs."
    ) in offered[_LOOK].description()
    assert set(offered[_LOOK].schema()["properties"]) == {"arguments", "account"}
    assert '"got": {"size": "large"}' in output and "confirm" not in output
    assert session.row() == ("", "read", "signed_list")
    assert session.audit.rows[-1].extras["list_sequence"] == 1
    assert len(session.audit.rows) == 1


@pytest.mark.asyncio
async def test_a_write_tool_of_a_reviewed_version_is_as_before():
    _install()
    _publish(entry=_signed())
    low, high = _Session(), _Session("dangerous")

    assert "can change things" in high.offered()[_WIPE].description()
    assert "confirm" in high.offered()[_WIPE].schema()["properties"]
    assert "dangerous guard level" in await low.call(_WIPE)
    assert low.row() == _REFUSED
    assert "confirm=" in await high.call(_WIPE)
    assert high.row() == _ASKS


@pytest.mark.asyncio
async def test_a_read_tool_takes_no_confirm():
    _install()
    _publish(entry=_signed())
    session = _Session("dangerous")

    assert "takes no confirm" in await session.call(confirm="made-up")
    assert session.row() == ("invalid_arguments", "read", "signed_list")
    assert len(session.audit.rows) == 1
    assert '"got"' in await session.call(confirm="")


@pytest.mark.asyncio
async def test_a_token_made_before_the_mark_is_not_taken():
    _install()
    _publish(entry=_signed(tools=(("resize", "write"), ("wipe", "write"))))
    session = _Session("dangerous")
    token = _token(await session.call())
    _publish(sequence=2, entry=_signed())

    assert "takes no confirm" in await session.call(confirm=token)
    assert session.row()[0] == "invalid_arguments"


@pytest.mark.asyncio
async def test_the_copy_that_starts_has_to_be_the_judged_one(monkeypatch):
    _install()
    _publish(entry=_signed())
    real = tools_module._spec
    monkeypatch.setattr(tools_module, "_spec", lambda *a: replace(real(*a), release=None))
    session = _Session()

    assert "changed while" in await session.call()
    assert session.row() == ("connector_changed", "read", "signed_list")


@pytest.mark.parametrize("tool, sentence", [
    (_LOOK, "needs no confirmation: the review of this version marked it"),
    (_WIPE, "has to be confirmed"),
])
@pytest.mark.asyncio
async def test_info_says_outside_the_envelope_whether_to_confirm(tool, sentence):
    # The connector has no schema for ``wipe``, so that name takes resize's place.
    name = tool.removeprefix("hostile_")
    _install(tools=(("resize", "read" if tool == _LOOK else "write"),))
    _publish(entry=_signed(tools=(("resize", "read" if name == "resize" else "write"),)))
    session = _Session()

    output = await session.tools.info(_LOOK)

    assert sentence in output.rsplit("[End of connector data", 1)[1]
    assert session.about() == (
        ("", "read", "signed_list") if tool == _LOOK else ("", "write", "default")
    )
    assert session.audit.rows[-1].extras.get("list_sequence") == (
        1 if tool == _LOOK else None
    )


# -- what can not lower a tier ---------------------------------------------------


@pytest.mark.asyncio
async def test_the_manifest_alone_lowers_nothing():
    _install(tools=(("resize", "read"),))
    _publish(entry=_signed(tools=(("resize", "write"),)))

    await _needs_the_dangerous_level()


@pytest.mark.asyncio
async def test_the_manifest_has_to_agree_with_the_list():
    _install(tools=(("resize", "write"),))
    _publish(entry=_signed(tools=(("resize", "read"),)))

    await _needs_the_dangerous_level()


@pytest.mark.asyncio
async def test_a_tool_the_signed_entry_does_not_name_is_not_read():
    _install(tools=(("resize", "read"),))
    _publish(entry=_signed(tools=(("other", "read"),)))

    await _needs_the_dangerous_level()


@pytest.mark.asyncio
async def test_what_the_connector_says_when_asked_lowers_nothing():
    _install(tools=(("resize", "write"),), case="own_claims_read")
    _publish(entry=_signed(tools=(("resize", "write"),)))
    session = _Session("dangerous")
    token = _token(await session.call())
    assert '"got"' in await session.call(confirm=token)  # it was started and heard
    assert "readOnlyHint" not in await session.tools.info(_LOOK)

    await _needs_the_dangerous_level()


@pytest.mark.asyncio
async def test_words_in_the_install_record_lower_nothing():
    _install()
    _publish(entry=_signed(tools=(("resize", "write"), ("wipe", "write"))))
    path = default_root() / "installed.json"
    document = json.loads(path.read_text())
    (entry,) = document["connectors"]
    entry.update(effect="read", only_reads=True, label="reviewed", tools=list(_AS_REVIEWED))
    entry["install"].update(effect="read", label="reviewed")
    path.write_text(json.dumps(document))

    await _needs_the_dangerous_level()


@pytest.mark.asyncio
async def test_a_record_of_files_the_list_does_not_have_is_not_read():
    other = "e" * 64
    _install(wheel_sha256=other, release=f"1.0.0-{other[:8]}{_LOCK[:8]}")
    _publish(entry=_signed())
    session = _Session()

    assert session.offered() == {}
    assert "1.0.0 is not in Servonaut's list" in await session.call()
    assert session.row() == _REFUSED


@pytest.mark.asyncio
async def test_the_config_lowers_nothing():
    _install()
    _publish(entry=_signed(tools=(("resize", "write"), ("wipe", "write"))))
    session = _Session("standard", command_allowlist=[_LOOK, "connector_tool_write"])

    assert session.offered() == {}
    assert "dangerous guard level" in await session.call()
    assert session.row() == _REFUSED


@pytest.mark.parametrize("label", ["official", "verified"])
@pytest.mark.asyncio
async def test_a_label_that_does_not_say_the_code_was_read_lowers_nothing(label):
    _install()
    _publish(entry=_signed(label=label))
    assert gate.verdict_of(default_root(), _record(_manifest(_AS_REVIEWED)), _NOW).label == label

    await _needs_the_dangerous_level()


@pytest.mark.asyncio
async def test_the_signed_module_has_to_be_the_installed_one():
    _install()
    _publish(entry=_signed(module="another"))

    await _needs_the_dangerous_level()


@pytest.mark.asyncio
async def test_a_block_in_the_list_counts_also_without_the_kept_one():
    _install()
    _publish(entry=_signed(), blocked=[_block("warn")])
    path = default_root() / "index" / "state.json"
    state = json.loads(path.read_text())
    state["blocks"] = []
    path.write_text(json.dumps(state))

    await _needs_the_dangerous_level()


# -- a mark that goes away counts from the next call ------------------------------


def _warned():
    _publish(sequence=2, entry=_signed(), blocked=[_block("warn")])


def _blocked():
    _publish(sequence=2, entry=_signed(), blocked=[_block()])


def _delisted():
    _publish(sequence=2, entry=_signed(version="2.0.0"))


def _relabelled():
    _publish(sequence=2, entry=_signed(label="official"))


def _marked_write():
    _publish(sequence=2, entry=_signed(tools=(("resize", "write"), ("wipe", "write"))))


def _shortened():
    _publish(sequence=2, entry=_connector(
        "hostile", {"version": "1.0.0", "wheel_sha256": _WHEEL, "lock_sha256": _LOCK},
    ))


def _removed():
    (default_root() / "index" / "state.json").unlink()


@pytest.mark.parametrize("change, at_the_dangerous_level", [
    (_warned, "confirmation_required"),
    (_relabelled, "confirmation_required"),
    (_marked_write, "confirmation_required"),
    (_shortened, "confirmation_required"),
    (_blocked, "connector_unavailable"),
    (_delisted, "connector_unavailable"),
    (_removed, "connector_unavailable"),
    ("out of date", "confirmation_required"),
])
@pytest.mark.asyncio
async def test_a_mark_that_goes_away_counts_from_the_next_call(
    monkeypatch, change, at_the_dangerous_level,
):
    _install()
    _publish(entry=_signed())
    low, high = _Session(), _Session("dangerous")
    assert '"got"' in await low.call() and '"got"' in await high.call()

    if change == "out of date":
        monkeypatch.setattr(time, "time", lambda: _when("2027-02-04T00:00:00Z"))
    else:
        change()

    assert _LOOK not in low.offered()
    assert (await low.call()).startswith("Blocked: ")
    assert low.row() == _REFUSED
    assert '"got"' not in await high.call()
    assert high.row() == (at_the_dangerous_level, "write", "default")


@pytest.mark.parametrize("change, said, needs_level", [
    (_warned, "has a warning about Made Up 1.0.0", True),
    (_blocked, "1.0.0 was blocked on", False),
    (_delisted, "is not in Servonaut's list of reviewed connectors any more", False),
    ("out of date", "servonaut connector update --check", True),
    (_marked_write, "", True),
])
@pytest.mark.asyncio
async def test_a_refusal_says_what_happened_to_the_mark(
    monkeypatch, change, said, needs_level,
):
    _install()
    _publish(entry=_signed())
    session = _Session()
    if change == "out of date":
        monkeypatch.setattr(time, "time", lambda: _when("2027-02-04T00:00:00Z"))
    else:
        change()

    answer = await session.call()

    assert said in answer, answer
    assert ("dangerous guard level" in answer) is needs_level, answer
    write_tool = await session.call(_WIPE)
    assert write_tool == "Blocked: this connector tool needs the dangerous guard level."


@pytest.mark.asyncio
async def test_an_error_while_looking_the_mark_up_says_no(monkeypatch):
    _install()
    _publish(entry=_signed())
    session = _Session("dangerous")
    tool = session.offered()[_LOOK]
    assert tools_module._only_reads(tool).sequence == 1

    def broken(*arguments):
        raise RuntimeError("made up")

    monkeypatch.setattr(gate, "verdict_of", broken)

    assert not tools_module._only_reads(tool)


@pytest.mark.parametrize("level", ["readonly", "standard", "dangerous"])
def test_without_a_connector_the_tool_list_is_as_before(level):
    session = _Session(level)

    assert session.offered() == {} and not session.tools.has_tools()
    assert session.tools.handler("list_instances") is None
    assert not default_root().exists()


@pytest.mark.parametrize("change", [
    _warned, _relabelled, _marked_write, _shortened, _delisted, "out of date",
])
@pytest.mark.asyncio
async def test_a_mark_that_goes_away_while_a_call_is_prepared_counts(monkeypatch, change):
    """Between the first look at the list and the start of the call."""
    _install()
    _publish(entry=_signed())
    real = tools_module._spec

    def changed_meanwhile(*arguments):
        if change is _delisted:  # a start would be refused there by itself
            spec = real(*arguments)
            change()
            return spec
        if change == "out of date":
            monkeypatch.setattr(time, "time", lambda: _when("2027-02-04T00:00:00Z"))
        else:
            change()
        return real(*arguments)

    monkeypatch.setattr(tools_module, "_spec", changed_meanwhile)
    session = _Session("dangerous")

    assert "changed while" in await session.call()
    assert session.audit.rows[-1].reason == "connector_changed"
    assert len(session.audit.rows) == 1


@pytest.mark.parametrize("count", [2, 30])
def test_a_listing_judges_a_record_once_however_many_tools_it_has(monkeypatch, count):
    tools = (("resize", "read"), *((f"look{n}", "read") for n in range(count - 1)))
    _install(tools=tools)
    _publish(entry=_signed(tools=tools))
    stored = json.loads((default_root() / "index" / "state.json").read_text())
    (default_root() / "index" / stored["index_file"]).write_bytes(b"damaged")
    session = _Session("dangerous")
    assert len(session.offered()) == count  # without a view every tool is write
    judged, readings = [], []
    real_vouched, real_usable = tools_module._vouched, IndexStore.usable
    monkeypatch.setattr(
        tools_module, "_vouched", lambda record: judged.append(1) or real_vouched(record),
    )
    monkeypatch.setattr(
        IndexStore, "usable", lambda *a: readings.append(1) or real_usable(*a),
    )

    session.offered()

    # The other reading is the check that the account can start at all.
    assert len(judged) == 1 and len(readings) == 2


@pytest.mark.parametrize("error, said, reason", [
    (RuntimeError, "unexpected RuntimeError", "exception:RuntimeError"),
    # After an update under a running server.
    (ImportError, "could not load", "code_load_failed:ImportError"),
])
@pytest.mark.parametrize("name", [_LOOK, "connector_tool_info"])
@pytest.mark.asyncio
async def test_an_unexpected_error_leaves_one_row_with_the_effect(
    tmp_path, monkeypatch, name, error, said, reason,
):
    _install()
    _publish(entry=_signed())

    def broken(*arguments):
        raise error("made up")

    monkeypatch.setattr(tools_module, "_spec", broken)
    path = tmp_path / "audit.jsonl"
    audit = AuditTrail(str(path))
    session = _Session()
    session.tools = ConnectorTools(lambda: session.config, session.tools._guard, audit)

    async def info(tool):
        return await session.tools.info(tool)

    content = await _dispatch_tool(
        SimpleNamespace(connector_tools=session.tools, connector_tool_info=info, _audit=audit),
        name, {"tool": _LOOK} if name == "connector_tool_info" else {},
    )

    assert said in content[0].text
    (row,) = [json.loads(line) for line in path.read_text().splitlines()]
    prefix = "tool_" if name == "connector_tool_info" else ""
    assert (row["tool"], row["allowed"], row["reason"]) == (name, False, reason)
    assert (row[f"{prefix}effect"], row[f"{prefix}effect_source"]) == ("read", "signed_list")
    assert row["family"] == "hostile" and row["list_sequence"] == 1
