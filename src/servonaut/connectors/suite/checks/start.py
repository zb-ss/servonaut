"""Whether it starts as the app starts it, and says what its manifest says."""

from __future__ import annotations

from servonaut.connectors.errors import ConnectorRefused
from servonaut.connectors.session import CONTRACT_TOOLS, OUTPUT_SCHEMA_WARNING
from servonaut.connectors.suite.bench import Bench, Listed, Visit
from servonaut.connectors.tools import name_problems
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, RUN, Check, Outcome, failed, found, passed, skipped, warning,
)
from servonaut.connectors.transport import INTERPRETER_FLAGS, ProcessInfo
from servonaut.providers.contract import ProviderError

#: The time the connector contract gives for the first answer.
FIRST_ANSWER_SECONDS = 5.0
_NOT_STARTED = "It did not start."


def _refused(visit: Visit, *reasons: str) -> bool:
    return isinstance(visit.error, ConnectorRefused) and visit.error.reason in reasons


async def _started(bench: Bench) -> Visit:
    return await bench.visit()


async def runs(bench: Bench) -> Outcome:
    visit = await _started(bench)
    if visit.started or _refused(visit, "tools", "contract", "family"):
        return passed()
    command = " ".join([bench.python, *INTERPRETER_FLAGS, "-m", bench.need_manifest().module])
    return failed(
        f"The connector did not start. The app starts it as `{command}` in an empty "
        f"folder with only its declared settings. {bench.last_lines(visit.info)}"
    )


def _names(values: object) -> str:
    return ", ".join(sorted(map(str, values))) or "none"


async def describe(bench: Bench) -> Outcome:
    visit, manifest = await _started(bench), bench.need_manifest()
    if _refused(visit, "contract", "family"):
        return failed(bench.clean(str(visit.error)))
    if visit.described is None:
        return skipped(_NOT_STARTED)
    version = visit.described.get("version")
    if version != manifest.version:
        return failed(
            f"It describes itself as version {bench.clean(version, 32)}; connector.toml "
            f"says {manifest.version}."
        )
    told = visit.described.get("capabilities")
    told = [item for item in told if isinstance(item, str)] if isinstance(told, list) else []
    if set(told) != set(manifest.capabilities):
        return failed(
            f"It describes the capabilities {bench.clean(_names(told), 200)}; "
            f"connector.toml says {_names(manifest.capabilities)}."
        )
    return passed()


async def tools(bench: Bench) -> Outcome:
    visit, manifest = await _started(bench), bench.need_manifest()
    if _refused(visit, "tools"):
        return failed(bench.clean(str(visit.error)))
    if not visit.started:
        return skipped(_NOT_STARTED)
    declared = {tool.name for tool in manifest.tools}
    messages = [message for _code, message in name_problems(manifest)]
    messages += [
        f"It offers the tool {bench.clean(name, 64)}, which connector.toml does not "
        "list. Agents will not get it."
        for name in sorted(set(visit.tools) - declared - set(CONTRACT_TOOLS))
    ]
    messages += [
        f"connector.toml lists the tool {name}, which it does not offer."
        for name in sorted(declared - set(visit.tools))
    ]
    if OUTPUT_SCHEMA_WARNING in visit.warnings:
        messages.append("A tool declares an output schema.")
    return found(messages)


async def time_to_answer(bench: Bench) -> Outcome:
    visit = await _started(bench)
    if not visit.started:
        return skipped(_NOT_STARTED)
    # Until it had described itself: the listing has a time limit of its own.
    took = visit.start_seconds or 0.0
    if took > FIRST_ANSWER_SECONDS:
        return warning(f"The first answer took {took:.1f} s.")
    return passed()


async def stdout(bench: Bench) -> Outcome:
    visit = await _started(bench)
    count = visit.info.junk_lines
    if count:
        lines = "1 line" if count == 1 else f"{count} lines"
        return failed(f"It wrote {lines} to standard output that are not MCP messages.")
    return passed() if visit.started else skipped(_NOT_STARTED)


async def _lists(bench: Bench, keys: set, values: dict) -> bool:
    """Whether a listing works with these optional settings set."""
    spec = await bench.spec(keys, values=values)
    try:
        async with bench.connector(spec) as session:
            listed = await bench.list_in(spec, session, Listed(ProcessInfo()))
    except (ConnectorRefused, ProviderError):
        return False
    return listed.listing is not None


def _placeholders(settings: list) -> dict:
    """A value for each setting that can have any."""
    found = {}
    for item in settings:
        value = {"text": "test", "list": '["test"]', "bool": "false"}.get(item.kind)
        if item.kind == "choice":
            value = item.choices[0]
        if value is not None:
            found[item.env] = value
    return found


async def optional(bench: Bench) -> Outcome:
    manifest = bench.need_manifest()
    wanted = [item for item in manifest.settings if not item.required]
    if not wanted:
        return skipped("It has no optional setting.")
    if not (await _started(bench)).started:
        return skipped(_NOT_STARTED)
    if await _lists(bench, set(), {}):
        return passed()
    # Set them all, with the stand-in's values or a made-up one, then drop one.
    values = _placeholders(wanted)
    given = (await bench.fake()).accounts[0]
    keys = {item.key for item in wanted if item.env in given or item.env in values}
    if not keys or not await _lists(bench, keys, values):
        return skipped("Listing fails with the optional settings set, too.")
    for key in sorted(keys):
        if not await _lists(bench, keys - {key}, values):
            return failed(f"With the optional setting {key} not set, listing failed.")
    return failed("With no optional setting set, listing failed.")


CHECKS = (
    Check(
        "start.runs",
        "A missing dependency, or a need for a file, a program or a variable it did "
        "not declare.",
        "A connector that does not start gives the user nothing.",
        "Install what it needs into its environment and read only declared settings.",
        runs, FAKE + LIVE + RUN,
    ),
    Check(
        "start.describe", "A version, family or capabilities that differ from the manifest.",
        "The app trusts connector.toml and refuses or ignores what differs.",
        "Keep one of the two and read it from there.", describe, FAKE + LIVE + RUN,
    ),
    Check(
        "start.tools", "A missing tool, an unlisted tool or an output schema.",
        "The app offers only what connector.toml lists.",
        "List every tool of your own under [[tools]], and offer every listed one.", tools,
        FAKE + LIVE + RUN,
    ),
    Check(
        "start.time", "More than five seconds to the first answer (a warning).",
        "A command that looks a server up may give up before the connector is ready.",
        "Do slow work, such as signing in, on the first call that needs it.",
        time_to_answer, FAKE + LIVE,
    ),
    Check(
        "start.stdout", "Anything on standard output that is not MCP.",
        "Standard output belongs to the protocol; the app stops a connector that "
        "writes much else there.",
        "Use standard error for notes.", stdout, FAKE + LIVE + RUN,
    ),
    Check(
        "start.optional", "A failure when an optional setting has no variable.",
        "An unset setting has no variable at all.",
        "Test whether the variable is there before reading it.", optional,
    ),
)
