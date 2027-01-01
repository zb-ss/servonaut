"""Whether a server's state is the provider's, in the contract's words."""

from __future__ import annotations

from typing import Any, List

from servonaut.connectors.errors import ConnectorRefused
from servonaut.connectors.session import SERVER_STATE
from servonaut.connectors.suite.bench import Bench, Listed, Skip
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, RUN, Check, Outcome, failed, first_listing, found, passed, skipped,
)
from servonaut.connectors.suite.checks.listing import UNMATCHED, matching
from servonaut.connectors.transport import ProcessInfo
from servonaut.providers.contract import SERVER_STATES, ErrorCode, ProviderError

# Enough servers that the stand-in has each of its states.
_EVERY_STATE = 12
_ASKED = 5
_NO_SERVER = "no-such-server-0"


async def _differences(bench: Bench) -> List[str]:
    """Rows whose state is not the stand-in's."""
    async with bench.stand(_EVERY_STATE) as stand:
        servers = stand.world()["accounts"][0]["servers"]
        listed = await bench.listed()
    if servers and not any(matching(listed.entries, server) for server in servers):
        raise Skip(UNMATCHED)
    messages = []
    for server in servers:
        entry = matching(listed.entries, server)
        told = entry.get("state") if entry else None
        if told in SERVER_STATES and told != server["state"]:
            messages.append(
                f"{bench.clean(entry.get('id'), 100)} is {server['state']} at the "
                f'provider; the connector says "{told}".'
            )
    return messages


async def states(bench: Bench) -> Outcome:
    listed = await first_listing(bench)
    words = ", ".join(SERVER_STATES)
    if not bench.real:
        async with bench.stand(_EVERY_STATE):
            listed = await bench.listed()
    messages = [
        f'The state "{bench.clean(entry.get("state"), 64)}" is not one of: {words}.'
        for entry in listed.entries if entry.get("state") not in SERVER_STATES
    ]
    messages = list(dict.fromkeys(messages))
    if not messages and not bench.real:
        messages = await _differences(bench)
    return found(messages)


async def _ask(bench: Bench, session: Any, native_id: str) -> str:
    """The state it answers, or the error's code."""
    try:
        answer = await session.call(
            SERVER_STATE, {"id": native_id}, bench.limits.call_timeout_seconds,
        )
    except ProviderError as exc:
        return exc.code.value
    return str(answer.get("state"))


async def _with_states(bench: Bench, questions) -> Outcome:
    await first_listing(bench)
    if "state" not in bench.need_manifest().capabilities:
        raise Skip('It does not declare "state".')
    spec = await bench.spec()
    try:
        async with bench.connector(spec) as session:
            return await questions(spec, session)
    except ConnectorRefused as exc:
        return failed(bench.clean(str(exc)))


async def matches(bench: Bench) -> Outcome:
    async def questions(spec: Any, session: Any) -> Outcome:
        listed = await bench.list_in(spec, session, Listed(ProcessInfo()))
        for entry in listed.entries[:_ASKED]:
            row, name = str(entry.get("state")), str(entry.get("id"))
            told = await _ask(bench, session, name)
            if told != row:
                return failed(
                    f"Asked for {bench.clean(name, 100)}, the connector says "
                    f"{bench.clean(told, 64)}; the listing said {bench.clean(row, 64)}."
                )
        return passed() if listed.entries else skipped("No server is listed.")

    return await _with_states(bench, questions)


async def unknown_id(bench: Bench) -> Outcome:
    async def questions(spec: Any, session: Any) -> Outcome:
        told = await _ask(bench, session, _NO_SERVER)
        if told != ErrorCode.NOT_FOUND.value:
            return failed(
                "Asked for a server that does not exist, it answered "
                f"{bench.clean(told, 64)}. Answer not_found."
            )
        return passed()

    return await _with_states(bench, questions)


CHECKS = (
    Check(
        "list.states", "A state that is not one of the six, or not the provider's.",
        "The app decides by it what can be done with a server.",
        "Map each of the provider's words to one of the six.", states, FAKE + LIVE + RUN,
    ),
    Check(
        "state.matches", "One server's state differing from its row.",
        "The row and the server's page would disagree.",
        "Map states in one place and use it for both.", matches, FAKE + LIVE,
    ),
    Check(
        "state.unknown-id", "Anything but not_found for a server that is gone.",
        "The app can't tell a deleted server from a broken connector.",
        "Answer not_found when the provider does not know the id.", unknown_id,
        FAKE + LIVE,
    ),
)
