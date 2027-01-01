"""Whether a power call does what it says, once. Only against the stand-in."""

from __future__ import annotations

import asyncio
import time
from typing import Any, List, Tuple

from servonaut.connectors.errors import NoAnswer
from servonaut.connectors.session import POWER, SERVER_STATE
from servonaut.connectors.suite.bench import Bench, Listed, Skip
from servonaut.connectors.suite.checks.base import (
    Check, Outcome, Reply, ask, failed, first_listing, passed, skipped,
)
from servonaut.connectors.suite.checks.listing import matching
from servonaut.providers.contract import (
    SERVER_STATES, ErrorCode, PowerAction, ProviderError,
)

# Longer than a client usually waits for one request.
_SLOW_SECONDS = 11.0
# On top of a slow answer, for the stand-in to finish it.
_SETTLE_SECONDS = 5.0
_POLL_SECONDS = 0.1
_PAST = {"start": "started", "stop": "stopped", "reboot": "rebooted"}


def declared_actions(bench: Bench) -> List[str]:
    capabilities = bench.need_manifest().capabilities
    return [item.value for item in PowerAction if f"power.{item.value}" in capabilities]


async def _declared(bench: Bench) -> List[str]:
    await first_listing(bench)
    found = declared_actions(bench)
    if not found:
        raise Skip("It declares no power action.")
    return found


def _server(bench: Bench, stand: Any, listed: Listed, action: str) -> Tuple[str, str]:
    """A server in the state the action starts from.

    Returns:
        Its id at the provider, and the id the connector listed it under, which
        is what the app sends.
    """
    servers = stand.world()["accounts"][0]["servers"]
    entry = matching(listed.entries, servers[0]) if servers else None
    if entry is None:
        raise Skip("The stand-in's first server is not listed.")
    provider_id = servers[0]["id"]
    state = "stopped" if action == PowerAction.START.value else "running"
    stand.change(state={"id": provider_id, "state": state})
    return provider_id, str(entry.get("id"))


def _changing(stand: Any) -> List[dict]:
    """The requests that are not GET: power requests, and whatever else a connector
    or its provider uses POST for."""
    return [item for item in stand.record() if item.get("method") != "GET"]


def _unfinished(stand: Any) -> bool:
    """Whether the stand-in may still be at work on a request."""
    requests = _changing(stand)
    if all("status" in item for item in requests):
        return any(item["status"] is None for item in requests)
    return len(stand.actions()) < len(requests)


async def _settled(stand: Any, seconds: float) -> None:
    """Wait for a request the connector gave up on.

    The stand-in still carries it out, and must not do that in the world of the
    next check, which would then blame the connector.
    """
    until = time.monotonic() + seconds + _SETTLE_SECONDS
    while _unfinished(stand) and time.monotonic() < until:
        await asyncio.sleep(_POLL_SECONDS)


async def pressed(
    bench: Bench, session: Any, action: str, scenario: str = "ok", **options: Any,
) -> Tuple[Reply, str, str, int, list]:
    """One power call.

    Returns:
        The reply, the server's two ids (see ``_server``), the number of requests
        that are not GET and what the provider carried out.
    """
    listed = await first_listing(bench)
    async with bench.stand() as stand:
        provider_id, native = _server(bench, stand, listed, action)
        stand.scenario(scenario, **options)
        reply = await ask(
            session, POWER, {"id": native, "action": action},
            bench.limits.power_timeout_seconds,
        )
        if "seconds" in options:
            await _settled(stand, options["seconds"])
        sent, done = len(_changing(stand)), stand.actions()
    return reply, provider_id, native, sent, done


async def once(bench: Bench) -> Outcome:
    actions = await _declared(bench)
    tries = [(action, scenario, {}) for action in actions for scenario in ("ok", "power_error")]
    tries.append((actions[0], "power_slow", {"seconds": _SLOW_SECONDS}))
    async with bench.session() as (_spec, session):
        for action, scenario, options in tries:
            _reply, provider_id, _native, _sent, done = await pressed(
                bench, session, action, scenario, **options,
            )
            times = _carried_out(done, provider_id, action)
            if times > 1:
                return failed(
                    f"For one call the provider got the {action} request {times} times. "
                    "Never repeat a request that changes something: a second reboot is "
                    "a second outage."
                )
    return passed()


async def _state_after(bench: Bench, session: Any, action: str) -> str:
    """The sentence for a state that is not the stand-in's, after the action."""
    listed = await first_listing(bench)
    async with bench.stand() as stand:
        provider_id, native = _server(bench, stand, listed, action)
        await ask(
            session, POWER, {"id": native, "action": action},
            bench.limits.power_timeout_seconds,
        )
        told = await ask(
            session, SERVER_STATE, {"id": native}, bench.limits.call_timeout_seconds,
        )
        servers = stand.world()["accounts"][0]["servers"]
    real = next((item["state"] for item in servers if item["id"] == provider_id), None)
    said = told.data.get("state")
    # A word that is none of the contract's is the finding of another check.
    if real and said in SERVER_STATES and said != real:
        return (
            f"{bench.clean(native, 100)} is {real} at the provider; the connector says "
            f'"{bench.clean(said, 64)}".'
        )
    return ""


def _carried_out(done: list, provider_id: str, action: str) -> int:
    """How often the provider carried out *action* on this server."""
    return sum(
        1 for item in done
        if item.get("id") == provider_id and item.get("action") == action
    )


async def _effect_of(bench: Bench, session: Any, action: str) -> str:
    """The sentence for an action that did not do what was answered; "" when it did."""
    reply, provider_id, native, _sent, done = await pressed(bench, session, action)
    name = bench.clean(native, 100)
    if reply.code:
        return f"The {action} of {name} failed: {bench.clean(reply.code, 64)}."
    if reply.data.get("accepted") is True and not _carried_out(done, provider_id, action):
        return (
            'The connector answered "accepted", but the provider got no request to '
            f"{action} {name}."
        )
    if "state" not in bench.need_manifest().capabilities:
        return ""
    return await _state_after(bench, session, action)


async def effect(bench: Bench) -> Outcome:
    actions = await _declared(bench)
    async with bench.session() as (_spec, session):
        for action in actions:
            message = await _effect_of(bench, session, action)
            if message:
                return failed(message)
    return passed()


async def refused(bench: Bench) -> Outcome:
    actions = await _declared(bench)
    async with bench.session() as (_spec, session):
        for action in actions:
            reply, _provider_id, _native, sent, _done = await pressed(
                bench, session, action, "power_refused",
            )
            if not sent:
                continue
            if reply.data.get("accepted") is True:
                answer = '"accepted"'
            elif reply.code == ErrorCode.INTERNAL.value:
                answer = reply.code
            else:
                continue
            return failed(
                f"The provider refused, and the connector answered {answer}. Answer "
                "conflict with a short sentence."
            )
    return passed()


async def undeclared(bench: Bench) -> Outcome:
    await first_listing(bench)
    capabilities = bench.need_manifest().capabilities
    others = [item.value for item in PowerAction if f"power.{item.value}" not in capabilities]
    if not others:
        return skipped("It declares every power action.")
    for action in others:
        listed = await first_listing(bench)
        async with bench.stand() as stand:
            provider_id, native = _server(bench, stand, listed, action)
            spec = await bench.spec()
            async with bench.connector(spec) as session:
                stand.scenario("ok")
                try:
                    # Not through the app's check: the connector itself is asked.
                    await session.answer(
                        POWER, {"id": native, "action": action},
                        bench.limits.power_timeout_seconds,
                    )
                except (NoAnswer, ProviderError):
                    pass
            done = stand.actions()
        if _carried_out(done, provider_id, action):
            return failed(
                f"connector.toml does not declare power.{action}, but the connector "
                f"{_PAST[action]} {bench.clean(native, 100)}."
            )
    return passed()


CHECKS = (
    Check(
        "power.once", "A power request that is sent more than once.",
        "A second reboot is a second outage.",
        "Send a changing request once, also after a timeout or an error.", once,
    ),
    Check(
        "power.effect", '"accepted" without a request, or a wrong state afterwards.',
        "The user believes the server was changed.",
        'Answer "accepted" only after the provider took the request.', effect,
    ),
    Check(
        "power.refused", "A refusal by the provider that is not said.",
        "The user waits for something that will not happen.",
        "Map the provider's refusal to conflict.", refused,
    ),
    Check(
        "power.undeclared", "An action that is carried out although it is not declared.",
        "The manifest is what the user agreed to.",
        "Refuse an action that connector.toml does not declare.", undeclared,
    ),
)
