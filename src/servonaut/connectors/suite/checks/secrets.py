"""Where the credential turns up, judged on what the connector itself sends.

A sentence names the setting and the place, never what was found there.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterator, List, Optional, Tuple

from servonaut.connectors.errors import NoAnswer
from servonaut.connectors.session import LIST_SERVERS, SERVER_STATE
from servonaut.connectors.suite.bench import Bench, basic_pairs
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, Check, Outcome, ask, failed, first_listing, found, passed, skipped,
    warning,
)
from servonaut.connectors.transport import ProcessInfo
from servonaut.providers.contract import ProviderError

_FIELDS = ("name", "type", "region", "tags", "hostname", "ssh_username", "id")


def _in(bench: Bench, value: object) -> List[str]:
    """The settings whose value, in any form, is in *value*."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    text = f"{text}\n{basic_pairs(text)}"
    return [
        label for label, forms in bench.secret_forms.items()
        if any(form and form in text for form in forms)
    ]


def _places(result: Any) -> Iterator[Tuple[str, object]]:
    """The parts of an answer, apart from the servers."""
    data = result.structuredContent
    if not isinstance(data, dict):
        yield "an answer", " ".join(getattr(item, "text", "") for item in result.content)
        return
    for key, value in data.items():
        if key == "error":
            yield "an error message", value
        elif key == "problems":
            yield "a problem of the listing", value
        elif key != "servers":
            yield "an answer", value


async def _heard(bench: Bench, scenario: Optional[str], status: int = 500) -> List[tuple]:
    """``(place, text)`` of everything one start says, under *scenario*."""
    spec, info, heard = await bench.spec(), ProcessInfo(), []
    calls = [(LIST_SERVERS, {})]
    listed = await first_listing(bench)
    if "state" in bench.need_manifest().capabilities and listed.entries:
        calls.append((SERVER_STATE, {"id": str(listed.entries[0].get("id"))}))
    async with bench.connector(spec, info) as session:
        if scenario:
            async with bench.stand() as stand:
                stand.scenario(scenario, status=status)
                await _call(bench, session, calls, heard)
        else:
            await _call(bench, session, calls, heard)
    heard.append(("the error output", info.stderr.decode("utf-8", "replace")))
    return heard


async def _call(bench: Bench, session: Any, calls: list, heard: list) -> None:
    for tool, arguments in calls:
        try:
            result = await session.answer(
                tool, arguments, bench.limits.call_timeout_seconds,
            )
        except (NoAnswer, ProviderError):
            continue
        heard.extend(_places(result))


async def errors(bench: Bench) -> Outcome:
    await first_listing(bench)
    if not bench.secret_forms:
        return skipped("It has no secret setting.")
    runs: List[tuple] = [(None, 500)]
    if not bench.real:
        runs += [("echo", 500), ("echo", 401)]
    messages: Dict[str, None] = {}
    for scenario, status in runs:
        for place, value in await _heard(bench, scenario, status):
            for label in _in(bench, value):
                messages[f"The {bench.clean(label, 64)} is in {place}."] = None
    return found(list(messages))


async def fields(bench: Bench) -> Outcome:
    listed = await first_listing(bench)
    messages: Dict[str, None] = {}
    for entry in listed.entries:
        for name in _FIELDS:
            if name not in entry:
                continue
            for label in _in(bench, entry[name]):
                messages[f"The {bench.clean(label, 64)} is in the {name} of a server."] = None
    return found(list(messages))


async def _record(bench: Bench, scenario: str) -> list:
    """The requests of one listing."""
    await first_listing(bench)
    async with bench.stand() as stand:
        spec = await bench.spec()
        async with bench.connector(spec) as session:
            stand.scenario(scenario)
            await ask(session, LIST_SERVERS, {}, bench.limits.call_timeout_seconds)
        return stand.record()


async def redirect(bench: Bench) -> Outcome:
    record = await _record(bench, "redirect")
    if any(item.get("listener") == "other" and item.get("credential_in") for item in record):
        return failed(
            "The provider redirected to another address and the connector sent the "
            "credential there."
        )
    return passed()


async def address(bench: Bench) -> Outcome:
    record = await _record(bench, "ok")
    if any(
        place.startswith("query:") or place == "path"
        for item in record for place in item.get("credential_in", [])
    ):
        return warning(
            "The credential is sent in the address, where proxies and logs keep it. Use "
            "a header if the provider allows it."
        )
    return passed()


async def declared_hosts(bench: Bench) -> Outcome:
    record = await _record(bench, "ok")
    named = {str(item.get("host")) for item in record if item.get("host")}
    if not named:
        return skipped("It does not say which host it means (header X-Kit-Host).")
    listed = {host.lower() for host in (await bench.spec()).hosts}
    return found([
        f"It contacts {bench.clean(host, 100)}, which connector.toml does not list under "
        "hosts."
        for host in sorted(named) if host.lower() not in listed
    ])


CHECKS = (
    Check(
        "secret.errors", "A credential in a message, a problem or the error output.",
        "Messages are shown, logged and sent to agents.",
        "Never put a provider's answer or an exception's text into a message.", errors,
        FAKE + LIVE,
    ),
    Check(
        "secret.fields", "A credential in a field of a server.",
        "Server lists are saved and shown.",
        "Take such text out of the fields.", fields, FAKE + LIVE,
    ),
    Check(
        "secret.redirect", "The credential sent on to where a redirect points.",
        "Whoever answers there gets the account.",
        "Do not follow a redirect to another address with the credential.", redirect,
    ),
    Check(
        "secret.address", "The credential in the address of a request (a warning).",
        "Addresses end up in the logs of proxies and servers.",
        "Send it in a header.", address,
    ),
    Check(
        "hosts.declared", "A host that the manifest does not list.",
        "The user is told which hosts the connector contacts.",
        "List every host under hosts in connector.toml.", declared_hosts,
    ),
)
