"""Whether a provider's failure reaches the app as what it is."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, List, Tuple

from servonaut.connectors.errors import NoAnswer
from servonaut.connectors.session import LIST_SERVERS, SERVER_STATE
from servonaut.connectors.suite.bench import Bench, Skip
from servonaut.connectors.suite.checks.base import (
    FAKE, LIVE, Check, Outcome, Reply, ask, failed, first_listing, passed, skipped,
)
from servonaut.providers.contract import ErrorCode, ProviderError

#: Below the app's limit for a call, above what a client usually waits.
HANG_SECONDS = 15.0
_UNASKED = "It answered without asking the provider, so the fault did not reach it."
_NOT_JSON = "The provider sent something that is not JSON, and the connector "
_REAL_403 = (
    "This provider refuses a wrong credential with 403, so the user is told a right "
    "is missing."
)
_SHAPE = 'A failure must be a normal answer with isError and {"error": {"code", "message"}}. '


async def _under(
    bench: Bench, scenario: str, tool: str = LIST_SERVERS, arguments: Any = None,
    timeout: float = 0, **options: Any,
) -> Tuple[Reply, List[dict]]:
    """One call while the stand-in has *scenario*, and what reached it."""
    await first_listing(bench)
    async with bench.stand() as stand:
        spec = await bench.spec()
        async with bench.connector(spec) as session:
            stand.scenario(scenario, **options)
            reply = await ask(
                session, tool, arguments or {},
                timeout or bench.limits.call_timeout_seconds,
            )
        record = stand.record()
    if not record:
        raise Skip(_UNASKED)
    return reply, record


def _answered(bench: Bench, reply: Reply) -> str:
    return bench.clean(reply.code, 64) if reply.code else "with a list"


def _wrong(spec: Any, bench: Bench) -> Any:
    """*spec* with every secret made wrong."""
    env = dict(spec.env)
    for setting in bench.need_manifest().settings:
        if setting.kind == "secret" and setting.env in env:
            env[setting.env] += "-wrong"
    return replace(spec, env=env)


async def _refused_credential(bench: Bench) -> Reply:
    if not bench.real:
        return (await _under(bench, "unauthorized"))[0]
    if not bench.try_wrong:
        raise Skip(
            "Not tried: some providers lock an account after failed sign-ins. Add "
            "--try-wrong-credential."
        )
    if not bench.secret_forms:
        raise Skip("It has no secret setting.")
    await first_listing(bench)
    spec = _wrong(await bench.spec(), bench)
    async with bench.connector(spec) as session:
        return await ask(session, LIST_SERVERS, {}, bench.limits.call_timeout_seconds)


async def _says_403(bench: Bench) -> bool:
    """Whether the stand-in's provider refuses a wrong credential with 403."""
    if bench.real:
        return False
    async with bench.stand() as stand:
        return stand.world().get("refused_status") == 403


async def credentials(bench: Bench) -> Outcome:
    reply = await _refused_credential(bench)
    # A wrong 401 mapping is caught against the stand-in, so this is the provider's 403.
    if bench.real and reply.code == ErrorCode.PERMISSION_DENIED.value:
        return passed(_REAL_403)
    accepted = [ErrorCode.AUTH_FAILED.value]
    if await _says_403(bench):  # it may be no more than a missing right
        accepted.append(ErrorCode.PERMISSION_DENIED.value)
    if reply.code not in accepted:
        return failed(
            f"With a wrong credential it answered {_answered(bench, reply)}. Answer "
            "auth_failed, so that the user is asked to sign in again."
        )
    return passed()


async def forbidden(bench: Bench) -> Outcome:
    reply, _record = await _under(bench, "forbidden")
    accepted = [ErrorCode.PERMISSION_DENIED.value]
    if await _says_403(bench):  # a 403 may mean a wrong key and nothing else
        accepted.append(ErrorCode.AUTH_FAILED.value)
    if reply.code not in accepted:
        return failed(
            "The provider said the credential may not do this (403); the connector "
            f"answered {_answered(bench, reply)}."
        )
    return passed()


async def down(bench: Bench) -> Outcome:
    reply, _record = await _under(bench, "down")
    if reply.code != ErrorCode.PROVIDER_UNAVAILABLE.value:
        return failed(
            f"The provider was down; the connector answered {_answered(bench, reply)}. "
            "Answer provider_unavailable, so that the app tries again soon."
        )
    return passed()


async def hangs(bench: Bench) -> Outcome:
    listed = await first_listing(bench)
    tool, arguments = LIST_SERVERS, {}
    if "state" in bench.need_manifest().capabilities and listed.entries:
        tool, arguments = SERVER_STATE, {"id": str(listed.entries[0].get("id"))}
    reply, _record = await _under(
        bench, "hang", tool, arguments, HANG_SECONDS, seconds=HANG_SECONDS + 5,
    )
    if reply.timed_out:
        return failed(
            "The provider did not answer and the connector was still waiting after "
            f"{HANG_SECONDS:g} s. Put a time limit on every request."
        )
    return passed()


async def garbage(bench: Bench) -> Outcome:
    await first_listing(bench)
    async with bench.session() as (_spec, session):
        for scenario in ("html", "broken_json", "empty_body"):
            async with bench.stand() as stand:
                stand.scenario(scenario)
                reply = await ask(
                    session, LIST_SERVERS, {}, bench.limits.call_timeout_seconds,
                )
            if reply.lost:
                return failed(_NOT_JSON + "did not answer.")
            if reply.data.get("complete") is True and reply.data.get("servers") == []:
                return failed(_NOT_JSON + "answered with an empty, complete list.")
    return passed()


def _shape_problem(bench: Bench, result: Any) -> str:
    if not result.isError:
        return ""
    content = result.structuredContent
    error = content.get("error") if isinstance(content, dict) else None
    if not isinstance(error, dict):
        return _SHAPE + "This one had no error object."
    code = error.get("code")
    if code not in [item.value for item in ErrorCode]:
        return _SHAPE + f"This one had the unknown code {bench.clean(code, 64)}."
    return ""


async def shape(bench: Bench) -> Outcome:
    await first_listing(bench)
    async with bench.stand() as stand:
        spec = await bench.spec()
        async with bench.connector(spec) as session:
            stand.scenario("down")
            try:
                result = await session.answer(
                    LIST_SERVERS, {}, bench.limits.call_timeout_seconds,
                )
            except NoAnswer:
                return failed(_SHAPE + "This one was a protocol error.")
            except ProviderError:
                return skipped("It gave no answer to judge.")
    problem = _shape_problem(bench, result)
    return failed(problem) if problem else passed()


CHECKS = (
    Check(
        "error.credentials", "Anything but auth_failed for a wrong credential.",
        "Only then is the user asked to sign in again.",
        "Map 401 to auth_failed.", credentials, FAKE + LIVE,
    ),
    Check(
        "error.forbidden", "Anything but permission_denied for a 403.",
        "The user has to change what the credential may do, not the credential.",
        "Map 403 to permission_denied.", forbidden,
    ),
    Check(
        "error.down", "Anything but provider_unavailable while the provider is down.",
        "The app keeps what it has and tries again soon.",
        "Map 5xx and connection errors to provider_unavailable.", down,
    ),
    Check(
        "error.hangs", "A request without a time limit.",
        "The app gives up and ends the connector.",
        "Give every request a time limit of a few seconds.", hangs,
    ),
    Check(
        "error.garbage", "An answer that is not JSON taken for an empty list.",
        "The app would forget every server.",
        "Treat an answer that can't be read as a failure.", garbage,
    ),
    Check(
        "error.shape", "A failure that is not reported as the contract says.",
        "The app can't tell what happened or what to do.",
        "Return isError with an error object that has a known code.", shape,
    ),
)
