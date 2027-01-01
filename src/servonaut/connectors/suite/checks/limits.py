"""Whether the provider's "too many requests" is passed on and obeyed."""

from __future__ import annotations

from typing import Tuple

from servonaut.connectors.session import LIST_SERVERS
from servonaut.connectors.suite.bench import Bench, Skip
from servonaut.connectors.suite.checks.base import (
    Check, Outcome, Reply, ask, failed, first_listing, passed,
)
from servonaut.providers.contract import ErrorCode

_WAIT_SECONDS = 60
# A first try and a short retry or two.
_CALM_REQUESTS = 3
_NO_WAIT = "The stand-in says the provider documents no waiting time"


async def _limited(bench: Bench) -> Tuple[Reply, int, int]:
    """Two calls in one process: the first answer and the requests of each."""
    if "limited" not in bench.memo:
        async with bench.stand() as stand:
            # A stand-in that says nothing about it sends a waiting time.
            bench.memo["says_wait"] = stand.world().get("limit_says_wait") is not False
            spec = await bench.spec()
            async with bench.connector(spec) as session:
                stand.scenario("limit", seconds=_WAIT_SECONDS)
                timeout = bench.limits.call_timeout_seconds
                first = await ask(session, LIST_SERVERS, {}, timeout)
                before = len(stand.record())
                await ask(session, LIST_SERVERS, {}, timeout)
                bench.memo["limited"] = first, before, len(stand.record()) - before
    first, before, after = bench.memo["limited"]
    if not before:
        raise Skip("It answered without asking the provider, so it met no limit.")
    return first, before, after


async def reported(bench: Bench) -> Outcome:
    await first_listing(bench)
    reply, _before, _after = await _limited(bench)
    code = bench.clean(reply.code, 64) if reply.code else "with a list"
    says_wait = bench.memo["says_wait"]
    said = (
        f'The provider said "come back in {_WAIT_SECONDS} seconds". The connector '
        if says_wait else "The provider's request limit was reached. The connector "
    )
    if says_wait and not reply.retry_after:
        return failed(f"{said}answered {code} without retry_after_seconds.")
    if reply.code != ErrorCode.RATE_LIMITED.value:
        return failed(f"{said}answered {code}. Answer rate_limited.")
    return passed("" if says_wait else f"{_NO_WAIT}: only the code was checked.")


async def respected(bench: Bench) -> Outcome:
    await first_listing(bench)
    _reply, _before, after = await _limited(bench)
    if not bench.memo["says_wait"]:
        raise Skip(f"{_NO_WAIT}, so there is none to keep to.")
    if after:
        return failed(
            f"The connector asked the provider {after} more times before the time it "
            "was told to wait."
        )
    return passed()


async def calm(bench: Bench) -> Outcome:
    await first_listing(bench)
    _reply, before, _after = await _limited(bench)
    if before > _CALM_REQUESTS:
        return failed(
            f'One call made {before} requests while the provider kept saying "too many".'
        )
    return passed()


CHECKS = (
    Check(
        "limit.reported", "A limit that is not passed on with its time.",
        "The app waits as long as the provider asked, if it is told.",
        "Answer rate_limited with retry_after_seconds.", reported,
    ),
    Check(
        "limit.respected", "Asking again before the time has passed.",
        "A provider may block an account that keeps asking.",
        "Remember when to come back and answer rate_limited until then.", respected,
    ),
    Check(
        "limit.calm", "Many requests for one call while every answer is 'too many'.",
        "It makes the limit last longer.",
        "Retry at most once or twice, after the time asked for.", calm,
    ),
)
