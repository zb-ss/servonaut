"""Why a request to a cloud provider got no answer.

The verdict is neutral; each provider words it for its users. No library is
imported here: an exception of a library can only arrive once it is loaded.
"""

from __future__ import annotations

import asyncio
import math
import ssl
import sys
from enum import Enum
from typing import Any, Iterator, List, Mapping, Optional, Set, Tuple

_TIMEOUT_TYPES = (
    ("httpx", ("TimeoutException",)),
    ("requests.exceptions", ("Timeout",)),
    ("azure.core.exceptions", ("ServiceRequestTimeoutError", "ServiceResponseTimeoutError")),
)
_UNREACHABLE_TYPES = (
    ("httpx", ("TransportError",)),
    ("requests.exceptions", ("ConnectionError",)),
    ("azure.core.exceptions", ("ServiceRequestError", "ServiceResponseError")),
)


class TransportFailure(str, Enum):
    TLS = "tls"  # certificates or a proxy: waiting does not help
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    OTHER = "other"


def transport_failure(exc: BaseException) -> TransportFailure:
    """What went wrong, judged from *exc* and everything it wraps."""
    if tls_failure(exc):
        return TransportFailure.TLS
    found = list(_causes(exc))
    timeouts = (TimeoutError, asyncio.TimeoutError) + _loaded_types(_TIMEOUT_TYPES)
    if any(isinstance(cause, timeouts) for cause in found):
        return TransportFailure.TIMEOUT
    unreachable = (ConnectionError,) + _loaded_types(_UNREACHABLE_TYPES)
    if any(isinstance(cause, unreachable) for cause in found):
        return TransportFailure.UNREACHABLE
    return TransportFailure.OTHER


def tls_failure(exc: BaseException) -> bool:
    """Whether a TLS or proxy problem is anywhere behind *exc*."""
    return any(
        isinstance(cause, ssl.SSLError)
        or type(cause).__name__ == "ProxyError"
        # requests reports a missing CA bundle as a plain OSError.
        or (isinstance(cause, OSError) and "TLS CA certificate bundle" in str(cause))
        for cause in _causes(exc)
    )


def retry_after_header(headers: Mapping[str, str]) -> Optional[float]:
    """The seconds a ``Retry-After`` header asks for; None without a usable one."""
    for name, value in headers.items():
        text = value.strip()
        if name.lower() == "retry-after" and text.isascii() and text.isdigit():
            seconds = float(text)
            return seconds if math.isfinite(seconds) else None
    return None


def _loaded_types(wanted: Tuple[Tuple[str, Tuple[str, ...]], ...]) -> Tuple[type, ...]:
    """The named exception types of the libraries that are already imported."""
    types: List[type] = []
    for module_name, names in wanted:
        module = sys.modules.get(module_name)
        found = (getattr(module, name, None) for name in names)
        types += [kind for kind in found if isinstance(kind, type)]
    return tuple(types)


def _causes(exc: BaseException) -> Iterator[BaseException]:
    """*exc* and every exception it wraps.

    Libraries wrap in different ways: chaining, an argument, ``reason`` or
    ``inner_exception``.
    """
    seen: Set[int] = set()
    pending: List[Any] = [exc]
    while pending:
        cause = pending.pop()
        if not isinstance(cause, BaseException) or id(cause) in seen:
            continue
        seen.add(id(cause))
        yield cause
        pending += [cause.__cause__, cause.__context__]
        pending += [getattr(cause, "reason", None), getattr(cause, "inner_exception", None)]
        pending += list(cause.args)
