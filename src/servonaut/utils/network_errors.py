"""Telling a call nothing answered from one that was answered with an error.

Python, the HTTP libraries and the provider SDKs each name their timeouts
and connection failures differently. A caller retries soon after the first
kind and remembers the second.
"""

from __future__ import annotations

from typing import List, Tuple


def is_no_answer(error: BaseException, also: Tuple[type, ...] = ()) -> bool:
    """Whether *error*, or one it was raised from, is a timeout or a failed connection.

    Then nothing answered, and a little later something may. Anything else
    is an error response (or a local one, like a missing profile). A TLS or
    proxy failure is one too, though the HTTP libraries count it as a
    connection error: a TLS-intercepting or wrongly set proxy does not heal
    in seconds.

    Args:
        also: Further exception types that mean no answer to this caller.
    """
    answered, no_answer = _error_response_types(), _no_answer_types() + also
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if isinstance(error, answered):
            return False
        if isinstance(error, no_answer):
            return True
        error = error.__cause__ or error.__context__
    return False


def _error_response_types() -> Tuple[type, ...]:
    """TLS and proxy errors, which the HTTP libraries file under connection errors."""
    import ssl

    types: List[type] = [ssl.SSLError]
    try:
        import requests

        types += [requests.exceptions.SSLError, requests.exceptions.ProxyError]
    except ImportError:
        pass
    try:
        import botocore.exceptions as botocore_errors

        types += [botocore_errors.SSLError, botocore_errors.ProxyConnectionError]
    except ImportError:
        pass
    return tuple(types)


def _no_answer_types() -> Tuple[type, ...]:
    """Timeout and connection errors of Python and of the provider SDKs' HTTP layers."""
    types: List[type] = [TimeoutError, ConnectionError]
    try:
        import requests

        types += [requests.exceptions.Timeout, requests.exceptions.ConnectionError]
    except ImportError:
        pass
    try:
        import botocore.exceptions as botocore_errors

        # ConnectTimeoutError and EndpointConnectionError are ConnectionErrors.
        types += [botocore_errors.ConnectionError, botocore_errors.ReadTimeoutError,
                  botocore_errors.ConnectionClosedError]
    except ImportError:
        pass
    return tuple(types)
