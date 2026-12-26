"""Bounded HTTPS downloads, shared by everything that fetches a file.

A redirect can never leave HTTPS, and a transfer that is too large, too slow or
not of the announced size is stopped with :class:`UpdateIntegrityError`.
"""

from __future__ import annotations

import http.client
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from typing import BinaryIO, Final

from servonaut.utils.tls import build_opener

TRANSFER_CHUNK_BYTES: Final = 64 * 1024


class UpdateIntegrityError(ValueError):
    """Raised when a transfer exceeds its size limit or does not match its signed description."""


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to HTTPS URLs so a transfer cannot be downgraded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if urllib.parse.urlsplit(newurl).scheme.lower() != "https":
            raise urllib.error.HTTPError(
                req.full_url, code, "Refusing a redirect to a non-HTTPS URL.", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_https_opener() -> urllib.request.OpenerDirector:
    """Return an opener whose redirects can never leave HTTPS."""
    return build_opener(HttpsOnlyRedirectHandler)


def read_limited(
    response: BinaryIO, *, max_bytes: int, deadline: float
) -> Iterator[bytes]:
    """Yield response chunks, stopping a transfer that is too large or too slow.

    Each chunk is what has arrived (``read1``): ``read`` waits for a full one,
    which a server that trickles can delay far past the deadline. A blocked
    read is bounded by the socket timeout, so the transfer ends within the
    deadline plus one of those.
    """
    received = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("The transfer did not finish before its deadline.")
        chunk = response.read1(TRANSFER_CHUNK_BYTES)
        if not chunk:
            return
        received += len(chunk)
        if received > max_bytes:
            raise UpdateIntegrityError(f"The transfer exceeded its {max_bytes}-byte limit.")
        yield chunk


def require_declared_length(response: http.client.HTTPResponse, expected: int) -> None:
    """Refuse a response whose Content-Length disagrees with the signed byte size."""
    declared = response.headers.get("Content-Length")
    if declared is None:
        return
    try:
        length = int(declared)
    except ValueError:
        raise UpdateIntegrityError("The server sent an invalid Content-Length.") from None
    if length != expected:
        raise UpdateIntegrityError(
            f"The server announced {length} bytes but the release declares {expected}."
        )
