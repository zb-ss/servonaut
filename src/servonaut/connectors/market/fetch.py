"""The wheel and lock file of a version, to the size and hash that were signed."""

from __future__ import annotations

import threading
import urllib.parse
from pathlib import Path
from typing import Optional, Tuple

from servonaut.connectors.download import WRONG_FILE, DownloadError, download_file
from servonaut.connectors.install.tools import has_hash
from servonaut.connectors.limits import MarketLimits
from servonaut.connectors.market.model import Version

#: The error of a wheel or lock file that is not the signed one.
PACKAGE_CHANGED = "package_changed"


def _fetch(signed_url: str, size: int, sha256: str, folder: Path, base: str,
           limits: MarketLimits, cancel: Optional[threading.Event]) -> Path:
    """One file into *folder*, from *base* and the path of its signed address."""
    path = urllib.parse.urlsplit(signed_url).path
    destination = folder / path.rsplit("/", 1)[-1]
    try:
        download_file(
            f"{base}{path}", destination, sha256=sha256, size=size, max_bytes=size,
            deadline_seconds=limits.package_download_seconds,
            socket_timeout=limits.market_fetch_timeout_seconds, cancel=cancel,
        )
    except DownloadError as exc:
        if exc.code in (WRONG_FILE, "too_large"):
            raise DownloadError(PACKAGE_CHANGED, destination.name) from exc
        raise
    # What is used is what is on the disk, not what went past.
    if not has_hash(destination, sha256):
        raise DownloadError(PACKAGE_CHANGED, destination.name)
    return destination


def fetch_package(
    version: Version, folder: Path, *, base: str, limits: MarketLimits,
    cancel: Optional[threading.Event] = None,
) -> Tuple[Path, Path]:
    """Download the wheel and the lock file of a full *version* into *folder*.

    Args:
        base: Where to fetch from. The signed addresses begin with the
            canonical origin, which the reader has checked.

    Returns:
        The wheel and the lock file.

    Raises:
        DownloadError: ``unreachable``, ``http_error``, ``content_encoded`` or
            ``package_changed``.
        Cancelled: *cancel* was set.
        OSError: The disk refused.
    """
    release = version.release
    if release is None:
        raise ValueError("a version in short form can't be installed")
    wheel = _fetch(
        release.wheel_url, release.wheel_size, version.wheel_sha256, folder, base, limits,
        cancel,
    )
    lock = _fetch(
        release.lock_url, release.lock_size, version.lock_sha256, folder, base, limits,
        cancel,
    )
    return wheel, lock
