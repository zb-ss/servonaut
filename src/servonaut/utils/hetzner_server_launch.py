"""Serialize competing local Hetzner launches that use the same server name."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager

from servonaut.utils.file_lock import FileLock


@contextmanager
def hetzner_server_launch_lock(name: str) -> Iterator[None]:
    from servonaut.config.manager import CONFIG_DIR

    digest = hashlib.sha256(name.casefold().encode()).hexdigest()
    lock = FileLock(CONFIG_DIR / "hetzner-server-launch-locks" / digest, private_dir=True)
    try:
        acquired = lock.try_acquire()
    except OSError:
        raise ValueError("Could not verify whether another Hetzner server launch is in progress.") from None
    if not acquired:
        raise ValueError("A Hetzner server launch with this name is already in progress. Check its status before retrying.")
    try:
        yield
    finally:
        lock.release()
