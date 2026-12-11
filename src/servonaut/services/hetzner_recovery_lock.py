"""Keep receipt reconciliation outside a live local provider submission."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from servonaut.utils.file_lock import FileLock


@contextmanager
def receipt_submission_lock(directory: Path, marker: str) -> Iterator[bool]:
    if not marker or marker in {".", ".."} or any(character in marker for character in "/\\"):
        raise ValueError("Invalid Hetzner receipt lock reference.")
    lock = FileLock(directory / "submissions" / marker, private_dir=True)
    try:
        acquired = lock.try_acquire()
    except OSError:
        raise ValueError("Could not verify whether this Hetzner submission is in progress.") from None
    try:
        yield acquired
    finally:
        if acquired:
            lock.release()
