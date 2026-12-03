"""Notice when an update replaces the installation under a running MCP server.

A client keeps its MCP server running for hours. Python loads modules lazily,
so when an update replaces the files this process reads them from (a packaged
app's ``base_library.zip``, an installed package), a later import reads the
new files with the old process's state and fails in misleading ways: a Vault
credential "could not be verified", data "could not be decompressed".

``InstallWatch`` records the identity of those files when the server starts.
Each tool call compares them again (a few ``stat`` calls, no imports), and once
anything changed every tool returns ``INSTALL_CHANGED_MESSAGE`` instead.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Final

INSTALL_CHANGED_MESSAGE: Final = (
    "Error: Servonaut was updated or reinstalled while this MCP server was "
    "running, so this process can no longer load its own code reliably. "
    "Reconnect this MCP server to use the installed version."
)

# What identifies a file's content for this purpose: an update either writes
# a new file in its place (new inode) or rewrites it (new size or mtime).
_Identity = tuple[int, int, int]

# A packaged build keeps this marker next to its executable.
_BUILD_MARKER: Final = "servonaut-runtime.json"
# A frozen build imports the standard library lazily from this archive.
_FROZEN_LIBRARY: Final = "base_library.zip"


def watched_files() -> tuple[Path, ...]:
    """The files whose replacement means this process runs a removed build."""
    if getattr(sys, "frozen", False):
        executable = Path(sys.executable)
        paths = [executable, executable.parent / _BUILD_MARKER]
        bundle = getattr(sys, "_MEIPASS", None)
        if bundle:
            paths.append(Path(bundle) / _FROZEN_LIBRARY)
        return tuple(paths)
    import servonaut

    return (Path(servonaut.__file__),)


def _identity(path: Path) -> _Identity | None:
    try:
        status = os.stat(path)
    except OSError:
        return None
    return (status.st_ino, status.st_size, status.st_mtime_ns)


class InstallWatch:
    """Compares the installation's files with what they were at start."""

    def __init__(self, paths: Iterable[Path]) -> None:
        self._paths = tuple(paths)
        self._at_start = tuple(_identity(path) for path in self._paths)
        self._changed = False

    @classmethod
    def for_this_process(cls) -> InstallWatch:
        return cls(watched_files())

    def changed(self) -> bool:
        """Whether any watched file was replaced, changed or removed.

        Once true it stays true: the process has loaded the old build.
        """
        if not self._changed:
            self._changed = any(
                _identity(path) != identity
                for path, identity in zip(self._paths, self._at_start)
            )
        return self._changed
