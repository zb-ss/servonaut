"""The Python a connector runs in: never the app's own.

What is installed into the app's environment can run inside the app itself, so
a connector there would be outside every limit it is started with.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Iterator, Optional

_MAX_LINKS = 40


def venv_python(folder: Path, os_name: str = os.name) -> Path:
    """The interpreter of the environment ``.venv`` in *folder*."""
    parts = ("Scripts", "python.exe") if os_name == "nt" else ("bin", "python")
    return folder.joinpath(".venv", *parts)


def _same(first: str, second: str) -> bool:
    try:
        return os.path.samefile(first, second)
    except (OSError, ValueError):
        return False


def _link_chain(path: str) -> Iterator[str]:
    """*path* and what each link on the way from it names."""
    for _ in range(_MAX_LINKS):
        yield path
        try:
            target = os.readlink(path)
        except (OSError, ValueError):
            return
        path = os.path.join(os.path.dirname(path), target)


def _environment_of(path: str) -> Optional[str]:
    """The virtual environment that the program at *path* belongs to."""
    folder = os.path.dirname(path)
    for root in (folder, os.path.dirname(folder)):
        if os.path.isfile(os.path.join(root, "pyvenv.cfg")):
            return root
    return None


def is_own_interpreter(python: str) -> bool:
    """Whether *python* would run in the environment the app runs in.

    Only files are looked at. Python finds its environment the same way: the
    first link on the way that stands in one decides.
    """
    for step in _link_chain(python):
        environment = _environment_of(step)
        if environment is not None:
            return _same(environment, sys.prefix)
    # Outside any environment: the app's only if the app is outside one too.
    return sys.prefix == sys.base_prefix and _same(python, sys.executable)
