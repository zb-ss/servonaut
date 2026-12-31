"""The connector's own folder below the home folder."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from servonaut_connector._errors import SetupError

_BASE = ".servonaut-connector"
# Windows: a junction or another redirection is not reported as a link.
_REDIRECT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def private_folder(family: str) -> Path:
    """``<HOME>/.servonaut-connector/<family>``, made on first use, never a link."""
    base = Path.home() / _BASE
    _make(base, f"~/{_BASE}")
    folder = base / family
    _make(folder, f"~/{_BASE}/{family}")
    return folder


def _make(folder: Path, shown: str) -> None:
    try:
        folder.mkdir(mode=0o700)
    except FileExistsError:
        pass
    found = folder.lstat()
    redirected = getattr(found, "st_file_attributes", 0) & _REDIRECT
    if not stat.S_ISDIR(found.st_mode) or redirected:
        raise SetupError(f"{shown} is a link or not a folder. Remove it and start again.")
    if os.name != "nt" and stat.S_IMODE(found.st_mode) != 0o700:
        folder.chmod(0o700)
