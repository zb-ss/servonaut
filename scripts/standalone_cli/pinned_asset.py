"""Bounded download and single-member extraction of checksum-pinned assets.

The code is ``servonaut.utils.pinned_asset``. Build tooling also runs from a
checkout where the package is not installed, so that file is loaded by its
path, and becomes this module.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SOURCE = Path(__file__).resolve().parents[2] / "src" / "servonaut" / "utils" / "pinned_asset.py"
_spec = importlib.util.spec_from_file_location(__name__, _SOURCE)
_module = importlib.util.module_from_spec(_spec)
# Registered before it runs: a dataclass looks its module up by name.
sys.modules[__name__] = _module
_spec.loader.exec_module(_module)
