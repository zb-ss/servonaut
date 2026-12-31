"""Start the desktop child with the newer vault format switched on.

For the QA sandbox only: ``desktop_parent.py`` runs this file in place of
``python -m servonaut.desktop.child``.  It is not part of the package.
"""
from __future__ import annotations

import runpy
import sys

# The harness folder must not shadow any module of the child.
del sys.path[0]

from servonaut.services import format2_switch  # noqa: E402

format2_switch.FORMAT2_READY = True
runpy.run_module("servonaut.desktop.child", run_name="__main__", alter_sys=True)
