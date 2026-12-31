"""Start the app as a child process with the newer vault format switched on.

For journeys only: ``python e2e/harness/format2_main.py <arguments>`` stands in
for ``python -m servonaut.main <arguments>``.  It is not part of the package,
and the app reads no variable, flag or file that does the same.
"""
from __future__ import annotations

import runpy
import sys

# The harness folder must not shadow any module of the child.
del sys.path[0]

from servonaut.services import format2_switch  # noqa: E402

format2_switch.FORMAT2_READY = True
runpy.run_module("servonaut.main", run_name="__main__", alter_sys=True)
