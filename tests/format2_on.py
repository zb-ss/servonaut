"""Run a test session with the newer vault format switched on.

``python -m pytest -p tests.format2_on <tests>``.  Without it the run has the
switch as released.  Only a test run can load this; the app reads nothing that
turns the switch on.

The constant is set the moment its module is loaded: before any test imports
the application, and without this plugin importing it itself, which the suite
refuses until HOME is isolated.
"""
from __future__ import annotations

import importlib.abc
import importlib.machinery
import sys
from types import ModuleType
from typing import Any

_SWITCH = "servonaut.services.format2_switch"


class _SwitchedOn(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self) -> None:
        self._loader: Any = None

    def find_spec(self, name: str, path: Any, target: Any = None) -> Any:
        if name != _SWITCH:
            return None
        spec = importlib.machinery.PathFinder.find_spec(name, path, target)
        if spec is not None:
            self._loader, spec.loader = spec.loader, self
        return spec

    def create_module(self, spec: Any) -> None:
        return None

    def exec_module(self, module: ModuleType) -> None:
        self._loader.exec_module(module)
        module.FORMAT2_READY = True


if _SWITCH in sys.modules:
    sys.modules[_SWITCH].FORMAT2_READY = True
else:
    sys.meta_path.insert(0, _SwitchedOn())


def pytest_report_header() -> str:
    return "vault format 2: switched on for this run"
