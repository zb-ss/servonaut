"""Point a Servonaut child at the journeys' marketplace.

``child_guard.py`` loads this file by path when the harness set
:data:`ENV`, so it imports the standard library only; the app's modules are
imported by the calls that need them. It changes two things, in memory, in
that process:

* the recovery keys the app trusts, which a release pins in
  ``connectors/market/trust_root.py``, become the pretend registry's;
* the installer and Python of the marketplace become a stand-in
  (``stand_in_uv.py``, run with this interpreter), so that nothing is
  downloaded and no real installer is looked for.

The app itself reads no such variable: this file is not part of the package,
and nothing but the harness's child start-up loads it.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import platform
import shutil
import sys
from pathlib import Path
from types import MappingProxyType
from typing import Any

ENV = "SERVONAUT_E2E_MARKET"
TRUST_MODULE = "servonaut.connectors.market.trust_root"
SERVICE_MODULE = "servonaut.connectors.market.service"


class StandInTools:
    """The builder's ``Tools``: a script for ``uv``, this Python for its own."""

    def __init__(self, control: str, script: str) -> None:
        self._control, self._script = control, Path(script)
        self.uv_version = "0.0.0"
        self.python_version = platform.python_version()

    def uv(self, work: Path, cancel: Any) -> Any:
        from servonaut.connectors.install.builder import Uv
        from servonaut.connectors.private_files import private_folder
        from servonaut.connectors.store import default_root

        tools = private_folder(private_folder(default_root()) / "tools")
        stored = private_folder(tools / "uv-stand-in") / "uv"
        shutil.copyfile(self._script, stored)
        digest = hashlib.sha256(stored.read_bytes()).hexdigest()
        # The copy is what is hashed; the harness's file is what runs.
        return Uv(stored, digest, (sys.executable, str(self._script), self._control))

    def python(self, work: Path, uv: Any, run: Any, cancel: Any) -> Path:
        from servonaut.connectors.private_files import private_folder
        from servonaut.connectors.store import default_root

        pythons = private_folder(private_folder(default_root()) / "python")
        private_folder(pythons / f"cpython-{self.python_version}-stand-in")
        return Path(sys.executable)


def _trust(module: Any, keys: dict) -> None:
    pinned = {key_id: bytes.fromhex(value) for key_id, value in keys.items()}
    module.RECOVERY_KEYS = MappingProxyType(pinned)


def _stand_in(module: Any, control: str, script: str) -> None:
    original = module.ConnectorMarket.__init__

    @functools.wraps(original)
    def init(self: Any, config_manager: Any, *, tools: Any = None, **named: Any) -> None:
        original(self, config_manager, tools=tools or StandInTools(control, script), **named)

    module.ConnectorMarket.__init__ = init


def hooks() -> dict:
    """Module name to what to do once it is imported; {} without the variable."""
    raw = os.environ.get(ENV)
    if not raw:
        return {}
    settings = json.loads(raw)
    return {
        TRUST_MODULE: functools.partial(_trust, keys=settings["recovery_keys"]),
        SERVICE_MODULE: functools.partial(
            _stand_in, control=settings["control"], script=settings["stand_in"],
        ),
    }
