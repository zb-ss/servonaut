"""The pretend marketplace as one thing: registry, package index, installer.

A journey or the QA sandbox starts a :class:`Marketplace`, hands
:meth:`Marketplace.child_env` to the processes that run Servonaut and points
their setting ``connectors.package_index_url`` at :attr:`Marketplace.index_url`.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Mapping

from e2e.harness import fake_connector, market_hook
from e2e.harness.fake_package_index import FakePackageIndex
from e2e.harness.fake_registry import FakeRegistry

STAND_IN = Path(__file__).resolve().parent / "stand_in_uv.py"
INSTALLER_MODES = ("ok", "hang", "fail")


class Marketplace:
    """Args:
        control: A new folder inside the test root, for the installer's files.

    Call :meth:`arm` before anything is installed.
    """

    def __init__(self, control: Path) -> None:
        self.control = control
        control.mkdir(parents=True, exist_ok=True)
        self.registry = FakeRegistry()
        self.registry.set_installer = self.installer
        self.index = FakePackageIndex()

    def arm(self, child_env: Mapping[str, str]) -> None:
        """Give the installer and the installed connector the children's guard."""
        arm, pth = fake_connector.arm_files(child_env)
        (self.control / "arm.py").write_text(arm, encoding="utf-8")
        (self.control / "arm.pth").write_text(pth, encoding="utf-8")

    def start(self) -> "Marketplace":
        self.registry.start()
        self.index.start()
        return self

    def stop(self) -> None:
        self.registry.stop()
        self.index.stop()
        shutil.rmtree(self.control, ignore_errors=True)

    @property
    def index_url(self) -> str:
        return self.index.index_url

    def child_env(self) -> dict[str, str]:
        return {
            "SERVONAUT_CONNECTORS_URL": self.registry.url,
            market_hook.ENV: json.dumps({
                "recovery_keys": self.registry.recovery_keys,
                "control": str(self.control), "stand_in": str(STAND_IN),
            }),
        }

    # -- the installer -----------------------------------------------------------

    def installer(self, mode: str) -> None:
        if mode not in INSTALLER_MODES:
            raise ValueError(f"unknown installer mode {mode!r}")
        (self.control / "installer.json").write_text(json.dumps({"mode": mode}), "utf-8")

    @property
    def hanging(self) -> list[int]:
        """The pids of the installer and its own child while it hangs, else []."""
        try:
            return json.loads((self.control / "hanging").read_text("utf-8"))
        except (OSError, ValueError):
            return []

    def installer_calls(self) -> list[list[str]]:
        try:
            lines = (self.control / "installer-calls.jsonl").read_text("utf-8").splitlines()
        except OSError:
            return []
        return [json.loads(line)["arguments"] for line in lines]
