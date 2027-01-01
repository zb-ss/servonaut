"""A connector project on disk, with its own environment."""

from __future__ import annotations

import os
import sysconfig
import venv
from pathlib import Path
from typing import List, Tuple

HERE = Path(__file__).parent
TOKEN = "made-up-token-0123456789"
MANIFEST = """\
contract = 1
id = "community/sloppy"
family = "sloppy"
title = "Sloppy"
version = "1.0.0"
summary = "Misbehaves on request."
license = "MIT"
source = "https://example.net/sloppy"
capabilities = ["list", "state", "tools", "power.start", "power.stop"]
hosts = ["api.example.net"]

[runtime]
python = ">=3.10"
module = "sloppy"

[[settings]]
key = "token"
label = "API token"
kind = "secret"
env = "SLOPPY_TOKEN"
required = true

[[settings]]
key = "zone"
label = "Zone"
kind = "text"
env = "SLOPPY_ZONE"

[[tools]]
name = "resize"
effect = "read"
"""


class Sloppy:
    """A project in *folder*; ``fault`` switches one thing that goes wrong."""

    def __init__(self, folder: Path, fault: str = "good") -> None:
        self.folder = folder
        self.pids = folder / "pids"
        self.package = folder / "src" / "sloppy"
        self.package.mkdir(parents=True)
        code = (HERE / "sloppy_connector.py").read_text(encoding="utf-8")
        self.write(self.package / "__init__.py", code)
        self.write(self.package / "__main__.py", "from . import main\n\nmain()\n")
        self.write(self.package / "connector.toml", MANIFEST)
        self.fault(fault)
        self.write(folder / "pyproject.toml", '[project]\nname = "sloppy"\nversion = "1.0.0"\n')
        (folder / "tests").mkdir()
        self.fake(f"PIDS = {str(self.pids)!r}\n" + (HERE / "sloppy_fake.py").read_text("utf-8"))
        self._environment()

    def write(self, path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")

    def fault(self, fault: str, api: str = "") -> None:
        """*api* is where a real account's connector asks, with no test variable."""
        self.write(
            self.package / "fault.py",
            f"FAULT = {fault!r}\nAPI = {api!r}\nPIDS = {str(self.pids)!r}\n",
        )

    def fake(self, code: str) -> None:
        self.write(self.folder / "tests" / "fake_api.py", code)

    def manifest(self, old: str, new: str) -> None:
        path = self.package / "connector.toml"
        text = path.read_text(encoding="utf-8")
        assert old in text
        self.write(path, text.replace(old, new))

    def _environment(self) -> None:
        root = self.folder / ".venv"
        venv.EnvBuilder(with_pip=False, symlinks=os.name != "nt").create(root)
        paths = {"base": str(root), "platbase": str(root)}
        site = Path(sysconfig.get_path("purelib", vars=paths))
        self.write(site / "sloppy.pth", f"{self.folder / 'src'}\n")

    def started(self) -> List[Tuple[int, str]]:
        """The process ids that ran, with their Python."""
        if not self.pids.exists():
            return []
        lines = self.pids.read_text(encoding="utf-8").splitlines()
        return [(int(line.split()[0]), line.split(" ", 1)[1]) for line in lines]
