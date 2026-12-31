"""The README's example connector, written to disk and run as it stands."""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
# A file in the README: its name in backticks, then within a paragraph or so
# the first code block.
_FILE = re.compile(
    r"^`((?:\w+/)*\w+\.(?:py|toml))`(?:(?!^```).)*?^```\w*\n(.*?)^```",
    re.MULTILINE | re.DOTALL,
)


def run(folder: Path, *arguments: str) -> subprocess.CompletedProcess:
    keep = {
        name: os.environ[name] for name in ("PATH", "HOME", "SYSTEMROOT") if name in os.environ
    }
    return subprocess.run(
        [sys.executable, *arguments], cwd=folder, input="", capture_output=True, text=True,
        env={**keep, "PYTHONPATH": str(ROOT / "src")}, timeout=60,
    )


def test_the_readme_example_runs_as_written(tmp_path):
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    files = dict(_FILE.findall(text))
    assert sorted(files) == [
        "pyproject.toml", "servonaut_tinycloud/__init__.py", "servonaut_tinycloud/__main__.py",
        "servonaut_tinycloud/connector.toml", "tests/test_tinycloud.py",
    ]
    for name, content in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(content, encoding="utf-8")
    tested = run(tmp_path, "-m", "pytest", "-q", "-p", "no:cacheprovider")
    assert tested.returncode == 0 and "1 passed" in tested.stdout, tested.stdout + tested.stderr
    started = run(tmp_path, "-m", "servonaut_tinycloud")
    assert (started.returncode, started.stdout) == (0, ""), started.stderr
