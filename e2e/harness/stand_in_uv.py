"""Stands in for ``uv`` in the journeys: run as ``<python> stand_in_uv.py <control> …``.

It takes what ``tests/connectors/install/fake_uv.py`` takes and is as strict,
but it really does the work: ``venv`` makes a virtual environment of this
interpreter, and ``pip install`` reads the requirements file, fetches each pin
from the package index given, checks every hash and unpacks the wheels.

*control* is a folder of the harness:

``installer.json``  ``{"mode": "ok" | "hang" | "fail"}``
``arm.py``          arms the e2e guard; run first here and copied into each
                    environment, so the installed connector is guarded too
``arm.pth``         the folders each environment may import from (the MCP SDK
                    the connector is written with comes from the test run)
"""

from __future__ import annotations

import hashlib
import html.parser
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import venv
import zipfile
from pathlib import Path

_FAKE_UV = Path(__file__).resolve().parents[2] / "tests" / "connectors" / "install" / "fake_uv.py"
_TIMEOUT_SECONDS = 15
# No hang lasts for ever, also when whoever should end it is gone.
_HANG_SECONDS = 120
_ARM_MODULE = "journey_cloud_arm"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    sys.exit(2)


def _mode(control: Path) -> str:
    try:
        return json.loads((control / "installer.json").read_text("utf-8"))["mode"]
    except OSError:
        return "ok"


def _misbehave(control: Path, step: str) -> None:
    """Fail, or hang until the harness says ``ok`` again (the work is then done)."""
    mode = _mode(control)
    if step != "pip" or mode == "ok":
        return
    if mode == "fail":
        _fail("Failed to download a package: connection reset")
    child = subprocess.Popen([sys.executable, "-c", f"import time; time.sleep({_HANG_SECONDS})"])
    (control / "hanging").write_text(json.dumps([os.getpid(), child.pid]), "utf-8")
    deadline = time.monotonic() + _HANG_SECONDS
    while _mode(control) == "hang" and time.monotonic() < deadline:
        time.sleep(0.05)
    child.kill()
    child.wait()


def _site(environment: Path) -> Path:
    if sys.platform == "win32":
        return environment / "Lib" / "site-packages"
    minor = f"python{sys.version_info[0]}.{sys.version_info[1]}"
    return environment / "lib" / minor / "site-packages"


class _Links(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list = []

    def handle_starttag(self, tag: str, attributes: list) -> None:
        if tag == "a":
            self.found += [value for name, value in attributes if name == "href"]


def _get(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=_TIMEOUT_SECONDS) as response:
            return response.read()
    except OSError as exc:
        _fail(f"Failed to fetch {url}: {exc}")


def _from_index(index: str, name: str, version: str) -> bytes:
    page = f"{index.rstrip('/')}/{name}/"
    links = _Links()
    links.feed(_get(page).decode("utf-8"))
    wanted = f"-{version}-"
    for link in links.found:
        url = urllib.parse.urljoin(page, link.partition("#")[0])
        if wanted in url.rsplit("/", 1)[-1]:
            return _get(url)
    _fail(f"No solution found: {name}=={version}")


def _requirements(path: Path):
    """``(name, version or None, address or "", hashes)`` of each requirement."""
    text = path.read_text("utf-8").replace("\\\n", " ")
    for line in filter(None, map(str.strip, text.splitlines())):
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", line)
        if not hashes:
            _fail(f"a hash is required for {line}")
        pin = re.match(r"([a-z0-9-]+)==([^ ;]+)", line)
        if pin:
            yield pin[1], pin[2], "", hashes
            continue
        direct = re.match(r"(\S+) @ (\S+)", line)
        if not direct:
            _fail(f"not a requirement: {line}")
        yield direct[1], None, direct[2], hashes


def _install(control: Path, arguments: list) -> None:
    value = lambda option: arguments[arguments.index(option) + 1]  # noqa: E731
    site = _site(Path(value("--python")).parents[1])
    for name, version, address, hashes in _requirements(Path(value("-r"))):
        if version is None:
            data = Path(urllib.request.url2pathname(urllib.parse.urlsplit(address).path)).read_bytes()
        else:
            data = _from_index(value("--default-index"), name, version)
        if hashlib.sha256(data).hexdigest() not in hashes:
            _fail(f"Hash mismatch for {name}")
        with zipfile.ZipFile(io.BytesIO(data)) as wheel:
            wheel.extractall(site)
    for source, target in (("arm.py", f"{_ARM_MODULE}.py"), ("arm.pth", "journey_cloud.pth")):
        (site / target).write_bytes((control / source).read_bytes())


def main() -> None:
    control, arguments = Path(sys.argv[1]), sys.argv[2:]
    _load(_ARM_MODULE, control / "arm.py")  # the e2e guard, before anything else
    wrong = _load("fake_uv", _FAKE_UV).refusal(arguments, set(os.environ))
    if wrong:
        _fail(wrong)
    with open(control / "installer-calls.jsonl", "a", encoding="utf-8") as stream:
        stream.write(json.dumps({"arguments": arguments, "pid": os.getpid()}) + "\n")
    step = arguments[0]
    _misbehave(control, step)
    if step == "venv":
        venv.EnvBuilder(symlinks=True, with_pip=False).create(arguments[-1])
    elif step == "pip":
        _install(control, arguments)
    else:
        _fail(f"not something the stand-in does: {step}")


if __name__ == "__main__":
    main()
