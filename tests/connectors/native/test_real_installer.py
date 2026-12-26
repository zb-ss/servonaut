"""A release built with the pinned ``uv`` and Python, as the app builds one.

It downloads both, so it only runs when ``SERVONAUT_REAL_INSTALLER=1``. The
packages come from PyPI and from an index this test serves on this computer.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import io
import os
import subprocess
import sys
import tarfile
import threading
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from servonaut.config.schema import AppConfig
from servonaut.connectors import launch
from servonaut.connectors.install import builder, releases, tools
from servonaut.connectors.install import pins as pin_file
from servonaut.connectors.install.builder import (
    BuildError,
    ManagedTools,
    Package,
    build_release,
)
from servonaut.connectors.limits import market_limits_from
from servonaut.connectors.market.lockfile import Pin, parse_lock
from servonaut.connectors.market.plan import Plan
from servonaut.connectors.transport import start_command

from ..market.samples import CONNECTOR, MANIFEST, MODULE, version

pytestmark = [
    pytest.mark.skipif(
        os.environ.get("SERVONAUT_REAL_INSTALLER") != "1",
        reason="set SERVONAUT_REAL_INSTALLER=1 to run it; it downloads uv and Python",
    ),
    pytest.mark.timeout(900),
]

_LIMITS = market_limits_from(AppConfig())
# Small packages from PyPI, one of them for one system only. Made with
# ``uv pip compile --universal --generate-hashes``.
_LOCK = b"""\
colorama==0.4.6 ; sys_platform == 'win32' \\
    --hash=sha256:08695f5cb7ed6e0531a20572697297273c47b8cae5a63ffc6d6ed5c201be6e44 \\
    --hash=sha256:4f1d9991f5acc0ca119f9d443620b77f9d6b33703e51011c16baf57afb285fc6
idna==3.10 \\
    --hash=sha256:12f65c9b470abda6dc35cf8e63cc574b1c52b11df2c86030af0ac09b01b13ea9 \\
    --hash=sha256:946d195a0d259cbba61165e88e65941f16e9b36ea6ddb97f00452bae8b1287d3
six==1.17.0 \\
    --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 \\
    --hash=sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81
"""
_MAIN = b"import sys\nimport idna\nimport six\nprint(idna.__version__, six.__version__, sys.prefix)\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _wheel(name: str, number: str = "1.0", contents: dict | None = None, requires=()) -> tuple:
    """A complete wheel: its file name and its bytes."""
    module = name.replace("-", "_")
    info = f"{module}-{number}.dist-info"
    needs = "".join(f"Requires-Dist: {item}\n" for item in requires)
    files = dict({f"{module}/__init__.py": b""} if contents is None else contents)
    files[f"{info}/METADATA"] = (
        f"Metadata-Version: 2.1\nName: {name}\nVersion: {number}\n{needs}".encode()
    )
    files[f"{info}/WHEEL"] = b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    rows = []
    for path, data in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
        rows.append(f"{path},sha256={digest.decode()},{len(data)}")
    files[f"{info}/RECORD"] = "\n".join([*rows, f"{info}/RECORD,,", ""]).encode()
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for path, data in files.items():
            archive.writestr(zipfile.ZipInfo(path, (2027, 1, 1, 0, 0, 0)), data)
    return f"{module}-{number}-py3-none-any.whl", stream.getvalue()


def _source_package(name: str, mark: Path) -> tuple:
    """A source package that leaves *mark* if anything of it is ever run."""
    top = f"{name}-1.0"
    code = f"open({str(mark)!r}, 'w').close()\n"
    files = {
        "pyproject.toml": '[build-system]\nrequires = []\nbuild-backend = "backend"\n'
                          'backend-path = ["."]\n',
        "backend.py": code,
        "setup.py": code,
        "PKG-INFO": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n",
    }
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for path, text in files.items():
            info = tarfile.TarInfo(f"{top}/{path}")
            info.size = len(text.encode())
            archive.addfile(info, io.BytesIO(text.encode()))
    return f"{top}.tar.gz", stream.getvalue()


@contextlib.contextmanager
def _index(files: dict):
    """A package index on this computer: its address and what it was asked."""
    asked: list = []

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):  # uv asks this way before it downloads
            self._answer(with_body=False)

        def do_GET(self):
            self._answer(with_body=True)

        def _answer(self, with_body: bool) -> None:
            asked.append(self.path)
            parts = [part for part in self.path.split("/") if part]
            body, kind = None, "text/html"
            if len(parts) == 2 and parts[0] == "simple":
                links = "".join(
                    f'<a href="/files/{name}#sha256={_sha(data)}">{name}</a>'
                    for name, data in files.items()
                    if name.replace("_", "-").startswith(parts[1] + "-")
                )
                if links:
                    body = f"<!DOCTYPE html><html><body>{links}</body></html>".encode()
            elif len(parts) == 2 and parts[0] == "files" and parts[1] in files:
                body, kind = files[parts[1]], "application/octet-stream"
            self.send_response(200 if body is not None else 404)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body or b"")))
            self.end_headers()
            if with_body:
                self.wfile.write(body or b"")

        def log_message(self, *args) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/simple", asked
    finally:
        server.shutdown()
        server.server_close()


def _files_below(folder: Path, but: Path) -> dict:
    return {
        path.relative_to(folder).as_posix(): _sha(path.read_bytes())
        for path in folder.rglob("*")
        if path.is_file() and but not in path.parents
    }


class _World:
    """One connectors folder, with the pins of this system."""

    def __init__(self, folder: Path) -> None:
        shipped = pin_file.load_pins()
        target = pin_file.detect_target()
        found = shipped.for_target(target)
        # Not a skip: without a pin nobody can install a connector here.
        assert found is not None, f"runtime-pins.json has no usable pin for {target}"
        self.pins, self.target = shipped, found
        self.folder = folder
        self.root = folder / "home of a user" / ".servonaut" / "connectors"
        self.root.parent.mkdir(parents=True)

    def tools(self) -> ManagedTools:
        return ManagedTools(self.root, _LIMITS, self.pins, self.target)

    def build(self, lock=(), *, main: bytes = _MAIN, limits=_LIMITS, env=None):
        """The made-up connector with *lock* as its packages."""
        name, data = _wheel(MODULE.replace("_", "-"), "1.0.0", {
            f"{MODULE}/__init__.py": b"",
            f"{MODULE}/__main__.py": main,
            f"{MODULE}/connector.toml": MANIFEST.encode(),
        })
        wheel = self.folder / "downloads" / _sha(data)[:8] / name
        wheel.parent.mkdir(parents=True, exist_ok=True)
        wheel.write_bytes(data)
        plan = Plan(CONNECTOR, replace(version(), wheel_sha256=_sha(data)))
        return build_release(
            plan, Package(wheel, MANIFEST.encode(), tuple(lock)), root=self.root,
            tools=self.tools(), limits=limits, parent_env=env,
        )

    def start(self, built) -> str:
        """Run the connector as the app starts one; its output."""
        home = self.folder / "account"
        (home / "tmp").mkdir(parents=True, exist_ok=True)
        env = {
            **launch.system_variables(os.environ, os.name),
            **launch.folder_variables(home, os.name),
        }
        done = subprocess.run(
            start_command(str(built.python), "-m", MODULE), env=env, cwd=home,
            capture_output=True, text=True, timeout=60,
        )
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    def releases(self) -> set:
        return {path.name for path in (self.root / "releases").glob("*/*") if path.is_dir()}

    def python_folder(self) -> Path:
        (folder,) = (
            path for path in (self.root / "python").glob(f"cpython-{self.pins.python_version}*")
            if not path.is_symlink()
        )
        return folder

    def shared_python(self, built) -> str:
        return releases.shared_python_state(self.root, built.python)


@pytest.fixture(scope="module")
def world(tmp_path_factory) -> _World:
    return _World(tmp_path_factory.mktemp("real"))


def _hostile(world: _World, trap: str) -> dict:
    """A home, the folders above the releases and variables that point elsewhere."""
    home = world.root.parent.parent
    settings = f'index-url = "{trap}"\nno-binary = true\npython-preference = "only-system"\n'
    pip = f"[global]\nindex-url = {trap}\n"
    project = (
        '[project]\nname = "x"\nversion = "1"\nrequires-python = ">=3.13"\n'
        f'[tool.uv]\nindex-url = "{trap}"\n'
    )
    releases.private_folder(world.root)
    for name, text in {
        ".config/uv/uv.toml": settings, ".config/pip/pip.conf": pip,
        "AppData/Roaming/uv/uv.toml": settings, "AppData/Roaming/pip/pip.ini": pip,
    }.items():
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text(text)
    for folder in (home, world.root.parent, world.root):
        (folder / ".python-version").write_text("3.9\n")
        (folder / "uv.toml").write_text(settings)
        (folder / "pyproject.toml").write_text(project)
    addresses = (
        "UV_INDEX_URL", "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_FIND_LINKS",
        "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_PYTHON_INSTALL_MIRROR",
    )
    return {
        **os.environ,
        **launch.folder_variables(home, os.name),
        **{name: trap for name in addresses},
        "XDG_CONFIG_HOME": str(home / ".config"),
        "UV_CONFIG_FILE": str(home / ".config" / "uv" / "uv.toml"),
        "UV_NO_BINARY": "1", "UV_PYTHON": "3.9", "UV_NO_VERIFY_HASHES": "1",
        "UV_REQUIRE_HASHES": "0", "VIRTUAL_ENV": str(home / "nowhere"),
        "PYTHONPATH": str(home), "PYTHONSTARTUP": str(home / "nowhere"),
    }


@pytest.fixture(scope="module")
def first(world):
    """The first install, which also fetches uv and Python, under hostile settings."""
    with _index({}) as (trap, asked):
        env = _hostile(world, trap)
        home = world.root.parent.parent
        before = _files_below(home, world.root), _files_below(Path.home(), world.root)
        built = world.build(parse_lock(_LOCK, max_pins=10), env=env)
        after = _files_below(home, world.root), _files_below(Path.home(), world.root)
    return built, asked, before, after


def test_the_packages_of_the_lock_file_are_installed(world, first):
    built = first[0]

    site = releases.site_packages(built.path / "venv", world.pins.python_version)
    found = {path.name for path in site.glob("*.dist-info")}
    expected = {"idna-3.10.dist-info", "six-1.17.0.dist-info", f"{MODULE}-1.0.0.dist-info"}
    if sys.platform == "win32":
        expected.add("colorama-0.4.6.dist-info")
    assert found == expected


def test_hostile_settings_change_nothing(first):
    _built, asked, before, after = first

    assert asked == []
    assert after == before, "something was written outside the connectors folder"


def test_the_environment_works_after_the_rename(world, first):
    built = first[0]

    said = world.start(built)

    assert said.startswith("3.10 1.17.0 ")
    assert os.path.samefile(said.split(" ", 2)[2], built.path / "venv")
    assert not list((world.root / "staging").iterdir())


def test_a_run_leaves_everything_as_it_was_installed(world, first):
    built = first[0]

    world.start(built)

    assert releases.tree_digest(built.path / "venv") == built.tree_sha256
    assert world.shared_python(built) == releases.UNCHANGED


def test_the_standard_library_has_its_byte_code(world, first):
    """Without it every start of a connector would compile it again."""
    folder = world.python_folder()
    assert list(folder.rglob("json/__pycache__/decoder.*.pyc"))
    before = releases.tree_digest(folder)
    interpreter = tools._interpreter(folder)

    subprocess.run(
        [str(interpreter), "-I", "-c", "import asyncio, ssl, json, sqlite3, unittest"],
        check=True, timeout=60,
    )

    assert releases.tree_digest(folder) == before


def _good():
    return _wheel("good-one")


def _pin(item: tuple, name: str, number: str = "1.0", marker: str = "", hashes=None) -> Pin:
    return Pin(name, number, marker, (_sha(item[1]),) if hashes is None else hashes)


def _wrong_hash(mark):
    good = _good()
    return [good], [_pin(good, "good-one", hashes=("0" * 64,))]


def _no_hash(mark):
    good = _good()
    return [good], [_pin(good, "good-one", hashes=())]


def _missing_dependency(mark):
    needs = _wheel("needs-more", requires=["hidden-dep"])
    return [needs, _wheel("hidden-dep")], [_pin(needs, "needs-more")]


def _source_only(mark):
    source = _source_package("only-source", mark)
    return [source], [_pin(source, "only-source")]


def _two_versions(mark):
    old, new = _good(), _wheel("good-one", "2.0")
    return [old, new], [
        _pin(old, "good-one", marker="python_version >= '3.0'"),
        _pin(new, "good-one", "2.0", marker="python_version >= '3.1'"),
    ]


# What makes each one, and what the installer says about it.
_REFUSED = {
    "a wrong hash": (_wrong_hash, "Hash mismatch"),
    "no hash": (_no_hash, "must have a hash"),
    "a dependency that is not in the file": (_missing_dependency, "hidden-dep"),
    "only a source package": (_source_only, "only-source"),
    "two versions that both apply": (_two_versions, "good-one"),
}


@pytest.mark.parametrize("how", list(_REFUSED))
def test_what_is_refused_leaves_nothing(world, first, tmp_path, how):
    mark = tmp_path / "was-run"
    make, said = _REFUSED[how]
    files, pins = make(mark)
    before = world.releases()

    with _index(dict(files)) as (address, asked):
        with pytest.raises(BuildError) as caught:
            world.build(pins, limits=replace(_LIMITS, package_index_url=address))

    assert caught.value.code == "install_failed", caught.value
    assert said.lower() in getattr(caught.value.__cause__, "output", "").lower()
    assert asked or how == "no hash"  # refused before uv asks anything
    assert world.releases() == before
    assert list((world.root / "staging").iterdir()) == []
    assert not mark.exists(), "code of a package ran"


def test_the_same_index_serves_a_good_lock(world, first):
    """So that the refusals above are not the index's."""
    good = _good()
    with _index(dict([good])) as (address, _asked):
        built = world.build(
            [_pin(good, "good-one")], main=b"import good_one\nprint('ok')\n",
            limits=replace(_LIMITS, package_index_url=address),
        )

    assert world.start(built) == "ok"


def test_a_start_hook_runs_no_sooner_than_the_connector(world, first, tmp_path):
    mark = tmp_path / "hook-ran"
    hook = f"import pathlib; pathlib.Path({str(mark)!r}).touch()\n".encode()
    package = _wheel("start-hook", contents={"start_hook.py": b"", "start_hook.pth": hook})

    with _index(dict([package])) as (address, _asked):
        built = world.build(
            [_pin(package, "start-hook")], main=b"print('ok')\n",
            limits=replace(_LIMITS, package_index_url=address),
        )

    assert not mark.exists()
    world.start(built)
    assert mark.exists()  # so the check above could have seen it


def test_a_changed_archive_of_python_is_refused_by_us_and_by_uv(world, first, tmp_path):
    pin = world.target.python
    archive = tmp_path / "archive"
    builder.download_file(
        pin.url, archive, sha256=pin.sha256, max_bytes=_LIMITS.tool_max_archive_bytes,
        deadline_seconds=_LIMITS.tool_download_seconds,
        socket_timeout=_LIMITS.market_fetch_timeout_seconds,
    )
    data = bytearray(archive.read_bytes())
    data[len(data) // 2] ^= 1
    uv = world.tools().uv(tmp_path, None)

    def changed(url, destination, **_kwargs):
        destination.write_bytes(data)

    (tmp_path / "work").mkdir()
    with pytest.raises(tools.ToolError) as caught:
        tools.ensure_python(
            tmp_path / "ours", tmp_path / "work", world.pins.python_version, pin, uv=uv.path,
            uv_sha256=uv.sha256, fetch=changed, run=None,
            limits=tools.ToolLimits(10**9, 10**9, 60),
        )
    assert caught.value.code == tools.WRONG_FILE

    mirrored = tools._mirrored(tmp_path / "mirror", pin.url)
    mirrored.parent.mkdir(parents=True)
    mirrored.write_bytes(data)
    pythons = tmp_path / "uv's own"
    env = {
        **launch.system_variables(os.environ, os.name),
        **launch.folder_variables(tmp_path / "uv-home", os.name),
        "UV_NO_CONFIG": "1", "UV_CACHE_DIR": str(tmp_path / "cache"),
        "UV_PYTHON_INSTALL_DIR": str(pythons), "UV_PYTHON_INSTALL_BIN": "0",
        "UV_PYTHON_INSTALL_REGISTRY": "0",
        "UV_PYTHON_INSTALL_MIRROR": (tmp_path / "mirror").as_uri(),
    }
    (tmp_path / "uv-home" / "tmp").mkdir(parents=True)
    done = subprocess.run(
        [*uv.command, "python", "install", world.pins.python_version], env=env, cwd=tmp_path,
        capture_output=True, text=True, timeout=300,
    )
    assert done.returncode != 0
    assert not list(pythons.glob(f"cpython-{world.pins.python_version}*"))


def test_one_changed_byte_of_a_release_is_seen(world, first):
    built = world.build(parse_lock(_LOCK, max_pins=10))
    ref = releases.ReleaseRef(world.root, CONNECTOR.family, built.name)
    assert releases.is_unchanged(ref)
    site = releases.site_packages(built.path / "venv", world.pins.python_version)
    module = site / "six.py"
    data = bytearray(module.read_bytes())
    data[3] ^= 1

    module.write_bytes(data)

    assert not releases.is_unchanged(ref)


# Last: it replaces the Python the tests above share.
def test_a_changed_shared_python_is_seen_and_replaced(world, first):
    built = first[0]
    folder = world.python_folder()
    (module,) = folder.rglob("json/decoder.py")
    original = module.read_bytes()
    module.write_bytes(original[:3] + bytes([original[3] ^ 1]) + original[4:])
    assert world.shared_python(built) == releases.CHANGED

    again = world.build(parse_lock(_LOCK, max_pins=10))

    assert module.read_bytes() == original
    assert world.shared_python(again) == releases.UNCHANGED
    assert world.shared_python(built) == releases.UNCHANGED
    assert world.start(built).startswith("3.10 ")  # the others keep working
    assert releases.tree_digest(built.path / "venv") == built.tree_sha256
