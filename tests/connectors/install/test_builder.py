"""Building a release, with a stand-in ``uv`` and the tests' own Python."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from servonaut.config.schema import AppConfig
from servonaut.connectors.install import builder, releases
from servonaut.connectors.install.builder import (
    STEPS,
    BuildError,
    ManagedTools,
    Package,
    Uv,
    build_release,
)
from servonaut.connectors.install.pins import PythonPin, RuntimePins, UvPin
from servonaut.connectors.limits import market_limits_from
from servonaut.connectors.market.lockfile import Pin
from servonaut.connectors.market.plan import Plan

from . import fake_uv
from ..market.fake_host import Answer, serving
from ..market.samples import CONNECTOR, MANIFEST, MODULE, files, version, wheel

_WHEEL = wheel(files())
_SHA = hashlib.sha256(_WHEEL).hexdigest()
_VERSION = replace(version(), wheel_sha256=_SHA)
_PLAN = Plan(CONNECTOR, _VERSION)
_PINS = (
    Pin("some-library", "2.0", "", ("c" * 64,)),
    Pin("only-there", "1.0", "sys_platform == 'nowhere'", ("d" * 64,)),
)
_LIMITS = replace(
    market_limits_from(AppConfig()), install_min_free_bytes=1,
    install_command_seconds=30, install_stall_seconds=30, install_total_seconds=60,
)
_FAKE = Path(__file__).with_name("fake_uv.py")


class _Tools:
    uv_version, python_version = "0.1.0", "3.12.14"

    def __init__(self, folder: Path) -> None:
        folder.mkdir()
        self.folder = folder
        self.fake = Path(shutil.copy(_FAKE, folder / "fake_uv.py"))

    def uv(self, work: Path, cancel) -> Uv:
        sha = hashlib.sha256(self.fake.read_bytes()).hexdigest()
        return Uv(self.fake, sha, (sys.executable, "-B", str(self.fake)))

    def python(self, work: Path, uv: Uv, run, cancel) -> Path:
        return Path(sys.executable)

    def behave(self, **how: str) -> None:
        (self.folder / "behaviour.json").write_text(json.dumps(how))

    def calls(self) -> list:
        lines = (self.folder / "calls.jsonl").read_text("utf-8").splitlines()
        return [json.loads(line) for line in lines]


@pytest.fixture
def tools(tmp_path) -> _Tools:
    return _Tools(tmp_path / "fake")


@pytest.fixture
def package(tmp_path) -> Package:
    path = tmp_path / f"{MODULE}-1.0.0-py3-none-any.whl"
    path.write_bytes(_WHEEL)
    return Package(path, MANIFEST.encode("utf-8"), _PINS)


@pytest.fixture
def root(tmp_path) -> Path:
    # A space and a letter outside ASCII, as in a user's name.
    folder = tmp_path / "my földer"
    folder.mkdir()
    return folder / "connectors"


def _build(root, tools, package, *, limits=_LIMITS, **kwargs):
    return build_release(_PLAN, package, root=root, tools=tools, limits=limits, **kwargs)


def _fails(root, tools, package, **kwargs) -> BuildError:
    with pytest.raises(BuildError) as caught:
        _build(root, tools, package, **kwargs)
    _nothing_left(root)
    return caught.value


def _nothing_left(root: Path) -> None:
    assert list((root / "staging").glob("*")) == []
    assert list(root.glob("releases/*/*")) == []


def test_a_release(root, tools, package):
    steps: list = []

    built = _build(root, tools, package, progress=lambda *step: steps.append(step))

    hashes = f"{_SHA[:8]}{_VERSION.lock_sha256[:8]}"
    assert built.name == f"1.0.0-{hashes}"
    assert built.path == root / "releases" / "madecloud" / built.name
    assert sorted(p.name for p in built.path.iterdir()) == ["release.json", "venv"]
    assert built.python.is_file()
    assert [name for name, _, _ in steps] == list(STEPS)
    assert {total for _, _, total in steps} == {len(STEPS)}
    record = releases.read_record(built.path)
    assert record.pop("built_at").endswith("Z")
    assert record == {
        "id": "community/madecloud", "version": "1.0.0", "wheel_sha256": _SHA,
        "lock_sha256": _VERSION.lock_sha256, "python": "3.12.14", "uv": "0.1.0",
        "tree_sha256": built.tree_sha256,
    }
    assert releases.tree_digest(built.path / "venv") == built.tree_sha256
    assert list(built.path.rglob("*.pyc"))  # compiled before the digest
    assert list((root / "staging").iterdir()) == []


@pytest.mark.parametrize("arguments, variables, wrong", [
    (["python", "install", "3.12.14"],
     {"UV_PYTHON_INSTALL_MIRROR", "UV_PYTHON_INSTALL_BIN", "UV_PYTHON_INSTALL_DIR",
      "UV_PYTHON_INSTALL_REGISTRY", "UV_NO_CONFIG"}, ""),
    (["pip", "install", "--no-build", "--only-binary", ":all:"], set(),
     "--no-build cannot be used with --only-binary"),
    (["pip", "install", "--no-such"], set(), "unexpected argument --no-such"),
    (["venv", "--python", "3.12.14", "x"], {"UV_NO_SUCH"}, "unknown variables ['UV_NO_SUCH']"),
])
def test_the_stand_in_is_strict(arguments, variables, wrong):
    assert fake_uv.refusal(arguments, variables) == wrong


def test_what_uv_is_asked(root, tools, package):
    _build(root, tools, package)

    venv, install = tools.calls()
    assert venv["arguments"][:3] == ["venv", "--python", "3.12.14"]
    assert install["arguments"][:2] == ["pip", "install"]
    assert install["arguments"][4:12] == [
        "--require-hashes", "--only-binary", ":all:", "--link-mode",
        "copy", "--default-index", "https://pypi.org/simple", "-r",
    ]
    lines = install["requirements"].splitlines()
    assert lines[0] == f"some-library==2.0 --hash=sha256:{'c' * 64}"
    assert lines[1].startswith("only-there==1.0 ; sys_platform == 'nowhere' --hash=")
    assert lines[2].startswith(f"{MODULE} @ file:")
    assert lines[2].endswith(f"--hash=sha256:{_SHA}")
    assert len(lines) == 3


def test_the_environment_is_built_from_nothing(root, tools, package, tmp_path, monkeypatch):
    home = tmp_path / "home"
    for name in (".config/uv/uv.toml", ".config/pip/pip.conf", "pip/pip.ini", "uv/uv.toml"):
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text("index-url = 'https://index.invalid'")
    hostile = {
        name: "hostile" for name in (
            "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_CONFIG_FILE", "UV_PYTHON",
            "PIP_INDEX_URL", "PIP_CONFIG_FILE", "PYTHONPATH", "PYTHONHOME",
            "PYTHONSTARTUP", "VIRTUAL_ENV", "XDG_CONFIG_HOME", "AWS_PROFILE",
            "LD_PRELOAD_HINT",
        )
    }
    mine = {
        **hostile, "HOME": str(home), "APPDATA": str(home), "PATH": "hostile",
        "LANG": "C.UTF-8", "HTTPS_PROXY": "http://proxy.invalid:3128",
        "SSL_CERT_FILE": "made-up.pem",
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
    }

    _build(root, tools, package, parent_env=mine)

    for call in tools.calls():
        env = call["env"]
        staging = Path(call["cwd"])
        assert "hostile" not in env.values()
        assert env["UV_NO_CONFIG"] == "1" and env["UV_PYTHON_DOWNLOADS"] == "never"
        assert env["HTTPS_PROXY"] == "http://proxy.invalid:3128"
        assert env["SSL_CERT_FILE"] == "made-up.pem"
        assert Path(env["HOME"]) == staging / "home"
        assert Path(env["UV_CACHE_DIR"]) == staging / "cache"
        assert Path(env["UV_PYTHON_INSTALL_DIR"]) == root / "python"
        ours = {
            name for name in env
            if name.startswith(("UV_", "PIP_", "PYTHON")) and name not in ("PYTHONIOENCODING",)
        }
        assert ours == {
            "UV_NO_CONFIG", "UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR",
            "UV_PYTHON_PREFERENCE", "UV_PYTHON_INSTALL_BIN",
            "UV_PYTHON_INSTALL_REGISTRY", "UV_PYTHON_DOWNLOADS", "UV_NO_PROGRESS",
            "PYTHONDONTWRITEBYTECODE", "PYTHONNOUSERSITE",
        }


@pytest.mark.parametrize("step, how, code", [
    ("venv", "exit1", "install_failed"),
    ("pip", "exit1", "install_failed"),
    ("pip", "exit2", "install_failed"),
    ("venv", "no_space", "disk_full"),
    ("pip", "no_space", "disk_full"),
    ("pip", "nothing", "result_wrong"),
    ("pip", "extra", "result_wrong"),
])
def test_what_uv_can_do_wrong(root, tools, package, step, how, code):
    tools.behave(**{step: how})
    assert _fails(root, tools, package).code == code


@pytest.mark.parametrize("how, limits, code", [
    ("hang", {"install_stall_seconds": 1}, "install_stalled"),
    ("hang", {"install_command_seconds": 1}, "install_timeout"),
    ("endless", {"install_command_seconds": 1}, "install_timeout"),
    ("hang", {"install_total_seconds": 1}, "install_timeout"),
])
def test_a_uv_that_does_not_end(root, tools, package, how, limits, code):
    tools.behave(pip=how)
    started = time.monotonic()

    assert _fails(root, tools, package, limits=replace(_LIMITS, **limits)).code == code

    assert time.monotonic() - started < 15
    if how == "hang":
        _gone(int((tools.folder / "child.pid").read_text()))


def _alive(pid: int) -> bool:
    if sys.platform == "win32":
        listed = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True,
        )
        return str(pid) in listed.stdout
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return not state.stdout.strip().startswith("Z")


def _gone(pid: int) -> None:
    deadline = time.monotonic() + 10
    while _alive(pid):
        assert time.monotonic() < deadline, f"process {pid} is still running"
        time.sleep(0.05)


@pytest.mark.parametrize("step", STEPS)
def test_cancel_at_each_step(root, tools, package, step):
    cancel = threading.Event()

    def _progress(name, done, total):
        if name == step:
            cancel.set()

    assert _fails(root, tools, package, progress=_progress, cancel=cancel).code == "cancelled"


def test_cancel_while_uv_runs(root, tools, package):
    tools.behave(pip="hang")
    cancel = threading.Event()

    def _later():
        while not (tools.folder / "hanging").exists():
            time.sleep(0.05)
        cancel.set()

    threading.Thread(target=_later, daemon=True).start()

    assert _fails(root, tools, package, cancel=cancel).code == "cancelled"
    _gone(int((tools.folder / "child.pid").read_text()))


def test_an_exception_leaves_nothing_running_or_on_disk(root, tools, package):
    tools.behave(pip="hang")

    class _Stop(BaseException):
        pass

    def _interrupt():
        while not (tools.folder / "hanging").exists():
            time.sleep(0.05)
        return True

    class _Event(threading.Event):
        def is_set(self):
            if tools.folder.joinpath("calls.jsonl").exists() and len(tools.calls()) == 2:
                _interrupt()
                raise _Stop
            return False

    with pytest.raises(_Stop):
        _build(root, tools, package, cancel=_Event())

    _nothing_left(root)
    _gone(int((tools.folder / "child.pid").read_text()))


@pytest.mark.parametrize("where", [
    "shutil.copyfile", "write_file", "releases.tree_digest", "releases.write_record",
    "releases.rename_folder",
])
@pytest.mark.parametrize("error, code", [
    (errno.ENOSPC, "disk_full"), (errno.EACCES, "store_failed"),
])
def test_a_disk_that_fails_in_the_middle(root, tools, package, monkeypatch, where, error, code):
    def _refuse(*args, **kwargs):
        raise OSError(error, "made-up")

    owner, _, name = where.rpartition(".")
    target = {"shutil": builder.shutil, "releases": builder.releases, "": builder}[owner]
    monkeypatch.setattr(target, name, _refuse)

    assert _fails(root, tools, package).code == code


def test_too_little_room_before_the_start(root, tools, package):
    limits = replace(_LIMITS, install_min_free_bytes=10**18)
    with pytest.raises(BuildError) as caught:
        _build(root, tools, package, limits=limits)

    assert caught.value.code == "disk_space"
    assert not (root / "staging").exists()


def test_a_wheel_that_is_not_the_signed_one(root, tools, package):
    package.wheel.write_bytes(_WHEEL + b"x")

    assert _fails(root, tools, package).code == "package_changed"
    assert not (tools.folder / "calls.jsonl").exists()


def test_a_lock_that_pins_the_connector_itself(root, tools, package):
    own = Pin("made-up-cloud", "1.0.0", "", ("c" * 64,))
    package = replace(package, pins=(own,))

    assert _fails(root, tools, package).code == "lock_invalid"


def test_another_manifest_than_the_wheel_had(root, tools, package):
    package = replace(package, manifest_bytes=b"other")

    assert _fails(root, tools, package).code == "result_wrong"


@pytest.mark.parametrize("address", ["http://example.test/simple", "--index-url=x"])
def test_an_index_address_that_is_not_used(root, tools, package, address):
    limits = replace(_LIMITS, package_index_url=address)

    assert _fails(root, tools, package, limits=limits).code == "bad_index_address"


def test_uv_is_hashed_before_every_run(root, tools, package):
    def _progress(name, done, total):
        if name == "packages":  # after `uv venv` has run
            with tools.fake.open("a") as stream:
                stream.write("# changed\n")

    assert _fails(root, tools, package, progress=_progress).code == "tool_wrong_file"
    assert len(tools.calls()) == 1


def test_a_proxy_password_stays_out_of_errors_and_logs(root, tools, package, caplog):
    tools.behave(pip="leak")
    proxy = "http://someone:s3cret-pass@proxy.invalid:3128"  # leak-guard:allow, made up

    error = _fails(root, tools, package, parent_env={**os.environ, "HTTPS_PROXY": proxy})

    assert "refused" in caplog.text
    assert "s3cret-pass" not in caplog.text + str(error) + str(error.__cause__.output)


def test_the_same_version_again_leaves_the_first_alone(root, tools, package):
    first = _build(root, tools, package)
    with releases.hold(root, "madecloud", first.name):
        second = _build(root, tools, package)

    assert second.name != first.name and second.name.startswith("1.0.0-")
    assert second.name.endswith(first.name.split("-", 1)[1])
    assert releases.read_record(first.path) is not None
    assert releases.tree_digest(first.path / "venv") == first.tree_sha256


def test_the_base_python_gets_no_byte_code_from_the_tool_checks(root, tools, package):
    ran: list = []

    class _Checking(_Tools):
        def python(self, work, uv, run, cancel):
            ran.append(run([sys.executable, "-I", "-S", "-c",
                            "import sys; print(sys.dont_write_bytecode)"], {}).strip())
            return Path(sys.executable)

    _build(root, _Checking(tools.folder.with_name("other")), package)

    assert ran == ["True"]


def test_managed_tools_use_the_shared_download(tmp_path):
    url = "https://github.com/x/y/releases/download/1/made-up.tar.gz"
    uv = UvPin(url, "a" * 64, "x/uv", "b" * 64)
    python = PythonPin(url, "c" * 64)
    pins = RuntimePins("0.1.0", "3.12.14", {"here": uv}, {"here": python})

    managed = ManagedTools(tmp_path, _LIMITS, pins, pins.for_target("here"))

    assert (managed.uv_version, managed.python_version) == ("0.1.0", "3.12.14")
    assert managed._fetch.keywords == {
        "socket_timeout": _LIMITS.market_fetch_timeout_seconds,
    }


# -- the app is killed -------------------------------------------------------------

_KILLED = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from connectors.install import test_builder as t
root, fake, wheel = map(Path, sys.argv[2:5])
tools = t._Tools.__new__(t._Tools)
tools.folder, tools.fake = fake, fake / "fake_uv.py"
package = t.Package(wheel, t.MANIFEST.encode("utf-8"), t._PINS)
t._build(root, tools, package)
"""


@pytest.mark.parametrize("step", ["venv", "pip"])
def test_a_killed_app_leaves_no_process_and_the_sweep_cleans(root, tools, package, step):
    tools.behave(**{step: "hang"})
    tests = Path(__file__).parents[2]
    environment = {
        **os.environ, "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": os.pathsep.join(sys.path),
    }
    app = subprocess.Popen(
        [sys.executable, "-c", _KILLED, str(tests), str(root), str(tools.folder),
         str(package.wheel)],
        env=environment,
    )
    try:
        deadline = time.monotonic() + 30
        while not (tools.folder / "hanging").exists():
            assert app.poll() is None and time.monotonic() < deadline
            time.sleep(0.05)
    finally:
        app.kill()
        app.wait(30)

    _gone(int((tools.folder / "hanging").read_text()))
    _gone(int((tools.folder / "child.pid").read_text()))
    assert list((root / "staging").iterdir())
    releases.sweep(root, set())
    _nothing_left(root)


# -- cancel during the tool download ---------------------------------------------


@pytest.mark.parametrize("answer", [
    Answer(b"x" * 100, drip=60), Answer(b"x" * 100, delay=60), Answer(drip_headers=0.05),
], ids=["body", "no answer", "headers"])
def test_cancel_while_the_installer_downloads(root, package, answer):
    cancel = threading.Event()
    with serving() as host:
        host.answers["/uv.tar.gz"] = answer
        managed = _managed(root, f"{host.url}/uv.tar.gz")
        threading.Timer(0.5, cancel.set).start()
        started = time.monotonic()

        assert _fails(root, managed, package, cancel=cancel).code == "cancelled"

    assert time.monotonic() - started < 2.5


def _managed(root: Path, url: str) -> ManagedTools:
    uv = UvPin(url, "a" * 64, "x/uv", "b" * 64)
    pins = RuntimePins("0.1.0", "3.12.14", {"here": uv}, {"here": PythonPin(url, "c" * 64)})
    return ManagedTools(root, _LIMITS, pins, pins.for_target("here"))
