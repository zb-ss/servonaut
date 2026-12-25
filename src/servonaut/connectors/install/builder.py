"""Build one connector's environment from a checked package.

:func:`build_release` is the whole of it: a staging folder, the pinned ``uv``
and Python, a virtual environment with exactly the pinned packages and the
connector's wheel, a check of what came out, ``release.json`` and one rename.
Anything that goes wrong leaves no release and no staging folder.

The installer's environment is built from nothing: the user's settings for
``uv``, ``pip`` and Python do not reach it. The managed Python is shared by
every connector, so no command here lets it write byte-code into itself.

The caller holds the install lock.
"""

from __future__ import annotations

import errno
import functools
import logging
import os
import re
import shutil
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Mapping, Optional, Protocol, Sequence, Tuple

from servonaut.connectors import launch
from servonaut.connectors.download import Cancelled, download_file
from servonaut.connectors.install import releases
from servonaut.connectors.install.pins import RuntimePins, TargetPins
from servonaut.connectors.install.steps import (
    StepError,
    StepLimits,
    StepRunner,
    STALLED,
    TIMEOUT,
)
from servonaut.connectors.install.tools import (
    Run,
    ToolError,
    ToolLimits,
    ensure_python,
    ensure_uv,
    has_hash,
)
from servonaut.connectors.limits import MarketLimits
from servonaut.connectors.market.lockfile import LockError, Pin, write_requirements
from servonaut.connectors.market.plan import Plan
from servonaut.connectors.private_files import private_folder, write_file
from servonaut.utils.endpoints import EndpointOverrideError, validate_endpoint_url

logger = logging.getLogger(__name__)

#: What the progress callback names, in order.
STEPS = ("uv", "python", "environment", "packages", "bytecode", "check", "activate")
Progress = Callable[[str, int, int], None]

# uv's words and the two system error numbers for a disk with no room.
_DISK_FULL_RE = re.compile(r"No space left on device|os error (?:28|112)\b")


class BuildError(Exception):
    """A release that was not built. Nothing is left of the attempt.

    Attributes:
        code: ``disk_space`` (too little before the start), ``disk_full``,
            ``store_failed``, ``bad_index_address``, ``package_changed``,
            ``lock_invalid``, ``tool_download_failed``, ``tool_wrong_file``,
            ``python_failed``, ``install_failed``, ``install_timeout``,
            ``install_stalled``, ``result_wrong`` or ``cancelled``.
        detail: For the log; escape it before showing it.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Package:
    """What was downloaded and checked for the plan's version."""

    wheel: Path
    manifest_bytes: bytes  # as they stand in the wheel
    pins: Tuple[Pin, ...]  # of the lock file


@dataclass(frozen=True)
class Built:
    """A release in place, for the caller to record."""

    name: str
    path: Path
    python: Path  # the environment's interpreter
    version: str
    wheel_sha256: str
    lock_sha256: str
    python_version: str
    uv_version: str
    tree_sha256: str


@dataclass(frozen=True)
class Uv:
    """``command`` starts it; ``path`` is hashed before every run."""

    path: Path
    sha256: str
    command: Tuple[str, ...]


class Tools(Protocol):
    uv_version: str
    python_version: str

    def uv(self, work: Path, cancel: Optional[threading.Event]) -> Uv:
        """The installer, put in place."""

    def python(
        self, work: Path, uv: Uv, run: Run, cancel: Optional[threading.Event],
    ) -> Path:
        """The base interpreter, put in place."""


class ManagedTools:
    """The pinned ``uv`` and Python below the connectors folder."""

    def __init__(
        self, root: Path, limits: MarketLimits, pins: RuntimePins, target: TargetPins,
        *, bundled: Optional[Path] = None,
    ) -> None:
        self._root, self._bundled, self._target = root, bundled, target
        self.uv_version, self.python_version = pins.uv_version, pins.python_version
        self._limits = ToolLimits(
            limits.tool_max_archive_bytes, limits.tool_max_binary_bytes,
            limits.tool_download_seconds,
        )
        self._fetch = functools.partial(
            download_file, socket_timeout=limits.market_fetch_timeout_seconds,
        )

    def uv(self, work: Path, cancel: Optional[threading.Event]) -> Uv:
        path = ensure_uv(
            self._root, work, self.uv_version, self._target.uv, bundled=self._bundled,
            fetch=functools.partial(self._fetch, cancel=cancel), limits=self._limits,
        )
        return Uv(path, self._target.uv.binary_sha256, (str(path),))

    def python(
        self, work: Path, uv: Uv, run: Run, cancel: Optional[threading.Event],
    ) -> Path:
        return ensure_python(
            self._root, work, self.python_version, self._target.python, uv=uv.path,
            uv_sha256=uv.sha256, fetch=functools.partial(self._fetch, cancel=cancel),
            run=run, limits=self._limits,
        )


def _environment(
    root: Path, staging: Path, parent_env: Mapping[str, str], os_name: str,
) -> Dict[str, str]:
    """All a command of the installer gets; nothing else of ours reaches it."""
    # The private names of ``launch`` become public once both live on one branch.
    env = launch._system_variables(parent_env, os_name)
    names = launch._PROXIES + launch._CERTIFICATES
    if os_name != "nt":  # Windows names have no case
        names += tuple(name.lower() for name in launch._PROXIES)
    # As they are: the installer is ours and needs the proxy's password.
    env.update({name: parent_env[name] for name in names if name in parent_env})
    env.update(launch._folder_variables(staging / "home", os_name))
    env.update({
        "UV_NO_CONFIG": "1",
        "UV_CACHE_DIR": str(staging / "cache"),
        "UV_PYTHON_INSTALL_DIR": str(root / "python"),
        "UV_PYTHON_PREFERENCE": "only-managed",
        "UV_PYTHON_INSTALL_BIN": "0",
        "UV_PYTHON_INSTALL_REGISTRY": "0",
        "UV_NO_PROGRESS": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    })
    return env


def _venv_python(venv: Path) -> Path:
    if sys.platform == "win32":
        return venv / "Scripts" / "python.exe"
    return venv / "bin" / "python"


def _site_packages(venv: Path, python_version: str) -> Path:
    if sys.platform == "win32":
        return venv / "Lib" / "site-packages"
    minor = ".".join(python_version.split(".")[:2])
    return venv / "lib" / f"python{minor}" / "site-packages"


def _normalised(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _installed(site: Path) -> set:
    """``(name, version)`` of every package the environment says it holds."""
    found = set()
    for entry in site.glob("*.dist-info"):
        name, _, version = entry.name[: -len(".dist-info")].rpartition("-")
        found.add((_normalised(name), version))
    return found


def _check_result(venv: Path, python_version: str, plan: Plan, package: Package) -> None:
    """Exactly the pinned packages and the connector, whatever uv's status said."""
    module = plan.version.release.module
    site = _site_packages(venv, python_version)
    own = (_normalised(module), plan.version.version)
    pinned = {(_normalised(pin.name), pin.version) for pin in package.pins}
    required = {(_normalised(p.name), p.version) for p in package.pins if not p.marker}
    found = _installed(site)
    extra, missing = found - pinned - {own}, (required | {own}) - found
    if extra or missing:
        wrong = sorted(extra or missing)[0]
        raise BuildError(
            "result_wrong",
            f"{'not pinned' if extra else 'not installed'}: {wrong[0]} {wrong[1]}",
        )
    try:
        manifest = (site / module / "connector.toml").read_bytes()
    except OSError:
        raise BuildError("result_wrong", "no connector.toml") from None
    if manifest != package.manifest_bytes:
        raise BuildError("result_wrong", "another connector.toml")
    if not _venv_python(venv).is_file():
        raise BuildError("result_wrong", "no interpreter")


class _Build:
    """One install in one staging folder."""

    def __init__(
        self, plan: Plan, package: Package, *, root: Path, tools: Tools,
        limits: MarketLimits, progress: Optional[Progress],
        cancel: Optional[threading.Event], parent_env: Mapping[str, str],
    ) -> None:
        self._plan, self._package = plan, package
        self._root, self._tools, self._limits = root, tools, limits
        self._progress, self._cancel = progress, cancel
        self._parent_env = parent_env

    def _begin(self, step: str) -> None:
        self._runner.check_cancelled()
        if self._progress is not None:
            self._progress(step, STEPS.index(step), len(STEPS))

    def run(self, staging: Path) -> Built:
        self._staging = staging
        work = private_folder(staging / "work")
        home = private_folder(staging / "home")
        private_folder(home / "tmp")
        self._runner = StepRunner(
            cwd=staging, env=_environment(self._root, staging, self._parent_env, os.name),
            limits=StepLimits(
                self._limits.install_command_seconds, self._limits.install_stall_seconds,
                self._limits.install_total_seconds,
            ),
            cancel=self._cancel, watch=(staging, self._root / "python"),
        )
        requirements = self._inputs()
        self._begin("uv")
        uv = self._tools.uv(work, self._cancel)
        self._begin("python")
        base = self._tools.python(work, uv, self._run_tool, self._cancel)
        venv = staging / "venv"
        self._create_venv(uv, venv)
        self._packages(uv, venv, requirements)
        self._bytecode(base, venv)
        self._begin("check")
        _check_result(venv, self._tools.python_version, self._plan, self._package)
        self._begin("activate")
        return self._activate()

    def _inputs(self) -> Path:
        """Copy the wheel, check the copy, and write what uv is to read."""
        inputs = private_folder(self._staging / "inputs")
        wheel = inputs / self._package.wheel.name
        shutil.copyfile(self._package.wheel, wheel)
        sha256 = self._plan.version.wheel_sha256
        if not has_hash(wheel, sha256):
            raise BuildError("package_changed", wheel.name)
        try:
            text = write_requirements(self._package.pins, wheel, sha256)
        except LockError as exc:
            raise BuildError("lock_invalid", str(exc)) from exc
        except ValueError as exc:
            raise BuildError("package_changed", str(exc)) from exc
        requirements = inputs / "requirements.txt"
        write_file(requirements, text.encode("utf-8"))
        return requirements

    def _run_tool(self, command: Sequence[str], env: Mapping[str, str]) -> str:
        """For the tools: the base Python is run without writing byte-code."""
        if "-I" in command:  # -I ignores the variable that says the same
            command = (command[0], "-B", *command[1:])
        return self._runner(command, env)

    def _uv(self, uv: Uv, *arguments: str) -> None:
        if not has_hash(uv.path, uv.sha256):
            raise BuildError("tool_wrong_file", uv.path.name)
        # Never a download of an interpreter from here on.
        self._runner((*uv.command, *arguments), {"UV_PYTHON_DOWNLOADS": "never"})

    def _create_venv(self, uv: Uv, venv: Path) -> None:
        self._begin("environment")
        self._uv(uv, "venv", "--python", self._tools.python_version, str(venv))

    def _packages(self, uv: Uv, venv: Path, requirements: Path) -> None:
        self._begin("packages")
        try:
            index = validate_endpoint_url(
                self._limits.package_index_url, source="package_index_url",
            )
        except EndpointOverrideError as exc:
            raise BuildError("bad_index_address", str(exc)) from exc
        self._uv(
            uv, "pip", "install", "--python", str(_venv_python(venv)),
            "--require-hashes", "--only-binary", ":all:",
            "--link-mode", "copy", "--default-index", index, "-r", str(requirements),
        )

    def _bytecode(self, base: Path, venv: Path) -> None:
        self._begin("bytecode")
        site = _site_packages(venv, self._tools.python_version)
        command = (str(base), "-I", "-S", "-B", "-m", "compileall", "-q", str(site))
        try:
            self._runner(command, {})
        except StepError as exc:
            if _DISK_FULL_RE.search(exc.output):
                raise
            logger.warning("No byte-code for the connector: %s", exc)

    def _activate(self) -> Built:
        """Record, drop what only the build needed, and rename: the commit."""
        plan, version = self._plan, self._plan.version
        family = plan.connector.family
        for name in ("inputs", "work", "cache", "home"):
            releases.remove_tree(self._staging / name)
        tree = releases.tree_digest(self._staging / "venv")
        record = {
            "id": plan.connector.id, "version": version.version,
            "wheel_sha256": version.wheel_sha256, "lock_sha256": version.lock_sha256,
            "python": self._tools.python_version, "uv": self._tools.uv_version,
            "tree_sha256": tree,
            "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        releases.write_record(self._staging, record)
        name = releases.new_release_name(
            self._root, family, version.version, version.wheel_sha256, version.lock_sha256,
        )
        target = releases.release_path(self._root, family, name)
        private_folder(private_folder(target.parent.parent) / family)
        releases.flush(self._staging)
        self._runner.check_cancelled()  # the last moment for it
        releases.rename_folder(self._staging, target)
        releases.flush(target.parent)
        return Built(
            name, target, _venv_python(target / "venv"), version.version,
            version.wheel_sha256, version.lock_sha256, self._tools.python_version,
            self._tools.uv_version, tree,
        )


def _step_failure(exc: StepError) -> BuildError:
    if _DISK_FULL_RE.search(exc.output):
        return BuildError("disk_full", str(exc))
    codes = {TIMEOUT: "install_timeout", STALLED: "install_stalled"}
    return BuildError(codes.get(exc.kind, "install_failed"), str(exc))


def _tool_failure(exc: ToolError) -> BuildError:
    cause = exc.__cause__
    if isinstance(cause, StepError):  # why uv failed, not only that it did
        failure = _step_failure(cause)
        if failure.code != "install_failed":
            return failure
    return BuildError(exc.code, str(exc))


def _disk_failure(exc: OSError) -> BuildError:
    full = exc.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC))
    full = full or getattr(exc, "winerror", None) == 112
    return BuildError("disk_full" if full else "store_failed", exc.strerror or str(exc))


def build_release(
    plan: Plan, package: Package, *, root: Path, tools: Tools, limits: MarketLimits,
    progress: Optional[Progress] = None, cancel: Optional[threading.Event] = None,
    parent_env: Optional[Mapping[str, str]] = None,
) -> Built:
    """Build the release of *plan* and put it in place; it blocks until done.

    Args:
        root: The connectors folder.
        progress: Gets a name of :data:`STEPS`, how many are done and how many
            there are, on the calling thread.
        cancel: Set it from any thread to stop.

    Raises:
        BuildError: Why there is no release.
    """
    build = _Build(
        plan, package, root=root, tools=tools, limits=limits, progress=progress,
        cancel=cancel, parent_env=os.environ if parent_env is None else parent_env,
    )
    staging: Optional[Path] = None
    try:
        private_folder(root)
        if shutil.disk_usage(root).free < limits.install_min_free_bytes:
            raise BuildError("disk_space", str(root))
        staging = releases.new_staging(root)
        return build.run(staging)
    except Cancelled:
        raise BuildError("cancelled") from None
    except StepError as exc:
        raise _step_failure(exc) from exc
    except ToolError as exc:
        raise _tool_failure(exc) from exc
    except OSError as exc:
        raise _disk_failure(exc) from exc
    finally:
        if staging is not None and os.path.lexists(staging):
            releases.remove_tree(staging)
