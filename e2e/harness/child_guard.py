"""Arm the e2e guards in the current process from its environment.

Standard library only, and without side effects on import: this file is
loaded by path, never imported as part of the ``e2e`` package.
``child_site/sitecustomize.py`` calls :func:`arm` in every Python child the
suite starts; the local QA sandbox's in-process TUI host
(``e2e/sandbox/tpmcp_host.py``) calls it to put itself inside a sandbox.

:func:`arm` installs the network, filesystem and program guards from the
``SERVONAUT_E2E_*`` variables (see ``netguard.py``) and reports the process
in ``SERVONAUT_E2E_ARMED_LOG``. It then applies two kinds of redirects:

``SERVONAUT_E2E_REDIRECTS`` (JSON, ``{"module": {"ATTRIBUTE": value}}``)
points endpoints that the application only defines as module constants at
the suite's local fakes: each attribute is replaced as soon as its module has
been imported (at once, for a module imported before arming). A redirect
whose attribute no longer exists stops the process, so a renamed constant
cannot silently send it back to the real service (the network guard would
refuse it anyway).

``SERVONAUT_E2E_PROVIDER_REDIRECTS`` points the Hetzner and OVH client
libraries at the local fakes (see ``provider_redirects.py``).

``SERVONAUT_E2E_CONTRACT_PROVIDER``, when set, registers the fake contract
provider as soon as the provider table is imported (see
``fake_contract_provider.py``); a registration that fails stops the process.

``SERVONAUT_E2E_MARKET``, when set, points the connector marketplace at the
suite's pretend registry and stand-in installer (see ``market_hook.py``).

``SERVONAUT_E2E_HOSTNAME``, when set, is the machine name the process sees
(``socket.gethostname``, ``os.uname`` and ``platform.node``), so names derived
from it, such as relay client IDs and vault device names, never carry the
real machine's name.

With ``watch_owner`` (the default) a daemon thread ends the process
(exit 75) once the process that owns the run, or the run's root directory,
is gone. Fixture teardown normally stops children; the watchdog covers a run
that was killed before teardown, including detached children such as a
background relay listener.
"""

import functools
import os
import sys
import threading
import time

GUARD_MODULE = "_servonaut_e2e_netguard"
ENV_REDIRECTS = "SERVONAUT_E2E_REDIRECTS"
ENV_PROVIDER_REDIRECTS = "SERVONAUT_E2E_PROVIDER_REDIRECTS"
ENV_OWNER_PID = "SERVONAUT_E2E_OWNER_PID"
ENV_OWNER_ROOT = "SERVONAUT_E2E_OWNER_ROOT"
ENV_HOSTNAME = "SERVONAUT_E2E_HOSTNAME"
ENV_CONTRACT_PROVIDER = "SERVONAUT_E2E_CONTRACT_PROVIDER"
ENV_MARKET = "SERVONAUT_E2E_MARKET"
_MARKET_MODULE = "_servonaut_e2e_market_hook"
_CONTRACT_MODULE = "_servonaut_e2e_contract_provider"
_PROVIDER_TABLE = "servonaut.providers.descriptors"
EXIT_UNGUARDED = 70
EXIT_ORPHANED = 75
_WATCH_SECONDS = 0.25
_HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))


def process_identity(pid):
    """(state, start time) of *pid* from /proc, or None when it is gone.

    The start time tells a reused PID apart from the original process.
    Also None where there is no /proc (see :func:`owner_alive`).
    """
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as handle:
            fields = handle.read().rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return None
    return fields[0], fields[19]


def owner_alive(pid, identity, root=""):
    """True while *pid* is still the process *identity* describes and *root* exists.

    Without /proc, a live *pid* is the best available answer.
    """
    if root and not os.path.isdir(root):
        return False
    if not os.path.exists("/proc/self/stat"):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            pass
        return True
    current = process_identity(pid)
    return (
        identity is not None
        and current is not None
        and current[0] not in ("Z", "X")
        and current[1] == identity[1]
    )


def load_module(name, path):
    """Import the file *path* as module *name* (registered in ``sys.modules``).

    The harness loads its standard-library-only helpers this way wherever
    the ``e2e`` package cannot be imported, or must not be: in children, and
    from another checkout.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def guard_module():
    """The network, filesystem and program guard (``netguard.py``), loaded once."""
    module = sys.modules.get(GUARD_MODULE)
    if module is None:
        module = load_module(GUARD_MODULE, os.path.join(_HARNESS_DIR, "netguard.py"))
    return module


def _install_guard():
    guard_module().install_from_environment()


def _start_owner_watchdog():
    raw_pid = os.environ.get(ENV_OWNER_PID, "")
    if not raw_pid.isdigit() or int(raw_pid) == os.getpid():
        return
    pid = int(raw_pid)
    root = os.environ.get(ENV_OWNER_ROOT, "")
    identity = process_identity(pid)

    def watch():
        while owner_alive(pid, identity, root):
            time.sleep(_WATCH_SECONDS)
        try:
            sys.stderr.write("e2e: the test run that started this process is gone; stopping\n")
            sys.stderr.flush()
        finally:
            os._exit(EXIT_ORPHANED)

    threading.Thread(target=watch, name="e2e-owner-watchdog", daemon=True).start()


def _redirect_providers():
    """Point the Hetzner/OVH client libraries at the fakes, when asked to."""
    if not os.environ.get(ENV_PROVIDER_REDIRECTS):
        return
    module = load_module(
        "_servonaut_e2e_provider_redirects", os.path.join(_HARNESS_DIR, "provider_redirects.py")
    )
    module.apply_from_environment()


def _set_attributes(module, attributes):
    for name, value in attributes.items():
        if not hasattr(module, name):
            sys.stderr.write(
                f"e2e redirect target {module.__name__}.{name} does not exist; "
                "stopping this process\n"
            )
            sys.stderr.flush()
            os._exit(EXIT_UNGUARDED)
        setattr(module, name, value)


class _RedirectingLoader:
    """Runs the real loader, then hands the module to *after_import*."""

    def __init__(self, loader, after_import):
        self._loader = loader
        self._after_import = after_import

    def create_module(self, spec):
        return self._loader.create_module(spec)

    def exec_module(self, module):
        self._loader.exec_module(module)
        self._after_import(module)

    def __getattr__(self, name):
        return getattr(self._loader, name)


class _RedirectFinder:
    """Meta path finder that wraps the loader of each redirected module.

    *hooks* maps a module name to what to call with it once it is imported.
    """

    def __init__(self, hooks):
        self._hooks = hooks

    def find_spec(self, fullname, path, target=None):
        after_import = self._hooks.get(fullname)
        if after_import is None:
            return None
        for finder in sys.meta_path:
            if finder is self or not hasattr(finder, "find_spec"):
                continue
            spec = finder.find_spec(fullname, path, target)
            if spec is not None and spec.loader is not None:
                spec.loader = _RedirectingLoader(spec.loader, after_import)
                return spec
        return None


class _ContractFinder(_RedirectFinder):
    """The same hook for the provider table, replaced apart from the redirects."""


def _install_finder(kind, hooks):
    """Replace the finder of *kind* with one for *hooks* (none when empty).

    A module imported before arming is handed over at once.
    """
    # Arming again (a long-lived host) replaces the previous hooks.
    sys.meta_path[:] = [
        finder for finder in sys.meta_path if type(finder).__name__ != kind.__name__
    ]
    if not hooks:
        return
    sys.meta_path.insert(0, kind(hooks))
    for name, after_import in hooks.items():
        if name in sys.modules:
            after_import(sys.modules[name])


def _install_redirects():
    raw = os.environ.get(ENV_REDIRECTS)
    if not raw:
        return
    import json

    redirects = json.loads(raw)
    if not isinstance(redirects, dict) or not all(
        isinstance(attributes, dict) for attributes in redirects.values()
    ):
        raise ValueError(f"{ENV_REDIRECTS} must map module names to attribute objects")
    _install_finder(_RedirectFinder, {
        name: functools.partial(_set_attributes, attributes=attributes)
        for name, attributes in redirects.items()
    })


def _contract_provider():
    module = sys.modules.get(_CONTRACT_MODULE)
    if module is None:
        path = os.path.join(_HARNESS_DIR, "fake_contract_provider.py")
        module = load_module(_CONTRACT_MODULE, path)
    return module


def _register_contract_provider(descriptors):
    # An import hook's exception could be caught by the importer, leaving a
    # process that silently lacks the provider.
    try:
        _contract_provider().register(descriptors)
    except BaseException as exc:  # noqa: BLE001 - any failure stops the process
        sys.stderr.write(
            f"e2e contract provider could not be registered; stopping this process: {exc!r}\n"
        )
        sys.stderr.flush()
        os._exit(EXIT_UNGUARDED)


def _install_contract_provider():
    wanted = bool(os.environ.get(ENV_CONTRACT_PROVIDER))
    # A long-lived host armed for a sandbox without the provider drops it.
    if not wanted and _CONTRACT_MODULE in sys.modules and _PROVIDER_TABLE in sys.modules:
        _contract_provider().unregister(sys.modules[_PROVIDER_TABLE])
    _install_finder(
        _ContractFinder, {_PROVIDER_TABLE: _register_contract_provider} if wanted else {},
    )


class _MarketFinder(_RedirectFinder):
    """The same hook for the marketplace, replaced apart from the others."""


def _install_market_hook():
    hooks = {}
    if os.environ.get(ENV_MARKET):
        path = os.path.join(_HARNESS_DIR, "market_hook.py")
        hooks = load_module(_MARKET_MODULE, path).hooks()
    _install_finder(_MarketFinder, hooks)


def _pin_hostname():
    name = os.environ.get(ENV_HOSTNAME)
    if not name:
        return
    import platform
    import socket

    real = os.uname()
    os.uname = lambda: os.uname_result((real.sysname, name, real.release, real.version, real.machine))
    socket.gethostname = lambda: name
    platform.node = lambda: name


def arm(*, watch_owner=True):
    """Install the guards and apply the redirects named in the environment."""
    # The process never writes bytecode: what it imports lives in the
    # toolchain and the checkout, outside the sandbox.
    sys.dont_write_bytecode = True
    _install_guard()
    if watch_owner:
        _start_owner_watchdog()
    _install_redirects()
    _redirect_providers()
    _install_contract_provider()
    _install_market_hook()
    _pin_hostname()
