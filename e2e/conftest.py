"""Hermetic bootstrap and shared fixtures for the end-to-end suite.

The first statement below replaces the process environment and installs the
guards. It must run before anything imports ``servonaut``, because several
Servonaut modules bind paths under the home directory at import time. See
``e2e/harness/bootstrap.py``.
"""

from e2e.harness import bootstrap as _bootstrap

CTX = _bootstrap.bootstrap()

# Everything below may import servonaut: the sandbox is in place.
import itertools  # noqa: E402
import logging  # noqa: E402
import os  # noqa: E402
import shlex  # noqa: E402
import sys  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable, Optional  # noqa: E402

import pytest  # noqa: E402

from e2e.harness import artifacts, canary, endpoints, lifecycle  # noqa: E402
from e2e.harness.bootstrap import E2EContext, Sandbox, build_env  # noqa: E402
from e2e.harness.processes import ChildLog  # noqa: E402
from e2e.harness.shims import ShimSet  # noqa: E402
from e2e.harness.relay_fixtures import (  # noqa: E402,F401 (fixtures)
    _stop_leftover_listeners,
    account_home,
    relay,
)

GUARD = _bootstrap.load_guard()
# Fixtures for journeys against the loopback SSH servers.
pytest_plugins = ("e2e.harness.sshd_plugin",)
JOURNEY_TIMEOUT_SECONDS = 90
# Every journey declares which run it belongs to.
TIER_MARKERS = ("e2e_pr", "e2e_quarantine")
# Journeys that drive a headless browser (the desktop frontend).
BROWSER_MARKER = "needs_browser"
_SEQUENCE = itertools.count(1)
# Escape reports name the offending command; a long ``python -c`` script is cut.
_MAX_COMMAND_CHARS = 300


# ---------------------------------------------------------------------------
# Session plumbing
# ---------------------------------------------------------------------------


def pytest_configure(config: pytest.Config) -> None:
    lifecycle.interrupt_on_sigterm()
    missing = _bootstrap.missing_modules()
    if missing:
        raise pytest.UsageError(
            f"the end-to-end suite needs the e2e and provider extras ({', '.join(missing)} "
            f"not installed): {_bootstrap.INSTALL_HINT}"
        )
    if not hasattr(config, "workerinput"):  # the workers get a --basetemp of their own
        problem = _bootstrap.worker_basetemp_problem(
            config.option.basetemp,
            getattr(config.option, "numprocesses", None),
            CTX.protected_dirs,
        )
        if problem:
            raise pytest.UsageError(problem)


def pytest_sessionstart(session: pytest.Session) -> None:
    # Failure artifacts describe this run only. xdist workers leave the
    # folder to the controller, which starts before any of them.
    if CTX.worker != "main":
        return
    try:
        artifacts.prepare_artifacts_dir(CTX)
    except RuntimeError as exc:
        raise pytest.UsageError(str(exc)) from exc
    # The packaged journeys' wheels, built once instead of once per worker.
    from e2e.harness.installs import prebuild_for_workers

    prebuild_for_workers(session.config, CTX)


def pytest_unconfigure(config: pytest.Config) -> None:
    _bootstrap.teardown()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    untiered = []
    unmarked_browser = []
    for item in items:
        lifecycle.use_signal_timeout(item, JOURNEY_TIMEOUT_SECONDS)
        if not any(item.get_closest_marker(name) for name in TIER_MARKERS):
            untiered.append(item.nodeid)
        # CI runs browser journeys in their own job, selected by this marker.
        uses_browser = "desktop" in getattr(item, "fixturenames", ())
        if uses_browser and item.get_closest_marker(BROWSER_MARKER) is None:
            unmarked_browser.append(item.nodeid)
    if untiered:
        raise pytest.UsageError(
            f"every journey needs one of the markers {', '.join(TIER_MARKERS)}; missing on: "
            + ", ".join(untiered)
        )
    if unmarked_browser:
        raise pytest.UsageError(
            f"journeys using the desktop fixture need the {BROWSER_MARKER} marker; missing on: "
            + ", ".join(unmarked_browser)
        )


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo) -> Any:
    report = yield
    setattr(item, f"rep_{report.when}", report)
    return report


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Any:
    """Fail the journey itself when it tried to leave the sandbox."""
    result = yield
    journey = getattr(item, "funcargs", {}).get("journey")
    if isinstance(journey, Journey):
        escapes = journey.take_escapes()
        if escapes:
            raise AssertionError(_describe_escapes(escapes))
    return result


def _describe_escapes(escapes: list[dict]) -> str:
    """One block per process: which command it was, then what it tried."""
    by_pid: dict[Any, list[dict]] = {}
    for escape in escapes:
        by_pid.setdefault(escape.get("pid"), []).append(escape)
    lines = ["the journey tried to leave the e2e sandbox:"]
    for pid, attempts in by_pid.items():
        lines.append(f"  pid {pid}: {attempts[0].get('command', 'command unknown')}")
        lines.extend(f"    {e['kind']}: {e['target']}" for e in attempts)
    return "\n".join(lines)


def _name_processes(escapes: list[dict], armed: list[dict]) -> None:
    """Add the command line of the process behind each escape.

    A pid alone does not say which of a journey's many children escaped;
    every guarded child records its command line in the armed log when its
    guard is installed.
    """
    commands = {record["pid"]: record.get("cmdline", []) for record in armed if "pid" in record}
    for escape in escapes:
        pid = escape.get("pid")
        if pid == os.getpid():
            command = "this test process"
        elif pid in commands:
            command = shlex.join(commands[pid])
            if len(command) > _MAX_COMMAND_CHARS:
                command = command[:_MAX_COMMAND_CHARS] + "..."
        else:
            command = "command unknown (it never reported an armed guard)"
        escape["command"] = command


@pytest.fixture(autouse=True)
def _wide_parse_cache_for_host_apps(monkeypatch: pytest.MonkeyPatch):
    """Let in-process host apps keep a parsed rule set for every CSS source.

    Hosts that load the full CSS_FILES bundle build a plain Textual ``App``;
    with Textual's stock 64-entry parse cache every new widget class re-parses
    the whole bundle. The product widens its own cache in ``ServonautApp``.
    """
    from textual.app import App

    from servonaut.styles import widen_parse_cache

    original_init = App.__init__

    def init_with_wide_cache(self, *args, **kwargs):
        original_init(self, *args, **kwargs)
        widen_parse_cache(self.stylesheet)

    monkeypatch.setattr(App, "__init__", init_with_wide_cache)


@pytest.fixture(autouse=True)
def _shared_parse_cache_for_host_apps(request: pytest.FixtureRequest):
    """Parse each CSS source once per process, not once per app and reparse."""
    if request.node.get_closest_marker("stock_parse_cache"):
        yield
        return
    from tests._shared_parse_cache import shared_parse_cache

    with shared_parse_cache():
        yield


@pytest.fixture(scope="session")
def e2e_ctx() -> E2EContext:
    return CTX


@pytest.fixture(scope="session", autouse=True)
def _sandbox_is_hermetic(e2e_ctx: E2EContext) -> None:
    """Abort the whole run if import-time data paths escaped the sandbox."""
    problems = canary.critical_path_problems(e2e_ctx)
    if problems:
        pytest.exit("e2e sandbox is not hermetic: " + "; ".join(problems), returncode=3)


# ---------------------------------------------------------------------------
# Per-journey workspace
# ---------------------------------------------------------------------------


@dataclass
class Journey:
    """One test's workspace: fake tools, child sandboxes, logs, artifacts."""

    ctx: E2EContext
    nodeid: str
    directory: Path
    shims: ShimSet
    staging: Path
    children: ChildLog
    homes: list[Path] = field(default_factory=list)
    fake_cloud: Any = None
    env_overrides: dict[str, str] = field(default_factory=dict)

    @property
    def guard_log(self) -> Path:
        return self.directory / "guard.jsonl"

    @property
    def armed_log(self) -> Path:
        return self.directory / "armed.jsonl"

    def new_sandbox(self, name: str = "child") -> Sandbox:
        """A fresh home for a child process."""
        sandbox = Sandbox(self.directory / name).create()
        self.homes.append(sandbox.home)
        return sandbox

    def child_env(self, sandbox: Sandbox, **extra: str) -> dict[str, str]:
        """The complete environment for a child living in *sandbox*."""
        # A short temp directory inside the test root: a child's SSH sharing
        # socket must fit in ~100 bytes, which the sandbox's own is too deep for.
        short_tmp = self.ctx.root / "t"
        short_tmp.mkdir(mode=0o700, exist_ok=True)
        temp = {"TMPDIR": str(short_tmp), "TMP": str(short_tmp), "TEMP": str(short_tmp)}
        return build_env(
            sandbox,
            shim_dir=self.shims.directory,
            guard_log=self.guard_log,
            armed_log=self.armed_log,
            extra={**temp, **self.env_overrides, **extra},
        )

    def take_escapes(self) -> list[dict]:
        """Sandbox escapes recorded so far (this process and children)."""
        escapes = GUARD.violations() + GUARD.read_log(self.guard_log)
        GUARD.clear()
        if escapes:
            _name_processes(escapes, GUARD.read_log(self.armed_log))
            self.staging.mkdir(parents=True, exist_ok=True)
            with (self.staging / "escapes.txt").open("a", encoding="utf-8") as handle:
                handle.write(_describe_escapes(escapes) + "\n")
            self.guard_log.unlink(missing_ok=True)
        return escapes


def _attach_servonaut_log(path: Path) -> Callable[[], None]:
    """Send Servonaut's own logging to *path* for the duration of a journey."""
    root = logging.getLogger()
    root_handlers = list(root.handlers)
    logger = logging.getLogger("servonaut")
    previous_level = logger.level
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)

    def detach() -> None:
        logger.removeHandler(handler)
        handler.close()
        logger.setLevel(previous_level)
        for extra in [h for h in root.handlers if h not in root_handlers]:
            root.removeHandler(extra)

    return detach


def _reset_browser_registry() -> None:
    """Forget the browser Python's ``webbrowser`` cached from an earlier journey.

    The registry is module state keyed on ``$BROWSER``, which changes with
    every journey's fake tools; the attributes are private, so the reset is
    confined to this function.
    """
    import webbrowser

    with webbrowser._lock:
        webbrowser._browsers.clear()
        webbrowser._tryorder = None


def _open_journey(request: pytest.FixtureRequest, ctx: E2EContext) -> Journey:
    name = artifacts.sanitize(request.node.name)[:60]
    directory = ctx.tests_dir / f"{next(_SEQUENCE):04d}-{name}"
    directory.mkdir(parents=True)
    staging = directory / "artifacts"
    return Journey(
        ctx=ctx,
        nodeid=request.node.nodeid,
        directory=directory,
        shims=ShimSet(directory / "shims"),
        staging=staging,
        children=ChildLog(staging / "children.log"),
        homes=[ctx.sandbox.home],
    )


def _enter_journey(journey: Journey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point this process at the journey's fake tools and a wiped home."""
    from e2e.harness.pilot import reset_app_class_state

    artifacts.forget_secrets()
    journey.ctx.sandbox.reset_home()
    for key, value in {
        "PATH": str(journey.shims.directory),
        "BROWSER": str(journey.shims.path_of("browser")),
        "EDITOR": str(journey.shims.path_of("editor")),
        "VISUAL": str(journey.shims.path_of("editor")),
        "SERVONAUT_E2E_GUARD_LOG": str(journey.guard_log),
        "SERVONAUT_E2E_ARMED_LOG": str(journey.armed_log),
        "SERVONAUT_E2E_SPAWN_DIRS": str(journey.shims.directory),
    }.items():
        monkeypatch.setenv(key, value)
    GUARD.set_spawn_dirs([str(journey.shims.directory)])
    GUARD.clear()
    reset_app_class_state()
    _reset_browser_registry()
    _reset_team_agent_rules(monkeypatch)


def _reset_team_agent_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start with no team agent rules in memory: the process store is per process.

    An in-process app reads the process's store; a journey must not see the
    versions an earlier journey accepted (the wiped home holds none either).
    """
    from servonaut.services import team_policy

    monkeypatch.setattr(team_policy, "_default_store", None)


def _close_journey(request: pytest.FixtureRequest, journey: Journey) -> list[dict]:
    """Collect artifacts for a failed journey; return escapes not yet reported."""
    from e2e.harness.agent_cleanup import stop_owned_agents

    stop_owned_agents(journey.ctx.root, shim_dir=journey.shims.directory)
    leftover = journey.take_escapes()
    GUARD.set_spawn_dirs([str(journey.ctx.default_shims)])
    node = request.node
    if artifacts.journey_failed(node) or leftover:
        journey.staging.mkdir(parents=True, exist_ok=True)
        log = journey.directory / "servonaut.log"
        if log.exists():
            (journey.staging / "servonaut-in-process.log").write_bytes(log.read_bytes()[-65536:])
        artifacts.collect(
            journey.ctx,
            node.nodeid,
            staging=journey.staging,
            shim_dir=journey.shims.directory,
            guard_logs=[journey.guard_log, journey.armed_log],
            homes=journey.homes,
            fake_cloud=journey.fake_cloud,
        )
    return leftover


@pytest.fixture(autouse=True)
def journey(
    request: pytest.FixtureRequest, e2e_ctx: E2EContext, monkeypatch: pytest.MonkeyPatch
) -> Any:
    """Fresh fake tools and a wiped in-process home for every test."""
    current = _open_journey(request, e2e_ctx)
    _enter_journey(current, monkeypatch)
    detach_log = _attach_servonaut_log(current.directory / "servonaut.log")
    try:
        yield current
    finally:
        detach_log()
        leftover = _close_journey(request, current)
        if leftover:
            pytest.fail(_describe_escapes(leftover))


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def _fake_cloud_server(e2e_ctx: E2EContext) -> Any:
    from servonaut import get_version

    from e2e.harness.fake_cloud.app import FakeCloud
    from e2e.harness.fake_cloud.tls import TlsMaterial

    material = TlsMaterial(e2e_ctx.ca_cert, e2e_ctx.server_cert, e2e_ctx.server_key)
    server = FakeCloud(material, default_pypi_version=get_version()).start()
    yield server
    server.stop()


@pytest.fixture
def fake_cloud(_fake_cloud_server: Any, journey: Journey, monkeypatch: pytest.MonkeyPatch) -> Any:
    """FakeCloud, reset, with the Servonaut API and package index pointed at it."""
    from servonaut.services import team_policy_keys, update_service

    _fake_cloud_server.reset()
    journey.fake_cloud = _fake_cloud_server
    # The Servonaut API, the hosted MCP endpoint and the update check's
    # package-index document, for this process and every child (children
    # started with this process's own environment included).
    urls = endpoints.fake_cloud_env(_fake_cloud_server)
    for key, value in urls.items():
        monkeypatch.setenv(key, value)
    journey.env_overrides.update(urls)
    # The update check reads the package index URL from a module constant:
    # patched here, and redirected in children by child_guard.py.
    monkeypatch.setattr(update_service, "PYPI_URL", _fake_cloud_server.pypi_json_url)
    # So are the keys that verify team agent rules: FakeCloud's key is
    # trusted for FakeCloud's origin, as a release trusts its bundled key.
    monkeypatch.setattr(
        team_policy_keys, "TEAM_POLICY_KEYS", endpoints.team_policy_trust(_fake_cloud_server),
    )
    return _fake_cloud_server


@pytest.fixture(scope="session")
def _moto_server() -> Any:
    from e2e.harness.aws import MotoAws

    server = MotoAws().start()
    yield server
    server.stop()


@pytest.fixture
def moto(_moto_server: Any, journey: Journey, monkeypatch: pytest.MonkeyPatch) -> Any:
    """The local AWS endpoint, emptied, with ``AWS_ENDPOINT_URL`` pointing at it.

    CloudWatch Logs filter patterns are evaluated as AWS documents them; a
    pattern the emulation cannot evaluate fails the journey that sent it.
    """
    from e2e.harness import aws_logs_filter

    _moto_server.reset()
    for key, value in endpoints.moto_env(_moto_server).items():
        monkeypatch.setenv(key, value)
        journey.env_overrides[key] = value
    aws_logs_filter.install(monkeypatch)
    yield _moto_server
    refused = aws_logs_filter.take_refused()
    if refused:
        pytest.fail("CloudWatch filter patterns the e2e emulation refused: " + "; ".join(refused))


@pytest.fixture(scope="session")
def _fake_providers_server() -> Any:
    from e2e.harness.fake_providers import FakeProviders

    server = FakeProviders().start()
    yield server
    server.stop()


@pytest.fixture
def providers(
    _fake_providers_server: Any, journey: Journey, monkeypatch: pytest.MonkeyPatch
) -> Any:
    """The Hetzner, OVH and Google Cloud stand-ins, emptied, with the clients pointed at them.

    Applies to this process (TUI journeys) and to every child the journey
    starts. Google Cloud is seeded with ``fake_providers.gcp.seed_fleet(providers.gcp)``
    and configured with ``gcp_fleet``. Seed accounts with ``fleet.seed_provider_fleet(providers)`` or the
    ``providers.hetzner`` / ``providers.ovh`` state objects; add further
    accounts with ``providers.add_hetzner_project`` / ``add_ovh_account``
    (``fleet.seed_second_accounts`` adds and fills one of each).
    """
    from e2e.harness import provider_redirects as redirects
    from servonaut.services.hetzner_storage_box_api import STORAGE_BOX_ENDPOINT_ENV
    from servonaut.services.hetzner_robot_api import ROBOT_API_URL_ENV

    server = _fake_providers_server
    server.reset()
    redirects.redirect_ovh(
        server.ovh_url, setitem=monkeypatch.setitem, endpoints=server.ovh_endpoint_urls()
    )
    # Children get the same redirects (see endpoints.providers_env); this
    # process gets the variables the libraries read at call time.
    child_env = endpoints.providers_env(server)
    journey.env_overrides.update(child_env)
    for key in (redirects.OAUTH_INSECURE_TRANSPORT_ENV, redirects.HETZNER_URL_ENV, STORAGE_BOX_ENDPOINT_ENV, ROBOT_API_URL_ENV):
        monkeypatch.setenv(key, child_env[key])
    if not endpoints.product_reads_hetzner_endpoint_override():
        redirects.redirect_hcloud(server.hetzner_url, setter=monkeypatch.setattr)
    gcp_env = endpoints.gcp_env(server, journey.ctx.sandbox.home)
    for key, value in gcp_env.items():
        monkeypatch.setenv(key, value)
    # A child keeps the gcloud directory of its own home, so only the two
    # endpoints are handed to it (the rest is in every child's environment).
    journey.env_overrides.update(
        {key: value for key, value in gcp_env.items() if key.startswith("SERVONAUT_")}
    )
    yield server
    server.write_log(journey.staging / "fake_providers_requests.jsonl")


# ---------------------------------------------------------------------------
# Drivers
# ---------------------------------------------------------------------------


@pytest.fixture
def contract_provider(
    providers: Any, sshd: Any, journey: Journey, monkeypatch: pytest.MonkeyPatch
) -> Any:
    """The fake contract provider, registered here and in every child.

    Two accounts each hold a ``web-1``; the second account's is the loopback
    SSH server (see ``fake_providers/contract.py``). Yields the accounts.
    """
    from servonaut.providers import descriptors

    from e2e.harness import fake_contract_provider
    from e2e.harness.fake_providers import contract

    contract.seed_fleet(providers.contract, sshd.target.port)
    env = endpoints.contract_env(providers)
    journey.env_overrides.update(env)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    fake_contract_provider.register(descriptors)
    yield providers.contract
    fake_contract_provider.unregister(descriptors)


@pytest.fixture
def seed(e2e_ctx: E2EContext, fake_cloud: Any) -> Any:
    """Seeder for the in-process home (TUI journeys)."""
    from e2e.harness.seed import HomeSeeder

    return HomeSeeder(e2e_ctx.sandbox.home, api_url=fake_cloud.url)


@pytest.fixture
def tui(journey: Journey, fake_cloud: Any) -> Callable[..., Any]:
    """Factory: ``async with tui() as t:`` boots the real app in this process."""
    from e2e.harness.pilot import DEFAULT_SIZE, tui_session

    def open_session(size: tuple[int, int] = DEFAULT_SIZE, *, wait_for_fleet: bool = True) -> Any:
        return tui_session(journey.staging, size=size, wait_for_fleet=wait_for_fleet)

    return open_session


@pytest.fixture
def format2_cmd() -> list[str]:
    """How to start a child with the newer vault format switched on."""
    return [sys.executable, str(Path(__file__).parent / "harness" / "format2_main.py")]


@pytest.fixture
def servonaut_cmd(format2_cmd: list[str]) -> list[str]:
    """How to start Servonaut as a child process (source checkout)."""
    from tests.format2_position import SWITCHED_ON

    # A child follows the test run: it does not inherit a switch set in this process.
    return format2_cmd if SWITCHED_ON else [sys.executable, "-m", "servonaut.main"]


@pytest.fixture
def cli(journey: Journey, servonaut_cmd: list[str]) -> Callable[..., Any]:
    """Factory: ``cli(sandbox, "login", "--no-browser")`` runs one command."""
    from e2e.harness.processes import run_cli

    def run(
        sandbox: Sandbox, *args: str, timeout: float = 60.0, stdin: Optional[str] = None
    ) -> Any:
        return run_cli(
            servonaut_cmd,
            *args,
            env=journey.child_env(sandbox),
            cwd=sandbox.base,
            armed_log=journey.armed_log,
            stdin=stdin,
            timeout=timeout,
            log=journey.children,
        )

    return run


@pytest.fixture
def version_gate_vault(journey, fake_cloud, account_home, cli, servonaut_cmd):
    """A signed-in child home with durable Vault custody and a bound SSH key."""
    from e2e.journeys.vault.test_cli_vault import (
        _assert_only_getpass_tty_access,
        _configure_test_custody,
        _json,
        _setup_with_recovery_confirmation,
    )
    from e2e.journeys.vault.test_custom_personal_binding import SERVER
    from e2e.journeys.vault.test_vault_key_names import _ed25519_key_pair, _host_key
    from servonaut.services.vault.personal_targets import custom_binding_id

    fake_cloud.configure(plan="teams")
    _configure_test_custody(journey)
    home = account_home(
        "gate-vault", custom_servers=[SERVER], heartbeat_interval=1,
        ai_tool_auto_approve="dangerous",
    )
    setup, _ = _setup_with_recovery_confirmation(journey, home, servonaut_cmd)
    assert setup.returncode == 0, setup.text
    _assert_only_getpass_tty_access(journey)

    vault_id = _json(cli(home, "vault", "create", "--name", "Fixture vault", "--json"))["vault_id"]
    key_path = home.home / "fixture_ed25519"
    key_path.write_text(_ed25519_key_pair()[0], encoding="utf-8")
    key_path.chmod(0o600)
    item_id = _json(cli(home, "vault", "import", "ssh", "--vault", vault_id, "--path", str(key_path), "--json"))["item_id"]
    _json(cli(
        home, "vault", "bind-personal", "--vault", vault_id, "--item", item_id,
        "--provider", "custom", "--instance-id", SERVER.name, "--hostname", SERVER.host,
        "--port", str(SERVER.port), "--login", SERVER.username, "--host-key", _host_key(), "--yes", "--json",
    ))
    return home, SERVER.name, f"/api/v1/me/instances/custom/{custom_binding_id(SERVER.name)}/credential-binding"


@pytest.fixture
def mcp(journey: Journey, servonaut_cmd: list[str]) -> Callable[..., Any]:
    """Factory: ``async with mcp(sandbox) as session:`` runs ``servonaut --mcp``."""
    from e2e.harness.processes import mcp_session

    counter = itertools.count(1)

    def open_session(sandbox: Sandbox, *, stderr_path: Optional[Path] = None) -> Any:
        return mcp_session(
            servonaut_cmd,
            env=journey.child_env(sandbox),
            cwd=sandbox.base,
            stderr_path=stderr_path or journey.staging / f"mcp-{next(counter)}.stderr.log",
            armed_log=journey.armed_log,
        )

    return open_session


# ---------------------------------------------------------------------------
# Desktop
# ---------------------------------------------------------------------------


class DesktopJourney:
    """Factories for desktop journeys; each returns an async context manager.

    ``browser()`` is headless Chromium kept on loopback, ``in_process()`` the
    desktop host with the real app in this process, and ``child()`` the real
    desktop child process in its own seeded sandbox.
    """

    def __init__(self, journey: Journey, fake_cloud: Any) -> None:
        self.journey = journey
        self.fake_cloud = fake_cloud
        self._children = itertools.count(1)

    def browser(self, *, allow_csp_blocked: bool = False) -> Any:
        from e2e.harness.desktop import chromium

        return chromium(self.journey.staging / "browser", allow_csp_blocked=allow_csp_blocked)

    def in_process(self) -> Any:
        from e2e.harness.desktop import in_process_host

        return in_process_host(self.journey.staging)

    def child_sandbox(self) -> Sandbox:
        """A fresh home with the neutral fleet, as a returning user has it."""
        from e2e.harness import fleet
        from e2e.harness.seed import HomeSeeder

        sandbox = self.journey.new_sandbox(f"desktop-{next(self._children)}")
        seeder = HomeSeeder(sandbox.home, api_url=self.fake_cloud.url)
        seeder.config()
        seeder.cache(fleet.cache_rows(), fresh=True)
        return sandbox

    def child_env(self, sandbox: Sandbox) -> dict[str, str]:
        return self.journey.child_env(sandbox)

    def child(self, sandbox: Optional[Sandbox] = None) -> Any:
        from e2e.harness.desktop import desktop_child

        sandbox = sandbox or self.child_sandbox()
        return desktop_child(
            sandbox, env=self.child_env(sandbox), armed_log=self.journey.armed_log
        )


@pytest.fixture
def desktop(journey: Journey, fake_cloud: Any) -> Any:
    """Desktop journeys: ``async with desktop.browser() as browser:`` etc."""
    from e2e.harness.desktop import playwright_driver_dir

    # Playwright drives the browser through its own bundled program; that
    # program may start, nothing else new.
    GUARD.set_spawn_dirs([str(journey.shims.directory), playwright_driver_dir()])
    yield DesktopJourney(journey, fake_cloud)
    GUARD.set_spawn_dirs([str(journey.shims.directory)])
