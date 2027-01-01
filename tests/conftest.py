"""Shared fixtures for Servonaut tests."""
from __future__ import annotations

# The suite runs against a throwaway home directory. This must happen before
# anything imports servonaut: several of its modules compute runtime paths
# (config, backups, cache, auth, memory, ...) from Path.home() at import time.
from . import _home_isolation

_HOME_ISOLATION = _home_isolation.isolate()

import logging  # noqa: E402
import os  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

from servonaut.config.schema import (  # noqa: E402
    AppConfig,
    ConnectionProfile,
    ConnectionRule,
    CustomServer,
    ScanRule,
)
from servonaut.services import ssh_host_keys
from servonaut.services import team_policy, team_policy_keys  # noqa: E402
from servonaut.updates import apt  # noqa: E402
from servonaut.utils import file_lock, scp_client  # noqa: E402


@pytest.fixture(autouse=True)
def _nothing_remembered_by_path():
    """Start every test without what modules remembered about a path.

    The folder of a passed test is deleted and a later test can get the same
    name, so a path seen before may be a new file.
    """
    file_lock._WARNED.clear()
    ssh_host_keys._REFUSED_FILES_LOGGED.clear()
    for executable in [name for name in scp_client._answers if os.path.isabs(name)]:
        del scp_client._answers[executable]
    apt.reset_apt_status_cache_for_tests()


@pytest.fixture(autouse=True)
def _no_names_said_before():
    """Demo mode hides every name a sentence of this process had, also one from an earlier test."""
    if display := sys.modules.get("servonaut.services.vault.display"):
        display._SAID_NAMES.clear()
        display._SAID_PARTS.clear()


@pytest.fixture(params=["empty", "html", "websocket", "other-code"])
def proxy_426(request):
    """Parse a 426 whose response has no Servonaut version-floor signal."""
    import httpx

    from servonaut.services.api_client import APIClient

    fields = {
        "empty": {},
        "html": {"headers": {"Content-Type": "text/html"}, "text": "<html>Proxy error</html>"},
        "websocket": {"headers": {"Upgrade": "websocket"}},
        "other-code": {"json": {"error": {"code": "forbidden", "message": "Request refused"}}},
    }[request.param]
    return APIClient(None)._parse_error(httpx.Response(426, **fields))


@pytest.fixture(scope="session")
def _session_known_hosts(tmp_path_factory: pytest.TempPathFactory):
    return tmp_path_factory.mktemp("servonaut-data") / ssh_host_keys.KNOWN_HOSTS_FILENAME


@pytest.fixture(autouse=True)
def _isolated_known_hosts(_session_known_hosts, monkeypatch: pytest.MonkeyPatch):
    """Keep argv builders from creating a known_hosts file in the real home.

    Building any ssh/scp command creates Servonaut's known_hosts file; tests
    point it at a temporary directory instead.
    """
    monkeypatch.setattr(
        ssh_host_keys, "servonaut_known_hosts_path", lambda: _session_known_hosts,
    )


@pytest.fixture(scope="session")
def _outbox_directory(tmp_path_factory: pytest.TempPathFactory):
    return tmp_path_factory.mktemp("outbox")


@pytest.fixture(autouse=True)
def _isolated_findings_outbox(_outbox_directory, monkeypatch: pytest.MonkeyPatch):
    """Give every test its own findings outbox file.

    The default file lives under the worker-wide test home, so a test that
    saves a finding would otherwise leave an entry for the next test that
    drains Memory Sync. One directory per session and a new file name per
    test: no directory is made per test.
    """
    import uuid

    from servonaut.services.memory import findings_outbox

    path = _outbox_directory / f"{uuid.uuid4().hex}.json"
    monkeypatch.setattr(findings_outbox, "default_outbox_path", lambda: path)


@pytest.fixture(autouse=True)
def _scp_client_answers(monkeypatch: pytest.MonkeyPatch):
    """Answer the scp service's question about its client without starting it.

    The service asks the local ``scp`` once and keeps the answer; unit tests
    must not start it. The default answer is "no ``-s``", the argv the service
    always built; tests of the question, or of the ``-s`` argv, set their own.
    """
    from servonaut.utils import scp_client

    monkeypatch.setattr(scp_client, "_answers", {"scp": False})
    monkeypatch.setattr(scp_client, "_probes", {})


@pytest.fixture(autouse=True)
def _wide_parse_cache_for_host_apps(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    """Give every Textual app a parse cache that holds the whole CSS bundle.

    Test host apps load the same CSS_FILES bundle as the product but build a
    plain ``App``, so Textual's stock 64-entry parse cache re-parses every
    source on each new widget class (minutes per file). The product widens its
    own cache in ``ServonautApp.__init__``; tests that guard that call opt out
    with ``@pytest.mark.stock_parse_cache`` so it is not hidden from them.
    """
    if request.node.get_closest_marker("stock_parse_cache"):
        return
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
    from servonaut.styles.parse_cache import shared_parse_cache, stock_parse_cache

    if request.node.get_closest_marker("stock_parse_cache"):
        with stock_parse_cache():
            yield
        return

    with shared_parse_cache():
        yield


SSH_PROGRAMS = ("ssh", "scp", "sftp")
#: Launches of an ssh client the guard refused in the running test (the test fails at teardown).
SSH_LAUNCH_VIOLATIONS: list[str] = []


def _is_ssh_program(program: object) -> bool:
    """Whether *program* (str, bytes or path, with any directory or .exe) names an ssh client."""
    try:
        text = os.fsdecode(program)  # type: ignore[arg-type]
    except TypeError:
        return False
    name = text.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name.removesuffix(".exe") in SSH_PROGRAMS


def _refuse_ssh(program: object) -> None:
    if _is_ssh_program(program):
        SSH_LAUNCH_VIOLATIONS.append(os.fsdecode(program))  # type: ignore[arg-type]
        raise AssertionError(f"a unit test tried to start {program!r}; replace the subprocess seam")


@pytest.fixture(autouse=True)
def _no_real_ssh_processes(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    """Fail a unit test that would start a real ssh, scp or sftp client.

    A test that forgot to replace a subprocess seam used to reach the network
    (or fail only on machines with an ssh client), and code under test can
    swallow the refusal: so every refused launch is recorded and fails the
    test at teardown. A test that runs a real client on purpose carries the
    ``real_ssh_process`` marker.
    """
    SSH_LAUNCH_VIOLATIONS.clear()
    if request.node.get_closest_marker("real_ssh_process"):
        yield
        return
    import asyncio
    import subprocess

    real_exec = asyncio.create_subprocess_exec
    real_popen_init = subprocess.Popen.__init__

    async def guarded_exec(program, *args, **kwargs):
        _refuse_ssh(program)
        return await real_exec(program, *args, **kwargs)

    def guarded_popen_init(self, args, *rest, **kwargs):
        if isinstance(args, (str, bytes, os.PathLike)):
            _refuse_ssh(args if kwargs.get("shell") is not True else str(args).split(None, 1)[0])
        elif args:
            _refuse_ssh(args[0])
        return real_popen_init(self, args, *rest, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", guarded_exec)
    monkeypatch.setattr(subprocess.Popen, "__init__", guarded_popen_init)
    yield
    if SSH_LAUNCH_VIOLATIONS:
        launched, SSH_LAUNCH_VIOLATIONS[:] = list(SSH_LAUNCH_VIOLATIONS), []
        pytest.fail(f"the test tried to start a real ssh client ({launched}); replace the subprocess seam")


@pytest.fixture(autouse=True)
def _log_level_put_back():
    """A test that runs the real entry point leaves the app's own log level set."""
    root = logging.getLogger()
    level = root.level
    yield
    root.setLevel(level)


@pytest.fixture(autouse=True)
def _no_real_browser(monkeypatch: pytest.MonkeyPatch):
    """Never start the desktop's browser from a unit test: every open finds none.

    Pilot is not sandboxed from ``webbrowser``: a click on a link, or a
    sign-in that opens its page by itself, would start a real browser on a
    developer's desktop (and none on CI, so results differed). A test that
    checks an open replaces ``webbrowser.open`` itself.
    """
    import webbrowser

    monkeypatch.setattr(webbrowser, "open", lambda url, *args, **kwargs: False)


@pytest.fixture(autouse=True)
def _no_team_agent_rules(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Start every test with no team agent rules loaded and only the bundled keys.

    A test that trusts a test key or loads signed rules (see
    ``_team_policy_fixtures``) leaves nothing behind for the next one: the
    process store starts empty, on a state file of the test's own.
    """
    monkeypatch.setattr(team_policy, "_default_store", None)
    monkeypatch.setattr(team_policy_keys, "TEAM_POLICY_KEYS", team_policy_keys.TEAM_POLICY_KEYS)
    state_path = tmp_path / "team_policy_state" / team_policy.STATE_FILENAME
    monkeypatch.setattr(team_policy, "default_state_path", lambda: state_path)


@pytest.fixture(autouse=True)
def _no_real_google_login(_outbox_directory, monkeypatch: pytest.MonkeyPatch):
    """Keep a developer's Google login, and the metadata server, out of unit tests.

    Without this the sign-in library would find the gcloud login of the machine
    the suite runs on, or look for a metadata server on the network.
    """
    for name in (
        "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT",
        "SERVONAUT_GCP_API_URL", "SERVONAUT_GCP_TOKEN_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_GCE_CHECK", "true")
    monkeypatch.setenv("CLOUDSDK_CONFIG", str(_outbox_directory / "no-gcloud"))
    # The library reads NO_GCE_CHECK once, when this module is first imported.
    metadata = sys.modules.get("google.auth.compute_engine._metadata")
    if metadata is not None:
        monkeypatch.setattr(metadata, "_NO_GCE_CHECK", True)


_NO_CLASS_APP = object()


def _chat_panel_class():
    module = sys.modules.get("servonaut.widgets.chat_panel")
    return module.ChatPanel if module is not None else None


_CHAT_PANEL_APP = pytest.StashKey[object]()


@pytest.hookimpl(wrapper=True)
def pytest_runtest_setup(item: pytest.Item):
    """Remember ``ChatPanel.app`` before any fixture of the test is set up.

    Several unmounted-panel tests point ``type(panel).app`` at a mock app.
    Left in place, it makes every later mounted chat panel render from that
    mock, so it is put back after each test.
    """
    panel_class = _chat_panel_class()
    item.stash[_CHAT_PANEL_APP] = (
        panel_class.__dict__.get("app", _NO_CLASS_APP) if panel_class else _NO_CLASS_APP
    )
    return (yield)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_teardown(item: pytest.Item, nextitem):
    """Put ``ChatPanel.app`` back once every fixture is finalised.

    The restore runs after ``yield``, that is after every fixture has been torn
    down (``monkeypatch`` undoes its own patch of the attribute first), so it
    never depends on how fixtures are ordered.
    """
    try:
        return (yield)
    finally:
        panel_class = _chat_panel_class()
        saved = item.stash.get(_CHAT_PANEL_APP, _NO_CLASS_APP)
        if panel_class is not None:
            if saved is not _NO_CLASS_APP:
                panel_class.app = saved
            elif "app" in panel_class.__dict__:
                delattr(panel_class, "app")


# ---------------------------------------------------------------------------
# Real-home write guard
#
# From session start to session finish, an audit hook refuses writes under
# the account's real home (outside the checkout, the interpreter and the
# temporary directories). The test that attempted one fails, and so does the
# session, even when the code under test swallowed the refusal.
# ---------------------------------------------------------------------------


def pytest_sessionstart(session: pytest.Session) -> None:
    """Arm the real-home write guard for collection and the test run."""
    allowed = [session.config.rootpath, Path(__file__).resolve().parent.parent]
    basetemp = session.config.option.basetemp
    if basetemp:
        allowed.append(Path(basetemp).expanduser())
    _home_isolation.arm(_HOME_ISOLATION, allowed)


class _ChoiceInEveryWidthClass(str):
    """An explicit navigation choice that counts as made in whichever width class applies."""

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    __hash__ = str.__hash__


@pytest.fixture
def navigation_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start every workspace session with the navigation as the test's state says.

    Below 110 columns the navigation hides by itself. Layout tests that set the
    navigation (open or hidden) and expect it to stay that way at any width use
    this (``pytestmark = pytest.mark.usefixtures("navigation_open")``): it makes
    the explicit choice a user makes, held in every width class, instead of
    patching the rule.
    """
    from servonaut.widgets.workspace.state import WorkspaceState

    original = WorkspaceState.__init__

    def init(self, *args, **kwargs) -> None:
        original(self, *args, **kwargs)
        self.navigation_choice_class = _ChoiceInEveryWidthClass("any")

    monkeypatch.setattr(WorkspaceState, "__init__", init)


@pytest.fixture(autouse=True)
def _refuse_real_home_writes():
    """Fail the test that tried to write under the real home directory."""
    mark = _home_isolation.violation_count()
    yield
    refused = _home_isolation.violations_since(mark)
    if refused:
        lines = "\n".join(f"  {event}: {path}" for event, path in refused)
        pytest.fail(
            f"test wrote under the real home directory (refused):\n{lines}",
            pytrace=False,
        )


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    """Disarm before pytest's own outputs, and fail on any refused write."""
    _home_isolation.disarm()
    if _home_isolation.all_violations():
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def pytest_terminal_summary(terminalreporter) -> None:
    """List every write the guard refused during the run."""
    refused = _home_isolation.all_violations()
    if not refused:
        return
    terminalreporter.section("writes under the real home directory", red=True)
    for event, path in refused:
        terminalreporter.line(f"{event}: {path}")


# ---------------------------------------------------------------------------
# Env-var-gated marker plumbing — staging / real-stack E2E (Step 7).
#
# Three markers, each tied to an env var that must be present for the test
# to run. Absent → auto-skip with a clear reason so CI logs explain WHY a
# test didn't execute (silent skips are worse than failures).
#
# Markers:
#
#   requires_e2e_oauth   — joint contract test against staging endpoint
#                          (E2E #5). Stubs out bws + Hetzner; only needs
#                          the OAuth bearer to fetch the team's SecretsConfig.
#
#   requires_e2e_bws     — full-stack BWS round-trip (E2E #3). Real bws
#                          subprocess invoked against a real Bitwarden
#                          project. Pre-prod smoke.
#
#   requires_e2e_hetzner — full-stack SSH-into-Hetzner (E2E #3 continuation).
#                          Provisions / connects to a real Hetzner instance
#                          using a key retrieved via BWS. Pre-prod smoke.
#
# CI today: nothing tagged with these markers runs (env vars unset).
# CI tomorrow (post-staging-deploy): SERVONAUT_E2E_OAUTH_TOKEN drops into
# the CI secrets and the joint contract suite runs on every PR.
# Nightly cron: all three env vars set, full pyramid exercised.
#
# This block does TWO things:
#   1. Registers the marker NAMES so ``pytest --strict-markers`` doesn't
#      reject them.
#   2. Installs an autouse skipif via ``pytest_collection_modifyitems``
#      that auto-skips any test carrying a marker whose env var isn't set.
# ---------------------------------------------------------------------------

# Marker → required env var name. Adding a new gated marker = one line here
# plus the matching ``pytest.mark.X`` decorator on the test.
E2E_MARKER_ENV_VARS = {
    "requires_e2e_oauth": "SERVONAUT_E2E_OAUTH_TOKEN",
    "requires_e2e_bws": "SERVONAUT_E2E_BWS_TOKEN",
    "requires_e2e_hetzner": "SERVONAUT_E2E_HETZNER_TOKEN",
}


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register ``--update-snapshots`` for the screenshot tests in tests/snapshots."""
    parser.addoption(
        "--update-snapshots",
        action="store_true",
        default=False,
        help="rewrite the screenshot-test snapshots in tests/snapshots/__snapshots__ "
        "instead of comparing against them",
    )


def pytest_configure(config: pytest.Config) -> None:
    """Register the env-var-gated markers so strict-markers mode is happy."""
    config.addinivalue_line(
        "markers", "real_ssh_process: the test starts a stand-in ssh program on purpose",
    )
    for marker, env_var in E2E_MARKER_ENV_VARS.items():
        config.addinivalue_line(
            "markers",
            f"{marker}: skipped unless ${env_var} is set; "
            "see tests/conftest.py for the marker catalogue.",
        )


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item],
) -> None:
    """Auto-skip every test whose env-var-gated marker has no value.

    Implemented in collection rather than fixture-time so the skip
    message is rendered once per test at "collected but skipped" time,
    not at body-entry time — quieter logs.
    """
    for item in items:
        for marker_name, env_var in E2E_MARKER_ENV_VARS.items():
            if item.get_closest_marker(marker_name) is None:
                continue
            if os.environ.get(env_var):
                continue
            item.add_marker(
                pytest.mark.skip(
                    reason=(
                        f"{marker_name}: set ${env_var} to enable. "
                        "Off-by-default in CI; runs only when the test "
                        "harness has been seeded with credentials."
                    )
                )
            )


@pytest.fixture
def sample_instances():
    """Sample EC2 instance data for testing."""
    return [
        {
            'id': 'i-abc123',
            'name': 'web-server-prod',
            'type': 't3.medium',
            'state': 'running',
            'public_ip': '54.123.45.67',
            'private_ip': '10.0.1.100',
            'region': 'us-east-1',
            'key_name': 'prod-key',
        },
        {
            'id': 'i-def456',
            'name': 'api-server-staging',
            'type': 't3.small',
            'state': 'stopped',
            'public_ip': None,
            'private_ip': '10.0.2.200',
            'region': 'us-west-2',
            'key_name': 'staging-key',
        },
        {
            'id': 'i-ghi789',
            'name': 'bastion-host',
            'type': 't3.micro',
            'state': 'running',
            'public_ip': '34.56.78.90',
            'private_ip': '10.0.0.10',
            'region': 'us-east-1',
            'key_name': 'bastion-key',
        },
    ]


@pytest.fixture
def sample_custom_servers():
    """Sample custom server definitions for testing."""
    return [
        CustomServer(
            name='my-vps',
            host='203.0.113.10',
            username='ubuntu',
            ssh_key='~/.ssh/vps.pem',
            port=22,
            provider='DigitalOcean',
            group='web',
            tags={'env': 'prod'},
        ),
        CustomServer(
            name='hetzner-db',
            host='203.0.113.20',
            username='root',
            ssh_key='~/.ssh/hetzner.pem',
            port=2222,
            provider='Hetzner',
            group='database',
            tags={'env': 'prod', 'role': 'db'},
        ),
        CustomServer(
            name='local-dev',
            host='192.168.1.50',
            username='vagrant',
            ssh_key='',
            port=22,
            provider='',
            group='dev',
            tags={},
        ),
    ]


@pytest.fixture
def config_with_custom_servers(sample_custom_servers):
    """AppConfig with custom servers populated."""
    return AppConfig(custom_servers=sample_custom_servers)


@pytest.fixture
def default_config():
    """Default AppConfig instance."""
    return AppConfig()


@pytest.fixture
def config_with_profiles():
    """AppConfig with connection profiles and rules."""
    return AppConfig(
        connection_profiles=[
            ConnectionProfile(
                name='bastion-prod',
                bastion_host='bastion.example.com',
                bastion_user='ec2-user',
                bastion_key='~/.ssh/bastion.pem',
                ssh_port=22,
            ),
            ConnectionProfile(
                name='proxy-staging',
                bastion_host='proxy.staging.com',
                bastion_user='ubuntu',
                ssh_port=2222,
            ),
        ],
        connection_rules=[
            ConnectionRule(
                name='prod-rule',
                match_conditions={'name_contains': 'prod', 'region': 'us-east-1'},
                profile_name='bastion-prod',
            ),
            ConnectionRule(
                name='staging-rule',
                match_conditions={'name_contains': 'staging'},
                profile_name='proxy-staging',
            ),
        ],
    )
