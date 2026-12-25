"""Signing in to Azure: the app registration and this computer's login.

The app registration's request goes to a transport that records it. The
computer's login runs the real library against a stand-in ``az``, or a fake
credential where the library's own behaviour is not what is tested.
"""

from __future__ import annotations

import asyncio
import logging
import os
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from servonaut.config.accounts import AZURE, AccountRef
from servonaut.config.azure_accounts import (
    SIGN_IN_CLIENT_SECRET,
    SIGN_IN_MACHINE,
    AzureAccountSettings,
)
from servonaut.providers.contract import ErrorCode
from servonaut.runtime import DistributionKind, RuntimeEvidence, resolve_runtime
from servonaut.services.azure import auth, endpoints
from servonaut.services.azure.errors import AzureError, AzureReason as R

SECRET = "made~up-client.secret_value"
TENANT = "contoso.example"
CLIENT_ID = "22222222-2222-3333-4444-555555555555"  # leak-guard:allow, a made-up ID
SUBSCRIPTION = "11111111-2222-3333-4444-555555555555"  # leak-guard:allow, a made-up ID
SCOPE = "https://management.azure.com/.default"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch) -> None:
    for name in list(os.environ):
        if name.startswith(("AZURE_", "IDENTITY_", "MSI_", "SERVONAUT_AZURE_")):
            monkeypatch.delenv(name)


def settings(sign_in: str = SIGN_IN_CLIENT_SECRET, **changes) -> AzureAccountSettings:
    values = {
        "ref": AccountRef(AZURE, "azure", True),
        "subscription_ids": (SUBSCRIPTION,),
        "resource_groups": (),
        "sign_in": sign_in,
        "tenant_id": TENANT,
        "client_id": CLIENT_ID,
        "client_secret": SECRET if sign_in == SIGN_IN_CLIENT_SECRET else "",
        "default_username": "",
        "cloud": "public",
    }
    values.update(changes)
    return AzureAccountSettings(**values)


def machine(**changes) -> AzureAccountSettings:
    values = {"tenant_id": "", "client_id": ""}
    values.update(changes)
    return settings(SIGN_IN_MACHINE, **values)


def source(account: AzureAccountSettings, login=None, **kwargs) -> auth.TokenSource:
    kwargs.setdefault("timeout_seconds", 10.0)
    kwargs.setdefault("request_timeout_seconds", 5.0)
    return auth.TokenSource(account, transport=login and login.transport, **kwargs)


def token_of(tokens: auth.TokenSource) -> str:
    return asyncio.run(tokens.token())


def failure_of(tokens: auth.TokenSource) -> AzureError:
    with pytest.raises(AzureError) as caught:
        token_of(tokens)
    return caught.value


def assert_hides_the_secret(error: BaseException) -> None:
    """Not in the error, what it wraps, or the variables its traceback keeps."""
    pending, seen = [error], set()
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        assert SECRET not in f"{current} {current!r}"
        frame = current.__traceback__
        while frame is not None:
            if frame.tb_frame.f_code.co_filename == auth.__file__:
                assert SECRET not in repr(frame.tb_frame.f_locals)
            frame = frame.tb_next
        pending += [current.__cause__, current.__context__]


class LoginHost:
    """Stands for the sign-in host; answers ``app-token-<n>``."""

    def __init__(self, *answers) -> None:
        self.requests: list = []
        self.answers = list(answers)
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.answers:
            answer = self.answers[min(len(self.requests), len(self.answers)) - 1]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return httpx.Response(
            200, json={"access_token": f"app-token-{len(self.requests)}", "expires_in": 3600}
        )

    def form(self, index: int = 0) -> dict:
        return dict(urllib.parse.parse_qsl(self.requests[index].content.decode()))


class Credential:
    """Stands for the library's chain."""

    made: list = []

    def __init__(self, **options) -> None:
        self.options = options
        self.calls: list = []
        self.lifetime = 3600.0
        self.fails: Exception = None
        self.gate: threading.Event = None
        type(self).made.append(self)

    def get_token(self, scope, **kwargs):
        from azure.core.credentials import AccessToken

        self.calls.append((scope, kwargs))
        if self.gate is not None:
            assert self.gate.wait(10)
        if self.fails is not None:
            raise self.fails
        number = f"{len(type(self).made)}-{len(self.calls)}"
        return AccessToken(f"cli-token-{number}", int(time.time() + self.lifetime))


@pytest.fixture
def chain(monkeypatch):
    identity = pytest.importorskip("azure.identity")

    class Fresh(Credential):
        made: list = []
        prepare = staticmethod(lambda credential: None)

        def __init__(self, **options) -> None:
            super().__init__(**options)
            type(self).prepare(self)

    monkeypatch.setattr(identity, "DefaultAzureCredential", Fresh)
    return Fresh


# --- The app registration ----------------------------------------------------


def test_the_secret_goes_to_the_login_host_of_the_cloud() -> None:
    login = LoginHost()

    assert token_of(source(settings(), login)) == "app-token-1"

    request = login.requests[0]
    assert str(request.url) == (
        f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    )
    assert login.form() == {
        "grant_type": "client_credentials", "client_id": CLIENT_ID,
        "client_secret": SECRET, "scope": SCOPE,
    }


def test_another_cloud_has_its_own_login_host_and_scope() -> None:
    login = LoginHost()

    token_of(source(settings(cloud="usgov"), login))

    assert login.requests[0].url.host == "login.microsoftonline.us"
    assert login.form()["scope"] == "https://management.usgovcloudapi.net/.default"


def test_an_override_moves_the_request_but_not_the_scope(monkeypatch) -> None:
    monkeypatch.setenv(endpoints.LOGIN_URL_ENV, "http://127.0.0.1:8123")
    login = LoginHost()

    token_of(source(settings(), login))

    assert str(login.requests[0].url).startswith("http://127.0.0.1:8123/")
    assert login.form()["scope"] == SCOPE


def test_an_unsafe_override_sends_nothing(monkeypatch) -> None:
    monkeypatch.setenv(endpoints.LOGIN_URL_ENV, "http://9.9.9.9")
    login = LoginHost()

    error = failure_of(source(settings(), login))

    assert error.code is ErrorCode.INVALID_SETTINGS
    assert not login.requests


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_is_not_followed(status) -> None:
    moved = httpx.Response(status, headers={"Location": "https://example.com/token"})
    login = LoginHost(moved)

    error = failure_of(source(settings(), login))

    assert error.reason is R.BAD_ANSWER
    assert [request.url.host for request in login.requests] == ["login.microsoftonline.com"]
    assert_hides_the_secret(error)


@pytest.mark.parametrize("reference", ["$AZURE_TEST_SECRET", "file"])
def test_a_secret_reference_is_resolved_at_the_sign_in(tmp_path, monkeypatch, reference) -> None:
    path = tmp_path / "secret"
    if reference == "file":
        reference = f"file:{path}"
    login = LoginHost()
    tokens = source(settings(client_secret=reference), login)
    # Written only after the source exists.
    path.write_text(f"{SECRET}\n", encoding="utf-8")
    monkeypatch.setenv("AZURE_TEST_SECRET", SECRET)

    token_of(tokens)

    assert login.form()["client_secret"] == SECRET


@pytest.mark.parametrize("reference", ["$AZURE_TEST_UNSET", "file:/nonexistent/secret", "binary"])
def test_an_unreadable_secret_sends_nothing(tmp_path, reference) -> None:
    if reference == "binary":
        path = tmp_path / "secret"
        path.write_bytes(b"\xff\xfe\x00")
        reference = f"file:{path}"
    login = LoginHost()

    error = failure_of(source(settings(client_secret=reference), login))

    assert error.reason is R.SECRET_NOT_READABLE
    assert not login.requests


def echoing(status: int, **body) -> httpx.Response:
    return httpx.Response(status, json={"error_description": f"got {SECRET}", **body})


@pytest.mark.parametrize("answer,reason", [
    (echoing(401, error_codes=[7000215]), R.INVALID_SECRET),
    (echoing(401, error_codes=[7000222]), R.EXPIRED_SECRET),
    (echoing(400, error_codes=[700016]), R.APP_NOT_IN_TENANT),
    (echoing(500), R.OTHER),
    (echoing(200), R.BAD_ANSWER),
    (echoing(200, access_token="a\r\nb", expires_in=3600), R.BAD_ANSWER),
    (echoing(200, access_token="token", expires_in=0), R.BAD_ANSWER),
    (echoing(200, access_token="token", expires_in=True), R.BAD_ANSWER),
    (httpx.Response(200, text="<html>"), R.BAD_ANSWER),
    (httpx.ConnectError(f"refused {SECRET}"), R.UNREACHABLE),
    (httpx.ReadTimeout(f"slow {SECRET}"), R.TIMEOUT),
    (httpx.ProxyError(f"proxy {SECRET}"), R.TLS),
])
def test_a_failed_sign_in_never_shows_the_secret(caplog, answer, reason) -> None:
    caplog.set_level(logging.DEBUG)

    error = failure_of(source(settings(), LoginHost(answer)))

    assert error.reason is reason
    assert_hides_the_secret(error)
    assert SECRET not in caplog.text


def test_the_secret_is_in_no_repr() -> None:
    tokens = source(settings(), LoginHost())
    token_of(tokens)

    shown = f"{tokens!r} {tokens._settings!r} {tokens._shared._session!r}"

    assert SECRET not in shown and "app-token-1" not in shown


def test_a_lifetime_written_as_text_is_understood() -> None:
    answer = httpx.Response(200, json={"access_token": "text-token", "expires_in": "3600"})

    assert token_of(source(settings(), LoginHost(answer))) == "text-token"


def test_an_app_registration_never_uses_the_computers_login(chain, monkeypatch) -> None:
    login = LoginHost(echoing(401, error_codes=[7000215]))

    failure_of(source(settings(), login))
    failure_of(source(settings(client_secret="$AZURE_TEST_UNSET"), login))

    assert not chain.made


# --- Settings that cannot work -----------------------------------------------


@pytest.mark.parametrize("account", [
    settings(cloud=""),
    settings(cloud="chnia"),
    settings(tenant_id=""),
    settings(tenant_id="../common"),
    settings(client_id=SECRET),
    settings(client_secret=""),
    machine(cloud=""),
    machine(tenant_id="a b"),
], ids=[
    "empty cloud", "cloud typo", "no tenant", "odd tenant", "odd client id", "no secret",
    "machine, empty cloud", "machine, odd tenant",
])
def test_a_settings_problem_stops_before_any_request(chain, account) -> None:
    login = LoginHost()

    error = failure_of(source(account, login))

    assert (error.reason, error.code) == (R.SETTINGS_PROBLEM, ErrorCode.INVALID_SETTINGS)
    assert not login.requests and not chain.made
    assert_hides_the_secret(error)


@pytest.mark.parametrize("account", [settings(cloud=""), machine(cloud="")],
                         ids=["app registration", "machine"])
def test_an_unknown_cloud_is_a_settings_error_even_past_the_config_check(
    chain, monkeypatch, account,
) -> None:
    monkeypatch.setattr(auth, "sign_in_problem", lambda settings: None)
    login = LoginHost()

    error = failure_of(source(account, login))

    assert (error.reason, error.code) == (R.SETTINGS_PROBLEM, ErrorCode.INVALID_SETTINGS)
    assert "public, usgov or china" in error.message
    assert not login.requests and not chain.made


# --- The computer's login ----------------------------------------------------


def test_the_chain_gets_the_planned_settings_and_none_of_an_app_registration(chain) -> None:
    account = machine(tenant_id=TENANT, client_id=CLIENT_ID, client_secret=SECRET, cloud="china")

    assert token_of(source(account, timeout_seconds=30.0, request_timeout_seconds=20.0))

    credential = chain.made[0]
    assert credential.options == {
        "exclude_interactive_browser_credential": True,
        "exclude_broker_credential": True,
        "authority": "login.chinacloudapi.cn",
        "read_timeout": 20.0,
        "connection_timeout": 20.0,
        "process_timeout": 30,
        "additionally_allowed_tenants": [TENANT],
    }
    assert credential.calls == [
        ("https://management.chinacloudapi.cn/.default", {"tenant_id": TENANT})
    ]


def test_without_a_tenant_none_is_named_or_allowed(chain) -> None:
    token_of(source(machine()))

    assert "additionally_allowed_tenants" not in chain.made[0].options
    assert chain.made[0].calls == [(SCOPE, {})]


def test_the_computers_login_never_uses_the_login_host_request(chain) -> None:
    login = LoginHost()
    chain.prepare = lambda credential: setattr(credential, "fails", ValueError("broken"))

    failure_of(source(machine(), login))

    assert not login.requests


@pytest.mark.parametrize("name,detail", [
    ("ClientAuthenticationError", ""),
    ("CredentialUnavailableError", ""),
    ("ClientAuthenticationError", "700082"),
])
def test_a_login_that_gives_no_token(chain, name, detail) -> None:
    import azure.core.exceptions
    import azure.identity

    module = azure.identity if name == "CredentialUnavailableError" else azure.core.exceptions
    text = f"failed. AADSTS{detail}: expired" if detail else "nothing configured"
    failure = getattr(module, name)(message=text)
    chain.prepare = lambda credential: setattr(credential, "fails", failure)

    error = failure_of(source(machine()))

    assert (error.reason, error.detail) == (R.NO_MACHINE_LOGIN, detail)


def test_a_missing_package_is_reported(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "azure.identity", None)

    assert failure_of(source(machine())).reason is R.SIGN_IN_PACKAGE_MISSING


# --- Keeping and replacing tokens --------------------------------------------


@pytest.mark.parametrize("lifetime,calls", [(3600.0, 1), (310.0, 1), (290.0, 3), (-5.0, 3)])
def test_a_token_is_kept_until_shortly_before_it_ends(chain, lifetime, calls) -> None:
    chain.prepare = lambda credential: setattr(credential, "lifetime", lifetime)
    tokens = source(machine())

    for _ in range(3):
        token_of(tokens)

    assert len(chain.made) == 1  # the same credential is asked again
    assert len(chain.made[0].calls) == calls


def test_forget_gives_a_new_token_once(chain) -> None:
    tokens = source(machine())
    first = token_of(tokens)

    tokens.forget()

    assert token_of(tokens) == token_of(tokens) != first
    # A new credential: the old one would hand out the token it has kept.
    assert [len(credential.calls) for credential in chain.made] == [1, 1]


def test_forget_signs_an_app_registration_in_again() -> None:
    login = LoginHost()
    tokens = source(settings(), login)
    token_of(tokens)

    tokens.forget()

    assert token_of(tokens) == token_of(tokens) == "app-token-2"


def test_callers_share_one_sign_in(chain) -> None:
    gate = threading.Event()
    chain.prepare = lambda credential: setattr(credential, "gate", gate)
    tokens = source(machine())

    async def run() -> list:
        waiting = [asyncio.create_task(tokens.token()) for _ in range(5)]
        await asyncio.sleep(0.2)
        gate.set()
        return await asyncio.gather(*waiting)

    assert asyncio.run(run()) == ["cli-token-1-1"] * 5
    assert len(chain.made) == 1


def test_a_sign_in_that_takes_too_long(chain) -> None:
    gate = threading.Event()
    chain.prepare = lambda credential: setattr(credential, "gate", gate)
    tokens = source(machine(), timeout_seconds=0.05)

    try:
        error = failure_of(tokens)
    finally:
        gate.set()

    assert (error.reason, error.code) == (R.SIGN_IN_TIMEOUT, ErrorCode.PROVIDER_UNAVAILABLE)


# --- The real library with a stand-in az -------------------------------------


@pytest.fixture
def fake_az(tmp_path, monkeypatch) -> Path:
    """A folder with an ``az`` that logs its arguments; returns the log."""
    pytest.importorskip("azure.identity")
    log = tmp_path / "calls.log"
    script = tmp_path / "az"
    expires = int(time.time()) + 3600
    script.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$*\" >> '{log}'\n"
        f"echo '{{\"accessToken\": \"from-az\", \"expires_on\": {expires}}}'\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AZURE_TOKEN_CREDENTIALS", "azureclicredential")
    return log


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in az is a shell script")
def test_the_library_returns_the_token_of_az(fake_az) -> None:
    tokens = source(machine(tenant_id=TENANT))

    assert token_of(tokens) == token_of(tokens) == "from-az"
    assert asyncio.run(tokens.identity()) is auth.IdentityKind.AZURE_CLI
    assert fake_az.read_text(encoding="utf-8").splitlines() == [
        "account get-access-token --output json "
        f"--resource https://management.azure.com --tenant {TENANT}"
    ]


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in az is a shell script")
def test_every_member_of_the_chain_is_known() -> None:
    identity = pytest.importorskip("azure.identity")

    credential = identity.DefaultAzureCredential(
        **source(machine())._chain_options()
    )

    assert hasattr(credential, "_successful_credential")
    members = {type(member).__name__ for member in credential.credentials}
    assert members - set(auth._CHAIN_MEMBERS) <= {"FailedDACCredential"}


def test_a_library_without_the_answering_member_only_loses_the_hint(monkeypatch) -> None:
    """The member is named in a private attribute, which a release may drop."""
    identity = pytest.importorskip("azure.identity")

    class Silent:
        def __init__(self, **options: object) -> None:
            pass

        def get_token(self, *scopes: str, **options: object) -> SimpleNamespace:
            return SimpleNamespace(token="a-token", expires_on=time.time() + 600)

    monkeypatch.setattr(identity, "DefaultAzureCredential", Silent)
    tokens = source(machine())

    assert token_of(tokens) == "a-token"
    assert asyncio.run(tokens.identity()) is auth.IdentityKind.UNKNOWN


def test_an_app_registration_says_it_is_one() -> None:
    tokens = source(settings(), LoginHost())

    assert asyncio.run(tokens.identity()) is auth.IdentityKind.APP_REGISTRATION


# --- The optional package and helpers ----------------------------------------


def test_availability_is_asked_without_importing(monkeypatch) -> None:
    import importlib.util

    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)

    assert not auth.sign_in_available()


def test_importing_the_module_loads_no_sign_in_library() -> None:
    script = (
        "import sys, servonaut.services.azure.auth as auth;"
        "auth.sign_in_available();"
        "print(sorted(m for m in sys.modules if m.startswith(('azure.identity', 'msal'))"
        " or m == 'httpx'))"
    )
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))

    result = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True,
    )

    assert result.stdout.strip() == "[]"


def runtime(kind: DistributionKind):
    executable = Path(sys.executable)
    is_source = kind is DistributionKind.SOURCE
    is_pipx = kind is DistributionKind.PIPX
    return resolve_runtime(RuntimeEvidence(
        executable=executable, executable_root=executable.parent,
        resource_root=Path("/resources"), home=Path("/home/user"),
        is_frozen=kind is DistributionKind.FROZEN_CLI, package_version="2.0.0",
        package_is_installed=not is_source,
        source_install_path="file:///project" if is_source else None,
        path_console=None,
        pipx_executable=Path("/usr/bin/pipx") if is_pipx else None,
        pipx_contains_servonaut=is_pipx, marker=None,
    ))


@pytest.mark.parametrize("kind,expected", [
    (DistributionKind.PIPX, "/usr/bin/pipx inject servonaut azure-identity"),
    (DistributionKind.PIP, f"{sys.executable} -m pip install azure-identity"),
    (DistributionKind.SOURCE, "pip install -e '.[azure]'"),
    (DistributionKind.FROZEN_CLI, ""),
])
def test_the_install_command_matches_the_installation(kind, expected) -> None:
    layout = runtime(kind)

    assert layout.kind is kind
    assert auth.install_hint(layout) == expected


@pytest.mark.parametrize("reference,expected", [
    (SECRET, (SECRET,)),
    ("$AZURE_TEST_SECRET", (SECRET, "$AZURE_TEST_SECRET")),
    ("$AZURE_TEST_UNSET", ("$AZURE_TEST_UNSET",)),
    ("", ()),
])
def test_what_messages_about_an_account_must_not_show(monkeypatch, reference, expected) -> None:
    monkeypatch.setenv("AZURE_TEST_SECRET", SECRET)

    assert auth.secret_values(settings(client_secret=reference)) == expected


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_a_secret_file_is_read_only_when_it_is_a_file(tmp_path) -> None:
    path = tmp_path / "secret"
    path.write_text(SECRET, encoding="utf-8")
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)

    assert auth.secret_values(settings(client_secret=f"file:{path}")) == (
        SECRET, f"file:{path}",
    )
    assert auth.secret_values(settings(client_secret=f"file:{pipe}")) == (f"file:{pipe}",)
