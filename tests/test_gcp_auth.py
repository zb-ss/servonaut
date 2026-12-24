"""Signing in to Google Cloud, with the real library against a local server."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
import threading
import warnings
from pathlib import Path

import pytest
from google.auth import exceptions as google_errors

from servonaut.runtime import DistributionKind, RuntimeEvidence, resolve_runtime
from servonaut.services.gcp import auth
from servonaut.services.gcp.errors import GcpError, GcpReason

from . import gcp_fakes

TIMEOUT = 30.0


@pytest.fixture
def server(monkeypatch):
    with gcp_fakes.token_server() as running:
        monkeypatch.setenv(auth.TOKEN_URL_ENV, running.url)
        yield running


def source(path: str = "", **kwargs) -> auth.TokenSource:
    kwargs.setdefault("timeout_seconds", TIMEOUT)
    return auth.TokenSource(path, **kwargs)


def token_of(tokens: auth.TokenSource) -> str:
    return asyncio.run(tokens.token())


def failure_of(tokens: auth.TokenSource) -> GcpError:
    with pytest.raises(GcpError) as caught:
        token_of(tokens)
    return caught.value


def machine_login(monkeypatch, *logins) -> list:
    """Answer ``google.auth.default`` with *logins*, one per call."""
    import google.auth

    calls: list = []

    def default(**kwargs):
        calls.append(kwargs)
        login = logins[min(len(calls), len(logins)) - 1]
        if isinstance(login, Exception):
            raise login
        return login, "example-shop"

    monkeypatch.setattr(google.auth, "default", default)
    return calls


# --- Key files ---------------------------------------------------------------


def test_a_service_account_signs_in_at_the_pinned_address(tmp_path, server) -> None:
    path = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())
    tokens = source(path)

    assert token_of(tokens) == "example-access-1"
    assert tokens.kind == "key_file"
    assert server.forms[0]["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
    assert asyncio.run(tokens.default_project()) == gcp_fakes.PROJECT


def test_a_gcloud_login_file_keeps_its_own_scopes(tmp_path, server) -> None:
    info = gcp_fakes.user_login_info(token_uri=gcp_fakes.FILE_TOKEN_URI)
    tokens = source(gcp_fakes.write_json(tmp_path / "login.json", info))

    assert token_of(tokens) == "example-access-1"
    assert server.forms[0]["grant_type"] == "refresh_token"
    assert "scope" not in server.forms[0]


def test_the_token_address_is_googles_unless_overridden() -> None:
    assert auth._token_url() == "https://oauth2.googleapis.com/token"


def test_an_unsafe_address_override_is_refused(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv(auth.TOKEN_URL_ENV, "http://9.9.9.9/token")
    path = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())

    error = failure_of(source(path))

    assert auth.TOKEN_URL_ENV in error.message


def test_a_token_is_used_again_until_it_is_forgotten(tmp_path, server) -> None:
    path = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())
    tokens = source(path)

    assert token_of(tokens) == token_of(tokens) == "example-access-1"
    tokens.forget()

    assert token_of(tokens) == "example-access-2"


def test_the_home_directory_is_expanded(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())

    assert auth.key_file_summary("~/key.json").identity == gcp_fakes.CLIENT_EMAIL


def test_a_summary_names_no_secret(tmp_path) -> None:
    key = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())
    login = gcp_fakes.write_json(tmp_path / "login.json", gcp_fakes.user_login_info())

    assert auth.key_file_summary(key) == auth.KeyFileSummary(
        "service_account", gcp_fakes.CLIENT_EMAIL, gcp_fakes.PROJECT
    )
    assert auth.key_file_summary(login) == auth.KeyFileSummary("authorized_user", "", "")


def test_the_secrets_of_a_key_file_are_found(tmp_path) -> None:
    key = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())
    login = gcp_fakes.write_json(tmp_path / "login.json", gcp_fakes.user_login_info())

    assert auth.key_file_secrets(key) == (gcp_fakes.private_key_pem(), "example-key-id")
    assert auth.key_file_secrets(login) == ("example-refresh-token", "example-client-secret")
    assert auth.key_file_secrets(str(tmp_path / "missing.json")) == ()
    assert auth.key_file_secrets("") == ()


@pytest.mark.parametrize(
    "content,reason",
    [
        (b"not json", GcpReason.KEY_FILE_INVALID),
        (b"\xff\xfe\x00", GcpReason.KEY_FILE_INVALID),
        (b"[1, 2]", GcpReason.KEY_FILE_INVALID),
        (b"[" * 40000, GcpReason.KEY_FILE_INVALID),
        (b"{}", GcpReason.KEY_FILE_INVALID),
        (b'{"type": "service_account"}', GcpReason.KEY_FILE_INVALID),
        (b'{"type": "external_account"}', GcpReason.KEY_FILE_TYPE),
    ],
)
def test_a_file_that_is_no_usable_key_is_refused(tmp_path, content, reason) -> None:
    path = tmp_path / "key.json"
    path.write_bytes(content)

    error = failure_of(source(str(path)))

    assert error.reason is reason
    assert str(tmp_path) not in error.message


def test_the_refused_type_is_named(tmp_path) -> None:
    path = gcp_fakes.write_json(tmp_path / "key.json", {"type": "external_account"})

    with pytest.raises(GcpError) as caught:
        auth.key_file_summary(path)

    assert caught.value.detail == {"kind": "external_account"}


def test_a_damaged_private_key_is_an_invalid_file(tmp_path) -> None:
    info = gcp_fakes.service_account_info(private_key="-----BEGIN PRIVATE KEY-----\nxx\n")  # leak-guard:allow

    error = failure_of(source(gcp_fakes.write_json(tmp_path / "key.json", info)))

    assert error.reason is GcpReason.KEY_FILE_INVALID


def test_a_key_of_another_universe_is_refused(tmp_path) -> None:
    info = gcp_fakes.service_account_info(universe_domain="example.com")

    error = failure_of(source(gcp_fakes.write_json(tmp_path / "key.json", info)))

    assert error.reason is GcpReason.OTHER_UNIVERSE


@pytest.mark.parametrize("name", ["missing.json", ""])
def test_a_missing_file_or_a_directory_is_unreadable(tmp_path, name) -> None:
    error = failure_of(source(str(tmp_path / name)))

    assert error.reason is GcpReason.KEY_FILE_UNREADABLE


def test_an_oversized_file_is_not_read(tmp_path) -> None:
    info = gcp_fakes.service_account_info(padding="x" * (70 * 1024))
    path = gcp_fakes.write_json(tmp_path / "key.json", info)

    assert failure_of(source(path)).reason is GcpReason.KEY_FILE_UNREADABLE
    assert auth.key_file_secrets(path) == ()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_is_refused_without_waiting_for_a_writer(tmp_path) -> None:
    path = str(tmp_path / "pipe.json")
    os.mkfifo(path)
    done = threading.Event()
    found: list = []

    def read() -> None:
        found.append(auth.key_file_secrets(path))
        done.set()

    threading.Thread(target=read, daemon=True).start()

    assert done.wait(10), "reading a named pipe blocked"
    assert found == [()]


# --- Which login is used -----------------------------------------------------


def test_a_key_file_account_without_a_path_never_uses_the_machine_login(monkeypatch) -> None:
    calls = machine_login(monkeypatch, gcp_fakes.FakeCredentials())

    error = failure_of(source("", sign_in="key_file"))

    assert error.reason is GcpReason.KEY_FILE_MISSING
    assert error.message == "Choose the key file of this account on this device."
    assert calls == []


def test_a_machine_account_ignores_a_leftover_path(monkeypatch, tmp_path) -> None:
    calls = machine_login(monkeypatch, gcp_fakes.FakeCredentials())
    tokens = source(str(tmp_path / "old.json"), sign_in="machine")

    assert token_of(tokens) == "fake-token-1"
    assert calls[0]["scopes"] == [auth.COMPUTE_SCOPE]


def test_the_machine_login_named_by_the_environment_signs_in(
    tmp_path, monkeypatch, server,
) -> None:
    info = gcp_fakes.service_account_info(token_uri=server.url)
    path = gcp_fakes.write_json(tmp_path / "machine.json", info)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", path)
    tokens = source()

    assert token_of(tokens) == "example-access-1"
    assert asyncio.run(tokens.default_project()) == gcp_fakes.PROJECT


def test_no_machine_login(monkeypatch) -> None:
    machine_login(monkeypatch, google_errors.DefaultCredentialsError("File /x/y was not found"))

    error = failure_of(source())

    assert error.reason is GcpReason.NO_LOGIN
    assert "gcloud auth application-default login" in error.message
    assert "/x/y" not in error.message


@pytest.mark.parametrize("contents", [None, "not json"])
def test_a_broken_environment_login_is_said_without_path_or_command(
    tmp_path, monkeypatch, contents,
) -> None:
    path = tmp_path / "machine.json"
    if contents is not None:
        path.write_text(contents, encoding="utf-8")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(path))

    error = failure_of(source())

    assert error.reason is GcpReason.NO_LOGIN
    assert error.message == (
        "The Google login named by GOOGLE_APPLICATION_CREDENTIALS cannot be used."
    )


def test_a_machine_login_of_another_universe_is_refused(monkeypatch) -> None:
    credentials = gcp_fakes.FakeCredentials()
    credentials.universe_domain = "example.com"
    machine_login(monkeypatch, credentials)

    error = failure_of(source())

    assert error.reason is GcpReason.OTHER_UNIVERSE
    assert credentials.refreshes == 0


def test_the_quota_project_warning_is_not_shown(tmp_path, monkeypatch) -> None:
    from google.auth import _cloud_sdk

    gcloud = tmp_path / "gcloud"
    gcloud.mkdir()
    gcp_fakes.write_json(
        gcloud / "application_default_credentials.json",
        gcp_fakes.user_login_info(client_id=_cloud_sdk.CLOUD_SDK_CLIENT_ID),
    )
    monkeypatch.setenv("CLOUDSDK_CONFIG", str(gcloud))
    # The library would ask the gcloud program for a project.
    monkeypatch.setattr(_cloud_sdk, "get_project_id", lambda: None)

    with warnings.catch_warnings(record=True) as shown:
        warnings.simplefilter("always")
        auth._machine_session(auth._capped_request(TIMEOUT))

    assert [str(w.message) for w in shown if "end user credentials" in str(w.message)] == []


# --- Refusals ----------------------------------------------------------------


@pytest.mark.parametrize(
    "description,reason",
    [
        ("Token has been expired or revoked.", GcpReason.KEY_REFUSED),
        ("Invalid JWT Signature.", GcpReason.KEY_REFUSED),
        ("Invalid JWT: Token must be a short-lived token (60 minutes) and in a "
         "reasonable timeframe. Check your iat and exp values in the JWT claim.",
         GcpReason.CLOCK_SKEW),
    ],
)
def test_a_refused_key_file(tmp_path, server, description, reason) -> None:
    server.status = 400
    server.body = {"error": "invalid_grant", "error_description": description}
    path = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())

    error = failure_of(source(path))

    assert error.reason is reason
    assert "invalid_grant" not in error.message


def test_a_token_server_that_fails_is_unreachable(tmp_path, server) -> None:
    server.status = 503
    server.body = {"error": "temporarily_unavailable"}
    path = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())

    assert failure_of(source(path)).reason is GcpReason.UNREACHABLE


def test_no_token_server_is_unreachable(tmp_path, monkeypatch) -> None:
    with gcp_fakes.token_server() as stopped:
        monkeypatch.setenv(auth.TOKEN_URL_ENV, stopped.url)
    path = gcp_fakes.write_json(tmp_path / "key.json", gcp_fakes.service_account_info())

    assert failure_of(source(path)).reason is GcpReason.UNREACHABLE


@pytest.mark.parametrize(
    "raised,reason",
    [
        (google_errors.RefreshError("invalid_grant: expired"), GcpReason.LOGIN_EXPIRED),
        (google_errors.RefreshError("busy", retryable=True), GcpReason.UNREACHABLE),
        (google_errors.TransportError("no route"), GcpReason.UNREACHABLE),
        (google_errors.OAuthError("refused"), GcpReason.LOGIN_EXPIRED),
        (KeyError("token-value"), GcpReason.OTHER),
    ],
)
def test_what_a_machine_login_can_fail_with(monkeypatch, raised, reason) -> None:
    machine_login(monkeypatch, gcp_fakes.FakeCredentials(error=raised))

    error = failure_of(source())

    assert error.reason is reason
    assert "token-value" not in error.message


def test_a_certificate_problem_is_told_apart(monkeypatch) -> None:
    import ssl

    raised = google_errors.TransportError(ssl.SSLError("certificate verify failed"))
    machine_login(monkeypatch, gcp_fakes.FakeCredentials(error=raised))

    assert failure_of(source()).reason is GcpReason.TLS


def test_a_renewed_login_is_read_after_a_failure(monkeypatch) -> None:
    expired = gcp_fakes.FakeCredentials(error=google_errors.RefreshError("expired"))
    calls = machine_login(monkeypatch, expired, gcp_fakes.FakeCredentials())
    tokens = source()

    failure_of(tokens)

    assert token_of(tokens) == "fake-token-1"
    assert len(calls) == 2


# --- Threads and time limits -------------------------------------------------


def sign_in_threads() -> int:
    return sum(thread.name == "gcp-sign-in" for thread in threading.enumerate())


def test_callers_share_one_sign_in(monkeypatch) -> None:
    gate = threading.Event()
    calls = machine_login(monkeypatch, gcp_fakes.FakeCredentials(gate=gate))
    tokens = source()

    async def run() -> list:
        waiting = [asyncio.create_task(tokens.token()) for _ in range(5)]
        await asyncio.sleep(0.05)
        gate.set()
        return await asyncio.gather(*waiting)

    assert asyncio.run(run()) == ["fake-token-1"] * 5
    assert len(calls) == 1


def test_a_hanging_sign_in_times_out_and_holds_one_thread(monkeypatch) -> None:
    gate = threading.Event()
    calls = machine_login(monkeypatch, gcp_fakes.FakeCredentials(gate=gate))
    tokens = source(timeout_seconds=0.05)
    before = sign_in_threads()

    try:
        # Each call has its own event loop, as the CLI's calls do.
        assert failure_of(tokens).reason is GcpReason.UNREACHABLE
        assert failure_of(tokens).reason is GcpReason.UNREACHABLE
        assert sign_in_threads() == before + 1
        assert len(calls) == 1
    finally:
        flight = tokens._flight
        gate.set()
    flight.result(timeout=10)

    assert token_of(tokens) == "fake-token-1"
    assert len(calls) == 1


def test_the_sign_in_does_not_use_the_loops_executor(monkeypatch) -> None:
    machine_login(monkeypatch, gcp_fakes.FakeCredentials())

    async def run() -> str:
        loop = asyncio.get_running_loop()

        def refuse(*args):
            raise AssertionError("the sign-in used the default executor")

        monkeypatch.setattr(loop, "run_in_executor", refuse)
        return await source().token()

    assert asyncio.run(run()) == "fake-token-1"


@pytest.mark.parametrize("asked,sent", [(None, 7.0), (3.0, 3.0), (120.0, 7.0)])
def test_the_transport_only_shortens_timeouts(monkeypatch, asked, sent) -> None:
    from google.auth.transport.requests import Request

    seen: list = []
    monkeypatch.setattr(Request, "__call__", lambda self, url, **kw: seen.append(kw["timeout"]))
    request = auth._capped_request(7.0)

    if asked is None:
        request("http://127.0.0.1/")
    else:
        request("http://127.0.0.1/", timeout=asked)

    assert seen == [sent]


# --- The optional package ----------------------------------------------------


def test_a_missing_package_is_reported_with_the_install_command(monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "google.auth", None)
    monkeypatch.setattr(auth, "install_hint", lambda: "pip install example")

    error = failure_of(source())

    assert error.reason is GcpReason.SIGN_IN_PACKAGE_MISSING
    assert error.message.endswith("Install it with: pip install example")


def test_availability_is_asked_without_importing(monkeypatch) -> None:
    import importlib.util

    assert auth.sign_in_available()
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    assert not auth.sign_in_available()


def test_importing_the_module_loads_no_google_library() -> None:
    script = (
        "import sys, servonaut.services.gcp.auth;"
        "print(sorted(m for m in sys.modules if m == 'google.auth' or m == 'httpx'))"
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


@pytest.mark.parametrize(
    "kind,expected",
    [
        (DistributionKind.PIPX, '/usr/bin/pipx inject servonaut "google-auth[requests]"'),
        (DistributionKind.PIP, f'{sys.executable} -m pip install "google-auth[requests]"'),
        (DistributionKind.SOURCE, "pip install -e '.[gcp]'"),
        (DistributionKind.FROZEN_CLI, ""),
    ],
)
def test_the_install_command_matches_the_installation(kind, expected) -> None:
    layout = runtime(kind)

    assert layout.kind is kind
    assert auth.install_hint(layout) == expected
