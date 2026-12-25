"""Tests for the shared rotating log configuration."""

from __future__ import annotations

import logging

import pytest

from servonaut.utils.logging_setup import (
    _NOISY_LOGGERS,
    _SILENCED_LOGGERS,
    configure_rotating_log,
)


@pytest.fixture
def restore_logging():
    """Put the root logger and the library loggers back as they were."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    levels = {name: logging.getLogger(name).level for name in (*_NOISY_LOGGERS, *_SILENCED_LOGGERS)}
    yield
    for handler in list(root.handlers):
        if handler not in handlers:
            root.removeHandler(handler)
            handler.close()
    for handler in handlers:
        if handler not in root.handlers:
            root.addHandler(handler)
    root.setLevel(level)
    for name, previous in levels.items():
        logging.getLogger(name).setLevel(previous)


def test_request_urls_with_tokens_stay_out_of_the_log(tmp_path, restore_logging):
    log_file = configure_rotating_log(tmp_path)
    logging.getLogger("httpx").info(
        "HTTP Request: GET https://hub.example.com/sse?authorization=fake-subscriber-token"
    )
    logging.getLogger("servonaut.test").info("app line")
    for handler in logging.getLogger().handlers:
        handler.flush()

    text = log_file.read_text(encoding="utf-8")
    assert "app line" in text
    assert "fake-subscriber-token" not in text


def test_hosted_mcp_session_ids_stay_out_of_the_log(tmp_path, restore_logging):
    log_file = configure_rotating_log(tmp_path)
    client_log = logging.getLogger("mcp.client.streamable_http")
    client_log.info("Received session ID: fake-session-id")
    client_log.warning("Session termination failed: 503")
    for handler in logging.getLogger().handlers:
        handler.flush()

    text = log_file.read_text(encoding="utf-8")
    assert "fake-session-id" not in text
    assert "Session termination failed: 503" in text


def test_google_auth_logs_its_warnings_but_not_the_login_file_path(
    tmp_path, restore_logging, monkeypatch
):
    helpers = pytest.importorskip("google.auth._helpers")
    # As in a process that has not signed in yet, whatever ran before.
    monkeypatch.setattr(helpers, "_LOGGING_INITIALIZED", False)
    monkeypatch.setattr(logging.getLogger("google"), "propagate", True)
    log_file = configure_rotating_log(tmp_path, debug=True)
    library_log = logging.getLogger("google.auth._default")
    # The library asks this before it logs a request.
    assert not helpers.is_logging_enabled(library_log)
    library_log.debug("Checking /keys/fake-key.json for explicit credentials")
    library_log.warning("No project ID could be determined.")
    for handler in logging.getLogger().handlers:
        handler.flush()

    text = log_file.read_text(encoding="utf-8")
    assert "fake-key.json" not in text
    assert "No project ID could be determined." in text


@pytest.mark.parametrize("warn_on_failure", [True, False])
@pytest.mark.parametrize("blocked", ["directory", "file"])
def test_log_setup_fails_open_without_using_stdout(
    tmp_path, restore_logging, capsys, warn_on_failure, blocked,
):
    blocked_path = tmp_path / "logs"
    if blocked == "directory":
        blocked_path.touch()
    else:
        blocked_path.mkdir()
        (blocked_path / "servonaut.log").mkdir()
    assert configure_rotating_log(blocked_path, warn_on_failure=warn_on_failure) is None
    logging.getLogger("servonaut.test").warning("ordinary log message")
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == ("servonaut: Could not enable file logging.\n" if warn_on_failure else "")


def test_the_azure_sign_in_writes_nothing_to_the_log(tmp_path, restore_logging, monkeypatch):
    """A real sign-in of the library, answered in process, with --debug."""
    identity = pytest.importorskip("azure.identity")
    from tests.azure_sign_in_fake import CLIENT, TENANT, FakeSignIn

    for name in _SILENCED_LOGGERS:
        monkeypatch.setattr(logging.getLogger(name), "propagate", True)
    log_file = configure_rotating_log(tmp_path, debug=True)
    for refuse in (False, True):
        credential = identity.ChainedTokenCredential(identity.ClientSecretCredential(
            TENANT, CLIENT, "fake-client-secret", transport=FakeSignIn(refuse),
        ))
        try:
            token = credential.get_token("https://management.azure.com/.default")
            assert token.token == "fake-access-token" and not refuse
        except Exception:
            assert refuse
    logging.getLogger("servonaut.test").info("app line")
    for handler in logging.getLogger().handlers:
        handler.flush()

    text = log_file.read_text(encoding="utf-8")
    assert "app line" in text
    for private in (TENANT, CLIENT, "fake-client-secret", "fake-access-token", "://",
                    "azure.", "msal"):
        assert private not in text, private


@pytest.mark.parametrize("name", [
    "azure.identity._credentials.chained",
    "azure.core.pipeline.policies.http_logging_policy",
    "msal.token_cache",
    "msal_extensions.persistence",
])
def test_no_level_of_a_sign_in_logger_reaches_the_log(name, tmp_path, restore_logging):
    log_file = configure_rotating_log(tmp_path, debug=True)
    for level in (logging.DEBUG, logging.WARNING, logging.CRITICAL):
        logging.getLogger(name).log(level, "fake-private-line")
    for handler in logging.getLogger().handlers:
        handler.flush()

    assert "fake-private-line" not in log_file.read_text(encoding="utf-8")
