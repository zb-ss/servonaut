"""Secret files are read as UTF-8, and anything else is refused quietly."""
from __future__ import annotations

import codecs
import locale
import logging
import os
import sys

import pytest

from servonaut.config.secrets import load_secrets_env, resolve_secret

_SECRET = "made-up-tökén"


def _file(tmp_path, data: bytes) -> str:
    path = tmp_path / "token"
    path.write_bytes(data)
    return f"file:{path}"


@pytest.mark.parametrize("data", [
    _SECRET.encode("utf-8"),
    codecs.BOM_UTF8 + _SECRET.encode("utf-8"),
    _SECRET.encode("utf-8") + b"\r\n",
])
def test_utf8_is_read_with_or_without_a_byte_order_mark(tmp_path, monkeypatch, data):
    # A system whose own encoding is not UTF-8 reads the same text.
    monkeypatch.setattr(locale, "getpreferredencoding", lambda *_args: "cp1252")

    assert resolve_secret(_file(tmp_path, data)) == _SECRET


@pytest.mark.parametrize("platform", ["linux", "win32"])
@pytest.mark.parametrize("data", [
    _SECRET.encode("utf-16"),
    "made-up-token".encode("utf-16-le"),
    b"made-up\x00\x81\xfe-token",
])
def test_a_file_that_is_not_text_reads_as_unreadable(tmp_path, monkeypatch, caplog, platform, data):
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(locale, "getpreferredencoding", lambda *_args: "cp1252")
    reference = _file(tmp_path, data)

    with caplog.at_level(logging.WARNING):
        assert resolve_secret(reference) == ""

    assert caplog.messages == [f"Secret file not found or unreadable: {reference[5:]}"]


def test_invalid_utf8_is_refused_outside_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")

    assert resolve_secret(_file(tmp_path, b"made-up-\xfftoken")) == ""


def test_windows_still_reads_a_file_in_the_system_encoding(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(locale, "getpreferredencoding", lambda *_args: "cp1252")

    assert resolve_secret(_file(tmp_path, _SECRET.encode("cp1252"))) == _SECRET


def test_an_env_file_that_is_not_text_is_skipped_with_a_warning(tmp_path, monkeypatch, caplog):
    path = tmp_path / "servonaut.env"
    path.write_bytes("MADE_UP_KEY=made-up-value".encode("utf-16"))
    monkeypatch.delenv("MADE_UP_KEY", raising=False)

    with caplog.at_level(logging.WARNING):
        load_secrets_env(path)

    assert "MADE_UP_KEY" not in os.environ
    assert caplog.messages == [f"Secrets file is unreadable or not UTF-8 text: {path}"]
