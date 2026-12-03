"""A failure to load Servonaut's own code is reported as such, not as the operation's error."""

from __future__ import annotations

import asyncio
import zlib
import zipimport

import pytest

from servonaut.services.ssh_ref_resolver import SshRefResolver, VaultResolutionError
from servonaut.utils.code_load import code_load_failure, code_load_failure_message
from tests.test_ssh_ref_resolver import _aws_instance, _make_resolver


def _wrapped(original: BaseException) -> RuntimeError:
    try:
        try:
            raise original
        except BaseException as error:
            raise RuntimeError("operation failed") from error
    except RuntimeError as wrapped:
        return wrapped


@pytest.mark.parametrize("original", [
    ImportError("No module named 'hcloud'", name="hcloud"),
    zipimport.ZipImportError("bad local file header: '/opt/app/base_library.zip'"),
    zlib.error("Error -3 while decompressing data: incorrect header check"),
    LookupError("unknown encoding: idna"),
])
def test_finds_the_load_failure_behind_a_wrapped_error(original):
    assert code_load_failure(_wrapped(original)) is original


@pytest.mark.parametrize("error", [
    RuntimeError("signature mismatch"),
    LookupError("no such item"),
    _wrapped(ValueError("bad lease")),
])
def test_other_failures_are_not_load_failures(error):
    assert code_load_failure(error) is None


def test_a_context_hidden_by_from_none_is_not_followed():
    try:
        try:
            import servonaut_no_such_module  # noqa: F401
        except ImportError:
            raise RuntimeError("credential rejected") from None
    except RuntimeError as error:
        assert code_load_failure(error) is None


def test_the_message_names_the_kind_never_the_text():
    failure = ImportError("cannot import from '/home/user/app/base_library.zip'", name="hcloud")
    message = code_load_failure_message(failure)
    assert "ImportError: hcloud" in message
    assert "/home/user" not in message and "base_library" not in message
    assert "reconnecting" in message
    assert "(zlib.error)" in code_load_failure_message(zlib.error("x"))
    assert "(zipimport.ZipImportError)" in code_load_failure_message(zipimport.ZipImportError("x"))


class _BrokenRuntime:
    def __init__(self, error: BaseException) -> None:
        self._error = error

    async def resolve_ssh(self, _instance: dict):
        raise RuntimeError("lease failed") from self._error


def _native_instance() -> dict:
    instance = _aws_instance()
    instance["credential_binding"] = {"source": "servonaut_vault"}
    return instance


def _resolve(resolver: SshRefResolver) -> str:
    with pytest.raises(VaultResolutionError) as raised:
        asyncio.run(resolver.resolve(_native_instance()))
    return str(raised.value)


def test_the_resolver_reports_a_load_failure_instead_of_a_credential_failure():
    resolver = _make_resolver()
    resolver._vault_runtime = _BrokenRuntime(zlib.error("Error -3 while decompressing data"))
    message = _resolve(resolver)
    assert message.startswith("Servonaut could not load part of its own code (zlib.error)")
    assert "credential" not in message


def test_the_resolver_still_fails_closed_on_a_credential_failure():
    resolver = _make_resolver()
    resolver._vault_runtime = _BrokenRuntime(ValueError("signature mismatch"))
    assert _resolve(resolver) == "Native Vault SSH credential could not be verified"
