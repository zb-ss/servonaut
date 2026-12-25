"""Telling apart why a request got no answer, with real failures on loopback."""

from __future__ import annotations

import contextlib
import datetime
import os
import socket
import ssl
import subprocess
import sys
import threading

import httpx
import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from servonaut.services.cloud_common.transport_errors import (
    TransportFailure,
    retry_after_header,
    tls_failure,
    transport_failure,
)


def self_signed(tmp_path) -> tuple:
    """A certificate for 127.0.0.1 that no trust store knows."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(minutes=5))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return str(cert_path), str(key_path)


@contextlib.contextmanager
def listening(handle=None):
    """A loopback port; *handle* gets each connection, else none is answered."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)

    def serve() -> None:
        with contextlib.suppress(OSError):
            connection, _ = listener.accept()
            with connection:
                handle(connection)

    if handle is not None:
        threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


def closed_port() -> int:
    with listening() as port:
        return port


def failure_of(send, url: str) -> BaseException:
    with pytest.raises(Exception) as caught:
        send(url)
    return caught.value


def with_httpx(url: str) -> None:
    with httpx.Client(trust_env=False, timeout=0.5) as client:
        client.get(url)


def with_requests(url: str) -> None:
    with requests.Session() as session:
        session.trust_env = False
        session.get(url, timeout=0.5)


@pytest.mark.parametrize("send", [with_httpx, with_requests])
def test_an_untrusted_certificate_is_not_unreachable(tmp_path, send) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*self_signed(tmp_path))

    def handshake(connection) -> None:
        context.wrap_socket(connection, server_side=True).close()

    with listening(handshake) as port:
        error = failure_of(send, f"https://127.0.0.1:{port}/")

    assert transport_failure(error) is TransportFailure.TLS


@pytest.mark.parametrize("send", [with_httpx, with_requests])
def test_a_refused_connection_is_unreachable(send) -> None:
    error = failure_of(send, f"http://127.0.0.1:{closed_port()}/")

    assert transport_failure(error) is TransportFailure.UNREACHABLE
    assert not tls_failure(error)


@pytest.mark.parametrize("send", [with_httpx, with_requests])
def test_a_server_that_never_answers_is_a_timeout(send) -> None:
    with listening() as port:
        error = failure_of(send, f"http://127.0.0.1:{port}/")

    assert transport_failure(error) is TransportFailure.TIMEOUT


def wrapped_by_azure(inner: BaseException) -> BaseException:
    from azure.core.exceptions import ServiceRequestError

    return ServiceRequestError("request failed", error=inner)


def test_the_error_inside_an_azure_core_error_is_seen() -> None:
    pytest.importorskip("azure.core")

    assert transport_failure(wrapped_by_azure(ssl.SSLError("bad"))) is TransportFailure.TLS
    assert transport_failure(wrapped_by_azure(TimeoutError())) is TransportFailure.TIMEOUT
    assert transport_failure(wrapped_by_azure(OSError())) is TransportFailure.UNREACHABLE


@pytest.mark.parametrize("error,verdict", [
    (httpx.ProxyError("proxy"), TransportFailure.TLS),
    (OSError("Could not find a suitable TLS CA certificate bundle"), TransportFailure.TLS),
    (TimeoutError(), TransportFailure.TIMEOUT),
    (ConnectionResetError(), TransportFailure.UNREACHABLE),
    (ValueError("unreadable"), TransportFailure.OTHER),
])
def test_other_failures(error, verdict) -> None:
    assert transport_failure(error) is verdict


def test_a_cause_that_wraps_itself_ends() -> None:
    error = ValueError("first")
    error.__cause__ = error

    assert transport_failure(error) is TransportFailure.OTHER


@pytest.mark.parametrize("headers,seconds", [
    ({"Retry-After": "7"}, 7.0),
    ({"retry-after": " 30 "}, 30.0),
    ({"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, None),
    ({"Retry-After": "-1"}, None),
    ({"Retry-After": "\u00b2"}, None),
    ({"Retry-After": "9" * 400}, None),
    ({}, None),
])
def test_retry_after(headers, seconds) -> None:
    assert retry_after_header(headers) == seconds


def test_importing_the_module_loads_no_library() -> None:
    script = (
        "import sys, servonaut.services.cloud_common.transport_errors;"
        "print(sorted(m for m in sys.modules if m in ('httpx', 'requests', 'azure')))"
    )
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))

    result = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True, check=True,
    )

    assert result.stdout.strip() == "[]"
