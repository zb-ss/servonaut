"""Stand-ins for Google sign-in, for unit tests.

Key files are made at run time, so no key is ever committed. The token server
listens on loopback and answers like Google's token endpoint, which lets the
real sign-in library run against it.
"""

from __future__ import annotations

import contextlib
import functools
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import parse_qs

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

PROJECT = "example-shop"
CLIENT_EMAIL = "fleet@example-shop.iam.gserviceaccount.com"  # leak-guard:allow
# Where a key file says its tokens come from; a key file sign-in ignores it.
FILE_TOKEN_URI = "http://127.0.0.1:1/ignored"


@functools.lru_cache(maxsize=None)
def private_key_pem() -> str:
    """One RSA key for the whole run: making one takes a moment."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def service_account_info(**overrides: Any) -> Dict[str, Any]:
    info = {
        "type": "service_account",
        "project_id": PROJECT,
        "private_key_id": "example-key-id",
        "private_key": private_key_pem(),
        "client_email": CLIENT_EMAIL,
        "client_id": "100000000000000000001",
        "token_uri": FILE_TOKEN_URI,
        "universe_domain": "googleapis.com",
    }
    info.update(overrides)
    return info


def user_login_info(**overrides: Any) -> Dict[str, Any]:
    """A gcloud login file (``authorized_user``)."""
    info = {
        "type": "authorized_user",
        "client_id": "example-client.apps.googleusercontent.com",
        "client_secret": "example-client-secret",
        "refresh_token": "example-refresh-token",
    }
    info.update(overrides)
    return info


def write_json(path: Path, body: Any) -> str:
    """Write *body* as JSON and return the path as a string."""
    path.write_text(json.dumps(body), encoding="utf-8")
    return str(path)


class TokenServer:
    """A token endpoint on loopback; set ``status`` and ``body`` to refuse."""

    def __init__(self) -> None:
        self.forms: List[Dict[str, str]] = []
        self.status = 200
        self.body: Optional[Any] = None
        self.url = ""

    def answer(self, form: Dict[str, str]) -> "tuple[int, Any]":
        self.forms.append(form)
        if self.body is not None:
            return self.status, self.body
        return self.status, {
            "access_token": f"example-access-{len(self.forms)}",
            "expires_in": 3599,
            "token_type": "Bearer",
        }


@contextlib.contextmanager
def token_server() -> Iterator[TokenServer]:
    server_state = TokenServer()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the base class's name
            length = int(self.headers.get("Content-Length", "0"))
            fields = parse_qs(self.rfile.read(length).decode("ascii"))
            status, body = server_state.answer({k: v[0] for k, v in fields.items()})
            payload = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server_state.url = f"http://127.0.0.1:{server.server_address[1]}/token"
    try:
        yield server_state
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class FakeCredentials:
    """The part of google-auth's credentials that a sign-in uses."""

    universe_domain = "googleapis.com"

    def __init__(self, error: Optional[Exception] = None, gate: Optional[threading.Event] = None) -> None:
        self.error = error
        self.gate = gate
        self.token: Optional[str] = None
        self.valid = False
        self.refreshes = 0

    def refresh(self, request: Any) -> None:
        if self.gate is not None:
            assert self.gate.wait(30), "the test never released the sign-in"
        self.refreshes += 1
        if self.error is not None:
            raise self.error
        self.token = f"fake-token-{self.refreshes}"
        self.valid = True
