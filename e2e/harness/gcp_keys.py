"""Google sign-in files for journeys, created at run time.

Every file holds a fresh RSA key or made-up OAuth values that only the fake
(``fake_providers/gcp.py``) accepts; no key is ever committed. Journeys write
them inside the hermetic home.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from e2e.harness.fake_providers import gcp

_KEY_BITS = 2048
_PUBLIC_EXPONENT = 65537


def _private_key_pem() -> str:
    key = rsa.generate_private_key(public_exponent=_PUBLIC_EXPONENT, key_size=_KEY_BITS)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _write(path: Path, body: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(mode=0o600)
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")
    return path


def write_service_account_key(path: Path, account: str, *, token_url: str) -> Path:
    """A service account key file that signs in as the fake's *account*.

    *token_url* goes into ``token_uri``, which the sign-in library follows
    when the file is the machine's login (``GOOGLE_APPLICATION_CREDENTIALS``).
    """
    return _write(path, {
        "type": "service_account",
        "project_id": gcp.SHOP_PROJECT,
        "private_key_id": f"gcp-e2e-key-{account}",
        "private_key": _private_key_pem(),
        "client_email": gcp.identity_for(account),
        "client_id": "100000000000000000001",
        "token_uri": token_url,
        "universe_domain": "googleapis.com",
    })


def write_user_login(path: Path, account: str) -> Path:
    """A gcloud login file (``authorized_user``) for the fake's *account*.

    The sign-in library ignores a token address in such a file, so it only
    works where the application chooses the address itself (a key file named
    in the settings), never as the machine's login.
    """
    return _write(path, {
        "type": "authorized_user",
        "client_id": gcp.CLIENT_ID,
        "client_secret": gcp.client_secret_for(account),
        "refresh_token": gcp.refresh_token_for(account),
    })
