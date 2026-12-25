"""An in-process stand-in for the sign-in host, for the library's own transport."""

from __future__ import annotations

import json
from typing import Any

from azure.core.pipeline.transport import HttpTransport

TENANT = "11111111-1111-1111-1111-111111111111"
CLIENT = "22222222-2222-2222-2222-222222222222"  # leak-guard:allow, a made-up ID


class _Response:
    def __init__(self, request: Any, status: int, body: dict) -> None:
        self.request = request
        self.status_code = status
        self.headers = {"content-type": "application/json"}
        self.content_type = "application/json"
        self.reason = "answered"
        self.encoding = "utf-8"
        self._body = json.dumps(body)

    def text(self, encoding: Any = None) -> str:
        return self._body

    def body(self) -> bytes:
        return self._body.encode()


class FakeSignIn(HttpTransport):
    """Gives a token, or with *refuse* the answer for a wrong secret."""

    def __init__(self, refuse: bool = False) -> None:
        self._refuse = refuse

    def send(self, request: Any, **kwargs: Any) -> _Response:
        base = f"https://login.microsoftonline.com/{TENANT}"
        if "openid-configuration" in request.url:
            return _Response(request, 200, {
                "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
                "token_endpoint": f"{base}/oauth2/v2.0/token",
                "issuer": f"{base}/v2.0",
            })
        if self._refuse:
            return _Response(request, 400, {
                "error": "invalid_client", "error_codes": [7000215],
                "error_description": f"AADSTS7000215: app {CLIENT} in {TENANT}",
            })
        return _Response(request, 200, {
            "access_token": "fake-access-token", "expires_in": 3600, "token_type": "Bearer",
        })

    def open(self) -> None:
        pass

    def close(self) -> None:
        pass

    def __enter__(self) -> "FakeSignIn":
        return self

    def __exit__(self, *args: Any) -> None:
        pass
