"""A scripted management API for unit tests of the Azure client and backend.

It answers over ``httpx.MockTransport`` and records every request. Sign-in is
replaced by :class:`FakeTokens`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx

from servonaut.config.accounts import AZURE, AccountRef
from servonaut.config.azure_accounts import SIGN_IN_MACHINE, AzureAccountSettings
from servonaut.services.azure.locations import Place

ARM = "https://management.azure.com"
SUB = "11111111-2222-3333-4444-555555555555"  # leak-guard:allow, a made-up ID
OTHER_SUB = "66666666-7777-8888-9999-000000000000"  # leak-guard:allow, a made-up ID
VM_PLACE = Place(SUB, "rg-a", "web-1")
VM_PATH = (
    f"/subscriptions/{SUB}/resourceGroups/rg-a"
    "/providers/Microsoft.Compute/virtualMachines/web-1"
)
OPERATION = f"{ARM}/subscriptions/{SUB}/providers/Microsoft.Compute/locations/x/operations/op-1"


def settings(**changes: Any) -> AzureAccountSettings:
    values: Dict[str, Any] = {
        "ref": AccountRef(AZURE, "azure", True),
        "subscription_ids": (SUB,),
        "resource_groups": (),
        "sign_in": SIGN_IN_MACHINE,
        "tenant_id": "",
        "client_id": "",
        "client_secret": "",
        "default_username": "",
        "cloud": "public",
    }
    values.update(changes)
    return AzureAccountSettings(**values)


@dataclass
class Limits:
    request_timeout_seconds: float = 5.0
    listing_timeout_seconds: float = 30.0
    page_size: int = 1000


def answer(status: int = 200, body: Any = None, **headers: str) -> httpx.Response:
    """An answer; header names are written with ``_`` for ``-``."""
    content = b"" if body is None else json.dumps(body).encode()
    return httpx.Response(
        status, content=content,
        headers={name.replace("_", "-"): value for name, value in headers.items()},
    )


def refusal(status: int, code: str, **headers: str) -> httpx.Response:
    return answer(status, {"error": {"code": code, "message": "words from Azure"}}, **headers)


def page(rows: List[Any], skip_token: Optional[str] = None, truncated: str = "false",
         **headers: str) -> httpx.Response:
    body: Dict[str, Any] = {"data": rows, "resultTruncated": truncated}
    if skip_token is not None:
        body["$skipToken"] = skip_token
    return answer(200, body, **headers)


class FakeArm:
    """Answers with the scripted responses in order; the last one repeats.

    A scripted exception is raised, and a callable is asked with the request.
    """

    def __init__(self, *script: Any) -> None:
        self.script = list(script)
        self.requests: List[httpx.Request] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> Any:
        self.requests.append(request)
        step = self.script[min(len(self.requests), len(self.script)) - 1]
        if isinstance(step, BaseException):
            raise step
        if callable(step):
            return step(request)
        # A response object can be read only once.
        return httpx.Response(step.status_code, headers=step.headers, content=step.content)

    def sent(self, index: int = -1) -> Dict[str, Any]:
        return json.loads(self.requests[index].content)

    def tokens_sent(self) -> List[str]:
        return [request.headers["Authorization"] for request in self.requests]


class FakeTokens:
    """Stands in for a ``TokenSource``; every ``forget`` gives a new token."""

    def __init__(self, error: Optional[Exception] = None) -> None:
        self.error = error
        self.generation = 1
        self.forgets = 0

    async def token(self) -> str:
        if self.error is not None:
            raise self.error
        return f"token-{self.generation}"

    def forget(self) -> None:
        self.forgets += 1
        self.generation += 1
