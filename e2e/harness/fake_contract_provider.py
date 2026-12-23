"""Register the fake contract provider in a Servonaut process.

``examplecloud`` is a provider added at run time, as a connector would be: a
backend that implements the contract and calls the local fake over HTTP (see
``e2e/harness/fake_providers/contract.py``). The variable named by
:data:`ENV` holds the fake's URL and the accounts::

    {"url": "http://127.0.0.1:...", "accounts": [{"label": ..., "token": ...}]}

``child_guard.py`` loads this file by path in child processes, so it imports
the standard library only; the contract's types are imported by the calls
that need them.
"""

from __future__ import annotations

import asyncio
import json
import os
import urllib.error
import urllib.request
from typing import Any

ENV = "SERVONAUT_E2E_CONTRACT_PROVIDER"
FAMILY = "examplecloud"
TITLE = "ExampleCloud"
CAPABILITIES = ("list", "state", "power.start", "power.stop", "power.reboot")
_TIMEOUT_SECONDS = 15


class HttpBackend:
    """One account of the fake provider."""

    def __init__(self, url: str, token: str) -> None:
        self._url = url
        self._token = token

    def _request(self, method: str, path: str) -> dict[str, Any]:
        from servonaut.providers.contract import ErrorCode, ProviderError

        request = urllib.request.Request(
            f"{self._url}{path}", method=method,
            headers={"Authorization": f"Bearer {self._token}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            code = {
                401: ErrorCode.AUTH_FAILED,
                404: ErrorCode.NOT_FOUND,
                503: ErrorCode.PROVIDER_UNAVAILABLE,
            }.get(exc.code, ErrorCode.INTERNAL)
            raise ProviderError(code, f"{TITLE} answered {exc.code}") from None
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ProviderError(
                ErrorCode.PROVIDER_UNAVAILABLE, f"{TITLE} did not answer: {exc}"
            ) from None

    async def _call(self, method: str, path: str) -> dict[str, Any]:
        return await asyncio.to_thread(self._request, method, path)

    async def list_servers(self) -> Any:
        from servonaut.providers.contract import (
            ErrorCode,
            ListingProblem,
            ServerListing,
            ServerRecord,
        )

        data = await self._call("GET", "/servers")
        return ServerListing(
            tuple(ServerRecord.from_mapping(server) for server in data["servers"]),
            data["complete"],
            tuple(
                ListingProblem(p["scope"], ErrorCode(p["code"]), p["message"])
                for p in data["problems"]
            ),
        )

    async def server_state(self, native_id: str) -> str:
        return (await self._call("GET", f"/servers/{native_id}"))["state"]

    async def power(self, native_id: str, action: Any) -> None:
        await self._call("POST", f"/servers/{native_id}/actions/{action.value}")


def register(descriptors: Any) -> None:
    """Add ``examplecloud`` to *descriptors* (``servonaut.providers.descriptors``).

    Registering again replaces the earlier registration: a long-lived host
    arms once per sandbox, and each sandbox has a fake of its own.
    """
    settings = json.loads(os.environ[ENV])
    url = settings["url"]
    entries = [(account["label"], account["token"]) for account in settings["accounts"]]

    def accounts(_config: Any) -> list[Any]:
        return [
            descriptors.ProviderAccount(
                label, lambda token=token: HttpBackend(url, token), (token,),
            )
            for label, token in entries
        ]

    unregister(descriptors)
    descriptors.register_provider(
        descriptors.ProviderDescriptor(FAMILY, TITLE, frozenset(CAPABILITIES)),
        accounts=accounts,
    )


def unregister(descriptors: Any) -> None:
    descriptors.unregister_provider(FAMILY)
