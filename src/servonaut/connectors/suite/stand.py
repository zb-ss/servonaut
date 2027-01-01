"""The control address of the stand-in: its world, its faults and its record."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Optional

from servonaut.connectors.suite.fake import FakeError

_SECONDS = 10.0


class Stand:
    """Commands under ``/__kit__/`` of the running stand-in."""

    def __init__(self, url: str) -> None:
        self._url = url + "/__kit__/"
        # Never through a proxy: the address is this computer.
        self._open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def _call(self, name: str, body: Optional[dict] = None) -> Any:
        data = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self._url + name, data, {"Content-Type": "application/json"},
        )
        try:
            with self._open(request, timeout=_SECONDS) as reply:
                return json.load(reply)
        except (OSError, ValueError):
            raise FakeError(
                f"tests/fake_api.py does not answer /__kit__/{name} as the checks "
                "need it."
            ) from None

    def world(self) -> dict:
        return self._call("world")

    def record(self) -> list:
        """The requests since the last fault was switched."""
        return self._call("requests")["requests"]

    def actions(self) -> list:
        """The power actions the stand-in carried out."""
        return self._call("requests")["actions"]

    def scenario(self, name: str, **options: Any) -> None:
        self._call("scenario", {"name": name, **options})

    def change(self, **changes: Any) -> None:
        self._call("change", changes)

    def reset(self) -> None:
        self._call("reset", {})
