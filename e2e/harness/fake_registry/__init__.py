"""The connector marketplace on this computer, signed with keys of its own.

:class:`FakeRegistry` makes a recovery key and a signing key in memory, signs a
key list and an index for the journeys' connector and serves ``keys.json``,
``index.json`` and ``packages/…`` on loopback. :meth:`FakeRegistry.switch`
changes what it serves (see ``market_switches.py``); a journey calls it directly and
the QA sandbox over ``POST /_switch/<name>``.

The app under test is pointed here by ``SERVONAUT_CONNECTORS_URL`` and told to
trust the recovery key by a hook that only the harness's child start-up reads
(``e2e/harness/market_hook.py``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

from aiohttp import web
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from e2e.harness.fake_package_index import lock_file
from e2e.harness.fake_registry import connector
from e2e.harness.loopback import LoopbackServer
from e2e.harness.market_switches import INSTALLER_SWITCHES, REGISTRY_SWITCHES

#: The addresses in a signed index; the app fetches the same paths from here.
ORIGIN = "https://connectors.servonaut.dev"
BLOCK_REASON = "Sends credentials to an undeclared address."
WARNING_REASON = "Snapshot listings can be incomplete"
_INDEX_DAYS, _KEYS_DAYS = 14, 365
_OTHER_ID = "acme/nightbox"  # in the list, and too new to be installed

_FAULTS = ("expired", "wrong-signature", "changed-package", "offline")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class _Key:
    def __init__(self) -> None:
        self._private = Ed25519PrivateKey.generate()
        self.public = self._private.public_key().public_bytes_raw()
        self.key_id = hashlib.sha256(self.public).hexdigest()[:16]

    def sign(self, payload: dict, *, broken: bool = False) -> bytes:
        body = _canonical(payload)
        signature = bytearray(self._private.sign(body))
        if broken:
            signature[-1] ^= 1
        entry = {"key_id": self.key_id, "signature": _b64(bytes(signature))}
        return _canonical({"payload": _b64(body), "signatures": [entry]})


class FakeRegistry(LoopbackServer):
    """``requests`` lists the paths asked for, also those left unanswered."""

    NAME = "fake-registry"

    def __init__(self) -> None:
        super().__init__()
        #: Set by :class:`~e2e.harness.marketplace.Marketplace` for the installer's switches.
        self.set_installer: Optional[Callable[[str], None]] = None
        self._lock = threading.Lock()
        self._recovery = _Key()
        self.requests: list[str] = []
        self._wheels = {v: connector.wheel_of(v) for v in (connector.OLD, connector.NEW)}
        self._lock_file = lock_file()
        self._reviewed = _stamp(datetime.now(timezone.utc) - timedelta(days=2))
        self._restart_state()

    def _restart_state(self) -> None:
        self._signing = _Key()
        self._keys_version = 1
        self._sequence = 1
        self._versions = [connector.OLD]
        self._blocks: list[dict] = []
        self._faults: set[str] = set()
        self._listed = True
        self._sign_keys()
        self._publish()

    # -- what the app is told -------------------------------------------------

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def recovery_keys(self) -> dict[str, str]:
        """Key id to the public key, in hex."""
        return {self._recovery.key_id: self._recovery.public.hex()}

    # -- switches ---------------------------------------------------------------

    def switch(self, name: str) -> None:
        if name in INSTALLER_SWITCHES and self.set_installer:
            self.set_installer(name.removeprefix("installer-"))
            return
        if name not in REGISTRY_SWITCHES:
            raise ValueError(
                f"unknown switch {name!r}; choose one of {', '.join(REGISTRY_SWITCHES)}"
            )
        with self._lock:
            if name == "healthy":
                self._faults.clear()
            elif name in _FAULTS:
                self._faults.add(name)
            else:
                self._change(name)
            self._sequence += 1
            self._publish()

    def _change(self, name: str) -> None:
        if name == "new-version" and connector.NEW not in self._versions:
            self._versions.append(connector.NEW)
        elif name in ("block", "warn"):
            self._blocks = [self._block("disable" if name == "block" else "warn")]
        elif name == "unblock":
            self._blocks = []
        elif name == "revoke-key":
            self._signing = _Key()
            self._keys_version += 1
            self._listed = False
            self._sign_keys()

    def _block(self, action: str) -> dict:
        return {
            "id": connector.CONNECTOR_ID, "family": connector.FAMILY,
            "title": connector.TITLE, "versions": [connector.OLD], "action": action,
            "reason": BLOCK_REASON if action == "disable" else WARNING_REASON,
            "since": _stamp(datetime.now(timezone.utc)),
        }

    # -- the signed files -------------------------------------------------------

    def _sign_keys(self) -> None:
        """Once per version: the app refuses another list under the same number."""
        now = datetime.now(timezone.utc)
        self._keys = self._recovery.sign({
            "type": "servonaut.connectors.keys", "schema": 1,
            "version": self._keys_version, "issued_at": _stamp(now - timedelta(hours=1)),
            "expires_at": _stamp(now + timedelta(days=_KEYS_DAYS)),
            "keys": [{"key_id": self._signing.key_id, "public_key": _b64(self._signing.public)}],
            "restart": None,
        })

    def _publish(self) -> None:
        now = datetime.now(timezone.utc)
        age = timedelta(days=_INDEX_DAYS + 1) if "expired" in self._faults else timedelta(hours=1)
        entries = [self._other()]
        if self._listed:
            entries.insert(0, self._entry())
        self._index = self._signing.sign({
            "type": "servonaut.connectors.index", "schema": 1,
            "sequence": self._sequence, "issued_at": _stamp(now - age),
            "expires_at": _stamp(now - age + timedelta(days=_INDEX_DAYS)),
            "blocked": self._blocks, "connectors": entries,
        }, broken="wrong-signature" in self._faults)

    def _entry(self) -> dict:
        return {
            "id": connector.CONNECTOR_ID, "family": connector.FAMILY,
            "title": connector.TITLE, "summary": connector.SUMMARY,
            "publisher": {"name": "Acme Journeys", "url": "https://git.example.test/acme",
                          "verified_domain": None},
            "label": "reviewed", "source": connector.SOURCE, "license": connector.LICENSE,
            "successor": None, "versions": [self._version(v) for v in self._versions],
        }

    def _version(self, version: str, app: str = "2.0.0") -> dict:
        folder = f"{ORIGIN}/packages/{connector.CONNECTOR_ID}/{version}/"
        wheel = self._wheels[version]
        entry = {
            "version": version, "contract": 1, "min_app_version": app,
            "source_commit": hashlib.sha1(wheel).hexdigest(),
            "capabilities": list(connector.CAPABILITIES),
            "settings": [
                {"key": s.key, "label": s.label, "kind": s.kind, "required": s.required}
                for s in connector.settings_of(version)
            ],
            "tools": [{"name": t.name, "effect": t.effect} for t in connector.tools_of(version)],
            "hosts": list(connector.hosts_of(version)),
            "reviewed_at": self._reviewed, "published_at": self._reviewed,
            "wheel": {
                "url": f"{folder}{connector.MODULE}-{version}-py3-none-any.whl",
                "size": len(wheel), "sha256": hashlib.sha256(wheel).hexdigest(),
            },
            "lock": {
                "url": f"{folder}requirements.lock", "size": len(self._lock_file),
                "sha256": hashlib.sha256(self._lock_file).hexdigest(),
            },
        }
        if version == connector.NEW:
            entry["notes"] = connector.NOTES
        return entry

    def _other(self) -> dict:
        """A second entry, for searching: it needs a newer app, so it has no package."""
        family = _OTHER_ID.partition("/")[2]
        version = self._version(connector.OLD, app="99.0.0")
        folder = f"{ORIGIN}/packages/{_OTHER_ID}/{connector.OLD}/"
        version["wheel"]["url"] = f"{folder}acme_nightbox-{connector.OLD}-py3-none-any.whl"
        version["lock"]["url"] = f"{folder}requirements.lock"
        return {
            "id": _OTHER_ID, "family": family, "title": "Nightbox",
            "summary": "A made-up provider that needs a newer Servonaut.",
            "publisher": {"name": "Acme", "url": "https://git.example.test/acme",
                          "verified_domain": "example.test"},
            "label": "verified", "source": "https://git.example.test/acme/nightbox",
            "license": "Apache-2.0", "successor": None, "versions": [version],
        }

    # -- serving ----------------------------------------------------------------

    def build_app(self) -> web.Application:
        app = web.Application()
        app.router.add_post("/_switch/{name}", self._switched)
        app.router.add_get("/{path:.*}", self._serve_file)
        return app

    async def _switched(self, request: web.Request) -> web.Response:
        try:
            self.switch(request.match_info["name"])
        except ValueError as exc:
            raise web.HTTPNotFound(text=str(exc)) from None
        return web.Response(text="ok")

    async def _serve_file(self, request: web.Request) -> web.StreamResponse:
        path = request.path
        with self._lock:
            self.requests.append(path)
            offline = "offline" in self._faults
            body = self._file(path)
        if offline:
            request.transport.close()
            return web.Response()  # nothing of it is sent
        if body is None:
            raise web.HTTPNotFound()
        return web.Response(body=body)

    def _file(self, path: str) -> Optional[bytes]:
        if path == "/keys.json":
            return self._keys
        if path == "/index.json":
            return self._index
        found = re.fullmatch(rf"/packages/{connector.CONNECTOR_ID}/([0-9.]+)/(.+)", path)
        if not found or found[1] not in self._versions:
            return None
        if found[2] == "requirements.lock":
            return self._lock_file
        wheel = self._wheels[found[1]]
        if "changed-package" in self._faults:
            return wheel[:-1] + bytes([wheel[-1] ^ 1])
        return wheel
