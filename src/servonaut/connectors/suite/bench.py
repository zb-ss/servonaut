"""Starts a connector for the checks, the way the app starts it.

The same classes as in the app do the work (``launch``, ``session``,
``backend``), with the default limits: a result does not depend on the user's
config file.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import (
    Any, AsyncIterator, Collection, Dict, List, Mapping, Optional, Set, Tuple,
)
from urllib.parse import quote

from servonaut.config.schema import AppConfig, ConnectorAccount
from servonaut.connectors.backend import ConnectorBackend
from servonaut.connectors.errors import ConnectorRefused, hiding, without
from servonaut.connectors.launch import (
    LaunchError, LaunchSpec, build_spec, system_variables,
)
from servonaut.connectors.limits import HostLimits, limits_from
from servonaut.connectors.manifest import Manifest, ManifestError, load_manifest
from servonaut.connectors.session import (
    DESCRIBE, LIST_SERVERS, ConnectorSession, open_session,
)
from servonaut.connectors.suite.stand import Stand
from servonaut.connectors.store import ConnectorStore, StoreError
from servonaut.connectors.suite.fake import Fake, started_fake
from servonaut.connectors.suite.project import (
    Project, check_python_version, find_interpreter, install_command, new_record,
)
from servonaut.connectors.transport import ProcessInfo
from servonaut.providers.contract import ErrorCode, ProviderError, ServerListing

TEST_API = "SERVONAUT_CONNECTOR_TEST_API"
_SHOWN = 600
#: A sign-in with a name and a password, as it stands in a request.
_BASIC = re.compile(r"\bBasic\s+([A-Za-z0-9+/_-]+=*)")
_TAIL_LINES = 5


class CouldNotRun(Exception):
    """The test itself can't go on; nothing is said about the connector."""


class Skip(Exception):
    """A check that can't be made here, and why."""


def default_limits() -> HostLimits:
    # Proxy variables are left out: the stand-in is on this computer.
    return replace(limits_from(AppConfig()), pass_proxy_settings=False)


@dataclass
class Listed:
    """One listing: the pages as they came and what the app makes of them."""

    info: ProcessInfo
    pages: List[dict] = field(default_factory=list)
    listing: Optional[ServerListing] = None
    error: str = ""  # why the app got no listing

    @property
    def entries(self) -> List[dict]:
        found: List[dict] = []
        for page in self.pages:
            servers = page.get("servers")
            if isinstance(servers, list):
                found.extend(item for item in servers if isinstance(item, dict))
        return found

    @property
    def said_complete(self) -> bool:
        return self.listing is not None and self.listing.complete


@dataclass
class Visit:
    """One start and one listing, which several checks look at."""

    info: ProcessInfo
    start_seconds: Optional[float] = None  # until it had described itself
    seconds: float = 0.0  # the whole visit
    error: Optional[Exception] = None  # why it did not start
    tools: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()
    described: Optional[dict] = None  # what servonaut_describe answered
    listed: Optional[Listed] = None  # None without the "list" capability
    failure: str = ""  # why describing or listing failed

    @property
    def started(self) -> bool:
        return self.error is None


def _forms(value: str) -> List[str]:
    """A secret as a connector may repeat it."""
    data = value.encode("utf-8", "replace")
    return [
        value, base64.b64encode(data).decode("ascii"),
        base64.urlsafe_b64encode(data).decode("ascii"), data.hex(), quote(value, safe=""),
    ]


def _pair_of(encoded: str) -> str:
    """What stands behind ``Basic``, decoded; "" when it is no base64 text."""
    padded = encoded.rstrip("=") + "=" * (-len(encoded.rstrip("=")) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True).decode("utf-8", "replace")
    except ValueError:
        return ""


def basic_pairs(text: str) -> str:
    """The decoded pairs of every ``Basic`` value in *text*, one per line."""
    return "\n".join(_pair_of(found) for found in _BASIC.findall(text))


def _without_basic(text: str, secrets: Collection[str]) -> str:
    """*text* without the ``Basic`` values that hold a secret."""
    def shown(found: "re.Match[str]") -> str:
        pair = _pair_of(found[1])
        holds = any(secret and secret in pair for secret in secrets)
        return "Basic <redacted>" if holds else found[0]

    return _BASIC.sub(shown, text)


class _Caller:
    def __init__(self, session: ConnectorSession, pages: List[dict]) -> None:
        self._session = session
        self._pages = pages

    async def call(
        self, spec: LaunchSpec, tool: str, arguments: Dict[str, Any], timeout: float,
    ) -> dict:
        answer = await self._session.call(tool, arguments, timeout)
        if tool == LIST_SERVERS:
            self._pages.append(answer)
        return answer


class Bench:
    """What the checks of one project work with. Use it as ``async with``."""

    def __init__(
        self, project: Project, python: Optional[str] = None,
        limits: Optional[HostLimits] = None, spec: Optional[LaunchSpec] = None,
        *, live: bool = False, expect: Optional[int] = None, try_wrong: bool = False,
    ) -> None:
        """With *spec*, that is what runs: real settings and no stand-in."""
        self.project = project
        self.limits = limits or default_limits()
        self.manifest: Optional[Manifest] = None
        self.manifest_problem = ""
        try:
            self.manifest = load_manifest(project.manifest_path)
        except ManifestError as exc:
            self.manifest_problem = str(exc)
        self._given_python = python
        self._python = ""
        self.real = spec is not None
        self.live = live
        self.expect = expect  # how many servers a real account has
        self.try_wrong = try_wrong  # send a wrong credential to a real provider
        #: Setting label -> the forms of its value.
        self.secret_forms: Dict[str, Set[str]] = {}
        #: Everything that may not be shown.
        self._secrets: Set[str] = set()
        if spec is not None:
            for value in spec.secrets:
                self._secrets.update(_forms(value))
            self._note_secrets(spec.env)
        #: What one check found out and others read.
        self.memo: Dict[str, Any] = {}
        self._given_spec = spec
        self._fake: Optional[Fake] = None
        self._visit: Optional[Visit] = None
        self._watched: Dict[Path, dict] = {}
        self._big: Optional[Listed] = None

    def _note_secrets(self, given: Mapping[str, str]) -> None:
        """Every form of each secret in *given* (variable: value), by its setting.

        Also paired with each other setting, as a Basic sign-in sends a name
        and a password.
        """
        settings = self.manifest.settings if self.manifest else ()
        names = [
            given[item.env] for item in settings
            if item.kind != "secret" and given.get(item.env)
        ]
        for setting in settings:
            value = given.get(setting.env)
            if setting.kind != "secret" or not value:
                continue
            forms = set(_forms(value))
            for name in names:
                forms.update(_forms(f"{name}:{value}"))
            self.secret_forms.setdefault(setting.label, set()).update(forms)
            self._secrets.update(forms)

    async def __aenter__(self) -> "Bench":
        # Windows keeps a folder while a process that is just ending still uses it.
        self._work = tempfile.TemporaryDirectory(
            prefix="servonaut-connector-test-", ignore_cleanup_errors=True,
        )
        self._stack = contextlib.AsyncExitStack()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        try:
            await self._stack.__aexit__(*exc)
        finally:
            self._work.cleanup()

    # -- what there is --------------------------------------------------------

    def need_manifest(self) -> Manifest:
        if self.manifest is None:
            raise Skip("connector.toml can't be read.")
        return self.manifest

    @property
    def python(self) -> str:
        """The connector's Python; finding it starts nothing of the connector."""
        if self._given_spec is not None:
            return self._given_spec.argv[0]
        if not self._python:
            python = find_interpreter(self._given_python, self.project.root)
            check_python_version(python, self.need_manifest(), self.limits)
            self._python = python
        return self._python

    async def fake(self) -> Fake:
        """The stand-in, started when a check first needs it."""
        if self._fake is None:
            home = self.folder()
            context = started_fake(
                self.python, self.project.fake_path, home,
                self.limits.start_timeout_seconds, install_command(self.project.root, self.python),
            )
            self._fake = await self._stack.enter_async_context(context)
        return self._fake

    def folder(self) -> Path:
        """A new empty private folder."""
        home = Path(tempfile.mkdtemp(dir=self._work.name))
        (home / "tmp").mkdir()
        return home

    # -- what may be shown ------------------------------------------------------

    def clean(self, value: object, limit: int = _SHOWN) -> str:
        """A connector's or stand-in's text: one line, without secrets."""
        text = _without_basic(str(value), self._secrets)
        return without(text, hiding(tuple(self._secrets)), limit, 4 * limit)

    def last_lines(self, info: ProcessInfo) -> str:
        lines = [self.clean(line, 200) for line in info.stderr_tail(self.limits.transport)]
        kept = [line for line in lines if line][-_TAIL_LINES:]
        if not kept:
            return "It wrote nothing to its error output."
        return "Its last lines: " + " | ".join(kept)

    # -- starting ---------------------------------------------------------------

    def _account(
        self, fake: Fake, keys: Optional[Collection[str]], values: Mapping[str, str],
        number: int,
    ) -> ConnectorAccount:
        """The stand-in's account; *keys* names the optional settings to set."""
        account = ConnectorAccount(uid=f"{number:032x}", label=f"test-{number + 1}")
        given = {**values, **fake.accounts[number]}
        for setting in self.need_manifest().settings:
            value = given.get(setting.env)
            if not setting.required and keys is not None and setting.key not in keys:
                continue
            if value is None:
                if setting.required:
                    raise CouldNotRun(
                        f"tests/fake_api.py gives no value for the required setting "
                        f"{setting.key} ({setting.env})."
                    )
                continue
            _put(account, setting.kind, setting.key, value)
        self._note_secrets(given)
        return account

    async def spec(
        self, keys: Optional[Collection[str]] = None, home: Optional[Path] = None,
        values: Optional[Mapping[str, str]] = None, account: int = 0,
    ) -> LaunchSpec:
        """What is started. *values* (variable: text) adds to the stand-in's own."""
        if self._given_spec is not None:
            return self._given_spec
        manifest, fake = self.need_manifest(), await self.fake()
        record = new_record(self.project.package, self.python, manifest)
        try:
            spec = build_spec(
                record, manifest, self._account(fake, keys, values or {}, account),
                self.limits, os.environ,
                home or self.folder(),
            )
        except LaunchError as exc:
            raise CouldNotRun(self.clean(str(exc))) from None
        return replace(spec, env={**spec.env, TEST_API: fake.url})

    def _supervisor(self) -> Path:
        store = ConnectorStore(
            Path(self._work.name) / "host", self.limits.transport.write_timeout_seconds,
        )
        try:
            return store.supervisor_file()
        except StoreError as exc:
            raise CouldNotRun(str(exc)) from None

    @contextlib.asynccontextmanager
    async def connector(
        self, spec: LaunchSpec, info: Optional[ProcessInfo] = None,
    ) -> AsyncIterator[ConnectorSession]:
        """A started connector; it is stopped when the block ends.

        Raises:
            ConnectorRefused, ProviderError: As in the app.
        """
        async with open_session(
            spec, spec.manifest, self.limits, info or ProcessInfo(),
            supervisor=self._supervisor(),
        ) as session:
            yield session

    @contextlib.asynccontextmanager
    async def session(self) -> AsyncIterator[Tuple[LaunchSpec, ConnectorSession]]:
        """One started connector, for a check that asks it several things."""
        spec = await self.spec()
        async with self.connector(spec) as session:
            yield spec, session

    async def list_in(
        self, spec: LaunchSpec, session: ConnectorSession, listed: Listed,
    ) -> Listed:
        """Every page into *listed*, put together as the app does it."""
        backend = ConnectorBackend(
            spec.manifest.title, lambda: spec, session.described.capabilities,
            self.limits, _Caller(session, listed.pages),
        )
        try:
            listed.listing = await backend.list_servers()
        except ProviderError as exc:
            listed.error = self.clean(exc.message)
        return listed

    async def listed(self, account: int = 0) -> Listed:
        """A listing by a connector that is started for it."""
        spec = await self.spec(account=account)
        listed = Listed(ProcessInfo())
        try:
            async with self.connector(spec, listed.info) as session:
                await self.list_in(spec, session, listed)
        except (ConnectorRefused, ProviderError) as exc:
            listed.error = self.clean(str(exc))
        return listed

    async def big(self, count: int) -> Listed:
        """A listing of *count* servers; made once, several checks read it."""
        if self._big is None:
            async with self.stand(count):
                self._big = await self.listed()
        return self._big

    @contextlib.asynccontextmanager
    async def stand(self, count: Optional[int] = None) -> AsyncIterator[Stand]:
        """The stand-in's control, with a fresh world before and after."""
        if self.real:
            raise CouldNotRun("A check for the stand-in was run with a real account.")
        stand = Stand((await self.fake()).url)
        stand.reset()
        if count is not None:
            stand.change(count=count)
        try:
            yield stand
        finally:
            stand.reset()

    @property
    def first_visit(self) -> Optional[Visit]:
        """The visit, if a check has made it."""
        return self._visit

    async def visit(self) -> Visit:
        """The first start and listing; made once."""
        if self._visit is None:
            if not self.real or self.live:
                await self.watch()
            spec = await self.spec()
            visit = Visit(ProcessInfo())
            limit = self.limits.test_timeout_seconds + self.limits.listing_timeout_seconds
            began = time.monotonic()
            try:
                await asyncio.wait_for(self._look(spec, visit, began), limit)
            except asyncio.TimeoutError:
                visit.error = ProviderError(
                    ErrorCode.PROVIDER_UNAVAILABLE,
                    f"{spec.manifest.title} did not finish the test in time.",
                )
            except (ConnectorRefused, ProviderError) as exc:
                visit.error = exc
            visit.seconds = time.monotonic() - began
            self._visit = visit
        return self._visit

    async def _look(self, spec: LaunchSpec, visit: Visit, began: float) -> None:
        async with self.connector(spec, visit.info) as session:
            visit.start_seconds = time.monotonic() - began
            visit.tools = tuple(sorted(session.described.tools))
            visit.warnings = session.described.warnings
            try:
                visit.described = await session.call(
                    DESCRIBE, {}, self.limits.call_timeout_seconds,
                )
            except ProviderError as exc:
                visit.failure = self.clean(exc.message)
            if "list" in session.described.capabilities:
                visit.listed = await self.list_in(spec, session, Listed(visit.info))
                visit.failure = visit.failure or visit.listed.error

    # -- what is written where nothing should be --------------------------------

    def _installed_folder(self) -> Optional[Path]:
        """Where the connector's module is, without importing it."""
        code = (
            "import importlib.util, sys; s = importlib.util.find_spec(sys.argv[1]); "
            "print(s.submodule_search_locations[0] if s and "
            "s.submodule_search_locations else '')"
        )
        command = [self.python, "-I", "-B", "-c", code, self.need_manifest().module]
        try:
            done = subprocess.run(
                command, capture_output=True, text=True, check=True,
                timeout=self.limits.start_timeout_seconds,
                env=system_variables(os.environ, os.name),
            )
        except (OSError, subprocess.SubprocessError):
            return None
        found = done.stdout.strip()
        return Path(found) if found else None

    async def watch(self) -> None:
        """Note the package folders' files, before the connector first runs."""
        if not self._watched:
            folders = [self.project.package, await asyncio.to_thread(self._installed_folder)]
            for folder in folders:
                if folder is not None:
                    self._watched[folder.resolve()] = _files(folder.resolve())

    def written(self) -> List[str]:
        """Files of the package folders that are new or changed since."""
        return sorted({
            name
            for folder, before in self._watched.items()
            for name, seen in _files(folder).items() if before.get(name) != seen
        })


def _files(folder: Path) -> Dict[str, Tuple[int, int]]:
    found = {}
    for path in folder.rglob("*"):
        if "__pycache__" in path.parts or ".venv" in path.parts or not path.is_file():
            continue
        status = path.stat()
        found[path.relative_to(folder).as_posix()] = (status.st_size, status.st_mtime_ns)
    return found


def _put(account: ConnectorAccount, kind: str, key: str, value: str) -> None:
    if kind == "secret":
        account.secrets[key] = value
    elif kind == "file":
        account.paths[key] = value
    elif kind == "bool":
        account.settings[key] = value == "true"
    elif kind == "list":
        try:
            account.settings[key] = json.loads(value)
        except ValueError:
            raise CouldNotRun(
                f"tests/fake_api.py gives {key}, a list, as text that is not JSON."
            ) from None
    else:
        account.settings[key] = value
