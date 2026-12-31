"""List, install, update, remove and check connectors of the signed list.

The one way in for the commands and the screens. It asks through a callback,
returns values and raises :class:`MarketError` with a code; the sentences are
the caller's. Only :meth:`ConnectorMarket.refresh` fetches the list, and every
method blocks: call it off an event loop.

One install lock is held while anything on disk changes. The write of
``installed.json`` is the only step that makes a release count: what ends
earlier leaves what was installed before, and the next holder of the lock
removes the rest.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterator, List, Optional, Tuple

import servonaut
from servonaut.connectors import accounts, registration
from servonaut.connectors.download import Cancelled, DownloadError
from servonaut.connectors.install import releases
from servonaut.connectors.install.builder import (
    BuildError,
    ManagedTools,
    Package,
    Tools,
    build_release,
)
from servonaut.connectors.install.pins import PinsError, detect_target, load_pins
from servonaut.connectors.install.tools import put_back_asides
from servonaut.connectors.launch import LaunchError, LaunchSpec, build_spec
from servonaut.connectors.limits import limits_from, market_limits_from
from servonaut.connectors.manifest import ManifestError, parse_manifest
from servonaut.connectors.market import catalog, gate, plan as planning
from servonaut.connectors.market.fetch import PACKAGE_CHANGED, fetch_package
from servonaut.connectors.market.index_store import IndexStore, NewerState
from servonaut.connectors.market.lockfile import LockError, parse_lock
from servonaut.connectors.market.model import Connector, IndexView
from servonaut.connectors.market.refresh import (
    DISABLED,
    NOT_OPEN,
    MarketRefresh,
    base_url,
)
from servonaut.connectors.market.wheel import WheelError, check_wheel
from servonaut.connectors.private_files import private_folder
from servonaut.connectors.store import (
    ConnectorStore,
    IndexInstall,
    Record,
    StoreError,
    default_root,
    index_record,
    new_uid,
)
from servonaut.utils.endpoints import EndpointOverrideError
from servonaut.utils.file_lock import FileLock, FileLockTimeout

if TYPE_CHECKING:
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import ConnectorAccount

logger = logging.getLogger(__name__)

# The account a start check runs as: its folder is made for the check only.
_CHECK_UID = "0" * 32
_LOCK_POLL_SECONDS = 0.05

#: Called with a question's name and the offer; True is the user's yes.
Ask = Callable[[str, "Offer"], bool]
Progress = Callable[[str], None]
#: Starts a connector once; returns why it did not work, or "".
StartCheck = Callable[[LaunchSpec], str]


#: Every code a :class:`MarketError` can have.
CODES = (
    # What a removal refuses: it is not what was asked about.
    "remove_other_connector", "remove_other_version", "remove_reinstalled",
    "remove_accounts_changed",
    # What a plan refuses.
    "list_unusable", "not_found", "ambiguous", "no_installable_version",
    "needs_newer_app", "contract_too_old", "blocked", "family_built_in",
    "system_unsupported", "disk_space", "no_newer_version", "record_unreadable",
    # What a download or a build fails with.
    "unreachable", "http_error", "content_encoded", "package_changed",
    "package_wrong", "needs_newer_python", "lock_invalid", "tool_download_failed",
    "tool_wrong_file", "python_failed", "disk_full", "store_failed",
    "settings_unreadable",
    "bad_index_address", "install_failed", "install_timeout", "install_stalled",
    "result_wrong", "cancelled",
    # What this facade finds.
    "busy", "changed", "start_failed", "connector_blocked", "connector_not_listed",
    "connector_unchecked", "not_installed", "not_from_list", "bad_address",
    "disabled", "not_open",
)


@dataclass(frozen=True)
class Removal:
    """What a removal takes, as it was when it was asked about."""

    record: Optional[Record]
    accounts: Tuple[Tuple[str, str], ...]  # (uid, label)

    def difference(self, now: "Removal", *, accounts_go: bool) -> str:
        """The code for what *now* would take that this did not say, or "".

        A version installed again counts as changed, and so does an account
        that was added or removed; a renamed one is still the same account.
        """
        old, new = self.record, now.record
        if old != new:
            if old is None or new is None or old.id != new.id:
                return "remove_other_connector"
            return "remove_other_version" if old.version != new.version else "remove_reinstalled"
        if accounts_go and {uid for uid, _ in self.accounts} != {uid for uid, _ in now.accounts}:
            return "remove_accounts_changed"
        return ""


class MarketError(Exception):
    """Why nothing was changed.

    Attributes:
        code: One of :data:`CODES`. ``changed``: something moved between the
            question and the install.
        detail: What a sentence about it names. Text from outside: clean it
            before showing it.
    """

    def __init__(self, code: str, detail: str = "", version: str = "") -> None:
        super().__init__(f"{code} {detail!r}" if detail else code)
        self.code = code
        self.detail = detail
        self.version = version


@dataclass(frozen=True)
class ListProblem:
    """Why the list could not be fetched, and what is left to work with.

    Attributes:
        code: The refresh's error, or its warning.
        detail: Text from outside: clean it before showing it.
        keys_failed: Whether it is the list of signing keys.
        host: Where it is fetched from, "" when that address can't be used.
        expires_at: Of the stored list when it is still usable, "" when not.
        on_computer: Whether there is a list that may be shown.
    """

    code: str
    detail: str
    keys_failed: bool
    host: str
    path: str
    folder: str
    accepted_at: str
    expires_at: str
    on_computer: bool


@dataclass(frozen=True)
class Verified:
    """What :meth:`ConnectorMarket.verify` found.

    Attributes:
        files_unchanged: Whether the connector's own files are as they were built.
        python: Of the Python it shares with others: ``releases.UNCHANGED``,
            ``releases.CHANGED`` or ``releases.UNKNOWN``.
    """

    files_unchanged: bool
    python: str


@dataclass(frozen=True)
class Offer:
    """What would be installed, for the question before it.

    Attributes:
        changes: Against what the family has now; None for a first install, or
            when the installed manifest can't be read.
        accounts: The labels of the accounts saved for the family.
    """

    plan: planning.Plan
    changes: Optional[planning.Difference]
    accounts: Tuple[str, ...]
    reinstall: bool = False

    @property
    def other_publisher(self) -> bool:
        """Whether saved accounts would go to another connector than they were for."""
        installed = self.plan.installed
        return installed is None or installed.id != self.plan.connector.id

    def questions(self) -> Tuple[str, ...]:
        """What needs a yes, in order.

        ``install`` or ``update``, or for a replacement
        ``replace_publisher`` or ``replace_developer_copy``; then
        ``pass_accounts`` when saved accounts would go to another connector.
        """
        first = {
            "other_publisher_installed": "replace_publisher",
            "developer_copy_installed": "replace_developer_copy",
        }.get(self.plan.question, "update" if self.plan.installed else "install")
        handed = self.accounts and self.other_publisher
        return (first, "pass_accounts") if handed else (first,)


def _start_check(spec: LaunchSpec, limits) -> str:
    """The new version has to describe itself; no sign-in is needed for that."""
    from servonaut.connectors.host import get_host

    report = asyncio.run(get_host(limits).probe(spec, describe_only=True))
    return report.error.message if report.error else ""


@contextlib.contextmanager
def _failures() -> Iterator[None]:
    """Every expected failure of a step as a :class:`MarketError`."""
    try:
        yield
    except planning.PlanRefused as exc:
        raise MarketError(exc.code, exc.detail, exc.version) from exc
    except (BuildError, DownloadError) as exc:
        raise MarketError(exc.code, exc.detail) from exc
    except WheelError as exc:
        if exc.reason == "python_too_new":
            raise MarketError("needs_newer_python", exc.detail) from exc
        raise MarketError("package_wrong", f"{exc.reason} {exc.detail}".strip()) from exc
    except LockError as exc:
        raise MarketError("lock_invalid", str(exc)) from exc
    except Cancelled as exc:
        raise MarketError("cancelled") from exc
    except EndpointOverrideError as exc:
        raise MarketError("bad_address", str(exc)) from exc
    except PinsError as exc:
        raise MarketError("system_unsupported", str(exc)) from exc
    except StoreError as exc:
        raise MarketError("store_failed", str(exc)) from exc
    except OSError as exc:
        raise MarketError("store_failed", exc.strerror or type(exc).__name__) from exc


class ConnectorMarket:
    """The marketplace as this computer can use it."""

    def __init__(
        self, config_manager: "ConfigManager", *, tools: Optional[Tools] = None,
        fetch: Callable = fetch_package, start_check: Optional[StartCheck] = None,
        base_url: str = "",
    ) -> None:
        """
        Args:
            tools: The installer and Python; the pinned ones by default.
            base_url: Where packages are fetched from; by default where the
                list is, see :func:`~.refresh.base_url`.
        """
        self._manager = config_manager
        self._tools = tools
        self._fetch = fetch
        self._start_check = start_check
        self._base_url = base_url
        self._root = default_root()

    # -- reading ------------------------------------------------------------------

    def _store(self) -> ConnectorStore:
        limits = limits_from(self._manager.get())
        return ConnectorStore(self._root, limits.transport.write_timeout_seconds)

    def _index(self) -> IndexStore:
        return IndexStore(self._root, gate.reader_settings())

    def _open(self) -> None:
        if not market_limits_from(self._manager.get()).market_enabled:
            raise MarketError(DISABLED)
        if not gate.reader_settings().recovery_keys:
            raise MarketError(NOT_OPEN)

    def view(self) -> IndexView:
        """The stored list for showing, which may be out of date."""
        self._open()
        view = self._index().browse(int(time.time()))
        if view is None:
            raise MarketError("list_unusable")
        return view

    def accepted_at(self) -> str:
        """When the stored list was accepted, "" if that isn't known."""
        return self._index().attempts().accepted_at

    def refresh(self) -> Optional[ListProblem]:
        """Fetch the list now; None when there is nothing to say about it."""
        settings, store = gate.reader_settings(), self._index()
        limits = market_limits_from(self._manager.get())
        result = MarketRefresh(store, settings, limits, clock=time.time).refresh()
        code = result.error or result.warning
        if not code or code in (DISABLED, NOT_OPEN):
            return None  # what comes next says so itself
        logger.warning("connector list refresh: %s %r", code, result.detail)
        try:
            host = base_url(settings).partition("://")[2]
        except EndpointOverrideError:
            host = ""
        now = int(time.time())
        usable = store.usable(now).view
        return ListProblem(
            code, result.detail, result.keys.error is not None, host,
            str(self._root / "index" / "state.json"), str(self._root),
            store.attempts().accepted_at, usable.expires_at if usable else "",
            store.browse(now) is not None,
        )

    def overview(self) -> catalog.Overview:
        """The stored list and what is installed, together.

        With the marketplace switched off only what is installed is in it.

        Raises:
            MarketError: ``not_open``, ``record_unreadable`` or ``store_failed``.
        """
        if not gate.reader_settings().recovery_keys:
            raise MarketError(NOT_OPEN)
        with _failures():
            return self._overview()

    def _overview(self) -> catalog.Overview:
        now = int(time.time())
        view, usable = None, False
        if market_limits_from(self._manager.get()).market_enabled:
            index = self._index()
            view = index.usable(now).view
            usable = view is not None
            view = view or index.browse(now)
        records, unusable = self._store().scan()
        installed = {item.family: item for item in records}
        entries = []
        for connector in view.connectors if view else ():
            record = installed.get(connector.family)
            if record is not None and record.id == connector.id:
                del installed[connector.family]
                entries.append(self._installed_entry(record, connector, view, usable, now))
            else:
                entries.append(self._offered_entry(connector, view))
        entries += [
            self._installed_entry(record, None, view, usable, now)
            for record in installed.values()
        ]
        entries += [
            catalog.Entry(
                family, family, family, "", accounts=self._labels(family), unreadable=True,
            )
            for family in unusable
        ]
        return catalog.Overview(
            tuple(entries), len(view.connectors) if view else 0,
            view.issued_at if view else "", view.expires_at if view else "",
            self.accepted_at() if view else "", bool(view) and not usable, view is not None,
        )

    def _offered_entry(self, connector: Connector, view: IndexView) -> catalog.Entry:
        version = catalog.newest(connector)
        against, needs = "no_installable_version", ""
        if version is not None:
            against = catalog.against(view, connector, version, servonaut.__version__)
            needs = version.release.min_app_version
        return catalog.Entry(
            connector.id, connector.family, connector.title,
            version.version if version else "", connector.summary, connector.label,
            connector, against=against, min_app_version=needs,
        )

    def _installed_entry(
        self, record: Record, connector: Optional[Connector],
        view: Optional[IndexView], usable: bool, now: int,
    ) -> catalog.Entry:
        verdict = gate.verdict_of(self._root, record, now) if record.install else None
        summary = connector.summary if connector else ""
        if not summary:
            with contextlib.suppress(ManifestError):
                summary = accounts.load_record_manifest(record).summary
        newer, differs = "", False
        if connector is not None and record.install is not None:
            if usable:
                with contextlib.suppress(MarketError):  # nothing newer, or nothing that fits
                    offer = self.offer(record.id)
                    newer = offer.plan.version.version
                    differs = offer.changes is not None and not offer.changes.is_empty
            else:
                newer = catalog.newer_than(
                    view, connector, record.version, servonaut.__version__,
                )
        return catalog.Entry(
            record.id, record.family, (verdict.title if verdict else "") or record.title,
            record.version, summary, verdict.label if verdict else "", connector, record,
            verdict, self._labels(record.family), newer, differs,
        )

    def attention(self) -> int:
        """How many installed connectors are stopped or can't be read."""
        with _failures():
            records, unusable = self._store().scan()
            now = int(time.time())
            return len(unusable) + sum(
                gate.verdict_of(self._root, item, now).stops
                for item in records if item.install is not None
            )

    def tools_to_download(self) -> str:
        """The Python version a first install also downloads, "" when it is there."""
        if (self._root / "tools").is_dir() and (self._root / "python").is_dir():
            return ""
        try:
            return load_pins().python_version
        except PinsError:  # the offer says that this system is not supported
            return ""

    def search(self, text: str = "") -> List[Connector]:
        """The connectors of the stored list that mention *text*."""
        wanted = text.casefold()
        return [
            item for item in self.view().connectors
            if wanted in f"{item.id}\n{item.title}\n{item.summary}".casefold()
        ]

    def _installed(self, family: str) -> Optional[Record]:
        records, unusable = self._store().scan()
        if family in unusable:
            raise MarketError("record_unreadable", family)
        return next((item for item in records if item.family == family), None)

    def _labels(self, family: str) -> Tuple[str, ...]:
        return tuple(
            account.label
            for section in self._manager.get().connectors.providers
            if section.family == family for account in section.accounts
        )

    def _computer(self) -> planning.Computer:
        folder = self._root
        while not folder.exists():
            folder = folder.parent
        supported = self._tools is not None or (
            load_pins().for_target(detect_target()) is not None
        )
        return planning.Computer(
            servonaut.__version__, supported, shutil.disk_usage(folder).free,
            market_limits_from(self._manager.get()).install_min_free_bytes,
        )

    def offer(self, wanted: str, *, reinstall: bool = False) -> Offer:
        """What installing *wanted*, an id or a family, would do now.

        Raises:
            MarketError: Why it can't be done.
        """
        self._open()
        with _failures():
            family = wanted.rsplit("/", 1)[-1]
            record = self._installed(family)
            stored = self._index().usable(int(time.time()))
            plan = planning.make_plan(
                stored, wanted, self._computer(), _as_installed(record),
                reinstall=reinstall,
            )
            return Offer(
                plan, _changes(record, plan, stored.view),
                self._labels(plan.connector.family), reinstall,
            )

    # -- changing -----------------------------------------------------------------

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        """The install lock, with what an install that ended early left removed."""
        self._root.parent.mkdir(parents=True, exist_ok=True)
        private_folder(self._root)
        lock = FileLock(self._root / "install.lock", private_dir=True)
        try:
            lock.acquire(0, _LOCK_POLL_SECONDS)
        except FileLockTimeout:
            raise MarketError("busy") from None
        try:
            self._sweep()
            yield
        finally:
            lock.release()

    def _sweep(self) -> None:
        releases.sweep(self._root, self._store().named_releases())
        if releases.is_own_folder(self._root / "python"):
            put_back_asides(self._root / "python")
        if (self._root / "index").is_dir():
            # A refresh at work sweeps by itself.
            with contextlib.suppress(FileLockTimeout, NewerState, OSError):
                with self._index().writing(0) as writer:
                    writer.sweep()

    def sweep_leftovers(self) -> None:
        """At app start: remove what was left, unless somebody is installing."""
        staging = self._root / "staging"
        if not releases.is_own_folder(staging) or not any(staging.iterdir()):
            return
        try:
            with _failures(), self._locked():
                pass
        except MarketError as exc:
            logger.info("Connector leftovers stay for now: %s", exc.code)

    def install(
        self, offer: Offer, ask: Ask, *, progress: Optional[Progress] = None,
        cancel: Optional[threading.Event] = None,
    ) -> Optional[Record]:
        """Ask, then build the offered version and make it the installed one.

        Also the update: the version that runs stays in use until the new one
        has started once and is recorded.

        Returns:
            The new record, or None when a question was answered with no.

        Raises:
            MarketError: Why nothing was changed.
        """
        for question in offer.questions():
            if not ask(question, offer):
                return None
        with _failures(), self._locked():
            self._check_settings()
            self._manager.load()  # the questions may have been open for long
            if self.offer(offer.plan.connector.id, reinstall=offer.reinstall) != offer:
                raise MarketError("changed")
            record = self._build(offer.plan, progress or (lambda _step: None), cancel)
            before = accounts.account_snapshot(self._manager.get())
            try:
                self._check(offer, record, progress or (lambda _step: None), cancel)
            except BaseException:  # nothing was written yet
                self._discard(record)
                raise
            try:
                self._commit(offer, record)
            except BaseException as exc:
                recorded = self._is_recorded(record)
                if recorded is False:
                    self._discard(record)
                if not recorded or not isinstance(exc, (Exception, KeyboardInterrupt)):
                    raise
                logger.warning("Installed, then interrupted: %r", exc)
            self._tidy(before)
        return record

    def _package(
        self, plan: planning.Plan, folder: Path, tools: Tools,
        cancel: Optional[threading.Event],
    ) -> Package:
        """Download the wheel and the lock file, and check both."""
        limits = market_limits_from(self._manager.get())
        base = self._base_url or base_url(gate.reader_settings())
        wheel, lock = self._fetch(
            plan.version, folder, base=base, limits=limits, cancel=cancel,
        )
        wheel_bytes = _signed_bytes(wheel, plan.version.wheel_sha256)
        lock_bytes = _signed_bytes(lock, plan.version.lock_sha256)
        major, minor = tools.python_version.split(".")[:2]
        checked = check_wheel(
            wheel_bytes, plan.connector, plan.version,
            python=(int(major), int(minor)), max_files=limits.wheel_max_files,
            max_unpacked_bytes=limits.wheel_max_unpacked_bytes,
        )
        pins = parse_lock(lock_bytes, max_pins=limits.lock_max_pins)
        return Package(wheel, checked.manifest_bytes, pins)

    def _managed_tools(self) -> Tools:
        pins = load_pins()
        target = pins.for_target(detect_target())
        if target is None:
            raise MarketError("system_unsupported")
        limits = market_limits_from(self._manager.get())
        return ManagedTools(self._root, limits, pins, target)

    def _build(
        self, plan: planning.Plan, progress: Progress,
        cancel: Optional[threading.Event],
    ) -> Record:
        """A release in place, and the record that would name it."""
        tools = self._tools or self._managed_tools()
        # The stored list the hashes came from, noted before anything can change it.
        stored = self._index().usable(int(time.time()))
        keys = self._index().state().keys
        if stored.view is None or keys is None:
            raise MarketError("list_unusable", stored.error)
        folder = releases.new_staging(self._root)
        try:
            progress("download")
            package = self._package(plan, folder, tools, cancel)
            built = build_release(
                plan, package, root=self._root, tools=tools, cancel=cancel,
                limits=market_limits_from(self._manager.get()),
                progress=lambda step, _done, _total: progress(step),
            )
        finally:
            releases.remove_tree(folder)
        install = IndexInstall(
            release=built.name, wheel_sha256=built.wheel_sha256,
            lock_sha256=built.lock_sha256, key_id=stored.view.key_id,
            index_sequence=stored.view.sequence, keys_version=keys.version,
            python=built.python_version, uv=built.uv_version,
            tree_sha256=built.tree_sha256,
        )
        return index_record(
            self._root, install, family=plan.connector.family, id=plan.connector.id,
            title=plan.connector.title, version=built.version,
            module=plan.version.release.module,
            manifest_sha256=parse_manifest(package.manifest_bytes).sha256,
            added_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        )

    def _still_listed(self, record: Record) -> "gate.Verdict":
        """The list, as it is now, has to vouch for the new release."""
        verdict = gate.verdict_of(self._root, record, int(time.time()))
        if verdict.code not in (gate.LISTED, gate.WARNED):
            problem = verdict.problem(record)
            raise MarketError(problem[0] if problem else "list_unusable", verdict.reason)
        return verdict

    def _check(
        self, offer: Offer, record: Record, progress: Progress,
        cancel: Optional[threading.Event],
    ) -> None:
        """Before the switch: still listed, and a replacement starts."""
        verdict = self._still_listed(record)
        if offer.plan.installed is not None:
            progress("start_check")
            self._started_once(record, verdict)
        if cancel is not None and cancel.is_set():
            raise MarketError("cancelled")
        self._still_listed(record)

    def _check_account(self, family: str) -> "ConnectorAccount":
        """The settings of one saved account, under the check's own folder."""
        from servonaut.config.schema import ConnectorAccount

        saved = accounts.enabled_accounts(self._manager.get(), family)
        if not saved:
            return ConnectorAccount(uid=_CHECK_UID, label="start check")
        return ConnectorAccount(**{**vars(saved[0]), "uid": _CHECK_UID})

    def _started_once(self, record: Record, verdict: "gate.Verdict") -> None:
        config = self._manager.get()
        limits, store = limits_from(config), self._store()
        manifest = accounts.load_record_manifest(record)
        store.remove_home(record.family, _CHECK_UID)  # of a check that was killed
        try:
            spec = build_spec(
                record, manifest, self._check_account(record.family), limits,
                os.environ, store.private_home(record.family, _CHECK_UID),
                verdict=verdict, require_settings=False,
            )
            check = self._start_check or (lambda item: _start_check(item, limits))
            failed = check(spec)
        except (LaunchError, ManifestError) as exc:
            failed = str(exc)
        finally:
            store.remove_home(record.family, _CHECK_UID)
        if failed:
            raise MarketError("start_failed", failed, record.version)

    def _discard(self, record: Record) -> None:
        releases.remove_release(self._root, record.family, record.install.release)

    def _is_recorded(self, record: Record) -> Optional[bool]:
        """Whether ``installed.json`` holds *record*: then its release stays.

        None when that can't be read. The release stays then too, and a later
        sweep removes it if nothing names it.
        """
        store = self._store()
        try:
            found = next(
                (item for item in store.scan()[0] if item.family == record.family), None,
            )
        except StoreError:
            return None
        return found == record

    def _tidy(self, before: list) -> None:
        """What is left to do once the change is made. It can't undo it."""
        try:
            after = accounts.account_snapshot(self._manager.get())
            accounts.forget_unlisted(before, after)
            self._follow()
        except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001
            logger.warning("Cleaning up is left for later: %r", exc)

    def _commit(self, offer: Offer, record: Record) -> None:
        """Write the record. Another connector's accounts get new folders first."""
        config = self._manager.get()
        handed = [
            account
            for section in config.connectors.providers
            if section.family == record.family and offer.other_publisher
            for account in section.accounts
        ]
        old = [account.uid for account in handed]
        if handed:
            for account in handed:
                account.uid = new_uid()
            self._manager.save(config)  # never the old folder for new code
        try:
            self._store().add(record)
        except BaseException:
            if handed and self._is_recorded(record) is False:
                for account, uid in zip(handed, old):
                    account.uid = uid
                self._manager.save(config)
            raise

    def _follow(self) -> None:
        """Make this process use what is installed now, and drop what is not."""
        config = self._manager.get()
        registration.sync(config)
        registration.reconcile(config)
        try:
            self._sweep()
            releases.sweep_pythons(self._root, *self._store().named_pythons())
        except (OSError, StoreError) as exc:  # the change itself is made
            logger.warning("Old connector files stay for now: %s", exc)

    def removal(self, family: str) -> Removal:
        """What removing *family* would take now, to ask about it.

        Raises:
            MarketError: ``store_failed``, ``record_unreadable`` or
                ``settings_unreadable``.
        """
        with _failures():
            self._check_settings()
            return self._removal(family, self._store().scan()[0])

    def _check_settings(self) -> None:
        """Take the connectors as saved. A file that can't be read ends the step
        here: a load would go on with default settings and could save them.
        """
        if not self._manager.refresh_connectors():
            raise MarketError("settings_unreadable")

    def _removal(self, family: str, records: list) -> Removal:
        return Removal(
            next((item for item in records if item.family == family), None),
            tuple(
                (account.uid, account.label)
                for section in self._manager.get().connectors.providers
                if section.family == family
                for account in section.accounts
            ),
        )

    def remove(
        self, family: str, *, keep_settings: bool = False,
        expected: Optional[Removal] = None,
    ) -> None:
        """Remove a connector; the caller has asked.

        Releases a process still runs from stay for a later sweep.

        Args:
            expected: What the question showed. When that is not what would be
                removed now, nothing is removed.

        Raises:
            MarketError: ``busy``, ``not_installed``, ``store_failed`` or one
                of the ``remove_…`` codes for what differs from *expected*.
        """
        with _failures(), self._locked():
            self._check_settings()
            self._manager.load()
            store = self._store()
            records, unusable = store.scan()
            known = family in unusable or any(item.family == family for item in records)
            if not known and not self._labels(family):
                raise MarketError("not_installed", family)
            if expected is not None:
                changed = expected.difference(
                    self._removal(family, records), accounts_go=not keep_settings,
                )
                if changed:
                    raise MarketError(changed, family)
            if not keep_settings:
                accounts.remove_family_accounts(self._manager, family)
            store.remove(family)
            for record in records:
                if record.family == family and record.install is not None:
                    gate.forget(self._root, record.id)
            if not keep_settings:
                accounts.forget_family(family)
            self._follow()

    def verify(self, family: str) -> Verified:
        """Whether an installed release and its Python are as they were.

        Raises:
            MarketError: ``not_installed``, ``not_from_list`` or ``store_failed``.
        """
        with _failures():
            record = self._installed(family)
            if record is None:
                raise MarketError("not_installed", family)
            if record.install is None:
                raise MarketError("not_from_list", family)
            name = record.install.release
            release = releases.release_path(self._root, family, name)
            try:
                with releases.hold(self._root, family, name):
                    found = releases.tree_digest(release / "venv")
                    python = releases.shared_python_state(
                        self._root, releases.venv_python(release / "venv"),
                    )
            except FileNotFoundError:
                return Verified(False, releases.UNKNOWN)
        return Verified(found == record.install.tree_sha256, python)


def _signed_bytes(path: Path, sha256: str) -> bytes:
    """The content of *path*, read once: what is checked is what is used."""
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise DownloadError(PACKAGE_CHANGED, path.name)
    return data


def _as_installed(record: Optional[Record]) -> Optional[planning.Installed]:
    if record is None:
        return None
    install = record.install
    hashes = (install.wheel_sha256, install.lock_sha256) if install else ()
    return planning.Installed(record.id, record.version, record.origin, *hashes)


def _changes(
    record: Optional[Record], plan: planning.Plan, view: IndexView,
) -> Optional[planning.Difference]:
    if record is None:
        return None
    try:
        manifest = accounts.load_record_manifest(record)
    except ManifestError:
        return None
    # A label is the list's word, so only an install from it has one.
    label = next((
        item.label for item in view.connectors
        if record.install is not None and item.id == record.id
    ), "")
    return planning.difference(
        planning.installed_permissions(manifest, label),
        planning.offered_permissions(plan.version.release, plan.connector.label),
    )
