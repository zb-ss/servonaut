"""``servonaut connector search``, ``info``, ``install``, ``update`` and ``verify``.

Each fetches the list first and carries on with the stored one when that fails.
Nothing is installed without a yes at a terminal: there is no option for it.
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable, List, Optional

import servonaut
from servonaut.cli import connector_text as text
from servonaut.connectors.install import releases
from servonaut.connectors.limits import market_limits_from
from servonaut.connectors.market import gate
from servonaut.connectors.market.index_store import IndexStore
from servonaut.connectors.market.refresh import (
    DISABLED,
    NOT_OPEN,
    MarketRefresh,
    Refreshed,
    base_url,
)
from servonaut.connectors.market.service import ConnectorMarket, MarketError, Offer
from servonaut.connectors.rules import ORIGIN_INDEX
from servonaut.connectors.store import ConnectorStore, Record, default_root
from servonaut.utils.endpoints import EndpointOverrideError

if TYPE_CHECKING:
    from servonaut.config.manager import ConfigManager

logger = logging.getLogger(__name__)

_OK, _FAILED, _USAGE = 0, 1, 2
_POLL_SECONDS = 0.2
_LOG_FILE = "~/.servonaut/logs/servonaut.log"


def _now_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _refresh(manager: "ConfigManager") -> None:
    """Fetch the list; say what a failure means and go on with what is there."""
    settings, root = gate.reader_settings(), default_root()
    store = IndexStore(root, settings)
    limits = market_limits_from(manager.get())
    result = MarketRefresh(store, settings, limits, clock=time.time).refresh()
    code = result.error or result.warning
    if not code or code in (DISABLED, NOT_OPEN):
        return  # the command says so itself
    logger.warning("connector list refresh: %s %r", code, result.detail)
    print(_refresh_lines(store, result, code, root), file=sys.stderr)


def _refresh_lines(store: IndexStore, result: Refreshed, code: str, root: Path) -> str:
    try:
        host = base_url(gate.reader_settings()).partition("://")[2]
    except EndpointOverrideError:
        host = ""
    first = text.refresh_problem(
        code, keys=result.keys.error is not None, host=host, reason=result.detail,
        now=_now_text(), path=str(root / "index" / "state.json"), folder=str(root),
    )
    now = int(time.time())
    usable = store.usable(now).view
    second = text.what_stays(
        store.attempts().accepted_at, usable.expires_at if usable else "",
        store.browse(now) is not None,
    )
    return f"{first}\n{second}"


def _installed(family: str) -> Optional[Record]:
    return ConnectorStore(default_root(), 0).record(family)


def _say(lines: List[str]) -> None:
    print("\n".join(lines))


# -- reading -----------------------------------------------------------------------


def _search(args: argparse.Namespace, market: ConnectorMarket) -> int:
    view = market.view()
    found = market.search(args.words)
    if found:
        _say(text.search_rows(view, found, servonaut.__version__))
    total = len(view.connectors)
    print(text.search_end(view, len(found), args.words, total, market.accepted_at()))
    return _OK


def _info(args: argparse.Namespace, market: ConnectorMarket) -> int:
    wanted = args.connector
    key = "id" if "/" in wanted else "family"
    view = market.view()
    found = [item for item in view.connectors if getattr(item, key) == wanted]
    if not found:
        raise MarketError("not_found", wanted)
    if len(found) > 1:
        raise MarketError("ambiguous", ", ".join(sorted(item.id for item in found)))
    version = text.newest(found[0])
    if version is None:
        raise MarketError("no_installable_version", found[0].id)
    _say(text.description(found[0], version))
    against = text.mark(view, found[0], version, servonaut.__version__).strip()
    if against:
        print(f"\nIt can't be installed now: {against}.")
    return _OK


def _verify(args: argparse.Namespace, market: ConnectorMarket) -> int:
    family = args.connector.rsplit("/", 1)[-1]
    found = market.verify(family)
    record = _installed(family)
    name = f"{record.title} {record.version}"
    print(text.verified(name, record.id, found.files_unchanged, found.python))
    changed = not found.files_unchanged or found.python == releases.CHANGED
    return _FAILED if changed else _OK


# -- installing ----------------------------------------------------------------


class _Progress:
    """One line per step, with the seconds it took on a terminal."""

    def __init__(self, name: str) -> None:
        self._name = name
        self._since: Optional[float] = None

    def __call__(self, step: str) -> None:
        self.end()
        print(f"{text.STEPS[step].format(name=self._name)}… ", end="", flush=True)
        self._since = time.monotonic()

    def end(self, word: str = "done") -> None:
        if self._since is None:
            return
        took = f" ({time.monotonic() - self._since:.0f} s)" if sys.stdout.isatty() else ""
        print(f"{word}{took}", flush=True)
        self._since = None


def _cancellable(work: Callable[[threading.Event], object]) -> object:
    """Run *work* aside, so that Ctrl+C asks it to stop instead of cutting it off."""
    cancel, finished, outcome = threading.Event(), threading.Event(), {}

    def run() -> None:
        try:
            outcome["value"] = work(cancel)
        except BaseException as exc:  # handed to the thread that waits
            outcome["error"] = exc
        finally:
            finished.set()

    threading.Thread(target=run, name="connector-install").start()
    # Not ``join``: an interrupted one can report a thread that runs as ended.
    while not finished.is_set():
        try:
            time.sleep(_POLL_SECONDS)
        except KeyboardInterrupt:
            if not cancel.is_set():
                print(f"\n{text.STOPPING}", flush=True)
                cancel.set()
    error = outcome.get("error")
    if error is None:
        return outcome.get("value")
    raise error


def _ask(offer: Offer) -> bool:
    """Every question of the offer; False at the first that is not a yes."""
    for name in offer.questions():
        answer = input(text.question(name, offer.plan, offer.accounts))
        if answer.strip().lower() not in ("y", "yes"):
            no = text.STOP_HINT if name == "pass_accounts" else text.NOTHING_CHANGED
            print(no.format(family=text.clean(offer.plan.connector.family)))
            return False
    return True


def _show(offer: Offer, manager: "ConfigManager") -> None:
    plan = offer.plan
    if offer.changes is None:
        lines = text.description(plan.connector, plan.version)
    else:
        old = plan.installed
        lines = [
            f"{text.clean(plan.connector.title)} {text.clean(old.version)} -> "
            f"{text.clean(plan.version.version)}  ({text.clean(plan.connector.id)})",
        ]
        said = text.notes(plan.version.release.notes)
        if said:
            lines += ["What is new, in the author's words:", *said]
        lines += ["", *text.changes(offer.changes)]
        if not offer.other_publisher:  # another publisher's accounts are asked about
            lines += text.carried_over(offer.accounts, old.version, plan.version.version)
    root = default_root()
    missing = not (root / "tools").is_dir() or not (root / "python").is_dir()
    python = _python_version() if missing else ""
    lines += ["", *text.plan_notes(plan)]
    lines += text.downloads(plan, market_limits_from(manager.get()).package_index_url, python)
    _say(["", *lines, ""])


def _python_version() -> str:
    from servonaut.connectors.install.pins import PinsError, load_pins

    with contextlib.suppress(PinsError):
        return load_pins().python_version
    return ""


def _run_install(offer: Offer, market: ConnectorMarket) -> Record:
    name = f"{text.clean(offer.plan.connector.title)} {text.clean(offer.plan.version.version)}"
    progress = _Progress(name)
    try:
        record = _cancellable(lambda cancel: market.install(
            offer, lambda _question, _offer: True, progress=progress, cancel=cancel,
        ))
    except BaseException:
        progress.end("failed")
        raise
    progress.end()
    return record


def _install_one(offer: Offer, market: ConnectorMarket, manager: "ConfigManager") -> int:
    _show(offer, manager)
    if not _ask(offer):
        return _FAILED
    before = offer.plan.installed
    record = _run_install(offer, market)
    title = text.clean(record.title)
    if before is not None and before.id == record.id and before.version != record.version:
        print(f"\nUpdated {title} to {record.version}.")
    else:
        print(f"\nInstalled {title} {record.version}.")
    if not offer.accounts:
        print(text.NEEDS_ACCOUNT.format(family=text.clean(record.family)))
    return _OK


def _needs_terminal() -> None:
    if not sys.stdin.isatty():
        raise _NoTerminal


class _NoTerminal(Exception):
    pass


def _install(args: argparse.Namespace, market: ConnectorMarket, manager) -> int:
    offer = market.offer(args.connector, reinstall=args.reinstall)
    return _install_one(offer, market, manager)


def _from_list() -> List[Record]:
    records = ConnectorStore(default_root(), 0).records()
    return [record for record in records if record.origin == ORIGIN_INDEX]


def _offers(
    args: argparse.Namespace, market: ConnectorMarket, failed: List[str],
) -> List[Offer]:
    """What is newer. Raises for a named connector; says why for the others.

    Args:
        failed: Gets the id of each connector that could not be looked at.
    """
    if args.connector:
        family = args.connector.rsplit("/", 1)[-1]
        record = _installed(family)
        if record is None or record.origin != ORIGIN_INDEX:
            raise MarketError("not_installed", args.connector)
        records = [record]
    else:
        records = _from_list()
    found = []
    for record in records:
        try:
            found.append(market.offer(record.id))
        except MarketError as exc:
            if _nothing_newer(exc, record):
                continue
            if args.connector:
                raise
            failed.append(record.id)
            print(_problem(exc, record.id), file=sys.stderr)
    return found


def _verdict(record: Record) -> gate.Verdict:
    return gate.verdict_of(default_root(), record, int(time.time()))


def _nothing_newer(exc: MarketError, record: Record) -> bool:
    """Whether the list just has nothing for *record*: no newer version, or it left."""
    return exc.code == "no_newer_version" or (
        exc.code == "not_found" and _verdict(record).code == gate.NOT_LISTED
    )


_STOPPED = {
    gate.BLOCKED: text.BLOCKED_NO_UPDATE, gate.NOT_LISTED: text.LEFT_THE_LIST,
}


def _say_stopped(args: argparse.Namespace, offers: List[Offer]) -> bool:
    """Name each stopped connector that no offer replaces; True when there was one."""
    offered = {offer.plan.connector.family for offer in offers}
    wanted = args.connector.rsplit("/", 1)[-1] if args.connector else ""
    said = False
    for record in _from_list():
        if record.family in offered or wanted not in ("", record.family):
            continue
        sentence = _STOPPED.get(_verdict(record).code)
        if sentence is None:
            continue
        said = True
        print(sentence.format(
            name=text.clean(record.title), version=text.clean(record.version),
        ))
    return said


def _update(args: argparse.Namespace, market: ConnectorMarket, manager) -> int:
    if not args.connector and not _from_list():
        print(text.NO_INSTALLS)
        return _OK
    failed: List[str] = []
    offers = _offers(args, market, failed)
    stopped = _say_stopped(args, offers)
    if not offers:
        if failed:
            return _FAILED
        if not stopped:
            print(text.NO_UPDATES)
        return _OK
    if args.check:
        for offer in offers:
            plan = offer.plan
            print(
                f"{text.clean(plan.connector.family)}: {text.clean(plan.installed.version)} "
                f"-> {text.clean(plan.version.version)}"
            )
        return _FAILED if failed else _OK
    codes = [_update_one(offer, market, manager) for offer in offers]
    return max([*codes, _FAILED if failed else _OK])


def _update_one(offer: Offer, market: ConnectorMarket, manager) -> int:
    """One of several: what fails names its connector and the others go on."""
    try:
        return _install_one(offer, market, manager)
    except MarketError as exc:
        if exc.code == "cancelled":
            raise
        logger.warning("connector update: %s %r", exc.code, exc.detail)
        print(_problem(exc, offer.plan.connector.id), file=sys.stderr)
        return _FAILED


# -- the commands ------------------------------------------------------------------


def _problem(exc: MarketError, wanted: str) -> str:
    family = wanted.rsplit("/", 1)[-1]
    name = f"{exc.detail or wanted}" if exc.code == "record_unreadable" else wanted
    if exc.version:
        name = f"{wanted} {exc.version}"
    return text.error(
        exc.code, name=name, wanted=wanted, detail=exc.detail, family=family,
        app=servonaut.__version__, folder=str(default_root()), log=_LOG_FILE,
    )


def handle(args: argparse.Namespace, manager: "ConfigManager") -> int:
    """Run one marketplace command; 0 done, 1 not done."""
    if not gate.reader_settings().recovery_keys:  # before anything is asked
        print(text.NOT_OPEN, file=sys.stderr)
        return _FAILED
    command = args.connector_command
    market = ConnectorMarket(manager)
    wanted = getattr(args, "connector", None) or getattr(args, "words", "") or ""
    try:
        if command == "install" or (command == "update" and not args.check):
            _needs_terminal()  # before anything is asked of a server
        if command != "verify":
            _refresh(manager)
        if command == "search":
            return _search(args, market)
        if command == "info":
            return _info(args, market)
        if command == "verify":
            return _verify(args, market)
        run = _install if command == "install" else _update
        return run(args, market, manager)
    except _NoTerminal:
        print(text.NO_TERMINAL, file=sys.stderr)
    except MarketError as exc:
        logger.warning("connector %s: %s %r", command, exc.code, exc.detail)
        print(_problem(exc, wanted), file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print(f"\n{text.STOPPED}", file=sys.stderr)
    return _FAILED
