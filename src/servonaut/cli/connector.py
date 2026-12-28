"""``servonaut connector``: try and test a connector from a folder, list, remove.

The commands of the list of connectors are in :mod:`~servonaut.cli.connector_market`.

``run`` is for who writes a connector: it starts it once, checks its answers
as the app does and prints a report. It saves nothing unless asked to.
``test`` runs the named checks against the project's stand-in provider.
``build`` packs the wheel as the registry does and prints its hashes.
"""

from __future__ import annotations

import argparse
import asyncio
import difflib
import json
import logging
import os
import signal
import sys
import tempfile
import time
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from servonaut.cli.prompting import read_hidden, read_line
from servonaut.config.accounts import connector_account_problems
from servonaut.config.manager import ConfigManager
from servonaut.config.secrets import is_secret_ref, resolve_secret
from servonaut.config.schema import AppConfig, ConnectorAccount, ConnectorProviderConfig
from servonaut.connectors import accounts, registration, rules, trust_root
from servonaut.connectors.kit.new import (
    QUESTIONS,
    NewError,
    answers,
    check_folder,
    family_problem,
    helper_requirement,
    next_commands,
    project_files,
    source_address,
    write_project,
)
from servonaut.connectors.launch import LaunchError, LaunchSpec, build_spec
from servonaut.connectors.limits import HostLimits, limits_from
from servonaut.connectors.manifest import Manifest, ManifestError, Setting, load_manifest
from servonaut.connectors.store import (
    ConnectorStore,
    Record,
    StoreError,
    new_uid,
)
from servonaut.connectors.rules import ORIGIN_FOLDER
from servonaut.connectors.text import outside_text
from servonaut.connectors.titles import title_problem
from servonaut.providers.contract import CONTRACT_VERSION, check_listing

if TYPE_CHECKING:  # every start reads this module; the suite is loaded when used
    from servonaut.connectors.suite.project import Project

logger = logging.getLogger(__name__)

_OK, _FAILED, _NOT_RUN = 0, 1, 2
_SHOWN = 200  # characters of one text from a connector
# Problems whose sentences ``list`` prints with the connector itself.
_SAID_ABOVE = (
    "connector_blocked", "connector_not_listed", "connector_unchecked",
    "connector_warned",
)

_TRUST = """\
This connector is a program written by someone else. Servonaut has not reviewed this copy.

What it gets from Servonaut:
  - the settings you enter for it, and nothing from your other accounts
  - a folder of its own for its files
  - your proxy and certificate settings (a proxy address with a user name or password only
    when the saved account allows it)

What Servonaut does not do:
  - It does not separate the connector from your other files and programs. It runs as you,
    like any program you start. It can read and change the files you can, including your
    SSH keys and Servonaut's own files, use your network, and talk to programs you run.
  - It does not limit which addresses the connector contacts. The addresses it names are
    what it says it uses.
  - It does not check the servers the connector lists. A connector decides the address and
    the user name that Servonaut connects to. Keep host key checking on.

Continue only if you trust the author and the source."""

class _Refused(Exception):
    """What the command can't do, in words for the user."""


_MARKET = ("search", "info", "install", "update", "verify")


def add_market_parsers(actions: argparse._SubParsersAction) -> None:
    """Their arguments only: the marketplace is loaded when one of them runs.

    While it is not open they are left out of the help: typed by hand they
    still say so.
    """
    def command(name: str, text: str) -> argparse.ArgumentParser:
        # No key pinned yet: nothing can be fetched, installed or checked.
        listed = {"help": text} if trust_root.RECOVERY_KEYS else {}
        return actions.add_parser(name, **listed)

    search = command("search", "Look through the list of connectors.")
    search.add_argument("words", nargs="?", default="", help="What to look for.")
    info = command("info", "Show what a connector is and may do.")
    info.add_argument("connector", help="Its name, as `connector search` shows it.")
    install = command("install", "Install a connector from the list.")
    install.add_argument("connector")
    install.add_argument(
        "--reinstall", action="store_true", help="Install the same version again.",
    )
    update = command("update", "Update connectors from the list.")
    update.add_argument("connector", nargs="?", help="Default: every one.")
    update.add_argument("--check", action="store_true", help="Only show what is newer.")
    verify = command("verify", "Check the files of an installed connector.")
    verify.add_argument("connector")


def add_connector_parser(subparsers: argparse._SubParsersAction) -> None:
    """Register ``servonaut connector``."""
    connector = subparsers.add_parser(
        "connector", help="Write, test and add connectors.",
        description="A connector lets Servonaut work with the servers of one more provider.",
    )
    connector.set_defaults(connector_parser=connector)
    actions = connector.add_subparsers(dest="connector_command", metavar="COMMAND")

    _add_new_parser(actions)
    _add_test_parser(actions)
    _add_build_parser(actions)

    run = actions.add_parser("run", help="Start a connector from a folder and check it.")
    run.add_argument("folder", help="The connector's project folder.")
    run.add_argument(
        "--python",
        help="The Python the connector is installed into. Default: the folder's .venv.",
    )
    values = run.add_mutually_exclusive_group()
    values.add_argument("--account", help="Use the settings of this saved account.")
    values.add_argument(
        "--set", action="append", default=[], metavar="KEY=VALUE", dest="values",
        help="A setting. A secret is asked for, or given as $NAME or file:/path.",
    )
    run.add_argument("--keep", action="store_true", help="Add the connector to Servonaut.")
    run.add_argument("--label", help="Name of the account saved with --keep.")

    add_market_parsers(actions)

    listing = actions.add_parser("list", help="Show the added connectors.")
    listing.add_argument("--json", action="store_true", help="Print the result as JSON.")

    _add_account_parser(actions)

    remove = actions.add_parser("remove", help="Remove a connector.")
    remove.add_argument("family", help="The connector's name, as `connector list` shows it.")
    remove.add_argument("--keep-settings", action="store_true", help="Keep its accounts.")
    remove.add_argument("--yes", action="store_true", help="Do not ask for confirmation.")


def _add_build_parser(actions: argparse._SubParsersAction) -> None:
    command = actions.add_parser("build", help="Pack a connector and print its hashes.")
    command.add_argument("folder", nargs="?", default=".", help="The project folder.")
    command.add_argument("--out", help="Where the wheel goes. Default: the project's dist.")


def _add_test_parser(actions: argparse._SubParsersAction) -> None:
    test = actions.add_parser(
        "test", help="Check a connector against its stand-in for the provider.",
    )
    test.add_argument("folder", nargs="?", default=".", help="The project folder.")
    test.add_argument(
        "--python",
        help="The Python the connector is installed into. Default: the folder's .venv.",
    )
    test.add_argument(
        "--only", action="append", default=[], metavar="CHECK", help="Run this check only.",
    )
    test.add_argument(
        "--explain", nargs="?", const="", metavar="CHECK",
        help="Say what a check is about; without a name, list them all.",
    )
    test.add_argument(
        "--live", action="store_true",
        help="Run the checks that only read, against the real provider.",
    )
    test.add_argument("--account", help="With --live: a saved account's name.")
    test.add_argument(
        "--set", action="append", default=[], metavar="KEY=VALUE", dest="values",
        help="With --live: a setting of an account that is not saved.",
    )
    test.add_argument(
        "--expect-servers", type=int, metavar="N",
        help="With --live: how many servers the account has.",
    )
    test.add_argument(
        "--try-wrong-credential", action="store_true",
        help="With --live: also sign in once with a wrong secret.",
    )
    test.set_defaults(label=None)
    test.add_argument("--json", action="store_true", help="Print the result as JSON.")


def _add_new_parser(actions: argparse._SubParsersAction) -> None:
    command = actions.add_parser("new", help="Make the project of a new connector.")
    command.add_argument("family", help="The connector's name, like acme-cloud.")
    command.add_argument("--folder", help="Default: ./servonaut-<name>.")
    for question in QUESTIONS:
        command.add_argument(question.option, dest=question.key, help=question.short or question.text)
    command.add_argument(
        "--source", metavar="ADDRESS", help="Where the source code is.",
    )
    command.add_argument(
        "--helper", metavar="PATH_OR_ADDRESS",
        help="Take servonaut-connector from here instead of PyPI.",
    )
    command.add_argument("--yes", action="store_true", help="Take the defaults.")


def _add_account_parser(actions: argparse._SubParsersAction) -> None:
    account = actions.add_parser("account", help="Add or remove a connector's account.")
    verbs = account.add_subparsers(dest="account_command")
    add = verbs.add_parser("add", help="Add an account; asks for what it needs.")
    add.add_argument("family", help="The connector's name, as `connector list` shows it.")
    add.add_argument("--label", help="Name of the account. Default: the connector's name.")
    remove = verbs.add_parser("remove", help="Remove an account.")
    remove.add_argument("family")
    remove.add_argument("label")
    remove.add_argument("--yes", action="store_true", help="Do not ask for confirmation.")


def handle_connector_command(args: argparse.Namespace) -> int:
    if args.connector_command == "new":
        return _new(args)  # reads neither the config nor any secret
    if args.connector_command == "build":
        return _build(args)  # reads neither the config nor any secret
    if args.connector_command == "test":
        return _test(args)  # reads neither the config nor any secret
    handlers = {"run": _run, "list": _list, "remove": _remove, "account": _account_command}
    handler = handlers.get(args.connector_command)
    if args.connector_command in _MARKET:
        from servonaut.cli import connector_market

        handler = connector_market.handle
    if handler is None:
        args.connector_parser.print_help(sys.stderr)
        return 2
    from servonaut.connectors.suite.project import ProjectError

    manager = ConfigManager(Path(args.config) if getattr(args, "config", None) else None)
    # ``run`` starts a connector in a temporary folder, which has to go with it.
    stops = _stops_like_ctrl_c() if handler is _run else nullcontext()
    try:
        with stops:
            return handler(args, manager)
    except (_Refused, ProjectError, StoreError, ManifestError, LaunchError) as exc:
        print(f"Error: {outside_text(str(exc), 4 * _SHOWN)}", file=sys.stderr)
        return _FAILED
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. Nothing more was changed.", file=sys.stderr)
        return _FAILED
    finally:
        registration.shutdown()


@contextmanager
def _stops_like_ctrl_c() -> Iterator[None]:
    """A kill signal ends the run as Ctrl+C does, so that nothing is left behind."""
    def stop(_number: int, frame: Any) -> None:
        ctrl_c = signal.getsignal(signal.SIGINT)
        if callable(ctrl_c):
            ctrl_c(signal.SIGINT, frame)
        else:  # started in the background, where Ctrl+C is ignored
            raise KeyboardInterrupt

    before = signal.signal(signal.SIGTERM, stop)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, before or signal.SIG_DFL)


def _store(limits: HostLimits) -> ConnectorStore:
    return accounts.connector_store(limits)


def _clean(value: object) -> str:
    return outside_text(value, _SHOWN)


# -- new -------------------------------------------------------------------------


def _new(args: argparse.Namespace) -> int:
    folder = Path(args.folder or f"servonaut-{args.family}").expanduser()
    given = {question.key: getattr(args, question.key) for question in QUESTIONS}
    ask = input if sys.stdin.isatty() and not args.yes else None
    try:
        # A name or folder that can't be used is said before the questions.
        problem = family_problem(args.family)
        if problem:
            raise NewError(problem)
        check_folder(folder)
        helper = helper_requirement(args.helper)
        source = None if args.source is None else source_address(args.source)
        found = answers(args.family, given, yes=args.yes, ask=ask, tell=print)
        if source:
            found["source"] = source
        write_project(folder, project_files(found, helper))
    except NewError as exc:
        print(f"Error: {outside_text(str(exc), 4 * _SHOWN)}", file=sys.stderr)
        for line in exc.lines:
            print(f"  {outside_text(line, 4 * _SHOWN)}", file=sys.stderr)
        return _NOT_RUN
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. Nothing was made.", file=sys.stderr)
        return _NOT_RUN
    print(f"Made {_clean(str(folder))}. AGENTS.md in it says how to build the connector.")
    print("Next:")
    for command in next_commands(folder):
        print(f"  {command}")
    if args.helper is not None:
        _say_helper(helper)
    return _OK


def _say_helper(written: str) -> None:
    print(
        f"\nWritten into pyproject.toml: {_clean(written)}\n"
        "Others can't install that, and your folder names are in it. Before you "
        f"publish, put {helper_requirement()} there instead and remove "
        "[tool.hatch.metadata]."
    )


# -- build -----------------------------------------------------------------------


def _build(args: argparse.Namespace) -> int:
    from servonaut.connectors.kit.build import BuildError, build
    from servonaut.connectors.packer import PackError
    from servonaut.connectors.suite.project import ProjectError

    try:
        built = build(
            Path(args.folder).expanduser().resolve(),
            Path(args.out).expanduser() if args.out else None,
        )
    except (BuildError, PackError, ProjectError, ManifestError, OSError) as exc:
        print(f"Error: {outside_text(str(exc), 4 * _SHOWN)}", file=sys.stderr)
        return _FAILED
    if built.made_lock:
        print("Wrote an empty requirements.lock: the project has no dependencies. Commit it.")
    for warning in built.warnings:
        print(f"Warning: {outside_text(warning, 4 * _SHOWN)}", file=sys.stderr)
    print(f"Packed {_clean(str(built.wheel))} ({built.size} bytes).")
    print("\nThe submission file:\n")
    print(built.submission, end="")
    return _OK


# -- test ------------------------------------------------------------------------


def _say_unknown(name: str, names: List[str]) -> None:
    near = difflib.get_close_matches(name, names, n=3)
    hint = f" Did you mean {', '.join(near)}?" if near else ""
    print(
        f"Error: there is no check {_clean(name)}.{hint} "
        "`servonaut connector test --explain` lists them all.", file=sys.stderr,
    )


def _explain(name: str, checks: Sequence[Any], find_check: Callable) -> None:
    if not name:
        width = max(len(check.name) for check in checks)
        for check in checks:
            print(f"{check.name:<{width}}  {check.catches}")
        return
    check = find_check(name)
    print(f"{check.name}\nCatches: {check.catches}\nWhy: {check.why}\nDo: {check.fix}")


@contextmanager
def _progress(shown: bool) -> Iterator[Optional[Callable[[int, int, str], None]]]:
    """One line on standard error saying which check runs; cleared at the end."""
    if not shown:
        yield None
        return
    # The line is rewritten with a carriage return, which the CLI's guard would
    # print as text. Only the app's own check names go through here.
    from servonaut.utils.terminal_output import unprotected  # loads textual

    terminal = unprotected(sys.stderr)
    width = 0

    def tell(number: int, total: int, name: str) -> None:
        nonlocal width
        text = f"{number} of {total}  {name}"
        width = max(width, len(text))
        print(f"\r{text:<{width}}", end="", file=terminal, flush=True)

    try:
        yield tell
    finally:
        if width:
            print(f"\r{'':<{width}}\r", end="", file=terminal, flush=True)


def _test(args: argparse.Namespace) -> int:
    # Imported here: the checks load ``mcp``, which every start must not need.
    from servonaut.connectors.suite.project import ProjectError
    from servonaut.connectors.suite.runner import CHECKS, find_check, run_checks

    for name in [*args.only, *([args.explain] if args.explain else [])]:
        if find_check(name) is None:
            _say_unknown(name, [check.name for check in CHECKS])
            return _NOT_RUN
    given = args.account or args.values or args.expect_servers is not None
    if not args.live and (given or args.try_wrong_credential):
        print("Error: --account, --set, --expect-servers and --try-wrong-credential "
              "go with --live.", file=sys.stderr)
        return _NOT_RUN
    if args.explain is not None:
        _explain(args.explain, CHECKS, find_check)
        return _OK
    try:
        folder = Path(args.folder).expanduser().resolve()
        shown = sys.stderr.isatty() and not args.json
        with _stops_like_ctrl_c(), _progress(shown) as progress:
            if args.live:
                report = _test_live(args, folder, progress)
            else:
                report = asyncio.run(
                    run_checks(folder, args.python, args.only, progress=progress),
                )
    except (_Refused, ProjectError, StoreError, ManifestError, LaunchError) as exc:
        print(f"Error: {outside_text(str(exc), 4 * _SHOWN)}", file=sys.stderr)
        return _NOT_RUN
    except KeyboardInterrupt:
        print("\nStopped. Nothing was changed.", file=sys.stderr)
        return _NOT_RUN
    if args.json:
        print(json.dumps(report.data(), indent=2))
    # The JSON of a real account leaves the messages out; the person still reads them.
    if not args.json or args.live:
        for line in report.lines():
            print(line, file=sys.stderr if args.json else sys.stdout)
    return report.exit_code


def _test_live(args: argparse.Namespace, folder: Path, progress: Optional[Callable]) -> Any:
    """``--live``: the only test that reads the user's config, for the account."""
    from servonaut.connectors.suite.bench import default_limits
    from servonaut.connectors.suite.project import find_project
    from servonaut.connectors.suite.runner import run_live

    config = ConfigManager().get()
    limits = default_limits()
    project = find_project(folder)
    manifest, record = _from_folder(project, args.python, limits)
    if args.account:
        _check_publisher(_store(limits), manifest)
    account = _account(args, config, manifest)
    if args.account:
        _confirm_account_use(_store(limits).record(manifest.family), record, account.label)
    # Windows keeps a folder while a process that is just ending still uses it.
    with tempfile.TemporaryDirectory(
        prefix="servonaut-connector-", ignore_cleanup_errors=True,
    ) as home:
        (Path(home) / "tmp").mkdir()
        # Proxy settings are the user's: the provider may be reachable only so.
        spec = build_spec(
            record, manifest, account, limits_from(config), os.environ, Path(home),
        )
        return asyncio.run(run_live(
            project, spec, args.only, args.expect_servers, args.try_wrong_credential,
            progress=progress,
        ))


def _from_folder(
    project: Project, python: Optional[str], limits: HostLimits,
) -> Tuple[Manifest, Record]:
    """The manifest and record of a folder that may be run."""
    from servonaut.connectors.suite.project import (
        check_python_version,
        find_interpreter,
        new_record,
    )

    manifest = load_manifest(project.manifest_path)
    if manifest.contract != CONTRACT_VERSION:
        raise _Refused(f"{manifest.title} needs a newer version of Servonaut.")
    refused = title_problem(manifest.title)
    if refused:
        raise _Refused(f"{refused} Give it another title in connector.toml.")
    interpreter = find_interpreter(python, project.root)
    check_python_version(interpreter, manifest, limits)
    return manifest, new_record(project.package, interpreter, manifest)


# -- run -------------------------------------------------------------------------


def _run(args: argparse.Namespace, manager: ConfigManager) -> int:
    from servonaut.connectors.suite.project import find_project

    config = manager.get()
    limits = limits_from(config)
    project = find_project(Path(args.folder).expanduser().resolve())
    if args.keep:
        _check_may_keep()
    manifest, record = _from_folder(project, args.python, limits)
    if args.keep or args.account:
        _check_publisher(_store(limits), manifest)
    account = _account(args, config, manifest)
    if args.account:
        _confirm_account_use(_store(limits).record(manifest.family), record, account.label)
    elif args.keep:
        _check_label(config, manifest.family, account)
    # Windows keeps a folder while a process that is just ending still uses it.
    with tempfile.TemporaryDirectory(
        prefix="servonaut-connector-", ignore_cleanup_errors=True,
    ) as home:
        (Path(home) / "tmp").mkdir()
        spec = build_spec(record, manifest, account, limits, os.environ, Path(home))
        clean = _check(project, spec, limits)
    if args.keep:
        if clean is None:
            raise _Refused("The connector did not work, so it was not added.")
        _keep(args, manager, record, None if args.account else account)
        return _OK  # added, which is what was asked for; the findings are shown
    return _OK if clean else _FAILED


def _section(config: AppConfig, family: str) -> Optional[ConnectorProviderConfig]:
    sections = config.connectors.providers
    return next((item for item in sections if item.family == family), None)


def _account(
    args: argparse.Namespace, config: AppConfig, manifest: Manifest,
) -> ConnectorAccount:
    """The saved account named by ``--account``, or one made from ``--set``."""
    if args.account:
        section = _section(config, manifest.family)
        for account in section.accounts if section else []:
            if account.label.lower() == args.account.lower():
                return account
        raise _Refused(f"There is no account {args.account!r} of {manifest.title}.")
    account = ConnectorAccount(uid=new_uid(), label=args.label or manifest.family)
    settings = {setting.key: setting for setting in manifest.settings}
    for given in args.values:
        key, separator, value = given.partition("=")
        if not separator or key not in settings:
            names = ", ".join(settings) or "none"
            raise _Refused(f"--set takes KEY=VALUE; the settings here are: {names}.")
        _put(account, settings[key], value)
    _ask_secrets(account, manifest)
    return account


def _put(account: ConnectorAccount, setting: Setting, value: str) -> None:
    if setting.kind == "secret":
        if not (value.startswith("$") or value.startswith("file:")):
            raise _Refused(
                f"Don't put the secret {setting.key!r} on the command line: leave it "
                "out to be asked for it, or give $NAME or file:/path."
            )
        _check_reference(setting, value)
        account.secrets[setting.key] = value
    elif setting.kind == "file":
        account.paths[setting.key] = value
    elif setting.kind == "list":
        account.settings.setdefault(setting.key, []).append(value)
    elif setting.kind == "bool":
        if value not in ("true", "false"):
            raise _Refused(f"{setting.key} is true or false.")
        account.settings[setting.key] = value == "true"
    elif setting.kind == "url" and not rules.is_url(value):
        raise _Refused(
            f"{_clean(setting.label)}: enter an address that starts with https:// or "
            "http://. Nothing was saved."
        )
    else:
        account.settings[setting.key] = value


SECRET_HINT = (
    "Instead of a secret you can enter $NAME (an environment variable) or "
    "file:/path/to/it. The secret itself then does not stand in your settings file."
)


def _check_reference(setting: Setting, value: str) -> None:
    """Refuse a secret that would be read as a reference that leads nowhere."""
    if not is_secret_ref(value):
        return
    try:
        resolved = resolve_secret(value, warn_unreadable=False)
    except (ValueError, RuntimeError):  # a binary file, an unknown ``~user``
        resolved = ""
    if not resolved:
        raise _Refused(
            f"{_clean(setting.label)}: a value that starts with $ or file: is read as "
            "a variable or a file, and this one has no value. If your secret really "
            "starts this way, save it in a file and enter file:/path/to/it."
        )


def _ask_secrets(account: ConnectorAccount, manifest: Manifest) -> None:
    hinted = False
    for setting in manifest.settings:
        if setting.kind != "secret" or not setting.required or setting.key in account.secrets:
            continue
        if not sys.stdin.isatty():
            raise _Refused(f"Give the secret {setting.key!r} as --set {setting.key}=$NAME.")
        if not hinted:
            print(SECRET_HINT)
            hinted = True
        value = read_hidden(f"{_clean(setting.label)}: ")
        _check_reference(setting, value)
        account.secrets[setting.key] = value


def _check(project: Project, spec: LaunchSpec, limits: HostLimits) -> Optional[bool]:
    """Start it once, run the checks that need no stand-in and print what it did.

    Returns:
        None when it did not work, False when it works but breaks the contract
        somewhere, True when nothing was found.
    """
    # Imported here: these load ``mcp``, which every start must not need.
    from servonaut.connectors.process import stderr_tail
    from servonaut.connectors.suite.bench import CouldNotRun
    from servonaut.connectors.suite.runner import run_for_account

    try:
        visit, results = asyncio.run(run_for_account(project, spec, limits))
    except CouldNotRun as exc:
        raise _Refused(str(exc)) from None
    manifest = spec.manifest
    print(f"{manifest.title} {registration.UNREVIEWED}, {manifest.id} {manifest.version}")
    # The spec's hosts: an address the user gave stands where the manifest has ``{key}``.
    hosts = ", ".join(_clean(host) for host in spec.hosts) or "no address"
    print(f"Contacts, by its own account: {hosts}")
    for notice in spec.notices:
        print(f"Note: {notice}")
    if visit.described is not None:
        print("Can: " + ", ".join(sorted(manifest.capabilities)))
    if visit.listed is not None and visit.listed.listing is not None:
        _print_listing(spec.family, visit.listed.listing)
    _print_timings(visit, limits)
    for line in stderr_tail(visit.info, limits.transport, spec.secrets):
        print(f"  it wrote: {line}")
    failure = visit.failure or (str(visit.error) if visit.error else "")
    if failure:
        print(f"Failed: {_clean(failure)}")
        return None
    findings = [
        line for item in results if item.status == "failed"
        for line in item.message.split("\n")
    ]
    for finding in findings:
        print(f"Contract finding: {_clean(finding)}")
    print("No findings." if not findings else f"Findings: {len(findings)}.")
    return not findings


def _print_listing(family: str, listing: Any) -> None:
    """Print the servers and problems."""
    checked, rejected = check_listing(family, listing)
    print(f"Servers: {len(checked.servers)}")
    if not checked.complete:
        print(
            'Incomplete: a page did not say "complete": true, so the app shows these '
            "servers but does not save them."
        )
    for server in checked.servers:
        address = server.public_ip or server.private_ip or server.hostname or "-"
        print("  " + "  ".join(
            _clean(value) for value in (server.id, server.name, server.state, address)
        ))
    for problem in checked.problems:
        if problem not in rejected:
            print(f"Problem ({problem.code.value}): {_clean(problem.message)}")


def _print_timings(visit: Any, limits: HostLimits) -> None:
    started = visit.start_seconds
    if started is None:
        print(f"Took {visit.seconds:.1f} s.")
        return
    print(f"Started in {started:.1f} s, {visit.seconds:.1f} s in all.")
    if started > limits.slow_start_warning_seconds:
        print(
            "Warning: it starts slowly. A command that looks a server up may give up "
            "before it is ready."
        )


# -- run --keep ------------------------------------------------------------------


def _check_may_keep() -> None:
    """Before anything runs: someone can answer."""
    if not sys.stdin.isatty():
        raise _Refused(
            "Adding a connector needs your answer at a terminal. Run this there, or "
            "leave out --keep to only try the connector."
        )


def _check_publisher(store: ConnectorStore, manifest: Manifest) -> None:
    """Another publisher's connector gets neither the family nor its settings."""
    added = store.record(manifest.family)
    if added is not None and added.origin != ORIGIN_FOLDER:
        raise _Refused(
            f"{added.id} is installed from Servonaut's list, and a folder can't take its "
            f"place. Run `servonaut connector remove {manifest.family}` first."
        )
    if added is not None and added.id != manifest.id:
        raise _Refused(
            f"A connector named {manifest.family!r} is already added: {added.id}. Run "
            f"`servonaut connector remove {manifest.family}` first."
        )


def _answer(question: str) -> str:
    """The line typed as the answer; the end of input stops the command."""
    line = read_line(question)
    if not line:
        raise EOFError
    return line.rstrip("\r\n")


def _typed_name(family: str) -> str:
    return _answer(f"Type the connector's name ({family}) to continue: ")


def _confirm_account_use(added: Optional[Record], record: Record, label: str) -> None:
    """Saved settings go to what was not added only when the user says so.

    The folder as it was added runs without a question.
    """
    changes = _replaced(added, record)
    if added is not None and not changes:
        return
    if added is None:
        print(f"No connector named {record.family!r} is added, but accounts are saved for it.")
    for line in changes:
        print(line)
    print(
        f"The folder {outside_text(record.path, 4 * _SHOWN)} gets the settings saved "
        f"for the account {_clean(label)}."
    )
    if not sys.stdin.isatty():
        raise _Refused("That needs your answer at a terminal. Nothing was run.")
    if _typed_name(record.family) != record.family:
        raise _Refused("The name does not match. Nothing was run.")


def _check_label(config: AppConfig, family: str, account: ConnectorAccount) -> None:
    """Before anything runs: the account could be saved under this name."""
    others = [item for item in config.connectors.providers if item.family != family]
    section = _section(config, family)
    kept = [
        item for item in (section.accounts if section else [])
        if item.label.lower() != account.label.lower()
    ]
    added = ConnectorProviderConfig(family=family, accounts=[*kept, account])
    trial = replace(config, connectors=replace(config.connectors, providers=[*others, added]))
    problem = connector_account_problems(trial).get((family, len(kept)))
    if problem:
        raise _Refused(f"{problem}. Choose another with --label.")


def _keep(
    args: argparse.Namespace, manager: ConfigManager, record: Record,
    account: Optional[ConnectorAccount],
) -> None:
    print()
    print(_TRUST)
    config = manager.get()
    store = _store(limits_from(config))
    for line in _replaced(store.record(record.family), record):
        print(line)
    section = _section(config, record.family)
    if section and section.accounts:
        labels = ", ".join(_clean(item.label) for item in section.accounts)
        print(f"It gets the settings saved for these accounts: {labels}")
        if account and account.label.lower() in {item.label.lower() for item in section.accounts}:
            print(f"The settings saved for {_clean(account.label)} are replaced by the ones given now.")
    if _typed_name(record.family) != record.family:
        raise _Refused("The name does not match. Nothing was saved.")
    manager.load()  # the question may have been open for a long time
    store.add(record)
    if account is not None:
        _save_account(manager, record.family, account)
    print(f"Added {record.title} {registration.UNREVIEWED}.")
    for problem in registration.sync(manager.get()):
        if problem.family == record.family:
            print(f"But it can't be used yet: {outside_text(problem.message, 4 * _SHOWN)}")


def _replaced(added: Optional[Record], record: Record) -> List[str]:
    """What is run differently from the connector that is already added."""
    if added is None:
        return []
    changes = [
        f"  {name}: {outside_text(old, 4 * _SHOWN)} -> {outside_text(new, 4 * _SHOWN)}"
        for name, old, new in (
            ("folder", added.path, record.path),
            ("Python", added.python, record.python),
            ("module", added.module, record.module),
        )
        if old != new
    ]
    return ["", "This changes what is run:", *changes] if changes else []


def _save_account(manager: ConfigManager, family: str, account: ConnectorAccount) -> None:
    config = manager.get()
    section = _section(config, family)
    if section is None:
        section = ConnectorProviderConfig(family=family)
        config.connectors.providers.append(section)
    for index, existing in enumerate(section.accounts):
        if existing.label.lower() == account.label.lower():
            account.uid = existing.uid or account.uid  # keeps its folder
            section.accounts[index] = account
            break
    else:
        section.accounts.append(account)
    manager.save(config)


# -- list ------------------------------------------------------------------------


def _list(args: argparse.Namespace, manager: ConfigManager) -> int:
    report = _listed(manager.get())
    if args.json:
        print(json.dumps(report, indent=2))
        return _OK
    if not report["connectors"] and not report["problems"]:
        print("No connector is added.")
    for item in report["connectors"]:
        _print_connector(item)
    for problem in report["problems"]:
        if problem["code"] in _SAID_ABOVE:
            continue
        logger.info("connector list: %s %s", problem["family"] or "-", problem["code"])
        about = f"{problem['family']}: " if problem["family"] else ""
        print(f"{about}{problem['message']}")
    for hidden in report["hidden"]:
        print(f"Hidden hand-added server: {hidden['name']} ({hidden['family']})")
    return _OK


def _print_connector(item: Dict[str, Any]) -> None:
    """One connector of ``list`` for a reader: words, not codes."""
    from servonaut.cli import connector_text as text

    from_folder = item["origin"] == ORIGIN_FOLDER
    mark = f" {registration.UNREVIEWED}" if from_folder else ""
    print(f"{item['family']}  {item['title']} {item['version']}{mark}")
    print(f"  {text.files_line(from_folder, item['path'])}")
    for account in item["accounts"]:
        if account["state"] != "ready":
            logger.info("connector list: %s account %s", item["family"], account["state"])
        off = ", also switched off" if account.get("switched_off") else ""
        print(f"  account {account['label']}: {text.account_state(account['state'])}{off}")
    for line in item.get("about", []):
        print(f"  {line}")


def _listed(config: AppConfig) -> Dict[str, Any]:
    problems = registration.sync(config)
    records = _store(limits_from(config)).records()
    problems = [*problems, *_not_added(config, records, {item.family for item in problems})]
    return {
        "connectors": [_listed_connector(config, record) for record in records],
        "problems": [
            {
                "family": _clean(item.family), "code": item.code,
                "message": outside_text(item.message, 4 * _SHOWN),
            }
            for item in problems
        ],
        "hidden": [
            {"name": _clean(item.name), "family": _clean(item.family)}
            for item in config.connectors.hidden_custom_servers
        ],
    }


def _not_added(
    config: AppConfig, records: List[Record], reported: Set[str],
) -> List[registration.RegistrationProblem]:
    """Accounts that are saved for a connector which is not added."""
    added = {record.family for record in records} | reported
    return [
        registration.RegistrationProblem(
            section.family, section.family, "not_added",
            f"Accounts are saved for {section.family!r}, but no connector of that name is "
            f"added. Add it again with {_how_to_add(section.family)}, or drop them with "
            f"`servonaut connector remove {section.family}`.",
        )
        for section in config.connectors.providers
        if section.accounts and section.family not in added
    ]


def _how_to_add(family: str) -> str:
    """The commands that add a connector for *family* again.

    Which way it was added is not kept, so a name the stored list has gets both.
    """
    folder = "`servonaut connector run <folder> --keep`"
    if not (accounts.default_root() / "index").is_dir():
        return folder
    from servonaut.connectors.market import gate
    from servonaut.connectors.market.index_store import IndexStore

    store = IndexStore(accounts.default_root(), gate.reader_settings())
    view = store.browse(int(time.time()))
    listed = [
        f"`servonaut connector install {_clean(item.id)}`"
        for item in (view.connectors if view else ()) if item.family == family
    ]
    if not listed:
        return folder
    return f"{' or '.join(listed)} (from the list) or {folder} (from a folder)"


def _listed_connector(config: AppConfig, record: Record) -> Dict[str, Any]:
    section = _section(config, record.family)
    found = _from_list(record, section) if record.install is not None else {}
    return {
        **found,
        "family": record.family, "title": record.title, "version": record.version,
        "origin": record.origin, "path": _clean(record.path),
        "accounts": [
            _listed_account(config, record.family, account, found.get("verdict"))
            for account in (section.accounts if section else [])
        ],
    }


def _listed_account(
    config: AppConfig, family: str, account: ConnectorAccount, verdict: Optional[str],
) -> Dict[str, Any]:
    state = accounts.account_state(config, family, account.uid)
    listed: Dict[str, Any] = {"label": _clean(account.label), "state": state}
    # What the list says matters more than a switch that can be turned back.
    if state == "switched_off" and verdict in ("blocked", "not_listed"):
        listed.update(state=f"connector_{verdict}", switched_off=True)
    return listed


def _from_list(
    record: Record, section: Optional[ConnectorProviderConfig],
) -> Dict[str, Any]:
    """What the signed list says now of an install from it."""
    from servonaut.cli import connector_text as text
    from servonaut.connectors.market import gate

    verdict = gate.verdict_of(accounts.default_root(), record, int(time.time()))
    return {
        "label": verdict.label, "verdict": verdict.code,
        "about": text.verdict_block(
            verdict.code, title=record.title, version=record.version,
            connector_id=record.id, family=record.family, reason=verdict.reason,
            since=verdict.since, checked_at=verdict.checked_at,
            accounts=[item.label for item in (section.accounts if section else [])],
        ),
    }


# -- account ---------------------------------------------------------------------


def _account_command(args: argparse.Namespace, manager: ConfigManager) -> int:
    from servonaut.cli import connector_account

    return connector_account.handle(args, manager)


# -- remove ----------------------------------------------------------------------


def _remove(args: argparse.Namespace, manager: ConfigManager) -> int:
    from servonaut.connectors.market.service import ConnectorMarket, MarketError

    config = manager.get()
    store = _store(limits_from(config))
    family = args.family
    record = store.record(family)
    known = record is not None or family in store.scan()[1]
    if not known and _section(config, family) is None:
        raise _Refused(f"There is no connector named {family!r}.")
    market = ConnectorMarket(manager)
    try:
        expected = None  # --yes asks nothing, so nothing was shown
        if not args.yes:
            expected = market.removal(family)
            hidden = any(
                item.family == family for item in config.connectors.hidden_custom_servers
            )
            _confirm_removal(family, args.keep_settings, hidden=hidden)
            manager.load()  # as above: not what the file held before the question
        market.remove(family, keep_settings=args.keep_settings, expected=expected)
    except MarketError as exc:
        from servonaut.cli import connector_text as text

        raise _Refused(text.error(
            exc.code, name=family, wanted=family, detail=exc.detail,
            folder=str(accounts.default_root()),
        )) from None
    print(f"Removed {_clean(family)}.")
    if record is not None and record.origin == ORIGIN_FOLDER:
        print(f"The folder {outside_text(record.path, 4 * _SHOWN)} was not touched.")
    return _OK


def _confirm_removal(family: str, keeps_settings: bool, *, hidden: bool) -> None:
    if not sys.stdin.isatty():
        raise _Refused("Add --yes to remove it without being asked.")
    what = "the connector" if keeps_settings else (
        "the connector, its accounts, their cached servers and their private folders"
    )
    print(f"This removes {what}.")
    if hidden and not keeps_settings:
        print("Servers you added by hand and hid for it are listed again.")
    if _typed_name(family) != family:
        raise _Refused("The name does not match. Nothing was removed.")
