"""``servonaut connector account add`` and ``remove``.

``add`` asks for what the connector's manifest declares, starts the connector
once with it and saves the account only when that worked.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
import time

from servonaut.cli.connector import (
    _OK,
    _Refused,
    _check_label,
    _clean,
    _put,
    _save_account,
    _section,
    _store,
)
from servonaut.config.manager import ConfigManager
from servonaut.config.schema import ConnectorAccount
from servonaut.connectors import accounts, registration
from servonaut.connectors.launch import build_spec
from servonaut.connectors.limits import limits_from
from servonaut.connectors.manifest import Manifest, Setting
from servonaut.connectors.store import Record, new_uid, release_problem
from servonaut.connectors.text import outside_text

_USAGE = 2
_MESSAGE_MAX = 800


def handle(args: argparse.Namespace, manager: ConfigManager) -> int:
    handler = {"add": _add, "remove": _remove}.get(args.account_command)
    if handler is None:
        print("Usage: servonaut connector account {add,remove}", file=sys.stderr)
        return _USAGE
    return handler(args, manager)


def _ask_one(account: ConnectorAccount, setting: Setting) -> None:
    """One setting, asked until it is usable or left out."""
    hint = "required" if setting.required else "optional, Enter to leave it out"
    if setting.kind == "bool":
        hint = f"yes or no, {hint}"
    elif setting.kind == "list":
        hint = f"several separated by commas, {hint}"
    elif setting.kind == "choice":
        hint = f"one of {', '.join(map(_clean, setting.choices))}; {hint}"
    if setting.help:
        print(_clean(setting.help))
    prompt = f"{_clean(setting.label)} ({hint}): "
    if setting.kind == "secret":
        value = getpass.getpass(prompt)
        if value:  # typed here, so it may be the secret itself
            account.secrets[setting.key] = value
    else:
        value = input(prompt).strip()
        if value and setting.kind == "bool":
            value = {"yes": "true", "y": "true", "no": "false", "n": "false"}.get(
                value.lower(), value,
            )
        parts = value.split(",") if setting.kind == "list" else [value]
        for part in filter(None, map(str.strip, parts)):
            _put(account, setting, part)
    if setting.required and not value:
        raise _Refused(f"{_clean(setting.label)} is needed. Nothing was saved.")


def _installed(family: str, limits) -> tuple:
    """The record and manifest of a connector that can be started."""
    record = _store(limits).record(family)
    if record is None:
        raise _Refused(
            f"There is no connector named {_clean(family)}. See: servonaut connector list"
        )
    broken = release_problem(record)
    if broken:
        raise _Refused(broken)
    return record, accounts.load_record_manifest(record)


def _check_new(config, family: str, account: ConnectorAccount) -> None:
    section = _section(config, family)
    if any(
        item.label.lower() == account.label.lower()
        for item in (section.accounts if section else [])
    ):
        raise _Refused(
            f"There is already an account named {_clean(account.label)}. Choose another "
            "name with --label, or remove that one first."
        )
    _check_label(config, family, account)


def _verdict(record: Record):
    if record.install is None:
        return None
    from servonaut.connectors.market import gate

    return gate.verdict_of(accounts.default_root(), record, int(time.time()))


def _test(
    record: Record, manifest: Manifest, account: ConnectorAccount, limits,
) -> None:
    """Start the connector once with these settings and list its servers."""
    from servonaut.connectors.host import get_host

    home = _store(limits).private_home(record.family, account.uid)
    spec = build_spec(
        record, manifest, account, limits, os.environ, home, verdict=_verdict(record),
    )
    print("Testing the account…", flush=True)
    report = asyncio.run(get_host(limits).probe(spec))
    if report.error is not None:
        raise _Refused(
            "The account did not work, so it was not saved: "
            f"{outside_text(report.error.message, _MESSAGE_MAX)} Check what you entered "
            "and try again."
        )


def _add(args: argparse.Namespace, manager: ConfigManager) -> int:
    if not sys.stdin.isatty():
        raise _Refused("Adding an account asks questions. Run this command in a terminal.")
    config = manager.get()
    limits = limits_from(config)
    record, manifest = _installed(args.family, limits)
    account = ConnectorAccount(uid=new_uid(), label=args.label or record.family)
    _check_new(config, record.family, account)
    for setting in manifest.settings:
        _ask_one(account, setting)
    try:
        _test(record, manifest, account, limits)
        manager.load()  # the questions may have been open for long
        _check_new(manager.get(), record.family, account)
        _save_account(manager, record.family, account)
    except BaseException:
        _store(limits).remove_home(record.family, account.uid)
        raise
    print(f"Added the account {_clean(account.label)} for {_clean(record.title)}.")
    for problem in registration.sync(manager.get()):
        if problem.family == record.family:
            print(f"Note: {outside_text(problem.message, _MESSAGE_MAX)}")
    return _OK


def _remove(args: argparse.Namespace, manager: ConfigManager) -> int:
    family, label = args.family, args.label

    def found() -> ConnectorAccount:
        section = _section(manager.get(), family)
        for item in section.accounts if section else []:
            if item.label.lower() == label.lower():
                return item
        raise _Refused(f"There is no account {_clean(label)} of {_clean(family)}.")

    name = found().label
    if not args.yes:
        if not sys.stdin.isatty():
            raise _Refused("Add --yes to remove it without being asked.")
        print("This removes the account, its cached servers and its private folder.")
        if input(f"Type the account's name ({_clean(name)}) to continue: ") != name:
            raise _Refused("The name does not match. Nothing was removed.")
        manager.load()  # not what the file held before the question
    account = found()
    config = manager.get()
    before = accounts.account_snapshot(config)
    _section(config, family).accounts.remove(account)
    manager.save(config)
    accounts.forget_unlisted(before, accounts.account_snapshot(config))
    print(f"Removed the account {_clean(name)}.")
    return _OK
