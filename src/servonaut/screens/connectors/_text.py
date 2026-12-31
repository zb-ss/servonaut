"""Every sentence of the Connectors screens.

Each function returns plain text, never markup: whoever shows it wraps it with
:func:`~servonaut.utils.markup.literal`. Whatever comes from the list, a server
or a file is made one plain line before it stands in a sentence.
"""

from __future__ import annotations

import urllib.parse
from datetime import date, datetime
from typing import Callable, Dict, List, Sequence, Tuple

from servonaut.connectors.market import catalog, gate
from servonaut.connectors.market.model import Connector, Release, Version
from servonaut.connectors.market.plan import Difference, Plan
from servonaut.connectors.market.service import ListProblem, MarketError
from servonaut.connectors.text import outside_lines, outside_text
from servonaut.i18n import tr, trc, trn

_SHOWN = 300  # characters of one text from outside
_LOG_FILE = "~/.servonaut/logs/servonaut.log"

_MONTHS = (
    trc("month, short", "Jan"), trc("month, short", "Feb"), trc("month, short", "Mar"),
    trc("month, short", "Apr"), trc("month, short", "May"), trc("month, short", "Jun"),
    trc("month, short", "Jul"), trc("month, short", "Aug"), trc("month, short", "Sep"),
    trc("month, short", "Oct"), trc("month, short", "Nov"), trc("month, short", "Dec"),
)


def clean(value: object) -> str:
    return outside_text(value, _SHOWN)


def sentence(value: object) -> str:
    """A text from outside that ends a sentence of ours."""
    found = clean(value)
    if not found:
        return tr("No reason given.")
    return found if found[-1] in ".!?" else f"{found}."


def day(moment: str) -> str:
    """``20 Jan 2027`` for a time of the list; the text itself if it is none."""
    try:
        found = datetime.strptime(moment[:10], "%Y-%m-%d")
    except ValueError:
        return clean(moment)
    return tr(
        "{day} {month} {year}", day=found.day, month=_MONTHS[found.month - 1], year=found.year,
    )


def today() -> str:
    return day(date.today().isoformat())


def accounts_line(accounts: Sequence[str]) -> str:
    if not accounts:
        return tr("no account yet")
    return trn(
        "{count} account ({labels})", "{count} accounts ({labels})", count=len(accounts),
        labels=", ".join(clean(item) for item in accounts),
    )


# -- labels and marks -------------------------------------------------------------


def label(name: str) -> str:
    words = {
        "official": tr("Official"), "reviewed": tr("Reviewed"),
        "verified": tr("Verified provider"),
    }
    return words.get(name, clean(name))


def label_sentence(name: str) -> str:
    """What was done for a label; it promises no more than that."""
    if name == "reviewed":
        return tr("Its source code was read before this version was listed.")
    return ""


def marks(entry: catalog.Entry, out_of_date: bool) -> List[Tuple[str, str]]:
    """``(words, theme style)`` for what stands beside a connector, at most two."""
    if entry.unreadable:
        return [(tr("× can't be read"), "bold $text-error")]
    if not entry.installed:
        if entry.against == catalog.AGAINST_BLOCKED:
            return [(tr("× blocked"), "bold $text-error")]
        if entry.against == catalog.AGAINST_NEWER_APP:
            return [(
                tr("needs Servonaut {version}", version=clean(entry.min_app_version)),
                "$text-warning",
            )]
        if entry.against:
            return [(tr("can't be installed"), "$text-muted")]
        return [(tr("○ not installed"), "$text-muted")]
    code = entry.verdict.code if entry.verdict else ""
    if code == gate.BLOCKED:
        first = (tr("× blocked · stopped"), "bold $text-error")
    elif code == gate.NOT_LISTED:
        first = (tr("× no longer listed"), "bold $text-error")
    elif code == gate.UNCHECKED:
        first = (tr("not checked, not started"), "$text-warning")
    elif code == gate.WARNED:
        first = (tr("! installed, with a warning"), "$text-warning")
    elif entry.verdict is None:
        first = (tr("✓ added from a folder"), "$text-success")
    else:
        first = (tr("✓ installed"), "$text-success")
    if not entry.newer:
        return [first]
    if out_of_date:
        second = (tr("↑ {version} · updating is off", version=clean(entry.newer)), "$text-muted")
    else:
        second = (tr("↑ update to {version}", version=clean(entry.newer)), "$text-warning")
    return [first, second]


def summary_line(total: int, issued_at: str, accepted_at: str) -> str:
    listed = day(issued_at)
    if not accepted_at:
        checked = ""
    elif day(accepted_at) == today():
        checked = tr("checked today")
    else:
        checked = tr("checked {day}", day=day(accepted_at))
    if checked:
        return trn(
            "{count} connector. List of {listed}, {checked}.",
            "{count} connectors. List of {listed}, {checked}.",
            count=total, listed=listed, checked=checked,
        )
    return trn(
        "{count} connector. List of {listed}.", "{count} connectors. List of {listed}.",
        count=total, listed=listed,
    )


def runs_short() -> str:
    return tr("Runs as you: it can read and change everything your user account can.")


def runs_title() -> str:
    return tr("It runs as you.")


def runs_long() -> str:
    return tr(
        "It can read and change everything your user account can, including your SSH "
        "keys and Servonaut's own files. Servonaut does not separate it from your other "
        "files and programs."
    )


def host_key_note() -> str:
    return tr(
        "It decides which address and user name Servonaut connects to for its servers: "
        "keep host key checking on."
    )


def gets() -> str:
    return tr(
        "the settings you enter for it, a folder of its own for its files, and your "
        "proxy and certificate settings (not a proxy password). Nothing from your other "
        "accounts."
    )


def hosts_note() -> str:
    return tr("Servonaut shows this list. It does not limit which addresses the connector contacts.")


# -- what a version is and may do -------------------------------------------------


def publisher(connector: Connector) -> str:
    found = connector.publisher
    return tr(
        "Published by {name}, {address}.", name=clean(found.name),
        address=clean(found.verified_domain or found.url),
    )


def provenance(connector: Connector, version: Version) -> List[str]:
    release = version.release
    return [
        tr(
            "Source: {source} at commit {commit}", source=clean(connector.source),
            commit=clean(release.source_commit)[:12],
        ),
        tr(
            "Reviewed on {day}. Licence {licence}.", day=day(release.reviewed_at),
            licence=clean(connector.license),
        ),
    ]


def _effect(effect: str) -> str:
    return tr("reads only") if effect == "read" else tr("changes things")


def _power(names: Sequence[str]) -> str:
    """The whole sentence for each combination: nothing is glued from words."""
    start, stop, reboot = (f"power.{name}" in names for name in ("start", "stop", "reboot"))
    return {
        (True, True, True): tr("start, stop and restart servers"),
        (True, True, False): tr("start and stop servers"),
        (True, False, True): tr("start and restart servers"),
        (False, True, True): tr("stop and restart servers"),
        (True, False, False): tr("start servers"),
        (False, True, False): tr("stop servers"),
        (False, False, True): tr("restart servers"),
        (False, False, False): "",
    }[start, stop, reboot]


def abilities(release: Release) -> List[str]:
    found = []
    if "list" in release.capabilities:
        found.append(tr("list your servers at this provider"))
    if "state" in release.capabilities:
        found.append(tr("read a server's state"))
    if power := _power(release.capabilities):
        found.append(power)
    if release.tools:
        named = []
        for tool in release.tools:
            effect = _effect(tool.effect)
            named.append(tr("{name} ({effect})", name=clean(tool.name), effect=effect))
        tools = ", ".join(named)
        found.append(trn(
            "offer {count} extra tool to AI agents: {tools}",
            "offer {count} extra tools to AI agents: {tools}",
            count=len(release.tools), tools=tools,
        ))
    return found


def addresses(release: Release) -> List[str]:
    found = []
    for host in release.hosts:
        entered = next(
            (item for item in release.settings if host == f"{{{item.key}}}"), None,
        )
        found.append(
            clean(host) if entered is None
            else tr("the address you enter as {label}", label=clean(entered.label))
        )
    return found or [trc("no address", "none")]


def _kind(kind: str, required: bool) -> str:
    if required:
        return tr("{kind}, required", kind=clean(kind))
    return tr("{kind}, optional", kind=clean(kind))


def settings(release: Release) -> List[str]:
    return [
        tr("{label} ({kind})", label=clean(item.label), kind=_kind(item.kind, item.required))
        for item in release.settings
    ]


def downloads(plan: Plan, package_index: str, python: str) -> List[str]:
    """What the install fetches, and from where.

    Args:
        python: The version the first install also downloads, "" when it is there.
    """
    release = plan.version.release
    lines = [tr(
        "Installing downloads the connector ({size} KB) from {host} and its packages "
        "from {index}.",
        size=max(1, round(release.wheel_size / 1024)),
        host=clean(urllib.parse.urlsplit(release.wheel_url).hostname),
        index=clean(urllib.parse.urlsplit(package_index).hostname),
    )]
    if python:
        lines.append(first_download(python))
    return lines


def first_download(python: str) -> str:
    return tr(
        "This is the first connector on this computer: it also downloads an installer "
        "and Python {version} from {host}.",
        version=clean(python), host="github.com",  # not-ui: a host name
    )


def plan_notes(plan: Plan) -> List[str]:
    lines = []
    title = clean(plan.connector.title)
    if plan.lower:
        lines.append(tr(
            "This is older than the version you have. {title} {version} is blocked.",
            title=title, version=clean(plan.installed.version),
        ))
    if plan.warning:
        lines.append(tr(
            "The Servonaut registry has a warning about {title} {version}: {reason}",
            title=title, version=clean(plan.version.version), reason=sentence(plan.warning),
        ))
    return lines


def replaces(plan: Plan) -> str:
    """What a replacement of another connector means, "" when nothing is replaced."""
    if plan.question == "other_publisher_installed":
        return tr(
            "This is from another publisher than the connector you have for this "
            "provider ({old}). Only one of them can be installed, so it is replaced. Your "
            "notes, SSH keys and key bindings for these servers stay.",
            old=clean(plan.installed.id),
        )
    if plan.question == "developer_copy_installed":
        return tr(
            "It replaces your developer copy of {title}.", title=clean(plan.connector.title),
        )
    return ""


def notes(value: str) -> List[str]:
    """The author's words about a new version, at most ten plain lines."""
    text = outside_lines(value, 1000, 10)
    return text.split("\n") if text else []


# -- what changes ------------------------------------------------------------------

ADDED, REMOVED, CHANGED = "+", "-", "~"


def change_word(sign: str) -> str:
    return {
        ADDED: trc("in an update", "added"), REMOVED: trc("in an update", "removed"),
        CHANGED: trc("in an update", "changed"),
    }[sign]


def changes(found: Difference) -> List[Tuple[str, str]]:
    """``(sign, sentence)`` for every difference of an update."""
    rows = [
        (ADDED, tr("contacts a new address: {host}", host=clean(h))) for h in found.hosts_added
    ]
    rows += [
        (REMOVED, tr("no longer contacts: {host}", host=clean(h))) for h in found.hosts_gone
    ]
    rows += [
        (ADDED, tr("new ability: {name}", name=clean(c))) for c in found.capabilities_added
    ]
    rows += [
        (REMOVED, tr("no longer: {name}", name=clean(c))) for c in found.capabilities_gone
    ]
    rows += [
        (ADDED, tr(
            "new extra tool for AI agents: {name} ({effect})", name=clean(name),
            effect=_effect(effect),
        ))
        for name, effect in found.tools_added
    ]
    rows += [(REMOVED, tr("tool gone: {name}", name=clean(name))) for name in found.tools_gone]
    rows += [
        (CHANGED, tr(
            "the tool {name} was “{old}” and is now “{new}”", name=clean(name),
            old=_effect(old), new=_effect(new),
        ))
        for name, old, new in found.tools_changed
    ]
    for _key, title, kind, required in found.settings_added:
        if required:
            text = tr(
                "new setting: {label} ({kind}, required). Your accounts won't work until "
                "you enter it.", label=clean(title), kind=clean(kind),
            )
        else:
            text = tr(
                "new setting: {label} ({kind}, optional)", label=clean(title), kind=clean(kind),
            )
        rows.append((ADDED, text))
    rows += [
        (REMOVED, tr("setting gone: {label}", label=clean(title)))
        for _key, title in found.settings_gone
    ]
    rows += [
        (CHANGED, tr(
            "the setting {label} is now {kind}", label=clean(title), kind=_kind(kind, required),
        ))
        for _key, title, _old, kind, _was, required in found.settings_changed
    ]
    if found.label:
        rows.append((CHANGED, tr(
            "its label was {old} and is now {new}", old=label(found.label[0]),
            new=label(found.label[1]),
        )))
    return rows


def carried_over(accounts: Sequence[str], old: str, new: str) -> List[str]:
    lines = []
    if accounts:
        lines.append(trn(
            "Your account ({labels}) and its saved settings are passed to the new version.",
            "Your {count} accounts ({labels}) and their saved settings are passed to the "
            "new version.",
            count=len(accounts), labels=", ".join(clean(item) for item in accounts),
        ))
    if old != new:
        lines.append(tr(
            "{old} stays in use until {new} is installed and has started.",
            old=clean(old), new=clean(new),
        ))
    return lines


# -- a stopped connector -----------------------------------------------------------


def stopped(entry: catalog.Entry) -> Tuple[str, List[str], List[str]]:
    """``(headline, explanation, what to do)`` for a verdict that says something.

    All empty for a connector that is in order.
    """
    verdict = entry.verdict
    if entry.unreadable:
        return (
            tr("× What is stored about it can't be read"),
            [tr("Remove it and install it again.")], [],
        )
    if verdict is None:
        return "", [], []
    labels = ", ".join(clean(item) for item in entry.accounts)
    credentials = (
        tr("Replace the credentials you gave it. Accounts: {labels}.", labels=labels)
        if labels else tr("Replace the credentials you gave it.")
    )
    kept = tr(
        "Servonaut does not start it any more. Its servers stay in your list as they were "
        "last seen."
    )
    if verdict.code == gate.BLOCKED:
        return (
            tr("× Blocked on {day} and stopped", day=day(verdict.since)),
            [tr(
                "Reason given by the Servonaut registry: {reason}",
                reason=sentence(verdict.reason),
            ), kept],
            [credentials, tr("Update it if a newer version is offered, or remove it.")],
        )
    if verdict.code == gate.NOT_LISTED:
        return (
            tr("× No longer listed, and stopped"),
            [tr(
                "It is not in Servonaut's list of reviewed connectors any more. This "
                "happens when the registry took a version out of its list, or never "
                "published it."
            ), kept],
            [credentials, tr("Remove it and install it again from the list.")],
        )
    if verdict.code == gate.WARNED:
        return (
            tr("! The Servonaut registry has a warning"),
            [sentence(verdict.reason), tr("It keeps running.")], [],
        )
    if verdict.code == gate.UNCHECKED:
        return (
            tr("Not checked, so not started"),
            [clean(verdict.reason), tr(
                "Connectors from the marketplace are not started until the list has been "
                "fetched."
            )], [],
        )
    if verdict.code == gate.UNANSWERED:
        lines = [tr("It could not be checked against a current list. It keeps running.")]
        if verdict.checked_at:
            lines.append(tr("The last list was fetched on {day}.", day=day(verdict.checked_at)))
        return "", lines, []
    return "", [], []


# -- the list could not be fetched -------------------------------------------------


def list_problem(problem: ListProblem) -> Tuple[str, str]:
    """What happened, and what that means on this computer."""
    return _what_happened(problem), _what_stays(problem)


def _what_happened(problem: ListProblem) -> str:
    code, host, keys = problem.code, clean(problem.host), problem.keys_failed
    reason = clean(problem.detail)
    if code == "unreachable":
        if reason:
            return tr("Could not reach {host} ({reason}).", host=host, reason=reason)
        return tr("Could not reach {host}.", host=host)
    if code == "http_error":
        status = reason or trc("an error answer", "no status")
        return tr("{host} answered with an error ({status}).", host=host, status=status)
    if code == "expired":
        return (
            tr("The list of signing keys from {host} has run out.", host=host) if keys
            else tr("The list of connectors from {host} has run out.", host=host)
        )
    if code == "not_yet_valid":
        return tr(
            "The list is dated in the future for this computer. Check this computer's clock."
        )
    if code == "bad_signature":
        return tr("The list from {host} has a signature that does not match. It was not used.", host=host)
    if code == "unknown_key":
        return tr(
            "The list is signed with a key this version of Servonaut does not trust. It "
            "was not used. Update Servonaut."
        )
    if code == "replayed":
        return tr(
            "{host} sent an older list than the one this computer already has. It was not "
            "used.", host=host,
        )
    if code == "conflicting":
        return tr(
            "{host} sent a list that differs from the one with the same number that this "
            "computer already accepted. It was not used.", host=host,
        )
    why = reason or trc("an error", "no reason given")
    fixed: Dict[str, Callable[[], str]] = {
        "unsupported_schema": lambda: tr("The list is in a newer format. Update Servonaut to use it."),
        "no_key_list": lambda: tr(
            "This version of Servonaut needs a newer list of signing keys than this "
            "computer has, and it could not be fetched."
        ),
        "key_list_expired": lambda: tr(
            "The list of signing keys on this computer has run out, and a newer one could "
            "not be fetched."
        ),
        "list_damaged": lambda: tr("The list of connectors on this computer is damaged."),
        "list_unreadable": lambda: tr(
            "The list of connectors on this computer can't be read: {path}. Check that the "
            "file is yours and that you can read it.", path=clean(problem.path),
        ),
        "written_by_newer_version": lambda: tr(
            "The list of connectors on this computer was written by a newer version of "
            "Servonaut. Update Servonaut to use it."
        ),
        "content_encoded": lambda: tr(
            "{host} sent the list in a packed form that was not asked for. It was not "
            "used. A proxy on the way may be the reason.", host=host,
        ),
        "bad_address": lambda: error(MarketError("bad_address"), ""),
        "busy": lambda: tr("Another Servonaut is fetching the list of connectors. Try again in a moment."),
        "store_failed": lambda: tr(
            "The list of connectors could not be saved: {reason}. Check the free space and "
            "the folder {folder}.", reason=why, folder=clean(problem.folder),
        ),
    }
    if code in fixed:
        return fixed[code]()
    return tr("The list from {host} is damaged and was not used.", host=host)


def _what_stays(problem: ListProblem) -> str:
    if problem.expires_at:
        return tr(
            "The list of {accepted} stays in use; it is valid until {expires}.",
            accepted=day(problem.accepted_at), expires=day(problem.expires_at),
        )
    if problem.on_computer:
        return updates_off()
    return tr("This computer has no list of connectors that Servonaut can use.")


def updates_off() -> str:
    return tr(
        "Installing and updating are off until a current list arrives. Installed "
        "connectors keep working, and connectors that were blocked stay blocked."
    )


def run_out(expires_at: str) -> str:
    return tr("The list on this computer ran out on {day}.", day=day(expires_at))


def not_open() -> str:
    return tr("The connector marketplace is not open yet in this version of Servonaut.")


def switched_off() -> str:
    return tr(
        "The connector marketplace is switched off (connectors.market_enabled in your "
        "settings). Installed connectors keep working."
    )


# -- what went wrong ---------------------------------------------------------------


def error(exc: MarketError, name: str, *, app: str = "", folder: str = "") -> str:
    """The sentence for a refusal or a failure of the marketplace.

    Args:
        name: What the person asked for: a title and version, or an id.
    """
    builder = ERRORS[exc.code]
    return builder({
        "name": clean(name), "detail": clean(exc.detail), "app": clean(app),
        "folder": clean(folder), "reason": sentence(exc.detail), "log": _LOG_FILE,
    })


#: One per :data:`~servonaut.connectors.market.service.CODES`.
ERRORS: Dict[str, Callable[[Dict[str, str]], str]] = {
    "list_unusable": lambda v: tr(
        "Nothing can be installed or updated without a current list of connectors. "
        "Refresh the list and try again."
    ),
    "not_found": lambda v: tr("The list has no connector named {name}.", name=v["name"]),
    "ambiguous": lambda v: tr(
        "Several connectors have this name: {detail}.", detail=v["detail"],
    ),
    "no_installable_version": lambda v: tr(
        "No version of {name} in the list can be installed by this version of Servonaut. "
        "Update Servonaut and try again.", name=v["name"],
    ),
    "needs_newer_app": lambda v: tr(
        "{name} needs Servonaut {detail} or newer. You have {app}. Update Servonaut and "
        "try again.", name=v["name"], detail=v["detail"], app=v["app"],
    ),
    "contract_too_old": lambda v: tr(
        "{name} was made for an older kind of Servonaut. Its author has to update it "
        "before it can be installed.", name=v["name"],
    ),
    "blocked": lambda v: tr(
        "{name} is blocked and can't be installed. Reason given by the Servonaut "
        "registry: {reason} Wait for a newer version.", name=v["name"], reason=v["reason"],
    ),
    "family_built_in": lambda v: tr(
        "Servonaut already has this provider built in, so no connector can be installed "
        "for it."
    ),
    "system_unsupported": lambda v: tr(
        "Connectors can't be installed on this system yet: Servonaut has no installer "
        "for it. Use another computer for this provider."
    ),
    "disk_space": lambda v: tr(
        "{name} could not be installed: there is not enough free space. Free some space "
        "in {folder} and try again.", name=v["name"], folder=v["folder"],
    ),
    "no_newer_version": lambda v: tr(
        "{name} is up to date: there is nothing newer to install.", name=v["name"],
    ),
    "settings_unreadable": lambda v: tr(
        "Servonaut's settings file (config.json) can't be read. Nothing was changed. "
        "Correct the file, then try again."
    ),
    "record_unreadable": lambda v: tr(
        "What this computer has stored about {name} can't be read. Remove it and install "
        "it again.", name=v["name"],
    ),
    "unreachable": lambda v: tr(
        "Could not reach the server to download {name}. Check your internet connection "
        "and try again. Nothing was changed.", name=v["name"],
    ),
    "http_error": lambda v: tr(
        "The server answered with an error ({detail}) while {name} was downloaded. Try "
        "again later. Nothing was changed.", detail=v["detail"], name=v["name"],
    ),
    "content_encoded": lambda v: tr(
        "The server sent {name} in a packed form that was not asked for; a proxy on the "
        "way may be the reason. Try again later. Nothing was changed.", name=v["name"],
    ),
    "package_changed": lambda v: tr(
        "The package of {name} is not the listed one: its checksum does not match. "
        "Nothing was installed. If this happens again, report it.", name=v["name"],
    ),
    "package_wrong": lambda v: tr(
        "The package of {name} is not built the way a connector has to be ({detail}). "
        "Nothing was installed. Report it to its publisher.",
        name=v["name"], detail=v["detail"],
    ),
    "needs_newer_python": lambda v: tr(
        "{name} needs a newer Python ({detail}) than this version of Servonaut runs "
        "connectors with. Update Servonaut and try again. Nothing was installed.",
        name=v["name"], detail=v["detail"],
    ),
    "lock_invalid": lambda v: tr(
        "The list of packages of {name} is not usable ({detail}). Nothing was installed. "
        "Report it to its publisher.", name=v["name"], detail=v["detail"],
    ),
    "tool_download_failed": lambda v: tr(
        "{name} could not be installed: the installer or Python could not be downloaded "
        "from github.com. Check your connection and try again. Nothing was changed.",
        name=v["name"],
    ),
    "tool_wrong_file": lambda v: tr(
        "{name} could not be installed: a downloaded installer file is not the expected "
        "one. Try again; if it happens again, report it. Nothing was changed.",
        name=v["name"],
    ),
    "python_failed": lambda v: tr(
        "{name} could not be installed: its Python could not be set up. Nothing was "
        "changed. The details are in the log: {log}", name=v["name"], log=v["log"],
    ),
    "disk_full": lambda v: tr(
        "{name} could not be installed: the disk is full. Nothing was changed. Free some "
        "space in {folder} and try again.", name=v["name"], folder=v["folder"],
    ),
    "store_failed": lambda v: tr(
        "{name} could not be installed: a file could not be read or written ({detail}). "
        "Nothing was changed. Check the free space and the folder {folder}.",
        name=v["name"], detail=v["detail"], folder=v["folder"],
    ),
    "bad_index_address": lambda v: tr(
        "The setting connectors.package_index_url is not an address Servonaut uses. It "
        "needs https. Change it and try again."
    ),
    "install_failed": lambda v: tr(
        "{name} could not be installed: one of its packages could not be fetched or did "
        "not match its checksum. Nothing was changed. The details are in the log: {log}",
        name=v["name"], log=v["log"],
    ),
    "install_timeout": lambda v: tr(
        "{name} could not be installed: it took too long. Nothing was changed. The "
        "details are in the log: {log}", name=v["name"], log=v["log"],
    ),
    "install_stalled": lambda v: tr(
        "{name} could not be installed: it stopped making progress. Nothing was changed. "
        "The details are in the log: {log}", name=v["name"], log=v["log"],
    ),
    "result_wrong": lambda v: tr(
        "{name} could not be installed: what was installed is not what was listed. "
        "Nothing was changed. The details are in the log: {log}",
        name=v["name"], log=v["log"],
    ),
    "cancelled": lambda v: tr("Stopped. Nothing was changed."),
    "busy": lambda v: tr(
        "Another Servonaut is installing or removing a connector right now. Try again "
        "when it has finished."
    ),
    "remove_other_connector": lambda v: tr(
        "Another connector took its place while you were asked. Nothing was removed."
    ),
    "remove_other_version": lambda v: tr(
        "Its version changed while you were asked. Nothing was removed."
    ),
    "remove_reinstalled": lambda v: tr(
        "It was installed again while you were asked. Nothing was removed."
    ),
    "remove_accounts_changed": lambda v: tr(
        "Its accounts changed while you were asked. Nothing was removed."
    ),
    "changed": lambda v: tr(
        "The list or your installed connectors changed while you were answering. Nothing "
        "was changed. Try again."
    ),
    "start_failed": lambda v: tr(
        "{name} was installed but did not start: {reason} Nothing was changed. The "
        "version you have stays in use.", name=v["name"], reason=v["reason"],
    ),
    "connector_blocked": lambda v: tr(
        "{name} was blocked while it was being installed, so it was not installed. "
        "Reason given by the Servonaut registry: {reason}",
        name=v["name"], reason=v["reason"],
    ),
    "connector_not_listed": lambda v: tr(
        "{name} was taken off the list while it was being installed, so it was not "
        "installed.", name=v["name"],
    ),
    "connector_unchecked": lambda v: tr(
        "{reason} Connectors from the marketplace are not started until the list has "
        "been fetched.", reason=v["reason"],
    ),
    "not_installed": lambda v: tr("{name} is not installed.", name=v["name"]),
    "not_from_list": lambda v: tr(
        "{name} was added from a folder, so there is nothing to check it against.",
        name=v["name"],
    ),
    "bad_address": lambda v: tr(
        "SERVONAUT_CONNECTORS_URL is not an address Servonaut uses. It needs https (http "
        "only for this computer). Change or remove it."
    ),
    "disabled": lambda v: switched_off(),
    "not_open": lambda v: not_open(),
}


# -- progress ----------------------------------------------------------------------


def step(name: str, connector: str, python: str) -> str:
    return {
        "download": lambda: tr("Downloading and checking {name}", name=connector),
        "uv": lambda: tr("Preparing the installer"),
        "python": lambda: (
            tr("Preparing Python {version}", version=clean(python)) if python
            else tr("Preparing Python")
        ),
        "environment": lambda: tr("Creating its environment"),
        "packages": lambda: tr("Installing its packages"),
        "bytecode": lambda: tr("Preparing its files"),
        "check": lambda: tr("Checking the result"),
        "activate": lambda: tr("Putting it in place"),
        "start_check": lambda: tr("Starting it once"),
    }[name]()
