"""Every sentence the marketplace commands print, and the blocks they are made of.

Nothing here reads or changes anything. Whatever comes from the list, a server
or a file is made one plain line before it stands in a sentence.
"""

from __future__ import annotations

import urllib.parse
from datetime import datetime
from typing import Iterable, List, Optional, Sequence

from servonaut.connectors.install import releases
from servonaut.connectors.market import catalog, gate
from servonaut.connectors.market.catalog import newest
from servonaut.connectors.market.model import Connector, IndexView, Version
from servonaut.connectors.market.plan import Difference, Plan
from servonaut.connectors.text import outside_lines, outside_text

_SHOWN = 300  # characters of one text from outside

NOT_OPEN = "The connector marketplace is not open yet in this version of Servonaut."
SWITCHED_OFF = (
    "The connector marketplace is switched off (connectors.market_enabled in your "
    "settings). Installed connectors keep working."
)
NO_TERMINAL = (
    "Installing or updating a connector needs a person to read and confirm it. Run "
    "this command in a terminal."
)
NOTHING_CHANGED = "Nothing was changed."
STOPPED = "Stopped. Nothing was changed."
STOPPED_AFTER = "Stopped. What was already installed stays installed."
STOPPING = "Stopping…"
NO_UPDATES = "Every connector from the list is up to date."
# "Up to date" would say the wrong thing about one that may not run.
BLOCKED_NO_UPDATE = (
    "{name} {version} is blocked and has been stopped, and the list offers no version to "
    "replace it. What to do: servonaut connector list"
)
LEFT_THE_LIST = (
    "{name} {version} is not in Servonaut's list of reviewed connectors any more and has "
    "been stopped. What to do: servonaut connector list"
)
NO_INSTALLS = "No connector from the list is installed."
SAME_PERMISSIONS = "This version may do exactly what the one you have may do."
NEEDS_ACCOUNT = (
    "It lists no servers until it has an account. Add one with: "
    "servonaut connector account add {family}"
)
STOP_HINT = (
    "Nothing was changed. To start without the saved accounts, remove the old "
    "connector first: servonaut connector remove {family}"
)


def clean(value: object) -> str:
    return outside_text(value, _SHOWN)


def day(moment: str) -> str:
    """``20 Jan 2027`` for a time of the list; the text itself if it is none."""
    try:
        found = datetime.strptime(moment[:10], "%Y-%m-%d")
    except ValueError:
        return clean(moment)
    return f"{found.day} {found:%b %Y}"


def _label(label: str) -> str:
    return gate.LABEL_WORDS.get(label, clean(label))


# -- search and info -------------------------------------------------------------


def _publisher(connector: Connector) -> str:
    publisher = connector.publisher
    detail = publisher.verified_domain or publisher.url
    return f"{clean(publisher.name)} ({clean(detail)})"


def mark(view: IndexView, connector: Connector, version: Version, app: str) -> str:
    """What stands against installing this version, "" when nothing does."""
    found = catalog.against(view, connector, version, app)
    if found == catalog.AGAINST_BLOCKED:
        return "   blocked"
    if found == catalog.AGAINST_NEWER_APP:
        return f"   needs Servonaut {clean(version.release.min_app_version)} or newer"
    return ""


def search_rows(view: IndexView, found: Sequence[Connector], app: str) -> List[str]:
    lines = []
    for connector in found:
        version = newest(connector)
        number = version.version if version else ""
        against = mark(view, connector, version, app) if version else "   can't be installed"
        lines += [
            f"{clean(connector.id):<30} {clean(connector.title)} {clean(number)}   "
            f"{_label(connector.label)}{against}",
            f"    {clean(connector.summary)}",
            f"    By {_publisher(connector)}. Licence {clean(connector.license)}.",
        ]
    return lines


def search_end(view: IndexView, count: int, wanted: str, total: int, accepted: str) -> str:
    """Args:
        accepted: When the stored list was accepted, "" if not known.
    """
    listed = day(view.issued_at)
    checked = f", checked {day(accepted)}" if accepted else ""
    if not count:
        return (
            f'No connector matches "{clean(wanted)}". The list has {total} '
            f"connector{'' if total == 1 else 's'}: servonaut connector search"
        )
    noun = "connector matches" if count == 1 else "connectors match"
    old = " It has run out; installing is off until a new one arrives." if view.out_of_date else ""
    return (
        f"{count} {noun}. List of {listed}{checked}.{old}\n"
        "Details: servonaut connector info <name from the left column>"
    )


_CAPABILITIES = (("list", "list your servers at this provider"),
                 ("state", "read a server's state"))
_POWER = (("power.start", "start"), ("power.stop", "stop"), ("power.reboot", "restart"))
_EFFECTS = {"read": "reads only"}


def _effect(effect: str) -> str:
    return _EFFECTS.get(effect, "changes things")


def _joined(words: Sequence[str]) -> str:
    return " and ".join([", ".join(words[:-1]), words[-1]] if len(words) > 1 else words)


def _abilities(release) -> List[str]:
    found = [text for name, text in _CAPABILITIES if name in release.capabilities]
    power = [word for name, word in _POWER if name in release.capabilities]
    if power:
        found.append(f"{_joined(power)} servers")
    if release.tools:
        tools = ", ".join(
            f"{clean(tool.name)} ({_effect(tool.effect)})" for tool in release.tools
        )
        noun = "tool" if len(release.tools) == 1 else "tools"
        found.append(f"offer {len(release.tools)} extra {noun} to AI agents: {tools}")
    return found


def _address(host: str, settings) -> str:
    """A host, or the setting a user fills in for one written as ``{key}``."""
    for item in settings:
        if host == f"{{{item.key}}}":
            return f"the address you enter as {clean(item.label)}"
    return clean(host)


def description(connector: Connector, version: Version) -> List[str]:
    """What a connector is and may do: the question before an install, and info."""
    release = version.release
    sentence = gate.LABEL_SENTENCES.get(connector.label, "")
    lines = [
        f"{clean(connector.title)} {clean(version.version)}  ({clean(connector.id)})",
        f"{_label(connector.label)}. {sentence + ' ' if sentence else ''}Published by "
        f"{_publisher(connector)}.",
        f"Source: {clean(connector.source)} at commit {clean(release.source_commit)[:12]}",
        f"Reviewed on {day(release.reviewed_at)}. Licence {clean(connector.license)}.",
        f"About: {clean(connector.summary)}",
        "", "What it can do:",
        *(f"  - {item}" for item in _abilities(release)),
        "", "Addresses it says it contacts:",
        *(f"  {_address(host, release.settings)}" for host in release.hosts or ("none",)),
        "Servonaut shows this list. It does not limit which addresses the connector contacts.",
    ]
    if release.settings:
        lines += ["", "What you will enter for it:"]
        lines += [
            f"  {clean(item.label)} ({clean(item.kind)}, "
            f"{'required' if item.required else 'optional'})"
            for item in release.settings
        ]
    return [*lines, "", *_WHAT_IT_GETS]


_WHAT_IT_GETS = (
    "What it gets from Servonaut: the settings you enter for it, a folder of its own for "
    "its files,",
    "and your proxy and certificate settings (not a proxy password). Nothing from your "
    "other accounts.",
    "",
    "It runs as you. It can read and change everything your user account can, including "
    "your SSH keys",
    "and Servonaut's own files. Servonaut does not separate it from your other files and "
    "programs.",
    "It decides which address and user name Servonaut connects to for its servers: keep "
    "host key checking on.",
)


def downloads(plan: Plan, package_index: str, tools_missing: str) -> List[str]:
    """What the install fetches, and from where.

    Args:
        tools_missing: The Python version the first install also downloads,
            "" when it is already there.
    """
    release = plan.version.release
    host = urllib.parse.urlsplit(release.wheel_url).hostname
    index = urllib.parse.urlsplit(package_index).hostname
    size = max(1, round(release.wheel_size / 1024))
    lines = [
        f"Installing downloads the connector ({size} KB) from {clean(host)} and its "
        f"packages from {clean(index)}."
    ]
    if tools_missing:
        lines.append(
            "This is the first connector on this computer: it also downloads an installer "
            f"and Python {clean(tools_missing)} from github.com."
        )
    return lines


def plan_notes(plan: Plan) -> List[str]:
    """What the user has to know before saying yes."""
    lines = []
    title = clean(plan.connector.title)
    if plan.lower:
        lines.append(
            f"This is older than the version you have. {title} "
            f"{clean(plan.installed.version)} is blocked."
        )
    if plan.warning:
        lines.append(
            f"The Servonaut registry has a warning about {title} "
            f"{clean(plan.version.version)}: {_sentence(plan.warning)}"
        )
    return lines


# -- what changes ----------------------------------------------------------------


def changes(found: Difference) -> List[str]:
    """The difference of an update, one line each, with + - and ~."""
    if found.is_empty:
        return [SAME_PERMISSIONS]
    lines = ["This version differs from the one you have in what it may do:"]
    lines += [f"  + contacts a new address: {clean(h)}" for h in found.hosts_added]
    lines += [f"  - no longer contacts: {clean(h)}" for h in found.hosts_gone]
    lines += [f"  + new ability: {clean(c)}" for c in found.capabilities_added]
    lines += [f"  - no longer: {clean(c)}" for c in found.capabilities_gone]
    lines += [
        f"  + new extra tool for AI agents: {clean(name)} ({_effect(effect)})"
        for name, effect in found.tools_added
    ]
    lines += [f"  - tool gone: {clean(name)}" for name in found.tools_gone]
    lines += [
        f'  ~ the tool {clean(name)} was "{_effect(old)}" and is now "{_effect(new)}"'
        for name, old, new in found.tools_changed
    ]
    lines += [
        f"  + new setting: {clean(label)} ({clean(kind)}, "
        + ("required). Your accounts will not work until you enter it."
           if required else "optional)")
        for _key, label, kind, required in found.settings_added
    ]
    lines += [f"  - setting gone: {clean(label)}" for _key, label in found.settings_gone]
    lines += [
        f"  ~ the setting {clean(label)} is now {clean(kind)}, "
        f"{'required' if required else 'optional'}"
        for _key, label, _old, kind, _was, required in found.settings_changed
    ]
    if found.label:
        lines.append(f"  ~ its label was {_label(found.label[0])} and is now {_label(found.label[1])}")
    return lines


def carried_over(accounts: Sequence[str], old: str, new: str) -> List[str]:
    """What an update does with the saved accounts and the version there is."""
    lines = []
    if accounts:
        labels = ", ".join(clean(item) for item in accounts)
        whose = (
            f"Your account ({labels}) and its saved settings are"
            if len(accounts) == 1
            else f"Your {len(accounts)} accounts ({labels}) and their saved settings are"
        )
        lines.append(f"{whose} passed to the new version.")
    if old != new:
        lines.append(
            f"{clean(old)} stays in use until {clean(new)} is installed and has started."
        )
    return ["", *lines] if lines else []


# -- the questions ---------------------------------------------------------------


def question(name: str, plan: Plan, accounts: Sequence[str]) -> str:
    title, number = clean(plan.connector.title), clean(plan.version.version)
    labels = ", ".join(clean(item) for item in accounts)
    old = plan.installed
    again = old is not None and (old.id, old.version) == (
        plan.connector.id, plan.version.version,
    )
    return {
        "install": f"Install {title}? [y/N] ",
        "update": (
            f"Install {title} {number} again? [y/N] " if again
            else f"Update {title} to {number}? [y/N] "
        ),
        "replace_publisher": (
            f"{title} {number} ({clean(plan.connector.id)}) is from another publisher than "
            f"the connector you have for this provider "
            f"({clean(old.id) if old else ''}). Only one of them can be installed. Your "
            "notes, SSH keys and key bindings for these servers stay.\n"
            f"Replace {clean(old.id) if old else ''} with {clean(plan.connector.id)}? [y/N] "
        ),
        "replace_developer_copy": (
            f"Replace your developer copy of {title} with {clean(plan.connector.id)}? [y/N] "
        ),
        "pass_accounts": (
            f"Pass your saved accounts ({labels}), with their passwords and tokens, to "
            f"{clean(plan.connector.id)}? [y/N] "
        ),
    }[name]


# -- progress --------------------------------------------------------------------

STEPS = {
    "download": "Downloading and checking {name}",
    "uv": "Preparing the installer",
    "python": "Preparing Python",
    "environment": "Creating its environment",
    "packages": "Installing its packages",
    "bytecode": "Preparing its files",
    "check": "Checking the result",
    "activate": "Putting it in place",
    "start_check": "Starting it once",
}


# -- what went wrong -------------------------------------------------------------

_LOG = " The details are in the log: {log}"
_REPORT = " Nothing was installed. Please report it."
_FAILED = "{name} could not be installed: "

#: One per :data:`~servonaut.connectors.market.service.CODES`.
ERRORS = {
    "list_unusable": (
        "Nothing can be installed or updated without a current list of connectors. Run the "
        "command again when the list can be fetched."
    ),
    "not_found": (
        'The list has no connector named "{wanted}". Look for it with: '
        "servonaut connector search"
    ),
    "ambiguous": (
        'Several connectors are named "{wanted}": {detail}. Run the command with one of '
        "these full names."
    ),
    "no_installable_version": (
        "No version of {name} in the list can be installed by this version of "
        "Servonaut. Update Servonaut and try again."
    ),
    "needs_newer_app": (
        "{name} needs Servonaut {detail} or newer. You have {app}. Update Servonaut and "
        "try again."
    ),
    "contract_too_old": (
        "{name} was made for an older kind of Servonaut. Its author has to update it "
        "before it can be installed."
    ),
    "blocked": (
        "{name} is blocked and can't be installed. Reason given by the Servonaut "
        "registry: {detail} Wait for a newer version."
    ),
    "family_built_in": (
        "Servonaut already has this provider built in, so no connector can be installed "
        "for it."
    ),
    "system_unsupported": (
        "Connectors can't be installed on this system yet: Servonaut has no installer "
        "for it. Use another computer for this provider."
    ),
    "disk_space": _FAILED + "there is not enough free space. Free some space in {folder} and try again.",
    "no_newer_version": (
        "{name} is up to date: there is nothing newer to install. To install the same "
        "version again, add --reinstall."
    ),
    "settings_unreadable": (
        "Servonaut's settings file (config.json) can't be read. Nothing was changed. "
        "Correct the file, then try again."
    ),
    "record_unreadable": (
        "What this computer has stored about {name} can't be read. Remove it and install "
        "it again: servonaut connector remove {family}"
    ),
    "unreachable": "Could not reach the server to download {name}{why}. Check your internet connection and try again. Nothing was changed.",
    "http_error": "The server answered with an error ({detail}) while {name} was downloaded. Try again later. Nothing was changed.",
    "content_encoded": "The server sent {name} in a packed form that was not asked for; a proxy on the way may be the reason. Try again later. Nothing was changed.",
    "package_changed": (
        "The package of {name} is not the listed one: its checksum does not match. "
        "Nothing was installed. If this happens again, please report it."
    ),
    "package_wrong": "The package of {name} is not built the way a connector has to be ({detail})." + _REPORT,
    "needs_newer_python": (
        "{name} needs a newer Python ({detail}) than this version of Servonaut runs "
        "connectors with. Update Servonaut and try again. Nothing was installed."
    ),
    "lock_invalid": "The list of packages of {name} is not usable ({detail})." + _REPORT,
    "tool_download_failed": _FAILED + "the installer or Python could not be downloaded from github.com. Check your connection and try again. Nothing was changed.",
    "tool_wrong_file": _FAILED + "a downloaded installer file is not the expected one. Try again; if it happens again, please report it. Nothing was changed.",
    "python_failed": _FAILED + "its Python could not be set up. Nothing was changed. Try again." + _LOG,
    "disk_full": _FAILED + "the disk is full. Nothing was changed. Free some space in {folder} and try again.",
    "store_failed": _FAILED + "a file could not be read or written ({detail}). Nothing was changed. Check the free space and the folder {folder}.",
    "bad_index_address": "The setting connectors.package_index_url is not an address Servonaut uses. It needs https. Change it and try again.",
    "install_failed": _FAILED + "one of its packages could not be fetched or did not match its checksum. Nothing was changed. Try again." + _LOG,
    "install_timeout": _FAILED + "it took too long. Nothing was changed. Try again on a faster connection." + _LOG,
    "install_stalled": _FAILED + "it stopped making progress. Nothing was changed. Try again." + _LOG,
    "result_wrong": _FAILED + "what was installed is not what was listed. Nothing was changed. Please report it." + _LOG,
    "cancelled": STOPPED,
    "busy": (
        "Another Servonaut is installing or removing a connector right now. Try again "
        "when it has finished."
    ),
    "remove_other_connector": (
        "Another connector took its place while you were asked. Nothing was removed. "
        "Run the command again."
    ),
    "remove_other_version": (
        "Its version changed while you were asked. Nothing was removed. "
        "Run the command again."
    ),
    "remove_reinstalled": (
        "It was installed again while you were asked. Nothing was removed. "
        "Run the command again."
    ),
    "remove_accounts_changed": (
        "Its accounts changed while you were asked. Nothing was removed. "
        "Run the command again."
    ),
    "changed": (
        "The list or your installed connectors changed while you were answering. Nothing "
        "was changed. Run the command again."
    ),
    "start_failed": (
        "{name} was installed but did not start: {detail} Nothing was changed. The "
        "version you have stays in use. Try again later or report it."
    ),
    "connector_blocked": (
        "{name} was blocked while it was being installed, so it was not installed. "
        "Reason given by the Servonaut registry: {detail} Wait for a newer version."
    ),
    "connector_not_listed": (
        "{name} was taken off the list while it was being installed, so it was not "
        "installed. Run the command again."
    ),
    "connector_unchecked": (
        "{detail} Connectors from the marketplace are not started until the list has "
        "been fetched. Connect to the internet and run the command again."
    ),
    "not_installed": (
        'No connector named "{wanted}" is installed. See what is: servonaut connector list'
    ),
    "not_from_list": (
        "{name} was added from a folder, so there is nothing to check it against. Add it "
        "again from its folder if it changed."
    ),
    "bad_address": (
        "SERVONAUT_CONNECTORS_URL is not an address Servonaut uses. It needs https (http "
        "only for this computer). Change or remove it."
    ),
    "disabled": SWITCHED_OFF,
    "not_open": NOT_OPEN,
}

# Where the detail is a text of its own that ends a sentence.
_SENTENCE_DETAILS = ("blocked", "connector_blocked", "start_failed", "connector_unchecked")


def _sentence(text: str) -> str:
    found = clean(text)
    return found if not found or found[-1] in ".!?" else f"{found}."


def _in_brackets(reason: str) -> str:
    """A reason behind a sentence, when there is one to give."""
    return f" ({clean(reason)})" if reason else ""


def error(
    code: str, *, name: str, wanted: str, detail: str = "", app: str = "",
    family: str = "", folder: str = "", log: str = "",
) -> str:
    shown = _sentence(detail) if code in _SENTENCE_DETAILS else clean(detail)
    return ERRORS[code].format(
        name=clean(name), wanted=clean(wanted), detail=shown or "no reason given",
        app=clean(app), family=clean(family), folder=clean(folder), log=clean(log),
        why=_in_brackets(detail),
    )


# -- installed connectors --------------------------------------------------------

# Why an account can or can't be used; ``list --json`` has the codes themselves.
ACCOUNT_STATES = {
    "ready": "ready",
    "switched_off": "switched off",
    "connector_blocked": "blocked",
    "connector_not_listed": "not listed",
    "connector_unchecked": "not checked against the list of connectors yet",
    "label_invalid": "its name can't be used",
    "setting_invalid": "one of its settings is missing or wrong",
    "record_outdated": "the connector has to be added again",
    "interpreter_missing": "the Python that runs the connector is missing",
    "interpreter_own": "the Python that runs the connector can't be used",
}


def account_state(code: str) -> str:
    return ACCOUNT_STATES.get(code, "can't be used")


def files_line(from_folder: bool, path: str) -> str:
    if from_folder:
        return f"added from the folder {path}"
    return f"installed from the list, files in {path}"


def verdict_block(
    code: str, *, title: str, version: str, connector_id: str, family: str,
    reason: str, since: str, checked_at: str, accounts: Iterable[str],
) -> List[str]:
    """What ``connector list`` says below an install from the list."""
    name = f"{clean(title)} {clean(version)}"
    labels = ", ".join(clean(item) for item in accounts) or "none saved"
    if code == gate.BLOCKED:
        return [
            f"{name} ({clean(connector_id)}) was blocked on {day(since)} and has been stopped.",
            f"Reason given by the Servonaut registry: {_sentence(reason)}",
            "Servonaut does not start it any more. Its servers stay in your list as they "
            "were last seen.",
            "What to do:",
            f"  1. Replace the credentials you gave it. Accounts: {labels}.",
            "  2. Update it if a newer version is offered (servonaut connector update "
            f"{clean(family)}), or remove it (servonaut connector remove {clean(family)}).",
        ]
    if code == gate.NOT_LISTED:
        return [
            f"{name} ({clean(connector_id)}) is not in Servonaut's list of reviewed "
            "connectors any more and has been stopped. This happens when the registry took "
            "a version out of its list, or never published it.",
            "Servonaut does not start it any more. Its servers stay in your list as they "
            "were last seen.",
            "What to do:",
            f"  1. Replace the credentials you gave it. Accounts: {labels}.",
            f"  2. Remove it (servonaut connector remove {clean(family)}). "
            "servonaut connector search shows what the list offers now.",
        ]
    if code == gate.WARNED:
        return [
            f"The Servonaut registry has a warning about {name}: {_sentence(reason)} It "
            "keeps running."
        ]
    if code == gate.UNCHECKED:
        return [error("connector_unchecked", name=name, wanted=family, detail=reason)]
    if code == gate.UNANSWERED:
        when = f"The last one was fetched on {day(checked_at)}." if checked_at else ""
        return [
            f"{name} could not be checked against a current list. It keeps running. "
            f"{when} Connect to the internet and run: servonaut connector update --check"
        ]
    return []


def verified(name: str, connector_id: str, files_unchanged: bool, python: str) -> str:
    """What ``connector verify`` says; *python* is one of the ``releases`` states."""
    again = f"servonaut connector install {clean(connector_id)} --reinstall"
    if files_unchanged:
        lines = [f"The connector's own files of {clean(name)} are as they were installed."]
    else:
        lines = [
            f"The connector's own files of {clean(name)} have changed since they were "
            f"installed. Install it again: {again}"
        ]
    shared = "The Python it shares with other connectors"
    if python == releases.UNCHANGED:
        lines.append(f"{shared} is as it was installed.")
    elif python == releases.CHANGED:
        lines.append(
            f"{shared} has changed since it was installed. Close Servonaut and the AI "
            f"tools that use it, then install the connector again, which replaces that "
            f"Python too: {again}"
        )
    else:
        lines.append(
            f"{shared} could not be checked: there is no usable record of what it "
            "held when it was installed."
        )
    return "\n".join(lines)


# -- the list could not be refreshed ---------------------------------------------

_DAMAGED = "The {list} from {host} is damaged and was not used."
_REFRESH = {
    "unreachable": "Could not reach {host}{why}. Check your internet connection and try again.",
    "http_error": "{host} answered with an error ({reason}).",
    "expired": "The {list} from {host} has run out. This computer says it is {now}.",
    "not_yet_valid": (
        "The {list} is dated in the future for this computer ({now}). Check this "
        "computer's clock."
    ),
    "bad_signature": "The {list} from {host} has a signature that does not match. It was not used.",
    "unknown_key": (
        "The {list} is signed with a key this version of Servonaut does not trust. It was "
        "not used. Update Servonaut."
    ),
    "replayed": "{host} sent an older {list} than the one this computer already has. It was not used.",
    "conflicting": (
        "{host} sent a {list} that differs from the one with the same number that this "
        "computer already accepted. It was not used."
    ),
    "unsupported_schema": "The {list} is in a newer format. Update Servonaut to use it.",
    "too_large": _DAMAGED, "envelope_unreadable": _DAMAGED, "envelope_invalid": _DAMAGED,
    "payload_unreadable": _DAMAGED, "wrong_type": _DAMAGED, "payload_invalid": _DAMAGED,
    "no_key_list": (
        "This version of Servonaut needs a newer list of signing keys than this computer "
        "has, and it could not be fetched."
    ),
    "key_list_expired": (
        "The list of signing keys on this computer has run out, and a newer one could not "
        "be fetched."
    ),
    "list_damaged": (
        "The list of connectors on this computer is damaged. Connect to the internet and "
        "run the command again: a new one is fetched."
    ),
    "list_unreadable": (
        "The list of connectors on this computer can't be read: {path}. Check that the "
        "file is yours and that you can read it, then try again."
    ),
    "written_by_newer_version": (
        "The list of connectors on this computer was written by a newer version of "
        "Servonaut. Update Servonaut to use it."
    ),
    "content_encoded": (
        "{host} sent the {list} in a packed form that was not asked for. It was not used. "
        "Try again later; a proxy on the way may be the reason."
    ),
    "bad_address": ERRORS["bad_address"],
    "busy": "Another Servonaut is fetching the list of connectors. Try again in a moment.",
    "store_failed": (
        "The list of connectors could not be saved: {reason}. Check the free space and the "
        "folder {folder}."
    ),
    "disabled": SWITCHED_OFF,
    "not_open": NOT_OPEN,
}
REFRESH_CODES = tuple(_REFRESH)


def refresh_problem(
    code: str, *, keys: bool, host: str, reason: str, now: str, path: str, folder: str,
) -> str:
    """The first of the two sentences; the caller logs the error's name."""
    return _REFRESH.get(code, _DAMAGED).format(
        list="list of signing keys" if keys else "list of connectors", host=clean(host),
        reason=clean(reason) or "no reason given", now=day(now), path=clean(path),
        folder=clean(folder), why=_in_brackets(reason),
    )


def what_stays(accepted: str, expires: str, on_computer: bool) -> str:
    """The second sentence: what a failed refresh means here.

    Args:
        expires: Of the list that is usable, "" when none is.
        on_computer: Whether there is a list at all.
    """
    if expires:
        return f"The list of {day(accepted)} stays in use; it is valid until {day(expires)}."
    if on_computer:
        return (
            "Installing and updating are off until a current list arrives. Installed "
            "connectors keep working, and connectors that were blocked stay blocked."
        )
    return "This computer has no list of connectors that Servonaut can use."


def notes(value: str) -> List[str]:
    """The author's words about a new version, at most ten plain lines."""
    text = outside_lines(value, 1000, 10)
    return [f"    {line}" for line in text.split("\n")] if text else []
