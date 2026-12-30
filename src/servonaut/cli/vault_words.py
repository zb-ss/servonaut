"""What the ``servonaut vault`` commands tell a person.

One function per result: it takes the service's answer and returns the lines to
print. Only the fields named here are shown, so a service that sends more adds
nothing to the output; ``--json`` carries the whole record.

A safety number called "yours" is made from this computer's own keys only, which
the caller passes as ``own_fingerprint``; it is never read from an answer.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from servonaut.services.format2_switch import release_switch
from servonaut.services.vault.ca_certificates import when_label
from servonaut.services.vault.display import (
    EXPOSURE_RESOLUTIONS, device_status_label, exposure_is_open, exposure_subject, terminal_safe,
)
from servonaut.services.vault.items import APP_KEY_LABELS, APP_KEY_TYPES
from servonaut.services.vault.onboarding import identity_replaced
from servonaut.services.vault.pending_reset import with_reset_device
from servonaut.services.vault.safety_numbers import Numbers, of_hex, older_line
from servonaut.services.vault.safety_numbers import lines as safety_lines

_EXPOSURE_REASONS = {
    "member_removed": "a member was removed",
    "member_left": "a member left the team",
    "member_demoted": "a member became a viewer",
    "identity_compromised": "an identity was reported compromised",
    "device_compromised": "a device was reported compromised",
}
_HOST_STATES = {
    "verified": "accepted the new key; the old one still works",
    "rebound": "uses the new key; the old one still works",
    "old_key_removed": "accepts the new key; the old one was removed",
    "new_key_removed": "unchanged: the old key is still in place",
    "new_key_left": "the new key could not be taken off again",
    "failed": "failed",
}


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: Any) -> list[Mapping[str, Any]]:
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def _text(value: Any, default: str = "") -> str:
    return terminal_safe(value) if value not in (None, "") else default


def _when(value: Any, default: str = "never") -> str:
    return when_label(value) if value else default


#: Passed as ``own_fingerprint`` when this computer has a vault key file that could not be opened.
KEYS_LOCKED = "keys-locked"


def _own_safety_line(own: Numbers | str | None, whose: str = "Your safety number") -> list[str]:
    """*own* is the numbers to show, or the fingerprint of the keys held here (as *own_fingerprint*)."""
    if isinstance(own, Numbers):
        return safety_lines(own, label=whose)
    number = of_hex(own)
    if number:
        return [f"{whose}: {number}"]
    shown = whose[0].lower() + whose[1:]
    if own == KEYS_LOCKED:
        return [f"The vault keys on this computer are locked, so {shown} cannot be shown."]
    return [f"This computer holds no vault keys, so it cannot show {shown}."]


def _device(device: Mapping[str, Any]) -> str:
    return f'"{_text(device.get("name"), "unnamed")}"'


def _replaced(answer: Any, own_fingerprint: str | None) -> bool:
    """Whether the account has another vault identity now than the one this computer holds."""
    return own_fingerprint != KEYS_LOCKED and identity_replaced(answer, own_fingerprint)


def status_warning(answer: Any, own_fingerprint: str | None) -> list[str]:
    """Said before anything else when the account's identity is not the one held here."""
    if not _replaced(answer, own_fingerprint):
        return []
    return ["Your account now has another vault identity than the one this computer holds. That is expected "
            "after a reset; if you did not reset your vault identity yourself, contact support."]


def status(
    answer: Any, own_device_id: str | None = None, own_fingerprint: str | None = None, *, number: bool = True,
    numbers: Numbers | None = None, reset_named: bool = False,
) -> list[str]:
    """The details of ``vault status``, printed after the state and the next step."""
    answer = _map(answer)
    remote = _map(answer.get("remote"))
    identity = _map(remote.get("identity"))
    # The number of a replaced identity is nobody's "yours" any more.
    shown = number and (identity or own_fingerprint) and not _replaced(answer, own_fingerprint)
    lines = _own_safety_line(own_fingerprint if numbers is None else numbers) if shown else []
    pending = _map(remote.get("pending_reset"))
    if pending and not reset_named:  # the next step has said it
        lines.append("A reset of your vault identity is waiting for the link in the e-mail "
                     f"(valid until {_when(pending.get('expires_at'), 'unknown')}). "
                     "If you did not ask for this, cancel it with the link in the e-mail.")
    listed = with_reset_device(_rows(remote.get("devices")), remote)
    active = [device for device in listed if device.get("status") != "revoked"]
    if active:
        lines.append("Devices:")
        for device in active:
            own = " (this computer)" if own_device_id and device.get("device_id") == own_device_id else ""
            lines.append(f"  {_text(device.get('name'), 'unnamed')}{own}: "
                         f"{device_status_label(device.get('status'))}, last used {_when(device.get('last_seen_at'))}")
    wrap = _map(remote.get("recovery_wrap"))
    if identity and wrap:
        # A vault has recovery keys of its own where the newer format is on: say which this one is.
        label = "Identity recovery key" if release_switch().ready else "Recovery key"
        lines.append(f"{label}: made {_when(wrap.get('created_at'), 'at an unknown time')}."
                     if wrap.get("present") else f"{label}: none is stored.")
    return lines


def devices(rows: Any, own_device_id: str | None = None) -> list[str]:
    found = _rows(rows)
    if not found:
        return ["You have no vault devices yet: run `servonaut vault setup`."]
    table = [("Name", "Platform", "State", "Last used", "Device ID")]
    for device in found:
        own = " (this computer)" if own_device_id and device.get("device_id") == own_device_id else ""
        table.append((
            _text(device.get("name"), "unnamed") + own, _text(device.get("platform"), "-"),
            device_status_label(device.get("status")), _when(device.get("last_seen_at")),
            _text(device.get("device_id")),
        ))
    widths = [max(len(row[column]) for row in table) for column in range(len(table[0]))]
    return ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in table]


def device_requested(pending: Any) -> list[str]:
    pending = _map(pending)
    return [
        "This computer asked to join your vault.",
        "Approve it on a device where your vault is unlocked, with "
        f"`servonaut vault devices approve {_text(pending.get('device_id'))}` or on the Vault screen. "
        f"The request is valid until {_when(pending.get('expires_at'), 'unknown')}.",
    ]


def device_joined(own_fingerprint: Numbers | str | None) -> list[str]:
    return ["Approved: this computer can now open your vaults.", *_own_safety_line(own_fingerprint)]


def device_approved(answer: Any) -> list[str]:
    device = _map(_map(answer).get("device"))
    named = f"the device {_device(device)}" if device.get("name") else "the device"
    return [f"Approved {named}. It can now open your vaults."]


def device_revoked(report: Any) -> list[str]:
    report = _map(report)
    device = _map(report.get("device"))
    if not device:
        return []  # a stored report from a removed computer is said beside the answer
    return [f"Removed {_device(device)} from your vault devices.", *_after_a_report(report)]


def _after_a_report(report: Mapping[str, Any]) -> list[str]:
    """What a device reported lost or compromised leaves to do, as counted by the service."""
    lines = []
    if vaults := _count(report.get("vaults_marked_for_rotation")):
        lines.append(f"{vaults} {'vault needs' if vaults == 1 else 'vaults need'} a new vault key: "
                     "`servonaut vault list` shows which.")
    if exposed := _count(report.get("exposures_opened")):
        lines.append(f"{exposed} vault {'item counts' if exposed == 1 else 'items count'} as exposed: replace what is "
                     "still in use. `servonaut vault exposures --vault VAULT_ID` lists them for one vault.")
    if withdrawn := _count(report.get("approvals_withdrawn")):
        lines.append(f"{withdrawn} {'approval' if withdrawn == 1 else 'approvals'} you gave and nobody had used yet "
                     f"{'was' if withdrawn == 1 else 'were'} withdrawn. Approve again whoever should still get in.")
    return lines


def _count(value: Any) -> int:
    """A number the service counted; 0 for one that is missing or makes no sense."""
    return value if type(value) is int and value > 0 else 0


_NUMBER_LATER = ("Your safety number is shown by `servonaut vault status` "
                 "once you have confirmed your identity.")


def set_up(answer: Any, own_fingerprint: Numbers | str | None, *, number_later: bool = False) -> list[str]:
    answer = _map(answer)
    device = _map(answer.get("device"))
    return [f"Your vault identity was created, with this computer as the device {_device(device)}.",
            *([_NUMBER_LATER] if number_later else _own_safety_line(own_fingerprint))]


def recovered(answer: Any, own_fingerprint: Numbers | str | None) -> list[str]:
    answer = _map(answer)
    device = _map(answer.get("device"))
    return [f"This computer holds your vault identity again, as the device {_device(device)}.",
            *_own_safety_line(own_fingerprint)]


def identity_confirmed(own_fingerprint: Numbers | str | None) -> list[str]:
    """Shown under the confirmation's own sentence."""
    return _own_safety_line(own_fingerprint)


def recovery_key_rotated(answer: Any) -> list[str]:
    created = _map(_map(answer).get("recovery_wrap")).get("created_at")
    since = f" since {when_label(created)}" if created else ""
    return [f"Your new recovery key is in use{since}. The old recovery key no longer works."]


def reset_requested(answer: Any) -> list[str]:
    answer = _map(answer)
    expires = answer.get("expires_at") or _map(answer.get("reset")).get("expires_at")
    return ["We e-mailed you a link. The reset takes effect when you confirm it "
            f"(valid until {_when(expires, 'unknown')})."]


def reset_done(own_fingerprint: Numbers | str | None) -> list[str]:
    return ["Your vault identity was reset.", *_own_safety_line(own_fingerprint, "Your new safety number")]


_ITEM_KINDS = {
    "ssh_key": "SSH key", "secret": "Secret", "break_glass": "Break-glass key",
    "connection_extra": "Connection settings", "host_pins": "Pinned host keys",
    **APP_KEY_LABELS,
}


def _item_line(item: Mapping[str, Any], name: Any = None) -> str:
    kind = _ITEM_KINDS.get(str(item.get("type")), "Item")
    named = f' "{terminal_safe(name)}"' if name else ""
    facts = [f"item ID {_text(item.get('item_id'), 'unknown')}"]
    if item.get("public_fingerprint"):
        facts.append(f"fingerprint {terminal_safe(item['public_fingerprint'])}")
    if item.get("updated_at"):
        facts.append(f"last changed {when_label(item['updated_at'])}")
    return f"{kind}{named} ({', '.join(facts)})."


def item(answer: Any) -> list[str]:
    """``vault show`` without ``--reveal``."""
    answer = _map(answer)
    lines = [_item_line(answer)]
    servers = [_text(row.get("name") or row.get("server_id")) for row in _rows(answer.get("bound_server_ids"))]
    if servers:
        lines.append(f"Assigned to: {', '.join(servers)}.")
    if answer.get("type") in APP_KEY_TYPES:
        lines.append("Servonaut uses this key itself; it is never shown.")
    else:
        lines.append("Its content stays encrypted here; --reveal shows it.")
    return lines


def _as_written(value: Any) -> str:
    """A secret as stored, tabs and line breaks kept, without other characters that steer a terminal."""
    return "".join(char for char in str(value) if char in "\t\n" or terminal_safe(char)).removesuffix("\n")


def _left_out(value: Any) -> int:
    """How many characters of the stored texts in *value* :func:`_as_written` drops."""
    if isinstance(value, Mapping):
        return sum(_left_out(item) for item in value.values())
    if isinstance(value, list):
        return sum(_left_out(item) for item in value)
    return len(str(value).removesuffix("\n")) - len(_as_written(value)) if isinstance(value, str) else 0


def revealed_item(answer: Any) -> list[str]:
    """``vault show --reveal``: the secret itself, with its line breaks."""
    answer = _map(answer)
    metadata, content = _map(answer.get("metadata")), _map(answer.get("plaintext"))
    lines = [_item_line(metadata, content.get("name"))]
    if content.get("notes"):
        lines.append(f"Notes: {_as_written(content['notes'])}")
    for key in ("private_key_openssh", "value"):
        if content.get(key):
            lines.append(_as_written(content[key]))
    # Whatever else the item holds is shown too: nothing is left out without a word. The exceptions are
    # an SSH key's public half and type (`--json` has them) and the fingerprint already named above.
    said = {"name", "notes", "private_key_openssh", "value", "public_key", "key_type"}
    if content.get("public_fingerprint") == metadata.get("public_fingerprint"):
        said.add("public_fingerprint")
    for key, value in content.items():
        if key not in said:
            lines.extend(_field(terminal_safe(key), value))
    dropped = _left_out({key: value for key, value in content.items()
                         if key not in said or key in {"notes", "private_key_openssh", "value"}})
    if dropped:
        lines.append(f"({dropped} character{'s that steer a terminal were' if dropped != 1 else ' that steers a terminal was'} "
                     "left out above: this is not the stored text exactly.)")
    return lines


def _field(name: str, value: Any) -> list[str]:
    """One stored field as ``name: value``; lists and longer texts go line by line."""
    if value in (None, "", [], {}):
        return []
    if isinstance(value, Mapping):
        return [line for key, item in value.items() for line in _field(f"{name} {terminal_safe(key)}", item)]
    if isinstance(value, list):
        rows = [line for item in value
                for line in (_field("-", item) if isinstance(item, (Mapping, list)) else _as_written(item).split("\n"))]
        return [f"{name}:", *(f"  {row}" for row in rows)]
    text = _as_written(value)
    return [f"{name}:", *text.split("\n")] if "\n" in text else [f"{name}: {text}"]


def deleted(answer: Any) -> list[str]:
    return [f"Deleted the item from the vault (item ID {_text(_map(answer).get('item_id'), 'unknown')})."]


def bound(answer: Any) -> list[str]:
    """``vault bind`` and ``vault bind-personal``."""
    answer = _map(answer)
    where = _text(answer.get("hostname"), "the server")
    if answer.get("port"):
        where += f" port {_text(answer['port'])}"
    keys = answer.get("host_keys")
    pinned = len(keys) if isinstance(keys, list) else 0
    lines = [f"Connections to {where} now use this vault key, signing in as "
             f"{_text(answer.get('login_user'), 'the saved user')}."]
    if answer.get("valid") is False:
        lines = [f"The assignment for {where} was saved, but the Servonaut service marks it as not valid: "
                 "connections do not use it."]
    if answer.get("public_fingerprint"):
        lines.append(f"Key fingerprint: {terminal_safe(answer['public_fingerprint'])}")
    if pinned:
        lines.append(f"{pinned} host key{'s were' if pinned != 1 else ' was'} pinned: "
                     "a server that shows another one is refused.")
    return lines


def ssh_rotation(answer: Any) -> list[str]:
    """What happened to the key and to each server; why it stopped is said beside it."""
    answer = _map(answer)
    fingerprint = _text(answer.get("public_fingerprint"))
    if answer.get("rotated") is True:
        lines = [f"The SSH key was replaced{f' (new fingerprint {fingerprint})' if fingerprint else ''}."]
    elif answer.get("item_written") is True:
        lines = ["The vault holds the new SSH key, but not every server is finished."]
    else:
        lines = ["The SSH key was not replaced."]
    names = {str(row.get("target", "")).rpartition(":")[2]: row.get("hostname")
             for row in _rows(answer.get("bindings"))}
    for host in _rows(answer.get("hosts")):
        server = str(host.get("server_id") or "")
        hostname = f" ({terminal_safe(names[server])})" if names.get(server) else ""
        state = _HOST_STATES.get(str(host.get("status")), "state unknown")
        why = f" ({terminal_safe(host['error'])})" if host.get("error") else ""
        lines.append(f"Server {terminal_safe(server)}{hostname}: {state}{why}.")
    return lines


def _reason(value: Any) -> str:
    return _EXPOSURE_REASONS.get(str(value)) or _text(value, "-").replace("_", " ")


def _exposure_state(row: Mapping[str, Any]) -> str:
    if exposure_is_open(row):
        return "open"
    return EXPOSURE_RESOLUTIONS.get(str(row.get("resolution"))) or _text(row.get("resolution"), "closed")


def exposures(listed: Any, vault_id: str) -> list[str]:
    rows = _rows(_map(listed).get("data"))
    if not rows:
        return ["No open exposures in this vault."]
    table = [("Exposure ID", "State", "Why", "Who or what", "Since", "Item ID", "Exposed key")]
    for row in rows:
        who = exposure_subject(row, lambda user_id: f"user {user_id}")
        table.append((
            _text(row.get("exposure_id")), _exposure_state(row), _reason(row.get("reason")), _text(who, "-"),
            _when(row.get("opened_at"), "-"), _text(row.get("item_id")), _text(row.get("public_fingerprint"), "-"),
        ))
    widths = [max(len(row[column]) for row in table) for column in range(len(table[0]))]
    lines = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in table]
    if any(exposure_is_open(row) for row in rows):
        base = f"servonaut vault exposures --vault {terminal_safe(vault_id)}"
        lines.append(f"Replace an exposed SSH key with `{base} --rotate-ssh <item ID> --team <team> "
                     "--server <server ID>`,")
        lines.append(f"or close an entry with `{base} --resolve <exposure ID> --resolution "
                     f"{'|'.join(EXPOSURE_RESOLUTIONS)}`.")
    return lines


def exposure_resolved(answer: Any) -> list[str]:
    answer = _map(answer)
    how = EXPOSURE_RESOLUTIONS.get(str(answer.get("resolution"))) or _text(answer.get("resolution"), "resolved")
    return [f"Closed exposure {_text(answer.get('exposure_id'), 'unknown')}: {how}."]


def member(answer: Any) -> list[str]:
    note = getattr(answer, "words", None)
    answer = _map(answer)
    name = _text(answer.get("display_name"), f"user {_text(answer.get('user_id'), 'unknown')}")
    number = answer.get("safety_number")
    lines: list[str] = []
    if number:
        lines.append(f"Safety number of {name}: {terminal_safe(number)}")
        if answer.get("safety_number_older"):
            lines.append(older_line(terminal_safe(answer["safety_number_older"])))
        if note:
            lines.append(note)
        lines.append("Approved on this computer." if answer.get("approved_here") is True else
                     "Not approved on this computer yet. Compare the number with the one they read "
                     "from their own screen.")
        if answer.get("grantable") is False:
            lines.append(f"{name} cannot be given access to vaults at the moment.")
    elif note:
        lines.append(note)
    for earlier in _rows(answer.get("earlier_identities")):
        if earlier.get("approved_here") and earlier.get("safety_number"):
            lines.append(f"Earlier identity of {name}: safety number {terminal_safe(earlier['safety_number'])} "
                         "(approved on this computer)")
            if earlier.get("safety_number_older"):
                lines.append(older_line(terminal_safe(earlier["safety_number_older"])))
        else:
            lines.append(f"Earlier identity of {name}: not approved on this computer, "
                         "so its safety number cannot be confirmed from here.")
    return lines


def recovery_key_registered(answer: Any) -> list[str]:
    answer = _map(answer)
    label = _text(_map(answer.get("escrow")).get("label"))
    named = f' "{label}"' if label else ""
    if answer.get("can_open_vault") is False:
        why = f" ({terminal_safe(answer['grant_error'])})" if answer.get("grant_error") else ""
        return [f"Registered the recovery key{named}, but it cannot open this vault yet{why}."]
    return [f"Registered the recovery key{named}. It can open this vault; keep it offline."]


def vault_recovered(answer: Any) -> list[str]:
    name = _map(answer).get("name")
    named = f'"{terminal_safe(name)}"' if name else "the vault"
    return [f"You have access to {named} again."]
