"""What the ``servonaut ca`` commands tell a person.

One function per result: it takes the service's answer and returns the lines to
print. Only the fields named here are shown, so a service that sends more adds
nothing to the output; ``--json`` carries the whole record.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from servonaut.services.vault.ca_certificates import when_label
from servonaut.services.vault.display import terminal_safe

_STEPS = {
    "precheck": "pre-check",
    "managed_files": "managed files",
    "host_certificate": "host certificate",
    "sshd_config_test": "sshd config test",
    "reload": "sshd reload",
    "certificate_login_proof": "certificate login",
    "rollback": "rollback",
    "unenroll": "unenroll",
}
# What a host job did, and what it is called while it did not.
_JOBS = {
    "enroll": ("{server} is enrolled: it accepts this team's SSH certificates.", "Enrolling"),
    "refresh": ("{server} is refreshed: its SSH certificate setup is up to date.", "Refreshing"),
    "unenroll": ("{server} is unenrolled: it no longer trusts this team's SSH certificates.", "Unenrolling"),
}


def _map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _duration(seconds: Any) -> str:
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds <= 0:
        return ""
    if seconds % 3600 == 0:
        return f"{seconds // 3600} h"
    return f"{seconds // 60} min" if seconds % 60 == 0 else f"{seconds} s"


def _policy(policy: Mapping[str, Any]) -> list[str]:
    lasts = [
        f"{_duration(policy.get(field))} {whom}"
        for field, whom in (("interactive_ttl_seconds", "for people"), ("automation_ttl_seconds", "for automation"))
        if _duration(policy.get(field))
    ]
    longest = _duration(policy.get("max_ttl_seconds"))
    lines = []
    if lasts:
        limit = f" (at most {longest})" if longest else ""
        lines.append(f"Certificates last {', '.join(lasts)}{limit}.")
    if policy.get("require_member_mfa") is True:
        lines.append("Members need MFA to get a certificate.")
    sources = _list(policy.get("source_address_cidrs"))
    if sources:
        lines.append(f"Certificates only work from: {', '.join(map(terminal_safe, sources))}")
    return lines


def _logins(logins_by_server: Any, names: Mapping[str, str]) -> list[str]:
    rows = [
        (terminal_safe(names.get(str(server_id)) or server_id), ", ".join(map(terminal_safe, _list(logins))))
        for server_id, logins in _map(logins_by_server).items() if _list(logins)
    ]
    if not rows:
        return ["You can't log in to any server with a certificate from this team yet."]
    width = max(len("Server"), *(len(server) for server, _ in rows))
    table = [("Server", "Logins"), *rows]
    return ["Where your certificate lets you log in:",
            *(f"  {server.ljust(width)}  {logins}" for server, logins in table)]


def status(answer: Any, team: str, names: Mapping[str, str]) -> list[str]:
    answer = _map(answer)
    if not answer.get("enabled"):
        return ["SSH certificates are not switched on for this team.",
                f"An owner or admin can switch them on: servonaut ca enable --team {terminal_safe(team)}"]
    lines = ["SSH certificates are on for this team."]
    lines.extend(
        f"{label}: {terminal_safe(answer[field])}"
        for field, label in (("user_ca_fingerprint", "User CA"), ("user_ca_next_fingerprint", "Next user CA"),
                             ("host_ca_fingerprint", "Host CA"))
        if answer.get(field)
    )
    lines.extend(_policy(_map(answer.get("policy"))))
    if isinstance(answer.get("krl_version"), int):
        lines.append(f"Revocation list: version {answer['krl_version']}")
    return [*lines, *_logins(answer.get("logins_by_server"), names)]


def _step(step: Mapping[str, Any]) -> str:
    return _STEPS.get(str(step.get("name")), terminal_safe(step.get("name")))


def host_job(answer: Any, kind: str, server: str) -> list[str]:
    """How an enroll, refresh or unenroll job went."""
    result = _map(_map(answer).get("result"))
    steps = [step for step in _list(result.get("steps")) if isinstance(step, Mapping)]
    worked, doing = _JOBS[kind]
    server = terminal_safe(server)
    if result.get("status") == "succeeded":
        lines = [worked.format(server=server)]
    else:
        state = terminal_safe(result.get("status") or "unknown").replace("_", " ")
        error = f" ({terminal_safe(result['error_code'])})" if result.get("error_code") else ""
        lines = [f"{doing} {server} did not complete: {state}{error}."]
        lines.extend(
            f"{_step(step)}: {terminal_safe(step['detail'])}"
            for step in steps if step.get("detail") and step.get("status") != "ok"
        )
    if steps:
        checks = ", ".join(f"{_step(step)} {terminal_safe(step.get('status'))}" for step in steps)
        lines.append(f"Checks: {checks}")
    return lines


def revoked(answer: Any) -> list[str]:
    answer = _map(answer)
    when = f" on {when_label(answer['revoked_at'])}" if answer.get("revoked_at") else ""
    lines = [f"Certificate #{terminal_safe(answer.get('serial'))} was revoked{when}."]
    if answer.get("krl_version") is not None:
        lines.append(f"The revocation list is now version {terminal_safe(answer['krl_version'])}.")
    return lines


def audit(answer: Any) -> list[str]:
    answer = _map(answer)
    checked, gaps = answer.get("entries_checked"), _list(answer.get("gaps"))
    if not checked and not gaps:
        return ["The team has not issued any SSH certificates yet, so there is nothing to check."]
    count = f"{terminal_safe(checked)} {'entry' if checked == 1 else 'entries'}"
    lines = [f"Checked {count} of the team's certificate log: the chain is intact."]
    if gaps:
        lines.append(f"Missing serial numbers: {', '.join(map(terminal_safe, gaps))}")
    else:
        lines.append("No serial number is missing.")
    events = _list(answer.get("break_glass_events"))
    if events:
        lines.append(f"Break-glass logins in the log: {len(events)}")
    if answer.get("head_hash"):
        lines.append(f"Chain head: {terminal_safe(answer['head_hash'])}")
    return lines


def trusted(answer: Any) -> list[str]:
    answer = _map(answer)
    if answer.get("changed") is not True:
        return ["This computer already trusts the team's current SSH CA. Nothing changed."]
    presented = _map(answer.get("presented"))
    return [
        "This computer now trusts the team's changed SSH CA.",
        f"User CA: {terminal_safe(presented.get('user_ca_fingerprint'))}",
        f"Host CA: {terminal_safe(presented.get('host_ca_fingerprint'))}",
    ]
