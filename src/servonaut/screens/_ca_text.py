"""Plain-language text for the SSH Certificates screen.

The CA service methods return structured results meant for programs: key
material, ids and nested records. The screen shows these summaries instead,
and the same ``key: value`` rows the CLI prints for the less common reports.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from servonaut.i18n import tr, trc, trn
from servonaut.services.vault.display import flatten_rows, terminal_safe

# Enrollment steps, in the words the screen uses.
_STEP_NAMES = {
    "precheck": tr("pre-check"),
    "managed_files": tr("managed files"),
    "host_certificate": tr("host certificate"),
    "sshd_config_test": tr("sshd config test"),
    "reload": tr("sshd reload"),
    "certificate_login_proof": tr("certificate login"),
    "rollback": trc("enrollment step", "rollback"),
    "unenroll": trc("enrollment step", "unenroll"),
}

# One finished step and how it went.
_STEP_CHECKS = {
    "ok": lambda step: tr("{step} ok", step=step),
    "failed": lambda step: tr("{step} failed", step=step),
}

# How an enrollment job ended.
_JOB_STATES = {
    "rolled_back": trc("enrollment status", "rolled_back"),
    "failed": trc("enrollment status", "failed"),
    "unknown": trc("enrollment status", "unknown"),
}

# The state of one enrolled host.
_HOST_STATES = {
    "enrolled": trc("host status", "enrolled"),
    "pending": trc("host status", "pending"),
    "failed": trc("host status", "failed"),
    "unenrolled": trc("host status", "unenrolled"),
    "unknown": trc("host status", "unknown"),
}


def _duration(seconds: Any) -> str | None:
    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds <= 0:
        return None
    if seconds % 3600 == 0:
        return tr("{hours} h", hours=seconds // 3600)
    if seconds % 60 == 0:
        return tr("{minutes} min", minutes=seconds // 60)
    return tr("{seconds} s", seconds=seconds)


def _lifetimes(policy: Mapping[str, Any]) -> str | None:
    people = _duration(policy.get("interactive_ttl_seconds"))
    automation = _duration(policy.get("automation_ttl_seconds"))
    longest = _duration(policy.get("max_ttl_seconds"))
    if people and automation:
        if longest:
            return tr(
                "Certificates last {people} for people, {automation} for automation (at most {longest}).",
                people=people, automation=automation, longest=longest,
            )
        return tr(
            "Certificates last {people} for people, {automation} for automation.",
            people=people, automation=automation,
        )
    if people:
        if longest:
            return tr("Certificates last {people} for people (at most {longest}).", people=people, longest=longest)
        return tr("Certificates last {people} for people.", people=people)
    if automation:
        if longest:
            return tr(
                "Certificates last {automation} for automation (at most {longest}).",
                automation=automation, longest=longest,
            )
        return tr("Certificates last {automation} for automation.", automation=automation)
    return None


def _logins(logins_by_server: Any, server_labels: Mapping[str, str]) -> list[str]:
    if not isinstance(logins_by_server, Mapping):
        return []
    lines = []
    for server_id, logins in logins_by_server.items():
        names = [terminal_safe(login) for login in logins] if isinstance(logins, Sequence) and not isinstance(logins, str) else []
        if not names:
            continue
        listed = trc("between items of a list", ", ").join(names)
        server = server_labels.get(str(server_id))
        if server:
            lines.append(tr("Logins on {server}: {logins}", server=terminal_safe(server), logins=listed))
        else:
            short_id = terminal_safe(str(server_id)[:8])
            lines.append(tr("Logins on server {server}: {logins}", server=short_id, logins=listed))
    return lines


def _host_lines(hosts: Sequence[Mapping[str, Any]] | None, server_labels: Mapping[str, str]) -> list[str]:
    if not hosts:
        return []
    lines = []
    for entry in hosts:
        if not isinstance(entry, Mapping):
            continue
        server_id = str(entry.get("server_id") or "")
        if not server_id:
            continue
        name = server_labels.get(server_id)
        host_status = terminal_safe(entry.get("status") or "unknown")
        details = [_HOST_STATES.get(host_status, host_status)]
        if entry.get("needs_refresh") is True:
            details.append(tr("needs refresh"))
        if entry.get("krl_drift") is True:
            details.append(tr("KRL drift"))
        listed = trc("between items of a list", ", ").join(details)
        if name:
            lines.append(tr("Host {server}: {details}", server=terminal_safe(name), details=listed))
        else:
            short_id = terminal_safe(server_id[:8])
            lines.append(tr("Host server {server}: {details}", server=short_id, details=listed))
    return lines


def status_text(
    status: Mapping[str, Any],
    *,
    team: str,
    server_labels: Mapping[str, str],
    hosts: Sequence[Mapping[str, Any]] | None = None,
) -> str:
    """A team's CA status (``ca_status``) in words."""
    if not status.get("enabled"):
        return "\n".join([
            tr("SSH certificates are not switched on for this team."),
            tr("Switch them on below, or from a terminal:"),
            f"  servonaut ca enable --team {terminal_safe(team)}",  # not-ui: a command to type
        ])
    lines = [tr("SSH certificates are on for this team.")]
    for key, line in (
        ("user_ca_fingerprint", lambda value: tr("User CA: {fingerprint}", fingerprint=value)),
        ("user_ca_next_fingerprint", lambda value: tr("Next user CA: {fingerprint}", fingerprint=value)),
        ("host_ca_fingerprint", lambda value: tr("Host CA: {fingerprint}", fingerprint=value)),
    ):
        if status.get(key):
            lines.append(line(terminal_safe(status[key])))
    policy = status.get("policy") if isinstance(status.get("policy"), Mapping) else {}
    lifetimes = _lifetimes(policy)
    if lifetimes:
        lines.append(lifetimes)
    if policy.get("require_member_mfa") is True:
        lines.append(tr("Members need MFA to get a certificate."))
    lines.extend(_logins(status.get("logins_by_server"), server_labels))
    if isinstance(status.get("krl_version"), int):
        lines.append(tr("Revocation list: version {version}", version=status["krl_version"]))
    lines.extend(_host_lines(hosts, server_labels))
    return "\n".join(lines)


# Per CA host action: it worked, it did not (with and without an error code), it was resumed.
_OUTCOMES = {
    "enroll": (
        lambda server: tr("{server} is enrolled: it accepts this team's SSH certificates.", server=server),
        lambda server, status: tr("Enrolling {server} did not complete: {status}.", server=server, status=status),
        lambda server, status, error: tr(
            "Enrolling {server} did not complete: {status} ({error}).", server=server, status=status, error=error,
        ),
        tr("This continued an enrollment that was already under way."),
    ),
    "refresh": (
        lambda server: tr(
            "{server} is refreshed: its SSH certificate configuration is up to date.", server=server,
        ),
        lambda server, status: tr("Refreshing {server} did not complete: {status}.", server=server, status=status),
        lambda server, status, error: tr(
            "Refreshing {server} did not complete: {status} ({error}).", server=server, status=status, error=error,
        ),
        tr("This continued a host refresh that was already under way."),
    ),
    "unenroll": (
        lambda server: tr(
            "{server} is unenrolled: it no longer trusts this team's SSH certificates.", server=server,
        ),
        lambda server, status: tr("Unenrolling {server} did not complete: {status}.", server=server, status=status),
        lambda server, status, error: tr(
            "Unenrolling {server} did not complete: {status} ({error}).", server=server, status=status, error=error,
        ),
        tr("This continued an unenrollment that was already under way."),
    ),
}

_OTHER_OUTCOME = (
    lambda server: tr("{server} updated.", server=server),
    lambda server, status: tr("Updating {server} did not complete: {status}.", server=server, status=status),
    lambda server, status, error: tr(
        "Updating {server} did not complete: {status} ({error}).", server=server, status=status, error=error,
    ),
    tr("This continued an update that was already under way."),
)


def _step_name(step: Mapping[str, Any]) -> str:
    return _STEP_NAMES.get(str(step.get("name")), terminal_safe(step.get("name")))


def _step_check(step: Mapping[str, Any]) -> str:
    state = terminal_safe(step.get("status"))
    check = _STEP_CHECKS.get(state)
    return check(_step_name(step)) if check else f"{_step_name(step)} {state}"


def enroll_text(result: Mapping[str, Any], *, server: str, kind: str = "enroll") -> str:
    """The outcome of a CA host action (*enroll*, *refresh*, *unenroll*) for *server*."""
    outcome = result.get("result") if isinstance(result.get("result"), Mapping) else result
    steps = [step for step in outcome.get("steps") or [] if isinstance(step, Mapping)]
    checks = " · ".join(_step_check(step) for step in steps)
    status = str(outcome.get("status") or "unknown")
    worked, failed, failed_with_error, resumed = _OUTCOMES.get(kind, _OTHER_OUTCOME)
    if status == "succeeded":
        lines = [worked(server)]
    else:
        error = outcome.get("error_code")
        state = terminal_safe(status)
        state = _JOB_STATES.get(state, state)
        lines = [failed_with_error(server, state, terminal_safe(error)) if error else failed(server, state)]
        lines.extend(
            f"{_step_name(step)}: {terminal_safe(step['detail'])}"
            for step in steps if step.get("detail") and step.get("status") != "ok"
        )
    if checks:
        lines.append(tr("Checks: {checks}", checks=checks))
    if result.get("resumed") is True:
        lines.append(resumed)
    return "\n".join(lines)


def audit_text(report: Mapping[str, Any]) -> str:
    """The issuance-chain audit (``ca_audit``) in words."""
    checked = report.get("entries_checked")
    gaps = report.get("gaps") or []
    events = report.get("break_glass_events") or []
    lines = [_audit_summary(checked, len(gaps))]
    if events:
        lines.append(tr("Break-glass events in the log: {events}", events=len(events)))
    if report.get("head_hash"):
        lines.append(tr("Chain head: {hash}", hash=terminal_safe(report["head_hash"])))
    lines.extend(tr("Gap: {gap}", gap=terminal_safe(gap)) for gap in gaps)
    return "\n".join(lines)


def _audit_summary(checked: Any, gaps: int) -> str:
    if not isinstance(checked, int):
        if not gaps:
            return tr("Issuance chain audit: unknown number of entries checked, no gaps.")
        return trn(
            "Issuance chain audit: unknown number of entries checked, {count} gap found.",
            "Issuance chain audit: unknown number of entries checked, {count} gaps found.",
            count=gaps,
        )
    if not gaps:
        return trn(
            "Issuance chain audit: {count} entry checked, no gaps.",
            "Issuance chain audit: {count} entries checked, no gaps.",
            count=checked,
        )
    return trn(
        "Issuance chain audit: {checked} entries checked, {count} gap found.",
        "Issuance chain audit: {checked} entries checked, {count} gaps found.",
        count=gaps, checked=checked,
    )


def report_text(title: str, result: Any) -> str:
    """*title*, then *result* as the ``key: value`` rows the CLI prints."""
    if not isinstance(result, Mapping):
        return f"{title}\n{terminal_safe(result)}"
    rows = [f"{key}: {terminal_safe(value)}" for key, value in flatten_rows(result)]
    return "\n".join([title, *rows])
