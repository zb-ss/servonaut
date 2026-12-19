"""The release-unverified flag keeps the typed review and the receipt state separate."""

from __future__ import annotations

import argparse
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from servonaut.cli import hetzner, hetzner_image_actions, hetzner_placement_groups
from servonaut.cli.hetzner_recovery_acknowledgement import release_locally

MARKER = "c" * 32
CASES = [
    ("snapshot", 7, ("snapshot-status", "7")),
    ("clone", "web-1", ("clone-status", "web-1")),
    ("rebuild", 7, ("rebuild-status", "7")),
    ("grouped-launch", "web-1", ("launch-status", "web-1")),
]


def _service(operation: str, target: int | str) -> tuple[SimpleNamespace, str, dict]:
    phrase = f"fixture/{operation}/{target}/release-unverified"
    review = {
        "confirmation_target": phrase, "provider_status": "unknown",
        "impact": "Another write may incur charges.",
        "notice": "The current token can't check the outcome of this submission.",
        "release": {
            "operation": operation, "name": str(target), "submitted_around": "2026-12-01T10:00:00+00:00",
            "provider_ids": {"server_id": 31, "action_id": 29},
            "checklist": ["Look for a server or snapshot with that name."],
        },
    }
    result = {
        "status": "unknown", "marker": MARKER,
        "operator_disposition": {"disposition": "operator_released_without_provider_evidence", "fence_active": False},
    }
    service = SimpleNamespace(
        prepare_cloud_recovery_release=AsyncMock(return_value=review),
        release_cloud_recovery=AsyncMock(return_value=result),
    )
    return service, phrase, review


def _setup(monkeypatch: pytest.MonkeyPatch, operation: str, arguments: tuple[str, str], service):
    parser = argparse.ArgumentParser()
    if operation == "grouped-launch":
        hetzner_placement_groups.add_placement_group_parsers(parser.add_subparsers())
        monkeypatch.setattr(hetzner_placement_groups, "_placement_project", lambda _: ("fixture", service))
        return parser, hetzner_placement_groups.run_placement_group_command, ("placement-groups", *arguments)
    hetzner_image_actions.add_image_action_parsers(parser.add_subparsers(dest="images_command"))
    monkeypatch.setattr(hetzner, "_build_hetzner_project", lambda _: ("fixture", service))
    return parser, hetzner_image_actions.run_image_action, arguments


@pytest.mark.parametrize(("operation", "target", "arguments"), CASES)
def test_release_routes_exact_typed_receipt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, operation, target, arguments,
) -> None:
    service, phrase, review = _service(operation, target)
    monkeypatch.setattr(hetzner, "_stdin_is_terminal", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: phrase)
    parser, handler, argv = _setup(monkeypatch, operation, arguments, service)
    args = parser.parse_args([*argv, "--release-unverified", "--marker", MARKER, "--json"])
    assert handler(args) == 1
    output = capsys.readouterr()
    assert json.loads(output.out)["operator_disposition"]["fence_active"] is False
    for text in (phrase, "can't check the outcome", "1) Look for a server", "released without provider evidence",
                 "Submitted around: 2026-12-01", "server 31, action 29"):
        assert text in output.err
    target_label = "Server" if operation in ("snapshot", "rebuild") else "Name"
    assert f"{target_label}: {target}" in output.err
    service.prepare_cloud_recovery_release.assert_awaited_once_with(operation, target, marker=MARKER)
    service.release_cloud_recovery.assert_awaited_once_with(
        operation, target, marker=MARKER, review=review, confirmation=phrase, surface="cli",
    )


@pytest.mark.parametrize(("operation", "target", "arguments"), CASES)
def test_piped_stdin_never_prepares_a_release(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, operation, target, arguments,
) -> None:
    service, _, _ = _service(operation, target)
    monkeypatch.setattr(hetzner, "_stdin_is_terminal", lambda: False)
    with pytest.raises(ValueError, match="interactive terminal"):
        release_locally(service, operation, target, MARKER)
    service.prepare_cloud_recovery_release.assert_not_awaited()
    parser, handler, argv = _setup(monkeypatch, operation, arguments, service)
    args = parser.parse_args([*argv, "--release-unverified", "--marker", MARKER])
    assert handler(args) == hetzner._EXIT_VALIDATION
    assert "interactive terminal" in capsys.readouterr().err
    service.prepare_cloud_recovery_release.assert_not_awaited()
    service.release_cloud_recovery.assert_not_awaited()


@pytest.mark.parametrize(("operation", "target", "arguments"), CASES)
def test_wrong_phrase_cancels_without_release(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, operation, target, arguments,
) -> None:
    service, _, _ = _service(operation, target)
    monkeypatch.setattr(hetzner, "_stdin_is_terminal", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: "nope")
    parser, handler, argv = _setup(monkeypatch, operation, arguments, service)
    args = parser.parse_args([*argv, "--release-unverified", "--marker", MARKER])
    assert handler(args) == hetzner._EXIT_DECLINED
    assert "Release cancelled. The unresolved receipt remains on hold." in capsys.readouterr().err
    service.release_cloud_recovery.assert_not_awaited()


@pytest.mark.parametrize(("operation", "target", "arguments"), CASES)
def test_acknowledge_and_release_cannot_combine_and_marker_is_required(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, operation, target, arguments,
) -> None:
    service, _, _ = _service(operation, target)
    monkeypatch.setattr(hetzner, "_stdin_is_terminal", lambda: True)
    parser, handler, argv = _setup(monkeypatch, operation, arguments, service)
    both = ["--acknowledge", "--release-unverified", "--marker", MARKER]
    try:
        code = handler(parser.parse_args([*argv, *both]))
    except SystemExit:  # snapshot-status rejects the pair at parse time
        code = hetzner._EXIT_VALIDATION
    assert code == hetzner._EXIT_VALIDATION
    assert handler(parser.parse_args([*argv, "--release-unverified"])) == hetzner._EXIT_VALIDATION
    service.prepare_cloud_recovery_release.assert_not_awaited()
    with pytest.raises(ValueError, match="--marker"):
        release_locally(service, operation, target, None)


def _hold_refusal() -> Exception:
    from servonaut.services.hetzner_image_recovery import ImageRecoveryHoldUnverified
    from servonaut.services.hetzner_service import HetznerError

    try:
        try:
            raise ImageRecoveryHoldUnverified(project="client-acme", operation="create")
        except ImageRecoveryHoldUnverified as exc:
            raise HetznerError(str(exc)) from None
    except HetznerError as error:
        return error


def test_hold_refusal_shows_the_demo_stand_in_for_the_project_label() -> None:
    from servonaut.screens._hetzner_image_write import scrub_image_error

    redaction = SimpleNamespace(
        scrub_stream=lambda text: text, redact_account_label=lambda label: "demo-project",
    )
    app = SimpleNamespace(demo_mode=True, redaction_service=redaction)
    error = _hold_refusal()
    shown = scrub_image_error(app, error)
    assert "client-acme" not in shown and "project demo-project" in shown
    app.demo_mode = False
    assert "project client-acme" in scrub_image_error(app, error)
