"""A server that carries no provider label is reported as AWS only if it is one."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from servonaut.cli import vault
from servonaut.services.api_client import APIClient
from servonaut.services.bug_report_service import BugReportConsent, BugReportService

_EC2_ROW = {"id": "i-0abc1234", "name": "web-1"}
_UNLABELLED_ROW = {"id": "web-2", "name": "web-2"}


def _provider_counts(tmp_path: Path, instances: list) -> dict:
    update_service = MagicMock()
    update_service.current_version = "1.0.0"
    update_service.detect_install_method.return_value = "pipx"
    auth_service = MagicMock()
    auth_service.access_token = None
    service = BugReportService(
        config_manager=MagicMock(),
        api_client=MagicMock(spec=APIClient),
        auth_service=auth_service,
        update_service=update_service,
        log_path=tmp_path / "no.log",
    )
    consent = BugReportConsent(
        include_logs=False,
        include_config=False,
        include_anonymous_telemetry=True,
        channel="github",
    )
    return service.collect_diagnostics(
        consent=consent, instances=instances
    ).instance_count_by_provider


def _listed_provider(instance: dict) -> str:
    row = SimpleNamespace(
        instance=instance, match=None, login=None, host=None, port=22,
        host_keys=[], status="", result=None,
    )
    return vault._auto_bind_record(row)["provider"]


def test_bug_report_counts_an_unlabelled_server_as_custom(tmp_path: Path) -> None:
    assert _provider_counts(tmp_path, [_UNLABELLED_ROW]) == {"custom": 1}


def test_bug_report_still_counts_an_ec2_server_as_aws(tmp_path: Path) -> None:
    assert _provider_counts(tmp_path, [_EC2_ROW]) == {"aws": 1}


def test_vault_listing_reports_an_unlabelled_server_as_unknown() -> None:
    assert _listed_provider(_UNLABELLED_ROW) == "unknown"


def test_vault_listing_still_reports_an_ec2_server_as_aws() -> None:
    assert _listed_provider(_EC2_ROW) == "aws"


def test_vault_listing_keeps_labels_and_custom_servers() -> None:
    assert _listed_provider({"id": "web-3", "provider": "OVH"}) == "ovh"
    assert _listed_provider({"id": "custom-x", "is_custom": True, "provider": "examplecloud"}) == "custom"
