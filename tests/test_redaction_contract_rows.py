"""Demo mode and the bug-report scrubber with a contract provider's rows."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from servonaut.app import _configured_account_labels
from servonaut.config.schema import AppConfig
from servonaut.providers.contract import server_id
from servonaut.providers.rows import record_to_row
from servonaut.screens._demo_resolve import row_source
from servonaut.services.accounts.registry import AccountRegistry
from servonaut.services.api_client import APIClient
from servonaut.services.bug_report_service import BugReportConsent, BugReportService
from servonaut.services.redaction_service import RedactionService
from servonaut.services.report_scrubber import InventoryScrubber

from .contract_fakes import (  # noqa: F401
    fake_provider,
    record,
    registered_fake,
    use_private_caches,
)

LEGACY_ROWS = {
    "ec2": {
        "id": "i-0abc1234def567890", "name": "web-1", "public_ip": "9.9.9.9",
        "private_ip": "10.0.0.1", "key_name": "web-key",
    },
    "ovh": {
        "id": "vps-1.vps.ovh.example", "name": "web-1", "provider": "ovh",
        "is_ovh": True, "public_ip": "9.9.9.9",
    },
    "hetzner": {"id": "52345", "name": "web-1", "provider": "hetzner", "is_hetzner": True},
    "robot": {
        "id": "hetzner-robot-v2-0123456789abcdef0123-123456", "name": "web-1",
        "provider": "hetzner-robot", "is_hetzner_robot": True,
        "robot_server_number": 123456,
    },
    "custom": {
        "id": "custom-web-1", "name": "web-1", "provider": "Example Host",
        "is_custom": True, "region": "Example Host",
    },
    "shared": {
        "id": "shared-1", "name": "web-1", "provider": "Team Ops", "is_shared": True,
        "team_name": "Ops", "public_ip": "9.9.9.9",
    },
}

# What demo mode showed for them before contract providers had rows.
SHOWN = {
    "ec2": {
        "id": "i-4b19c6ef81b65ff2f", "name": "edge-fast-10",
        "public_ip": "198.51.100.69", "private_ip": "192.0.2.221", "key_name": "ci-key",
    },
    "ovh": {
        "id": "data-3.example.com", "name": "edge-fast-10", "provider": "ovh",
        "is_ovh": True, "public_ip": "198.51.100.69",
    },
    "hetzner": {
        "id": "69717", "name": "edge-fast-10", "provider": "hetzner", "is_hetzner": True,
    },
    "robot": {
        "id": "hetzner-robot-v2-0123456789abcdef0123-123456", "name": "edge-fast-10",
        "provider": "hetzner-robot", "is_hetzner_robot": True,
        "robot_server_number": "438194", "provider_id": "438194",
    },
    "custom": {
        "id": "custom-4e716fa5ab61", "name": "edge-fast-10", "provider": "custom",
        "is_custom": True, "region": "custom",
    },
}

# What the bug-report scrubber collects from them.
COLLECTED = {
    "ec2": {"i-0abc1234def567890", "web-1", "9.9.9.9", "10.0.0.1", "web-key"},
    "ovh": {"vps-1.vps.ovh.example", "web-1", "9.9.9.9"},
    "hetzner": {"52345", "web-1"},
    "robot": {"hetzner-robot-v2-0123456789abcdef0123-123456", "web-1"},
    "custom": {"custom-web-1", "web-1"},
    "shared": {"shared-1", "web-1", "9.9.9.9", "ops"},
}


def _contract_row(native: str = "8812345", hostname: str = "web-1.lab.example") -> dict:
    return record_to_row("examplecloud", record(
        native, "billing-api", hostname=hostname, public_ip="9.9.9.9",
        private_ip="10.0.0.11", ssh_username="shopkeeper", ssh_port=2222,
    ))


@pytest.mark.parametrize("kind", SHOWN)
def test_demo_mode_shows_other_providers_as_before(kind, registered_fake) -> None:  # noqa: F811
    assert RedactionService().redact_instance(dict(LEGACY_ROWS[kind])) == SHOWN[kind]


@pytest.mark.parametrize("kind", COLLECTED)
def test_reports_collect_the_same_from_other_providers(kind, registered_fake) -> None:  # noqa: F811
    scrubber = InventoryScrubber.from_inventory([dict(LEGACY_ROWS[kind])], None)
    assert set(scrubber._identifiers) == COLLECTED[kind]


@pytest.mark.parametrize("native, hostname", [
    ("8812345", "web-1.lab.example"),
    ("node-a.cluster-7", "buildbox"),
    # Too long for a server id, which then holds a hash of it.
    ("vm/" + "a1b2c3d4" * 20, "web-1.lab.example"),
])
def test_demo_mode_hides_a_contract_server(native, hostname, registered_fake) -> None:  # noqa: F811
    redaction = RedactionService()
    real = _contract_row(native, hostname)
    shown = redaction.redact_instance(dict(real))

    assert shown["provider"] == "examplecloud"
    assert row_source(shown) == "examplecloud"
    assert shown["id"].startswith("examplecloud-") and shown["id"] != real["id"]
    assert redaction.real_instance_id(shown["id"]) == server_id("examplecloud", native)
    for field in ("name", "native_id", "hostname", "public_ip", "private_ip", "username"):
        assert shown[field] and shown[field] != real[field], field
    everything = repr(shown)
    for value in (native, hostname, "billing-api", "shopkeeper", "9.9.9.9", "10.0.0.11"):
        assert value not in everything
    # A redraw redacts the shown row again.
    assert redaction.redact_instance(dict(shown))["native_id"] == shown["native_id"]
    assert redaction.redact_instance(dict(shown))["hostname"] == shown["hostname"]


def test_demo_mode_hides_an_address_given_as_host_name(registered_fake) -> None:  # noqa: F811
    shown = RedactionService().redact_instance(_contract_row(hostname="10.20.30.40"))
    assert "10.20.30.40" not in repr(shown)


def test_a_custom_label_is_still_hidden(registered_fake) -> None:  # noqa: F811
    redaction = RedactionService()
    assert redaction.redact_provider("Acme Hosting") == "custom"
    assert redaction.redact_provider("examplecloud") == "examplecloud"


@pytest.mark.parametrize("native, hostname", [
    ("8812345", "web-1.lab.example"), ("node-a7f3", "buildbox"),
])
def test_a_report_holds_no_host_name_or_native_id(
    native, hostname, registered_fake,  # noqa: F811
) -> None:
    scrubber = InventoryScrubber.from_inventory([_contract_row(native, hostname)], None)
    text = scrubber.scrub_text(f"connect to {hostname} failed for server {native}.")
    assert hostname not in text
    assert native not in text


def _report_log(tmp_path, line: str, accounts) -> str:
    log = tmp_path / "servonaut.log"
    log.write_text(line + "\n", encoding="utf-8")
    config_manager = MagicMock()
    config_manager.get.return_value = AppConfig()
    service = BugReportService(
        config_manager, MagicMock(spec=APIClient), SimpleNamespace(access_token=None),
        SimpleNamespace(current_version="1.0.0", detect_install_method=lambda: "pipx"),
        log_path=log,
    )
    consent = BugReportConsent(
        include_logs=True, include_config=False, include_anonymous_telemetry=False,
        channel="github",
    )
    return service.collect_diagnostics(
        consent=consent, instances=[], accounts=accounts,
    ).log_excerpt


def test_the_label_of_an_account_without_servers_is_hidden(tmp_path, monkeypatch) -> None:
    use_private_caches(monkeypatch, tmp_path)
    with fake_provider(servers={"acme-eu": []}):
        app = SimpleNamespace(
            config_manager=SimpleNamespace(get=AppConfig), accounts=AccountRegistry(AppConfig()),
        )
        line = "The ExampleCloud account 'acme-eu' could not be set up."

        labels = _configured_account_labels(app)
        assert "acme-eu" in labels
        redaction = RedactionService()
        shown = InventoryScrubber.for_fleet(redaction, [], accounts=labels).replace_known(line)
        assert "acme-eu" not in shown

        report = _report_log(tmp_path, line, app.accounts.registered_account_labels())
        assert "ExampleCloud account" in report and "acme-eu" not in report
