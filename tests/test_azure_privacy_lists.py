"""What Azure settings must not reach: reports, other devices, demo screens."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.azure_accounts import identifying_values
from servonaut.config.schema import AppConfig, AzureAccount
from servonaut.providers.descriptors import (
    ProviderDescriptor,
    descriptor_for,
    register_provider,
    unregister_provider,
)
from servonaut.services.api_client import APIClient
from servonaut.services.bug_report_service import BugReportConsent, BugReportService
from servonaut.services.config_sync_service import ConfigSyncService
from servonaut.services.redaction_service import RedactionService
from servonaut.services.report_scrubber import InventoryScrubber

SUB_A = "11111111-1111-1111-1111-111111111111"
SUB_B = "aaaaaaaa-2222-2222-2222-222222222222"  # leak-guard:allow, a made-up ID
TENANT = "bbbbbbbb-3333-3333-3333-333333333333"  # leak-guard:allow, a made-up ID
CLIENT = "cccccccc-4444-4444-4444-444444444444"  # leak-guard:allow, a made-up ID
VM_ID = "dddddddd-5555-5555-5555-555555555555"  # leak-guard:allow, a made-up ID
DOMAIN = "initech.onmicrosoft.com"
SECRET = "Zq8~made.up_secret-value"
EXTRA_SECRET = "Yp7~second.made_up-secret"
# Made-up names that look like nothing the scrubber would catch by shape.
PRIVATE_VALUES = (
    SUB_A, SUB_B, TENANT, CLIENT, DOMAIN, SECRET, EXTRA_SECRET,
    "acme-shop-rg", "globex_lab(eu)", "acme-first-label", "globex-team",
    "acmeoperator", "globexoperator",
)


def _config() -> AppConfig:
    config = AppConfig()
    config.azure.enabled = True
    config.azure.label = "acme-first-label"
    config.azure.subscription_ids = [SUB_A]
    config.azure.resource_groups = ["acme-shop-rg", "web"]
    config.azure.sign_in = "client_secret"
    config.azure.tenant_id = TENANT
    config.azure.client_id = CLIENT
    config.azure.client_secret = SECRET
    config.azure.default_username = "acmeoperator"
    config.azure.accounts = [AzureAccount(
        label="globex-team", subscription_ids=[SUB_B], resource_groups=["globex_lab(eu)"],
        sign_in="client_secret", tenant_id=DOMAIN, client_secret=EXTRA_SECRET,
        default_username="globexoperator",
    )]
    return config


def _report(tmp_path: Path, config: AppConfig, log_lines):
    log = tmp_path / "servonaut.log"
    log.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    manager = MagicMock()
    manager.get.return_value = config
    update = MagicMock(current_version="2.40.0")
    update.detect_install_method.return_value = "pipx"
    service = BugReportService(
        config_manager=manager,
        api_client=MagicMock(spec=APIClient),
        auth_service=MagicMock(access_token=None),
        update_service=update,
        log_path=log,
    )
    consent = BugReportConsent(
        include_logs=True, include_config=True,
        include_anonymous_telemetry=False, channel="github",
    )
    return service.collect_diagnostics(consent=consent, instances=[])


def test_report_config_leaves_out_every_accounts_values(tmp_path: Path) -> None:
    snapshot = _report(tmp_path, _config(), ["INFO started"]).config_snapshot["azure"]

    for block in (snapshot, snapshot["accounts"][0]):
        assert block["client_secret"] == "<omitted>"
        assert block["label"] == block["default_username"] == "<omitted>"
        assert block["tenant_id"] == "<omitted>"
    assert snapshot["subscription_ids"] == "<omitted: 1 entry>"
    assert snapshot["resource_groups"] == "<omitted: 2 entries>"
    assert snapshot["accounts"][0]["resource_groups"] == "<omitted: 1 entry>"
    text = json.dumps(snapshot)
    assert [value for value in PRIVATE_VALUES if value in text] == []


@pytest.mark.parametrize("change", [str, str.upper])
def test_report_log_hides_every_accounts_values_in_any_case(tmp_path: Path, change) -> None:
    values = [change(value) for value in PRIVATE_VALUES]
    lines = [f"ERROR x: ({value}) could not be listed: id={value}." for value in values]
    excerpt = _report(tmp_path, _config(), lines).log_excerpt

    assert excerpt.count("could not be listed") == len(values)
    assert [value for value in values if value.lower() in excerpt.lower()] == []


def test_a_resource_path_hides_even_an_ordinary_group_name(tmp_path: Path) -> None:
    path = (
        f"/subscriptions/{SUB_A}/resourceGroups/web/providers/"
        "Microsoft.Compute/virtualMachines/prod/start"
    )
    excerpt = _report(tmp_path, _config(), [
        f"ERROR POST {path} failed", "INFO the web server of prod started",
    ]).log_excerpt

    assert SUB_A not in excerpt
    assert "resourceGroups/web/" not in excerpt
    assert "virtualMachines/prod/" not in excerpt
    assert "providers/Microsoft.Compute/virtualMachines/" in excerpt
    assert "the web server of prod started" in excerpt


def test_report_hides_what_is_no_longer_in_the_config() -> None:
    old = "eeeeeeee-6666-6666-6666-666666666666"  # leak-guard:allow, a made-up ID
    line = (
        f"/SUBSCRIPTIONS/{old}/resourcegroups/initech-rg.%28old%29/x "
        f"https://login.microsoftonline.com/{old}/oauth2/v2.0/token "
        "login.microsoftonline.us/initech.onmicrosoft.com/v2.0 "
        f"Trace ID: {old} Correlation ID: {old}"
    )
    shown = InventoryScrubber.from_inventory([], {}).scrub_text(line)

    assert old not in shown and "initech" not in shown
    assert "/oauth2/v2.0/token" in shown


def test_a_shared_sign_in_address_stays_readable() -> None:
    text = "login.microsoftonline.com/common/discovery/instance"
    assert RedactionService().redact_azure_names(text) == text


def test_a_secret_reference_is_no_secret_to_replace() -> None:
    config = asdict(_config())
    config["azure"]["client_secret"] = "$AZURE_SECRET"
    scrubber = InventoryScrubber.from_inventory([], config)

    assert scrubber.replace_known("set $AZURE_SECRET") == "set $AZURE_SECRET"
    assert EXTRA_SECRET not in scrubber.replace_known(f"got {EXTRA_SECRET}")


@pytest.mark.parametrize("azure", [
    None, "x", {"accounts": "x"}, {"accounts": [None, 3]},
    {"client_secret": ["x"], "subscription_ids": "x", "resource_groups": 4},
])
def test_malformed_azure_settings_do_not_break_the_scrubber(azure) -> None:
    InventoryScrubber.from_inventory([], {"azure": azure}).scrub_text("a line")


# ---------------------------------------------------------------------------
# Config sync
# ---------------------------------------------------------------------------

def _sync(local: AppConfig) -> ConfigSyncService:
    manager = MagicMock()
    manager.get.return_value = local
    manager._deserialize.side_effect = lambda data: data
    api = MagicMock()
    api.post = AsyncMock()
    return ConfigSyncService(api, manager)


def _pull(local: AppConfig, remote: dict) -> dict:
    service = _sync(local)
    service.apply_remote_config(remote)
    return service._config_manager.save.call_args.args[0]["azure"]


@pytest.mark.parametrize("secret", [SECRET, "$AZURE_SECRET", "file:~/azure-secret"])
def test_no_client_secret_is_uploaded(secret: str) -> None:
    config = _config()
    config.azure.client_secret = secret
    stripped = _sync(config)._strip_sensitive(asdict(config))["azure"]

    assert "client_secret" not in stripped
    assert "client_secret" not in stripped["accounts"][0]
    assert stripped["tenant_id"] == TENANT
    assert config.azure.client_secret == secret


def test_pull_keeps_this_devices_secrets() -> None:
    remote = _sync(_config())._strip_sensitive(asdict(_config()))
    remote["azure"]["accounts"][0]["label"] = "GLOBEX-TEAM"  # labels ignore case

    azure = _pull(_config(), remote)

    assert azure["client_secret"] == SECRET
    assert azure["accounts"][0]["client_secret"] == EXTRA_SECRET


def test_pull_of_a_snapshot_without_extra_accounts_keeps_the_local_ones() -> None:
    remote = asdict(AppConfig())
    del remote["azure"]["accounts"]

    accounts = _pull(_config(), remote)["accounts"]

    assert [a["client_secret"] for a in accounts] == [EXTRA_SECRET]


# ---------------------------------------------------------------------------
# Demo mode
# ---------------------------------------------------------------------------

def test_the_replacer_hides_the_identifying_values() -> None:
    values = identifying_values(_config())
    known = InventoryScrubber.for_fleet(
        RedactionService(), [], [*values["ids"], *values["names"]],
    )
    named = [value for value in PRIVATE_VALUES if value not in (SECRET, EXTRA_SECRET)]
    shown = known.replace_known(" | ".join(value.upper() for value in named))

    assert [value for value in named if value.upper() in shown] == []


def test_demo_text_hides_the_names_in_a_resource_path() -> None:
    line = f"/subscriptions/{SUB_A}/resourceGroups/web/x"
    redaction = RedactionService()
    shown = redaction.scrub_stream(line)

    assert SUB_A not in shown and "/web/" not in shown
    assert redaction.scrub_stream(shown) == shown


@pytest.fixture
def azure_family():
    """Azure as a registered family, whether or not the app registers it yet."""
    if descriptor_for("azure") is not None:
        yield
        return
    register_provider(
        ProviderDescriptor("azure", "Azure", frozenset(("list",))),
        accounts=lambda config: [], builtin=True,
    )
    yield
    unregister_provider("azure")


def test_the_server_id_gets_a_stand_in_like_other_providers(azure_family) -> None:
    row = {
        "id": f"azure-{VM_ID}", "native_id": VM_ID, "name": "web-1",
        "provider": "azure", "account": "azure",
        "tags": {"azure-subscription": SUB_A, "azure-resource-group": "acme-shop-rg"},
    }
    shown = RedactionService().redact_instance(dict(row, tags=dict(row["tags"])))

    assert shown["id"].startswith("azure-") and VM_ID not in shown["id"]
    assert shown["native_id"] == shown["id"].removeprefix("azure-")
    assert SUB_A not in json.dumps(shown) and "acme-shop-rg" not in json.dumps(shown)


def test_report_log_hides_the_server_id(azure_family) -> None:
    rows = [{"id": f"azure-{VM_ID}", "native_id": VM_ID, "name": "web-1"}]
    shown = InventoryScrubber.from_inventory(rows, {}).scrub_text(
        f"azure-{VM_ID} and vmId {VM_ID.upper()} were not found",
    )

    assert VM_ID not in shown.lower()
