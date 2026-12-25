"""What Google Cloud settings must not reach: reports, other devices, demo screens."""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.app import ServonautApp
from servonaut.config.schema import AppConfig, GCPAccount
from servonaut.providers.descriptors import (
    ProviderDescriptor,
    project_of,
    register_provider,
    unregister_provider,
)
from servonaut.services.api_client import APIClient
from servonaut.services.bug_report_service import BugReportConsent, BugReportService
from servonaut.services.config_sync_service import ConfigSyncService
from servonaut.services.gcp.known_values import known_values
from servonaut.services.redaction_service import RedactionService
from servonaut.services.vault.auto_bind import is_personal_server
from tests.gcp_fakes import CLIENT_EMAIL, service_account_info, user_login_info, write_json

# Made-up names that look like nothing the scrubber would catch by shape.
BLOCK_PROJECT = "acme-shop-prod"
EXTRA_PROJECT = "globex-lab-42"
BLOCK_KEY = "~/keys/acme-first-sa.json"
EXTRA_KEY = "~/keys/globex-second-sa.json"
EXTRA_LABEL = "globex-team"
PRIVATE_VALUES = (
    BLOCK_PROJECT, EXTRA_PROJECT, "acme-first-sa.json", "globex-second-sa.json",
    "acme-first-label", EXTRA_LABEL, "acmeoperator", "globexoperator",
)


def _config() -> AppConfig:
    config = AppConfig()
    config.gcp.enabled = True
    config.gcp.label = "acme-first-label"
    config.gcp.project_ids = [BLOCK_PROJECT]
    config.gcp.sign_in = "key_file"
    config.gcp.credentials_path = BLOCK_KEY
    config.gcp.default_username = "acmeoperator"
    config.gcp.accounts = [GCPAccount(
        label=EXTRA_LABEL, project_ids=[EXTRA_PROJECT], sign_in="key_file",
        credentials_path=EXTRA_KEY, default_username="globexoperator",
    )]
    return config


# ---------------------------------------------------------------------------
# Bug reports
# ---------------------------------------------------------------------------

def _report_service(tmp_path: Path, config: AppConfig, log_lines) -> BugReportService:
    log = tmp_path / "servonaut.log"
    log.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    manager = MagicMock()
    manager.get.return_value = config
    update = MagicMock(current_version="2.40.0")
    update.detect_install_method.return_value = "pipx"
    return BugReportService(
        config_manager=manager,
        api_client=MagicMock(spec=APIClient),
        auth_service=MagicMock(access_token=None),
        update_service=update,
        log_path=log,
    )


def _collect(service: BugReportService):
    return service.collect_diagnostics(
        consent=BugReportConsent(
            include_logs=True, include_config=True,
            include_anonymous_telemetry=False, channel="github",
        ),
        instances=[],
    )


def test_report_leaves_out_the_accounts_projects_and_key_paths(tmp_path: Path) -> None:
    service = _report_service(tmp_path, _config(), ["INFO started"])
    snapshot = _collect(service).config_snapshot["gcp"]

    assert snapshot["credentials_path"] == "<omitted>"
    assert snapshot["accounts"][0]["credentials_path"] == "<omitted>"
    assert snapshot["project_ids"] == "<omitted: 1 entry>"
    assert snapshot["accounts"][0]["project_ids"] == "<omitted: 1 entry>"
    text = json.dumps(snapshot)
    assert [value for value in PRIVATE_VALUES if value in text] == []


def test_report_log_hides_every_accounts_values(tmp_path: Path) -> None:
    service = _report_service(tmp_path, _config(), [
        f"ERROR {value} could not be listed" for value in PRIVATE_VALUES
    ])
    excerpt = _collect(service).log_excerpt

    assert excerpt.count("could not be listed") == len(PRIVATE_VALUES)
    assert [value for value in PRIVATE_VALUES if value in excerpt] == []


def test_report_log_hides_a_project_in_a_request_url_after_it_was_removed(
    tmp_path: Path,
) -> None:
    service = _report_service(tmp_path, AppConfig(), [
        "INFO HTTP Request: GET https://compute.googleapis.com/compute/v1/"
        "projects/initech-former-7/aggregated/instances?maxResults=500",
        'INFO File "/srv/projects/servonaut/app.py"',
    ])
    excerpt = _collect(service).log_excerpt

    assert "initech-former-7" not in excerpt
    assert "/aggregated/instances" in excerpt
    assert "/srv/projects/servonaut/app.py" in excerpt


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
    return service._config_manager.save.call_args.args[0]["gcp"]


def test_no_key_file_path_is_uploaded() -> None:
    config = _config()
    stripped = _sync(config)._strip_sensitive(asdict(config))

    assert "credentials_path" not in stripped["gcp"]
    assert "credentials_path" not in stripped["gcp"]["accounts"][0]
    assert stripped["gcp"]["accounts"][0]["project_ids"] == [EXTRA_PROJECT]
    assert config.gcp.accounts[0].credentials_path == EXTRA_KEY


def test_a_path_without_a_sign_in_choice_is_uploaded_as_a_key_file_sign_in() -> None:
    config = _config()
    config.gcp.sign_in = ""
    config.gcp.accounts[0].sign_in = ""
    config.gcp.accounts.append(GCPAccount(label="machine-one"))
    gcp = _sync(config)._strip_sensitive(asdict(config))["gcp"]

    assert gcp["sign_in"] == "key_file"
    assert [a["sign_in"] for a in gcp["accounts"]] == ["key_file", ""]


def test_pull_keeps_this_devices_paths_and_drops_the_snapshots() -> None:
    remote = asdict(_config())
    remote["gcp"]["credentials_path"] = "/elsewhere/block.json"
    remote["gcp"]["accounts"][0]["credentials_path"] = "/elsewhere/extra.json"
    remote["gcp"]["accounts"][0]["label"] = EXTRA_LABEL.upper()  # labels ignore case

    gcp = _pull(_config(), remote)

    assert gcp["credentials_path"] == BLOCK_KEY
    assert gcp["accounts"][0]["credentials_path"] == EXTRA_KEY


def test_pull_gives_no_path_to_an_account_only_the_snapshot_has() -> None:
    remote = asdict(_config())
    remote["gcp"]["accounts"].append({
        "label": "initech", "project_ids": ["initech-web-1"],
        "credentials_path": "/elsewhere/initech.json",  # from an older release
    })

    added = _pull(_config(), remote)["accounts"][1]

    assert not added.get("credentials_path")
    assert added["sign_in"] == "key_file"  # never the machine's own login


def test_pull_of_a_snapshot_with_a_path_on_a_device_without_one() -> None:
    local = AppConfig()
    remote = asdict(AppConfig())
    remote["gcp"] = {"project_ids": [BLOCK_PROJECT], "credentials_path": "/elsewhere/a.json"}

    gcp = _pull(local, remote)

    assert not gcp.get("credentials_path")
    assert gcp["sign_in"] == "key_file"


def test_pull_of_a_snapshot_without_extra_accounts_keeps_the_local_ones() -> None:
    remote = asdict(AppConfig())
    del remote["gcp"]["accounts"]

    accounts = _pull(_config(), remote)["accounts"]

    assert [a["label"] for a in accounts] == [EXTRA_LABEL]
    assert accounts[0]["credentials_path"] == EXTRA_KEY


@pytest.mark.parametrize("gcp", [None, "x", {"accounts": "x"}, {"accounts": [None, 3]}])
def test_malformed_gcp_settings_do_not_break_the_pull(gcp) -> None:
    remote = asdict(AppConfig())
    remote["gcp"] = gcp
    _sync(AppConfig()).apply_remote_config(remote)


# ---------------------------------------------------------------------------
# Demo mode
# ---------------------------------------------------------------------------

def test_the_default_label_stays_and_any_other_gets_a_stand_in() -> None:
    redaction = RedactionService()

    assert redaction.redact_account_label("gcp") == "gcp"
    assert redaction.redact_account_label(EXTRA_LABEL) != EXTRA_LABEL


def test_known_values_hold_every_project_and_key_identity(tmp_path: Path) -> None:
    config = _config()
    config.gcp.enabled = False  # switched off accounts are hidden too
    config.gcp.credentials_path = write_json(tmp_path / "sa.json", service_account_info())
    config.gcp.accounts[0].credentials_path = write_json(
        tmp_path / "login.json", user_login_info())

    assert known_values(config) == (BLOCK_PROJECT, EXTRA_PROJECT, CLIENT_EMAIL)


def test_demo_mode_hides_projects_and_key_identities_in_a_notice(tmp_path: Path) -> None:
    config = _config()
    config.gcp.credentials_path = write_json(tmp_path / "sa.json", service_account_info())
    app = SimpleNamespace(
        demo_mode=True, redaction_service=RedactionService(), _instances_pristine=[],
        _fleet_generation=0, _demo_known_cache=None,
        config_manager=SimpleNamespace(get=lambda: config),
    )
    app._demo_known_identifiers = lambda: ServonautApp._demo_known_identifiers(app)

    shown = ServonautApp.redact_display_text(
        app, f"{CLIENT_EMAIL} may not list the servers of {EXTRA_PROJECT}.",
    )

    assert CLIENT_EMAIL not in shown and EXTRA_PROJECT not in shown
    assert "may not list the servers of" in shown


@pytest.mark.parametrize("content", [None, "not json", "[]", '{"type": "external_account"}'])
def test_an_unusable_key_file_gives_no_identity(tmp_path: Path, content) -> None:
    key = tmp_path / "key.json"
    if content is not None:
        key.write_text(content, encoding="utf-8")
    config = _config()
    config.gcp.credentials_path = str(key)
    config.gcp.accounts = []

    assert known_values(config) == (BLOCK_PROJECT,)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs a named pipe")
def test_known_values_do_not_open_a_pipe(tmp_path: Path) -> None:
    pipe = tmp_path / "key.json"
    os.mkfifo(pipe)
    config = _config()
    config.gcp.credentials_path = str(pipe)
    config.gcp.accounts = []

    assert known_values(config) == (BLOCK_PROJECT,)  # an ordinary open would hang


def test_a_machine_sign_in_reads_no_leftover_key_file(tmp_path: Path) -> None:
    config = _config()
    config.gcp.sign_in = "machine"
    config.gcp.credentials_path = write_json(tmp_path / "sa.json", service_account_info())
    config.gcp.accounts = []

    assert known_values(config) == (BLOCK_PROJECT,)


# ---------------------------------------------------------------------------
# Vault auto-binding
# ---------------------------------------------------------------------------

@pytest.fixture
def example_family():
    register_provider(
        ProviderDescriptor("examplecloud", "Example Cloud", frozenset(("list",))),
        accounts=lambda config: [],
    )
    yield "examplecloud"
    unregister_provider("examplecloud")


def test_servers_of_registered_providers_are_the_users_own(example_family) -> None:
    row = {"id": "examplecloud-1", "name": "web-1", "provider": example_family}

    assert is_personal_server(row)
    assert not is_personal_server({**row, "is_shared": True})


def test_google_cloud_servers_are_the_users_own() -> None:
    assert is_personal_server({"id": "gcp-1", "name": "web-1", "provider": "gcp"})


def test_demo_mode_hides_the_project_of_a_server() -> None:
    row = {
        "id": "gcp-1", "native_id": "1", "name": "web-1", "provider": "gcp", "account": "gcp",
        "tags": {"gcp-project": "example-shop"},
    }
    assert project_of(row) == "example-shop"
    shown = project_of(RedactionService().redact_instance(row))
    assert shown and "example-shop" not in shown
