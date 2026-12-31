"""What connector accounts must not reach: reports, demo screens, other devices."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.app import ServonautApp
from servonaut.config.schema import (
    AppConfig,
    ConnectorAccount,
    ConnectorProviderConfig,
    HiddenCustomServer,
)
from servonaut.connectors.known_values import known_values, report_values
from servonaut.connectors.store import ConnectorStore, Record
from servonaut.providers.descriptors import (
    ProviderDescriptor,
    register_provider,
    unregister_provider,
)
from servonaut.services.api_client import APIClient
from servonaut.services.bug_report_service import BugReportConsent, BugReportService
from servonaut.services.config_sync_service import ConfigSyncService
from servonaut.services.redaction_service import RedactionService

FAMILY = "examplecloud"
LABEL = "globex-team"
UID = "0123456789abcdef" * 2
TENANT = "acme-holdings"
PROJECT = "Initech Billing"
API_HOST = "api.acme-corp.example"
API_URL = f"https://{API_HOST}/t/9"
CA_FILE = "/srv/initech/certs/initech-ca.pem"
PLAIN_SECRET = "s3cr3t-plain-token"
ENV_SECRET = "s3cr3t-from-env"
FILE_SECRET = "s3cr3t-from-file"
HIDDEN = "umbrella-box"
SERVER = "hooli-frontend"
REGION = "hooli-hq"
TYPE = "hooli-large"

PRIVATE = (
    LABEL, UID, TENANT, PROJECT, API_HOST, "initech-ca.pem", PLAIN_SECRET,
    ENV_SECRET, FILE_SECRET, HIDDEN,
)


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INITECH_TOKEN", ENV_SECRET)


@pytest.fixture
def registered_family():
    register_provider(
        ProviderDescriptor(FAMILY, "Example Cloud (unreviewed)", frozenset(("list",))),
        accounts=lambda config: [],
    )
    yield
    unregister_provider(FAMILY)


def _secret_file(tmp_path: Path) -> str:
    path = tmp_path / "token"
    path.write_text(FILE_SECRET + "\n", encoding="utf-8")
    return f"file:{path}"


def _config(tmp_path: Path, *, enabled: bool = True) -> AppConfig:
    config = AppConfig()
    config.connectors.providers = [ConnectorProviderConfig(
        family=FAMILY, enabled=enabled,
        accounts=[ConnectorAccount(
            uid=UID, label=LABEL,
            settings={
                "tenant": TENANT, "projects": [PROJECT], "api": API_URL, "stopped": True,
            },
            secrets={
                "token": PLAIN_SECRET, "env": "$INITECH_TOKEN", "file": _secret_file(tmp_path),
            },
            paths={"ca": CA_FILE},
        )],
    )]
    config.connectors.hidden_custom_servers = [HiddenCustomServer(name=HIDDEN, family=FAMILY)]
    return config


def _row() -> dict:
    return {
        "id": f"{FAMILY}-77001", "native_id": "77001", "provider": FAMILY, "name": SERVER,
        "account": LABEL, "region": REGION, "type": TYPE, "public_ip": "9.9.9.9",
    }


def _log() -> list:
    cache = f"/var/cache/{FAMILY}_cache.{LABEL}.json"
    return [
        f"2026-01-05 10:00:00 WARNING connector {FAMILY}/{LABEL} could not list",
        f"GET {API_URL} failed for {API_HOST} tenant={TENANT} project {PROJECT}",
        f"token={PLAIN_SECRET} env x{ENV_SECRET}y file {FILE_SECRET}",
        f"reading {cache} and {cache}.listing and {CA_FILE}",
        f"home /var/data/connectors/homes/{FAMILY}/{UID}/tmp hidden {HIDDEN}",
        f"server {SERVER} in {REGION} of type {TYPE}",
    ]


def _install(folder: Path, root: Path) -> None:
    folder.mkdir(parents=True)
    (folder / "connector.toml").write_text(
        'contract = 1\nid = "community/examplecloud"\nfamily = "examplecloud"\n'
        'title = "Initech Internal"\nversion = "1.2.3"\nsummary = "Lists servers."\n'
        'license = "MIT"\nsource = "https://github.com/example/connector"\n'
        'capabilities = ["list"]\nhosts = ["api.example.test"]\n'
        '[runtime]\npython = ">=3.12"\nmodule = "examplecloud_connector"\n',
        encoding="utf-8",
    )
    ConnectorStore(root, 1.0).add(Record(
        family=FAMILY, id=f"community/{FAMILY}", title="Initech Internal", version="1.2.3",
        origin="folder", path=str(folder), python="/srv/initech/venv/bin/python",
        module="examplecloud_connector", manifest_sha256="0" * 64, added_at="2026-01-05",
    ))


@pytest.fixture
def store_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "store"
    monkeypatch.setattr(
        "servonaut.connectors.known_values.default_root", lambda: root,
    )
    return root


def _report(tmp_path: Path, config: AppConfig, rows: list) -> str:
    log = tmp_path / "servonaut.log"
    log.write_text("\n".join(_log()) + "\n", encoding="utf-8")
    manager = MagicMock()
    manager.get.return_value = config
    updates = MagicMock(current_version="2.27.0")
    updates.detect_install_method.return_value = "pipx"
    api = MagicMock(spec=APIClient)
    api.post = AsyncMock()
    service = BugReportService(
        config_manager=manager, api_client=api,
        auth_service=MagicMock(access_token=None), update_service=updates, log_path=log,
    )
    payload = service.collect_diagnostics(
        consent=BugReportConsent(
            include_logs=True, include_config=True,
            include_anonymous_telemetry=True, channel="github",
        ),
        instances=rows,
    )
    return json.dumps(asdict(payload))


def test_a_report_holds_nothing_of_a_connector_account(
    tmp_path: Path, store_root: Path, registered_family,
) -> None:
    folder = tmp_path / "initech-src"
    _install(folder, store_root)

    report = _report(tmp_path, _config(tmp_path), [_row()])

    for value in (
        *PRIVATE, SERVER, REGION, TYPE, "9.9.9.9", str(folder), "/srv/initech",
        "Initech Internal",
    ):
        assert value not in report, value


def test_a_report_says_how_many_accounts_a_connector_has(
    tmp_path: Path, store_root: Path,
) -> None:
    _install(tmp_path / "src", store_root)

    report = json.loads(_report(tmp_path, _config(tmp_path), []))

    assert report["config_snapshot"]["connectors"]["providers"] == [{
        "enabled": True, "accounts": 1, "connector": "connector:local",
        "origin": "folder", "version": "1.2.3", "capabilities": ["list"],
    }]


@pytest.mark.parametrize("broken", ["manifest", "records", "disabled", "settings"])
def test_a_broken_or_disabled_connector_does_not_fail_a_report(
    tmp_path: Path, store_root: Path, broken: str,
) -> None:
    _install(tmp_path / "src", store_root)
    config = _config(tmp_path, enabled=broken != "disabled")
    if broken == "manifest":
        (tmp_path / "src" / "connector.toml").write_text("not = [toml", encoding="utf-8")
    if broken == "records":
        (store_root / "installed.json").write_text("{", encoding="utf-8")
    if broken == "settings":  # a hand-edited file may hold any shape
        config.connectors.providers[0].accounts[0].settings["odd"] = [{"url": "http://["}, 7, None]

    report = _report(tmp_path, config, [])

    for value in PRIVATE:
        assert value not in report, value


def test_unreadable_connector_files_leave_the_config_values_hidden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("servonaut.connectors.known_values.report_values", fail)
    monkeypatch.setattr("servonaut.connectors.known_values.summaries", fail)

    report = _report(tmp_path, _config(tmp_path), [])

    assert LABEL not in report and PLAIN_SECRET not in report
    assert "<omitted: 1 entries>" in report


def test_a_secret_of_several_lines_is_hidden_line_by_line(
    tmp_path: Path, store_root: Path,
) -> None:
    config = _config(tmp_path)
    config.connectors.providers[0].accounts[0].secrets = {
        "key": "first-line-of-key\nsecond-line-of-key",
    }

    values = report_values(asdict(config.connectors))

    assert ("secret", "second-line-of-key") in values


def test_a_proxy_password_counts_as_a_secret(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://me:pr0xy-pass@proxy.example:8080")  # leak-guard:allow, made up

    values = known_values(asdict(_config(tmp_path).connectors))

    assert ("secret", "pr0xy-pass") in values


def test_config_values_are_read_without_opening_files(tmp_path: Path) -> None:
    values = known_values(asdict(_config(tmp_path).connectors))

    assert FILE_SECRET not in str(values)


# ---------------------------------------------------------------------------
# Demo mode
# ---------------------------------------------------------------------------


def _demo_app(config: AppConfig):
    app = SimpleNamespace(
        demo_mode=True, redaction_service=RedactionService(), _instances_pristine=[],
        _demo_known_cache=None, _fleet_generation=1,
        config_manager=SimpleNamespace(get=lambda: config),
    )
    app._demo_known_identifiers = lambda: ServonautApp._demo_known_identifiers(app)
    return app


def test_demo_messages_hide_what_a_connector_account_holds(tmp_path: Path) -> None:
    app = _demo_app(_config(tmp_path))
    message = (
        f"{LABEL}: {TENANT} {PROJECT} at {API_HOST} with {PLAIN_SECRET} and "
        f"x{ENV_SECRET} in homes/{FAMILY}/{UID} read {CA_FILE} for {HIDDEN}"
    )

    shown = ServonautApp.redact_display_text(app, message)

    for value in (*PRIVATE[:6], PLAIN_SECRET, ENV_SECRET, HIDDEN):
        assert value not in shown, value


def test_a_setting_that_names_nobody_stays_readable_and_a_secret_never_does(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path)
    account = config.connectors.providers[0].accounts[0]
    account.settings = {
        "limit": "100", "scope": "all", "kind": ["Server", "none", "any"],
        "number": "482913", "team": "initech",
    }
    account.secrets = {"pin": "4821", "word": "listed"}
    app = _demo_app(config)

    shown = ServonautApp.redact_display_text(
        app, "100 of all server rows, none or any; 482913 initech 4821 listed",
    )

    assert shown.startswith("100 of all server rows, none or any; ")
    for value in ("482913", "initech", "4821", "listed"):
        assert value not in shown, value


def test_demo_rows_hide_region_and_type_of_a_connector_server(registered_family) -> None:
    redaction = RedactionService()
    row = redaction.redact_instance(_row())

    assert REGION not in row.values() and TYPE not in row.values()
    assert SERVER not in row.values() and LABEL not in row.values()
    assert redaction.redact_instance(dict(row))["region"] == row["region"]


def test_region_and_type_of_other_servers_stay() -> None:
    row = {"id": "i-0acme00000000001", "region": "us-east-1", "type": "t3.micro"}

    shown = RedactionService().redact_instance(dict(row))

    assert (shown["region"], shown["type"]) == ("us-east-1", "t3.micro")


# ---------------------------------------------------------------------------
# Other devices, and no connectors at all
# ---------------------------------------------------------------------------


def test_config_sync_never_sends_connectors(tmp_path: Path) -> None:
    local = asdict(_config(tmp_path))

    sent = ConfigSyncService.__new__(ConfigSyncService)._strip_sensitive(local)

    assert "connectors" not in sent


def test_without_connectors_nothing_of_them_is_loaded(tmp_path: Path) -> None:
    script = (
        "import sys\n"
        "from dataclasses import asdict\n"
        "from servonaut.config.schema import AppConfig\n"
        "from servonaut.services.report_scrubber import InventoryScrubber\n"
        "InventoryScrubber.from_inventory([], asdict(AppConfig()))\n"
        "assert 'servonaut.connectors.known_values' not in sys.modules\n"
        "assert 'mcp' not in sys.modules\n"
        "import servonaut.connectors.known_values\n"
        "assert 'mcp' not in sys.modules\n"
    )
    source = Path(__file__).resolve().parents[2] / "src"

    subprocess.run(
        [sys.executable, "-c", script], check=True,
        env={**os.environ, "HOME": str(tmp_path), "PYTHONPATH": str(source)},
    )
