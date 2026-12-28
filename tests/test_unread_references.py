"""A token reference that yields nothing is named, not reported as "not configured"."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from textual.widgets import Static

from servonaut.config.schema import (
    AIProviderConfig,
    AppConfig,
    AWSConfig,
    HetznerAccount,
    HetznerConfig,
    ObjectStorageConfig,
    OVHConfig,
)
from servonaut.config.secrets import reference_problem, resolve_secret, unresolved_reason
from servonaut.screens._provider_accounts import hetzner_token_problem
from servonaut.screens.settings.panels.hetzner import HetznerPanel
from servonaut.screens.settings.panels.ovh import OvhPanel
from servonaut.services.ai_analysis_service import AIAnalysisService
from servonaut.services.aws_client_factory import AWSClientFactory
from servonaut.services.hetzner_robot_api import RobotConnection, RobotError
from servonaut.services.hetzner_service import HetznerNotConfiguredError, HetznerService
from servonaut.services.ip_enrichment_service import abuseipdb_key_problem
from servonaut.services.object_storage_factory import (
    build_aws_object_storage,
    build_keyed_object_storage,
    storage_problem,
)
from servonaut.services.ovh_service import OVHCredentialError, OVHService, _classify_ovh_error
from servonaut.services.report_scrubber import InventoryScrubber
from tests.test_settings_panels_roundtrip import _PanelHost, _temp_config_manager

_UNSET = "SERVONAUT_TEST_UNSET_TOKEN"


@pytest.fixture(autouse=True)
def _no_ambient_token(monkeypatch, tmp_path):
    monkeypatch.delenv(_UNSET, raising=False)
    monkeypatch.delenv("HCLOUD_TOKEN", raising=False)
    monkeypatch.setattr(
        "servonaut.services.hetzner_service._HCLOUD_DEFAULT_TOKEN_FILE", tmp_path / "no-hcloud-token",
    )


def _not_text(tmp_path):
    path = tmp_path / "token.bin"
    path.write_bytes(b"\xff\xfe\xff secret-bytes \x80")
    return path


def test_each_kind_of_reference_says_why(tmp_path, monkeypatch):
    missing = tmp_path / "gone.txt"
    empty = tmp_path / "empty.txt"
    empty.write_text("\n")

    assert unresolved_reason(f"file:{missing}") == f"the file {missing} is missing"
    assert unresolved_reason(f"file:{_not_text(tmp_path)}").endswith("token.bin can't be read as text")
    assert unresolved_reason(f"file:{tmp_path}").endswith("can't be read as text")
    assert unresolved_reason(f"file:{empty}") == f"the file {empty} is empty"
    assert unresolved_reason(f"${_UNSET}") == f"the variable ${_UNSET} is not set"
    monkeypatch.setenv(_UNSET, "")
    assert unresolved_reason(f"${_UNSET}") == f"the variable ${_UNSET} is empty"


@pytest.mark.parametrize("value", ["", "plain-token", None, 7])
def test_no_reference_has_nothing_to_say(value):
    assert unresolved_reason(value) == ""


def test_a_password_read_as_a_reference_is_not_repeated():
    said = reference_problem("password", [("password setting", "$Hunter2-Pa55word")])

    assert said == "The password could not be read: the variable it names is not set (password setting)."


@pytest.mark.parametrize("reference", [f"${_UNSET}", "file:/nonexistent/token.txt"])
def test_hetzner_names_the_reference(reference):
    service = HetznerService(HetznerConfig(enabled=True, api_token=reference))

    with pytest.raises(HetznerNotConfiguredError) as refused:
        service.resolve_token()

    said = str(refused.value)
    assert said.startswith("The Hetzner Cloud API token could not be read: the ")
    assert "config.hetzner.api_token" in said and "No Hetzner" not in said


def test_hetzner_without_a_token_says_what_it_did():
    with pytest.raises(HetznerNotConfiguredError, match="^No Hetzner Cloud API token configured"):
        HetznerService(HetznerConfig(enabled=True)).resolve_token()


def test_ovh_names_the_reference_wherever_its_failure_is_said(monkeypatch):
    pytest.importorskip("ovh")
    service = OVHService(OVHConfig(enabled=True, application_key=f"${_UNSET}"), allow_ambient_config=False)

    with pytest.raises(OVHCredentialError) as refused:
        service._get_client()

    said = str(refused.value)
    assert said == f"The OVH credentials could not be read: the variable ${_UNSET} is not set (ovh.application_key)."
    assert _classify_ovh_error(refused.value) == said


def test_robot_names_the_reference():
    settings = SimpleNamespace(
        enabled=True, username="robot-user", password=f"${_UNSET}", request_timeout_seconds=5,
    )

    with pytest.raises(RobotError, match=r"variable \$SERVONAUT_TEST_UNSET_TOKEN is not set \(password setting\)"):
        RobotConnection.for_settings(settings)


def test_abuseipdb_names_the_reference():
    said = abuseipdb_key_problem(SimpleNamespace(abuseipdb_api_key="file:/nonexistent/abuse.key"))

    assert said == (
        "The AbuseIPDB API key could not be read: the file /nonexistent/abuse.key is missing (abuseipdb_api_key)."
    )
    assert abuseipdb_key_problem(SimpleNamespace(abuseipdb_api_key="")) == ""


@pytest.mark.parametrize("path", ["~/acme-web/token.txt", "/srv/acme-web/token.txt"])
def test_a_bug_report_does_not_carry_the_path(path):
    scrubber = InventoryScrubber.from_inventory([], {"hetzner": {"api_token": f"file:{path}"}})

    report = scrubber.scrub_text(f"The token could not be read: the file {path} is missing.")

    assert "acme-web" not in report


def _app(**hetzner):
    config = SimpleNamespace(hetzner=HetznerConfig(**hetzner))
    return SimpleNamespace(config_manager=SimpleNamespace(get=lambda: config))


def test_the_screens_say_it_only_for_a_switched_on_provider():
    broken = hetzner_token_problem(_app(enabled=True, api_token=f"${_UNSET}"))

    assert broken.startswith("The Hetzner Cloud API token could not be read: ")
    assert hetzner_token_problem(_app(enabled=False, api_token=f"${_UNSET}")) == ""
    assert hetzner_token_problem(_app(enabled=True)) == ""


@pytest.mark.parametrize(("key", "said"), [
    (f"${_UNSET}", f"The API key for openai could not be read: the variable ${_UNSET} is not set"),
    ("", "API key is not configured for openai."),
])
def test_log_analysis_names_the_reference(key, said):
    config = AIProviderConfig(provider="openai", openai_api_key=key)
    service = AIAnalysisService(SimpleNamespace(get=lambda: SimpleNamespace(ai_provider=config, ai_system_prompt="")))

    result = asyncio.run(service.analyze_text("a log line"))

    assert result["content"].startswith(said)


def test_the_command_line_does_not_call_it_not_configured(capsys):
    from servonaut.cli.hetzner import _build_ambient_service

    config = AppConfig(hetzner=HetznerConfig(enabled=True, api_token=f"${_UNSET}"))

    with pytest.raises(SystemExit) as stopped:
        _build_ambient_service(None, config)

    assert stopped.value.code == 2
    assert capsys.readouterr().err == (
        "The Hetzner Cloud API token could not be read: "
        f"the variable ${_UNSET} is not set (config.hetzner.api_token).\n"
    )


_NO_SUCH_USER = "~no-such-user-here/key.txt"


def test_a_path_of_an_unknown_user_reads_as_nothing():
    assert resolve_secret(f"file:{_NO_SUCH_USER}") == ""


def test_a_path_of_an_unknown_user_is_named_as_written():
    assert unresolved_reason(f"file:{_NO_SUCH_USER}") == f"the file {_NO_SUCH_USER} can't be found"


def test_a_path_of_an_unknown_user_is_still_kept_out_of_a_bug_report():
    scrubber = InventoryScrubber.from_inventory([], {"abuseipdb_api_key": f"file:{_NO_SUCH_USER}"})

    scrubbed = scrubber.scrub_text(f"could not read {_NO_SUCH_USER}")

    assert _NO_SUCH_USER not in scrubbed


def test_demo_mode_gets_the_general_sentence_not_the_path(tmp_path):
    app = _app(enabled=True, api_token=f"file:{tmp_path / 'gone'}")
    assert hetzner_token_problem(app) != ""

    app.demo_mode = True

    assert hetzner_token_problem(app) == ""


@pytest.mark.parametrize("provider", ["hetzner", "ovh"])
def test_object_storage_with_unreadable_keys_is_left_out_and_says_why(provider, tmp_path, caplog):
    storage = ObjectStorageConfig(
        access_key=f"file:{tmp_path / 'gone'}", secret_key=f"${_UNSET}",
        region="nbg1" if provider == "hetzner" else "gra",
    )

    with caplog.at_level("WARNING"):
        assert build_keyed_object_storage(provider, storage) is None

    assert f"the file {tmp_path / 'gone'} is missing (object_storage.access_key)" in caplog.text
    assert f"the variable ${_UNSET} is not set (object_storage.secret_key)" in caplog.text


def test_aws_object_storage_still_uses_the_account_and_says_which_key_was_not_read(caplog):
    with caplog.at_level("WARNING"):
        service = build_aws_object_storage(ObjectStorageConfig(access_key=f"${_UNSET}"), "eu-west-1")

    assert service is not None
    assert f"the variable ${_UNSET} is not set (object_storage.access_key)" in caplog.text


def test_the_storage_reason_is_the_one_of_the_account_asked_for():
    config = AppConfig(hetzner=HetznerConfig(
        object_storage=ObjectStorageConfig(access_key="plain"),
        accounts=[HetznerAccount(label="staging", object_storage=ObjectStorageConfig(access_key=f"${_UNSET}"))],
    ))

    assert storage_problem(config, "hetzner") == ""
    assert f"${_UNSET} is not set" in storage_problem(config, "hetzner", "staging")


def test_a_role_is_not_requested_without_the_external_id_it_expects(monkeypatch):
    factory = AWSClientFactory(AWSConfig(control_plane_external_id=f"${_UNSET}"))
    asked = []
    monkeypatch.setattr(factory, "_base_client", lambda service: asked.append(service))

    with pytest.raises(ValueError) as refused:
        factory._assume("arn:aws:iam::111:role/reader")

    assert str(refused.value) == (
        "The AWS control plane external ID could not be read: "
        f"the variable ${_UNSET} is not set (control_plane_external_id)."
    )
    assert asked == []


@pytest.mark.asyncio
async def test_a_listing_with_unread_ovh_credentials_gives_one_reason():
    service = OVHService(OVHConfig(enabled=True, application_key=f"${_UNSET}"), allow_ambient_config=False)

    with pytest.raises(OVHCredentialError, match="^The OVH credentials could not be read: "):
        await service.fetch_instances()


@pytest.mark.asyncio
@pytest.mark.parametrize("storage", [False, True], ids=["credentials", "storage"])
@pytest.mark.parametrize("provider", ["hetzner", "ovh"])
async def test_the_settings_page_names_what_cannot_be_read(provider, storage, tmp_path):
    sections = {
        "hetzner": (HetznerPanel, HetznerConfig, {"api_token": "t"}, {"api_token": f"${_UNSET}"}, "#hetzner_status_label"),
        "ovh": (OvhPanel, OVHConfig, {"application_key": "a", "application_secret": "b", "consumer_key": "c"},
                {"application_key": f"${_UNSET}"}, "#ovh_status_display"),
    }
    panel, section, sound, unread, label = sections[provider]
    keys = ObjectStorageConfig(access_key=f"${_UNSET}", secret_key="s") if storage else ObjectStorageConfig()
    config = AppConfig(**{provider: section(enabled=True, object_storage=keys, **(sound if storage else unread))})
    app = _PanelHost(panel, _temp_config_manager(tmp_path, config))

    async with app.run_test(size=(100, 30)) as pilot:
        await pilot.pause()
        shown = str(app.query_one(label, Static).render())
        app.demo_mode = True
        app.panel.load()
        in_demo = str(app.query_one(label, Static).render())

    assert f"the variable ${_UNSET} is not set" in shown
    # Storage has keys of its own: the rest is still configured, and says so.
    assert ("Status: Configured" in shown) is storage
    assert _UNSET not in in_demo and "Status: Configured" in in_demo
