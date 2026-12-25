"""An account's label inside the name of one of the app's own files."""

from __future__ import annotations

import dataclasses
import logging
import time
from pathlib import Path

import pytest

from servonaut.config.accounts import account_cache_path
from servonaut.config.schema import (
    AppConfig,
    AWSAccount,
    AzureAccount,
    GCPAccount,
    HetznerAccount,
    OVHAccount,
)
from servonaut.services.redaction_service import RedactionService
from servonaut.services.report_scrubber import InventoryScrubber

LABEL = "Acmeprod"
KEY = LABEL.lower()


def _config(provider: str, label: str = LABEL) -> dict:
    config = AppConfig()
    account = {
        "aws": AWSAccount, "hetzner": HetznerAccount, "ovh": OVHAccount,
        "gcp": GCPAccount, "azure": AzureAccount,
    }[provider](label=label)
    getattr(config, provider).accounts = [account]
    return dataclasses.asdict(config)


def _file_names(base: str) -> list:
    """What the app may write for one account of the cache *base*."""
    path = account_cache_path(f"/srv/app/{base}.json", KEY)
    name = path.rsplit("/", 1)[-1]
    return [
        path, name, f"{name}.listing", f".{name}.u7x_gh.tmp", f".{name}.listing.k2_a9.tmp",
    ]


@pytest.mark.parametrize("provider, base", [
    ("aws", "cache"),
    ("hetzner", "hetzner_cache"),
    ("ovh", "ovh_cache"),
    ("gcp", "gcp_cache"),
    ("gcp", "gcp_locations"),
    ("azure", "azure_cache"),
    ("azure", "azure_locations"),
])
def test_the_label_in_a_file_name_is_hidden(provider: str, base: str) -> None:
    scrubber = InventoryScrubber.from_inventory([], _config(provider))

    for name in _file_names(base):
        assert KEY in name
        shown = scrubber.scrub_text(f"could not read {name}")
        assert KEY not in shown.lower(), name

    # The file is still recognisable.
    plain = scrubber.scrub_text(_file_names(base)[1])
    assert plain.startswith(f"{base}.") and plain.endswith(".json")


def test_a_registered_providers_cache_file_is_hidden_too() -> None:
    scrubber = InventoryScrubber.from_inventory([], {}, accounts=[LABEL])

    shown = scrubber.scrub_text(f"example-cloud_cache.{KEY}.json is not writable")

    assert KEY not in shown


@pytest.mark.parametrize("text", [
    "app.prod.json", "hetzner_cache.prod.json", "GET https://cache.example.com/x",
])
def test_an_ordinary_word_as_a_label_changes_no_file_name(text: str) -> None:
    scrubber = InventoryScrubber.from_inventory([], _config("hetzner", "prod"))

    assert scrubber.replace_known(text) == text


@pytest.mark.parametrize("base", ["mine", "my.servers", "Cache-2"])
def test_a_cache_file_the_user_renamed_is_covered(base: str) -> None:
    scrubber = InventoryScrubber.from_inventory([], _config("hetzner", "acme.prod-eu"))

    shown = scrubber.scrub_text(f"could not read {base}.acme.prod-eu.json")

    assert "acme" not in shown and shown.endswith(".json")


def test_file_names_without_the_label_as_a_part_stay_as_they_are() -> None:
    scrubber = InventoryScrubber.from_inventory([], _config("hetzner"))
    untouched = f"config.json notes_cache.other.json {KEY}-backup_cache.json cache.{KEY}2.json"

    assert scrubber.replace_known(untouched) == untouched


def test_a_very_long_line_is_read_quickly() -> None:
    scrubber = InventoryScrubber.from_inventory([], _config("hetzner"))
    started = time.perf_counter()

    scrubber.replace_known("a.b-" * 4_000 + ".json " + "x" * 200_000)

    assert time.perf_counter() - started < 5


def test_a_server_name_is_not_taken_for_an_account_in_a_file_name() -> None:
    scrubber = InventoryScrubber.from_inventory([{"id": "i-1", "name": "web-shop"}], {})

    assert scrubber.replace_known("cache.web-shop.json") == "cache.web-shop.json"


def test_demo_mode_hides_the_label_in_a_file_name_on_screen() -> None:
    redaction = RedactionService()
    known = InventoryScrubber.for_fleet(redaction, [], accounts=[LABEL])

    shown = redaction.scrub_stream(
        known.replace_known(f"Permission denied: 'hetzner_cache.{KEY}.json'"),
    )

    assert KEY not in shown
    assert redaction.redact_account_label(LABEL) in shown


def test_a_logged_file_error_hides_the_label(tmp_path: Path, caplog) -> None:
    path = Path(account_cache_path(str(tmp_path / "hetzner_cache.json"), KEY))
    path.mkdir()
    try:
        path.read_text(encoding="utf-8")
    except OSError as exc:
        logging.getLogger("servonaut.test").warning("Failed to read a cache: %s", exc)
    line = logging.Formatter().format(caplog.records[-1])
    assert KEY in line

    shown = InventoryScrubber.from_inventory([], _config("hetzner")).scrub_text(line)

    assert KEY not in shown.lower()
    assert "Failed to read a cache" in shown
