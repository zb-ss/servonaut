"""The Hetzner pages have their own copy of some texts that the command line prints too.

Only the copy on screen is translated. These tests keep the two the same, and
keep the tables of words complete.
"""

from __future__ import annotations

from types import SimpleNamespace

from servonaut.screens import (
    _hetzner_dns_dialogs, _hetzner_firewall_dialogs, _hetzner_floating_ip_dialogs, _hetzner_image_write,
)
from servonaut.utils.hetzner_dns import DNS_ACTION_LABELS
from servonaut.utils.hetzner_firewall_actions import FIREWALL_EXPOSURE_WARNING, servers_losing_firewall
from servonaut.utils.hetzner_floating_ip_actions import ALLOCATION_BILLING_WARNING, EARLIER_ALLOCATION_WARNING
from servonaut.utils.hetzner_images import IMAGE_RECOVERY_OBSERVATIONS

_APP = SimpleNamespace(demo_mode=False, redaction_service=None)


def test_dns_operations_have_the_same_names_on_screen_and_in_the_terminal() -> None:
    assert _hetzner_dns_dialogs._ACTION_NAMES == DNS_ACTION_LABELS


def test_every_observation_of_an_image_receipt_has_its_sentence() -> None:
    sentences = _hetzner_image_write._OBSERVATION_SENTENCES
    assert {key: make("7") for key, make in sentences.items()} == {
        key: f"{label}: 7." for key, label in IMAGE_RECOVERY_OBSERVATIONS
    }


def test_removing_a_firewall_warns_with_the_same_text() -> None:
    firewall = {
        "id": 51, "name": "fw-1", "rules": [], "effective_server_ids": [801],
        "assignments": [{"type": "server", "server_id": 801, "effective_server_ids": [801]}],
    }
    after = {**firewall, "effective_server_ids": [], "assignments": [], "no_inbound_rules": False}
    preview = {
        "operation": "remove", "arguments": {}, "before": firewall, "after": after,
        "changes": {"added": [], "removed": []}, "affected_servers": [{"id": 801, "name": "web-1"}],
    }
    assert servers_losing_firewall(preview)
    assert FIREWALL_EXPOSURE_WARNING in _hetzner_firewall_dialogs._preview_text(_APP, "project-1", preview, [])


def test_a_new_floating_ip_warns_about_charges_with_the_same_text() -> None:
    preview = {
        "operation": "allocate", "network_zone": "eu-central", "pricing": None,
        "arguments": {"name": "ip-1", "family": "ipv4", "home_location": "fsn1"},
    }
    review = _hetzner_floating_ip_dialogs.review_lines
    assert ALLOCATION_BILLING_WARNING in review(_APP, "project-1", preview)
    assert EARLIER_ALLOCATION_WARNING in review(
        _APP, "project-1", {**preview, "earlier_allocation_uncertain": True},
    )
