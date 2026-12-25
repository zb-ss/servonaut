"""Provider titles come from the provider table without changing what is shown."""

from __future__ import annotations

import pytest

from servonaut.config import accounts
from servonaut.services import redaction_service


def test_account_titles_are_unchanged() -> None:
    assert accounts.PROVIDER_TITLES == {
        "aws": "AWS",
        "hetzner": "Hetzner",
        "ovh": "OVH",
        "hetzner-robot": "Hetzner Robot",
        "gcp": "Google Cloud",
        "azure": "Azure",
    }


def test_account_providers_are_unchanged() -> None:
    assert accounts.PROVIDERS == ("aws", "hetzner", "ovh")


@pytest.mark.parametrize("label", [
    "aws", "ec2", "amazon", "gcp", "azure", "hetzner", "hetzner-robot", "ovh",
    "ovhcloud", "digitalocean", "custom", "shared",
])
def test_demo_mode_shows_public_provider_labels(label: str) -> None:
    assert label in redaction_service._PUBLIC_PROVIDERS


def test_demo_mode_still_hides_a_hetzner_robot_account_label() -> None:
    assert redaction_service._PROVIDER_ACCOUNT_LABELS == frozenset({"aws", "azure", "gcp", "hetzner", "ovh"})
