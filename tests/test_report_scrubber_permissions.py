"""Cloud permission names stay readable in bug reports; host names never do."""

from __future__ import annotations

import pytest

from servonaut.services.redaction_service import RedactionService
from servonaut.services.report_scrubber import InventoryScrubber


def _scrub(text: str) -> str:
    return InventoryScrubber(RedactionService(), {}).scrub_text(text)


@pytest.mark.parametrize("name", [
    "compute.instances.list",
    "compute.instances.delete",
    "compute.zones.list",
    "resourcemanager.projects.update",
    "serviceusage.services.list",
    "iam.serviceAccounts.create",
    "storage.buckets.list",
])
def test_a_permission_name_is_kept(name: str) -> None:
    text = f"Permission '{name}' is required."

    assert _scrub(text) == text


@pytest.mark.parametrize("text,host", [
    ("connect to db.acme.com failed", "db.acme.com"),
    ("connect to compute.acme.io failed", "compute.acme.io"),
    ("connect to compute.instances.dev failed", "compute.instances.dev"),
    ("connect to web.instances.list failed", "web.instances.list"),
    ("connect to a.compute.instances.list failed", "a.compute.instances.list"),
    # ``.get`` is a real top-level domain.
    ("lookup of compute.instances.get failed", "compute.instances.get"),
    ("GET https://compute.instances.list/v1", "compute.instances.list"),
    ("ssh: connect to compute.instances.list:22 refused", "compute.instances.list"),
    ("open compute.instances.list/index", "compute.instances.list"),
])
def test_a_host_name_is_still_hidden(text: str, host: str) -> None:
    assert host not in _scrub(text)
