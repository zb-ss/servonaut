"""The providers the app registers itself, and what they cost when unused."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import servonaut
from servonaut.config.schema import AppConfig
from servonaut.providers.builtin import GCP_DESCRIPTOR, register_builtin
from servonaut.providers.descriptors import (
    accounts_source,
    descriptor_for,
    registered,
    title_for,
)

from .contract_fakes import without_builtin

_SRC = Path(servonaut.__file__).resolve().parents[1]
# What only a Google Cloud user should pay for.
_COSTLY = ("httpx", "google", "servonaut.services.gcp", "servonaut.providers.cached")


def test_google_cloud_is_registered_with_what_it_can_do() -> None:
    assert descriptor_for("gcp") is GCP_DESCRIPTOR
    assert title_for("gcp") == "Google Cloud"
    assert GCP_DESCRIPTOR.capabilities == frozenset(
        ("list", "state", "power.start", "power.stop", "power.reboot")
    )
    assert not GCP_DESCRIPTOR.legacy


def test_registering_again_changes_nothing() -> None:
    before = registered()
    register_builtin()
    assert registered() == before


def test_a_removed_provider_is_registered_again() -> None:
    with without_builtin("gcp"):
        assert descriptor_for("gcp") is None
    assert descriptor_for("gcp") is GCP_DESCRIPTOR


@pytest.mark.parametrize("enabled", [False, None, "yes", 1, MagicMock()])
def test_only_a_real_true_switches_it_on(enabled) -> None:
    config = SimpleNamespace(gcp=SimpleNamespace(enabled=enabled))
    assert list(accounts_source("gcp")(config)) == []


def test_a_switched_on_config_names_its_accounts() -> None:
    config = AppConfig()
    config.gcp.enabled = True
    config.gcp.project_ids = ["example-shop"]

    assert [a.label for a in accounts_source("gcp")(config)] == ["gcp"]


# ---------------------------------------------------------------------------
# What a process loads
# ---------------------------------------------------------------------------


def _loaded(home: Path, script: str, costly_names: tuple = _COSTLY) -> set:
    """The costly modules a fresh process has loaded after running *script*."""
    code = "\n".join((
        "import json, sys",
        "start = set(sys.modules)",
        script,
        "print(json.dumps(sorted(set(sys.modules) - start)))",
    ))
    done = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
        cwd=home, env={**os.environ, "HOME": str(home), "PYTHONPATH": os.pathsep.join(
            [str(_SRC), os.environ.get("PYTHONPATH", "")])},
    )
    assert done.returncode == 0, done.stderr
    names = json.loads(done.stdout.splitlines()[-1])
    return {
        name for name in names
        if any(name == costly or name.startswith(f"{costly}.") for costly in costly_names)
    }


def _build(*settings: str) -> str:
    return "\n".join((
        "from servonaut.config.schema import AppConfig",
        "from servonaut.services.accounts.registry import AccountRegistry",
        "config = AppConfig()",
        *settings,
        "AccountRegistry(config)",
    ))


def test_a_fresh_process_has_the_built_in_providers_registered(tmp_path) -> None:
    _loaded(tmp_path, "\n".join((
        "from servonaut.providers.descriptors import registered",
        "assert [d.id for d in registered()] == ['gcp', 'azure']",
    )))


def test_a_default_config_loads_nothing_of_google_cloud(tmp_path) -> None:
    assert _loaded(tmp_path, _build()) == set()


def test_a_default_config_adds_nothing_to_what_the_app_loads(tmp_path) -> None:
    app_alone = _loaded(tmp_path, "import servonaut.app")
    with_registry = _loaded(tmp_path, "\n".join(("import servonaut.app", _build())))

    assert with_registry == app_alone
    assert not any(name.startswith("servonaut.services.gcp") for name in app_alone)


def test_a_switched_on_config_does_load_its_modules(tmp_path) -> None:
    """Shows that the checks above would see the modules if they were loaded."""
    loaded = _loaded(tmp_path, _build(
        "config.gcp.enabled = True",
        "config.gcp.project_ids = ['example-shop']",
    ))
    assert {"httpx", "servonaut.services.gcp", "servonaut.providers.cached"} <= loaded
