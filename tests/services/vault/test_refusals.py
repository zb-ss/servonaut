"""What holds for every refusal of the vault rules, and who may make a checked value."""
from __future__ import annotations

import ast
import copy
import pickle
from pathlib import Path

import pytest

import servonaut
from servonaut.services.vault import crypto
from servonaut.services.vault.chain import VaultRefused
from servonaut.services.vault.device_approval import Action, DeviceRefused
from servonaut.services.vault.format_upgrade import StepRefused
from servonaut.services.vault.recovery_key_v2 import RecoveryRefused

KINDS = (StepRefused, RecoveryRefused, DeviceRefused)
#: The modules whose checks a checked value stands for.
RULE_MODULES = {
    "chain.py", "formats.py", "rewrap_rule.py", "pins_blob.py", "identity_keys.py", "device_approval.py",
    "format_upgrade.py", "recovery_key_v2.py",
}


@pytest.mark.parametrize("refusal", [
    VaultRefused("signature", identity_id="a", identity_ids=("a", "b")),
    VaultRefused("creator_left"),
    StepRefused("format_step_back"),
    StepRefused("older_format"),
    RecoveryRefused("recovery_record_invalid"),
    DeviceRefused("code_mismatch", list(Action)[-1]),
], ids=lambda refusal: f"{type(refusal).__name__}-{refusal.code}")
def test_a_refusal_survives_copying_and_pickling(refusal: VaultRefused) -> None:
    for other in (copy.copy(refusal), copy.deepcopy(refusal), pickle.loads(pickle.dumps(refusal))):
        assert type(other) is type(refusal) and str(other) == str(refusal)
        assert vars(other) == vars(refusal)


@pytest.mark.parametrize("kind", KINDS)
def test_a_kind_of_refusal_adds_contradictions_and_replaces_none(kind: type) -> None:
    assert kind.contradictions >= VaultRefused.contradictions
    assert isinstance(kind("format_step_back" if kind is not DeviceRefused else "identity_invalid"),
                      crypto.IntegrityError)


def test_a_contradiction_of_the_base_stays_one_in_a_later_subclass() -> None:
    class Later(RecoveryRefused):
        contradictions = frozenset({"more"})

    assert Later.contradictions >= RecoveryRefused.contradictions | {"more"}


def test_going_back_and_being_old_have_codes_of_their_own() -> None:
    assert isinstance(StepRefused("format_step_back"), crypto.IntegrityError)
    for kind in (StepRefused, RecoveryRefused):
        assert not isinstance(kind("older_format"), crypto.IntegrityError)


def test_only_the_rule_modules_make_checked_values() -> None:
    root = Path(servonaut.__file__).parent
    vault = root / "services" / "vault"
    users = set()
    for path in root.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            imported = isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[-1] == "chain" \
                and any(alias.name in ("checked", "*", "_CHECKED") for alias in node.names)
            reached = isinstance(node, ast.Attribute) and node.attr in ("checked", "_CHECKED") \
                and isinstance(node.value, ast.Name) and node.value.id == "chain"
            if imported or reached:
                users.add(path.relative_to(vault).as_posix() if path.is_relative_to(vault) else str(path))
    assert users and users <= RULE_MODULES
