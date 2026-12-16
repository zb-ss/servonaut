"""Local identities for the configured slots used by Hetzner image recovery."""

from __future__ import annotations

import re
from collections import Counter
from typing import TYPE_CHECKING, Any
from uuid import uuid4

PROJECT_ID_FIELD = "recovery_project_id"
RETIRED_PROJECTS_FIELD = "recovery_retired_projects"
HCLOUD_DEFAULT_TOKEN_PATH = "~/.config/hcloud/token"

if TYPE_CHECKING:
    from servonaut.config.schema import HetznerAccount, HetznerConfig


def valid_project_id(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{32}", value) is not None


def effective_project_id(project: HetznerAccount | HetznerConfig) -> str | None:
    """Carry the difference between an unsaved and an unverified identity into the service."""
    identity = project.recovery_scope_id
    return identity if identity or project.recovery_project_id == "" else None


def verify_project_ids(config: HetznerConfig, primary_id: str, *, durable: bool = True) -> None:
    """Suppress ambiguous identities in the effective config without discarding them."""
    projects = [config, *config.accounts]
    occurrences = Counter(
        project.recovery_project_id
        for project in projects
        if valid_project_id(project.recovery_project_id)
    )
    for project in projects:
        identity = project.recovery_project_id
        if identity == "":
            # A managed project with an unavailable identity must not use
            # the credential-scoped fallback of an unmanaged config object.
            project.recovery_project_id = None
        project._recovery_identity_unverified = (
            not durable or not valid_project_id(identity) or occurrences[identity] != 1
        )
    if not primary_id or primary_id != config.recovery_project_id:
        config._recovery_identity_unverified = True


def _accounts(block: dict) -> list[dict]:
    accounts = block.get("accounts")
    return [item for item in accounts if isinstance(item, dict)] if isinstance(accounts, list) else []


def hetzner_block(data: dict) -> dict:
    block = data.get("hetzner")
    return block if isinstance(block, dict) else {}


def project_scope_settings(data: dict) -> tuple:
    """Settings that may change which projects own local recovery receipts."""
    config = hetzner_block(data)

    def binding(project: dict) -> tuple:
        return (
            project.get("label", ""),
            project.get("api_token", ""),
            project.get(PROJECT_ID_FIELD) or None,
        )

    return (
        config.get("enabled", False),
        binding(config),
        tuple(map(binding, _accounts(config))),
        config.get(RETIRED_PROJECTS_FIELD, {}),
    )


def preserve_project_fields(data: dict, previous: dict) -> None:
    """Keep the saved representation of equivalent identity fields."""
    config = hetzner_block(data)
    before = hetzner_block(previous)
    for field in (PROJECT_ID_FIELD, RETIRED_PROJECTS_FIELD):
        _copy_project_field(config, before, field)
    for account, saved in zip(_accounts(config), _accounts(before)):
        _copy_project_field(account, saved, PROJECT_ID_FIELD)


def _copy_project_field(target: dict, source: dict, field: str) -> None:
    if field in source:
        target[field] = source[field]
    else:
        target.pop(field, None)


def project_identity_history(data: dict) -> dict[str, str | None]:
    """Local slot names and IDs that an older writer would otherwise discard."""
    config = hetzner_block(data)
    history = _retired_projects(config, {}, False)
    for account in _accounts(config):
        label = _account_label(account)
        identity = account.get(PROJECT_ID_FIELD)
        if label and (label not in history or valid_project_id(identity)):
            _remember_retired(history, label, identity)
    return history


def _account_label(account: dict) -> str:
    label = account.get("label")
    return label.strip().casefold() if isinstance(label, str) else ""


def _previous_account_id(account: dict, previous: list[dict], *, restoring: bool) -> Any:
    label = _account_label(account)
    labels = [item for item in previous if label and _account_label(item) == label]
    if not restoring:
        return labels[0].get(PROJECT_ID_FIELD, "") if len(labels) == 1 else ""
    token = account.get("api_token")
    tokens = [item for item in previous if token and item.get("api_token") == token]
    if len(labels) == 1 and (len(tokens) != 1 or tokens[0] is labels[0]):
        return labels[0].get(PROJECT_ID_FIELD, "")
    if not labels and len(tokens) == 1:
        return tokens[0].get(PROJECT_ID_FIELD, "")
    if labels or tokens:
        return None
    return ""


def ensure_project_ids(
    data: dict,
    primary_id: str,
    previous: dict | None = None,
    *,
    restoring: bool = False,
    from_sync: bool = False,
    allow_new_ids: bool = True,
) -> bool:
    """Retain known identities and mark unexplained replacements as unverified."""
    if "hetzner" not in data:
        data["hetzner"] = {}
    current = data["hetzner"]
    if not isinstance(current, dict):
        return False
    before = hetzner_block(previous or {})
    changed = bool(primary_id) and current.get(PROJECT_ID_FIELD) != primary_id
    if changed:
        current[PROJECT_ID_FIELD] = primary_id
    previous_accounts = _accounts(before)
    accounts = _accounts(current)
    missing, account_ids_changed = _retain_account_identities(
        accounts, previous_accounts, restoring, from_sync,
    )
    retired = _retired_projects(before, current, from_sync)
    lost_accounts = _remember_removed_accounts(retired, previous_accounts, accounts)
    for account in missing:
        label = _account_label(account)
        ambiguous = (
            not allow_new_ids or restoring or lost_accounts or label in retired
            or (from_sync and bool(retired))
        )
        account[PROJECT_ID_FIELD] = None if ambiguous else uuid4().hex
    if retired != current.get(RETIRED_PROJECTS_FIELD, {}):
        current[RETIRED_PROJECTS_FIELD] = retired
        changed = True
    return changed or account_ids_changed


def _retain_account_identities(
    accounts: list[dict], previous: list[dict], restoring: bool, from_sync: bool,
) -> tuple[list[dict], bool]:
    missing = []
    changed = False
    for account in accounts:
        if from_sync:
            # A pull can carry cached local settings. Only the locked on-disk
            # config can establish the identity of a synced slot.
            account.pop(PROJECT_ID_FIELD, None)
        if account.get(PROJECT_ID_FIELD, "") == "":
            account[PROJECT_ID_FIELD] = _previous_account_id(account, previous, restoring=restoring)
            changed = True
            if account[PROJECT_ID_FIELD] == "":
                missing.append(account)
    return missing, changed


def _retired_projects(before: dict, current: dict, from_sync: bool) -> dict[str, str | None]:
    retired: dict[str, str | None] = {}
    for config in (before,) if from_sync else (before, current):
        saved = config.get(RETIRED_PROJECTS_FIELD)
        if isinstance(saved, dict):
            for label, identity in saved.items():
                _remember_retired(retired, label, identity)
    return retired


def _remember_retired(retired: dict[str, str | None], label: str, identity: object) -> None:
    if valid_project_id(identity) and retired.get(label, identity) == identity:
        retired[label] = identity
    else:
        retired[label] = None


def _remember_removed_accounts(retired: dict[str, str | None], previous: list[dict], accounts: list[dict]) -> bool:
    active_ids = Counter(
        account[PROJECT_ID_FIELD] for account in accounts
        if valid_project_id(account.get(PROJECT_ID_FIELD))
    )
    active_labels = Counter(map(_account_label, accounts))
    previous_labels = Counter(map(_account_label, previous))
    lost = False
    for account in previous:
        identity = account.get(PROJECT_ID_FIELD)
        label = _account_label(account)
        present = (
            active_ids[identity] == 1 if valid_project_id(identity)
            else previous_labels[label] == active_labels[label] == 1
        )
        if not present:
            lost = True
            # A legacy rewrite can leave this slot unverified. Removing it
            # must not replace earlier identity evidence with the missing ID.
            if label not in retired or valid_project_id(identity):
                _remember_retired(retired, label, identity)
    for label, identity in list(retired.items()):
        if identity is not None and active_ids[identity] == 1:
            del retired[label]
    return lost
