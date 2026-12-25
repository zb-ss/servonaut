"""Provider accounts: the primary account plus any extra ones, per provider.

Each provider block in the config (``aws``, ``hetzner``, ``ovh``) is the
PRIMARY account, exactly as before multi-account support existed. Its
``accounts`` list adds EXTRA accounts. This module turns that shape into one
ordered list of accounts per provider, each with the effective settings the
provider service needs, and checks the list for problems.

Everything that needs "the accounts of provider X" goes through here, so the
additive config shape is interpreted in exactly one place.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from servonaut.config.hetzner_identity import effective_project_id
from servonaut.config.schema import (
    ACCOUNT_LABEL_MAX_LENGTH,
    AWSAccount,
    HetznerAccount,
    HetznerConfig,
    HetznerRobotConfig,
    OVHAccount,
    OVHConfig,
)
from servonaut.connectors.rules import is_name, is_reserved_family
from servonaut.providers import title_for

if TYPE_CHECKING:
    from servonaut.config.schema import AppConfig

AWS = "aws"
HETZNER = "hetzner"
HETZNER_ROBOT = "hetzner-robot"
OVH = "ovh"
GCP = "gcp"
PROVIDERS: Tuple[str, ...] = (AWS, HETZNER, OVH)

# Display names used in messages ("Hetzner · staging: ...").
PROVIDER_TITLES: Dict[str, str] = {
    provider: title_for(provider)
    for provider in (AWS, HETZNER, OVH, HETZNER_ROBOT, GCP)
}

LABEL_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,%d}$" % (ACCOUNT_LABEL_MAX_LENGTH - 1)
)


@dataclass(frozen=True)
class AccountRef:
    """Identifies one provider account.

    Attributes:
        provider: The provider family, such as ``"aws"`` or ``"gcp"``.
        label: Display label, unique across all providers (case-insensitive).
        primary: True for the account described by the provider block itself.
    """

    provider: str
    label: str
    primary: bool

    @property
    def key(self) -> str:
        """Case-insensitive identity of the account (its lower-cased label)."""
        return self.label.lower()

    @property
    def title(self) -> str:
        """``"Hetzner · staging"`` style name for messages."""
        return f"{title_for(self.provider)} · {self.label}"


@dataclass(frozen=True)
class AWSAccountSettings:
    """Effective settings for one AWS account."""

    ref: AccountRef
    profile: str
    regions: Tuple[str, ...]


def aws_enabled(config: "AppConfig") -> bool:
    """Whether AWS is switched on in Settings → AWS (``aws.enabled``, on by default)."""
    return bool(getattr(getattr(config, "aws", None), "enabled", True))


# What every AWS surface says while AWS is switched off.
AWS_SWITCHED_OFF = (
    "AWS is switched off in Settings → AWS, so AWS servers and tools are not "
    "available. Switch it on there to use them."
)


def primary_label(provider: str, config: "AppConfig") -> str:
    """Label of *provider*'s primary account: the configured one, else the provider name.

    A configured label is not used when it is not a valid label, or when an
    earlier provider's primary account (in AWS, Hetzner, OVH order) already
    uses it; both can only come from a hand-edited config. The account then
    keeps its provider name, which no other account can hold, and the
    problem is reported instead (:func:`primary_label_problems`). The config
    itself is never changed.
    """
    return _primary_labels(config)[provider]


def _primary_blocks(config: "AppConfig"):
    blocks = ((AWS, config.aws), (HETZNER, config.hetzner), (OVH, config.ovh))
    if config.hetzner_robot.enabled is True:
        return (*blocks, (HETZNER_ROBOT, config.hetzner_robot))
    return blocks


def _valid_primary_label(provider: str, provider_config) -> str:
    """The configured primary label when it is a valid label, else ""."""
    label = (getattr(provider_config, "label", "") or "").strip()
    if not label or _primary_label_problem(provider, label) is not None:
        return ""
    return label


def _primary_labels(config: "AppConfig") -> Dict[str, str]:
    labels: Dict[str, str] = {}
    taken: set[str] = set()
    for provider, block in _primary_blocks(config):
        if provider == HETZNER_ROBOT:
            break
        label = _valid_primary_label(provider, block)
        if not label or label.lower() in taken:
            label = provider
        taken.add(label.lower())
        labels[provider] = label
    labels[HETZNER_ROBOT] = _robot_primary_label(config, set(taken))
    # Last, so that it never takes a label another provider holds.
    if config.hetzner_robot.enabled is True:
        taken.add(labels[HETZNER_ROBOT].lower())
        taken.update(_extra_label_keys(config.hetzner_robot))
    for block in (config.aws, config.hetzner, config.ovh):
        taken.update(_extra_label_keys(block))
    labels[GCP] = _gcp_primary_label(config, taken)
    return labels


def _extra_label_keys(block: Any) -> set[str]:
    return {(extra.label or "").strip().lower() for extra in block.accounts}


def _robot_primary_label(config: "AppConfig", taken: set[str]) -> str:
    # Opting into Robot cannot invalidate an existing provider's account.
    for block in (config.aws, config.hetzner, config.ovh):
        taken.update(_extra_label_keys(block))
    robot = config.hetzner_robot
    configured = _valid_primary_label(HETZNER_ROBOT, robot)
    if configured and configured.lower() not in taken:
        return configured
    taken.update(_extra_label_keys(robot))
    label, index = HETZNER_ROBOT, 2
    while label in taken:
        label = f"{HETZNER_ROBOT}-{index}"
        index += 1
    return label


def _gcp_primary_label(config: "AppConfig", taken: set[str]) -> str:
    # Read defensively: a hand-edited block must not break the other labels.
    block = config.gcp
    configured = block.label.strip() if isinstance(block.label, str) else ""
    if (
        configured
        and configured.lower() not in taken
        and _primary_label_problem(GCP, configured) is None
    ):
        return configured
    extras = block.accounts if isinstance(block.accounts, list) else []
    used = taken | {
        extra.label.strip().lower()
        for extra in extras
        if isinstance(getattr(extra, "label", None), str)
    }
    label, index = GCP, 2
    while label in used:
        label = f"{GCP}-{index}"
        index += 1
    return label


def _primary_label_problem(provider: str, label: str) -> Optional[str]:
    """Why *label* cannot name *provider*'s primary account, or None."""
    problem = label_problem(label)
    if problem is not None:
        return problem
    other = label.lower()
    if other in PROVIDERS and other != provider:
        # Another provider's primary account is called that by default.
        return f"account label {label!r} is the name of another provider"
    return None


def account_cache_path(base_path: str, key: str) -> str:
    """Cache file for an extra account, next to the primary account's cache.

    ``~/.servonaut/hetzner_cache.json`` becomes
    ``~/.servonaut/hetzner_cache.staging.json``. The primary account keeps the
    original path, so an existing cache survives the upgrade untouched.
    """
    root, ext = os.path.splitext(base_path)
    return f"{root}.{key}{ext or '.json'}"


# ---------------------------------------------------------------------------
# Per-provider account lists
# ---------------------------------------------------------------------------


def aws_accounts(app_config: "AppConfig") -> List[AWSAccountSettings]:
    """Every configured AWS account, primary first, in config order."""
    config = app_config.aws
    accounts = [
        AWSAccountSettings(
            ref=AccountRef(AWS, primary_label(AWS, app_config), True),
            profile=(config.profile or "").strip(),
            regions=tuple(config.regions or ()),
        )
    ]
    for extra in config.accounts:
        accounts.append(
            AWSAccountSettings(
                ref=AccountRef(AWS, (extra.label or "").strip(), False),
                profile=(extra.profile or "").strip(),
                regions=tuple(extra.regions or ()),
            )
        )
    return accounts


def hetzner_accounts(app_config: "AppConfig") -> List[Tuple[AccountRef, HetznerConfig]]:
    """Every configured Hetzner project with the HetznerConfig it runs with.

    The primary project uses the block unchanged. An extra project gets a
    copy of the block with its own token, SSH defaults, object storage and
    cache file; provider-wide settings (image, type, location, TTL, audit
    log) are shared.
    """
    config = app_config.hetzner
    accounts: List[Tuple[AccountRef, HetznerConfig]] = [
        (AccountRef(HETZNER, primary_label(HETZNER, app_config), True), config)
    ]
    for extra in config.accounts:
        ref = AccountRef(HETZNER, (extra.label or "").strip(), False)
        accounts.append((ref, _hetzner_effective(config, extra, ref)))
    return accounts


def hetzner_robot_accounts(app_config: "AppConfig") -> List[Tuple[AccountRef, HetznerRobotConfig]]:
    """Separate Robot logins and cache partitions for every account."""
    base = app_config.hetzner_robot
    label = primary_label(HETZNER_ROBOT, app_config)
    accounts = [(AccountRef(HETZNER_ROBOT, label, True), replace(base, label=label, accounts=[]))]
    for extra in base.accounts:
        ref = AccountRef(HETZNER_ROBOT, (extra.label or "").strip(), False)
        accounts.append((ref, replace(
            base, label=ref.label, username=extra.username, password=extra.password, accounts=[],
            cache_path=account_cache_path(base.cache_path, ref.key),
            default_local_ssh_key=extra.default_local_ssh_key,
            default_username=extra.default_username,
        )))
    return accounts


def _hetzner_effective(
    base: HetznerConfig, extra: HetznerAccount, ref: AccountRef
) -> HetznerConfig:
    return replace(
        base,
        api_token=extra.api_token,
        recovery_project_id=effective_project_id(extra),
        # A Hetzner-side key name belongs to one project, so it is never
        # borrowed from the primary project.
        default_hetzner_ssh_key=extra.default_hetzner_ssh_key,
        default_local_ssh_key=extra.default_local_ssh_key or base.default_local_ssh_key,
        default_username=extra.default_username or base.default_username,
        cache_path=account_cache_path(base.cache_path, ref.key),
        object_storage=extra.object_storage,
        label=ref.label,
        accounts=[],
    )


def ovh_accounts(app_config: "AppConfig") -> List[Tuple[AccountRef, OVHConfig]]:
    """Every configured OVH account with the OVHConfig it runs with."""
    config = app_config.ovh
    accounts: List[Tuple[AccountRef, OVHConfig]] = [
        (AccountRef(OVH, primary_label(OVH, app_config), True), config)
    ]
    for extra in config.accounts:
        ref = AccountRef(OVH, (extra.label or "").strip(), False)
        accounts.append((ref, _ovh_effective(config, extra, ref)))
    return accounts


def _ovh_effective(base: OVHConfig, extra: OVHAccount, ref: AccountRef) -> OVHConfig:
    return replace(
        base,
        endpoint=extra.endpoint or "ovh-eu",
        application_key=extra.application_key,
        application_secret=extra.application_secret,
        consumer_key=extra.consumer_key,
        client_id=extra.client_id,
        client_secret=extra.client_secret,
        cloud_project_ids=list(extra.cloud_project_ids),
        include_dedicated=extra.include_dedicated,
        include_vps=extra.include_vps,
        include_cloud=extra.include_cloud,
        default_ssh_key=extra.default_ssh_key or base.default_ssh_key,
        default_username=extra.default_username or base.default_username,
        object_storage=extra.object_storage,
        label=ref.label,
        accounts=[],
    )


def ovh_cache_path(base_path: str, ref: AccountRef) -> str:
    """OVH has no cache path setting; extra accounts get a sibling file."""
    return base_path if ref.primary else account_cache_path(base_path, ref.key)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def all_account_refs(config: "AppConfig") -> List[AccountRef]:
    """Every configured account of every provider, primaries first per provider."""
    refs: List[AccountRef] = [a.ref for a in aws_accounts(config)]
    refs.extend(ref for ref, _ in hetzner_accounts(config))
    refs.extend(ref for ref, _ in ovh_accounts(config))
    if config.hetzner_robot.enabled is True:
        refs.extend(ref for ref, _ in hetzner_robot_accounts(config))
    refs.extend(connector_account_refs(config))
    return refs


# Qualifier that addresses custom servers in "custom/<name>" references.
RESERVED_LABELS = frozenset({"custom"})


def label_problem(label: str) -> Optional[str]:
    """Why *label* cannot name an account, or None when it can."""
    if not label:
        return "an account label is required"
    if label.lower() in RESERVED_LABELS:
        return f"account label {label!r} is reserved"
    if not LABEL_RE.match(label):
        return (
            f"account label {label!r} must start with a letter or digit and use "
            f"only letters, digits, '.', '_' or '-' "
            f"(at most {ACCOUNT_LABEL_MAX_LENGTH} characters)"
        )
    return None


def _credentials_problem(provider: str, index: int, config: "AppConfig") -> Optional[str]:
    """Why extra account *index* of *provider* cannot connect, or None."""
    if provider == AWS:
        extra: AWSAccount = config.aws.accounts[index]
        if not (extra.profile or "").strip():
            return "needs a named AWS profile"
    elif provider == HETZNER:
        extra_h: HetznerAccount = config.hetzner.accounts[index]
        if not (extra_h.api_token or "").strip():
            return "needs its own API token"
    elif provider == HETZNER_ROBOT:
        robot = config.hetzner_robot.accounts[index]
        if not (robot.username and robot.password):
            return "needs its own Robot login and protected password reference"
    elif provider == OVH:
        extra_o: OVHAccount = config.ovh.accounts[index]
        classic = all(
            (v or "").strip()
            for v in (extra_o.application_key, extra_o.application_secret, extra_o.consumer_key)
        )
        oauth = all((v or "").strip() for v in (extra_o.client_id, extra_o.client_secret))
        if not (classic or oauth):
            return (
                "needs an application key, application secret and consumer key, "
                "or a client ID and client secret"
            )
    return None


def account_problems(config: "AppConfig") -> Dict[Tuple[str, int], str]:
    """Problems that stop an EXTRA account from being used.

    Keys are ``(provider, index into that provider's accounts list)``. A
    primary account is never reported here: it keeps working exactly as it
    did before extra accounts existed. Labels are unique across every
    provider, compared case-insensitively; the first holder of a label keeps
    it and later duplicates are reported.
    """
    problems: Dict[Tuple[str, int], str] = {}
    taken: Dict[str, AccountRef] = {}
    blocks = _primary_blocks(config)
    primary_labels = _primary_labels(config)
    for provider, _block in blocks:
        ref = AccountRef(provider, primary_labels[provider], True)
        taken.setdefault(ref.key, ref)

    for provider, block in blocks:
        entries = block.accounts
        for index, entry in enumerate(entries):
            label = (entry.label or "").strip()
            problem = label_problem(label)
            if problem is None:
                holder = taken.get(label.lower())
                if holder is not None:
                    problem = (
                        f"account label {label!r} is already used by "
                        f"{holder.title}"
                    )
            if problem is None:
                problem = _credentials_problem(provider, index, config)
            if problem is not None:
                problems[(provider, index)] = problem
                continue
            taken[label.lower()] = AccountRef(provider, label, False)
    return problems


def primary_label_problems(config: "AppConfig") -> List[str]:
    """Problems with the primary accounts' own labels (charset, collisions)."""
    problems: List[str] = []
    holders: Dict[str, str] = {}
    actual_labels = _primary_labels(config)
    for provider, block in _primary_blocks(config):
        title = PROVIDER_TITLES[provider]
        configured = (getattr(block, "label", "") or "").strip()
        problem = _primary_label_problem(provider, configured) if configured else None
        actual = actual_labels[provider]
        if problem is not None:
            problems.append(f"{title} primary account: {problem}; using {actual!r} instead")
        label = _valid_primary_label(provider, block)
        if label and label.lower() in holders:
            problems.append(
                f"{title} primary account label {label!r} is already used by the "
                f"{holders[label.lower()]} primary account; using {actual!r} instead"
            )
            continue
        if provider == HETZNER_ROBOT and (label or provider) != actual and not problem:
            problems.append(
                f"{title} primary account label {(label or provider)!r} is already used "
                f"by another account; using {actual!r} instead"
            )
        holders.setdefault((label or provider).lower(), title)
    return problems


def describe_account_problems(config: "AppConfig") -> List[str]:
    """Every account problem as a readable sentence, for logs and settings."""
    messages = primary_label_problems(config)
    entries = {provider: block.accounts for provider, block in _primary_blocks(config)}
    for (provider, index), problem in account_problems(config).items():
        label = (entries[provider][index].label or "").strip() or f"#{index + 1}"
        messages.append(
            f"{PROVIDER_TITLES[provider]} account {label!r} is skipped: {problem}"
        )
    return messages


def usable_extra_indexes(config: "AppConfig", provider: str) -> List[int]:
    """Indexes of *provider*'s extra accounts that have no problem."""
    problems = account_problems(config)
    entries = {name: block.accounts for name, block in _primary_blocks(config)}
    if provider == HETZNER_ROBOT:
        entries[provider] = config.hetzner_robot.accounts
    return [i for i in range(len(entries[provider])) if (provider, i) not in problems]


# ---------------------------------------------------------------------------
# Connector accounts
# ---------------------------------------------------------------------------


def _connector_providers(config: "AppConfig"):
    """The connector sections that name a family a connector can have."""
    return [
        provider for provider in config.connectors.providers
        if is_name(provider.family) and not is_reserved_family(provider.family)
    ]


def connector_account_refs(config: "AppConfig") -> List[AccountRef]:
    """Every configured connector account; a family's first one is its primary."""
    return [
        AccountRef(provider.family, account.label.strip(), index == 0)
        for provider in _connector_providers(config)
        for index, account in enumerate(provider.accounts)
    ]


def _labels_in_use(config: "AppConfig") -> set[str]:
    """What a connector account can't be called: the other providers' labels."""
    connectors = {ref.provider for ref in connector_account_refs(config)}
    taken = {ref.key for ref in all_account_refs(config) if ref.provider not in connectors}
    # The names the other providers' first accounts have by default.
    taken.update((*PROVIDERS, HETZNER_ROBOT, GCP, "azure"))
    if config.gcp.enabled is True:
        taken.add(primary_label(GCP, config).lower())
        taken.update(
            extra.label.strip().lower() for extra in config.gcp.accounts
            if isinstance(extra.label, str)
        )
    return taken


def connector_account_problems(config: "AppConfig") -> Dict[Tuple[str, int], str]:
    """Why a connector account's label can't be used, by ``(family, index)``.

    Labels are unique across every provider, compared case-insensitively.
    The accounts of the built-in providers keep theirs; among connector
    accounts the first holder keeps it.
    """
    problems: Dict[Tuple[str, int], str] = {}
    taken = _labels_in_use(config)
    for provider in _connector_providers(config):
        for index, account in enumerate(provider.accounts):
            label = account.label.strip()
            problem = label_problem(label)
            if problem is None and label.lower() in taken:
                problem = f"account label {label!r} is already used by another account"
            if problem is None:
                taken.add(label.lower())
            else:
                problems[(provider.family, index)] = problem
    return problems
