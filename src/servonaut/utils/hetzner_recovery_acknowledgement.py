"""Bind local receipt acknowledgements to a fresh proof without exposing it."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_bytes
from typing import Any

from servonaut.config.schema import mutation_confirm_ttl_seconds

_ACKNOWLEDGEMENT_KEY = token_bytes(32)
_DISPOSITION_AUDIT_FIELDS = (
    "account", "family", "operation", "target", "marker", "receipt_digest",
    "disposition", "proof_mode", "recorded_at", "surface", "provider_status",
    "provider_accepted", "provider_ids", "observed_ids",
)
RELEASE_DISPOSITION = "operator_released_without_provider_evidence"
RELEASE_PROOF_MODE = "no_provider_evidence"
logger = logging.getLogger(__name__)


def format_provider_ids(ids: dict[str, Any]) -> str:
    """Saved provider IDs as one line, e.g. ``server 31, action 29``."""
    return ", ".join(f"{key.removesuffix('_id')} {value}" for key, value in ids.items())


def release_target_label(release: dict[str, Any]) -> str:
    """What the release review's name stands for: a snapshot or rebuild targets a server ID."""
    return "Server" if release.get("operation") in ("snapshot", "rebuild") else "Name"


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def acknowledgement_review(
    *, family: str, account: str, operation: str, target: str, marker: str,
    receipt: dict, proof_mode: str, evidence: dict, credential: str,
    prepared_at: float | None = None, overview: dict | None = None, confirmation_suffix: str | None = None,
    confirmation_target: str | None = None,
) -> dict:
    now = time.time() if prepared_at is None else prepared_at
    review = {
        "account": account, "family": family, "operation": operation, "target": target, "marker": marker,
        "provider_status": receipt["status"], "proof_mode": proof_mode, "prepared_at": now,
        "expires_at": now + mutation_confirm_ttl_seconds(),
        "receipt_digest": hashlib.sha256(_canonical(receipt)).hexdigest(),
        "confirmation_target": confirmation_target
        or f"{account}/{family}/{operation}/{target}/{marker}/acknowledge",
    }
    if confirmation_suffix is not None and confirmation_target is None:
        review["confirmation_target"] += f"/{confirmation_suffix}"
    if overview is not None:
        review["overview"] = overview
    signed = _canonical(["hetzner-operator-acknowledgement-v1", review, evidence])
    key = hmac.digest(_ACKNOWLEDGEMENT_KEY, credential.encode(), "sha256")
    return {**review, "verification": hmac.digest(key, signed, "sha256").hex()}


def acknowledgement_prepared_at(review: dict) -> float:
    prepared_at = review.get("prepared_at") if isinstance(review, dict) else None
    if type(prepared_at) not in (float, int):
        raise ValueError("Request a fresh Hetzner acknowledgement review.")
    now = time.time()
    if not now - mutation_confirm_ttl_seconds() < prepared_at <= now:
        raise ValueError("The Hetzner acknowledgement review expired. Request a fresh review.")
    return prepared_at


def verify_acknowledgement(review: dict, fresh: dict, confirmation: str) -> None:
    acknowledgement_prepared_at(review)
    supplied = review.get("verification")
    if (
        not isinstance(supplied, str) or not supplied.isascii()
        or not hmac.compare_digest(supplied, fresh["verification"])
        or review != fresh or confirmation != fresh["confirmation_target"]
    ):
        raise ValueError("The Hetzner acknowledgement changed or did not match. Request a fresh review.")


def operator_disposition(
    review: dict, receipt: dict, *, surface: str, provider_ids: list[int],
    disposition: str = "operator_acknowledged_unknown",
) -> dict:
    if surface not in {"cli", "tui"}:
        raise ValueError("Acknowledge the receipt from the local CLI or workspace.")
    return {
        **{key: review[key] for key in ("operation", "target", "marker", "account", "family", "proof_mode", "receipt_digest")},
        "disposition": disposition,
        "surface": surface, "recorded_at": time.time(),
        "provider_status": receipt["status"],
        "provider_accepted": receipt.get("accepted", receipt.get("acknowledged")),
        "provider_ids": provider_ids,
        "fence_active": False,
    }


def append_disposition_audit(path: str, disposition: dict) -> None:
    """Fail closed so a journal transaction can leave the fence active."""
    evidence = {key: disposition[key] for key in _DISPOSITION_AUDIT_FIELDS if key in disposition}
    # The journal transaction still has to commit. Record the request without
    # claiming that the disposition took effect.
    _append_acknowledgement_audit(path, "hetzner_acknowledgement_requested", evidence)


def append_acknowledgement_refusal(
    path: str, *, family: str, operation: str | None, surface: str | None,
    proof_mode: str | None = None,
) -> None:
    """Record a refusal with only fixed metadata supplied by the caller."""
    evidence = {"family": family, "operation": operation, "surface": surface, "success": False}
    if proof_mode is not None:
        evidence["proof_mode"] = proof_mode
    try:
        _append_acknowledgement_audit(path, "hetzner_acknowledgement_refused", evidence)
    except (RuntimeError, ValueError):
        logger.warning("Could not write the local Hetzner acknowledgement refusal audit.")


def _append_acknowledgement_audit(path: str, action: str, evidence: dict) -> None:
    log = Path(path).expanduser()
    timestamp = datetime.now(timezone.utc).isoformat()
    line = _canonical({"action": action, "timestamp": timestamp, **evidence}) + b"\n"
    try:
        new_directories = _missing_parent_directories(log.parent)
        log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if log.is_symlink():
            raise OSError("The audit file must be private and regular.")
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(log, flags, 0o600), "ab", buffering=0) as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or (
                os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077)
            ):
                raise OSError("The audit file must be private and regular.")
            if stream.write(line) != len(line):
                raise OSError("Incomplete audit record.")
            os.fsync(stream.fileno())
        if os.name == "posix":
            _sync_audit_entry(log.parent, new_directories)
    except OSError:
        raise ValueError("Could not durably audit this acknowledgement. The receipt remains unresolved.") from None


def _missing_parent_directories(directory: Path) -> list[Path]:
    missing = []
    while not directory.is_dir() and directory != directory.parent:
        missing.append(directory)
        directory = directory.parent
    return missing


def _sync_audit_entry(parent: Path, new_directories: list[Path]) -> None:
    for directory in [parent, *(item.parent for item in new_directories)]:
        descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
