"""Encoding and answer helpers shared by the vault fake's modules."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import struct
import uuid
from typing import Any, Optional

from aiohttp import web
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

UUID = uuid.UUID
KEY_BYTES = 32


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _approval_expiry() -> str:
    """A real future deadline for client-side pending-device validation."""
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=15)).isoformat()


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def json_dumps(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _decode(value: object, size: Optional[int] = None) -> Optional[bytes]:
    if not isinstance(value, str) or not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return None
    return decoded if size is None or len(decoded) == size else None


def _uuid(value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        return None
    return value if str(parsed) == value and parsed.version == 4 else None


def _fingerprint(value: object) -> Optional[bytes]:
    """The identity fingerprint is a lowercase hexadecimal wire value."""
    if not isinstance(value, str) or len(value) != KEY_BYTES * 2:
        return None
    try:
        decoded = bytes.fromhex(value)
    except ValueError:
        return None
    return decoded if decoded.hex() == value else None


def _lp(*values: object) -> bytes:
    """Contract §3.1 length-prefix encoding."""
    encoded: list[bytes] = []
    for value in values:
        if isinstance(value, str):
            raw = value.encode("utf-8")
        elif isinstance(value, bytes):
            raw = value
        elif isinstance(value, int):
            raw = struct.pack(">Q", value)
        else:
            raise TypeError(f"cannot LP encode {type(value)!r}")
        encoded.append(struct.pack(">I", len(raw)) + raw)
    return b"".join(encoded)


def _digest(*values: object) -> bytes:
    return hashlib.sha256(_lp(*values)).digest()


def _error(code: str, message: str, status: int, /, **details: Any) -> web.Response:
    error: dict[str, Any] = {"code": code, "message": message}
    if details:
        error["details"] = details
    return web.json_response({"error": error}, status=status)


def _refusal(status: int, code: str, message: str, /, **details: Any) -> tuple[int, dict[str, Any]]:
    """The (status, body) form of :func:`_error`, for state methods shared with controls."""
    error: dict[str, Any] = {"code": code, "message": message}
    if details:
        error["details"] = details
    return status, {"error": error}


def _verify(public_key: Optional[bytes], message: bytes, signature: bytes) -> bool:
    if public_key is None:
        return False
    try:
        VerifyKey(public_key).verify(message, signature)
    except (BadSignatureError, ValueError):
        return False
    return True
