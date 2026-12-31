"""The code of a review: the yes to exactly that review where nobody can be asked.

A dry run prints it and the upgrade takes it back.  It is a random salt and a tag
over everything that was reviewed, so it cannot be worked out ahead by whoever
chooses the names in a review.  Nothing is stored, sent or logged.
"""
from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import hmac
import secrets
from collections.abc import Mapping
from typing import Any

#: 80 bits each of salt and tag.
_PART = 10
_GROUP = 8
_DOMAIN = b"servonaut upgrade review 1"


def _encoded(value: Any) -> bytes:
    """*value* so that no other value reads the same: a kind, a length, the content."""
    if value is None:
        kind, body = b"n", b""
    elif isinstance(value, bool):
        kind, body = b"b", b"1" if value else b"0"
    elif isinstance(value, int):
        kind, body = b"i", str(value).encode()
    elif isinstance(value, str):
        kind, body = b"s", value.encode("utf-8", "surrogatepass")
    elif isinstance(value, bytes):
        kind, body = b"y", value
    elif isinstance(value, (tuple, list)):
        kind, body = b"l", b"".join(map(_encoded, value))
    elif isinstance(value, Mapping):
        kind, body = b"m", b"".join(_encoded(key) + _encoded(value[key]) for key in sorted(value))
    elif dataclasses.is_dataclass(value):
        kind, body = b"d", _encoded({entry.name: getattr(value, entry.name) for entry in dataclasses.fields(value)})
    else:
        raise TypeError(f"cannot be part of a review code: {type(value).__name__}")
    return kind + str(len(body)).encode() + b":" + body


def _tag(salt: bytes, reviewed: Any) -> bytes:
    return hmac.new(salt, _DOMAIN + _encoded(reviewed), hashlib.sha256).digest()[:_PART]


def make(reviewed: Any) -> str:
    salt = secrets.token_bytes(_PART)
    text = base64.b32encode(salt + _tag(salt, reviewed)).decode()
    return "-".join(text[start:start + _GROUP] for start in range(0, len(text), _GROUP))


def matches(code: str, reviewed: Any) -> bool:
    try:
        raw = base64.b32decode(code.strip().replace("-", "").upper())
    except (binascii.Error, ValueError):
        return False
    return len(raw) == 2 * _PART and hmac.compare_digest(raw[_PART:], _tag(raw[:_PART], reviewed))
