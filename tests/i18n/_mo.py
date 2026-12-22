"""Build tiny ``.mo`` catalogues for the tests."""

from __future__ import annotations

import struct
from pathlib import Path

THREE_FORMS = (
    "nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : "
    "n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);"
)


def mo_bytes(messages: dict[str, str], plural_forms: str | None = None) -> bytes:
    """Encode messages; plural and context keys use NUL and EOT as in gettext."""
    header = "Content-Type: text/plain; charset=UTF-8\n"
    if plural_forms is not None:
        header += f"Plural-Forms: {plural_forms}\n"
    entries = sorted({"": header, **messages}.items())
    keys = [key.encode("utf-8") for key, _ in entries]
    values = [value.encode("utf-8") for _, value in entries]
    table_size = 8 * len(entries)
    offset = 28 + 2 * table_size
    tables, data = [], b""
    for group in (keys, values):
        table = b""
        for item in group:
            table += struct.pack("<II", len(item), offset + len(data))
            data += item + b"\0"
        tables.append(table)
    head = struct.pack("<7I", 0x950412DE, 0, len(entries), 28, 28 + table_size, 0, offset)
    return head + b"".join(tables) + data


def write_catalogue(root: Path, code: str, content: bytes) -> Path:
    path = root / code / "LC_MESSAGES" / "servonaut.mo"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path
