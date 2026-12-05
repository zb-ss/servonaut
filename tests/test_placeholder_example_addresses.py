"""Input placeholders never show a routable IPv4 address as an example.

A routable example reads as a real host and invites copying it. Documentation
ranges (RFC 5737), private and loopback addresses are fine.
"""

from __future__ import annotations

import ast
import ipaddress
import re
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "servonaut"
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOC_RANGES = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _placeholder_strings(path: Path) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        values: list[ast.AST] = []
        if isinstance(node, ast.keyword) and node.arg == "placeholder":
            values.append(node.value)
        elif isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Attribute) and t.attr == "placeholder" for t in node.targets
        ):
            values.append(node.value)
        for value in values:
            for part in ast.walk(value):
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    found.append((part.lineno, part.value))
    return found


def _is_acceptable(text: str) -> bool:
    address = ipaddress.ip_address(text)
    return (
        address.is_private
        or address.is_loopback
        or any(address in network for network in DOC_RANGES)
    )


def _routable_examples() -> list[str]:
    offenders: list[str] = []
    for folder in ("screens", "widgets"):
        for path in sorted((SRC / folder).rglob("*.py")):
            for line, text in _placeholder_strings(path):
                for match in IPV4.findall(text):
                    try:
                        ok = _is_acceptable(match)
                    except ValueError:
                        continue
                    if not ok:
                        offenders.append(f"{path.relative_to(SRC)}:{line}: {match}")
    return offenders


def test_no_placeholder_shows_a_routable_example_address() -> None:
    assert _routable_examples() == []


def test_the_scan_sees_the_ip_ban_placeholder() -> None:
    texts = [text for _, text in _placeholder_strings(SRC / "screens" / "ip_ban.py")]
    assert "e.g. 192.0.2.10" in texts


@pytest.mark.parametrize("text", ["1.2.3.4", "8.8.8.8"])
def test_the_check_flags_routable_addresses(text: str) -> None:
    assert not _is_acceptable(text)
