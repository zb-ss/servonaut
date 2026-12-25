"""Every relative link in the README and the docs leads somewhere.

A link to a file that was moved, or to a heading that was renamed, fails here
instead of in front of a reader.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Set

import pytest

ROOT = Path(__file__).resolve().parent.parent
PAGES = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
# The README is also shown on PyPI, so it links to the repository in full.
_REPOSITORY = "https://github.com/zb-ss/servonaut/blob/master/"

_FENCE_RE = re.compile(r"^(```|~~~).*?^\1", re.MULTILINE | re.DOTALL)
_CODE_RE = re.compile(r"`[^`\n]*`")
_LINK_RE = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_HEADING_RE = re.compile(r"^#{1,6}[ \t]+(.+?)[ \t#]*$", re.MULTILINE)
_ANCHOR_TAG_RE = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"")


def _slug(heading: str) -> str:
    """The anchor GitHub gives a heading."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return text.replace(" ", "-")


def anchors(markdown: str) -> Set[str]:
    """What a ``#fragment`` may name; a repeated heading gets a number."""
    text = _FENCE_RE.sub("", markdown)
    found: Set[str] = set(_ANCHOR_TAG_RE.findall(text))
    for heading in _HEADING_RE.findall(text):
        slug = _slug(heading)
        number, candidate = 0, slug
        while candidate in found:
            number += 1
            candidate = f"{slug}-{number}"
        found.add(candidate)
    return found


def broken_links(page: Path) -> List[str]:
    """The relative links of *page* that lead nowhere."""
    text = _CODE_RE.sub("", _FENCE_RE.sub("", page.read_text(encoding="utf-8")))
    broken = []
    for target in _LINK_RE.findall(text):
        if target.startswith(_REPOSITORY):
            base, relative = ROOT, target[len(_REPOSITORY):]
        elif re.match(r"[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):
            continue
        else:
            base, relative = page.parent, target
        path, _, fragment = relative.partition("#")
        destination = base / path if path else page
        if not destination.exists():
            broken.append(f"{target}: no such file")
        elif fragment and destination.suffix == ".md":
            if fragment not in anchors(destination.read_text(encoding="utf-8")):
                broken.append(f"{target}: no such heading")
    return broken


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.relative_to(ROOT).as_posix())
def test_relative_links_lead_to_a_file_and_heading(page: Path) -> None:
    assert broken_links(page) == []


def test_a_missing_file_and_a_missing_heading_are_found(tmp_path: Path) -> None:
    (tmp_path / "other.md").write_text("# Set up\n\n## Set up\n", encoding="utf-8")
    page = tmp_path / "page.md"
    page.write_text(
        "[a](other.md#set-up) [b](other.md#set-up-1) [c](gone.md) [d](other.md#gone)\n"
        "[e](#here) `[f](in-code.md)`\n\n## Here\n\n```\n[g](fenced.md)\n```\n",
        encoding="utf-8",
    )

    assert broken_links(page) == [
        "gone.md: no such file", "other.md#gone: no such heading",
    ]
