"""The blocks that say what a connector is and may do.

The install question and the details page show the same ones. Every block is
built as content, never as markup.
"""

from __future__ import annotations

from typing import Iterable, List

from textual.content import Content
from textual.widgets import Static

from servonaut.connectors.market.model import Connector, Version
from servonaut.i18n import tr
from servonaut.screens.connectors import _text as text
from servonaut.utils.markup import literal


def block(*parts: object, classes: str = "") -> Static:
    """One paragraph; *parts* are texts or content, joined as they are."""
    content = Content.assemble(
        *(literal(part) if isinstance(part, str) else part for part in parts)
    )
    return Static(content, classes=f"connector-block {classes}".strip(), markup=False)


def lines(rows: Iterable[object]) -> Content:
    return Content("\n").join(
        literal(row) if isinstance(row, str) else row for row in rows
    )


def heading(words: str) -> Content:
    return literal(words, "bold")


def title(connector: Connector, version: str) -> Static:
    return block(
        literal(f"{text.clean(connector.title)} {text.clean(version)}", "bold"),
        literal(f"  ({text.clean(connector.id)})", "$text-muted"),
    )


def who(connector: Connector, version: Version) -> Static:
    name = text.label(connector.label)
    said = text.label_sentence(connector.label)
    first = Content.assemble(
        literal(tr("{label}.", label=name), "bold"), " ",
        literal(f"{said} " if said else ""), literal(text.publisher(connector)),
    )
    return block(lines([first, *text.provenance(connector, version), text.clean(connector.summary)]))


def may_do(version: Version) -> List[Static]:
    """What it can do, the addresses, the settings and what it gets."""
    release = version.release
    found = [
        block(lines([
            heading(tr("What it can do")),
            *(f"  - {item}" for item in text.abilities(release)),
        ])),
        block(lines([
            heading(tr("Addresses it says it contacts")),
            *(f"  {item}" for item in text.addresses(release)),
            literal(text.hosts_note(), "$text-muted"),
        ])),
    ]
    if release.settings:
        found.append(block(lines([
            heading(tr("What you will enter for it")),
            *(f"  {item}" for item in text.settings(release)),
        ])))
    found.append(block(heading(tr("What it gets from Servonaut:")), " ", text.gets()))
    return found


def warning() -> Content:
    """That it runs as the person who installs it."""
    return Content.assemble(
        literal(text.runs_title(), "bold $text-warning"), " ", literal(text.runs_long()),
    )
