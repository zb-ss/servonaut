"""A translated sentence with styled values shows each value exactly as it is."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from textual.content import Content

from servonaut.i18n import tr
from servonaut.utils.markup import literal, message_content


@pytest.mark.parametrize("name", [
    "web-1", "web [old]", "[INFO] ok", "ends with a backslash\\", "x[/bold]y",
    "$server {server}", "$provider", "two\nlines", "a\x1b[31mb", "",
])
def test_values_are_shown_literally_in_their_style(name: str) -> None:
    shown = message_content(
        tr("Stop [bold]{server}[/bold] ({provider})?", server="${server}", provider="${provider}"),
        server=name, provider="colo [1]",
    )
    expected = Content.assemble("Stop ", literal(name, "bold"), " (", literal("colo [1]"), ")?")
    assert shown.plain == expected.plain
    assert [(s.start, s.end, str(s.style)) for s in shown.spans] == [
        (s.start, s.end, str(s.style)) for s in expected.spans if s.end > s.start
    ]


def test_an_ending_attached_to_a_value_does_not_swallow_it() -> None:
    # Many languages attach endings to a name; the message is what a translation gives.
    message = "[bold]${server}[/bold]n (${provider}ssa) ${provider}_"
    assert message_content(message, server="web-1", provider="AWS").plain == "web-1n (AWSssa) AWS_"


def test_every_message_names_its_values_with_braces() -> None:
    source = Path(__file__).parents[1] / "src" / "servonaut"
    # Names of values are lower case; "$HCLOUD_TOKEN" is a variable shown to the user.
    unbraced = re.compile(r"""\b\w+=["']\$[a-z]\w*["']""")
    found = [
        f"{path.relative_to(source)}:{number}"
        for folder in ("screens", "widgets", "utils", "i18n")
        for path in sorted((source / folder).rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if unbraced.search(line)
    ]
    assert found == []


def test_a_value_that_is_not_text_is_shown_as_text() -> None:
    shown = message_content(tr("Port [bold]{port}[/bold]", port="${port}"), port=22)
    assert shown.plain == "Port 22"
