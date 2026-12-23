"""Converted files keep every text on screen translatable."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.ui_text_lint import check_source

_SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "servonaut"
_LIST = Path(__file__).with_name("ui_text_converted.txt")


def _converted_files() -> list[str]:
    lines = _LIST.read_text(encoding="utf-8").splitlines()
    return [line.split("#")[0].strip() for line in lines if line.split("#")[0].strip()]


@pytest.mark.parametrize("relative", _converted_files())
def test_converted_file_has_no_untranslated_text(relative: str) -> None:
    path = _SOURCE_ROOT / relative
    assert path.is_file(), f"{relative} is listed but does not exist"
    problems = check_source(path.read_text(encoding="utf-8"))
    report = "\n".join(f"{relative}:{p.line}: {p.reason}" for p in problems)
    assert not problems, report


@pytest.mark.parametrize(("source", "reason"), [
    ('x = "Two words"', "not translated"),
    ('x = f"Copied {n} lines of {name} text"', "not translated"),
    ('x = "[bold]Scan servers[/bold]"', "not translated"),
    ('Static("Busy")', "not translated"),
    ('Label("Name" if a else "")', "not translated"),
    ('Button(f"Run {n}")', "not translated"),
    ('Binding("escape", "close", "Close")', "not translated"),
    ('self.notify("Saved")', "not translated"),
    ('table.add_columns("Name", "Region")', "not translated"),
    ('table.add_column("Type", key="type")', "not translated"),
    ('Input(placeholder="Search")', "not translated"),
    ('frame.border_title = "Details"', "not translated"),
    ('self.sub_title = "Fleet"', "not translated"),
    ('tr("{what}", what="two words")', "not translated"),
    ('def f(title: str = "Copy mode"): ...', "not translated"),
    ('tr(f"Hello {name}")', "plain string literals"),
    ('tr("Hello " + name)', "plain string literals"),
    ('tr(message)', "plain string literals"),
    ('tr("Hello {}".format(x))', "plain string literals"),
    ('trn("one", other, count=n)', "plain string literals"),
    ('tr("Hello {name}")', "missing ['name']"),
    ('tr("Hello", name=x)', "unused ['name']"),
    ('trn("a line", "lines", total=n)', "missing ['count']"),
    ('trc("verb", "Copy {name}")', "missing ['name']"),
    ('tr("Hello {name}").format(name=x)', "do not format"),
    ('tr("Hello %s") % x', "do not format"),
    ('x = "s" if n != 1 else ""', "hand-made plural"),
    ('x = "" if len(rows) == 1 else "es"', "hand-made plural"),
    ('noun = "server" if n == 1 else "servers"', "hand-made plural"),
    ('noun = tr("entry") if n == 1 else tr("entries")', "hand-made plural"),
    ('verb = "is" if n == 1 else "are"', "hand-made plural"),
    ('x = "Two words"  # not-ui:', "needs a reason"),
    ('COLUMNS = [("name", "Name"), ("state", "State")]', "not translated"),
    ('widget.update("Loading…")', "not translated"),
    ('widget.update("loading")', "not translated"),
    ('Select([("Running", "running")])', "not translated"),
    ('def f():\n    return "Unknown"', "not translated"),
    ('Select(options, id="team")', "pass prompt="),
    ('Select(options, allow_blank=not options)', "pass prompt="),
    ('Select[str](options, id="team")', "pass prompt="),
    ('Select.from_values(names, id="team")', "pass prompt="),
    ('label = "Stopped" if x else "Running"', "not translated"),
    ('ConfirmDialog("Delete", id="x")', "not translated"),
    ('x = f"{len(servers)} servers"', "not translated"),
    ('x = f"{n} events"', "not translated"),
    ('x = "● Fresh"', "not translated"),
    ('x = "▾ Provider"', "not translated"),
    ('x = "Read-only"', "not translated"),
    ('x = "Auto-unlock"', "not translated"),
    ('x = "Step 2"', "not translated"),
    ('x = "\\\\[dir]"', "not translated"),
    ('table.add_row("yes", name)', "not translated"),
    ('x = tr("Name:") + value', "do not join"),
    ('x = value + " " + tr("servers")', "do not join"),
    ('x += tr("servers")', "do not join"),
    ('tr("State: {state}", state=tr("running"))', "do not insert"),
    ('tr("{count} servers", count=n)', "use trn()"),
    ('if n == 1:\n    noun = "server"\nelse:\n    noun = "servers"', "hand-made plural"),
    ('def f(n):\n    if n == 1:\n        return "entry"\n    else:\n        return "entries"',
     "hand-made plural"),
    ('tr("[@click=app.open(\'a]b\')]Open[/]")', "quoted tag value"),
    ('trc("verb", "[link=\\"a]b\\"]Open[/]")', "quoted tag value"),
    ('tr("Hello {0}", x)', "by name, not by position"),
    ('trn("a line", "lines", n)', "by name, not by position"),
    ('MESSAGE = tr("Start sent to {server}.")', "lambda server:"),
    ('tr("  (no matches)")', "spaces or line breaks at an end"),
    ('trc("heading", "Command:\\n")', "spaces or line breaks at an end"),
    ('tr("Stop ${server}?", server="${server}")', "in the message and in the value"),
])
def test_planted_mistake_is_reported(source: str, reason: str) -> None:
    problems = check_source(source)
    assert any(reason in p.reason for p in problems), problems


@pytest.mark.parametrize("source", [
    '"""Module docstring with words."""\nclass A:\n    """Class docstring here."""',
    'def f():\n    """Do the thing."""',
    'logger.warning("Could not read the file")',
    'self.log.error("Could not read the file")',
    'DEFAULT_CSS = """\nA B { height: auto; }\n"""',
    'class A:\n    CSS: str = "Screen { layout: vertical; }"',
    'def f(x: "Mapping or None") -> "list of rows": ...',
    'if x == "two words" or "other words here" in y: pass',
    'x = {"two words": 1}\ny = x["two words"]',
    'self.query_one("#list Static", Static)',
    'Static(value, id="copy hint", classes="dialog muted")',
    'Button(tr("Run scan"), id="run", variant="primary")',
    'Binding("ctrl+a", "select all", tr("Select all"))',
    'Static(f"[bold]{title}[/bold]")',
    'message_content(tr("Stop {server}?", server="${server}"), server=name)',
    'tr("${name} is not set", name=name)',
    'Static("—")\nLabel("y")\nStatic("[$text-muted]{n}[/]")',
    'tr("Hello {name}", name=x)',
    'tr("{a} of {b}", **values)',
    'trn("{count} line", "{count} lines", count=n)',
    'trn("One line", "{count} lines of {name}", count=n, name=x)',
    'trc("button label", "Copy")',
    'trc("between items of a list", ", ").join(names)',
    'tr("Implicit " "concatenation " "is fine")',
    'table.add_column(tr("Name"), key="name")',
    'x = "yes" if flag else "no"\ny = "on" if n == 1 else "off"',
    'x = run("sudo systemctl status")  # not-ui: a shell command',
    'x = "GET"\ny = "running"\nz = {"Content-Type": x}',
    'data.update({"Name": value})',
    'tr("[@click=app.open(\'ab\')]Open[/] a list]")',
    'tr("[link=\'x\']Open[/link] [1]")',
    '__all__ = ["CopyModeScreen", "Screen"]\n__all__ += ["Other"]',
    'logging.getLogger(__name__).warning("Could not read the file")',
    'x = _panel("general", "GeneralPanel")\ny = r.get("NextMarker")\nz = "CloudFront"',
    'x = f"btn_{name}_edit"\ny = f"{width}x{height}"\nz = f"#row-{index}"',
    'pattern = re.compile(r"\\[ERROR\\]")',
    'label = lambda server: tr("Start sent to {server}.", server=server)',
    'if n == 1:\n    colour = "red"\nelse:\n    colour = "green"',
])
def test_correct_code_is_quiet(source: str) -> None:
    assert check_source(source) == []
