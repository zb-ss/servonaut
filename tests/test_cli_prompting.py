"""Questions on the command line: one way to read an answer, and Ctrl-C ends it."""
from __future__ import annotations

import ast
import io
import re
import signal
import warnings
from pathlib import Path

import pytest

from servonaut.cli import prompting

_CLI = Path(prompting.__file__).parent
# A direct read waits on through Ctrl-C while an event loop runs.
_DIRECT = re.compile(r"stdin\.readline|getpass\.getpass|_gp\.getpass|from getpass import")


def test_only_the_shared_readers_read_the_terminal():
    found = [
        f"{path.name}:{number}: {line.strip()}"
        for path in sorted(_CLI.glob("*.py")) if path.name != "prompting.py"
        for number, line in enumerate(path.read_text("utf-8").splitlines(), 1) if _DIRECT.search(line)
    ]
    assert not found, "use prompting.read_line or prompting.read_hidden:\n" + "\n".join(found)


# ``input()`` outside ``ctrl_c_interrupts`` that no running event loop can reach, by function.
_HARMLESS_INPUT = {
    ("hetzner.py", "_cmd_destroy"): "asked by a plain function, before any event loop",
    ("memory.py", "_cmd_purge"): "asked by a plain function, before any event loop",
}


def _bare_inputs(path: Path) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []

    def walk(node: ast.AST, function: str, guarded: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function, guarded = node.name, False
        if isinstance(node, ast.With):
            guarded = guarded or any("ctrl_c_interrupts" in ast.unparse(item.context_expr) for item in node.items)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "input":
            if not guarded:
                found.append((path.name, function))
        for child in ast.iter_child_nodes(node):
            walk(child, function, guarded)

    walk(ast.parse(path.read_text("utf-8")), "", False)
    return found


def test_every_input_call_is_interruptible_or_listed():
    found = {call for path in _CLI.glob("*.py") for call in _bare_inputs(path)}

    assert found == set(_HARMLESS_INPUT), "ask inside prompting.ctrl_c_interrupts, or list it with the reason"


def test_read_line_asks_on_the_error_stream_and_keeps_the_line_ending(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("yes\nabcdef\n"))

    assert prompting.read_line("Go on? [y/N] ") == "yes\n"
    assert prompting.read_line(limit=3) == "abc"
    assert capsys.readouterr().err == "Go on? [y/N] "


@pytest.mark.parametrize("action", ["Change the key of this vault", "Change the key of this vault?"])
def test_an_action_is_asked_about_as_a_question(action):
    assert prompting.yes_no(action) == "Change the key of this vault? [y/N] "


@pytest.mark.parametrize("read", [
    lambda: prompting.read_line("Go on? "),
    lambda: prompting.read_hidden("Passphrase: "),
], ids=["typed", "hidden"])
def test_ctrl_c_raises_and_the_handler_is_switched_before_the_prompt(monkeypatch, read):
    seen: list[object] = []

    def interrupted(*_args, **_kwargs):
        seen.append(signal.getsignal(signal.SIGINT))
        raise KeyboardInterrupt

    monkeypatch.setattr("sys.stdin.readline", interrupted, raising=False)
    monkeypatch.setattr("sys.stderr", type("Err", (io.StringIO,), {"write": lambda self, text: (
        seen.append(signal.getsignal(signal.SIGINT)), len(text))[1]})())
    monkeypatch.setattr("getpass.getpass", interrupted)
    before = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        with pytest.raises(prompting.StoppedAtQuestion):
            read()
        assert signal.getsignal(signal.SIGINT) is signal.SIG_IGN
    finally:
        signal.signal(signal.SIGINT, before)
    assert seen and set(seen) == {signal.default_int_handler}


def test_stopped_says_the_sentence_and_gives_130(capsys):
    assert prompting.stopped() == 130
    assert capsys.readouterr().err == "\nStopped. Nothing was changed.\n"


def test_a_revealed_secret_keeps_its_line_breaks_and_loses_control_characters():
    from servonaut.cli import vault_words

    lines = vault_words.revealed_item({
        "metadata": {"type": "ssh_key", "item_id": "item-1"},
        "plaintext": {"name": "web", "private_key_openssh": "BEGIN\nbody\x1b[31m\nEND\n", "public_key": "ssh-ed25519 A"},
    })

    assert lines == ['SSH key "web" (item ID item-1).', "BEGIN\nbody[31m\nEND",
                     "(1 character that steers a terminal was left out above: this is not the stored text exactly.)"]


@pytest.mark.parametrize("piped, answer", [("SVRK1-PIPED\n", "SVRK1-PIPED"), ("", None)])
def test_a_piped_secret_is_read_without_a_warning_about_echo(monkeypatch, capsys, piped, answer):
    """With no terminal at all, ``getpass`` warns and names its own file before it reads standard input."""
    monkeypatch.setattr(prompting.getpass, "getpass", prompting.getpass.fallback_getpass)
    monkeypatch.setattr("sys.stdin", io.StringIO(piped))

    with warnings.catch_warnings():
        warnings.simplefilter("default")
        if answer is None:
            with pytest.raises(EOFError):
                prompting.read_hidden("Key: ")
        else:
            assert prompting.read_hidden("Key: ") == answer

    said = capsys.readouterr().err
    assert said.startswith("Key: ")
    assert "echo" not in said and "GetPassWarning" not in said and "getpass" not in said


def test_ctrl_d_at_the_terminal_stops_although_input_is_piped(monkeypatch):
    """``getpass`` asks the controlling terminal then, so the end of input is somebody's Ctrl-D."""
    def ended(*_args, **_kwargs):
        raise EOFError

    monkeypatch.setattr(prompting.getpass, "getpass", ended)
    monkeypatch.setattr("sys.stdin", io.StringIO("unused\n"))

    with pytest.raises(prompting.StoppedAtQuestion):
        prompting.read_hidden("Key: ")
