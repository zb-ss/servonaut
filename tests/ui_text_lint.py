"""Source check for text on screen in files converted to translation.

It reads the syntax tree and reports text that bypasses ``tr``/``trn``/``trc``,
and uses of those functions that a catalogue could not handle. A string that
nobody sees can be marked ``# not-ui: <reason>`` on its line.

Known gap: text used as a dictionary key is not reported. Running the app in
the test language shows it.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from string import punctuation, whitespace
from collections.abc import Iterator
from dataclasses import dataclass

from servonaut.i18n._fill import PLACEHOLDER_PATTERN, placeholder_names

# Positions of the message arguments of each translation function.
_MESSAGE_POSITIONS = {"tr": (0,), "trn": (0, 1), "trc": (0, 1)}
_LABEL_FIRST = {
    "Static", "Label", "Button", "Checkbox", "RadioButton", "Option", "Markdown",
    "TabPane", "Collapsible", "ActionButton", "LinkButton", "action_label", "notify",
}
_UI_KEYWORDS = {
    "label", "title", "placeholder", "description", "tooltip", "prompt", "help",
    "message", "body", "short", "short_label",
}
_UI_ATTRIBUTES = {
    "border_title", "border_subtitle", "tooltip", "placeholder", "title", "sub_title",
}
_TECHNICAL_KEYWORDS = {"id", "classes", "name", "group", "key", "action", "variant"}
_QUERY_CALLS = {"query", "query_one", "query_exactly_one", "get_widget", "get_widget_by_id"}
_LOG_OWNERS = {"log", "logger", "logging", "_log", "_logger"}
_LOGGER_FACTORIES = {"getLogger", "getChild", "get_logger"}
_LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical", "log"}

_MARKUP_OR_PLACEHOLDER = re.compile(
    r"(?<!\\)\[[^\[\]\n]*\]|" + PLACEHOLDER_PATTERN
)
_ESCAPED_BRACKET = re.compile(r"\\+\[|[\[\]]")
# "\[dir]" is shown as "[dir]"; a regular expression closes with "\]" instead.
_SHOWN_IN_BRACKETS = re.compile(r"\\\[[^\]\\]*[^\W\d_]{2}[^\]\\]*\]")
# A tag whose quoted value holds "]", as in [@click=app.open("a]b")].
_BRACKET_IN_QUOTES = re.compile(
    r"""(?<!\\)\[[^\[\]]*[=(]\s*(?:"[^"\]]*\]|'[^'\]]*\])"""
)
# Stands for an f-string value, so text glued to it is not a word of its own.
_VALUE = "\x00"
_WORD = re.compile(
    r"""(?<!\S)[("'“]*[^\W\d_]+(?:['’-][^\W\d_]+)*[)"'”.,:;!?…]*(?!\S)"""
)
_LETTER_RUN = re.compile(r"[^\W\d_]{2,}")
_NOT_UI = re.compile(r"#\s*not-ui\b:?(?P<reason>.*)")
_AROUND_A_WORD = punctuation + whitespace + "…—–·•“”‘’«»"
_PLURAL_SUFFIXES = ({"", "s"}, {"", "es"})
_PLURAL_WORDS = (
    {"is", "are"}, {"was", "were"}, {"has", "have"}, {"it", "them"}, {"this", "these"},
)


@dataclass(frozen=True, order=True)
class Problem:
    line: int
    reason: str


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def _is_translation(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and _name(node.func) in _MESSAGE_POSITIONS


def _text_of(node: ast.AST, value: str = " ") -> str | None:
    """Return the fixed text of a string or f-string node."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        return "".join(
            part.value if isinstance(part, ast.Constant) else value for part in node.values
        )
    return None


def _visible(text: str) -> str:
    return _ESCAPED_BRACKET.sub(" ", _MARKUP_OR_PLACEHOLDER.sub(" ", text))


def _is_capitalised_label(visible: str) -> bool:
    """Tell a lone label ("● Fresh", "Read-only") from "GET" or "NextMarker"."""
    words = [
        word for word in (token.strip(_AROUND_A_WORD) for token in visible.split())
        if any(char.isalpha() for char in word)
    ]
    if len(words) != 1:
        return False
    word = words[0]
    return (
        word.replace("-", "").isalpha()
        and word[0].isupper() and word[1:2].islower() and word[1:] == word[1:].lower()
    )


def _has_word_beside_a_value(node: ast.AST) -> bool:
    if not isinstance(node, ast.JoinedStr):
        return False
    if not any(isinstance(part, ast.FormattedValue) for part in node.values):
        return False
    visible = _visible(_text_of(node, _VALUE) or "")
    return any(_LETTER_RUN.search(word) for word in _WORD.findall(visible))


def _is_logging(node: ast.Call) -> bool:
    func = node.func
    if not isinstance(func, ast.Attribute) or func.attr not in _LOG_METHODS:
        return False
    owner = func.value
    if isinstance(owner, ast.Call):
        return _name(owner.func) in _LOGGER_FACTORIES
    return _name(owner).lower() in _LOG_OWNERS


def _unseen_children(node: ast.AST) -> Iterator[ast.AST]:
    """Yield the subtrees of ``node`` whose text is never shown."""
    if isinstance(node, ast.Expr) and _text_of(node.value) is not None:
        yield node.value  # a docstring
    elif isinstance(node, ast.Compare):
        yield node
    elif isinstance(node, ast.Dict):
        yield from (key for key in node.keys if key is not None)
    elif isinstance(node, ast.Subscript):
        yield node.slice
    elif isinstance(node, (ast.Assign, ast.AnnAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if any(_name(t) in {"DEFAULT_CSS", "CSS", "__all__"} for t in targets) and node.value:
            yield node.value
        if isinstance(node, ast.AnnAssign):
            yield node.annotation
    elif isinstance(node, ast.AugAssign) and _name(node.target) == "__all__":
        yield node.value
    elif isinstance(node, ast.arg) and node.annotation:
        yield node.annotation
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns:
        yield node.returns
    elif isinstance(node, ast.Call):
        yield from _unseen_arguments(node)


def _unseen_arguments(node: ast.Call) -> Iterator[ast.AST]:
    func = _name(node.func)
    if _is_logging(node):
        yield node
        return
    if func in _QUERY_CALLS:
        yield from node.args
    if func == "Binding":
        yield from node.args[:2]
    yield from (node.args[i] for i in _MESSAGE_POSITIONS.get(func, ()) if i < len(node.args))
    yield from (kw.value for kw in node.keywords if kw.arg in _TECHNICAL_KEYWORDS)


def _shown_literals(node: ast.AST) -> Iterator[ast.AST]:
    """Yield the literals an expression in a UI position can evaluate to."""
    if _text_of(node) is not None:
        yield node
        return
    children: list[ast.AST] = []
    if isinstance(node, ast.IfExp):
        children = [node.body, node.orelse]
    elif isinstance(node, ast.BoolOp):
        children = list(node.values)
    elif isinstance(node, ast.BinOp):
        children = [node.left, node.right]
    elif isinstance(node, (ast.Tuple, ast.List)):
        children = list(node.elts)
    elif isinstance(node, (ast.NamedExpr, ast.Starred)):
        children = [node.value]
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in {"format", "join"}:
            children = [node.func.value]
    for child in children:
        yield from _shown_literals(child)


def _ui_positions(node: ast.AST) -> Iterator[ast.AST]:
    """Yield the expressions of ``node`` that end up on screen."""
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if node.value and any(
            isinstance(t, ast.Attribute) and t.attr in _UI_ATTRIBUTES for t in targets
        ):
            yield node.value
    if not isinstance(node, ast.Call) or _is_logging(node):
        return
    func = _name(node.func)
    if func in _LABEL_FIRST:
        yield from node.args[:1]
    elif func == "Binding":
        yield from node.args[2:3]
    elif func == "update" and isinstance(node.func, ast.Attribute):
        yield from node.args[:1]
    elif func == "add_row":
        yield from node.args
    elif func in {"add_column", "add_columns"}:
        # A tuple is (label, key); only the label is shown.
        for arg in node.args:
            yield arg.elts[0] if isinstance(arg, ast.Tuple) and arg.elts else arg
    yield from (kw.value for kw in node.keywords if kw.arg in _UI_KEYWORDS)


def _untranslated(tree: ast.Module) -> Iterator[tuple[int, str]]:
    unseen = {
        id(inner)
        for node in ast.walk(tree)
        for child in _unseen_children(node)
        for inner in ast.walk(child)
    }
    # The fixed parts of an f-string are judged as one string.
    unseen |= {
        id(part)
        for node in ast.walk(tree) if isinstance(node, ast.JoinedStr)
        for part in node.values if isinstance(part, ast.Constant)
    }
    shown = {
        id(literal)
        for node in ast.walk(tree)
        for position in _ui_positions(node)
        for literal in _shown_literals(position)
    }
    for node in ast.walk(tree):
        text = _text_of(node)
        if text is None or id(node) in unseen:
            continue
        visible = _visible(text)
        if (
            (id(node) in shown and _LETTER_RUN.search(visible))
            or len(_WORD.findall(visible)) >= 2
            or _is_capitalised_label(visible)
            or _has_word_beside_a_value(node)
            or _SHOWN_IN_BRACKETS.search(text)
        ):
            yield node.lineno, f"text not translated: {text[:60]!r}"


def _message_problems(node: ast.Call) -> Iterator[str]:
    func = _name(node.func)
    positions = _MESSAGE_POSITIONS[func]
    messages = [node.args[i] for i in positions if i < len(node.args)]
    literal = len(messages) == len(positions) and all(
        isinstance(m, ast.Constant) and isinstance(m.value, str) for m in messages
    )
    if len(node.args) > len(positions):
        yield f"{func}() takes its values by name, not by position"
    if not literal:
        yield f"{func}() needs plain string literals as its message"
        return
    if any(_is_translation(inner) for kw in node.keywords for inner in ast.walk(kw.value)):
        yield f"do not insert a translation into {func}(); write one whole message"
    # trc's first argument is the context, which has no placeholders.
    texts = messages[1:] if func == "trc" else messages
    if any(_BRACKET_IN_QUOTES.search(m.value) for m in texts):
        yield f'{func}() has a "]" inside a quoted tag value; keep it out of the message'
    # Translation tools drop them. A separator such as ", " has nothing else.
    if any(m.value != m.value.strip() and any(map(str.isalpha, m.value)) for m in texts):
        yield f"{func}() has spaces or line breaks at an end; add them in the code"
    for name in _filled_in_twice(node, texts):
        yield f'{func}() has "${{{name}}}" in the message and in the value; the message has {{{name}}}'
    wanted = set().union(*(placeholder_names(m.value) for m in texts))
    if func != "trn" and "count" in wanted:
        yield f"{func}() has {{count}}; use trn()"
    if any(kw.arg is None for kw in node.keywords):
        return
    passed = {kw.arg for kw in node.keywords}
    if func == "trn":
        wanted.add("count")
    if passed != wanted:
        yield _mismatch(func, sorted(wanted - passed), sorted(passed - wanted))


def _filled_in_twice(node: ast.Call, texts: list[ast.Constant]) -> list[str]:
    """The values that ``message_content`` fills in later, but would find as ``$${name}``."""
    later = {
        kw.arg for kw in node.keywords
        if isinstance(kw.value, ast.Constant) and kw.value.value == f"${{{kw.arg}}}"
    }
    return sorted(name for name in later if any(f"${{{name}}}" in text.value for text in texts))


def _mismatch(func: str, missing: list[str], unused: list[str]) -> str:
    reason = (
        f"{func}() values do not match its placeholders: "
        f"missing {missing}, unused {unused}"
    )
    if missing:
        reason += (
            "; for a message filled in later, store a function such as "
            'lambda server: tr("Start sent to {server}.", server=server)'
        )
    return reason


def _builds_a_sentence(node: ast.AST) -> bool:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_translation(node.left) or _is_translation(node.right)
    return (
        isinstance(node, ast.AugAssign)
        and isinstance(node.op, ast.Add)
        and _is_translation(node.value)
    )


def _formats_translation(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr in {"format", "format_map"} and _is_translation(node.value)
    return (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Mod)
        and _is_translation(node.left)
    )


def _branch_text(node: ast.AST) -> str | None:
    if _is_translation(node) and isinstance(node, ast.Call) and node.args:
        return _text_of(node.args[0])
    return _text_of(node)


def _compares_with_one(test: ast.AST) -> bool:
    return any(
        isinstance(side, ast.Constant) and side.value == 1 and side.value is not True
        for node in ast.walk(test) if isinstance(node, ast.Compare)
        for side in (node.left, *node.comparators)
    )


def _is_plural_pair(test: ast.AST, one: ast.AST, other: ast.AST) -> bool:
    first, second = _branch_text(one), _branch_text(other)
    if first is None or second is None:
        return False
    if {first, second} in _PLURAL_SUFFIXES:
        return True
    if not _compares_with_one(test):
        return False
    short, long = sorted((first, second), key=len)
    return (
        {first, second} in _PLURAL_WORDS
        or long in {short + "s", short + "es"}
        or (short.endswith("y") and long == short[:-1] + "ies")
    )


def _branch_values(statements: list[ast.stmt]) -> dict[str, ast.AST]:
    """Map what a branch assigns or returns to the value it gives."""
    values: dict[str, ast.AST] = {}
    for statement in statements:
        if isinstance(statement, ast.Assign):
            values.update((ast.dump(t), statement.value) for t in statement.targets)
        elif isinstance(statement, ast.Return) and statement.value:
            values["return"] = statement.value
    return values


def _is_hand_made_plural(node: ast.AST) -> bool:
    if isinstance(node, ast.IfExp):
        return _is_plural_pair(node.test, node.body, node.orelse)
    if not isinstance(node, ast.If):
        return False
    body, orelse = _branch_values(node.body), _branch_values(node.orelse)
    return any(
        _is_plural_pair(node.test, body[key], orelse[key])
        for key in body.keys() & orelse.keys()
    )


def _not_ui_comments(source: str) -> dict[int, str]:
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    return {
        token.start[0]: match.group("reason").strip()
        for token in tokens if token.type == tokenize.COMMENT
        for match in [_NOT_UI.search(token.string)] if match
    }


def _is_menu(callee: ast.expr) -> bool:
    """Whether *callee* makes a menu: ``Select``, ``Select[str]`` or ``Select.from_values``."""
    if isinstance(callee, ast.Attribute) and callee.attr == "from_values":
        callee = callee.value
    if isinstance(callee, ast.Subscript):
        callee = callee.value
    return _name(callee) == "Select"


def _shows_the_default_prompt(node: ast.AST) -> bool:
    """Whether a menu that can be empty shows Textual's own "Select", which is always English."""
    if not (isinstance(node, ast.Call) and _is_menu(node.func)):
        return False
    given = {keyword.arg: keyword.value for keyword in node.keywords}
    never_blank = isinstance(blank := given.get("allow_blank"), ast.Constant) and blank.value is False
    return "prompt" not in given and None not in given and not never_blank


def check_source(source: str) -> list[Problem]:
    """Return every problem found in one Python source file."""
    tree = ast.parse(source)
    excused = _not_ui_comments(source)
    found = {
        Problem(line, "not-ui needs a reason")
        for line, reason in excused.items() if not reason
    }
    text_problems = list(_untranslated(tree))
    for node in ast.walk(tree):
        if _is_hand_made_plural(node):
            text_problems.append((node.lineno, "hand-made plural; use trn()"))
        if _shows_the_default_prompt(node):
            found.add(Problem(node.lineno, 'a menu without a prompt shows an English "Select"; pass prompt='))
        if _is_translation(node):
            found.update(Problem(node.lineno, r) for r in _message_problems(node))
        if _formats_translation(node):
            found.add(Problem(node.lineno, "do not format a translated message"))
        if _builds_a_sentence(node):
            found.add(Problem(node.lineno, "do not join a translation to other text"))
    found.update(Problem(line, reason) for line, reason in text_problems if line not in excused)
    return sorted(found)
