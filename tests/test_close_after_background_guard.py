"""Background work must not close a screen with ``dismiss()``, ``pop_screen()``
or the app's ``open_settings_screen()``.

Each can remove whatever is on top, which may be a dialog opened over the screen
meanwhile. Use ``CloseWhenShownMixin`` (``dismiss_when_shown`` or
``pop_when_shown``) instead.

Background work here means: an ``async def``, a ``@work`` method,
``on_worker_state_changed``, ``refresh_after_demo_toggle`` (which also runs for
covered screens), anything handed to a worker or a timer, and the methods of the
same class that those call through ``self``.

A second check: a class that calls the helper must inherit it.

Not seen: a synchronous result callback of another dialog, a handler of a
message that a worker posted, a call that goes through another class or a module
function (``screen.action_back()``), ``getattr`` and aliases such as
``close = self.dismiss``.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import servonaut
from servonaut.screens._close_when_shown import CloseWhenShownMixin

_SOURCE = Path(servonaut.__file__).parent
_CLOSERS = {"dismiss", "pop_screen", "open_settings_screen"}
_HOOKS = {"on_worker_state_changed", "refresh_after_demo_toggle"}
_HELPERS = {"dismiss_when_shown", "pop_when_shown"}
_SCHEDULERS = {
    "run_worker", "set_timer", "set_interval", "call_later", "call_after_refresh",
    "call_from_thread", "create_task", "ensure_future", "add_done_callback",
}
_ALLOWED = {
    # Navigation the user asked for: it closes what lies above Settings on purpose.
    # Background work reaches it only through the next entry.
    "app.py:open_settings_screen",
    # Opens Settings only when no dialog is open.
    "app.py:_open_update_settings",
    # The app's own pop_screen override, which the helper calls.
    "app.py:pop_screen",
}
_Function = (ast.FunctionDef, ast.AsyncFunctionDef)


def _called(node: ast.Call) -> str:
    return getattr(node.func, "attr", getattr(node.func, "id", ""))


def _is_self_attribute(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and getattr(node.value, "id", "") == "self"


def _scheduled(tree: ast.AST) -> set[str]:
    """Names of ``self`` methods handed to a worker or a timer."""
    return {
        part.attr
        for call in ast.walk(tree) if isinstance(call, ast.Call) and _called(call) in _SCHEDULERS
        for argument in [*call.args, *(keyword.value for keyword in call.keywords)]
        for part in ast.walk(argument) if _is_self_attribute(part)
    }


def _starts_in_background(function: ast.AST) -> bool:
    return (
        isinstance(function, ast.AsyncFunctionDef)
        or function.name in _HOOKS
        or any("work" in ast.unparse(decorator) for decorator in function.decorator_list)
    )


def _background_functions(tree: ast.Module) -> list[ast.AST]:
    found = [node for node in ast.walk(tree) if isinstance(node, ast.AsyncFunctionDef)]
    for owner in (node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)):
        methods = {node.name: node for node in owner.body if isinstance(node, _Function)}
        pending = [name for name, node in methods.items() if _starts_in_background(node)]
        pending += _scheduled(owner)
        seen: set[str] = set()
        while pending:
            name = pending.pop()
            if name in seen or name not in methods:
                continue
            seen.add(name)
            pending += [
                call.func.attr for call in ast.walk(methods[name])
                if isinstance(call, ast.Call) and _is_self_attribute(call.func)
            ]
        found += [methods[name] for name in seen]
    return found


def _closes_directly(call: ast.Call) -> bool:
    """A closing call, or ``dismiss``/``pop_screen`` handed to a worker or timer."""
    if _called(call) in _CLOSERS:
        return True
    return _called(call) in _SCHEDULERS and any(
        isinstance(argument, ast.Attribute) and argument.attr in _CLOSERS
        for argument in call.args
    )


def _offenders(source: str, name: str) -> set[str]:
    tree = ast.parse(source)
    background = _background_functions(tree)
    # A timer can be handed the closer itself from any method.
    handed = [
        function for function in ast.walk(tree) if isinstance(function, _Function)
        if any(
            isinstance(call, ast.Call) and _called(call) in _SCHEDULERS and _closes_directly(call)
            for call in ast.walk(function)
        )
    ]
    return {
        f"{name}:{function.name}"
        for function in [*background, *handed]
        for call in ast.walk(function) if isinstance(call, ast.Call) and _closes_directly(call)
    }


def test_no_background_work_closes_a_screen_directly() -> None:
    offenders = set()
    for path in sorted(_SOURCE.rglob("*.py")):
        offenders |= _offenders(
            path.read_text(encoding="utf-8"), path.relative_to(_SOURCE).as_posix(),
        )
    assert offenders - _ALLOWED == set(), (
        "These close the top screen after background work; use CloseWhenShownMixin."
    )
    assert _ALLOWED <= offenders, "Remove what no longer needs to be allowed."


def _helper_users(source: str) -> set[str]:
    """Names of the classes that call the helper on themselves."""
    return {
        owner.name
        for owner in ast.walk(ast.parse(source)) if isinstance(owner, ast.ClassDef)
        for call in ast.walk(owner)
        if isinstance(call, ast.Call) and _called(call) in _HELPERS
        and _is_self_attribute(call.func)
    }


def test_every_class_that_calls_the_helper_inherits_it() -> None:
    users = []
    for path in sorted(_SOURCE.rglob("*.py")):
        names = _helper_users(path.read_text(encoding="utf-8"))
        if not names:
            continue
        parts = path.relative_to(_SOURCE).with_suffix("").parts
        module = importlib.import_module(".".join(("servonaut", *parts)))
        users += [getattr(module, name) for name in names]
    assert users
    assert [user for user in users if not issubclass(user, CloseWhenShownMixin)] == []


def test_the_guard_sees_each_way_of_getting_there() -> None:
    source = '''
class Screen:
    async def after_await(self):
        await work()
        self.dismiss(True)

    def on_button_pressed(self, event):
        self.run_worker(self.load(), group="x")
        self.set_timer(1, self.later)
        self.set_timer(1, self.app.pop_screen)

    async def load(self):
        self.helper()

    def helper(self):
        self.app.pop_screen()

    def later(self):
        self.dismiss()

    def action_cancel(self):
        self.dismiss(None)

    def refresh_after_demo_toggle(self):
        self.action_demo()

    def action_demo(self):
        self.app.open_settings_screen("ai")

    async def safe(self):
        self.dismiss_when_shown(True)
'''
    assert _offenders(source, "s") == {
        "s:action_demo", "s:after_await", "s:helper", "s:later", "s:on_button_pressed",
    }
