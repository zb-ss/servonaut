"""Routing rules of the Files / Console launcher helpers."""
from __future__ import annotations

import sys
import types

import pytest

from servonaut.screens import server_tools


def _make_stub(name):
    class Stub:
        def __init__(self, instance, **kwargs):
            self.instance = instance
            self.kwargs = kwargs
            self.requests = []

        @property
        def server_id(self):
            return self.instance["id"]

        def apply_request(self, **kwargs):
            self.requests.append(kwargs)

    Stub.__name__ = name
    return Stub


class FakeApp:
    def __init__(self, stack):
        self.screen_stack = list(stack)
        self.pushed = []
        self.pops = 0

    @property
    def screen(self):
        return self.screen_stack[-1]

    def pop_screen(self):
        self.pops += 1
        self.screen_stack.pop()

    def push_screen(self, screen):
        self.pushed.append(screen)
        self.screen_stack.append(screen)


class Other:
    server_id = "x"


CASES = [
    ("files", "servonaut.screens.files", "FilesScreen", "open_files",
     {"remote_path": "/srv"}, {"remote_path": "/srv", "show_transfers": False}),
    ("console", "servonaut.screens.console", "ConsoleScreen", "open_console",
     {"working_folder": "/srv"},
     {"working_folder": "/srv", "follow_path": None, "pick_log": False}),
]


@pytest.fixture(params=CASES, ids=[c[0] for c in CASES])
def case(request, monkeypatch):
    _, module_name, cls_name, func_name, kwargs, expected = request.param
    stub = _make_stub(cls_name)
    module = types.ModuleType(module_name)
    setattr(module, cls_name, stub)
    monkeypatch.setitem(sys.modules, module_name, module)
    return stub, getattr(server_tools, func_name), kwargs, expected


INSTANCE = {"id": "i-1", "name": "web-1"}


def test_current_screen_is_reused(case):
    stub, func, kwargs, expected = case
    current = stub(INSTANCE)
    app = FakeApp([Other(), current])
    func(app, INSTANCE, **kwargs)
    assert current.requests == [expected]
    assert app.pops == 0 and app.pushed == []


def test_screen_below_is_popped_to(case):
    stub, func, kwargs, expected = case
    below = stub(INSTANCE)
    app = FakeApp([below, Other()])
    func(app, INSTANCE, **kwargs)
    assert app.pops == 1
    assert below.requests == [expected]
    assert app.pushed == []


def test_otherwise_pushes_new_screen(case):
    stub, func, kwargs, expected = case
    app = FakeApp([Other()])
    func(app, INSTANCE, **kwargs)
    assert len(app.pushed) == 1
    assert app.pushed[0].instance is INSTANCE
    assert app.pushed[0].kwargs == expected


def test_different_server_always_pushes(case):
    stub, func, kwargs, expected = case
    other_server = {"id": "i-2", "name": "web-2"}
    app = FakeApp([stub(other_server), stub(other_server)])
    func(app, INSTANCE, **kwargs)
    assert app.pops == 0
    assert len(app.pushed) == 1
    assert app.pushed[0].instance is INSTANCE
