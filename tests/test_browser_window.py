"""When a page may open without a click: only where it shows in a browser window."""

from __future__ import annotations

import sys
import webbrowser

import pytest

from servonaut.screens import _browser


@pytest.mark.parametrize(
    ("platform", "env", "expected"),
    [
        ("linux", {}, False),
        ("linux", {"DISPLAY": ":0"}, True),
        ("linux", {"WAYLAND_DISPLAY": "wayland-0"}, True),
        ("darwin", {}, True),
        ("win32", {}, True),
        ("linux", {"BROWSER": "firefox"}, True),
        ("linux", {"BROWSER": "w3m", "DISPLAY": ":0"}, False),
        ("linux", {"BROWSER": "/usr/bin/lynx -dump %s"}, False),
    ],
    ids=["ssh-session", "x11", "wayland", "macos", "windows", "chosen-browser",
         "chosen-text-browser", "chosen-text-browser-path"],
)
def test_browser_window_available(monkeypatch, platform, env, expected):
    for name in ("BROWSER", "DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys, "platform", platform)

    assert _browser.browser_window_available() is expected


def test_launch_browser_reports_a_launcher_that_fails(monkeypatch):
    def failing_open(url):
        raise webbrowser.Error("no runnable browser")

    monkeypatch.setattr(webbrowser, "open", failing_open)
    assert _browser.launch_browser("https://example.com") is False

    monkeypatch.setattr(webbrowser, "open", lambda url: True)
    assert _browser.launch_browser("https://example.com") is True
