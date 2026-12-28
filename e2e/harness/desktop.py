"""Drive the desktop frontend in headless Chromium, inside the e2e sandbox.

The desktop app serves a small web page from a loopback server and runs the
TUI behind an authenticated WebSocket. Journeys host it in one of two ways:

- :func:`in_process_host` runs ``DesktopHost`` with the real ``ServonautApp``
  in the test process, so a journey can check the app's own state (screen
  stack, focus, table rows) next to what the page shows. The terminal is
  drawn on a canvas, so the page's DOM holds no text; what the terminal
  received is read from the WebSocket frames instead.
- :func:`desktop_child` starts the real ``python -m servonaut.desktop.child``
  through the product's own launcher (``launch_and_handshake_desktop_child``),
  with a sandbox home and the e2e guards. This is the process boundary the
  security and lifecycle journeys are about.

:func:`chromium` starts headless Chromium. It is not a Python process, so the
network guard cannot see it. Instead every destination that is not loopback
goes to a proxy port where nothing listens, no other name resolves, and every
request and WebSocket is recorded. A journey whose page reached for anything
off loopback fails, unless the browser blocked it itself (see
``allow_csp_blocked``).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import os
import re
import signal
import socket
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Optional, Sequence, TypeVar
from urllib.parse import parse_qs, urlsplit

from e2e.harness import markup_guard
from e2e.harness.bootstrap import DEAD_HTTP_URL, Sandbox, load_guard
from e2e.harness.controls import option_labels, option_values
from e2e.harness.processes import belongs_to_sandbox, process_state, require_armed

T = TypeVar("T")

GUARD = load_guard()

DEFAULT_TIMEOUT = 20.0
# How long a pause may wait for the app to catch up, as Textual's own pilot allows.
_PAUSE_TIMEOUT = 30.0
# How often a pause waiting for a screen's layout checks that the screen is still shown.
_SCREEN_CHECK_INTERVAL = 0.25
# The child imports the whole app and verifies the frontend bundle before it
# reports ready; a loaded CI runner needs more than the launcher's default.
CHILD_STARTUP_TIMEOUT = 30.0
CHILD_EXIT_TIMEOUT = 15.0
VIEWPORT = {"width": 1280, "height": 800}
CHILD_MODULE = "servonaut.desktop.child"
# Runs as its own process in place of the desktop window (see that file).
WINDOW_STAND_IN = Path(__file__).with_name("desktop_parent.py")
# Chromium cannot be guarded from Python. These switches give it the same
# boundary as the test process: anything that is not loopback goes to a
# proxy where nothing listens, and no name but loopback resolves.
CHROMIUM_ARGS = (
    f"--proxy-server={DEAD_HTTP_URL}",
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
)
# The failure Playwright reports for a request the page's CSP refused
# before it left the renderer.
CSP_BLOCKED = "csp"
_TEXT_KEEP_CHARS = 2 * 1024 * 1024
_ESCAPES = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"  # CSI: cursor, colour, modes
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC: titles, hyperlinks
    r"|\x1bP[^\x1b]*\x1b\\"  # DCS
    r"|\x1b[()][0-9A-Za-z]"  # character sets
    r"|\x1b[@-Z\\-_]"  # single-character escapes
)


class BrowserMissingError(AssertionError):
    """Playwright's Chromium is not installed."""


class DesktopTimeout(AssertionError):
    """A condition a desktop journey waited for never became true."""


async def wait_until(
    predicate: Callable[[], T],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    desc: str = "condition",
    interval: float = 0.02,
) -> T:
    """Poll *predicate* until it is truthy and return its value."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        value = predicate()
        if value:
            return value
        if loop.time() >= deadline:
            raise DesktopTimeout(f"timed out after {timeout:.0f}s waiting for {desc}")
        await asyncio.sleep(interval)


def terminal_text(data: bytes) -> str:
    """The printable text in a chunk of terminal output, escapes removed."""
    return _ESCAPES.sub("", data.decode("utf-8", "replace"))


def bind_loopback_listener() -> socket.socket:
    """A listening socket on an OS-assigned loopback port."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    return listener


def playwright_driver_dir() -> str:
    """The directory of the program Playwright starts to drive the browser.

    Playwright has no public accessor for it; this private helper is what
    its own launcher calls.
    """
    from playwright._impl._driver import compute_driver_executable

    executable = compute_driver_executable()
    if isinstance(executable, tuple):  # (node, cli.js)
        executable = executable[0]
    return str(Path(executable).resolve().parent)


def is_loopback_url(url: str) -> bool:
    """True for loopback http(s)/ws(s) URLs and for URLs that need no network."""
    parts = urlsplit(url)
    if parts.scheme in ("data", "about", "blob", "chrome-error"):
        return True
    return parts.hostname is not None and GUARD.is_loopback_host(parts.hostname)


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------


class DesktopPage:
    """One page showing the desktop frontend, with its terminal traffic recorded.

    ``output_mark()`` and ``text(since=...)`` let a journey wait for text the
    terminal received after an action, not text that was already there.
    """

    def __init__(self, page: Any) -> None:
        self.page = page
        self.sockets: list[Any] = []
        self.closed_sockets: list[Any] = []
        self.sent: list[Any] = []
        self.console: list[tuple[str, str]] = []
        self.page_errors: list[str] = []
        self.dimensions: dict[str, int] = {}
        self.document_response: Any = None
        self._text: list[str] = []
        self._text_start = 0
        self._text_length = 0
        page.on("websocket", self._watch_socket)
        page.on("console", lambda message: self.console.append((message.type, message.text)))
        page.on("pageerror", lambda error: self.page_errors.append(str(error)))

    # -- recording ---------------------------------------------------------

    def _watch_socket(self, socket_: Any) -> None:
        self.sockets.append(socket_)
        query = parse_qs(urlsplit(socket_.url).query)
        if "width" in query and "height" in query:
            self.dimensions = {
                "width": int(query["width"][0]),
                "height": int(query["height"][0]),
            }
        socket_.on("framereceived", self._received)
        socket_.on("framesent", self._sent)
        socket_.on("close", lambda closed: self.closed_sockets.append(closed))

    def _received(self, payload: Any) -> None:
        if not isinstance(payload, (bytes, bytearray)):
            return
        chunk = terminal_text(bytes(payload))
        self._text.append(chunk)
        self._text_length += len(chunk)
        while self._text and self._text_length - self._text_start > _TEXT_KEEP_CHARS:
            self._text_start += len(self._text.pop(0))

    def _sent(self, payload: Any) -> None:
        if not isinstance(payload, str):
            self.sent.append(payload)
            return
        try:
            message = json.loads(payload)
        except ValueError:
            self.sent.append(payload)
            return
        self.sent.append(message)
        if isinstance(message, list) and len(message) == 2 and message[0] == "resize":
            self.dimensions = {"width": message[1]["width"], "height": message[1]["height"]}

    # -- observation -------------------------------------------------------

    def output_mark(self) -> int:
        """A position in the terminal output; pass it as ``since=``."""
        return self._text_length

    def text(self, since: int = 0) -> str:
        """Printable text the terminal received after *since*."""
        joined = "".join(self._text)
        return joined[max(since - self._text_start, 0) :]

    async def wait_for_text(
        self, text: str, *, since: int = 0, timeout: float = DEFAULT_TIMEOUT
    ) -> None:
        await wait_until(
            lambda: text in self.text(since), timeout=timeout, desc=f"{text!r} on the terminal"
        )

    def stdin_sent(self, since: int = 0) -> str:
        """Everything the page sent as terminal input after message *since*."""
        return "".join(
            message[1]
            for message in self.sent[since:]
            if isinstance(message, list) and len(message) == 2 and message[0] == "stdin"
        )

    def errors(self) -> list[str]:
        """Uncaught page errors and console errors, for a clean-run assertion."""
        return self.page_errors + [text for kind, text in self.console if kind == "error"]

    async def body_classes(self) -> set[str]:
        return set((await self.page.get_attribute("body", "class") or "").split())

    # -- session -----------------------------------------------------------

    async def open(self, url: str) -> int:
        """Load *url*; return the HTTP status of the document.

        The response stays available as ``document_response``.
        """
        response = await self.page.goto(url)
        assert response is not None, f"no response for {url}"
        self.document_response = response
        return response.status

    async def start_session(self, token: str) -> None:
        """Hand the page its session token, as the desktop window does."""
        await self.page.evaluate("token => window.startServonaut(token)", token)

    async def wait_for_first_output(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        """Wait until the terminal connected and painted its first output."""
        await self.page.wait_for_selector("body.-first-byte", timeout=timeout * 1000)

    async def wait_for_socket_closed(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        """Wait until the page shows its session ended."""
        await self.page.wait_for_selector("body.-closed", state="attached", timeout=timeout * 1000)

    # -- input -------------------------------------------------------------

    async def focus_terminal(self) -> None:
        await self.page.locator(".xterm-helper-textarea").focus()

    async def type(self, text: str) -> None:
        await self.focus_terminal()
        await self.page.keyboard.type(text)

    async def press(self, *keys: str) -> None:
        await self.focus_terminal()
        for key in keys:
            await self.page.keyboard.press(key)

    async def paste(self, text: str) -> None:
        """Paste *text* the way the browser delivers a clipboard paste.

        This dispatches a real ``paste`` event with the text as clipboard
        data. It exercises page → terminal → WebSocket → app, not the
        operating system's clipboard.
        """
        before = len(self.sent)
        dispatched = await self.page.evaluate(
            """text => {
                const textarea = document.querySelector('.xterm-helper-textarea');
                const clipboard = new DataTransfer();
                clipboard.setData('text/plain', text);
                textarea.focus();
                return textarea.dispatchEvent(new ClipboardEvent('paste', {
                    bubbles: true, cancelable: true, clipboardData: clipboard, composed: true,
                }));
            }""",
            text,
        )
        assert dispatched is not None
        await wait_until(
            lambda: text in self.stdin_sent(before), desc="the pasted text sent to the app"
        )

    async def _cell_position(self, column: int, row: int) -> tuple[float, float]:
        assert self.dimensions, "the terminal has not reported its size yet"
        box = await self.page.locator(".xterm-screen").bounding_box()
        assert box is not None, "the terminal is not on the page"
        return (
            box["x"] + (column + 0.5) * box["width"] / self.dimensions["width"],
            box["y"] + (row + 0.5) * box["height"] / self.dimensions["height"],
        )

    async def click_cell(self, column: int, row: int) -> None:
        """Click the middle of one terminal cell (0-based)."""
        await self.page.mouse.click(*await self._cell_position(column, row))

    async def hover_cell(self, column: int, row: int) -> None:
        """Move the mouse over one terminal cell (0-based)."""
        await self.page.mouse.move(*await self._cell_position(column, row))

    async def resize(self, width: int, height: int) -> dict[str, int]:
        """Resize the window; return the terminal size the page then sent."""
        before = len(self.sent)
        await self.page.set_viewport_size({"width": width, "height": height})

        def resized() -> Optional[dict[str, int]]:
            for message in self.sent[before:]:
                if isinstance(message, list) and len(message) == 2 and message[0] == "resize":
                    return dict(message[1])
            return None

        return await wait_until(resized, desc=f"a resize message after {width}x{height}")


# ---------------------------------------------------------------------------
# The browser
# ---------------------------------------------------------------------------


class BrowserSession:
    """Headless Chromium with one fresh context; records every request."""

    def __init__(self, browser: Any, context: Any) -> None:
        self.browser = browser
        self.context = context
        self.pages: list[DesktopPage] = []
        self._requests: list[Any] = []
        context.on("request", self._record_request)

    def _record_request(self, request: Any) -> None:
        self._requests.append(request)

    async def new_page(self) -> DesktopPage:
        page = DesktopPage(await self.context.new_page())
        self.pages.append(page)
        return page

    def requests(self) -> list[tuple[str, Optional[str]]]:
        """(url, failure) of every request any page made, in order."""
        return [(request.url, request.failure) for request in self._requests]

    def off_loopback(self, *, allow_csp_blocked: bool = False) -> list[str]:
        """Requests and WebSockets that were meant for a non-loopback host.

        With *allow_csp_blocked*, requests the page's own CSP refused (they
        never left the renderer) are not counted.
        """
        found = [
            f"{url} ({failure or 'sent'})"
            for url, failure in self.requests()
            if not is_loopback_url(url) and not (allow_csp_blocked and failure == CSP_BLOCKED)
        ]
        found += [
            f"websocket {ws.url}"
            for page in self.pages
            for ws in page.sockets
            if not is_loopback_url(ws.url)
        ]
        return found

    async def save_artifacts(self, directory: Path) -> None:
        """Screenshots, console logs and the Playwright trace, for a failure."""
        directory.mkdir(parents=True, exist_ok=True)
        for index, page in enumerate(self.pages):
            with contextlib.suppress(Exception):
                await page.page.screenshot(path=str(directory / f"page-{index}.png"))
            lines = [f"{kind}: {text}" for kind, text in page.console]
            lines += [f"pageerror: {text}" for text in page.page_errors]
            (directory / f"page-{index}-console.log").write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
        requests = "".join(f"{url} -> {failure or 'ok'}\n" for url, failure in self.requests())
        (directory / "browser-requests.log").write_text(requests, encoding="utf-8")
        with contextlib.suppress(Exception):
            await self.context.tracing.stop(path=str(directory / "trace.zip"))


async def _launch(playwright: Any) -> Any:
    try:
        return await playwright.chromium.launch(args=list(CHROMIUM_ARGS))
    except Exception as exc:  # playwright raises its own Error type
        if "Executable doesn't exist" in str(exc):
            raise BrowserMissingError(
                "Playwright's Chromium is not installed; run "
                "`python -m playwright install chromium` (CI: `--with-deps`)."
            ) from None
        raise


@asynccontextmanager
async def chromium(
    artifact_dir: Path, *, allow_csp_blocked: bool = False
) -> AsyncIterator[BrowserSession]:
    """Headless Chromium kept on loopback; fails the journey on any escape.

    On failure the pages' screenshots and console, the request list and a
    Playwright trace go to *artifact_dir*.
    """
    from playwright.async_api import async_playwright

    async with async_playwright() as playwright:
        browser = await _launch(playwright)
        try:
            context = await browser.new_context(viewport=VIEWPORT, service_workers="block")
            await context.tracing.start(screenshots=True, snapshots=True)
            session = BrowserSession(browser, context)
            try:
                yield session
            except BaseException:
                await session.save_artifacts(artifact_dir)
                raise
            escapes = session.off_loopback(allow_csp_blocked=allow_csp_blocked)
            if escapes:
                await session.save_artifacts(artifact_dir)
                raise AssertionError(
                    "the page reached for hosts off loopback:\n  " + "\n  ".join(escapes)
                )
            await context.tracing.stop()
        finally:
            with contextlib.suppress(Exception):
                await browser.close()


# ---------------------------------------------------------------------------
# Hosting in this process
# ---------------------------------------------------------------------------


class _LoopPilot:
    """Just enough of Textual's Pilot for TuiDriver's waiting helpers.

    The app runs under the desktop host, not ``run_test``, and input only
    ever arrives through the browser, so nothing here sends input. A pause
    waits until the app and the widgets on its screen have handled the
    messages already queued, and the screen has laid out any pending change,
    so a widget's region is where it is drawn. The layout itself runs in the
    app's own task: drawing from the journey's task would run outside the
    app's context.
    """

    def __init__(self, app: Any) -> None:
        self._app = app

    async def pause(self, delay: Optional[float] = None) -> None:
        app = self._app
        if app.screen_stack:  # else the session has ended: nothing to wait for
            screen = app.screen
            nodes = (app, *screen.walk_children(with_self=True))
            await _callbacks_ran([node.call_later for node in nodes], "queued messages")
            await _screen_laid_out(app)
        await asyncio.sleep(delay or 0)


async def _screen_laid_out(app: Any) -> None:
    """Wait until the screen shown has laid out any pending change.

    A callback queued after a screen's refresh is dropped with the screen when
    it closes first: the command palette closes as soon as the journey picks
    an entry. When the screen shown changes while waiting, wait for the one
    shown now instead.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _PAUSE_TIMEOUT
    while app.screen_stack:  # else the session has ended: nothing to wait for
        screen = app.screen
        done = asyncio.Event()
        screen.call_after_refresh(done.set)  # queues nothing on a closing screen
        while app.screen_stack and app.screen is screen:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise DesktopTimeout(f"the app did not get through the screen's layout in {_PAUSE_TIMEOUT:.0f}s")
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(done.wait(), min(_SCREEN_CHECK_INTERVAL, remaining))
            if done.is_set():
                return


async def _callbacks_ran(schedulers: Sequence[Callable[[Callable[[], None]], bool]], desc: str) -> None:
    """Queue a callback with each scheduler and wait until all have run.

    A scheduler of a closed message pump queues nothing and is not waited for.
    """
    events = []
    for schedule in schedulers:
        done = asyncio.Event()
        if schedule(done.set):
            events.append(done)
    try:
        await asyncio.wait_for(asyncio.gather(*(e.wait() for e in events)), _PAUSE_TIMEOUT)
    except asyncio.TimeoutError as exc:
        raise DesktopTimeout(f"the app did not get through {desc} in {_PAUSE_TIMEOUT:.0f}s") from exc


@dataclass
class InProcessDesktop:
    """The desktop host and the real app, running in this process."""

    host: Any
    token: Any
    origin: str
    artifact_dir: Path
    notifications: list[Any] = field(default_factory=list)
    _tui: Any = None

    @property
    def app(self) -> Any:
        return self.host._active_app

    @property
    def tui(self) -> Any:
        """A TuiDriver for reading the app's state (not for input)."""
        from e2e.harness.pilot import TuiDriver

        if self._tui is None or self._tui.app is not self.app:
            assert self.app is not None, "no desktop session has started yet"
            self._tui = TuiDriver(
                self.app, _LoopPilot(self.app), self.notifications, self.artifact_dir
            )
        return self._tui

    async def wait_for_app(self, screen: str = "InstanceListScreen") -> Any:
        """Wait until the session's app is up and showing *screen*."""
        await wait_until(lambda: self.app is not None, desc="the desktop app")
        await self.tui.wait_for_screen(screen)
        return self.app


def _recording_notify(app: Any, notifications: list[Any]) -> None:
    """Keep every notification the app shows, for assertions and artifacts."""
    from textual.notifications import Notification

    original = app.notify

    def notify(message: Any, **kwargs: Any) -> Any:
        severity = kwargs.get("severity", "information")
        notifications.append(Notification(str(message), severity=severity))
        return original(message, **kwargs)

    app.notify = notify


@asynccontextmanager
async def in_process_host(artifact_dir: Path) -> AsyncIterator[InProcessDesktop]:
    """Serve the desktop frontend and the real app from this process."""
    from servonaut.app import ServonautApp
    from servonaut.desktop.driver import desktop_driver_class
    from servonaut.desktop.host import DesktopHost
    from servonaut.desktop.model import SecretToken
    from servonaut.runtime import detect_runtime

    notifications: list[Any] = []
    runtime = detect_runtime()

    def app_factory(transport: Any) -> Any:
        app = ServonautApp(runtime_layout=runtime, driver_class=desktop_driver_class(transport))
        _recording_notify(app, notifications)
        return app

    token = SecretToken.generate()
    host = DesktopHost(token=token, listener=bind_loopback_listener(), app_factory=app_factory)
    origin = await host.start()
    desktop = InProcessDesktop(host, token, origin, artifact_dir, notifications)
    with markup_guard.watch() as markup:
        try:
            yield desktop
        except BaseException:
            if desktop.app is not None:
                with contextlib.suppress(Exception):
                    desktop.tui.capture("failure")
            raise
        finally:
            await host.stop()
    # Text the journey drew that no theme can colour (see markup_guard).
    if markup.findings:
        raise AssertionError("markup a theme cannot colour:\n" + markup.report())


# ---------------------------------------------------------------------------
# Using the in-process app through the page
# ---------------------------------------------------------------------------


async def open_session(browser: BrowserSession, desktop_app: InProcessDesktop) -> DesktopPage:
    """Load the frontend and start the session, as the desktop window does."""
    page = await browser.new_page()
    assert await page.open(desktop_app.origin) == 200
    assert await page.page.title() == "Servonaut"
    await page.start_session(desktop_app.token.encoded_value())
    await page.wait_for_first_output()
    await desktop_app.wait_for_app("InstanceListScreen")
    return page


async def input_fence(page: DesktopPage, desktop_app: InProcessDesktop) -> None:
    """Wait until the app has handled every input the page sent before now.

    Input reaches the app in the order the page sends it, so moving the
    pointer to a cell it is not on is a fence: once the app reports the
    pointer there, a wheel scroll or click sent earlier has been handled.
    The fence cell is on the top row, in the header's title.
    """
    app = desktop_app.app
    column = page.dimensions["width"] // 2
    if tuple(app.mouse_position) == (column, 0):
        column += 1
    await page.hover_cell(column, 0)
    await desktop_app.tui.wait_until(
        lambda: tuple(app.mouse_position) == (column, 0),
        desc="the app to handle the page's input",
    )


async def settled_region(
    desktop_app: InProcessDesktop, widget: Any, *, timeout: float = DEFAULT_TIMEOUT
) -> Any:
    """*widget*'s region once layout is done moving it.

    A region is where the screen last laid the widget out, which trails a
    scroll or a section opening until the screen's next update. It counts
    as settled when two consecutive settles leave it unchanged.
    """
    tui = desktop_app.tui
    deadline = asyncio.get_running_loop().time() + timeout
    region, unchanged = widget.region, 0
    while unchanged < 2:
        if asyncio.get_running_loop().time() >= deadline:
            raise DesktopTimeout(f"{widget!r} kept moving for {timeout:.0f}s")
        await tui.settle(frames=1)
        current = widget.region
        unchanged = unchanged + 1 if current == region else 0
        region = current
    return region


async def click_widget(page: DesktopPage, desktop_app: InProcessDesktop, widget: Any) -> None:
    """Click the middle of *widget* where the terminal draws it.

    The click waits for the app to handle the input already sent and for
    the widget to stop moving, then checks the cell is the widget's, so it
    never lands on a neighbour that has taken the widget's old place.
    """
    assert desktop_app.tui.is_reachable(widget), f"{widget!r} is hidden"
    await input_fence(page, desktop_app)
    region = await settled_region(desktop_app, widget)
    assert region.width and region.height, f"{widget!r} is not on screen"
    column, row = region.x + region.width // 2, region.y + region.height // 2
    hit, _ = desktop_app.app.get_widget_at(column, row)
    assert hit is widget or widget in hit.ancestors, f"{widget!r} is covered by {hit!r}"
    await page.click_cell(column, row)


_NO_VALUE = object()


async def choose_option(
    page: DesktopPage,
    desktop_app: InProcessDesktop,
    selector: str,
    *,
    label: Optional[str] = None,
    value: Any = _NO_VALUE,
) -> None:
    """Pick an option of the Select *selector* with a click and the arrow keys.

    The option is the first whose label starts with *label*, else the one
    holding *value*; a *value* given is also waited for afterwards.

    A key travels through the browser and can arrive after any number of
    frames, so the next key is sent only once the highlight is on exactly the
    next row. Waiting for less can send one key too many.
    """
    tui = desktop_app.tui
    select = await tui.wait_for_widget(selector)
    await tui.wait_until(lambda: not select.disabled, desc=f"{selector} available")
    if label is None:
        target = option_values(select).index(value)
    else:
        target = next(i for i, text in enumerate(option_labels(select)) if text.startswith(label))
    await click_widget(page, desktop_app, select)
    menu = select.query_one("SelectOverlay")
    await tui.wait_until(lambda: select.expanded and menu.has_focus, desc=f"{selector} expanded")
    while menu.highlighted != target:
        # Nothing highlighted yet counts as before the first row.
        current = menu.highlighted if menu.highlighted is not None else -1
        step = 1 if current < target else -1
        await page.press("ArrowDown" if step == 1 else "ArrowUp")
        await tui.wait_until(
            lambda: menu.highlighted == current + step, desc=f"{selector} next option highlighted",
        )
    await page.press("Enter")
    await tui.wait_until(lambda: not select.expanded, desc=f"{selector} closed")
    if value is not _NO_VALUE:
        await tui.wait_until(lambda: select.value == value, desc=f"{label or value} selected")


async def scroll_into_view(
    page: DesktopPage, desktop_app: InProcessDesktop, widget: Any, container: Any
) -> None:
    """Scroll *container* with the mouse wheel until all of *widget* shows."""
    for _ in range(20):
        region = await settled_region(desktop_app, widget)
        if region.height and container.region.contains_region(region):
            return
        area = container.region
        await page.hover_cell(area.x + area.width // 2, area.y + area.height // 2)
        before = container.scroll_y
        await page.page.mouse.wheel(0, 120)
        await input_fence(page, desktop_app)
        assert container.scroll_y != before, f"the wheel did not scroll towards {widget!r}"
    raise AssertionError(f"{widget!r} never scrolled into view")


async def nav(page: DesktopPage, desktop_app: InProcessDesktop, nav_id: str) -> None:
    """Click a sidebar entry, opening its section first, like a user."""
    from textual.widgets import Button

    from servonaut.widgets.sidebar_section import SidebarSection

    tui = desktop_app.tui
    assert tui.nav_reachable(nav_id), f"{nav_id} is not available"
    button = tui.nav_button(nav_id)
    section = next((node for node in button.ancestors if isinstance(node, SidebarSection)), None)
    if section is not None and section.collapsed:
        await click_widget(page, desktop_app, section.query_one("Button.section-header", Button))
        await tui.wait_until(lambda: not section.collapsed, desc=f"section of {nav_id} open")
        await tui.settle()
    button = tui.nav_button(nav_id)
    sidebar_scroll = tui.on_screen("#sidebar-scroll")
    if sidebar_scroll in button.ancestors:
        await scroll_into_view(page, desktop_app, button, sidebar_scroll)
    await click_widget(page, desktop_app, button)


# ---------------------------------------------------------------------------
# The out-of-process child
# ---------------------------------------------------------------------------


@dataclass
class DesktopChild:
    """The real desktop child, started by the product's own launcher."""

    tree: Any
    token: Any
    origin: str
    sandbox: Sandbox

    @property
    def pid(self) -> int:
        return self.tree.pid

    @property
    def port(self) -> int:
        return int(self.origin.rsplit(":", 1)[1])

    def close_stdin(self) -> None:
        """Close the control pipe, as the desktop window does when it goes away."""
        assert self.tree.stdin is not None
        self.tree.stdin.close()

    async def wait_for_exit(self, timeout: float = CHILD_EXIT_TIMEOUT) -> int:
        """The child's exit status, once it has exited by itself."""
        import subprocess

        try:
            return await asyncio.to_thread(self.tree.wait, timeout)
        except subprocess.TimeoutExpired:
            raise DesktopTimeout(
                f"the desktop child (pid {self.pid}) was still running after {timeout:.0f}s"
            ) from None


def child_command() -> list[str]:
    return [sys.executable, "-m", CHILD_MODULE]


@asynccontextmanager
async def desktop_child(
    sandbox: Sandbox, *, env: dict[str, str], armed_log: Path
) -> AsyncIterator[DesktopChild]:
    """Start the desktop child with a fresh listener and token; stop it after."""
    from servonaut.desktop.model import SecretToken
    from servonaut.desktop.process_tree import launch_and_handshake_desktop_child

    listener = bind_loopback_listener()
    origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
    token = SecretToken.generate()
    try:
        tree, ready = await asyncio.to_thread(
            launch_and_handshake_desktop_child,
            child_command(),
            origin=origin,
            token=token,
            listener=listener,
            startup_timeout=CHILD_STARTUP_TIMEOUT,
            cwd=sandbox.base,
            env=env,
        )
    finally:
        # The child serves from its own copy of the socket. Dropping this one
        # means the port closes as soon as the child is gone.
        listener.close()
    try:
        assert ready.origin == origin
        require_armed(armed_log, pid=tree.pid)
        yield DesktopChild(tree, token, origin, sandbox)
    finally:
        await asyncio.to_thread(tree.close)


# ---------------------------------------------------------------------------
# Raw WebSocket handshakes
# ---------------------------------------------------------------------------


_AS_THE_PAGE_SENDS_IT = "as the page sends it"


def session_headers(
    port: int,
    token: Optional[str],
    *,
    origin: Optional[str] = _AS_THE_PAGE_SENDS_IT,
    host: Optional[str] = _AS_THE_PAGE_SENDS_IT,
    protocols: Optional[Sequence[str]] = None,
) -> list[tuple[str, str]]:
    """Upgrade headers as the page sends them; override one to go wrong.

    *origin* and *host* replace that header's value, or leave it out when
    ``None``; *protocols* replaces the offered subprotocols (by default the
    session protocol and ``auth.<token>``, or just the protocol when *token*
    is ``None``).
    """
    from servonaut.desktop.host import PROTOCOL_SUBPROTOCOL

    if host == _AS_THE_PAGE_SENDS_IT:
        host = f"127.0.0.1:{port}"
    if origin == _AS_THE_PAGE_SENDS_IT:
        origin = f"http://127.0.0.1:{port}"
    headers: list[tuple[str, str]] = []
    if host is not None:
        headers.append(("Host", host))
    if origin is not None:
        headers.append(("Origin", origin))
    if protocols is None:
        protocols = [PROTOCOL_SUBPROTOCOL] + ([f"auth.{token}"] if token is not None else [])
    if protocols:
        headers.append(("Sec-WebSocket-Protocol", ", ".join(protocols)))
    return headers


async def upgrade_status(
    port: int,
    headers: Sequence[tuple[str, str]],
    *,
    path: str = "/ws?width=80&height=24",
    timeout: float = DEFAULT_TIMEOUT,
) -> int:
    """Send one WebSocket upgrade with exactly *headers*; return the HTTP status.

    A raw request, so repeated or missing headers reach the server exactly
    as written. A 101 answer consumes the host's single session.
    """
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines = [
            f"GET {path} HTTP/1.1",
            *(f"{name}: {value}" for name, value in headers),
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Version: 13",
            f"Sec-WebSocket-Key: {key}",
            "",
            "",
        ]
        writer.write("\r\n".join(lines).encode("latin-1"))
        await writer.drain()
        status_line = await asyncio.wait_for(reader.readline(), timeout)
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
    parts = status_line.decode("latin-1").split()
    assert len(parts) >= 2, f"no HTTP status line in {status_line!r}"
    return int(parts[1])


def port_accepts_connections(port: int) -> bool:
    """True while something accepts TCP connections on the loopback *port*."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        return probe.connect_ex(("127.0.0.1", port)) == 0


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------


def process_is_running(pid: int) -> bool:
    """True while *pid* exists and is not a zombie."""
    if not os.path.isdir("/proc/self"):
        state = process_state(pid)
        return bool(state) and not state.startswith("Z")
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    except OSError:
        return False
    return "\nState:\tZ" not in status


def kill_sandbox_process(pid: int, sandbox_root: Path) -> None:
    """SIGKILL *pid* if it still runs with an environment inside *sandbox_root*."""
    if belongs_to_sandbox(pid, sandbox_root):
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)
