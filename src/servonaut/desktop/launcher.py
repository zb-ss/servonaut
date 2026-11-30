"""GUI session owner and pywebview window launcher.

Coordinates pre-bound socket transfer, child process tree launch and handshake,
native pywebview window creation on the main thread, and strict lifecycle cleanup.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import logging
import socket
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from servonaut.desktop.bridge import (
    SESSION_ALREADY_CLAIMED,
    DesktopBootstrapBridge,
    DesktopBridgeError,
)
from servonaut.desktop.model import ReadyResponse, SecretToken
from servonaut.desktop.process_tree import (
    OwnedProcessTree,
    ProcessTreeError,
    launch_and_handshake_desktop_child,
)
from servonaut.desktop.webview_startup import (
    WEBVIEW_INIT_FAILURE,
    WindowsWebViewStartup,
    private_webview_options,
)
from servonaut.runtime import (
    DistributionKind,
    RuntimeLayout,
    validate_desktop_child_argv,
)

logger = logging.getLogger(__name__)

_MB_ICONERROR: Final = 0x00000010
# The desktop-file ID of the packaged Linux launcher. GTK sends the program
# name as the window's Wayland app_id and X11 WM_CLASS, which is how a desktop
# shell matches the window to that launcher (its StartupWMClass).
LINUX_APP_ID: Final = "dev.servonaut.Servonaut"
# Text reaches AppleScript as run arguments, never spliced into its source.
_MACOS_ALERT_SCRIPT: Final = (
    "on run argv",
    "display alert (item 1 of argv) message (item 2 of argv) as critical",
    "end run",
)


class DesktopLauncherError(RuntimeError):
    """Raised when desktop session initialization or window lifecycle fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.code = message


@dataclass(frozen=True, slots=True)
class DesktopLaunchRequest:
    """Configuration for launching the desktop GUI and child process."""

    runtime: RuntimeLayout
    startup_timeout: float = 5.0
    shutdown_timeout: float = 2.0
    width: int = 1024
    height: int = 768
    title: str = "Servonaut"
    renderer: str | None = None
    launcher_executable: Path | None = None
    child_argv: Sequence[str] | None = None
    log_file: Path | None = None
    window_startup_timeout: float = 45.0
    window_close_timeout: float = 8.0


def _bind_loopback_listener(*, platform_name: str | None = None) -> socket.socket:
    """Bind an OS-assigned loopback port that no other socket may share."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if (platform_name or sys.platform) == "win32":
            # Without exclusive use, Windows lets another socket, even one
            # owned by a different local account, bind the same port.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
    except OSError:
        listener.close()
        raise
    return listener


def show_native_error(title: str, message: str) -> None:
    """Show a blocking error dialog where the platform has one built in.

    The packaged GUI runs without a console, so a failure it only logged
    would leave the user with nothing on screen.
    """
    try:
        if sys.platform == "win32":
            ctypes.windll.user32.MessageBoxW(None, message, title, _MB_ICONERROR)
        elif sys.platform == "darwin":
            script_args = [arg for line in _MACOS_ALERT_SCRIPT for arg in ("-e", line)]
            subprocess.run(
                ["osascript", *script_args, title, message],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    except (OSError, AttributeError) as exc:
        logger.warning("Could not show the startup error dialog: %s", exc)


def set_linux_program_name(*, platform_name: str | None = None) -> None:
    """Name the GUI process after its launcher before GTK opens a window.

    pywebview's GTK application has no application id, so GTK falls back to
    the program name, which otherwise is the executable's file name.
    """
    if not (platform_name or sys.platform).startswith("linux"):
        return
    try:
        from gi.repository import GLib
    except ImportError as exc:
        logger.warning("Could not set the desktop program name: %s", exc)
        return
    GLib.set_prgname(LINUX_APP_ID)


def _report_startup_failure(request: DesktopLaunchRequest, reason: str) -> None:
    logger.error("Desktop session could not start: %s", reason)
    message = f"Servonaut could not start ({reason})."
    if request.log_file is not None:
        message += f"\n\nDetails were written to {request.log_file}"
    show_native_error(request.title, message)


class DesktopSessionOwner:
    """Owns the lifecycle of the pre-bound socket, child process tree, and bridge."""

    def __init__(self) -> None:
        self._tree: OwnedProcessTree | None = None
        self._listener: socket.socket | None = None
        self._origin: str | None = None
        self._token: SecretToken | None = None
        self._bridge: DesktopBootstrapBridge | None = None
        self._shutdown_timeout: float = 2.0
        self._lock = threading.Lock()

    @property
    def tree(self) -> OwnedProcessTree | None:
        return self._tree

    @property
    def origin(self) -> str | None:
        return self._origin

    @property
    def bridge(self) -> DesktopBootstrapBridge | None:
        return self._bridge

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._tree is not None and self._tree.poll() is None

    def start(
        self,
        request: DesktopLaunchRequest,
        *,
        get_current_url: Callable[[], str | None],
    ) -> ReadyResponse:
        """Bind loopback socket, launch child process tree, and perform handshake.

        ``get_current_url`` reports the window's location; the page may claim
        the session token only while that is the root document.
        """
        with self._lock:
            if self._tree is not None and self._tree.poll() is None:
                raise DesktopLauncherError("session-already-started")

            # Clean up any previous stale state
            self._close_resources_unlocked()

            # Pre-bind OS-assigned loopback socket
            try:
                listener = _bind_loopback_listener()
            except OSError as exc:
                raise DesktopLauncherError(f"socket-bind-failed:{exc}") from exc
            origin = f"http://127.0.0.1:{listener.getsockname()[1]}"

            token = SecretToken.generate()

            # Resolve child command
            if request.child_argv is not None:
                child_cmd = list(request.child_argv)
            else:
                child_cmd = request.runtime.desktop_child_argv()

            if request.runtime.kind == DistributionKind.PACKAGED_DESKTOP:
                launcher_exe = request.launcher_executable or Path(sys.executable)
                try:
                    child_cmd = list(
                        validate_desktop_child_argv(
                            child_cmd,
                            runtime=request.runtime,
                            launcher_executable=launcher_exe,
                        )
                    )
                except Exception as exc:
                    listener.close()
                    raise DesktopLauncherError(f"validation-failed:{exc}") from exc

            # Spawn child process tree and perform handshake
            try:
                tree, ready = launch_and_handshake_desktop_child(
                    child_cmd,
                    origin=origin,
                    token=token,
                    listener=listener,
                    startup_timeout=request.startup_timeout,
                    cwd=request.runtime.executable_root,
                )
            except ProcessTreeError as exc:
                listener.close()
                raise DesktopLauncherError(
                    f"child-handshake-failed:{exc.code}"
                ) from exc
            except Exception as exc:
                listener.close()
                raise DesktopLauncherError(f"child-launch-failed:{exc}") from exc

            # Setup bridge
            bridge = DesktopBootstrapBridge(
                expected_origin=origin,
                token=token,
                get_current_url=get_current_url,
            )

            self._tree = tree
            self._listener = listener
            self._origin = origin
            self._token = token
            self._bridge = bridge
            self._shutdown_timeout = request.shutdown_timeout

            return ready

    def request_shutdown(self) -> None:
        """Request graceful shutdown of the owned child process tree."""
        with self._lock:
            if self._tree is not None:
                try:
                    self._tree.terminate(grace_seconds=self._shutdown_timeout)
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Error terminating child process tree: %s", exc)

    def close(self) -> None:
        """Clean up process trees, sockets, and memory references idempotently."""
        with self._lock:
            self._close_resources_unlocked()

    def _close_resources_unlocked(self) -> None:
        if self._tree is not None:
            with contextlib.suppress(Exception):
                self._tree.close()
            self._tree = None

        if self._listener is not None:
            with contextlib.suppress(Exception):
                self._listener.close()
            self._listener = None

        self._bridge = None
        self._token = None
        self._origin = None


def _session_start_script(token: str) -> str:
    """Return the script that hands *token* to the page's bootstrap function.

    The launcher runs it with ``window.run_js`` instead of exposing the bridge
    as pywebview's ``js_api``: pywebview builds those page functions with
    ``new Function``, which the page's Content-Security-Policy
    (``script-src 'self'``, no ``'unsafe-eval'``) refuses, so the page would
    never receive the token and would stay blank.
    """
    return (
        "(() => { if (typeof window.startServonaut === 'function') { "
        f"window.startServonaut({json.dumps(token)}); return true; "
        "} return false; })()"
    )


def _hand_over_session(
    window: Any, bridge: DesktopBootstrapBridge | None, *, close_on_refusal: bool = True,
) -> bool:
    """Claim the session token and pass it to the page loaded in *window*.

    Runs once per session: a reload of the root document gets nothing. A
    refused claim (the window no longer shows the root document) closes the
    window, like any other navigation away from it.
    """
    if bridge is None:
        return False
    if bridge.claimed:
        return True
    try:
        token = bridge.claim_session()
    except DesktopBridgeError as exc:
        if exc.code == SESSION_ALREADY_CLAIMED:
            return True
        logger.error("Refusing to hand over the desktop session: %s", exc.code)
        if close_on_refusal:
            window.destroy()
        return False

    try:
        result = window.run_js(_session_start_script(token))
        return result is True or result == "true"
    except Exception as exc:  # noqa: BLE001
        # Only the type: a message could quote the script, token included.
        logger.error(
            "Could not hand the desktop session to the page: %s",
            type(exc).__name__,
        )
        return False


def run_desktop(request: DesktopLaunchRequest) -> int:
    """Execute the full pywebview GUI on the main thread."""
    try:
        import webview
    except ImportError as exc:
        _report_startup_failure(request, f"pywebview is unavailable: {exc}")
        return 1
    set_linux_program_name()

    window: Any = None

    def get_current_url() -> str | None:
        if window is not None:
            with contextlib.suppress(Exception):
                return window.get_current_url()
        return None

    owner = DesktopSessionOwner()
    try:
        ready = owner.start(request, get_current_url=get_current_url)
    except Exception as exc:  # noqa: BLE001
        _report_startup_failure(request, str(exc))
        owner.close()
        return 1

    stop_monitor = threading.Event()
    child_exit_code: int | None = None
    startup: WindowsWebViewStartup | None = None
    windows = sys.platform == "win32"

    def bootstrap() -> bool:
        current_url = get_current_url()
        valid_urls = (ready.origin, f"{ready.origin}/")
        if current_url not in valid_urls:
            logger.error("Rejecting navigation outside root origin: %s", current_url)
            if startup is None and window is not None:
                window.destroy()
            return False

        return _hand_over_session(window, owner.bridge, close_on_refusal=startup is None)

    def on_loaded() -> None:
        if startup is None:
            bootstrap()
        else:
            startup.start_bootstrap(bootstrap)

    def on_closed() -> None:
        if startup is not None:
            startup.cancel()
        stop_monitor.set()
        owner.request_shutdown()
        owner.close()

    def monitor_child() -> None:
        nonlocal child_exit_code
        while not stop_monitor.is_set():
            if owner.tree is not None:
                code = owner.tree.poll()
                if code is not None:
                    child_exit_code = code
                    from servonaut.services.apt_runtime import APT_RESTART_EXIT_CODE

                    if code != APT_RESTART_EXIT_CODE:
                        logger.warning("Child process exited with code %s", code)
                    if window is not None:
                        with contextlib.suppress(Exception):
                            window.destroy()
                    break
            stop_monitor.wait(0.2)

    def report_unresponsive_window(reason: str) -> None:
        # The fallback exit also closes the Windows job handle. Start cleanup
        # before showing the error so the child doesn't wait on the dialog.
        stop_monitor.set()
        threading.Thread(target=owner.close, daemon=True).start()
        _report_startup_failure(request, reason)

    failure = None
    try:
        window = webview.create_window(
            title=request.title,
            url=ready.origin,
            width=request.width,
            height=request.height,
        )
        if windows:
            startup = WindowsWebViewStartup(
                window.destroy, startup_seconds=request.window_startup_timeout,
                close_seconds=request.window_close_timeout,
                on_unresponsive=report_unresponsive_window,
            )
        window.events.loaded += on_loaded
        window.events.closed += on_closed
        threading.Thread(target=monitor_child, daemon=True).start()
        with private_webview_options(
            cleanup_seconds=request.window_close_timeout,
        ) as options, startup or contextlib.nullcontext():
            webview.start(gui=request.renderer, debug=False, http_server=False, **options)
            if startup is not None and window.events.closed.is_set():
                startup.cancel()
        if startup is not None:
            failure = startup.failure
    except Exception as exc:
        if not windows:
            raise
        logger.warning("Windows desktop window setup failed (%s).", type(exc).__name__)
        failure = WEBVIEW_INIT_FAILURE
    finally:
        stop_monitor.set()
        owner.request_shutdown()
        owner.close()

    if failure is not None:
        _report_startup_failure(request, failure)
        return 1
    if child_exit_code is not None and child_exit_code != 0:
        return child_exit_code
    return 0
