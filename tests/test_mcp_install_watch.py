"""An MCP server notices when an update replaces the installation it runs from."""

from __future__ import annotations

import asyncio
import os
import sys
import zipimport
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

pytest.importorskip("mcp")

import servonaut
from servonaut.mcp.install_watch import INSTALL_CHANGED_MESSAGE, InstallWatch, watched_files
from servonaut.mcp.server import _dispatch_tool


def _file(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    return path


class TestInstallWatch:
    def test_an_untouched_installation_is_unchanged(self, tmp_path):
        watch = InstallWatch([_file(tmp_path / "base_library.zip", b"old")])
        assert not watch.changed()
        assert not watch.changed()

    def test_a_file_replaced_by_a_new_one_is_noticed(self, tmp_path):
        library = _file(tmp_path / "base_library.zip", b"old")
        watch = InstallWatch([library])
        os.replace(_file(tmp_path / "new.zip", b"new"), library)
        assert watch.changed()

    def test_a_file_rewritten_in_place_is_noticed(self, tmp_path):
        library = _file(tmp_path / "base_library.zip", b"old")
        status = library.stat()
        watch = InstallWatch([library])
        library.write_bytes(b"new")
        # Same size and inode: only the modification time tells.
        os.utime(library, ns=(status.st_atime_ns, status.st_mtime_ns + 1_000_000))
        assert watch.changed()

    def test_a_removed_file_is_noticed_and_the_answer_stays(self, tmp_path):
        library = _file(tmp_path / "base_library.zip", b"old")
        watch = InstallWatch([library])
        library.unlink()
        assert watch.changed()
        _file(library, b"old")
        assert watch.changed()

    def test_a_file_missing_from_the_start_is_not_a_change(self, tmp_path):
        assert not InstallWatch([tmp_path / "servonaut-runtime.json"]).changed()


class TestWatchedFiles:
    def test_a_frozen_build_watches_its_executable_marker_and_library(self, tmp_path, monkeypatch):
        executable = tmp_path / "MacOS" / "servonaut"
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(sys, "executable", str(executable))
        monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path / "Frameworks"), raising=False)
        assert watched_files() == (
            executable,
            executable.parent / "servonaut-runtime.json",
            tmp_path / "Frameworks" / "base_library.zip",
        )

    def test_an_installed_package_watches_its_own_module(self, monkeypatch):
        monkeypatch.delattr(sys, "frozen", raising=False)
        assert watched_files() == (Path(servonaut.__file__),)


def _changed_watch() -> MagicMock:
    return MagicMock(spec=InstallWatch, changed=MagicMock(return_value=True))


class TestDispatch:
    def test_every_tool_is_refused_once_the_installation_changed(self):
        audit = MagicMock()
        tools = SimpleNamespace(whoami=AsyncMock(return_value="ok"), _audit=audit)
        out = asyncio.run(_dispatch_tool(tools, "whoami", {}, install_watch=_changed_watch()))
        assert [item.text for item in out] == [INSTALL_CHANGED_MESSAGE]
        tools.whoami.assert_not_awaited()
        assert audit.log.call_args.args[3:] == (False, "install_changed")

    def test_an_unchanged_installation_runs_the_tool(self):
        watch = MagicMock(spec=InstallWatch, changed=MagicMock(return_value=False))
        tools = SimpleNamespace(whoami=AsyncMock(return_value="session ok"))
        out = asyncio.run(_dispatch_tool(tools, "whoami", {}, install_watch=watch))
        assert out[0].text == "session ok"

    def test_a_load_failure_in_a_tool_says_so(self):
        async def run_command(**_arguments):
            try:
                raise zipimport.ZipImportError("bad local file header: '/opt/app/base_library.zip'")
            except ImportError as error:
                raise RuntimeError("Native Vault SSH credential could not be verified") from error

        audit = MagicMock()
        tools = SimpleNamespace(run_command=run_command, _audit=audit)
        out = asyncio.run(_dispatch_tool(
            tools, "run_command", {"instance_id": "web-1", "command": "uptime"},
        ))
        assert out[0].text.startswith(
            "Error: Servonaut could not load part of its own code (zipimport.ZipImportError)"
        )
        assert "credential" not in out[0].text and "/opt/app" not in out[0].text
        assert audit.log.call_args.args[3:] == (False, "code_load_failed:ZipImportError")

    def test_the_server_watches_the_files_it_started_from(self, monkeypatch):
        from servonaut.mcp import server as server_module

        captured = {}
        real = InstallWatch.for_this_process

        def capture():
            captured["watch"] = real()
            return captured["watch"]

        monkeypatch.setattr(server_module.InstallWatch, "for_this_process", staticmethod(capture))
        mcp_server = server_module.create_mcp_server()
        assert mcp_server.install_watch is captured["watch"]
        assert not mcp_server.install_watch.changed()
