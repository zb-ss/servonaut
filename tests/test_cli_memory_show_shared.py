"""``servonaut memory show`` with memory a team shares: read-only, stderr notices."""
from __future__ import annotations

import argparse
import getpass
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.cli import memory as cli_memory
from servonaut.services.api_client import APIClient
from servonaut.services.memory.headless_shared import LockReason
from servonaut.services.memory.shared_lookup import SharedMemoryLookup
from servonaut.services.memory.shared_view import SharedMemory

SHARED_ROW = {
    "id": "share-1", "name": "web-1", "provider": "Team A", "is_shared": True,
    "team_slug": "team-a", "team_name": "Team A", "instance_id": "i-owner-1",
    "public_ip": "9.9.9.9", "port": 22, "state": "shared",
}
OWN_ROW = {"id": "i-owner-1", "name": "web-1", "public_ip": "9.9.9.9", "port": 22}
OWN_MODULES = {"os": {"observed": {"distro": "Debian 11"}, "probed_at": "2026-01-01T00:00:00+00:00"}}
TEAM_MODULES = {
    "os": {"observed": {"distro": "Debian 12"}, "probed_at": "2026-10-20T08:00:00+00:00"},
    "services": {"observed": {"web": "nginx"}, "probed_at": "2026-10-20T08:00:00+00:00"},
}


class Reader:
    def __init__(self, modules=None, unlocked=True, team="Team A"):
        self.result = SharedMemory("team-a", team, modules if modules is not None else TEAM_MODULES)
        self.unlocked = unlocked
        self.reads = 0

    def is_unlocked(self):
        return self.unlocked

    def cache_seconds(self):
        return 60.0

    async def read(self, slug, name, instance_id):
        self.reads += 1
        return self.result


def _service(own=None, rows=(SHARED_ROW,)):
    svc = MagicMock()
    own = dict(OWN_MODULES if own is None else own)
    svc.get_all_modules.return_value = own
    svc.get.side_effect = lambda iid, name, provider: own.get(name)
    svc.get_summary = AsyncMock(return_value="# own summary")
    svc.stale_modules.return_value = []
    svc.is_memory_disabled.return_value = False
    svc.connection_rows = AsyncMock(return_value=(list(rows), list(rows)))
    return svc


def _lookup(svc, reader, unlock=None):
    async def rows():
        return (await svc.connection_rows())[0]

    return SharedMemoryLookup(
        lambda: reader, rows, lambda: unlock, svc.is_memory_disabled, lambda: (3.0, 5.0),
    )


def _args(**kw):
    base = dict(format="summary", module=None, stale=False)
    base.update(kw)
    return argparse.Namespace(**base)


@pytest.fixture(autouse=True)
def _no_prompt(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the CLI must not prompt for a passphrase")

    monkeypatch.setattr(getpass, "getpass", refuse)


def _show(monkeypatch, svc, lookup, inst=OWN_ROW, **kw):
    monkeypatch.setattr(cli_memory, "_headless_lookup", lambda _svc: lookup)
    return cli_memory._cmd_show(_args(**kw), MagicMock(), svc, inst)


def test_summary_adds_a_labelled_team_section(monkeypatch, capsys):
    svc = _service()
    assert _show(monkeypatch, svc, _lookup(svc, Reader())) == 0
    out, err = capsys.readouterr()
    assert out.startswith("# own summary")
    assert "Team A" in out and "distro: Debian 12" in out and "web: nginx" in out
    assert err == ""


def test_markdown_format_adds_the_team_section(monkeypatch, capsys):
    svc = _service()
    assert _show(monkeypatch, svc, _lookup(svc, Reader()), format="markdown") == 0
    assert "Debian 12" in capsys.readouterr().out


def test_older_team_module_is_not_shown(monkeypatch, capsys):
    svc = _service(own={"os": {"observed": {"distro": "Debian 13"}, "probed_at": "2027-01-01T00:00:00+00:00"}})
    assert _show(monkeypatch, svc, _lookup(svc, Reader())) == 0
    out = capsys.readouterr().out
    assert "Debian 12" not in out and "web: nginx" in out


def test_json_marks_team_modules_with_shared_by(monkeypatch, capsys):
    import json

    svc = _service()
    assert _show(monkeypatch, svc, _lookup(svc, Reader()), format="json") == 0
    data = json.loads(capsys.readouterr().out)
    assert data["os"]["shared_by"] == "Team A"
    assert data["os"]["observed"] == {"distro": "Debian 12"}
    assert data["services"]["shared_by"] == "Team A"


def test_module_falls_back_to_the_team_copy(monkeypatch, capsys):
    import json

    svc = _service(own={})
    assert _show(monkeypatch, svc, _lookup(svc, Reader()), module="services") == 0
    data = json.loads(capsys.readouterr().out)
    assert data["shared_by"] == "Team A"


def test_own_module_needs_no_team_read(monkeypatch, capsys):
    svc = _service()
    reader = Reader()
    assert _show(monkeypatch, svc, _lookup(svc, reader), module="os") == 0
    assert reader.reads == 0
    assert "shared_by" not in capsys.readouterr().out


def test_module_missing_everywhere_keeps_not_found(monkeypatch, capsys):
    svc = _service(own={})
    assert _show(monkeypatch, svc, _lookup(svc, Reader()), module="nope") == 1
    assert "not found" in capsys.readouterr().err


def test_stale_is_own_only_and_reads_no_team(monkeypatch, capsys):
    svc = _service()
    reader = Reader()
    assert _show(monkeypatch, svc, _lookup(svc, reader), stale=True, format="json") == 0
    assert reader.reads == 0
    assert "shared_by" not in capsys.readouterr().out


def test_locked_notice_goes_to_stderr_only(monkeypatch, capsys):
    svc = _service()

    async def locked():
        return LockReason.NOT_KEPT

    assert _show(monkeypatch, svc, _lookup(svc, Reader(), unlock=locked)) == 0
    out, err = capsys.readouterr()
    assert out.strip() == "# own summary"
    assert "Servonaut CLI" in err and "Memory Sync" in err


def test_locked_json_stdout_stays_parseable(monkeypatch, capsys):
    import json

    svc = _service()

    async def locked():
        return LockReason.NOT_KEPT

    assert _show(monkeypatch, svc, _lookup(svc, Reader(), unlock=locked), format="json") == 0
    out, err = capsys.readouterr()
    assert json.loads(out) == OWN_MODULES
    assert err


def test_no_lookup_is_unchanged_output(monkeypatch, capsys):
    svc = _service()
    assert _show(monkeypatch, svc, None) == 0
    out, err = capsys.readouterr()
    assert out == "# own summary\n" and err == ""


def test_server_no_team_shares_makes_no_read(monkeypatch, capsys):
    svc = _service(rows=())
    reader = Reader()
    assert _show(monkeypatch, svc, _lookup(svc, reader)) == 0
    assert reader.reads == 0
    assert capsys.readouterr().out == "# own summary\n"


def test_hostile_team_text_carries_no_terminal_controls(monkeypatch, capsys):
    hostile = {
        "os": {"observed": {"distro": "x\x1b]0;pwned\x07\n## forged"}, "probed_at": "2026-10-20T08:00:00+00:00"},
    }
    svc = _service(own={})
    reader = Reader(hostile, team="Team\x1b[31m A")
    assert _show(monkeypatch, svc, _lookup(svc, reader)) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out
    assert "\n## forged" not in out


def test_team_only_server_is_shown_read_only(monkeypatch, capsys):
    svc = _service()
    assert _show(monkeypatch, svc, _lookup(svc, Reader()), inst=SHARED_ROW) == 0
    out = capsys.readouterr().out
    assert "own summary" not in out and "Debian 12" in out
    svc.get_summary.assert_not_called()


def test_team_only_server_locked_is_not_found(monkeypatch, capsys):
    svc = _service()

    async def locked():
        return LockReason.NOT_KEPT

    assert _show(monkeypatch, svc, _lookup(svc, Reader(), unlock=locked), inst=SHARED_ROW) == 1
    out, err = capsys.readouterr()
    assert out == "" and "Memory Sync" in err


def test_resolve_team_only_by_name(monkeypatch):
    svc = _service()
    monkeypatch.setattr(cli_memory, "_run_async", lambda coro: __import__("asyncio").run(coro))
    assert cli_memory._resolve_team_only(svc, "web-1") == SHARED_ROW
    assert cli_memory._resolve_team_only(svc, "nothing") is None


def test_resolve_or_exit_uses_the_fallback_before_not_found(monkeypatch, capsys):
    fleet = MagicMock()
    fleet.checked_rows = AsyncMock(return_value=MagicMock(notes=[], rows=[]))
    fleet.resolve.return_value = None
    args = argparse.Namespace(instance="web-1")
    monkeypatch.setattr(cli_memory, "_run_async", lambda coro: __import__("asyncio").run(coro))
    assert cli_memory._resolve_or_exit(args, fleet, False, fallback=lambda r: SHARED_ROW) == SHARED_ROW
    assert cli_memory._resolve_or_exit(args, fleet, False) is None
    assert "not found" in capsys.readouterr().err


def test_headless_lookup_is_none_when_signed_out(monkeypatch):
    auth = MagicMock(is_authenticated=False)
    monkeypatch.setattr("servonaut.services.auth_service.AuthService", lambda: auth)
    assert cli_memory._headless_lookup(_service()) is None


def _memory_config():
    from servonaut.config.schema import MemoryConfig

    config_manager = MagicMock()
    config_manager.get.return_value.memory = MemoryConfig()
    return config_manager


def test_headless_lookup_never_writes_through_the_api(monkeypatch):
    """The real builder, the real services and a spec'd API client: only reads."""
    import asyncio

    svc = _service()
    api = MagicMock(spec=APIClient)
    auth = MagicMock(is_authenticated=True)
    auth.has_feature.return_value = True
    monkeypatch.setattr("servonaut.services.auth_service.AuthService", lambda: auth)
    monkeypatch.setattr("servonaut.services.api_client.APIClient", lambda _a: api)
    monkeypatch.setattr("servonaut.config.manager.ConfigManager", _memory_config)
    lookup = cli_memory._headless_lookup(svc)
    assert lookup is not None
    answer = asyncio.run(lookup.for_server(OWN_ROW))
    # Nothing is unlocked in this process: it reads as locked, never prompts.
    assert answer.state.value in {"locked", "unavailable", "none"}
    for verb in ("post", "put", "patch", "delete"):
        getattr(api, verb).assert_not_called()


def test_the_real_builder_runs_with_getpass_patched_to_fail(monkeypatch):
    """The autouse fixture makes getpass raise; the real builder must never reach it."""
    import asyncio

    from servonaut.services.memory.headless_shared import build_headless_shared_memory

    api = MagicMock(spec=APIClient)
    auth = MagicMock(is_authenticated=True)
    auth.has_feature.return_value = True
    headless = build_headless_shared_memory(_memory_config(), auth, api, None)
    assert headless is not None
    reason = asyncio.run(headless.check_lock())
    assert reason is not None, "no key is unlocked here"
    for verb in ("post", "put", "patch", "delete"):
        getattr(api, verb).assert_not_called()


def test_headless_lookup_builds_nothing_before_the_plan_gate(monkeypatch):
    auth = MagicMock(is_authenticated=True)
    auth.has_feature.return_value = False

    def forbidden(*a, **k):
        raise AssertionError("built before the gate")

    monkeypatch.setattr("servonaut.services.auth_service.AuthService", lambda: auth)
    monkeypatch.setattr("servonaut.config.manager.ConfigManager", forbidden)
    monkeypatch.setattr("servonaut.services.api_client.APIClient", forbidden)
    monkeypatch.setattr(cli_memory, "_vault_runtime", forbidden)
    assert cli_memory._headless_lookup(_service()) is None
    auth.has_feature.assert_called_once_with("memory_sync")


def test_headless_lookup_reuses_the_vault_runtime_of_the_run(monkeypatch):
    svc = _service()
    runtime = object()
    svc.vault_runtime = runtime
    auth = MagicMock(is_authenticated=True)
    auth.has_feature.return_value = True
    seen = {}

    def fake_build(config_manager, auth_service, api_client, vault_runtime=None):
        seen["runtime"] = vault_runtime
        return None

    def forbidden(*a, **k):
        raise AssertionError("a second vault runtime was built")

    monkeypatch.setattr("servonaut.services.auth_service.AuthService", lambda: auth)
    monkeypatch.setattr("servonaut.services.api_client.APIClient", lambda _a: MagicMock(spec=APIClient))
    monkeypatch.setattr("servonaut.config.manager.ConfigManager", _memory_config)
    monkeypatch.setattr(
        "servonaut.services.memory.headless_shared.build_headless_shared_memory", fake_build,
    )
    monkeypatch.setattr(cli_memory, "_vault_runtime", forbidden)
    assert cli_memory._headless_lookup(svc) is None
    assert seen["runtime"] is runtime


def test_stale_on_a_team_only_server_is_a_clear_error(monkeypatch, capsys):
    svc = _service()
    reader = Reader()
    code = _show(monkeypatch, svc, _lookup(svc, reader), inst=SHARED_ROW, stale=True)
    out, err = capsys.readouterr()
    assert code == cli_memory._EXIT_USAGE_ERROR
    assert out == "" and "--stale" in err
    assert reader.reads == 0


def test_stale_on_a_team_only_server_is_a_json_error_in_json_mode(monkeypatch, capsys):
    import json

    svc = _service()
    code = _show(monkeypatch, svc, _lookup(svc, Reader()), inst=SHARED_ROW, stale=True, format="json")
    assert code == cli_memory._EXIT_USAGE_ERROR
    assert "--stale" in json.loads(capsys.readouterr().out)["error"]["message"]


def test_a_module_the_team_copy_lacks_says_it_was_not_found(monkeypatch, capsys):
    svc = _service()
    code = _show(monkeypatch, svc, _lookup(svc, Reader()), inst=SHARED_ROW, module="databases")
    out, err = capsys.readouterr()
    assert code == cli_memory._EXIT_NOT_FOUND
    assert "Module 'databases' not found" in err
    assert "Nothing shared by your team could be read" not in err


def test_a_module_missing_from_a_locked_team_server_still_says_unavailable(monkeypatch, capsys):
    svc = _service()

    async def locked():
        return LockReason.NOT_KEPT

    code = _show(
        monkeypatch, svc, _lookup(svc, Reader(), unlock=locked), inst=SHARED_ROW, module="os",
    )
    assert code == cli_memory._EXIT_NOT_FOUND
    assert "Nothing shared by your team could be read" in capsys.readouterr().err


@pytest.mark.parametrize("fmt", ["summary", "json"])
def test_a_team_part_that_cannot_be_rendered_leaves_own_memory(monkeypatch, capsys, fmt):
    import json

    deep = "end"
    for _ in range(3000):
        deep = {"k": deep}
    svc = _service()
    reader = Reader({"network": {"observed": {"deep": deep}, "probed_at": "2030-01-01T00:00:00+00:00"}})
    monkeypatch.setattr(
        "servonaut.services.memory.shared_render.team_section_markdown",
        lambda *a, **k: (_ for _ in ()).throw(RecursionError("deep")),
    )
    monkeypatch.setattr(cli_memory, "_team_labelled", lambda *a, **k: (_ for _ in ()).throw(RecursionError("deep")))
    assert _show(monkeypatch, svc, _lookup(svc, reader), format=fmt) == 0
    out = capsys.readouterr().out
    if fmt == "json":
        assert json.loads(out) == OWN_MODULES
    else:
        assert out.strip() == "# own summary"
