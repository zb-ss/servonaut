"""Team-shared memory: bounds, isolation, opt-outs and where the setting applies.

Everything a teammate writes is untrusted, so these tests feed the readers
hostile and oversized values and check what a model or a person would see.
"""
from __future__ import annotations

import asyncio
import json
import math
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict
from unittest.mock import AsyncMock, MagicMock

import pytest

from servonaut.config.schema import (
    DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES,
    MemoryConfig,
)
from servonaut.services.ai_memory_injector import (
    InstanceScope,
    build_memory_context,
    resolve_instance_scope,
    team_memory_selectable,
)
from servonaut.services.memory.shared_authored import TEAM_STRING_CAP
from servonaut.services.memory.ai_origin import (
    is_servonaut_ai_call,
    servonaut_ai_call,
    team_memory_withheld,
)
from servonaut.services.memory.shared_authored import (
    BODY_CAP,
    STAMP_CAP,
    display_record,
    model_finding,
)
from servonaut.services.memory.shared_lookup import (
    SharedLookup,
    SharedMemoryLookup,
    SharedState,
    opt_out_keys,
)
from servonaut.services.memory.shared_view import (
    SharedMemory,
    share_candidates,
)

_NEW = "2030-01-01T00:00:00+00:00"
_OLD = "2020-01-01T00:00:00+00:00"
_FENCE = "fence0123456789ab"


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Injector helpers
# ---------------------------------------------------------------------------


def _module(observed: Dict[str, Any], probed_at: str = _NEW) -> Dict[str, Any]:
    return {"observed": observed, "declared": {}, "probed_at": probed_at}


def _shared(modules: Dict[str, Dict[str, Any]], name: str = "Team A") -> SharedMemory:
    return SharedMemory("team-a", name, modules, {})


class _Store:
    def __init__(self, own=None):
        self._own = own or {}

    def get_all_modules(self, instance_id, provider="custom"):
        return dict(self._own.get(instance_id, {}))

    def list_findings(self, instance_id, provider="custom", include_superseded=False):
        return []


def _config(**extra):
    return SimpleNamespace(
        enabled=True,
        is_instance_disabled=lambda iid, name: False,
        **extra,
    )


def _build(own, shared, *, config=None, **kwargs):
    return build_memory_context(
        instances=[InstanceScope(id="srv-a", name="web-1")],
        prompt="",
        memory_service=_Store({"srv-a": own} if own else {}),
        config_memory=config or _config(),
        shared={"srv-a": shared} if shared is not None else None,
        boundary=_FENCE,
        **kwargs,
    )


_OWN_OS = {"os": {**_module({"distro": "Ubuntu"}, _OLD)}}


# ---------------------------------------------------------------------------
# team data has its own budget
# ---------------------------------------------------------------------------


class TestTeamBudget:
    def test_the_budget_has_a_validated_setting(self):
        assert MemoryConfig().team_memory_context_budget() == DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES
        assert MemoryConfig(team_memory_context_max_bytes=5000).team_memory_context_budget() == 5000
        for bad in (True, 0, -5, 1.5, "9", None, float("nan")):
            assert (
                MemoryConfig(team_memory_context_max_bytes=bad).team_memory_context_budget()
                == DEFAULT_TEAM_MEMORY_CONTEXT_MAX_BYTES
            )

    def test_a_string_value_of_a_team_module_is_capped(self):
        # Over the cap but under the byte budget, so only the cap can shorten it.
        shared = _shared({"os": _module({"distro": "x" * (TEAM_STRING_CAP * 3)})})
        body, telemetry = _build({}, shared)
        assert telemetry.team_modules == 1, "the module fits the budget"
        assert "x" * (TEAM_STRING_CAP - 100) in body
        assert "x" * TEAM_STRING_CAP not in body
        assert "\\u2026" in body, "the cut is marked (JSON writes the ellipsis escaped)"

    def test_a_team_module_over_the_budget_is_dropped_and_the_own_copy_stays(self):
        shared = _shared({"os": _module({"blob": ["y" * 400] * 150})})
        config = _config(team_memory_context_budget=lambda: 2000)
        body, _ = _build(_OWN_OS, shared, config=config)
        assert "TEAM-SHARED" not in body and "yyyy" not in body
        assert "Ubuntu" in body, "a team module that does not fit leaves the user's own copy in place"

    def test_modules_are_taken_in_order_until_the_budget_is_spent(self):
        shared = _shared({
            "os": _module({"a": "o" * 900}),
            "services": _module({"b": "s" * 900}),
        })
        # One module with its notice and markers is about 1400 bytes.
        config = _config(team_memory_context_budget=lambda: 1500)
        body, telemetry = _build({}, shared, config=config)
        assert telemetry.team_modules == 1
        assert ("o" * 900 in body) != ("s" * 900 in body)

    def test_a_huge_team_module_does_not_evict_own_modules(self):
        own = {
            "os": _module({"distro": "Ubuntu"}, _NEW),
            "services": _module({"web": "nginx"}, _NEW),
        }
        shared = _shared({"network": _module({"blob": ["z" * 1500] * 190})})
        body, _ = _build(own, shared)
        assert "Ubuntu" in body and "nginx" in body

    def test_compaction_drops_all_team_data_before_any_own_module(self):
        own = {
            "os": _module({"distro": "Ubuntu"}, _NEW),
            "services": _module({"web": "nginx"}, _NEW),
        }
        shared = _shared({"network": _module({"h": "n" * 1800})})
        full, _ = _build(own, shared)
        assert "TEAM-SHARED" in full
        own_only, _ = _build(own, None)
        budget = len(own_only.encode()) + 60
        body, telemetry = _build(own, shared, byte_budget=budget)
        assert "TEAM-SHARED" not in body and "n" * 100 not in body
        assert "Ubuntu" in body and "nginx" in body
        assert "team_memory" in telemetry.dropped_modules
        assert "team_memory" in body
        assert telemetry.team_modules == 0 and telemetry.team_instances == 0

    def test_a_deeply_nested_team_value_cannot_exhaust_the_stack(self):
        deep: Any = "end"
        for _ in range(5000):
            deep = [deep]
        shared = _shared({"os": _module({"deep": deep})})
        body, _ = _build(_OWN_OS, shared)
        assert body, "the request is still built"

    def test_a_non_finite_or_huge_number_in_a_team_module_is_not_emitted(self):
        shared = _shared({"os": _module({"a": float("nan"), "b": float("inf"), "c": 10 ** 400})})
        body, _ = _build({}, shared)
        assert "NaN" not in body and "Infinity" not in body and "0000000000000000" not in body


class TestScopeNamesWholeTeamOnlyRows:
    TEAM_ONLY = {"id": "share-9", "name": "billing api", "is_shared": True, "team_slug": "t"}
    OWN = {"id": "i-1", "name": "web-1", "public_ip": "9.9.9.9"}

    def _scope(self, prompt, explicit=()):
        return resolve_instance_scope(
            prompt=prompt, explicit=list(explicit), candidate_instances=[self.OWN, self.TEAM_ONLY],
        )

    def test_one_word_of_the_name_does_not_pull_a_team_only_server_in(self):
        assert [s.id for s in self._scope("is the billing queue ok")] == []
        assert [s.id for s in self._scope("what about api latency")] == []

    def test_the_whole_name_does_only_with_its_team(self):
        # Ordinary words are not enough on their own: the team-qualified name is.
        assert [s.id for s in self._scope("check the Billing API now")] == []
        assert [s.id for s in self._scope("check t/Billing API now")] == ["share-9"]

    def test_the_explicitly_selected_server_is_always_in_scope(self):
        assert [s.id for s in self._scope("hello", explicit=[self.TEAM_ONLY])] == ["share-9"]

    def test_an_own_server_still_matches_by_its_name(self):
        assert [s.id for s in self._scope("restart web-1 please")] == ["i-1"]


# ---------------------------------------------------------------------------
# one malformed finding or payload breaks nobody
# ---------------------------------------------------------------------------


class TestMalformedTeamData:
    @pytest.mark.parametrize(
        "value", [10 ** 400, float("nan"), float("inf"), -float("inf"), "nan", "Infinity", "1e999"],
    )
    def test_a_confidence_that_is_not_a_finite_number_is_none(self, value):
        shown = display_record({"title": "t", "confidence": value})
        assert shown["confidence"] is None
        assert model_finding({"title": "t", "confidence": value}, "Team A")["confidence"] is None

    def test_a_finite_confidence_is_kept(self):
        assert display_record({"title": "t", "confidence": "0.75"})["confidence"] == 0.75
        assert math.isfinite(display_record({"title": "t", "confidence": 3})["confidence"])

    def test_a_broken_team_payload_in_the_injector_falls_back_to_own_memory(self):
        class Hostile(dict):
            def items(self):
                raise RuntimeError("boom")

        shared = _shared({"os": Hostile(observed={}, probed_at=_NEW)})
        body, _ = _build(_OWN_OS, shared)
        assert "Ubuntu" in body and "TEAM-SHARED" not in body

    def test_a_failing_split_in_the_injector_falls_back_to_own_memory(self, monkeypatch):
        from servonaut.services import ai_memory_injector as injector

        def boom(*a, **k):
            raise RecursionError("deep")

        monkeypatch.setattr(injector, "_split_team_modules", boom)
        shared = _shared({"os": _module({"distro": "Debian 12"})})
        body, _ = _build(_OWN_OS, shared)
        assert "Ubuntu" in body and "Debian 12" not in body and "TEAM-SHARED" not in body


# ---------------------------------------------------------------------------
# opt-out by the real id, in every reader
# ---------------------------------------------------------------------------

_ROW = {
    "id": "share-1", "name": "web-1", "provider": "Team A", "is_shared": True,
    "team_slug": "team-a", "team_name": "Team A", "instance_id": "i-owner-1",
    "public_ip": "9.9.9.9", "port": 22, "state": "shared",
}
_OWN = {"id": "i-owner-1", "name": "web-1", "public_ip": "9.9.9.9", "port": 22}


class _Reader:
    def __init__(self):
        self.reads = 0

    def cache_seconds(self):
        return 60.0

    def is_unlocked(self):
        return True

    async def read(self, slug, name, instance_id):
        self.reads += 1
        return SharedMemory(slug, name, {"os": _module({"distro": "Debian 12"})})


def _lookup(reader, rows, disabled):
    return SharedMemoryLookup(
        lambda: reader, AsyncMock(return_value=rows), lambda: None, disabled, lambda: (1.0, 2.0),
    )


class TestOptOutByRealId:
    def test_a_team_row_opted_out_by_its_real_instance_id_is_not_looked_up(self):
        reader = _Reader()
        lookup = _lookup(reader, [dict(_ROW)], lambda i, n: i == "i-owner-1")
        found = run(lookup.for_server(dict(_ROW)))
        assert found.state is SharedState.NONE and reader.reads == 0

    def test_an_own_row_whose_team_files_the_server_under_an_opted_out_id(self):
        reader = _Reader()
        own = {"id": "own-id", "name": "other-name", "public_ip": "9.9.9.9", "port": 22}
        lookup = _lookup(reader, [dict(_ROW)], lambda i, n: i == "i-owner-1")
        found = run(lookup.for_server(own))
        assert found.state is SharedState.NONE and reader.reads == 0

    def test_without_an_opt_out_the_lookup_reads(self):
        reader = _Reader()
        found = run(_lookup(reader, [dict(_ROW)], lambda i, n: False).for_server(dict(_ROW)))
        assert found.state is SharedState.AVAILABLE and reader.reads == 1

    def test_the_keys_asked_include_the_real_id_and_the_twin(self):
        keys = opt_out_keys(dict(_ROW), dict(_OWN))
        assert ("share-1", "web-1") in keys
        assert ("i-owner-1", "web-1") in keys
        assert opt_out_keys(dict(_OWN)) == [("i-owner-1", "web-1")]

    def test_the_mcp_listing_and_the_lookup_agree(self):
        from servonaut.mcp.tools import ServonautTools

        config = SimpleNamespace(memory=MemoryConfig(per_server_overrides={
            "i-owner-1": {"memory_disabled": True},
        }))
        assert ServonautTools._share_opted_out(config, dict(_ROW), None) is True
        assert _lookup(_Reader(), [dict(_ROW)], config.memory.is_instance_disabled)._opted_out(
            dict(_ROW), None,
        ) is True


# ---------------------------------------------------------------------------
# the same rule as the server list: same address and port (or the recorded id)
# ---------------------------------------------------------------------------


class TestAddressOnlyMatches:
    def _candidates(self, address, own_id="own-1", recorded="i-other", port=22):
        row = {**_ROW, "instance_id": recorded, "public_ip": address, "port": 22}
        own = {"id": own_id, "name": "x", "public_ip": address, "port": port}
        return share_candidates(own, [row])

    @pytest.mark.parametrize(
        "address", ["9.9.9.9", "db.example.com", "10.0.0.5", "192.168.1.9", "db", "nas.local"],
    )
    def test_the_same_address_and_port_counts_as_in_the_server_list(self, address):
        from servonaut.services.shared_servers import own_twin

        row = {**_ROW, "instance_id": "i-other", "public_ip": address, "port": 22}
        own = {"id": "own-1", "name": "x", "public_ip": address, "port": 22}
        assert len(self._candidates(address)) == 1
        assert own_twin(row, [own]) is not None  # the same answer as the server list

    def test_another_port_or_no_address_does_not(self):
        assert self._candidates("10.0.0.5", port=2222) == []
        assert self._candidates("") == []

    def test_an_instance_id_match_counts_whatever_the_address(self):
        assert len(self._candidates("10.0.0.5", own_id="i-owner-1", recorded="i-owner-1")) == 1

    def test_a_team_row_target_is_unaffected(self):
        found = share_candidates({**_ROW, "public_ip": "10.0.0.5"}, [])
        assert [c.instance_id for c in found] == ["i-owner-1"]


# ---------------------------------------------------------------------------
# what the setting covers
# ---------------------------------------------------------------------------


class TestSettingMeaning:
    def test_the_injector_no_longer_reads_the_setting(self):
        shared = _shared({"os": _module({"distro": "Debian 12"})})
        off = _config(team_memory_in_ai_context=False, team_memory_ai_context_enabled=lambda: False)
        body, _ = _build(_OWN_OS, shared, config=off)
        assert "TEAM-SHARED" in body and "Debian 12" in body

    def test_the_mark_is_set_only_inside_the_block(self):
        assert is_servonaut_ai_call() is False
        with servonaut_ai_call():
            assert is_servonaut_ai_call() is True
        assert is_servonaut_ai_call() is False

    def test_withheld_only_for_servonaut_ai_with_the_setting_off(self):
        from servonaut.config.schema import AppConfig

        accepted = {"chat_inject_server_memory_decision": "allowed", "chat_inject_server_memory": True,
                    "chat_inject_server_memory_version": 2,
                    "chat_inject_server_memory_destinations": ["*"]}
        off = AppConfig(memory=MemoryConfig(team_memory_in_ai_context=False), **accepted)
        on = AppConfig(memory=MemoryConfig(), **accepted)
        assert team_memory_withheld(off) is False
        with servonaut_ai_call():
            assert team_memory_withheld(off) is True
            assert team_memory_withheld(on) is False

    def test_the_chat_tool_executor_marks_its_calls(self):
        from servonaut.services.chat_tools import ChatToolExecutor

        seen = {}

        async def get_server_memory(**_kw):
            seen["marked"] = is_servonaut_ai_call()
            return "ok"

        tools = MagicMock()
        tools.get_server_memory = get_server_memory
        tools.refusal = None
        executor = ChatToolExecutor.__new__(ChatToolExecutor)
        executor._tools = tools
        executor._allowed_names = {"get_server_memory"}
        executor._current_guard = lambda: SimpleNamespace(check_tool=lambda name: (True, ""))
        assert run(executor.execute("get_server_memory", {"instance_id": "x"})) == "ok"
        assert seen["marked"] is True
        assert is_servonaut_ai_call() is False

    def test_the_tool_bridge_marks_its_local_calls(self):
        from servonaut.services.ai_tool_bridge import AIToolBridge

        seen = {}

        async def recall_server_findings(**_kw):
            seen["marked"] = is_servonaut_ai_call()
            return "ok"

        bridge = AIToolBridge.__new__(AIToolBridge)
        bridge._servonaut_tools = SimpleNamespace(recall_server_findings=recall_server_findings)
        bridge._audit_source = "ai_chat"
        bridge._audit_origin = "ui"
        bridge._resolve_target_args = lambda args: dict(args)
        call = SimpleNamespace(
            tool="recall_server_findings", args={"instance_id": "x"}, conversation_id="c",
            tool_call_id="t",
        )
        try:
            run(bridge._execute_local(call))
        except Exception:  # the result envelope needs more of the bridge than this test builds
            pass
        assert seen.get("marked") is True


class TestToolsHonourTheSetting:
    """Servonaut's own AI gets no team data while the setting is off; MCP clients still do."""

    @staticmethod
    def _tools(setting_on):
        from tests.test_mcp_team_shared_readers import _finding, _findings, _reader, _row, _tools

        reader = _reader({"team-a": SharedMemory("team-a", "Team A", {
            "os": _module({"distro": "Debian 12"}), **_findings(_finding("f-1", "Team lead")),
        })})
        tools = _tools(reader, [_row()], entries=[])
        tools._config_manager.get().memory.team_memory_in_ai_context = setting_on
        return tools, reader

    @pytest.mark.parametrize("fmt", ["summary", "markdown", "full", "context_block"])
    def test_get_server_memory_withholds_team_data_from_the_own_ai(self, fmt):
        tools, reader = self._tools(False)
        with servonaut_ai_call():
            out = str(run(tools.get_server_memory("web-1", format=fmt)))
        assert "Debian 12" not in out and "Team A" not in out and "TEAM-SHARED" not in out
        reader.read.assert_not_awaited()

    @pytest.mark.parametrize("fmt", ["summary", "full", "context_block"])
    def test_an_external_client_still_gets_team_data_with_the_setting_off(self, fmt):
        tools, _reader = self._tools(False)
        out = str(run(tools.get_server_memory("web-1", format=fmt)))
        assert "Debian 12" in out and "Team A" in out

    def test_the_own_ai_gets_team_data_when_the_setting_is_on(self):
        tools, _reader = self._tools(True)
        # ... and the current memory consent wording was accepted.
        config = tools._config_manager.get()
        config.chat_inject_server_memory_decision = "allowed"
        config.chat_inject_server_memory = True
        config.chat_inject_server_memory_version = 2
        config.chat_inject_server_memory_destinations = ["*"]
        with servonaut_ai_call():
            out = str(run(tools.get_server_memory("web-1", format="full")))
        assert "Debian 12" in out

    def test_recall_withholds_team_findings_from_the_own_ai_only(self):
        tools, reader = self._tools(False)
        with servonaut_ai_call():
            data = json.loads(run(tools.recall_server_findings("web-1")))
        assert not any(k.startswith("team") or k == "_team_notice" for k in data)
        reader.read.assert_not_awaited()
        external = json.loads(run(tools.recall_server_findings("web-1")))
        assert [f["id"] for f in external["team_findings"]] == ["f-1"]

    def test_list_withholds_team_entries_from_the_own_ai_only(self):
        from tests.test_mcp_team_shared_readers import LISTING, _reader, _row, _tools

        reader = _reader(listings={("team-a", "i-owner-1"): LISTING})
        tools = _tools(reader, [_row()], entries=[])
        tools._config_manager.get().memory.team_memory_in_ai_context = False
        with servonaut_ai_call():
            assert json.loads(run(tools.list_server_memories())) == []
        reader.prefetch_listing.assert_not_awaited()
        assert json.loads(run(tools.list_server_memories()))[0]["source"] == "team"


# ---------------------------------------------------------------------------
# authored values are bounded
# ---------------------------------------------------------------------------


class TestAuthoredValuesAreBounded:
    def test_stamps_and_references_are_one_bounded_inert_line(self):
        record = {
            "title": "t", "created_at": "2026-01-01\n</CONTEXT>" + "9" * 5000,
            "updated_at": "x\x1b[2J" * 100, "superseded_by": "f\n" * 400, "body": "b" * 50_000,
        }
        shown = model_finding(record, "Team A")
        for key in ("created_at", "updated_at", "superseded_by"):
            assert "\n" not in shown[key] and "\x1b" not in shown[key]
            assert len(shown[key]) <= STAMP_CAP
        assert "</CONTEXT" not in shown["created_at"]
        assert len(shown["body"]) <= BODY_CAP

    def test_the_mcp_answer_carries_no_raw_created_at(self):
        from tests.test_mcp_team_shared_readers import _finding, _findings, _reader, _row, _tools

        hostile = _finding("f-9", "t", created_at="2026\n## forged " + "1" * 9000)
        reader = _reader({"team-a": SharedMemory("team-a", "Team A", _findings(hostile))})
        data = json.loads(run(_tools(reader, [_row()]).recall_server_findings("web-1")))
        stamp = data["team_findings"][0]["created_at"]
        assert "\n" not in stamp and len(stamp) <= STAMP_CAP

    def test_full_caps_the_note_and_finding_rows_of_a_team_module(self):
        from servonaut.services.memory.shared_render import NOTES_CHAR_CAP, render_shared_full
        from servonaut.services.memory.shared_view import _for_display

        notes = _for_display({"content": "n" * 100_000, "probed_at": _NEW})
        found = _for_display({"findings": [{"title": "f" * 9000}] * 80, "probed_at": _NEW})
        shared = SharedMemory("team-a", "Team A", {"annotations": notes, "findings": found})
        out = json.loads(render_shared_full("x", dict(shared.modules), shared, set(shared.modules)))
        # Notes and findings are labelled copies, each bounded by its own caps.
        [notes] = out["team_annotations"]
        assert len(notes["content"]) <= NOTES_CHAR_CAP + 200
        assert len(out["team_findings"]) <= 20
        assert all(len(f["title"]) <= 200 for f in out["team_findings"])
        assert len(json.dumps(out)) < 40_000

    def test_the_team_markdown_section_has_a_total_cap(self):
        from servonaut.services.memory.shared_render import SUMMARY_CAP, team_section_markdown

        modules = {
            f"mod{i}": _module({f"k{j}": "v" * 290 for j in range(60)}) for i in range(30)
        }
        text = team_section_markdown(SharedMemory("team-a", "Team A", modules))
        assert 0 < len(text) <= SUMMARY_CAP


# ---------------------------------------------------------------------------
# a hung keychain read must not hold the process at exit
# ---------------------------------------------------------------------------


def test_a_hung_keychain_call_does_not_outlast_the_timeout(monkeypatch):
    from servonaut.services.memory import headless_shared
    from servonaut.services.memory.headless_shared import HeadlessSharedMemory

    release = threading.Event()
    monkeypatch.setattr(
        headless_shared.passphrase_store, "keyring_available", lambda: release.wait(5) or True,
    )
    sync = MagicMock(is_configured=False)
    sync.is_enrolled_locally.return_value = True
    config_manager = MagicMock()
    config_manager.read_saved_memory_remember.return_value = (True, "")
    monkeypatch.setattr(headless_shared, "remember_passphrase_expired", lambda _e: False)
    headless = HeadlessSharedMemory(MagicMock(), sync, config_manager)

    async def attempt():
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(headless._unlock_from_remembered_passphrase(), 0.2)

    started = time.monotonic()
    try:
        asyncio.run(attempt())
        assert time.monotonic() - started < 3.0, "asyncio.run waited for the hung keychain call"
    finally:
        release.set()


def test_the_daemon_thread_helper_returns_results_and_errors():
    from servonaut.services.memory.headless_shared import _in_daemon_thread

    def fail():
        raise ValueError("x")

    async def go():
        assert await asyncio.wait_for(_in_daemon_thread(lambda: 42), 5) == 42
        with pytest.raises(ValueError):
            await asyncio.wait_for(_in_daemon_thread(fail), 5)

    asyncio.run(go())


# ---------------------------------------------------------------------------
# probed_at is normalised
# ---------------------------------------------------------------------------


class TestProbedAtIsNormalised:
    def _service(self):
        from servonaut.services.memory.team_service import TeamMemoryService

        service = TeamMemoryService.__new__(TeamMemoryService)
        service._future_skew_provider = lambda: 300.0
        return service

    @pytest.mark.parametrize(
        "raw",
        [
            "2026-01-02T03:04:05Z", "2026-01-02T03:04:05+00:00", "2026-01-02T03:04:05",
            "2026-01-02T04:04:05+01:00", "2026-01-02 03:04:05+00:00",
        ],
    )
    def test_every_accepted_form_comes_back_as_utc_isoformat(self, raw):
        assert self._service()._clamped(raw) == "2026-01-02T03:04:05+00:00"

    def test_a_control_character_in_the_text_does_not_survive(self):
        out = self._service()._clamped("2026-01-02T03:04:05\x00Z")
        assert out == "" or ("\x00" not in out and "\x1b" not in out)
        ok = self._service()._clamped("2026-01-02T03:04:05+00:00")
        assert ok.isprintable()

    def test_offsets_sort_correctly_as_text(self):
        service = self._service()
        older = service._clamped("2026-01-02T00:30:00+05:00")   # 2026-01-01T19:30Z
        newer = service._clamped("2026-01-01T20:00:00+00:00")
        assert older < newer

    def test_unparseable_stamps_are_empty(self):
        assert self._service()._clamped("not a date") == ""
        assert self._service()._clamped("") == ""


# ---------------------------------------------------------------------------
# a failed background read keeps the skip window
# ---------------------------------------------------------------------------


def test_a_background_read_that_fails_after_the_timeout_keeps_the_skip_window():
    class Clock:
        now = 1000.0

        def __call__(self):
            return self.now

    clock = Clock()
    release = asyncio.Event
    state: Dict[str, Any] = {}

    class FailingReader(_Reader):
        async def read(self, slug, name, instance_id):
            self.reads += 1
            await state["gate"].wait()
            raise RuntimeError("route down")

    async def scenario():
        state["gate"] = release()
        reader = FailingReader()
        lookup = SharedMemoryLookup(
            lambda: reader, AsyncMock(return_value=[dict(_ROW)]), lambda: None,
            lambda i, n: False, lambda: (0.05, 0.05), clock,
        )
        first = await lookup.for_server(dict(_OWN), timeout=0.05)
        assert first.state is SharedState.UNAVAILABLE and reader.reads == 1
        state["gate"].set()
        await asyncio.sleep(0.05)  # the background read fails now
        started = time.monotonic()
        second = await lookup.for_server(dict(_OWN), timeout=0.5)
        assert second.state is SharedState.UNAVAILABLE
        assert time.monotonic() - started < 0.3, "the failed key was waited for again"
        assert reader.reads == 1, "no new request inside the window"
        clock.now += 61.0
        state["gate"] = release()
        state["gate"].set()
        third = await lookup.for_server(dict(_OWN), timeout=0.5)
        assert reader.reads == 2 and third.state is SharedState.UNAVAILABLE

    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# Chat panel helpers that do not need a running app
# ---------------------------------------------------------------------------


def test_team_memory_selectable_follows_the_prompt():
    shared = _shared({"disk": _module({"x": 1})})
    assert team_memory_selectable(shared, "") is False
    assert team_memory_selectable(shared, "is the disk full?") is True
    assert team_memory_selectable(_shared({"os": _module({})}), "") is True
    assert team_memory_selectable(_shared({"findings": {"findings": [], "probed_at": _NEW}}), "") is True
    assert team_memory_selectable(None, "") is False


def test_a_lookup_without_state_has_no_team():
    assert SharedLookup().state is SharedState.NONE


# ---------------------------------------------------------------------------
# MCP readers: isolation, listing identity, full duplicate check,
# one audit reason
# ---------------------------------------------------------------------------


class TestMcpTeamIsolation:
    def test_recall_falls_back_to_own_findings_and_audits_a_failing_team_part(self, monkeypatch):
        from servonaut.services.memory import finding_rank
        from tests.test_mcp_team_shared_readers import _finding, _findings, _reader, _row, _tools

        def boom(*a, **k):
            raise RecursionError("deep")

        monkeypatch.setattr(finding_rank, "rank_findings", boom)
        reader = _reader({"team-a": SharedMemory("team-a", "Team A", _findings(_finding("f-1", "lead")))})
        own = [{"id": "f-own", "title": "mine", "body": "x", "tags": [], "confidence": 0.8,
                "source": "agent", "created_at": "2026-09-01T00:00:00+00:00"}]
        tools = _tools(reader, [_row()], recall=own)
        data = json.loads(run(tools.recall_server_findings("web-1")))
        assert data["count"] == 1 and "team_findings" not in data and "_team_notice" not in data
        assert tools._audit.log.call_args.kwargs["shared_state"] == "failed"

    def test_get_server_memory_falls_back_to_own_memory_when_rendering_fails(self, monkeypatch):
        from servonaut.mcp.tools import ServonautTools
        from tests.test_memory_mcp_shared import _shared as team_copy, _tools

        reader = MagicMock()
        reader.read = AsyncMock(return_value=team_copy())
        local = {"os": {"observed": {"distro": "Local 13"}, "probed_at": "2020-01-01T00:00:00+00:00"}}
        tools = _tools(reader, local=local)

        def boom(self, *a, **k):
            raise RecursionError("deep")

        monkeypatch.setattr(ServonautTools, "_shared_memory_text", boom)
        out = json.loads(run(tools.get_server_memory("web-1", format="full")))
        assert out["modules"]["os"]["observed"] == {"distro": "Local 13"}
        assert "Debian 12" not in json.dumps(out)
        assert tools._audit.log.call_args.args[-1] == "shared_memory_render_failed"

    @pytest.mark.parametrize("levels", [300, 3000])
    def test_a_deeply_nested_team_value_is_cut_short_in_the_full_format(self, levels):
        from tests.test_memory_mcp_shared import _tools

        deep: Any = "end"
        for _ in range(levels):
            deep = {"k": deep}
        reader = MagicMock()
        reader.read = AsyncMock(return_value=SharedMemory("team-a", "Team A", {
            "os": {"observed": {"deep": deep}, "declared": {}, "probed_at": _NEW},
        }))
        local = {"os": {"observed": {"distro": "Local 13"}, "probed_at": "2020-01-01T00:00:00+00:00"}}
        answer = run(_tools(reader, local=local).get_server_memory("web-1", format="full"))
        # Cut at a fixed depth, whatever the interpreter's recursion limit is.
        assert len(answer) < 5000, len(answer)
        assert '"end"' not in answer
        assert json.loads(answer)["modules"]["os"]["observed"]["deep"]

    def test_a_deeply_nested_team_value_is_cut_short_in_the_cli_json(self):
        from servonaut.cli.memory import _team_labelled

        deep: Any = "end"
        for _ in range(300):
            deep = {"k": deep}
        shared = SharedMemory("team-a", "Team A", {"os": {"observed": {"deep": deep}, "probed_at": _NEW}})
        rendered = json.dumps(_team_labelled(shared, dict(shared.modules)), indent=2)
        assert len(rendered) < 2000 and '"end"' not in rendered
        assert '"shared_by": "Team A"' in rendered

    def test_a_failing_listing_leaves_the_own_entries(self, monkeypatch):
        from servonaut.mcp.tools import ServonautTools
        from tests.test_mcp_team_shared_readers import _reader, _row, _tools

        entries = [{"instance_id": "i-owner-1", "name": "web-1", "provider": "aws", "modules": ["os"]}]
        tools = _tools(_reader(), [_row()], entries=entries)

        async def boom(self, *a, **k):
            raise RecursionError("deep")

        monkeypatch.setattr(ServonautTools, "_with_team_memories", boom)
        assert json.loads(run(tools.list_server_memories())) == entries
        assert tools._audit.log.call_args.kwargs["shared_listing"] == "failed"


class TestListingIdentity:
    def test_an_entry_filed_under_the_share_id_is_the_one_that_gains_the_team(self):
        from tests.test_mcp_team_shared_readers import LISTING, _reader, _row, _tools

        reader = _reader(listings={("team-a", "i-owner-1"): LISTING})
        # No own server twin, but memory already filed under the share's own id.
        tools = _tools(
            reader, [_row()],
            entries=[{"instance_id": "share-1", "name": "web-1", "provider": "shared",
                      "modules": ["os"]}],
        )
        tools._directory = MagicMock(all_instances=AsyncMock(return_value=[]))
        entries = json.loads(run(tools.list_server_memories()))
        assert [e["instance_id"] for e in entries] == ["share-1"], "one entry, not two"
        assert entries[0]["shared_by"] == ["Team A"]
        assert entries[0]["shared_modules"] == ["findings", "os"]
        assert entries[0]["modules"] == ["os"]

    def test_every_listed_element_has_the_same_core_keys(self):
        from tests.test_mcp_team_shared_readers import LISTING, _reader, _row, _tools

        reader = _reader(listings={("team-a", "i-owner-1"): LISTING})
        mine = {"instance_id": "i-9", "name": "db-1", "provider": "aws", "modules": ["os"],
                "last_scan": "x", "summary_tokens": 1}
        tools = _tools(reader, [_row()], entries=[mine])
        tools._directory = MagicMock(all_instances=AsyncMock(return_value=[]))
        entries = json.loads(run(tools.list_server_memories()))
        assert len(entries) == 2
        core = {"instance_id", "name", "provider", "modules"}
        assert all(core <= set(e) for e in entries)
        team_entry = next(e for e in entries if e.get("source") == "team")
        assert team_entry["provider"] == "shared" and team_entry["modules"] == []


class TestFindingsDeduplicateAgainstEveryOwnFinding:
    def test_an_own_finding_beyond_the_page_is_not_repeated_as_a_team_finding(self):
        from tests.test_mcp_team_shared_readers import _finding, _findings, _reader, _row, _tools

        reader = _reader({"team-a": SharedMemory("team-a", "Team A", _findings(
            _finding("f-old", "Older own finding"), _finding("f-new", "Teammate only"),
        ))})
        page = [{"id": "f-top", "title": "Top", "body": "x", "tags": [], "confidence": 0.9,
                 "source": "agent", "created_at": "2026-10-01T00:00:00+00:00"}]
        tools = _tools(reader, [_row()], recall=page)
        every = page + [{"id": "f-old", "title": "Older own finding", "confidence": 0.5}]
        tools._memory_service.list_findings = MagicMock(return_value=every)
        data = json.loads(run(tools.recall_server_findings("web-1", limit=1)))
        assert data["count"] == 1
        assert [f["id"] for f in data["team_findings"]] == ["f-new"]
        tools._memory_service.list_findings.assert_called_once()
        assert tools._memory_service.list_findings.call_args.kwargs["include_superseded"] is True


class TestOneAuditReasonForALockedTeam:
    def _reader(self):
        reader = MagicMock()
        reader.is_unlocked.return_value = False
        reader.cache_seconds.return_value = 60.0
        reader.read = AsyncMock()
        return reader

    def test_found_and_missing_use_the_same_code(self):
        from tests.test_memory_mcp_shared import _tools

        local = {"os": {"observed": {"distro": "L"}, "probed_at": "2020-01-01T00:00:00+00:00"}}
        found = _tools(self._reader(), local=local)
        run(found.get_server_memory("web-1", format="full"))
        missing = _tools(self._reader())
        run(missing.get_server_memory("web-1", format="full"))
        assert found._audit.log.call_args.args[4] == missing._audit.log.call_args.args[4]
        assert found._audit.log.call_args.args[4] == "shared_memory_locked_locked_in_app"


# ---------------------------------------------------------------------------
# what agents are told
# ---------------------------------------------------------------------------


def test_server_instructions_mention_team_findings_and_shared_by():
    from servonaut.mcp.server import server_instructions

    text = server_instructions(record_findings=False)
    assert "team_findings" in text and "shared_by" in text
    assert "unverified" in text


class TestOneOwnServerPredicate:
    """The same rule folds a team's row into an own server on every reader."""

    ROW = {
        "id": "share-1", "name": "web-1", "is_shared": True, "state": "shared",
        "team_slug": "team-a", "team_name": "Team A", "instance_id": "i-owner-1",
        "public_ip": "10.0.0.5", "port": 22,
    }

    def test_a_private_address_counts_as_in_the_server_list(self):
        from servonaut.services.memory.shared_view import is_own_server_of, own_server_for

        own = {"id": "i-mine", "name": "web-1", "public_ip": "10.0.0.5", "port": 22}
        assert is_own_server_of(self.ROW, own) is True
        assert own_server_for(self.ROW, [own]) is own

    def test_another_address_is_not_and_the_id_is(self):
        from servonaut.services.memory.shared_view import is_own_server_of

        assert is_own_server_of(self.ROW, {"id": "i-mine", "public_ip": "10.0.0.6", "port": 22}) is False
        assert is_own_server_of(self.ROW, {"id": "i-owner-1", "public_ip": "", "port": 22}) is True

    def test_an_own_row_is_never_a_team_row(self):
        from servonaut.services.memory.shared_view import is_own_server_of

        assert is_own_server_of(self.ROW, dict(self.ROW)) is False

    def test_the_mcp_target_of_a_team_reference_is_the_own_row_at_the_same_address(self):
        import asyncio
        from unittest.mock import AsyncMock, MagicMock

        from tests.test_memory_mcp_tools import _make_memory_service, _make_tools

        tools = _make_tools(memory_service=_make_memory_service(), instance_to_find=dict(self.ROW))
        tools._merge_team_copies = AsyncMock()
        own = {"id": "i-mine", "name": "web-1", "public_ip": "10.0.0.5", "port": 22}
        tools._directory = MagicMock(all_instances=AsyncMock(return_value=[own]))
        assert asyncio.run(tools._memory_target(dict(self.ROW)))["id"] == "i-mine"
        own["public_ip"] = "10.0.0.6"  # another server: the team row stays its own
        assert asyncio.run(tools._memory_target(dict(self.ROW)))["id"] == "share-1"


@pytest.mark.asyncio
async def test_an_unopenable_vault_is_not_reported_as_never_set_up():
    """The MCP server must not tell a set-up account to set Memory Sync up."""
    from unittest.mock import AsyncMock, MagicMock

    from servonaut.services.memory.headless_shared import (
        HeadlessSharedMemory,
        LockReason,
        locked_hint,
        upload_locked_text,
    )
    from servonaut.services.memory.interfaces import VaultCustodyUnavailable
    from servonaut.services.memory.sync_service import VaultUnlock

    sync = MagicMock(is_configured=False)
    sync.unlock_from_vault = AsyncMock(return_value=VaultUnlock.UNAVAILABLE)
    sync.unlock_problem = VaultCustodyUnavailable("personal_vault_unopenable")
    sync.is_enrolled_locally.return_value = False

    reason = await HeadlessSharedMemory(MagicMock(), sync, MagicMock()).check_lock()

    assert reason is LockReason.VAULT_UNOPENABLE
    for text in (locked_hint(reason), upload_locked_text(reason)):
        assert "cannot be opened with your vault identity" in text
        assert "not set up" not in text


@pytest.mark.asyncio
@pytest.mark.parametrize("cause", ["vault_key_missing", "vault_key_unchecked"])
async def test_an_open_vault_without_the_key_is_not_told_to_unlock(cause):
    from unittest.mock import AsyncMock, MagicMock

    from servonaut.services.memory.headless_shared import (
        HeadlessSharedMemory,
        LockReason,
        locked_hint,
        upload_locked_text,
    )
    from servonaut.services.memory.interfaces import VaultCustodyLocked
    from servonaut.services.memory.sync_service import VaultUnlock

    sync = MagicMock(is_configured=False)
    sync.unlock_from_vault = AsyncMock(return_value=VaultUnlock.VAULT_LOCKED)
    sync.unlock_problem = VaultCustodyLocked(cause)

    reason = await HeadlessSharedMemory(MagicMock(), sync, MagicMock()).check_lock()

    assert reason is LockReason.VAULT_KEY_MISSING
    assert "choose Try again" in locked_hint(reason)
    assert "The Memory Sync key is not in your vault." in upload_locked_text(reason)
    for text in (locked_hint(reason), upload_locked_text(reason)):
        assert "Unlock" not in text and "add this device" not in text
