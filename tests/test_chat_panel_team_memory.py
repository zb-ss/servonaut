"""Chat panel: team-shared memory in the hosted and BYO turns.

The lookup runs only when memory injection is allowed, never prompts, is
bounded by the context timeout, and its result is shown in the banner from
stored state.
"""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch

import pytest

from servonaut.config.schema import MemoryConfig
from servonaut.services.memory.headless_shared import LockReason
from servonaut.services.memory.shared_lookup import (
    SharedLookup,
    SharedMemoryLookup,
    SharedState,
)
from servonaut.services.memory.shared_view import SharedMemory

_NEW = "2030-01-01T00:00:00+00:00"
_INST = {"id": "web-1", "name": "web-1", "provider": "custom"}
_TEAM_ROW = {
    "id": "share-1", "name": "web-1", "provider": "Team A", "is_shared": True,
    "team_slug": "team-a", "team_name": "Team A", "instance_id": "web-1",
    "public_ip": "9.9.9.9", "port": 22, "state": "shared",
}


def _shared(team: str = "Team A") -> SharedMemory:
    return SharedMemory(
        "team-a", team,
        {"os": {"observed": {"distro": "Debian 12"}, "declared": {}, "probed_at": _NEW}},
        {},
    )


class _StubMemory:
    def __init__(self, own: Optional[Dict[str, Any]] = None) -> None:
        self._own = own or {}

    def get_all_modules(self, instance_id: str, provider: str = "custom") -> Dict[str, Any]:
        return dict(self._own.get(instance_id, {}))

    def stale_modules(self, instance_id: str, provider: str = "custom") -> List[str]:
        return []


class _StubLookup:
    """Stands in for SharedMemoryLookup: records calls, returns canned answers."""

    context_timeout = 0.2

    def __init__(self, answers: List[SharedLookup], delay: float = 0.0, held: bool = False) -> None:
        self.answers = answers
        self.delay = delay
        self.held = held
        self.calls: List[Any] = []
        self.kwargs: List[Dict[str, Any]] = []
        self.refreshes = 0

    def refresh_grants_soon(self) -> bool:
        self.refreshes += 1
        return False

    def has_grant_listings(self) -> bool:
        return self.held

    async def for_servers(
        self, targets: Any, *, timeout: Optional[float] = None, rows: Any = None,
        wait_for_grants: bool = True,
    ) -> List[SharedLookup]:
        self.kwargs.append({"rows": rows, "wait_for_grants": wait_for_grants})
        self.calls.append((list(targets), timeout))
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.answers


@contextmanager
def _panel(
    lookup: Any,
    *,
    decision: str = "allowed",
    inject: bool = True,
    team_in_context: bool = True,
    demo: bool = False,
    own: Optional[Dict[str, Any]] = None,
    tools_present: bool = True,
    team_row: bool = True,
):
    from servonaut.widgets.chat_panel import ChatPanel

    panel = ChatPanel.__new__(ChatPanel)
    panel._stale_cache = {}
    panel._thinking = False
    statuses: List[str] = []
    panel._update_thinking_status = statuses.append  # type: ignore[method-assign]
    banner = MagicMock()

    def query_one(selector, _type=None):
        if "chat-memory-banner" in selector:
            return banner
        raise LookupError(selector)

    panel.query_one = query_one  # type: ignore[method-assign]
    panel._resolve_active_instance = lambda text: (_INST, text)  # type: ignore[method-assign]

    from servonaut.app import ServonautApp
    from servonaut.mcp.tools import ServonautTools

    # Specced: the panel may only use what the real app and tools offer.
    app = MagicMock(spec=ServonautApp)
    # The fleet the app holds: a user with no team has no shared row in it.
    app.instances = [dict(_INST), *([dict(_TEAM_ROW)] if team_row else [])]
    app.demo_mode = demo
    app.redaction_service = MagicMock() if demo else None
    if demo:
        app.redaction_service.redact_name = lambda name: "Stand-in Team"
    app.memory_service = _StubMemory(own)
    if tools_present:
        app.servonaut_tools = MagicMock(spec=ServonautTools)
        app.servonaut_tools.shared_memory_lookup = lookup
    else:
        app.servonaut_tools = None
    app.config_manager = MagicMock()
    cfg = MagicMock()
    cfg.chat_inject_server_memory_decision = decision
    cfg.chat_inject_server_memory_version = 2  # the current wording
    cfg.chat_inject_server_memory_destinations = ["*"]
    cfg.chat_inject_server_memory = inject
    cfg.memory = MemoryConfig(enabled=True, team_memory_in_ai_context=team_in_context)
    app.config_manager.get.return_value = cfg
    panel._consent = MagicMock()
    panel._maybe_push_consent_modal = panel._consent  # type: ignore[method-assign]
    with patch.object(type(panel), "app", new_callable=PropertyMock, return_value=app):
        panel.statuses = statuses  # type: ignore[attr-defined]
        panel.banner = banner  # type: ignore[attr-defined]
        yield panel


def _run(coro):
    return asyncio.run(coro)


class TestGate:
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"decision": "unset"},
            {"decision": "denied"},
            {"inject": False},
            {"team_in_context": False},
            {"tools_present": False},
        ],
    )
    def test_no_lookup_when_not_allowed(self, kwargs):
        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup, **kwargs) as panel:
            found = _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        assert found == {}
        assert lookup.calls == []

    def test_unset_consent_does_not_open_the_consent_modal_from_the_lookup(self):
        lookup = _StubLookup([])
        with _panel(lookup, decision="unset") as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
            panel._consent.assert_not_called()

    def test_available_returns_shared_by_scope_id(self):
        shared = _shared()
        lookup = _StubLookup([SharedLookup(shared, SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup) as panel:
            found = _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        assert found == {"web-1": shared}
        assert lookup.calls[0][1] == 0.2

    def test_other_states_return_nothing(self):
        lookup = _StubLookup([SharedLookup(state=SharedState.LOCKED, lock_reason=LockReason.LOCKED_IN_APP)])
        with _panel(lookup) as panel:
            assert _run(panel._team_shared_for_turn(dict(_INST), "hi")) == {}

    def test_a_failing_lookup_never_raises(self):
        class Boom(_StubLookup):
            async def for_servers(self, targets, **kwargs):
                raise RuntimeError("down")

        with _panel(Boom([])) as panel:
            assert _run(panel._team_shared_for_turn(dict(_INST), "hi")) == {}

    def test_a_hung_lookup_is_cut_off_at_the_timeout(self):
        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE)], delay=30)
        with _panel(lookup) as panel:
            loop = asyncio.new_event_loop()
            try:
                start = loop.time()
                found = loop.run_until_complete(panel._team_shared_for_turn(dict(_INST), "hi"))
                took = loop.time() - start
            finally:
                loop.close()
        assert found == {}
        assert took < 2.0
        assert "Reading team memory…" in panel.statuses

    def test_a_quick_answer_leaves_the_indicator_alone(self):
        lookup = _StubLookup([SharedLookup()])
        with _panel(lookup) as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        assert panel.statuses == []


class TestBuild:
    def test_shared_reaches_the_context_with_the_team_label(self):
        with _panel(_StubLookup([])) as panel:
            body = panel._build_memory_injection(
                instance=dict(_INST), prompt="", shared={"web-1": _shared()},
            )
        assert "Debian 12" in body
        assert 'shared by "Team A"' in body

    def test_demo_mode_labels_the_model_with_the_stand_in(self):
        with _panel(_StubLookup([]), demo=True) as panel:
            body = panel._build_memory_injection(
                instance=dict(_INST), prompt="", shared={"web-1": _shared("Real Team")},
            )
        assert 'shared by "Stand-in Team"' in body
        assert "Real Team" not in body

    def test_old_signature_still_works(self):
        own = {"web-1": {"os": {
            "module": "os", "instance_id": "web-1", "probed_at": _NEW, "ttl_seconds": 86400,
            "sudo_used": False, "truncated": False, "partial": False,
            "observed": {"distro": "Ubuntu"}, "declared": {},
        }}}
        with _panel(_StubLookup([]), own=own) as panel:
            body = panel._build_memory_injection(instance=dict(_INST), prompt="")
        assert "Ubuntu" in body and "TEAM-SHARED" not in body


class TestBanner:
    def _banner_text(self, panel) -> str:
        return " ".join(str(c.args[0]) for c in panel.banner.update.call_args_list)

    def _stored(self, panel, lookup: SharedLookup) -> None:
        panel._team_lookups = {"web-1": lookup}

    def test_available_names_the_team(self):
        with _panel(_StubLookup([])) as panel:
            self._stored(panel, SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",)))
            panel._update_memory_banner()
        assert "Using memory shared by Team A" in self._banner_text(panel)
        panel.banner.remove_class.assert_called_with("hidden")

    def test_locked_shows_the_notice(self):
        with _panel(_StubLookup([])) as panel:
            self._stored(panel, SharedLookup(
                state=SharedState.LOCKED, lock_reason=LockReason.LOCKED_IN_APP, teams=("Team A",),
            ))
            panel._update_memory_banner()
        assert "Memory Sync is locked" in self._banner_text(panel)

    def test_unavailable_shows_the_notice(self):
        with _panel(_StubLookup([])) as panel:
            self._stored(panel, SharedLookup(state=SharedState.UNAVAILABLE, teams=("Team A",)))
            panel._update_memory_banner()
        assert "could not be read in time" in self._banner_text(panel)

    def test_no_stored_lookup_is_unchanged(self):
        with _panel(_StubLookup([])) as panel:
            panel._update_memory_banner()
        assert "Using memory" not in self._banner_text(panel)

    def test_hostile_team_name_is_escaped(self):
        with _panel(_StubLookup([])) as panel:
            self._stored(panel, SharedLookup(
                _shared(), SharedState.AVAILABLE, teams=("[@click=quit]Evil[/]",),
            ))
            panel._update_memory_banner()
        text = self._banner_text(panel)
        assert "[@click=quit]" not in text.replace("\\[@click=quit]", "")
        assert "\\[@click=quit]" in text

    def test_demo_mode_redacts_the_team_name_in_the_banner(self):
        with _panel(_StubLookup([]), demo=True) as panel:
            self._stored(panel, SharedLookup(_shared("Real Team"), SharedState.AVAILABLE, teams=("Real Team",)))
            panel._update_memory_banner()
        text = self._banner_text(panel)
        assert "Stand-in Team" in text and "Real Team" not in text

    def test_banner_keeps_the_build_link_next_to_the_team_line(self):
        with _panel(_StubLookup([])) as panel:
            self._stored(panel, SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",)))
            panel._update_memory_banner()
        text = self._banner_text(panel)
        assert "Build now" in text and "Using memory shared by Team A" in text

    def test_notice_is_the_lookup_notice(self):
        lookup = SharedLookup(state=SharedState.LOCKED, lock_reason=LockReason.LOCKED_IN_APP)
        assert "Memory Sync is locked" in SharedMemoryLookup.notice(lookup, "app")


class TestRealLookupNoTeam:
    def test_user_without_a_team_costs_no_status_change_and_no_reader_call(self):
        reader = MagicMock()

        async def rows():
            return []

        lookup = SharedMemoryLookup(
            lambda: reader, rows, lambda: None, lambda i, n: False, lambda: (0.2, 1.0),
        )
        with _panel(lookup, team_row=False) as panel:
            found = _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        assert found == {}
        assert panel.statuses == []
        reader.read.assert_not_called()


class TestNoTeamCostsNothing:
    """A user whose fleet holds no team row never waits for the teams request."""

    def test_a_slow_rows_provider_is_never_started(self):
        started = []

        async def slow_rows():
            started.append(True)
            await asyncio.sleep(30)
            return []

        lookup = SharedMemoryLookup(
            lambda: MagicMock(), slow_rows, lambda: None, lambda i, n: False, lambda: (5.0, 5.0),
        )
        with _panel(lookup, team_row=False) as panel:
            loop = asyncio.new_event_loop()
            try:
                begin = loop.time()
                found = loop.run_until_complete(panel._team_shared_for_turn(dict(_INST), "hi"))
                took = loop.time() - begin
            finally:
                loop.close()
        assert found == {} and started == []
        # Far from the 5 seconds it may wait, also on a busy machine.
        assert took < 2.5
        assert panel.statuses == []

    def test_the_stub_lookup_is_not_called_either(self):
        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup, team_row=False) as panel:
            assert _run(panel._team_shared_for_turn(dict(_INST), "hi")) == {}
        assert lookup.calls == []


class TestGrantOnlyShares:
    """A team may share a server without listing it: the chat never waits for that."""

    def test_no_team_row_and_no_held_listing_returns_at_once_and_refreshes_behind_the_turn(self):
        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup, team_row=False) as panel:
            assert _run(panel._team_shared_for_turn(dict(_INST), "hi")) == {}
        assert lookup.refreshes >= 1 and lookup.calls == []
        assert panel.statuses == []

    def test_held_listings_are_used_without_reading_the_server_list_or_waiting_for_a_refresh(self):
        shared = _shared()
        lookup = _StubLookup(
            [SharedLookup(shared, SharedState.AVAILABLE, teams=("Team A",))], held=True,
        )
        with _panel(lookup, team_row=False) as panel:
            found = _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        assert found == {"web-1": shared}
        assert lookup.kwargs == [{"rows": [], "wait_for_grants": False}]

    def test_with_team_rows_the_listing_refresh_is_still_not_waited_for(self):
        lookup = _StubLookup([SharedLookup()])
        with _panel(lookup) as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        # The rows the app lists now are handed over, never re-read from an
        # older copy: a share added during the session counts at once.
        assert lookup.kwargs == [{"rows": [dict(_TEAM_ROW)], "wait_for_grants": False}]
        assert lookup.refreshes >= 1


class TestGrantListingsAreWarmedEarly:
    """Showing a server context starts the listing refresh, only where a lookup is allowed."""

    def test_showing_a_server_context_starts_one_refresh_and_waits_for_nothing(self):
        lookup = _StubLookup([])
        with _panel(lookup, team_row=False) as panel:
            panel._update_memory_banner()
        assert lookup.refreshes >= 1 and lookup.calls == []
        assert panel._maybe_push_consent_modal.call_count == 0

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"decision": "unset"}, {"decision": "denied"}, {"inject": False},
            {"team_in_context": False}, {"tools_present": False},
        ],
        ids=["consent unset", "consent denied", "toggle off", "setting off", "no tools"],
    )
    def test_no_request_when_a_lookup_would_not_be_allowed(self, kwargs):
        lookup = _StubLookup([])
        with _panel(lookup, **kwargs) as panel:
            panel._update_memory_banner()
        assert lookup.refreshes == 0
        panel._consent.assert_not_called()
        # The same panel with nothing switched off does start the refresh.
        control = _StubLookup([])
        with _panel(control) as panel:
            panel._update_memory_banner()
        assert control.refreshes == 1

    def test_memory_off_for_the_server_starts_nothing(self):
        lookup = _StubLookup([])
        with _panel(lookup) as panel:
            panel.app.config_manager.get.return_value.memory = MemoryConfig(enabled=False)
            panel._update_memory_banner()
        assert lookup.refreshes == 0
        with _panel(lookup) as panel:
            panel._update_memory_banner()
        assert lookup.refreshes == 1

    def test_a_failing_warm_up_never_breaks_the_banner(self):
        class Boom(_StubLookup):
            def refresh_grants_soon(self):
                self.refreshes += 1
                raise RuntimeError("x")

        boom = Boom([])
        with _panel(boom) as panel:
            panel._update_memory_banner()
            assert panel.banner.update.called or panel.banner.add_class.called
            assert boom.refreshes == 1, "the refresh was attempted and its failure ignored"

    def test_the_real_lookup_starts_no_request_signed_out(self):
        reader = MagicMock()
        reader.can_list.return_value = False
        lookup = SharedMemoryLookup(
            lambda: reader, None, lambda: None, lambda i, n: False, lambda: (0.2, 1.0),
        )

        async def scenario(panel):
            panel._update_memory_banner()
            await asyncio.sleep(0.01)

        with _panel(lookup) as panel:
            _run(scenario(panel))
        reader.prefetch_all.assert_not_called()
        reader.can_list.return_value = True
        reader.prefetch_all = AsyncMock()
        lookup2 = SharedMemoryLookup(
            lambda: reader, None, lambda: None, lambda i, n: False, lambda: (0.2, 1.0),
        )
        with _panel(lookup2) as panel:
            _run(scenario(panel))
        reader.prefetch_all.assert_awaited_once()


class TestBannerFollowsTheLastTurn:
    def _text(self, panel) -> str:
        return " ".join(str(c.args[0]) for c in panel.banner.update.call_args_list)

    def test_the_stored_entry_is_cleared_when_injection_is_turned_off(self):
        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup) as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
            assert "Using memory shared by Team A" in self._text(panel)
            assert panel._team_lookups
            panel.app.config_manager.get.return_value.chat_inject_server_memory = False
            panel.banner.update.reset_mock()
            assert _run(panel._team_shared_for_turn(dict(_INST), "hi")) == {}
            assert panel._team_lookups == {}
            assert "Using memory" not in self._text(panel)

    @pytest.mark.parametrize("kwargs", [{"team_in_context": False}, {"decision": "denied"}, {"tools_present": False}])
    def test_every_early_return_clears_the_entry(self, kwargs):
        lookup = _StubLookup([])
        with _panel(lookup, **kwargs) as panel:
            panel._team_lookups = {"web-1": SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",))}
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
            assert panel._team_lookups == {}

    def test_the_stored_state_keeps_no_decrypted_modules(self):
        lookup = _StubLookup([SharedLookup(
            _shared(), SharedState.AVAILABLE, teams=("Team A",),
        )])
        with _panel(lookup) as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
            stored = panel._team_lookups["web-1"]
        assert stored.shared is None
        assert stored.state is SharedState.AVAILABLE and stored.teams == ("Team A",)

    def test_the_banner_says_using_only_when_a_module_can_be_sent(self):
        disk_only = SharedMemory("team-a", "Team A", {
            "disk": {"observed": {"x": 1}, "declared": {}, "probed_at": _NEW},
        })
        lookup = _StubLookup([SharedLookup(disk_only, SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup) as panel:
            assert _run(panel._team_shared_for_turn(dict(_INST), "hello")) == {}
            assert "Using memory" not in self._text(panel)
            assert _run(panel._team_shared_for_turn(dict(_INST), "is the disk full")) == {"web-1": disk_only}
            assert "Using memory shared by Team A" in self._text(panel)

    def test_the_banner_drops_the_line_when_the_build_left_team_memory_out(self):
        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup) as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
            panel.banner.update.reset_mock()
            # No module of the team's copy is newer or missing: nothing is sent.
            older = SharedMemory("team-a", "Team A", {
                "os": {"observed": {"distro": "Old"}, "declared": {}, "probed_at": "2001-01-01T00:00:00+00:00"},
            })
            own = {"web-1": {"os": {
                "module": "os", "instance_id": "web-1", "probed_at": _NEW, "ttl_seconds": 86400,
                "sudo_used": False, "truncated": False, "partial": False,
                "observed": {"distro": "Ubuntu"}, "declared": {},
            }}}
            panel.app.memory_service = _StubMemory(own)
            panel._build_memory_injection(instance=dict(_INST), prompt="hi", shared={"web-1": older})
            assert panel._team_lookups["web-1"].state is SharedState.NONE
            assert "Using memory" not in self._text(panel)

    def test_a_failing_build_does_not_keep_the_using_line(self, monkeypatch):
        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup) as panel:
            shared = _run(panel._team_shared_for_turn(dict(_INST), "hi"))
            assert "Using memory shared by Team A" in self._text(panel)
            panel.banner.update.reset_mock()

            def boom(**_kwargs):
                raise RuntimeError("build failed")

            monkeypatch.setattr("servonaut.services.ai_memory_injector.build_memory_context", boom)
            assert panel._build_memory_injection(instance=dict(_INST), prompt="hi", shared=shared) == ""
            assert panel._team_lookups["web-1"].state is SharedState.NONE
            assert "Using memory" not in self._text(panel)

    def test_the_thinking_text_is_restored_after_the_status_change(self):
        from servonaut.widgets.chat_panel import _DEFAULT_THINKING_TEXT

        lookup = _StubLookup([SharedLookup(_shared(), SharedState.AVAILABLE)], delay=0.5)
        with _panel(lookup) as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        assert panel.statuses == ["Reading team memory…", _DEFAULT_THINKING_TEXT]

    def test_the_thinking_text_is_restored_after_a_timeout_too(self):
        from servonaut.widgets.chat_panel import _DEFAULT_THINKING_TEXT

        lookup = _StubLookup([SharedLookup()], delay=30)
        with _panel(lookup) as panel:
            _run(panel._team_shared_for_turn(dict(_INST), "hi"))
        assert panel.statuses[-1] == _DEFAULT_THINKING_TEXT

    def test_the_banner_reads_one_instance_id(self):
        import inspect

        from servonaut.widgets.chat_panel import ChatPanel

        assert list(inspect.signature(ChatPanel._team_banner_line).parameters)[1:] == ["instance_ids"]
        source = inspect.getsource(ChatPanel._update_memory_banner)
        assert "_team_banner_line(instance_id)" in source


class TestSessionIsReadAfterTheLookup:
    """The lookup awaits; a session replaced meanwhile must not mix with the request."""

    def test_the_hosted_turn_appends_to_and_builds_from_the_session_after_the_lookup(self):
        from servonaut.services.chat_service import ChatSession

        with _panel(_StubLookup([])) as panel:
            old, new = ChatSession(), ChatSession()
            panel._session = old
            panel._turn_target = None
            panel.app.servonaut_provider = object()
            chat_service = MagicMock()
            chat_service.create_session.side_effect = AssertionError("a session exists")
            panel._get_chat_service = lambda: chat_service  # type: ignore[method-assign]

            async def swapping(inst, text, **kw):
                panel._session = new  # the user loaded another conversation meanwhile
                return {}

            panel._team_shared_for_turn = swapping  # type: ignore[method-assign]
            seen = {}

            def build(**kw):
                seen["messages"] = kw["session_messages"]
                raise _Stop

            panel._servonaut_build_request_body = build  # type: ignore[method-assign]
            with pytest.raises(_Stop):
                _run(panel._run_servonaut_turn("hello"))
        assert seen["messages"] is new.messages
        assert [m.content for m in new.messages] == ["hello"]
        assert old.messages == []


class _Stop(Exception):
    pass


class TestByoTurn:
    """The bring-your-own-key turn maps a team's row to the user's own row, as the hosted one does."""

    def _drive(self, panel, selected, lookup_answers):
        sent = {}
        service = MagicMock()
        service.create_session.return_value = MagicMock()

        async def send_message(session, text, **kwargs):
            sent.update(kwargs)
            sent["text"] = text
            return {"tokens_used": 0}

        service.send_message = send_message
        panel._get_chat_service = lambda: service  # type: ignore[method-assign]
        panel._active_provider_name = lambda: "openai"  # type: ignore[method-assign]
        panel._resolve_active_instance = lambda text: (selected, text)  # type: ignore[method-assign]
        panel._turn_target = None
        panel._session = None
        panel._total_tokens, panel._total_cost, panel._model = 0, 0.0, ""
        for name in ("_update_stats", "_hide_thinking", "_refresh_messages", "_speak_last_reply",
                     "_notify_convo_reply_done"):
            setattr(panel, name, lambda *a, **k: None)
        _run(panel._do_send("hello"))
        return sent, service

    def test_a_team_row_is_sent_as_the_own_server_with_its_team_memory(self):
        shared = _shared()
        lookup = _StubLookup([SharedLookup(shared, SharedState.AVAILABLE, teams=("Team A",))])
        with _panel(lookup) as panel:
            sent, _service = self._drive(panel, dict(_TEAM_ROW), [])
        assert sent["instance_id"] == "web-1", "the own row's id, not the team row's"
        assert sent["shared_memory"] is shared
        assert lookup.calls and lookup.calls[0][0][0]["id"] == "web-1"

    def test_the_session_is_created_after_the_lookup(self):
        order = []

        class Ordered(_StubLookup):
            async def for_servers(self, targets, **kwargs):
                order.append("lookup")
                return await super().for_servers(targets, **kwargs)

        lookup = Ordered([SharedLookup()])
        with _panel(lookup) as panel:
            sent, service = self._drive(panel, dict(_INST), [])
            service.create_session.side_effect = lambda: order.append("session") or MagicMock()
            panel._session = None
            _run(panel._do_send("again"))
        assert order[-2:] == ["lookup", "session"]


class TestConsentIsSettledBeforeSending:
    """Both send paths ask about memory, and wait, before anything is sent."""

    def test_the_own_key_turn_asks_before_sending(self):
        order = []
        with _panel(_StubLookup([SharedLookup()])) as panel:
            async def settle(instance, prompt):
                order.append("consent")

            panel._settle_memory_consent = settle  # type: ignore[method-assign]
            sent, service = TestByoTurn()._drive(panel, dict(_INST), [])
        assert order == ["consent"] and sent["text"] == "hello"

    def test_the_own_key_turn_sends_only_after_the_answer(self):
        order = []
        with _panel(_StubLookup([SharedLookup()])) as panel:
            async def settle(instance, prompt):
                order.append("consent")

            panel._settle_memory_consent = settle  # type: ignore[method-assign]
            driver = TestByoTurn()
            sent, service = driver._drive(panel, dict(_INST), [])

            async def send_message(session, text, **kwargs):
                order.append("send")
                return {"tokens_used": 0}

            service.send_message = send_message
            _run(panel._do_send("again"))
        assert order[-2:] == ["consent", "send"]

    def test_the_hosted_turn_asks_before_building_the_request(self):
        from servonaut.services.chat_service import ChatSession

        order = []
        with _panel(_StubLookup([])) as panel:
            panel._session = ChatSession()
            panel._turn_target = None
            panel.app.servonaut_provider = object()
            chat_service = MagicMock()
            panel._get_chat_service = lambda: chat_service  # type: ignore[method-assign]

            async def settle(instance, prompt):
                order.append("consent")

            panel._settle_memory_consent = settle  # type: ignore[method-assign]

            def build(**kw):
                order.append("build")
                raise _Stop

            panel._servonaut_build_request_body = build  # type: ignore[method-assign]
            with pytest.raises(_Stop):
                _run(panel._run_servonaut_turn("hello"))
        assert order == ["consent", "build"]
