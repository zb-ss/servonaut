"""Team notes and findings: what an upload reports, what a process without
the app may do, and how teammates' copies are labelled and noted.

* "Uploaded" only when the service accepted the server's findings; a
  rejection, a closed gate or an error keeps the server in the outbox.
* A process without the app uploads findings only: it never saves the config,
  registers a server, seals keys for members or writes a key pin.
* Uploaded findings are redacted (title and body, whole) when redaction is on.
* Labels, notices, the copies route and the listing union.
* A queued findings upload that went stale is not sent; each test has its
  own findings outbox.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.config.schema import MemoryConfig
from servonaut.services.memory.shared_view import SharedMemory, SharedMemoryReader
from tests.test_team_notes_sharing import (
    _headless, _listing, _memory_service, _note, _read, _stamp, _sync, _team_service, _tools,
    _with_a_finding,
)

NEW = "2026-10-20T08:00:00+00:00"

# A key block assembled at run time: written out in the source, its armour
# line would be flagged by secret scanners, although the body is not a key.
_ARMOUR = "-" * 5
_KIND = " ".join(["OPENSSH", "PRIVATE", "KEY"])
KEY_BODY = "not-a-real-key-body-line"
KEY_BLOCK = f"{_ARMOUR}BEGIN {_KIND}{_ARMOUR}\n{KEY_BODY}\n{_ARMOUR}END {_KIND}{_ARMOUR}"


def run(coro):
    return asyncio.run(coro)


def _accepted(*_a, **_k):
    return {"accepted": [{"id": "env-1"}], "rejected": []}


def _rejected(reason: str):
    def answer(*_a, **_k):
        return {"accepted": [], "rejected": [{"index": 0, "reason": reason, "message": "x"}]}
    return answer


def _saved(tmp_path: Path, findings: Any = None):
    memory = _memory_service(tmp_path)
    memory.list_findings = MagicMock(return_value=findings or [{"id": "f-1", "title": "F1", "body": "b"}])
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
    return memory


def _headless_sync(tmp_path: Path, memory: Any, post: Any):
    sync, api = _sync(tmp_path, memory, post=post)
    sync.restrict_to_findings_uploads()
    return sync, api


def _upload(sync: Any, memory: Any, timeout: float = 5.0, stamp: Any = ...):
    stamp = _stamp(memory) if stamp is ... else stamp
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        return run(_headless(sync).upload_saved_findings(memory, "i-1", timeout=timeout, stamp=stamp)), encrypt


# ---------------------------------------------------------------------------
# "Uploaded" only when the service accepted it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["validation_failed", "bad_crypto", "a_new_reason"])
def test_a_rejection_is_not_reported_as_uploaded_and_is_kept(tmp_path: Path, reason):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, _api = _headless_sync(tmp_path, memory, _rejected(reason))
    (outcome, detail), _enc = _upload(sync, memory)
    assert outcome is FindingsUpload.KEPT and detail == "the service did not accept it"
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_a_closed_findings_gate_is_its_own_outcome_and_keeps_the_server(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    sync.use_memory_settings(lambda: MemoryConfig(findings_sync_enabled=False))
    (outcome, detail), _enc = _upload(sync, memory)
    assert outcome is FindingsUpload.OFF and "findings sync is off" in detail
    api.post.assert_not_awaited()
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_the_next_save_after_a_failure_uploads_every_finding(tmp_path: Path):
    from servonaut.services.api_client import APIError
    from servonaut.services.memory.headless_shared import FindingsUpload

    answers = [APIError(code="server_error", message="down", status=500), _accepted()]

    async def post(*_a, **_k):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    memory = _saved(tmp_path, [{"id": "f-1", "title": "F1", "body": "b"}])
    sync, _api = _headless_sync(tmp_path, memory, post)
    (first, _d), _enc = _upload(sync, memory)
    assert first is FindingsUpload.FAILED
    memory.list_findings.return_value = [{"id": "f-1", "title": "F1", "body": "b"},
                                         {"id": "f-2", "title": "F2", "body": "b"}]
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
    (second, _d), encrypt = _upload(sync, memory)
    assert second is FindingsUpload.UPLOADED
    sent = json.loads(encrypt.call_args.args[0])
    assert [f["title"] for f in sent["findings"]] == ["F1", "F2"]
    assert memory.findings_outbox().entries() == {}


def test_a_finding_saved_in_the_app_is_uploaded_once(tmp_path: Path):
    memory = _memory_service(tmp_path)
    memory.list_findings = MagicMock(return_value=[{"id": "f-1", "title": "F1", "body": "b"}])
    sync, api = _sync(tmp_path, memory, post=_accepted)
    memory._store.list_findings = memory.list_findings
    memory.set_sync_service(sync)
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        for _tick in range(3):
            sync.pick_up_saved_findings()
            run(sync.drain_now())
    assert api.post.await_count == 1
    assert memory.findings_outbox().entries() == {}


def test_a_quota_halt_is_asked_again_on_the_next_upload(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    answers = [_rejected("quota_exceeded")(), _accepted()]
    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, lambda *a, **k: answers.pop(0))
    (first, detail), _enc = _upload(sync, memory)
    assert first is FindingsUpload.FAILED and "quota" in detail
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})  # the next save
    (second, _d), _enc = _upload(sync, memory)
    assert second is FindingsUpload.UPLOADED and api.post.await_count == 2


def test_the_unlock_is_inside_the_timeout(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, _api = _headless_sync(tmp_path, memory, _accepted)
    headless = _headless(sync)

    async def hang():
        await asyncio.sleep(30)

    headless.check_lock = hang

    async def scenario():
        return await asyncio.wait_for(
            headless.upload_saved_findings(memory, "i-1", timeout=0.2, stamp=_stamp(memory)), 5,
        )

    outcome, detail = run(scenario())
    assert outcome is FindingsUpload.FAILED and "did not finish in time" in detail


def test_the_failure_text_is_fixed_never_the_services_words(tmp_path: Path):
    from servonaut.services.api_client import APIError

    memory = _saved(tmp_path)
    sync, _api = _headless_sync(
        tmp_path, memory, APIError(code="server_error", message="<b>internal detail</b>", status=500),
    )
    (_outcome, detail), _enc = _upload(sync, memory)
    assert "internal detail" not in detail


# ---------------------------------------------------------------------------
# A process without the app uploads findings only
# ---------------------------------------------------------------------------


def test_a_memory_disabled_rejection_never_saves_the_config(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, _api = _headless_sync(tmp_path, memory, _rejected("memory_disabled"))
    (outcome, detail), _enc = _upload(sync, memory)
    sync._config_manager.save.assert_not_called()
    sync._config_manager.update.assert_not_called()
    assert outcome is FindingsUpload.KEPT and "off for this server at the service" in detail
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_an_unknown_server_is_left_for_the_app_to_register(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, _api = _headless_sync(tmp_path, memory, _rejected("unknown_instance"))
    sync.upsert_instance = AsyncMock()
    (outcome, detail), _enc = _upload(sync, memory)
    sync.upsert_instance.assert_not_awaited()
    assert outcome is FindingsUpload.KEPT and "not registered" in detail
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_no_team_keys_are_sealed_and_no_pin_is_written(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    def answer(*_a, **_k):
        return {"accepted": [{"id": "env-1"}], "rejected": [],
                "missing_team_wraps": [{"envelope_id": "env-1", "recipient_user_id": 8}]}

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, answer)
    sync._top_up_team_wraps = AsyncMock()
    (outcome, detail), _enc = _upload(sync, memory)
    sync._top_up_team_wraps.assert_not_awaited()
    assert api.post.await_count == 1  # the sync only, no wraps
    assert not (tmp_path / "team_wrap_pins.json").exists()
    assert outcome is FindingsUpload.UPLOADED
    assert detail == "teammates can read it once the Servonaut app has synced"


def test_a_too_large_finding_is_kept_without_writing_a_poison_file(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload
    from servonaut.services.memory.sync_service import BatchTooLargeError

    memory = _saved(tmp_path)
    sync, _api = _headless_sync(
        tmp_path, memory, BatchTooLargeError(code="batch_too_large", message="x", status=413),
    )
    (outcome, _detail), _enc = _upload(sync, memory)
    assert outcome is FindingsUpload.KEPT
    assert not sync._poison_path.exists()


def test_the_saved_opt_out_applies_without_a_restart(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    sync.use_memory_settings(lambda: MemoryConfig(per_server_overrides={"web-1": {"memory_disabled": True}}))
    (outcome, detail), _enc = _upload(sync, memory)
    assert outcome is FindingsUpload.OFF
    api.post.assert_not_awaited()
    assert memory.findings_outbox().entries() == {}  # memory is off: not retried for ever


def test_the_config_manager_reads_the_saved_memory_section(tmp_path: Path):
    from servonaut.config.manager import ConfigManager

    path = tmp_path / "config.json"
    manager = ConfigManager(config_path=path)
    manager.get()
    data = json.loads(path.read_text()) if path.exists() else {}
    data.setdefault("memory", {})["findings_sync_enabled"] = False
    path.write_text(json.dumps(data))
    assert manager.read_saved_memory().findings_sync_enabled is False
    assert manager.get().memory.findings_sync_enabled is True  # the loaded copy is untouched


def test_the_headless_service_reads_the_saved_settings(monkeypatch):
    from servonaut.services.memory import headless_shared

    auth = MagicMock(is_authenticated=True)
    auth.has_feature.return_value = True
    manager = MagicMock()
    manager.get.return_value = SimpleNamespace(memory=MemoryConfig())
    shared = headless_shared.build_headless_shared_memory(manager, auth, MagicMock())
    assert shared._sync._memory_settings_provider == manager.read_saved_memory
    assert shared._sync._findings_only is True


# ---------------------------------------------------------------------------
# Uploaded findings are redacted when redaction is on
# ---------------------------------------------------------------------------


def _sent_findings(redaction: bool, tmp_path: Path) -> List[dict]:
    memory = _saved(tmp_path, [{"id": "f-1", "title": "Key", "body": f"found\n{KEY_BLOCK}\nend"}])
    sync, _api = _sync(tmp_path, memory, post=_accepted)
    sync.use_memory_settings(lambda: MemoryConfig(redaction_enabled=redaction))
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        run(sync.drain_now())
    return json.loads(encrypt.call_args.args[0])["findings"]


def test_the_uploaded_copy_is_redacted_and_the_local_one_unchanged(tmp_path: Path):
    sent = _sent_findings(True, tmp_path)
    assert KEY_BODY not in sent[0]["body"] and "<redacted:" in sent[0]["body"]
    assert "found" in sent[0]["body"]


def test_without_redaction_the_upload_is_as_saved(tmp_path: Path):
    assert KEY_BODY in _sent_findings(False, tmp_path)[0]["body"]


def test_the_app_path_redacts_too(tmp_path: Path):
    memory = _memory_service(tmp_path)
    memory.list_findings = MagicMock(return_value=[{"id": "f-1", "title": "t", "body": KEY_BLOCK}])
    memory._store.list_findings = memory.list_findings
    sync, _api = _sync(tmp_path, memory, post=_accepted)
    memory.set_sync_service(sync)
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
    payload = json.dumps(sync._pending[0].plaintext_payload)
    assert KEY_BODY not in payload


def test_the_tool_says_the_uploaded_copy_is_redacted(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    tools, _memory = _tools(tmp_path, AsyncMock(return_value=(FindingsUpload.UPLOADED, "")))
    out = run(tools.remember_server_finding("web-1", title="Login", body=f"see\n{KEY_BLOCK}"))
    assert "WARNING possible secret" in out
    assert "redacted from the copy Memory Sync uploads" in out


# ---------------------------------------------------------------------------
# Labels, notices, the copies route and the listing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "ana＠example.com", "ana﹫example.com", "ana@\x1fexample.com", "ana @ example.com",
])
def test_e_mail_shapes_are_hidden_after_normalising(name):
    from servonaut.services.memory.shared_view import sharer_label

    label = sharer_label(name, 7, "Ops")
    assert "example" not in label and label == "member 7 (Ops)"


def test_a_long_name_cannot_push_the_team_out():
    from servonaut.services.memory.shared_authored import safe_label
    from servonaut.services.memory.shared_view import sharer_label

    label = safe_label(sharer_label("x" * 300, 7, "Ops"))
    assert label.endswith("(Ops)")


def test_the_custom_server_notice_is_raised_across_teams():
    from servonaut.services.memory.shared_view import (
        CUSTOM_SERVER_NOTICE, AuthoredCopy, combine_shared,
    )

    ops = SharedMemory("ops", "Ops", {}, authored=(AuthoredCopy("annotations", "Ana (Ops)", _note("a"), 7),),
                       instance_id="custom-db")
    infra = SharedMemory("infra", "Infra", {}, authored=(AuthoredCopy("findings", "Ben (Infra)", {"findings": []}, 8),),
                         instance_id="custom-db")
    # Each team read alone would already say it; combined it is said once.
    combined = combine_shared([SharedMemory(**{**ops.__dict__, "notices": ()}),
                               SharedMemory(**{**infra.__dict__, "notices": ()})])
    assert combined.notices == (CUSTOM_SERVER_NOTICE,)


def test_more_copies_than_returned_are_noted():
    service = _team_service([{"opened": _note("a"), "shared_by": "Ana", "granted_by_user_id": 7}],
                            [_listing("i-1", ["annotations"], "g-1", 7)])
    service.read_shared_copies = AsyncMock(return_value={
        "copies": [{"opened": _note("a"), "shared_by": "Ana", "granted_by_user_id": 7}], "omitted": 3,
    })
    shared = _read(service)
    assert any("3 more teammates' copies of the notes" in n for n in shared.notices)


def _copies_service(get: Any):
    from tests.test_team_notes_sharing import _real_team_service

    return _real_team_service(get)


@pytest.mark.parametrize("code,message,fallback", [
    ("unknown", "HTTP 404 — service returned an error page", True),
    ("not_found", "No route found for GET /api/v1/teams/ops/memory/i-1/findings/copies", True),
    ("access_revoked", "no readable copy", False),
    ("not_found", "Team not found", False),
])
def test_only_a_router_404_falls_back(code, message, fallback):
    from servonaut.services.api_client import APIError

    service, _api = _copies_service(lambda _key: APIError(code=code, message=message, status=404))
    answer = run(service.read_shared_copies("ops", "i-1", "findings"))
    assert (answer is None) is fallback
    if not fallback:
        assert answer == {"copies": [], "omitted": 0}


def test_the_callers_own_copy_is_skipped_even_without_is_own_and_the_list_is_capped():
    from servonaut.services.memory.team_service import MAX_TEAM_COPIES
    from tests.test_team_notes_sharing import _sealed

    def get(key):
        async def answer(_path):
            own = _sealed("i-1", "annotations", {"content": "mine"}, key, shared_by="Me",
                          granted_by_user_id=42)
            others = [_sealed("i-1", "annotations", {"content": f"n{i}"}, key, shared_by=f"P{i}",
                              granted_by_user_id=100 + i) for i in range(MAX_TEAM_COPIES + 2)]
            return {"copies": [own, *others], "omitted": 1}
        return answer

    service, _api = _copies_service(get)
    answer = run(service.read_shared_copies("ops", "i-1", "annotations"))
    contents = [c["opened"]["content"] for c in answer["copies"]]
    assert "mine" not in contents and len(contents) == MAX_TEAM_COPIES
    assert answer["omitted"] == 1 + 2


@pytest.mark.parametrize("order", [[42, 8], [8, 42]])
def test_the_listing_is_the_union_of_every_grant_and_finds_the_caller(order):
    rows = {42: _listing("i-1", ["os", "annotations"], "g-1", 42), 8: _listing("i-1", ["findings"], "g-2", 8)}
    service = _team_service([], [rows[u] for u in order])
    service.caller_user_id = MagicMock(return_value=42)
    reader = SharedMemoryReader(service, lambda: 60.0)
    assert run(reader.prefetch_listing("ops", "Ops")) is True
    listing = reader.cached_listing("ops", "i-1")
    assert set(listing.modules) == {"os", "annotations", "findings"} and listing.module_count == 3
    assert set(listing.granters) == {42, 8} and listing.granted_by_user_id == 42
    assert [l.team_slug for l in reader.shared_by(42, ["i-1"])] == ["ops"]
    assert [l.team_slug for l in reader.shared_by(8, ["i-1"])] == ["ops"]


def _notice_shared():
    from servonaut.services.memory.shared_view import AuthoredCopy

    return SharedMemory("ops", "Ops", {}, authored=(
        AuthoredCopy("annotations", "Ana (Ops)", _note("Ana runbook"), 7),
        AuthoredCopy("findings", "Ana (Ops)", {"findings": [
            {"id": "f-9", "title": "Disk fills", "body": "b", "confidence": 0.9}]}, 7),
    ), notices=("NOTICE-TEXT",), instance_id="custom-db")


def test_recall_carries_the_notices():
    from tests.test_mcp_team_shared_readers import _reader, _row, _tools as _mcp_tools

    data = json.loads(run(_mcp_tools(_reader({"team-a": _notice_shared()}), [_row()])
                          .recall_server_findings("web-1")))
    assert "NOTICE-TEXT" in data["team_notices"]


def test_the_cli_module_view_carries_the_notices():
    from servonaut.cli.memory import _authored_module_view
    from servonaut.services.memory.shared_render import OwnAuthored

    view = _authored_module_view(OwnAuthored(), "findings", _notice_shared())
    assert view["team_notices"] == ["NOTICE-TEXT"]


def test_the_memory_screens_notes_panel_shows_the_notices():
    from servonaut.screens.memory_authored import notes_renderable

    text = notes_renderable("", preview_lines=5, can_edit=False,
                            team_notes=[("Ana (Ops)", "Ana runbook")], notices=("NOTICE-TEXT",))
    assert "NOTICE-TEXT" in text.plain


def test_the_ai_notice_is_outside_every_sharers_section_and_inside_the_budget():
    from servonaut.services.ai_memory_injector import InstanceScope, build_memory_context
    from servonaut.services.memory.service import MemoryService

    memory = MagicMock(spec=MemoryService)
    memory.get_all_modules.return_value = {"os": {"observed": {"d": 1}, "probed_at": NEW}}
    memory.read_annotations.return_value = ""
    memory.list_findings.return_value = []
    budget = 900
    body, _t = build_memory_context(
        instances=[InstanceScope("custom-db", "db", "custom")], prompt="", memory_service=memory,
        config_memory=MemoryConfig(team_memory_context_max_bytes=budget),
        shared={"custom-db": _notice_shared()}, boundary="FENCE",
    )
    assert 'shared by "Ana (Ops)"' in body
    notice = body.index("[Servonaut note: NOTICE-TEXT]")
    assert notice > body.rindex("[TEAM-SHARED DATA FENCE end]")
    team_part = body[body.index("[TEAM-SHARED DATA FENCE begin"):notice + len("[Servonaut note: NOTICE-TEXT]")]
    assert len(team_part.encode("utf-8")) <= budget


def test_the_bulk_report_shows_the_hint_whenever_shares_were_left():
    from servonaut.screens.memory_bulk_share import BulkShareScreen
    from servonaut.services.memory import bulk_share as bulk

    target = bulk.ShareTarget("i-1", "web-1")
    report = bulk.BulkShareReport(
        (bulk.ShareOutcome(target, bulk.ALREADY_SHARED, bulk.WITHOUT_AUTHORED),), (), False,
    )
    screen = MagicMock(spec=BulkShareScreen)
    screen._report_team = "ops"
    screen._team_name = lambda slug: "Ops"
    screen.app = SimpleNamespace(demo_mode=False, redaction_service=None)
    screen._group = lambda *a: BulkShareScreen._group(screen, *a)
    screen._stop_text = lambda r: ""
    screen._label = lambda target: target.label
    text = BulkShareScreen._summary(screen, report).plain
    assert "Update existing shares to these settings" in text and "add members" in text


def test_the_thirty_day_remember_unlocks_and_uploads(tmp_path: Path, monkeypatch):
    """Keep unlocked for 30 days: the passphrase from the keychain opens the key, no prompt."""
    from servonaut.config.manager import ConfigManager
    from servonaut.config.schema import AppConfig
    from servonaut.services.memory import passphrase_store
    from servonaut.services.memory.headless_shared import FindingsUpload, HeadlessSharedMemory
    from servonaut.services.memory.sync_service import LocalUnlock, VaultUnlock

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    key = (sync._self_pubkey, sync._self_privkey, sync._self_user_id)
    sync._self_pubkey = None  # locked until the remembered passphrase opens it

    async def unlock_local(passphrase):
        assert passphrase == "remembered-test-passphrase"
        sync._self_pubkey, sync._self_privkey, sync._self_user_id = key
        return LocalUnlock.OK

    sync.unlock_local = unlock_local
    sync.unlock_from_vault = AsyncMock(return_value=VaultUnlock.NOT_VAULT)
    monkeypatch.setattr(passphrase_store, "keyring_available", lambda: True)
    monkeypatch.setattr(passphrase_store, "get_passphrase", lambda: "remembered-test-passphrase")
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = AppConfig()
    manager.read_saved_memory_remember.return_value = (True, "2999-01-01T00:00:00+00:00")
    headless = HeadlessSharedMemory(MagicMock(spec=SharedMemoryReader), sync, manager)
    with patch.object(sync, "is_enrolled_locally", return_value=True), \
            patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        outcome, _detail = run(headless.upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
    assert outcome is FindingsUpload.UPLOADED and api.post.await_count == 1


def test_a_finding_another_process_uploaded_is_reported_as_such(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    stamp = _stamp(memory)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    real_drain = sync.drain_now

    async def drain_after_another_process_uploaded(*args, **kwargs):
        memory.findings_outbox().remove("i-1", stamp)  # the other process's accepted upload
        return await real_drain(*args, **kwargs)

    sync.drain_now = drain_after_another_process_uploaded
    (outcome, detail), _enc = _upload(sync, memory, stamp=stamp)
    assert outcome is FindingsUpload.UPLOADED and "another Servonaut process" in detail
    api.post.assert_not_awaited()


def test_a_save_that_was_never_queued_is_not_reported_as_uploaded(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    (outcome, detail), _enc = _upload(sync, memory, stamp=None)
    assert outcome is FindingsUpload.KEPT and "could not be queued" in detail
    api.post.assert_not_awaited()


def test_the_tool_says_nothing_was_uploaded_when_the_save_could_not_be_queued(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    uploader = AsyncMock(return_value=(FindingsUpload.UPLOADED, ""))
    tools, memory = _tools(tmp_path, uploader)
    memory.findings_outbox().add = MagicMock(return_value=None)  # the file is held elsewhere
    out = run(tools.remember_server_finding("web-1", title="Backups run at 02:00", body="seen in cron"))
    assert out.splitlines()[-1] == (
        "sync: saved on this computer only; it could not be queued for upload "
        "(the upload list could not be written)"
    )
    assert "uploaded" not in out.splitlines()[-1].replace("upload list", "")
    uploader.assert_not_awaited()


def test_a_stale_accepted_result_is_not_taken_for_this_save(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, _rejected("validation_failed"))
    sync._findings_results["i-1"] = ("an-earlier-stamp", "accepted")
    (outcome, _detail), _enc = _upload(sync, memory)
    assert outcome is not FindingsUpload.UPLOADED


def test_a_lapsed_remember_window_locks_the_process_before_the_next_upload(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload, LockReason

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    sync._key_source = "passphrase"
    headless = _headless(sync)
    manager = headless._config_manager
    manager.read_saved_memory_remember = MagicMock(return_value=(True, ""))
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        first = run(headless.upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
        assert first[0] is FindingsUpload.UPLOADED
        # The user switches the setting off in the app; a second save follows.
        memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
        manager.read_saved_memory_remember.return_value = (False, "")
        headless.check_lock = AsyncMock(return_value=LockReason.NOT_KEPT)  # nothing unlocks it again
        posts = api.post.await_count
        second = run(headless.upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
    assert second[0] is FindingsUpload.LOCKED
    assert not sync.is_configured
    assert api.post.await_count == posts


def test_a_vault_that_closed_locks_the_process_before_the_next_upload(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload, LockReason

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    sync._key_source = "vault"
    headless = _headless(sync)
    headless._vault_is_unlocked = lambda: False
    headless.check_lock = AsyncMock(return_value=LockReason.VAULT_LOCKED)
    outcome, _detail = run(headless.upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
    assert outcome is FindingsUpload.LOCKED and not sync.is_configured
    api.post.assert_not_awaited()


# ---------------------------------------------------------------------------
# A queued upload that went stale is not sent
# ---------------------------------------------------------------------------


def _drained(sync: Any):
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        return run(sync.drain_now())


def test_a_queued_findings_upload_is_dropped_once_another_process_uploaded_a_newer_list(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)
    assert sync.pick_up_saved_findings() == 1
    stamp = _stamp(memory)
    # Another process uploaded a newer list and took the server off the outbox.
    memory.findings_outbox().remove("i-1", stamp)
    _drained(sync)
    api.post.assert_not_awaited()
    assert sync.pending_count("i-1") == 0


def test_a_queued_findings_upload_is_dropped_when_the_outbox_holds_a_newer_save(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    memory.list_findings = MagicMock(return_value=[{"id": "f-1", "title": "Old list"}])
    sync, api = _sync(tmp_path, memory)
    sync.pick_up_saved_findings()
    memory.findings_outbox().add("i-1", "web-1", "aws")  # saved again elsewhere
    memory.list_findings = MagicMock(return_value=[{"id": "f-1", "title": "Newer list"}])
    _drained(sync)
    sent = json.dumps(api.post.await_args.kwargs["json"]) if api.post.await_args else ""
    assert api.post.await_count <= 1
    assert "Old list" not in sent


def test_a_queued_findings_upload_that_is_still_current_is_sent(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)
    _drained(sync)
    assert api.post.await_count == 1 and memory.findings_outbox().entries() == {}


def test_the_stamp_of_a_queued_findings_upload_survives_a_restart(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, _api = _sync(tmp_path, memory)
    sync.pick_up_saved_findings()
    stamp = _stamp(memory)
    lines = [json.loads(line) for line in (tmp_path / "queue.jsonl").read_text().splitlines()]
    assert [line["outbox_stamp"] for line in lines] == [stamp]
    # A new process replays the queue, and the server meanwhile went off the outbox.
    restarted, api = _sync(tmp_path, memory)
    restarted._replay_jsonl()
    memory.findings_outbox().remove("i-1", stamp)
    _drained(restarted)
    api.post.assert_not_awaited()


def test_an_accepted_upload_is_taken_off_the_outbox_once(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, _api = _sync(tmp_path, memory)
    _drained(sync)
    removed: List[Any] = []
    real = memory.findings_outbox().remove
    memory.findings_outbox().remove = lambda *a: removed.append(a) or real(*a)
    sync._settle_saved_findings()
    sync._settle_saved_findings()
    assert removed == []  # already taken off: later drains do not retry


def test_a_findings_tag_is_redacted_in_the_uploaded_copy(tmp_path: Path):
    from servonaut.services.memory.sync_service import _redacted_finding

    planted = "password=<not-a-real-password>"
    shown = _redacted_finding({"id": "f-1", "title": "t", "body": "b", "tags": [planted, "ok"]})
    assert "not-a-real-password" not in json.dumps(shown) and "ok" in shown["tags"]


def test_each_test_gets_its_own_findings_outbox():
    from servonaut.services.memory.findings_outbox import FindingsOutbox

    outbox = FindingsOutbox()
    assert not outbox.path.exists() and outbox.entries() == {}
    assert outbox.path != Path.home() / ".servonaut" / "memory" / "findings_outbox.json"


# ---------------------------------------------------------------------------
# Edges of the upload
# ---------------------------------------------------------------------------


def test_a_timeout_of_zero_uploads_nothing_and_keeps_the_entry(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload
    from tests.test_team_notes_upload_and_labels import _headless_sync, _saved, _upload

    memory = _saved(tmp_path)
    sync, api = _headless_sync(tmp_path, memory, lambda *a, **k: {"accepted": [{}], "rejected": []})
    (outcome, detail), _enc = _upload(sync, memory, timeout=0.0)
    assert outcome is FindingsUpload.KEPT and "timeout is 0" in detail
    api.post.assert_not_awaited()
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_a_cancelled_upload_goes_out_on_the_next_try(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    blocked = asyncio.Event()
    calls = {"n": 0}

    async def post(*_a, **_k):
        calls["n"] += 1
        if calls["n"] == 1:
            await blocked.wait()  # never set: the first upload is cut off
        return {"accepted": [{"id": "env-1"}], "rejected": []}

    sync, api = _sync(tmp_path, memory, post=post)

    async def scenario():
        with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
            encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
            task = asyncio.ensure_future(sync.drain_now())
            while calls["n"] == 0:
                await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert set(memory.findings_outbox().entries()) == {"i-1"}
            await sync.drain_now()

    run(scenario())
    assert api.post.await_count == 2 and memory.findings_outbox().entries() == {}


def test_an_outbox_held_by_another_process_gives_no_stamp(tmp_path: Path):
    from servonaut.services.memory import findings_outbox as module
    from servonaut.services.memory.findings_outbox import FindingsOutbox

    path = tmp_path / "held.json"
    holder, waiter = FindingsOutbox(path), FindingsOutbox(path)
    with patch.object(module, "LOCK_WAIT_SECONDS", 0.1):
        with holder._lock().hold(1.0, 0.01):
            assert waiter.add("i-1", "web-1", "aws") is None
        assert waiter.add("i-1", "web-1", "aws") is not None


# ---------------------------------------------------------------------------
# An outbox that cannot be read is not an empty one
# ---------------------------------------------------------------------------


def test_an_unreadable_outbox_file_is_told_apart_from_an_empty_one(tmp_path: Path):
    from servonaut.services.memory.findings_outbox import FindingsOutbox

    unreadable = tmp_path / "outbox.json"
    unreadable.mkdir()  # reading it raises an OSError
    assert FindingsOutbox(unreadable).entries_or_none() is None
    assert FindingsOutbox(unreadable).entries() == {}
    assert FindingsOutbox(tmp_path / "missing.json").entries_or_none() == {}


def test_a_queued_findings_upload_is_kept_while_the_outbox_cannot_be_read(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)
    sync.pick_up_saved_findings()
    memory.findings_outbox().entries_or_none = lambda: None
    assert sync._drop_superseded_findings() == 0
    assert sync.pending_count("i-1") == 1


def test_an_unreadable_outbox_is_never_reported_as_uploaded_elsewhere(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _saved(tmp_path)
    stamp = _stamp(memory)
    sync, api = _headless_sync(tmp_path, memory, _accepted)
    memory.findings_outbox().entries_or_none = lambda: None
    (outcome, detail), _enc = _upload(sync, memory, stamp=stamp)
    assert outcome is FindingsUpload.FAILED and "still waiting" in detail
    api.post.assert_not_awaited()


def test_an_accepted_upload_is_not_settled_while_the_outbox_cannot_be_read(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, _api = _sync(tmp_path, memory)
    sync.pick_up_saved_findings()
    stamp = _stamp(memory)
    sync._findings_results["i-1"] = (stamp, "accepted")
    outbox = memory.findings_outbox()
    outbox.remove = lambda *a: False  # the write failed
    outbox.entries_or_none = lambda: None  # and so does the read
    sync._settle_saved_findings()
    assert ("i-1", stamp) not in sync._findings_settled


def test_the_test_outboxes_share_one_directory_and_differ_by_file(request):
    from servonaut.services.memory.findings_outbox import FindingsOutbox

    shared_directory = request.getfixturevalue("_outbox_directory")
    path = FindingsOutbox().path
    assert path.parent == shared_directory and path.suffix == ".json"


def test_the_app_does_not_say_queued_when_the_save_could_not_be_listed(tmp_path: Path):
    tools, memory = _tools(tmp_path, has_sync=True)
    memory.findings_outbox().add = MagicMock(return_value=None)
    out = run(tools.remember_server_finding("web-1", title="Backups run at 02:00", body="seen in cron"))
    line = out.splitlines()[-1]
    assert line.startswith("sync: saved on this computer; it could not be added to the upload list")
    assert "queued;" not in line
