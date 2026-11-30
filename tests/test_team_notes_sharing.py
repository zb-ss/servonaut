"""Team notes and findings: written by people and agents, shared, read per person.

* Findings saved where Memory Sync cannot upload them (locked, or a process
  without an app) are noted in the findings outbox and uploaded by the next
  process that drains Memory Sync; the standalone MCP server uploads them
  with the unlock the user already gave, and says what happened.
* Shares tick notes and findings by default; an existing share is never
  widened silently, it is offered.
* Every sharer's copy of notes and findings is read, labelled with the person
  and team; probed modules keep the single newest read.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from servonaut.config.manager import ConfigManager
from servonaut.config.schema import AppConfig, MemoryConfig
from servonaut.services.memory.findings_outbox import FindingsOutbox
from servonaut.services.memory.shared_view import (
    CUSTOM_SERVER_NOTICE,
    SharedMemory,
    SharedMemoryReader,
    authored_copies,
    sharer_label,
)

NEW = "2026-10-20T08:00:00+00:00"


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# The findings outbox
# ---------------------------------------------------------------------------


def test_the_outbox_keeps_servers_until_their_stamp_is_taken_off(tmp_path: Path):
    outbox = FindingsOutbox(tmp_path / "outbox.json")
    assert outbox.add("i-1", "web-1", "aws")
    stamp = outbox.entries()["i-1"]["stamp"]
    assert outbox.add("i-1", "web-1", "aws")  # saved again meanwhile: a new stamp
    assert outbox.remove("i-1", stamp) is False and "i-1" in outbox.entries()
    assert outbox.remove("i-1", outbox.entries()["i-1"]["stamp"]) is True
    assert outbox.entries() == {}


def test_the_outbox_holds_no_finding_text(tmp_path: Path):
    outbox = FindingsOutbox(tmp_path / "outbox.json")
    outbox.add("i-1", "web-1", "aws")
    assert set(json.loads((tmp_path / "outbox.json").read_text())["servers"]["i-1"]) == {
        "name", "provider", "stamp",
    }


def test_an_unreadable_outbox_reads_as_empty(tmp_path: Path):
    path = tmp_path / "outbox.json"
    path.write_text("not json")
    assert FindingsOutbox(path).entries() == {}


def _memory_service(tmp_path: Path):
    from servonaut.services.memory.redaction import noop_redactor
    from servonaut.services.memory.service import MemoryService
    from servonaut.services.memory.store import MemoryStore

    memory = MemoryService(store=MemoryStore(root=tmp_path / "store", redactor=noop_redactor),
                           config=MemoryConfig(), probers=[])
    memory.set_findings_outbox(FindingsOutbox(tmp_path / "outbox.json"))
    return memory


def test_saving_a_finding_notes_the_server_even_without_a_sync_service(tmp_path: Path):
    memory = _memory_service(tmp_path)
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_a_server_with_memory_off_is_not_noted(tmp_path: Path):
    memory = _memory_service(tmp_path)
    memory.is_memory_disabled = lambda instance_id, name="": True
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
    assert memory.findings_outbox().entries() == {}


# ---------------------------------------------------------------------------
# The sync service uploads what was saved elsewhere, then takes it off
# ---------------------------------------------------------------------------


def _sync(tmp_path: Path, memory: Any, post: Any = None):
    from servonaut.services.api_client import APIClient
    from servonaut.services.auth_service import AuthService
    from servonaut.services.memory.rate_limiter import RateLimiter
    from servonaut.services.memory.sync_service import MemorySyncService

    api = MagicMock(spec=APIClient)
    api.post = AsyncMock(side_effect=post) if post is not None else AsyncMock(
        return_value={"accepted": [{"id": "env-1"}], "rejected": []},
    )
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = AppConfig()
    sync = MemorySyncService(
        api_client=api, crypto=MagicMock(), memory_service=memory, config_manager=manager,
        auth_service=MagicMock(spec=AuthService), rate_limiter=RateLimiter(),
    )
    sync._queue_path = tmp_path / "queue.jsonl"
    sync._self_pubkey, sync._self_privkey, sync._self_user_id = b"\x00" * 32, b"\x01" * 32, 42
    return sync, api


def _stamp(memory: Any, instance_id: str = "i-1") -> Any:
    """The outbox stamp the last save of *instance_id* was noted under."""
    return memory.findings_outbox().entries().get(instance_id, {}).get("stamp")


def _with_a_finding(tmp_path: Path):
    memory = _memory_service(tmp_path)
    memory.list_findings = MagicMock(return_value=[{"id": "f-1", "title": "Backups run at 02:00"}])
    memory.enqueue_findings_for({"id": "i-1", "name": "web-1", "provider": "aws"})
    return memory


def test_a_drain_uploads_saved_findings_and_takes_them_off(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        run(sync.drain_now())
    sent = api.post.await_args.kwargs["json"]["envelopes"]
    assert [(e["instance_id"], e["module"]) for e in sent] == [("i-1", "findings")]
    assert memory.findings_outbox().entries() == {}


def test_a_failed_upload_keeps_the_server_in_the_outbox(tmp_path: Path):
    from servonaut.services.api_client import APIError

    memory = _with_a_finding(tmp_path)
    sync, _api = _sync(tmp_path, memory, post=APIError(code="server_error", message="x", status=500))
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        run(sync.drain_now())
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_a_locked_sync_service_picks_up_nothing(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, _api = _sync(tmp_path, memory)
    sync._self_pubkey = None  # locked
    assert sync.pick_up_saved_findings() == 0
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_a_finding_saved_during_the_upload_stays_for_the_next_one(tmp_path: Path):
    memory = _with_a_finding(tmp_path)

    async def post(*_a, **_k):
        memory.findings_outbox().add("i-1", "web-1", "aws")  # saved again meanwhile
        return {"accepted": [{"id": "env-1"}], "rejected": []}

    sync, _api = _sync(tmp_path, memory, post=post)
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        run(sync.drain_now())
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_a_process_without_an_app_writes_no_queue_file(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, _api = _sync(tmp_path, memory)
    sync.restrict_to_findings_uploads()
    sync.pick_up_saved_findings()
    assert sync.pending_count("i-1") == 1
    assert not (tmp_path / "queue.jsonl").exists()


def test_the_background_loop_picks_up_findings_saved_elsewhere(tmp_path: Path):
    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)

    async def scenario():
        sleeps = {"n": 0}
        real_sleep = asyncio.sleep

        async def one_round(_seconds):
            sleeps["n"] += 1
            if sleeps["n"] > 1:
                sync.stop()
            await real_sleep(0)

        with patch("servonaut.services.memory.sync_service.asyncio.sleep", one_round), \
                patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
            encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
            await sync.start_background_loop(interval_s=60)

    run(scenario())
    assert api.post.await_count == 1
    assert memory.findings_outbox().entries() == {}


# ---------------------------------------------------------------------------
# The standalone MCP server uploads with the remembered unlock
# ---------------------------------------------------------------------------


def _headless(sync: Any, locked: Any = None):
    from servonaut.services.memory.headless_shared import HeadlessSharedMemory

    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = AppConfig()
    headless = HeadlessSharedMemory(MagicMock(spec=SharedMemoryReader), sync, manager)
    headless.check_lock = AsyncMock(return_value=locked)
    return headless


def test_unlocked_it_uploads_and_says_so(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)
    sync.restrict_to_findings_uploads()
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        outcome, _detail = run(_headless(sync).upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
    assert outcome is FindingsUpload.UPLOADED
    assert api.post.await_count == 1 and memory.findings_outbox().entries() == {}


@pytest.mark.parametrize("reason", ["not_kept", "vault_locked", "not_set_up"])
def test_locked_it_keeps_the_finding_and_never_unlocks_otherwise(tmp_path: Path, reason):
    from servonaut.services.memory.headless_shared import FindingsUpload, LockReason

    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)
    outcome, detail = run(_headless(sync, LockReason(reason)).upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
    assert outcome is FindingsUpload.LOCKED
    assert "Saved on this computer only for now" in detail and "uploaded the next time" in detail
    api.post.assert_not_awaited()
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_the_real_unlock_check_never_asks_for_a_passphrase(tmp_path: Path):
    """No vault key and no remembered passphrase: locked, nothing derived or asked."""
    from servonaut.services.memory.headless_shared import FindingsUpload, HeadlessSharedMemory
    from servonaut.services.memory.sync_service import VaultUnlock

    memory = _with_a_finding(tmp_path)
    sync, api = _sync(tmp_path, memory)
    sync._self_pubkey = None  # locked in this process
    sync.unlock_from_vault = AsyncMock(return_value=VaultUnlock.NOT_VAULT)
    sync.unlock_local = AsyncMock()
    manager = MagicMock(spec=ConfigManager)
    manager.get.return_value = AppConfig()
    manager.read_saved_memory_remember.return_value = (False, "")
    headless = HeadlessSharedMemory(MagicMock(spec=SharedMemoryReader), sync, manager)
    with patch.object(sync, "is_enrolled_locally", return_value=True):
        outcome, detail = run(headless.upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
    assert outcome is FindingsUpload.LOCKED and "Keep unlocked for 30 days" in detail
    sync.unlock_local.assert_not_awaited()
    api.post.assert_not_awaited()


def test_a_failed_upload_is_reported_and_kept(tmp_path: Path):
    from servonaut.services.api_client import APIError
    from servonaut.services.memory.headless_shared import FindingsUpload

    memory = _with_a_finding(tmp_path)
    sync, _api = _sync(tmp_path, memory, post=APIError(code="server_error", message="down", status=500))
    with patch("servonaut.services.memory.sync_service.encrypt_envelope") as encrypt:
        encrypt.return_value = MagicMock(to_dict=lambda: {"dek_wraps": []})
        outcome, detail = run(_headless(sync).upload_saved_findings(memory, "i-1", timeout=5, stamp=_stamp(memory)))
    assert outcome is FindingsUpload.FAILED and detail == (
        "the service could not be reached or answered with an error"
    )
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def _tools(tmp_path: Path, uploader: Any = None, has_sync: bool = False):
    from tests.test_memory_mcp_tools import _make_tools

    memory = _memory_service(tmp_path)
    memory.has_sync_service = lambda: has_sync
    tools = _make_tools(memory_service=memory, instance_to_find={"id": "i-1", "name": "web-1",
                                                               "provider": "aws"})
    tools._config_manager.get.return_value = AppConfig()
    if uploader is not None:
        tools.set_findings_uploader(uploader)
    return tools, memory


@pytest.mark.parametrize("outcome,detail,expected", [
    ("uploaded", "", "sync: uploaded to Memory Sync"),
    ("locked", "Saved on this computer only for now. x", "sync: Saved on this computer only for now. x"),
    ("failed", "the service asked to slow down",
     "sync: saved on this computer; the upload did not go through (the service asked to slow "
     "down); it is retried later"),
    ("kept", "the server is not registered with Memory Sync yet",
     "sync: saved on this computer; not uploaded here (the server is not registered with Memory "
     "Sync yet); the Servonaut app uploads it when Memory Sync runs there with automatic sync "
     "on, or when you press Sync all local memory"),
    ("off", "findings sync is off (memory.findings_sync_enabled)",
     "sync: saved on this computer only; not uploaded (findings sync is off "
     "(memory.findings_sync_enabled))"),
])
def test_the_tool_result_says_what_became_of_the_upload(tmp_path: Path, outcome, detail, expected):
    from servonaut.services.memory.headless_shared import FindingsUpload

    uploader = AsyncMock(return_value=(FindingsUpload(outcome), detail))
    tools, memory = _tools(tmp_path, uploader)
    out = run(tools.remember_server_finding("web-1", title="Backups run at 02:00", body="seen in cron"))
    assert out.startswith("finding_id:") and out.splitlines()[-1] == expected
    uploader.assert_awaited_once()
    assert uploader.await_args.args[0] is memory


@pytest.mark.parametrize("has_sync,expected", [
    (True, "sync: queued; it is uploaded on the next automatic sync (when that is on) or when "
           "you press Sync all local memory in the Servonaut app"),
    (False, "sync: saved on this computer only; Memory Sync is not set up here (it needs a "
            "sign-in on a plan that includes it)"),
])
def test_without_an_uploader_the_result_says_where_it_waits(tmp_path: Path, has_sync, expected):
    tools, memory = _tools(tmp_path, has_sync=has_sync)
    out = run(tools.remember_server_finding("web-1", title="Backups run at 02:00", body="seen in cron"))
    assert out.splitlines()[-1] == expected
    assert set(memory.findings_outbox().entries()) == {"i-1"}


def test_the_mcp_server_wires_the_uploader(monkeypatch):
    from servonaut.mcp import server

    shared = MagicMock()
    monkeypatch.setattr(
        "servonaut.services.memory.headless_shared.build_headless_shared_memory",
        lambda *a, **k: shared,
    )
    tools = MagicMock()
    auth = MagicMock(is_authenticated=True)
    server._wire_headless_shared_memory(tools, MagicMock(), auth)
    tools.set_findings_uploader.assert_called_once_with(shared.upload_saved_findings)


def test_the_tool_description_says_what_happens():
    from servonaut.mcp.tool_schemas import TOOL_SCHEMAS

    text = TOOL_SCHEMAS["remember_server_finding"]["description"]
    for phrase in ("saved on this computer at once", "never prompts", "stays on this computer",
                   "sync line", "findings included"):
        assert phrase in text
    assert "{finding_id, instance_id" not in text  # the old, wrong return shape


# ---------------------------------------------------------------------------
# Shares tick notes and findings; an existing share is offered, not widened
# ---------------------------------------------------------------------------


def test_notes_and_findings_are_ticked_by_default():
    from servonaut.screens.memory_share import _module_options

    ticked = {value for _label, value, selected in _module_options() if selected}
    assert {"annotations", "findings"} <= ticked


def test_missing_authored_names_what_a_share_leaves_out():
    from servonaut.services.memory.shared_view import missing_authored

    assert missing_authored(None) == []
    assert missing_authored(["os", "findings"]) == ["annotations"]
    assert missing_authored(["os"]) == ["annotations", "findings"]


def test_the_bulk_share_reports_a_share_without_notes_and_findings():
    from servonaut.services.memory import bulk_share as bulk

    grant = SimpleNamespace(modules=["os"], required_role="viewer")
    form = ["os", "annotations", "findings"]
    outcome = bulk.BulkMemoryShareService._without_request(
        _resolved_target(), grant, update_existing=False, chosen=form,
    )
    assert outcome.status == bulk.ALREADY_SHARED and outcome.reason == bulk.WITHOUT_AUTHORED
    full = SimpleNamespace(modules=None, required_role="viewer")
    assert bulk.BulkMemoryShareService._without_request(
        _resolved_target(), full, update_existing=False, chosen=form,
    ).reason == ""
    # The user unticked notes and findings in this form: nothing to advise.
    assert bulk.BulkMemoryShareService._without_request(
        _resolved_target(), grant, update_existing=False, chosen=["os"],
    ).reason == ""


def _resolved_target():
    from servonaut.services.memory import bulk_share as bulk

    target = MagicMock(spec=bulk.ShareTarget)
    target.resolved, target.memory_off, target.instance_id = True, False, "i-1"
    return target


# ---------------------------------------------------------------------------
# Every sharer's copy of notes and findings
# ---------------------------------------------------------------------------


def _listing(instance_id: str, modules: List[str], grant_id: str, sharer: int):
    grant = SimpleNamespace(instance_id=instance_id, granted_by_user_id=sharer, required_role="member",
                            id=grant_id)
    return SimpleNamespace(grant=grant, instance={"instance_id": instance_id},
                           readable_modules=modules)


def _note(text: str) -> Dict[str, Any]:
    return {"observed": {}, "declared": {}, "probed_at": NEW, "content": text}


def _team_service(copies: Any, listings: List[Any], single: Any = None):
    from servonaut.services.memory.team_service import TeamMemoryService

    service = MagicMock(spec=TeamMemoryService)
    service.list_shared_instances = AsyncMock(return_value=listings)
    service.read_shared_copies = AsyncMock(
        return_value=None if copies is None else {"copies": copies, "omitted": 0},
    )
    service.read_shared_module = AsyncMock(side_effect=single or (lambda *a: {
        "observed": {"distro": "Debian 12"}, "declared": {}, "probed_at": NEW,
    }))
    return service


def _read(service: Any, instance_id: str = "i-1") -> SharedMemory:
    reader = SharedMemoryReader(service, lambda: 60.0)
    return run(reader.read("ops", "Ops", instance_id))


def test_every_sharers_notes_are_read_and_labelled_by_person_and_team():
    copies = [
        {"opened": _note("Ana's runbook"), "shared_by": "Ana", "granted_by_user_id": 7},
        {"opened": _note("Ben's runbook"), "shared_by": "ben@example.org", "granted_by_user_id": 8},
    ]
    service = _team_service(copies, [
        _listing("i-1", ["os", "annotations"], "g-1", 7),
        _listing("i-1", ["annotations"], "g-2", 8),
    ])
    shared = _read(service)
    labels = [c.label for c in authored_copies(shared, "annotations")]
    assert labels == ["Ana (Ops)", "member 8 (Ops)"]
    assert shared.modules["os"]["observed"]["distro"] == "Debian 12"  # probed: one single read
    service.read_shared_copies.assert_awaited_once_with("ops", "i-1", "annotations")
    assert [c.args[2] for c in service.read_shared_module.await_args_list] == ["os"]
    assert shared.notices == ()  # not a custom server


def test_the_listing_is_the_union_of_every_grant():
    service = _team_service([], [
        _listing("i-1", ["os"], "g-1", 7),
        _listing("i-1", ["findings"], "g-2", 8),
    ])
    _read(service)
    service.read_shared_copies.assert_awaited_once_with("ops", "i-1", "findings")


def test_an_older_service_gives_the_single_copy_labelled_with_the_team():
    service = _team_service(None, [_listing("i-1", ["annotations"], "g-1", 7)],
                            single=lambda *a: _note("team runbook"))
    shared = _read(service)
    [copy] = authored_copies(shared, "annotations")
    assert copy.label == "Ops" and copy.data["content"] == "team runbook"


def test_any_teammates_copy_of_a_custom_server_carries_a_notice():
    copies = [{"opened": _note("one"), "shared_by": "Ana", "granted_by_user_id": 7}]
    # One teammate is enough: their custom server may be another machine.
    single = _team_service(copies, [_listing("custom-db", ["annotations"], "g-1", 7)])
    assert _read(single, "custom-db").notices == (CUSTOM_SERVER_NOTICE,)
    provider_id = _team_service(copies, [_listing("i-1", ["annotations"], "g-1", 7)])
    assert _read(provider_id, "i-1").notices == ()


@pytest.mark.parametrize("shared_by,user_id,expected", [
    ("Ana", 7, "Ana (Ops)"),
    ("", 7, "member 7 (Ops)"),
    (None, None, "Ops"),
    ("contact a@example.com now", 7, "contact (e-mail hidden) now (Ops)"),
])
def test_the_sharer_label(shared_by, user_id, expected):
    assert sharer_label(shared_by, user_id, "Ops") == expected


def _two_sharers() -> SharedMemory:
    from servonaut.services.memory.shared_view import AuthoredCopy

    return SharedMemory("ops", "Ops", {}, authored=(
        AuthoredCopy("annotations", "Ana (Ops)", _note("Ana runbook"), 7),
        AuthoredCopy("annotations", "Ben (Ops)", _note("Ben runbook"), 8),
        AuthoredCopy("findings", "Ana (Ops)", {"findings": [
            {"id": "f-1", "title": "Disk fills", "body": "b", "confidence": 0.9}]}, 7),
        AuthoredCopy("findings", "Ben (Ops)", {"findings": [
            {"id": "f-1", "title": "Disk fills", "body": "b", "confidence": 0.9}]}, 8),
    ), notices=(CUSTOM_SERVER_NOTICE,))


def test_markdown_shows_each_person_and_the_notice():
    from servonaut.services.memory.shared_render import team_section_markdown

    out = team_section_markdown(_two_sharers(), full=True)
    assert "## Notes shared by Ana (Ops) (unverified)" in out
    assert "## Notes shared by Ben (Ops) (unverified)" in out
    assert out.count("Disk fills") == 1  # same id and text: shown once
    assert f"Note: {CUSTOM_SERVER_NOTICE}" in out


def test_structured_output_carries_the_notice():
    from servonaut.services.memory.shared_render import team_authored_fields

    fields = team_authored_fields(_two_sharers())
    assert [n["shared_by"] for n in fields["team_annotations"]] == ["Ana (Ops)", "Ben (Ops)"]
    assert fields["team_notices"] == [CUSTOM_SERVER_NOTICE]


def test_the_ai_context_labels_each_person_and_carries_the_notice():
    from servonaut.services.ai_memory_injector import InstanceScope, build_memory_context
    from servonaut.services.memory.service import MemoryService

    memory = MagicMock(spec=MemoryService)
    memory.get_all_modules.return_value = {"os": {"observed": {"d": 1}, "probed_at": NEW}}
    memory.read_annotations.return_value = ""
    memory.list_findings.return_value = []
    body, _t = build_memory_context(
        instances=[InstanceScope("i-1", "web-1", "aws")], prompt="", memory_service=memory,
        config_memory=MemoryConfig(), shared={"i-1": _two_sharers()}, boundary="FENCE",
    )
    assert "Ana runbook" in body and "Ben runbook" in body
    assert 'shared by "Ana (Ops)"' in body and 'shared by "Ben (Ops)"' in body
    assert CUSTOM_SERVER_NOTICE in body


def test_the_ai_context_redacts_each_copy():
    from servonaut.services.ai_memory_injector import InstanceScope, build_memory_context
    from servonaut.services.memory.service import MemoryService
    from servonaut.services.memory.shared_view import AuthoredCopy

    team = SharedMemory("ops", "Ops", {}, authored=(
        AuthoredCopy("annotations", "Ana (Ops)", _note("login password=<team-not-a-real-password>"), 7),
    ))
    memory = MagicMock(spec=MemoryService)
    memory.get_all_modules.return_value = {}
    memory.read_annotations.return_value = ""
    memory.list_findings.return_value = []
    body, _t = build_memory_context(
        instances=[InstanceScope("i-1", "web-1", "aws")], prompt="", memory_service=memory,
        config_memory=MemoryConfig(), shared={"i-1": team}, boundary="FENCE",
    )
    assert "team-not-a-real-password" not in body


# ---------------------------------------------------------------------------
# The copies route, against real sealed envelopes
# ---------------------------------------------------------------------------


def _sealed(instance_id: str, module: str, payload: Dict[str, Any], reader_key: Any, **extra):
    import nacl.public

    from servonaut.services.memory.crypto import encrypt_envelope

    sharer = nacl.public.PrivateKey.generate()
    envelope = encrypt_envelope(
        json.dumps(payload).encode(), self_public_key=bytes(sharer.public_key), self_user_id=9,
        additional_recipients=[(42, bytes(reader_key.public_key))],
    ).to_dict()
    wrap = next(w for w in envelope["dek_wraps"] if w["recipient_user_id"] == 42)
    return {**envelope, "wrapped_dek": wrap["wrapped_dek"], "instance_id": instance_id,
            "module": module, "probed_at": NEW, **extra}


def _real_team_service(get: Any):
    import nacl.public

    import servonaut.services.memory.crypto as crypto
    from servonaut.services.api_client import APIClient
    from servonaut.services.auth_service import AuthService
    from servonaut.services.memory.team_service import TeamMemoryService

    key = nacl.public.PrivateKey.generate()
    material = SimpleNamespace(user_id=42, private_key=bytes(key), public_key=bytes(key.public_key))
    api = MagicMock(spec=APIClient)
    api.get = AsyncMock(side_effect=get(key))
    auth = MagicMock(spec=AuthService)
    auth.has_feature.return_value = True
    service = TeamMemoryService(
        api_client=api, auth_service=auth, crypto=crypto, key_store_provider=lambda: material,
        retrieval_service=MagicMock(), cache_ttl_provider=lambda: 0.0,
        pin_store_provider=MagicMock(), future_skew_provider=lambda: 300.0,
    )
    return service, api


def test_the_copies_route_opens_each_sharers_copy_but_not_the_users_own():
    def get(key):
        async def answer(path):
            assert path == "/api/v1/teams/ops/memory/i-1/annotations/copies"
            return {"copies": [
                _sealed("i-1", "annotations", {"content": "Ana runbook"}, key,
                        shared_by="Ana", granted_by_user_id=7, is_own=False),
                _sealed("i-1", "annotations", {"content": "my own"}, key,
                        shared_by="Me", granted_by_user_id=42, is_own=True),
                _sealed("i-2", "annotations", {"content": "another server"}, key,
                        shared_by="Eve", granted_by_user_id=9, is_own=False),
            ], "omitted": 0}
        return answer

    service, _api = _real_team_service(get)
    answer = run(service.read_shared_copies("ops", "i-1", "annotations"))
    assert [(c["shared_by"], c["opened"]["content"]) for c in answer["copies"]] == [
        ("Ana", "Ana runbook"),
    ]


def test_a_service_without_the_copies_route_reads_as_none():
    from servonaut.services.api_client import APIError

    def get(_key):
        return APIError(code="not_found", message="No route found", status=404)

    service, _api = _real_team_service(get)
    assert run(service.read_shared_copies("ops", "i-1", "findings")) is None


def test_copies_are_read_for_notes_and_findings_only():
    service, _api = _real_team_service(lambda _key: AssertionError("not asked"))
    with pytest.raises(ValueError):
        run(service.read_shared_copies("ops", "i-1", "os"))


# ---------------------------------------------------------------------------
# The upload's own timeout setting
# ---------------------------------------------------------------------------


def test_the_upload_timeout_has_its_own_setting():
    assert MemoryConfig().findings_upload_wait() == 15.0
    assert MemoryConfig(findings_upload_timeout_seconds=4).findings_upload_wait() == 4.0
    assert MemoryConfig(findings_upload_timeout_seconds=0).findings_upload_wait() == 0.0


@pytest.mark.parametrize("bad", [True, -1, float("nan"), float("inf"), "5", None, [3]])
def test_a_bad_upload_timeout_falls_back(bad):
    assert MemoryConfig(findings_upload_timeout_seconds=bad).findings_upload_wait() == 15.0


def test_the_tool_waits_for_the_upload_setting_not_the_read_one(tmp_path: Path):
    from servonaut.services.memory.headless_shared import FindingsUpload

    uploader = AsyncMock(return_value=(FindingsUpload.UPLOADED, ""))
    tools, _memory = _tools(tmp_path, uploader)
    tools._config_manager.get.return_value = AppConfig(
        memory=MemoryConfig(findings_upload_timeout_seconds=7, team_memory_read_timeout_seconds=2),
    )
    run(tools.remember_server_finding("web-1", title="Backups run at 02:00", body="seen in cron"))
    assert uploader.await_args.kwargs["timeout"] == 7.0
