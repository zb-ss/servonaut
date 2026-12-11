"""Project-scoped cleanup of explicitly disposable Hetzner servers."""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from servonaut.config.accounts import HETZNER
from servonaut.services.hetzner_cleanup_receipts import CleanupReceiptError, CleanupReceipts
from servonaut.utils.file_lock import FileLock

DISPOSABLE_SERVER_LABEL = 'servonaut-disposable-request'
_ID_PATTERN = re.compile('[a-f0-9]{32}')


def _server_id(value):
    return type(value) is int and 0 < value < 2**63


def _creation_time(value):
    if not isinstance(value, str):
        return None
    if value.endswith('Z'):
        value = value[:-1] + '+00:00'
    try:
        created = datetime.fromisoformat(value)
        return created.astimezone(timezone.utc).isoformat() if created.utcoffset() is not None else None
    except (OverflowError, ValueError):
        return None


def _reason(server, receipt):
    if receipt is None:
        return 'no_creation_receipt'
    marker, created = receipt
    labels = server.get('labels')
    if not isinstance(labels, Mapping) or labels.get(DISPOSABLE_SERVER_LABEL) != marker:
        return 'marker_changed'
    if _creation_time(server.get('created')) != created:
        return 'creation_time_changed'
    protection = server.get('protection')
    if not isinstance(protection, Mapping) or type(protection.get('delete')) is not bool:
        return 'protection_unverified'
    if protection['delete']:
        return 'delete_protected'
    return ''


class _CleanupProvider:
    """Expose the actual HTTP status on both supported SDK transports."""

    def __init__(self, client_factory):
        self.status = None
        self.client = client_factory(observe_response=self._receive)

    def _receive(self, response):
        self.status = response.status_code

    def request(self, *args, **kwargs):
        self.status = None
        return self.client.request(*args, **kwargs)


def _fetch_server(client, server_id):
    from hcloud import APIException

    try:
        server = client.request('GET', f'/servers/{server_id}')['server']
    except APIException as exc:
        if client.status == 404 and exc.code == 'not_found':
            return None
        raise
    if not isinstance(server, Mapping) or not _server_id(server.get('id')) or server['id'] != server_id:
        raise CleanupReceiptError('Hetzner returned an unverifiable server identity.')
    return server


def _delete_action_id(action, server_id):
    if not isinstance(action, Mapping) or action.get('command') != 'delete_server':
        return None
    action_id = action.get('id')
    resources = action.get('resources')
    if not _server_id(action_id) or not isinstance(resources, list) or len(resources) != 1:
        return None
    resource = resources[0]
    if not isinstance(resource, Mapping) or resource.get('type') != 'server':
        return None
    target_id = resource.get('id')
    return action_id if _server_id(target_id) and target_id == server_id else None


def _inventory(client):
    servers = {}
    page = 1
    last = total = None
    while page is not None:
        response = client.request('GET', '/servers', params={'page': page})
        pagination = response['meta']['pagination']
        following = pagination['next_page']
        if type(pagination['page']) is not int or pagination['page'] != page or (
            following is not None and (type(following) is not int or following != page + 1)
        ):
            raise CleanupReceiptError('Hetzner server inventory pagination could not be verified.')
        last = _page_value(last, pagination.get('last_page'), minimum=page)
        total = _page_value(total, pagination.get('total_entries'))
        if last is not None and (following is None) != (page == last):
            raise CleanupReceiptError('Hetzner server inventory pagination could not be verified.')
        for server in response['servers']:
            server_id = server['id']
            if not _server_id(server_id) or server_id in servers:
                raise CleanupReceiptError('Hetzner returned an unverifiable server inventory.')
            servers[server_id] = str(server.get('name') or '')
        if following is None and total is not None and total != len(servers):
            raise CleanupReceiptError('Hetzner server inventory was incomplete.')
        page = following
    return servers


def _page_value(previous, current, *, minimum=0):
    if current is None:
        return previous
    if type(current) is not int or current < minimum or (previous is not None and current != previous):
        raise CleanupReceiptError('Hetzner server inventory pagination could not be verified.')
    return current


class DisposableCleanup:
    @property
    def _cleanup_account(self) -> str:
        return self._config.label or HETZNER

    def _cleanup_journal(self):
        from servonaut.config.manager import CONFIG_DIR

        project = self._recovery_project_key(self._config.recovery_scope_id)
        if project is None:
            raise CleanupReceiptError('Save the selected Hetzner project configuration to use disposable cleanup.')
        credential = self._image_recovery_digest('disposable-cleanup', self._canonical_project_endpoint())
        return CleanupReceipts(CONFIG_DIR / 'hetzner-disposable-cleanup', project, credential)

    def _record_disposable_server(self, journal, server, marker, name):
        if isinstance(server, Mapping):
            server_id, created, labels, observed_name = (server.get(k) for k in ('id', 'created', 'labels', 'name'))
        else:
            server_id, created, labels, observed_name = (
                getattr(server, key, None) for key in ('id', 'created', 'labels', 'name')
            )
        if observed_name != name or not _server_id(server_id) or created is None or (
            not isinstance(labels, Mapping)
        ) or (
            labels.get(DISPOSABLE_SERVER_LABEL) != marker
        ):
            return False
        try:
            # The provider timestamp uses RFC 3339. Normalize both SDK and raw values.
            created_at = _creation_time(created.isoformat() if isinstance(created, datetime) else created)
            if created_at is None:
                return False
            journal.remember_server(server_id, marker, created_at)
        except (AttributeError, CleanupReceiptError):
            return False
        return True

    async def _run_cleanup(self, fn, *args):
        from servonaut.services.hetzner_service import HetznerError

        try:
            return await asyncio.to_thread(fn, *args)
        except CleanupReceiptError as exc:
            raise HetznerError(str(exc)) from None
        except Exception as exc:
            if isinstance(exc, HetznerError):
                raise
            raise HetznerError('Disposable cleanup could not verify the selected project or review.') from None

    def _cleanup_preview(self, save):
        journal = self._cleanup_journal()
        receipts = journal.servers()
        client = _CleanupProvider(self._get_image_action_client)
        inventory = _inventory(client)
        pending = journal.pending_server_ids()
        candidates, skipped = [], []
        for server_id in sorted(inventory.keys() | receipts.keys()):
            item = {'id': server_id, 'name': inventory.get(server_id, '')}
            if server_id in pending:
                reason = 'previous_deletion_unverified'
            elif server_id in receipts:
                try:
                    server = _fetch_server(client, server_id)
                    reason = 'already_missing' if server is None else _reason(server, receipts[server_id])
                    if server:
                        item['name'] = str(server.get('name') or '')
                except Exception:
                    reason = 'server_unverified'
            else:
                reason = 'no_creation_receipt'
            if reason:
                skipped.append({**item, 'reason': reason})
            else:
                candidates.append(item)
        preview = {'account': self._cleanup_account, 'candidates': candidates, 'skipped': skipped}
        if save:
            plan_id = uuid4().hex
            confirmation, signature, expires = self._new_cleanup_confirmation(plan_id, candidates)
            journal.save_plan(plan_id, expires, signature, candidates, skipped)
            preview.update(plan_id=plan_id, confirmation=confirmation, expires_at=expires)
        return preview

    def _new_cleanup_confirmation(self, plan_id, members):
        from servonaut.config.schema import mutation_confirm_ttl_seconds

        confirmation = uuid4().hex
        expires = time.time() + mutation_confirm_ttl_seconds()
        return confirmation, self._cleanup_signature(plan_id, confirmation, members, expires), expires

    def _cleanup_signature(self, plan_id, confirmation, members, expires):
        reviewed = [(item['id'], item['name']) for item in members]
        return self._image_recovery_digest(
            'disposable-cleanup-review', self._canonical_project_endpoint(),
            self._config.recovery_scope_id, plan_id, confirmation, reviewed, expires,
        )

    async def prepare_disposable_cleanup(self) -> dict[str, Any]:
        return await self._run_cleanup(self._cleanup_preview, True)

    async def preview_disposable_cleanup(self) -> dict[str, Any]:
        return await self._run_cleanup(self._cleanup_preview, False)

    def _verify_cleanup_plan_id(self, plan_id):
        if not isinstance(plan_id, str) or not _ID_PATTERN.fullmatch(plan_id):
            raise CleanupReceiptError('A valid cleanup review ID is required.')

    def _reconcile_cleanup(self, journal, client, plan_id):
        for item in journal.get_plan(plan_id)['results']:
            if item['status'] != 'unknown':
                continue
            status, reason = self._observe_cleanup_server(client, item['id'], item['action_id'])
            if status != 'unknown' and journal.record(plan_id, item['id'], 'unknown', status, reason):
                self._audit(
                    'disposable_cleanup_observe', str(item['id']), success=status == 'deleted', disposition=status,
                )
                self._invalidate_cache()
        return {'account': self._cleanup_account, **journal.get_plan(plan_id)}

    @staticmethod
    def _observe_cleanup_server(client, server_id, action_id=None):
        try:
            if _fetch_server(client, server_id) is None:
                return 'deleted', 'confirmed_absent'
            if action_id is not None:
                action = client.request('GET', f'/servers/actions/{action_id}')['action']
                if _delete_action_id(action, server_id) == action_id and action.get('status') == 'error':
                    return 'failed', 'deletion_failed'
        except Exception:
            pass  # Keep the receipt unresolved when a read fails.
        return 'unknown', 'deletion_unverified'

    def _cleanup_status(self, plan_id):
        self._verify_cleanup_plan_id(plan_id)
        journal = self._cleanup_journal()
        journal.get_plan(plan_id)  # Validate local scope before any provider request.
        return self._reconcile_cleanup(journal, _CleanupProvider(self._get_image_action_client), plan_id)

    async def get_disposable_cleanup_status(self, plan_id: str) -> dict[str, Any]:
        return await self._run_cleanup(self._cleanup_status, plan_id)

    def _prepare_cleanup_resume(self, plan_id):
        result = self._cleanup_status(plan_id)
        result['candidates'] = [item for item in result['results'] if item['status'] == 'ready']
        if result['candidates']:
            confirmation, signature, expires = self._new_cleanup_confirmation(plan_id, result['candidates'])
            self._cleanup_journal().replace_confirmation(plan_id, expires, signature)
            result.update(confirmation=confirmation, expires_at=expires)
        return result

    async def prepare_disposable_cleanup_resume(self, plan_id: str) -> dict[str, Any]:
        return await self._run_cleanup(self._prepare_cleanup_resume, plan_id)

    def _delete_cleanup_server(self, journal, client, plan_id, server_id):
        from hcloud import APIException

        try:
            response = client.request('DELETE', f'/servers/{server_id}')
        except APIException as exc:
            if client.status == 404 and exc.code == 'not_found':
                return 'deleted', 'confirmed_absent'
            if client.status in {403, 409, 422} and exc.code == 'protected':
                return 'skipped', 'delete_protected'
            if client.status in {401, 403, 409, 422} and exc.code in {
                'forbidden', 'token_readonly', 'unauthorized',
            }:
                return 'failed', 'deletion_refused'
            return 'unknown', 'deletion_unverified'
        except Exception:
            return 'unknown', 'deletion_unverified'
        action = response.get('action') if client.status in {200, 202} and isinstance(response, Mapping) else None
        action_id = _delete_action_id(action, server_id)
        if action_id is not None:
            journal.record(plan_id, server_id, 'unknown', 'unknown', 'deletion_unverified', action_id=action_id)
        return self._observe_cleanup_server(client, server_id, action_id)

    def _apply_cleanup_member(self, journal, client, plan_id, item, receipt, expires) -> None:
        server_id = item['id']
        if not journal.claim(plan_id, server_id, expires):
            journal.record(plan_id, server_id, 'ready', 'skipped', 'previous_deletion_unverified')
            return
        try:
            server = _fetch_server(client, server_id)
            reason = 'already_missing' if server is None else _reason(server, receipt)
        except Exception:
            # The provider read failed before any DELETE was submitted.
            journal.record(plan_id, server_id, 'unknown', 'ready', 'server_unverified')
            return
        if not reason and expires <= time.time():
            journal.record(plan_id, server_id, 'unknown', 'ready', '')
            return
        attempted = not reason
        status, reason = self._delete_cleanup_server(
            journal, client, plan_id, server_id,
        ) if attempted else ('skipped', reason)
        journal.record(plan_id, server_id, 'unknown', status, reason)
        if attempted:
            self._audit('disposable_cleanup_delete', str(server_id), success=status == 'deleted', disposition=status)
            self._invalidate_cache()

    def _apply_cleanup(self, plan_id, confirmation):
        from servonaut.config.manager import CONFIG_DIR

        self._verify_cleanup_plan_id(plan_id)
        if not isinstance(confirmation, str) or not _ID_PATTERN.fullmatch(confirmation):
            raise CleanupReceiptError('A valid cleanup confirmation is required.')
        lock = FileLock(CONFIG_DIR / 'hetzner-cleanup-locks' / plan_id, private_dir=True)
        if not lock.try_acquire():
            raise CleanupReceiptError('Cleanup is already in progress for this review.')
        try:
            return self._apply_cleanup_plan(plan_id, confirmation)
        finally:
            lock.release()

    def _apply_cleanup_plan(self, plan_id, confirmation):
        journal = self._cleanup_journal()
        plan = journal.get_plan(plan_id)
        members = [item for item in plan['results'] if item['status'] == 'ready']
        signature = self._cleanup_signature(plan_id, confirmation, members, plan['expires_at'])
        expires = journal.consume_confirmation(plan_id, signature)
        client = _CleanupProvider(self._get_image_action_client)
        receipts = journal.servers()
        for item in members:
            if expires <= time.time():
                break
            self._apply_cleanup_member(journal, client, plan_id, item, receipts.get(item['id']), expires)
        return {'account': self._cleanup_account, **journal.get_plan(plan_id)}

    async def apply_disposable_cleanup(self, plan_id: str, *, confirmation: str) -> dict[str, Any]:
        return await self._run_cleanup(self._apply_cleanup, plan_id, confirmation)
