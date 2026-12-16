"""Local operator acknowledgement for unresolved Cloud submission receipts."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from servonaut.services.hetzner_image_recovery import ImageRecoveryError, ImageRecoveryJournal
from servonaut.services.hetzner_pagination import PaginationMessages, read_cloud_pages
from servonaut.utils.hetzner_recovery_acknowledgement import (
    acknowledgement_prepared_at,
    acknowledgement_review,
    append_acknowledgement_refusal,
    operator_disposition,
    verify_acknowledgement,
)

_OPERATIONS = {
    "snapshot": "create", "clone": "clone", "rebuild": "rebuild", "grouped-launch": "grouped_server_create",
}
_SELECTORS = {"snapshot": "servonaut-snapshot-request", "clone": "servonaut-clone-request",
              "grouped-launch": "servonaut-placement-launch"}
_COMMANDS = {"snapshot": "create_image", "clone": "create_server", "grouped-launch": "create_server",
             "rebuild": "rebuild_server"}
_UNVERIFIED = "No unresolved Cloud receipt could be verified. Use the verified original project connection."
_UNAVAILABLE = "Could not verify the current Cloud inventory. Check with the original project and try again."
_ACTIVE = "Check status for the recorded provider action or resource before acknowledging this receipt."
_PAGES = PaginationMessages(_UNAVAILABLE, _UNAVAILABLE, _UNAVAILABLE)
_SNAPSHOT_REPEAT_COST = "Another snapshot can add a separate monthly charge."
_SERVER_REPEAT_COST = "Another launch can add separate recurring charges."
CLOUD_REPEAT_IMPACT = {
    "snapshot": f"The original snapshot may exist and be billed. {_SNAPSHOT_REPEAT_COST}",
    "clone": f"The original server may exist and be billed. {_SERVER_REPEAT_COST}",
    "grouped-launch": f"The original server may exist and be billed. {_SERVER_REPEAT_COST}",
    "rebuild": "The original rebuild may have changed the server disk. Another rebuild overwrites the primary disk again.",
}


@dataclass(frozen=True)
class _ReviewedReceipt:
    operation: str
    journal: ImageRecoveryJournal
    receipt: Any
    group_id: int | None = None


def _identifier(row: Any) -> int:
    value = row.get("id") if isinstance(row, dict) else None
    if type(value) is not int or value <= 0:
        raise ValueError(_UNAVAILABLE)
    return value


class HetznerCloudRecovery:
    async def cloud_recovery_repeat_warning(self, operation: str, target: int | str) -> str | None:
        """Show duplicate cost or repeated disk impact in a fresh local review."""
        return await asyncio.to_thread(self._cloud_repeat_warning, operation, target)

    def _cloud_repeat_warning(self, operation: str, target: int | str) -> str | None:
        journal = self._image_recovery_journal()
        if self._journal_call(journal.prior_disposition, _OPERATIONS[operation], str(target)):
            return CLOUD_REPEAT_IMPACT[operation]
        return None

    async def prepare_cloud_recovery_acknowledgement(
        self, operation: str, target: int | str, *, marker: str,
    ) -> dict:
        """Review only a locally submitted receipt from the original connection."""
        return await asyncio.to_thread(self._prepare_cloud_ack, operation, target, marker)

    def _prepare_cloud_ack(self, operation: str, target: int | str, marker: str) -> dict:
        selected = self._cloud_ack_receipt(operation, target, marker)
        with selected.journal.submission_lock(selected.receipt) as acquired:
            if not acquired:
                raise ValueError("The original Cloud submission is still in progress. Check its status.")
            current = self._cloud_ack_receipt(operation, target, marker)
            return self._review_cloud_ack(current, current.receipt)

    async def acknowledge_cloud_recovery(
        self, operation: str, target: int | str, *, marker: str, review: dict,
        confirmation: str, surface: str,
    ) -> dict:
        """Record a local disposition. A separate provider write requires a new review."""
        from servonaut.services.hetzner_service import HetznerError

        try:
            return await asyncio.to_thread(
                self._acknowledge_cloud_recovery, operation, target, marker, review, confirmation, surface,
            )
        except (ValueError, HetznerError):
            await asyncio.to_thread(
                append_acknowledgement_refusal, self._config.audit_path, family="cloud",
                operation=operation if isinstance(operation, str) and operation in _OPERATIONS else None,
                surface=surface if surface in ("cli", "tui") else None,
            )
            raise

    def _acknowledge_cloud_recovery(
        self, operation: str, target: int | str, marker: str, review: dict, confirmation: str, surface: str,
    ) -> dict:
        prepared_at = acknowledgement_prepared_at(review)
        selected = self._cloud_ack_receipt(operation, target, marker)

        def recheck(current: Any) -> dict:
            fresh = self._review_cloud_ack(selected, current, prepared_at=prepared_at)
            verify_acknowledgement(review, fresh, confirmation)
            result = selected.journal.summary(current)
            ids = list(dict.fromkeys(
                identifier for key in ("server_id", "image_id", "action_id")
                if (identifier := result[key]) is not None
            ))
            disposition = operator_disposition(fresh, result, surface=surface, provider_ids=ids)
            evidence = fresh["evidence"]
            disposition["observed_ids"] = evidence.get("observed_ids", [])
            if evidence.get("observed"):
                disposition["observed_resources"] = evidence["observed"]
            if observations := fresh.get("overview"):
                disposition["prerequisite_observations"] = observations
            return disposition

        with selected.journal.submission_lock(selected.receipt) as acquired:
            if not acquired:
                raise ValueError("The original Cloud submission is still in progress. Check its status.")
            disposition = self._journal_call(
                selected.journal.acknowledge, selected.receipt, recheck,
                audit_path=self._config.audit_path,
                verify_current=lambda: acknowledgement_prepared_at(review),
            )
            return {**selected.journal.summary(selected.receipt), "operator_disposition": disposition}

    def _cloud_ack_receipt(self, operation: str, target: int | str, marker: str) -> _ReviewedReceipt:
        from servonaut.services.hetzner_service import _validate_resource_name

        if not isinstance(operation, str) or operation not in _OPERATIONS or not isinstance(marker, str):
            raise ValueError("Select a Cloud operation and an exact submitted receipt marker.")
        self._validate_operation_marker(marker)
        if self._recovery_project_key(self._config.recovery_scope_id) is None:
            raise ValueError(_UNVERIFIED)
        if operation in {"snapshot", "rebuild"}:
            target = str(target)
            if not target.isascii() or not target.isdecimal() or not 0 < int(target) < 2**63:
                raise ValueError("Use a positive source server ID.")
            target = str(int(target))
        else:
            target = _validate_resource_name(target, kind="server")
        try:
            if operation == "grouped-launch":
                journal = self._grouped_launch_journal()
                match = journal.find_launch(target.lower(), marker)
                receipt, group_id = match if match else (None, None)
            else:
                journal = self._image_recovery_journal()
                receipt = journal.find(_OPERATIONS[operation], target, marker=marker)
                group_id = None
        except ImageRecoveryError:
            raise ValueError(_UNVERIFIED) from None
        if (receipt is None or not receipt["original_credential"] or receipt["status"] not in ("unknown", "pending")
                or receipt["operator_disposition"] is not None):
            raise ValueError(_UNVERIFIED)
        return _ReviewedReceipt(operation, journal, receipt, group_id)

    def _review_cloud_ack(self, selected: _ReviewedReceipt, receipt: Any, *, prepared_at: float | None = None) -> dict:
        if not receipt["original_credential"]:
            raise ValueError(_UNVERIFIED)
        evidence = self._cloud_ack_evidence(selected, receipt)
        observed_ids = evidence.get("observed_ids", [])
        overview = None
        if evidence.get("group_observation") == "not_found":
            overview = {"placement_group": {"id": evidence["group_id"], "observation": "not_found"}}
        if evidence.get("reviewed_image", {}).get("observation") == "not_found":
            overview = {"rebuild_source_image": evidence["reviewed_image"]}
        for key in ("source_server", "recorded_server", "recorded_image", "recorded_action", "rebuild_target"):
            if key in evidence:
                overview = {**(overview or {}), key: evidence[key]}
        if observed_ids:
            overview = {**(overview or {}), "observed_resources": evidence["observed"]}
        recorded = evidence.get("recorded_server") or evidence.get("recorded_image")
        missing_id = recorded["id"] if recorded and recorded.get("observation") == "not_found" else None
        review = acknowledgement_review(
            family="cloud", account=self._config.label, operation=selected.operation,
            target=receipt["name"] or receipt["target"], marker=receipt["marker"],
            receipt=dict(receipt), proof_mode="original_credential_inventory",
            evidence=evidence, credential=self._image_recovery_digest(
                "cloud-acknowledgement", self._canonical_project_endpoint(),
            ),
            prepared_at=prepared_at,
            confirmation_suffix=(
                f"observed-{observed_ids[0]}" if observed_ids else f"recorded-{missing_id}" if missing_id else None
            ),
            overview=overview,
        )
        impact = CLOUD_REPEAT_IMPACT[selected.operation]
        if observed_ids or missing_id:
            resource = "snapshot" if selected.operation == "snapshot" else "server"
            cost = _SNAPSHOT_REPEAT_COST if resource == "snapshot" else _SERVER_REPEAT_COST
            if observed_ids:
                impact = f"A matching {resource} exists (ID {observed_ids[0]}) and may be billed. {cost}"
            else:
                impact = f"Hetzner did not return the recorded {resource} (ID {missing_id}). {cost}"
        return {**review, "evidence": evidence, "impact": impact}

    def _cloud_ack_evidence(self, selected: _ReviewedReceipt, receipt: Any) -> dict:
        from hcloud import APIException
        from requests.exceptions import RequestException

        from servonaut.services.hetzner_service import HetznerError

        operation = selected.operation
        statuses: list[int] = []
        try:
            client = self._get_image_action_client(observe_read_status=statuses.append)
            action = self._cloud_ack_recorded_action(selected, receipt, client, statuses)
            if operation == "rebuild":
                evidence = self._cloud_rebuild_ack_evidence(client, receipt, statuses)
            else:
                evidence = self._cloud_create_ack_evidence(selected, receipt, client, statuses)
            self._require_no_running_cloud_action(client, operation, receipt["server_id"])
            if action is not None:
                if action["status"] == "error" and any(
                    evidence.get(key, {}).get("observation") == "not_found" for key in ("recorded_server", "recorded_image")
                ):
                    raise ValueError(_ACTIVE)
                evidence["recorded_action"] = action
            return evidence
        except (APIException, RequestException, HetznerError, KeyError, TypeError, AttributeError):
            raise ValueError(_UNAVAILABLE) from None

    @staticmethod
    def _read_cloud_ack_resource(client: Any, statuses: list[int], path: str) -> dict | None:
        from hcloud import APIException

        statuses.clear()
        try:
            resource = client.request("GET", path)
        except APIException as exc:
            if statuses == [404] and exc.code == "not_found":
                return None
            raise ValueError(_UNAVAILABLE) from None
        if not isinstance(resource, dict):
            raise ValueError(_UNAVAILABLE)
        return resource

    @staticmethod
    def _require_no_running_cloud_action(client: Any, operation: str, server_id: int | None) -> None:
        actions = read_cloud_pages(
            lambda page: client.request("GET", "/servers/actions", params={"status": "running", "page": page}),
            "actions", _identifier, _PAGES,
        )
        for action in actions:
            if not isinstance(action.get("command"), str) or action.get("status") != "running":
                raise ValueError(_UNAVAILABLE)
            if action["command"] != _COMMANDS[operation]:
                continue
            resources = action.get("resources")
            if not isinstance(resources, list):
                raise ValueError(_UNAVAILABLE)
            server_ids = set()
            for resource in resources:
                identifier = _identifier(resource)
                kind = resource.get("type")
                if not isinstance(kind, str) or not kind:
                    raise ValueError(_UNAVAILABLE)
                if kind == "server":
                    server_ids.add(identifier)
            if server_id is None or not server_ids or server_id in server_ids:
                raise ValueError(_ACTIVE)

    def _cloud_ack_recorded_action(
        self, selected: _ReviewedReceipt, receipt: Any, client: Any, statuses: list[int],
    ) -> dict | None:
        action_id = receipt["action_id"]
        if action_id is None:
            return None
        response = self._read_cloud_ack_resource(client, statuses, f"/servers/actions/{action_id}")
        if response is None:
            return None
        operation = selected.operation
        resource_id = receipt["image_id"] if operation == "snapshot" else receipt["server_id"]
        if operation == "rebuild" or resource_id is None:
            raise ValueError(_ACTIVE)
        action = response["action"]
        if not self._cloud_action_matches(action, receipt, operation, resource_id):
            raise ValueError(_UNAVAILABLE)
        status = action.get("status")
        if status == "running":
            raise ValueError(_ACTIVE)
        if status not in {"success", "error"}:
            raise ValueError(_UNAVAILABLE)
        return {"id": action_id, "status": status}

    def _cloud_action_matches(self, action: Any, receipt: Any, operation: str, resource_id: int) -> bool:
        if operation != "snapshot":
            return self._grouped_create_action_id(action, resource_id) == receipt["action_id"]
        return (
            _identifier(action) == receipt["action_id"]
            and self._submission_action_matches(receipt, resource_id, action)
            and {"id": receipt["server_id"], "type": "server"} in (action.get("resources") or ())
        )

    def _cloud_rebuild_ack_evidence(self, client: Any, receipt: Any, statuses: list[int]) -> dict:
        server_id, image_id = receipt["server_id"], receipt["image_id"]
        target = self._read_cloud_ack_resource(client, statuses, f"/servers/{server_id}")
        response = self._read_cloud_ack_resource(client, statuses, f"/images/{image_id}")
        image_evidence: dict = {"id": image_id, "observation": "not_found"}
        if response is not None:
            image = response["image"]
            if _identifier(image) != image_id or not isinstance(image.get("status"), str):
                raise ValueError(_UNAVAILABLE)
            image_evidence = {key: image.get(key) for key in ("id", "type", "architecture", "disk_size", "status")}
        if target is None:
            if response is None:
                servers = read_cloud_pages(
                    lambda page: client.request("GET", "/servers", params={"page": page}),
                    "servers", _identifier, _PAGES,
                )
                if any(row["id"] == server_id for row in servers):
                    raise ValueError(_UNAVAILABLE)
            return {"rebuild_target": {"id": server_id, "observation": "not_found"}, "reviewed_image": image_evidence}
        return {"server": self._cloud_rebuild_target(target["server"], server_id), "reviewed_image": image_evidence}

    @staticmethod
    def _cloud_rebuild_target(server: dict, server_id: int) -> dict:
        if _identifier(server) != server_id or not isinstance(server.get("name"), str):
            raise ValueError(_UNAVAILABLE)
        if server.get("locked") is not False or server.get("status") not in {"running", "off"}:
            raise ValueError(_ACTIVE)
        volumes = server.get("volumes")
        if not isinstance(volumes, list) or any(type(value) is not int or value <= 0 for value in volumes):
            raise ValueError(_UNAVAILABLE)
        current_image = server.get("image")
        return {
            "id": server["id"], "name": server["name"], "status": server["status"],
            "current_image_id": _identifier(current_image) if current_image is not None else None,
            "volume_ids": sorted(volumes), "disk_size": server.get("primary_disk_size"),
        }

    def _cloud_create_ack_evidence(
        self, selected: _ReviewedReceipt, receipt: Any, client: Any, statuses: list[int],
    ) -> dict:
        operation = selected.operation
        snapshot = operation == "snapshot"
        field = "images" if snapshot else "servers"
        recorded = receipt["image_id" if snapshot else "server_id"]
        evidence = {}
        if recorded is not None and selected.group_id is None:
            if self._read_cloud_ack_resource(client, statuses, f"/{field}/{recorded}") is not None:
                raise ValueError(_ACTIVE)
            resource = "recorded_image" if snapshot else "recorded_server"
            evidence[resource] = {"id": recorded, "observation": "not_found"}
        if snapshot:
            source_id = receipt["server_id"]
            source = self._read_cloud_ack_resource(client, statuses, f"/servers/{source_id}")
            if source is None:
                evidence["source_server"] = {"id": source_id, "observation": "not_found"}
            elif _identifier(source["server"]) == source_id and isinstance(source["server"].get("status"), str):
                if source["server"].get("locked") is not False:
                    raise ValueError(_ACTIVE)
                evidence["source_status"] = source["server"]["status"]
            else:
                raise ValueError(_UNAVAILABLE)
        group = None
        if selected.group_id is not None:
            evidence["group_id"] = selected.group_id
            response = self._read_cloud_ack_resource(client, statuses, f"/placement_groups/{selected.group_id}")
            if response is None:
                evidence["group_observation"] = "not_found"
            else:
                group = response["placement_group"]
                if _identifier(group) != selected.group_id or not isinstance(group.get("name"), str):
                    raise ValueError(_UNAVAILABLE)
                evidence["group_name"] = group["name"]
        label, marker = _SELECTORS[operation], receipt["marker"]
        params = {"label_selector": f"{label}={marker}"}
        if snapshot:
            params["type"] = "snapshot"
        rows = read_cloud_pages(
            lambda page: client.request("GET", f"/{field}", params={**params, "page": page}),
            field, _identifier, _PAGES,
        )
        if len(rows) > 1:
            raise ValueError(_UNAVAILABLE)
        if recorded is not None and selected.group_id is not None:
            recorded_server = self._cloud_grouped_recorded_server(
                client, statuses, recorded, selected.group_id, group, marker,
            )
            evidence["recorded_server"] = recorded_server
            if rows and (rows[0]["id"] != recorded or not recorded_server.get("marker_matches")):
                raise ValueError(_UNAVAILABLE)
            observed = [recorded_server] if "status" in recorded_server else []
        elif recorded is not None and rows:
            raise ValueError(_UNAVAILABLE)
        else:
            observed = [
                self._cloud_marker_candidate(row, receipt, label, snapshot, source_missing="source_server" in evidence)
                for row in rows
            ]
        evidence["observed"] = observed
        evidence["observed_ids"] = [row["id"] for row in observed]
        return evidence

    def _cloud_grouped_recorded_server(
        self, client: Any, statuses: list[int], server_id: int, group_id: int, group: dict | None, marker: str,
    ) -> dict:
        response = self._read_cloud_ack_resource(client, statuses, f"/servers/{server_id}")
        if response is None:
            return {"id": server_id, "observation": "not_found"}
        server = response["server"]
        if _identifier(server) != server_id or not isinstance(server.get("labels"), dict):
            raise ValueError(_UNAVAILABLE)
        placement = server["placement_group"]
        placement_id = _identifier(placement) if placement is not None else None
        has_marker = server["labels"].get(_SELECTORS["grouped-launch"]) == marker
        if placement_id == group_id and group is not None:
            members = group["servers"]
            if not isinstance(members, list) or any(type(member) is not int or member <= 0 for member in members):
                raise ValueError(_UNAVAILABLE)
            if server_id in members and has_marker and group.get("type") == "spread":
                raise ValueError(_ACTIVE)
        return {**self._cloud_observed_server(server), "placement_group_id": placement_id, "marker_matches": has_marker}

    def _cloud_marker_candidate(
        self, row: dict, receipt: Any, label: str, snapshot: bool, *, source_missing: bool,
    ) -> dict:
        labels = row.get("labels")
        if not isinstance(labels, dict) or labels.get(label) != receipt["marker"]:
            raise ValueError(_UNAVAILABLE)
        if not snapshot:
            return self._cloud_observed_server(row)
        source = row["created_from"]
        matches_source = (source is None and source_missing) or _identifier(source) == receipt["server_id"]
        if row.get("type") != "snapshot" or not matches_source:
            raise ValueError(_UNAVAILABLE)
        if row.get("status") != "available":
            raise ValueError(_ACTIVE)
        return {"id": row["id"], "status": row["status"], "image_size": row.get("image_size")}

    @staticmethod
    def _cloud_observed_server(server: dict) -> dict:
        name, status = server["name"], server["status"]
        if not isinstance(name, str) or not name.isprintable():
            raise ValueError(_UNAVAILABLE)
        if status not in {"running", "off"} or server.get("locked") is not False:
            raise ValueError(_ACTIVE)
        return {"id": server["id"], "status": status, "name": name}
