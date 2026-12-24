"""Confirmation and recovery for Hetzner image writes."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from weakref import WeakKeyDictionary


from servonaut.i18n import tr, trc
from servonaut.screens._provider_accounts import shown_label
from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.services.hetzner_image_actions import prepare_image_action
from servonaut.services.hetzner_image_recovery import ImageRecoveryHoldUnverified, saved_id_proof_available
from servonaut.services.hetzner_service import (
    HetznerError,
    HetznerImageNotFoundError,
    HetznerImageRecoveryPendingError,
)
from servonaut.utils.hetzner_images import IMAGE_RECOVERY_OBSERVATIONS
from servonaut.utils.hetzner_recovery_acknowledgement import RELEASE_DISPOSITION
from servonaut.utils.markup import escape_markup as escape, literal, single_line_text

if TYPE_CHECKING:
    from textual.app import App
    from textual.content import Content
    from textual.screen import Screen

    from servonaut.services.hetzner_service import HetznerService


@dataclass(frozen=True)
class ImageWrite:
    """The submitted operation and the identifiers needed to check its outcome."""

    operation: str
    arguments: dict[str, Any]
    result: dict[str, Any]
    service: HetznerService
    failure_reconciled: bool = False

    @classmethod
    def from_recovery(cls, service: HetznerService, receipt: dict[str, Any]) -> ImageWrite:
        """Restore the exact lookup target from a saved operation."""
        operation = receipt["operation"]
        if operation == "create":
            arguments = {"server_id": receipt["server_id"]}
        elif operation == "rebuild":
            arguments = {key: receipt[key] for key in ("server_id", "image_id")}
        else:
            arguments = {"name": receipt["name"], "image_id": receipt["image_id"]}
        return cls(operation, arguments, receipt, service)

    @property
    def acknowledgement_target(self) -> tuple[str, int | str, str] | None:
        marker = self.result.get("marker")
        if self.result.get("credential_verified") is False:
            return None
        status = self.result.get("status")
        if not marker or status not in {"pending", "unknown"} or not self.unresolved:
            return None
        if self.operation == "clone":
            return "clone", self.arguments["name"], marker
        if self.operation in {"create", "rebuild"}:
            operation = "snapshot" if self.operation == "create" else "rebuild"
            return operation, self.arguments["server_id"], marker
        return None

    @property
    def saved_id_check_available(self) -> bool:
        """An unverified snapshot, clone or grouped launch whose saved ID the status check can read back."""
        return self.result.get("credential_verified") is False and saved_id_proof_available(self.result)

    @property
    def release_target(self) -> tuple[str, int | str, str] | None:
        """The typed local release target for a receipt the current token cannot check."""
        marker = self.result.get("marker")
        if self.result.get("credential_verified") is not False:
            return None
        status = self.result.get("status")
        reconcilable = status == "failed" and self.result.get("requires_reconciliation") is True
        if not marker or (status not in {"pending", "unknown"} and not reconcilable) or not self.unresolved:
            return None
        if self.operation == "create":
            return "snapshot", self.arguments["server_id"], marker
        if self.operation == "rebuild":
            return "rebuild", self.arguments["server_id"], marker
        if self.operation == "clone":
            return "clone", self.arguments["name"], marker
        if self.operation == "grouped_server_create":
            return "grouped-launch", self.arguments["name"], marker
        return None

    @property
    def unresolved(self) -> bool:
        if (self.result.get("operator_disposition") or {}).get("fence_active") is False:
            return False
        status = self.result.get("status")
        return status in {"pending", "unknown"} or (
            status == "failed" and not self.failure_reconciled and (
                self.result.get("requires_reconciliation") is True
                or self.operation == "create" and self.result.get("image_id") is not None
                or self.operation == "clone" and self.result.get("server_id") is not None
            )
        )


@dataclass
class _SessionWrites:
    receipts: dict[tuple[str, str, int], ImageWrite] = field(default_factory=dict)
    submitting: set[tuple[str, str, int]] = field(default_factory=set)


_SESSIONS: WeakKeyDictionary[App, _SessionWrites] = WeakKeyDictionary()


def image_writes(app: App) -> dict[tuple[str, str, int], ImageWrite]:
    """Keep unresolved receipts available when users leave and reopen a view."""
    return _SESSIONS.setdefault(app, _SessionWrites()).receipts


def redact_resource(app: App, value: object, *, identifier: bool = False) -> str:
    text = tr("Unknown") if value is None or value == "" else str(value)
    service = getattr(app, "redaction_service", None)
    if value not in (None, "") and getattr(app, "demo_mode", False) and service is not None:
        text = service.redact_identifier(text) if identifier else service.redact_name(text)
    return single_line_text(text)


def _price_text(preview: dict[str, Any]) -> str:
    price = preview.get("price")
    if not price:
        return tr("Price unavailable. Check the Hetzner Console before accepting charges.")
    currency = price["currency"]
    return tr("{price} {currency}/GB per month gross", price=price["monthly_price_per_gb_gross"], currency=currency)


def _review_text(app: App, operation: str, preview: dict[str, Any]) -> str:
    review = _review_target(app, operation, preview)
    if marker := preview.get("marker"):
        if operation == "rebuild":
            return f"{review}\n{redact_recovery_reference(app, marker)}"
        first_line, _, details = review.partition("\n")
        return f"{first_line}\n{redact_recovery_reference(app, marker)}\n{details}"
    return review


def redact_recovery_reference(app: App, marker: str) -> str:
    return tr("Recovery reference: {reference}", reference=redact_resource(app, marker, identifier=True))


def _review_target(app: App, operation: str, preview: dict[str, Any]) -> str:
    image = preview.get("image", {})
    project = shown_label(app, preview["account"]) or tr("Default")
    if operation == "create":
        server_id = preview["target"].rsplit("/", 1)[1]
        name = redact_resource(app, preview.get("server_name"))
        identifier = redact_resource(app, server_id, identifier=True)
        description = redact_resource(app, preview["description"])
        return tr(
            "Project {project} · server {server} (ID {id})\nDescription: {description}",
            project=project, server=name, id=identifier, description=description,
        )
    image_id = redact_resource(app, image.get("id"), identifier=True)
    description = redact_resource(app, image.get("description"))
    heading = (
        tr("Project {project} · {type} {image}", project=project, type=image["type"], image=image_id)
        if image.get("type") else tr("Project {project} · image {image}", project=project, image=image_id)
    )
    target = f"{heading}\n{description}"
    separator = trc("between items of a list", ", ")
    if operation == "rebuild":
        server = preview["server"]
        name = redact_resource(app, server["name"])
        server_id = redact_resource(app, server["id"], identifier=True)
        volumes = separator.join(redact_resource(app, value, identifier=True) for value in server["volume_ids"])
        return "\n".join((
            tr("Replace primary disk of {target} · {name}.", target=f"{project}/server/{server_id}", name=name),
            tr(
                "Source {source} · {type} · {description}",
                source=f"{project}/image/{image_id}", type=image["type"], description=description,
            ),
            tr("Attached volumes outside the restore: {volumes}.", volumes=volumes)
            if volumes else tr("Attached volumes outside the restore: None."),
        ))
    if operation == "clone":
        name = redact_resource(app, preview["server_name"])
        keys = separator.join(redact_resource(app, key) for key in preview.get("ssh_keys") or [])
        return "\n".join((
            target,
            tr("New server: {name}", name=name),
            tr("Type: {type} · location: {location}", type=preview["server_type"], location=preview["location"]),
            tr("SSH key: {key}", key=keys) if keys else tr("SSH key: No key"),
        ))
    if operation == "protect":
        change = (
            tr("Enable deletion protection.") if preview["changes"]["delete"] else tr("Disable deletion protection.")
        )
        return f"{target}\n{change}"
    if operation == "update":
        changes = preview["changes"]
        if "description" in changes:
            description = changes["description"]
            line = (
                tr("New description: {description}", description=redact_resource(app, description))
                if description else tr("New description: (clear)")
            )
            target = "\n".join((target, line))
        if "labels" in changes:
            labels = separator.join(
                f"{redact_resource(app, key)}={redact_resource(app, value) if value else ''}"
                for key, value in sorted(changes["labels"].items())
            )
            line = tr("Replace user labels: {labels}", labels=labels) if labels else tr("Replace user labels: (clear)")
            target = "\n".join((target, line))
    return target


# Title, typed confirmation word, button label and severity.
_DIALOGS = {
    "create": (tr("Create snapshot"), "snapshot", tr("Create snapshot"), "warning"),
    "clone": (tr("Launch from snapshot"), "launch", tr("Launch server"), "warning"),
    "rebuild": (tr("Rebuild server"), "rebuild", tr("Rebuild server"), "danger"),
    "update": (tr("Save image metadata"), "save", tr("Save changes"), "warning"),
    "protect": (tr("Change deletion protection"), "protect", tr("Change protection"), "warning"),
    "delete": (tr("Delete image"), "delete", tr("Delete image"), "danger"),
    "convert": (tr("Convert backup to snapshot"), "convert", tr("Convert backup"), "warning"),
}
# Keyed like IMAGE_RECOVERY_OBSERVATIONS, whose labels are also used outside the interface.
_OBSERVATION_SENTENCES: dict[str, Callable[[str], str]] = {
    "observed_image_id": lambda value: tr("Observed image ID: {value}.", value=value),
    "observed_server_id": lambda value: tr("Observed server ID: {value}.", value=value),
    "observed_name": lambda value: tr("Observed server name: {value}.", value=value),
}
_RESOURCE_SENTENCES: dict[str, Callable[[str], str]] = {
    "action_id": lambda value: tr("Action: {id}.", id=value),
    "image_id": lambda value: tr("Image: {id}.", id=value),
    "server_id": lambda value: tr("Server: {id}.", id=value),
}


async def confirm_image_write(
    screen: Screen, service: HetznerService, account: str, operation: str,
    arguments: dict[str, Any], is_current: Callable[[], bool],
) -> ImageWrite | None:
    """Confirm an exact provider preview and reject changes before submission."""
    prepared = await prepare_image_action(service, account, operation, arguments)
    if not is_current():
        return None
    preview = prepared.preview
    if operation != "create":
        if preview["image"].get("id") != arguments["image_id"]:
            raise HetznerError(tr("The provider returned a different image ID. Select the image again."))
        if preview["image"].get("status") != "available":
            raise HetznerError(tr("The image is temporarily unavailable."))
    title, phrase, button, severity = _DIALOGS[operation]
    if operation == "clone" and preview["image"].get("type") == "backup":
        title = tr("Launch from backup")
    if operation == "rebuild":
        if preview["server"]["id"] != arguments["server_id"]:
            raise HetznerError(tr("The provider returned a different server ID. Select the server again."))
        consequences = preview["impact"]
    elif operation == "clone":
        consequences = [preview["billing"], *preview["pricing_summary"]]
    elif "billing" in preview:
        consequences = [preview["billing"], _price_text(preview)]
        if operation == "convert":
            estimate = preview.get("estimated_monthly_price_gross")
            if estimate is None:
                consequences.append(tr("Estimated monthly storage charge unknown."))
            else:
                consequences.append(tr(
                    "Estimated storage: {estimate} {currency}/month gross",
                    estimate=estimate, currency=preview["price"]["currency"],
                ))
    else:
        consequences = [preview["operation"]]

    if warning := preview.get("previous_outcome_warning"):
        consequences = [*consequences, warning]

    def description() -> Content:
        return literal(_review_text(screen.app, operation, preview))

    confirmed = await screen.app.push_screen_wait(ConfirmActionScreen(
        title, description(),
        [escape(single_line_text(line)) for line in consequences], phrase, button, severity,
        description_on_demo_toggle=description,
    ))
    if not confirmed or not is_current():
        return None
    current = await prepare_image_action(
        service, account, operation, arguments, marker=preview.get("marker"),
    )
    if current.preview != preview or not is_current():
        raise HetznerError(tr("The target or price changed. Review the operation again."))
    kind = {"create": "server", "clone": "clone", "rebuild": "rebuild"}.get(operation, "image")
    resource_id = arguments["server_id"] if operation in {"create", "rebuild"} else arguments["image_id"]
    return await _submit_once(screen.app, (account, kind, resource_id), operation, arguments, service, current.submit)


async def _submit_once(
    app: App, key: tuple[str, str, int], operation: str, arguments: dict[str, Any],
    service: HetznerService, submit: Callable[[], Awaitable[dict[str, Any]]],
) -> ImageWrite:
    session = _SESSIONS.setdefault(app, _SessionWrites())
    if key in session.submitting or key in session.receipts:
        raise HetznerError(tr("An operation is already in progress or awaiting a status check."))
    session.submitting.add(key)

    async def submit_and_record() -> ImageWrite:
        try:
            write = ImageWrite(operation, arguments, await submit(), service)
            if write.unresolved:
                session.receipts[key] = write
            return write
        finally:
            session.submitting.discard(key)

    # Leaving the screen may cancel its worker after Hetzner has accepted the request.
    # Finish reading the response and preserve any receipt for the app session.
    task = asyncio.create_task(submit_and_record())
    task.add_done_callback(_consume_task_failure)
    return await asyncio.shield(task)


def _consume_task_failure(task: asyncio.Task[ImageWrite]) -> None:
    if not task.cancelled():
        task.exception()


async def check_image_write(write: ImageWrite) -> ImageWrite:
    """Reconcile a receipt without calling a mutation endpoint."""
    service, receipt = write.service, write.result
    lookup = {key: receipt.get(key) for key in ("action_id", "image_id", "marker")}
    if write.operation == "create":
        result = await service.get_snapshot_status(write.arguments["server_id"], **lookup)
    elif write.operation == "rebuild":
        result = await service.get_rebuild_status(write.arguments["server_id"], **lookup)
    elif write.operation == "clone":
        result = await service.get_clone_status(
            write.arguments["name"], server_id=receipt.get("server_id"), **lookup,
        )
    elif write.operation == "grouped_server_create":
        result = await service.get_grouped_server_create_status(
            write.arguments["name"], marker=receipt.get("marker"),
        )
    else:
        result = await _check_existing_image(write)
    reconciled = result.get("status") == "failed" and (
        result.get("failure_reconciled") is True
        or (not result.get("requires_reconciliation") and await _confirm_failed_write_absent(write, result))
    )
    return ImageWrite(write.operation, write.arguments, result, service, failure_reconciled=reconciled)


async def _confirm_failed_write_absent(write: ImageWrite, result: dict[str, Any]) -> bool:
    if write.operation == "create" and (identifier := result.get("image_id")) is not None:
        try:
            await write.service.get_server_image(identifier)
        except HetznerImageNotFoundError:
            return True
    elif write.operation == "clone" and (identifier := result.get("server_id")) is not None:
        try:
            await write.service.get_snapshot_source(identifier)
        except Exception as exc:  # noqa: BLE001 — optional SDK's not-found response
            if getattr(exc, "code", None) in {"not_found", 404}:
                return True
            raise
    return False


async def _check_existing_image(write: ImageWrite) -> dict[str, Any]:
    image_id = write.arguments["image_id"]
    action_id = write.result.get("action_id")
    if write.operation == "protect" and action_id is not None:
        return await write.service.get_image_action_status(image_id, action_id)
    try:
        image = await write.service.get_server_image(image_id)
    except HetznerImageNotFoundError:
        if write.operation == "delete":
            return {**write.result, "status": "success"}
        raise
    confirmed = False
    if write.operation == "update":
        confirmed = all(
            image.get(key) == value for key, value in write.arguments.items()
            if key != "image_id" and value is not None
        )
    elif write.operation == "protect":
        confirmed = image.get("delete_protected") is write.arguments["delete"]
    elif write.operation == "convert":
        confirmed = image.get("type") == "snapshot" and image.get("status") == "available"
    if confirmed:
        return {**write.result, "status": "success", "image": image}
    return write.result


def redact_write_result(app: App, write: ImageWrite) -> str:
    receipt = write.result
    message = {
        "success": tr("Operation completed."),
        "pending": tr("Operation pending. Use Check status before submitting again."),
        "failed": tr("Hetzner reported a failure."),
        "unknown": tr("Outcome unknown. Use Check status before submitting again."),
    }.get(receipt.get("status"), tr("Outcome unknown. Check status."))
    disposition = receipt.get("operator_disposition") or {}
    if disposition.get("fence_active") is False:
        message = tr("Outcome unknown. Local hold acknowledged. Review any new operation separately.")
        if disposition.get("disposition") == RELEASE_DISPOSITION:
            message = tr(
                "Outcome unknown. Hold released without provider evidence. "
                "Review any new operation separately."
            )
    sentences = [message]
    if receipt.get("status") == "failed" and write.unresolved:
        if receipt.get("requires_reconciliation"):
            sentences.append(tr("A resource may still exist. Check status before submitting again."))
        else:
            sentences.append(tr("A resource ID was returned. Check status before submitting again."))
    elif write.failure_reconciled:
        sentences.append(tr("No matching resource was found. You can review a new operation."))
    for key, sentence in _RESOURCE_SENTENCES.items():
        if (value := receipt.get(key)) is not None:
            sentences.append(sentence(redact_resource(app, value, identifier=True)))
    for key, _label in IMAGE_RECOVERY_OBSERVATIONS:
        if (value := receipt.get(key)) is not None:
            sentences.append(_OBSERVATION_SENTENCES[key](redact_resource(app, value, identifier=True)))
    if marker := receipt.get("marker"):
        reference = redact_resource(app, marker, identifier=True)
        sentences.append(tr("Recovery reference: {reference}.", reference=reference))
    if receipt.get("error") and not getattr(app, "demo_mode", False):
        sentences.append(single_line_text(str(receipt["error"])))
    if write.operation == "rebuild" and receipt.get("next_step"):
        sentences.append(str(receipt["next_step"]))
    return " ".join(sentences)


def _demo_safe_hold_label(app: App, error: Exception, message: str) -> str:
    """Swap the real project label in a hold refusal for the screens' demo stand-in.

    The service re-raises the hold as a plain Hetzner error with the journal
    exception still chained as its context, which carries the label.
    """
    hold = error.__context__
    if not isinstance(hold, ImageRecoveryHoldUnverified) or not hold.project:
        return message
    return message.replace(f"project {hold.project}", f"project {shown_label(app, hold.project)}")  # not-ui: service text


def scrub_image_error(app: App, error: Exception) -> str:
    if isinstance(error, HetznerImageRecoveryPendingError):
        return tr("An earlier operation still needs a status check. Open Pending operations in Hetzner images.")
    if not isinstance(error, (HetznerError, ValueError)):
        return tr("Hetzner could not complete this request.")
    message = _demo_safe_hold_label(app, error, str(error))
    service = getattr(app, "redaction_service", None)
    if getattr(app, "demo_mode", False) and service is not None:
        message = service.scrub_stream(message)
    return single_line_text(message)
