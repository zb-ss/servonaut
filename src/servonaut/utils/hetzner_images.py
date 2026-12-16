"""Text presentation for Hetzner image reads in the CLI and local MCP."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from servonaut.services.hetzner_service import image_user_labels
from servonaut.utils.markup import single_line_text

IMAGE_RECOVERY_OBSERVATIONS = (
    ("observed_image_id", "Observed image ID"),
    ("observed_server_id", "Observed server ID"),
    ("observed_name", "Observed server name"),
)


def _field(value: object) -> str:
    if value is None or value == "":
        return "Unknown"
    return single_line_text(str(value))


def _format_labels(labels: Mapping[str, str] | None) -> str:
    user_labels = image_user_labels(labels)
    if user_labels is None:
        return "Unknown"
    if not user_labels:
        return "None"
    return ", ".join(
        f"{single_line_text(key)}={single_line_text(value)}"
        for key, value in sorted(user_labels.items())
    )


def format_image(image: Mapping[str, Any]) -> str:
    """Show every image field and identify metadata the API did not report."""
    protection = image["delete_protected"]
    if protection is not None:
        protection = "Yes" if protection else "No"
    return "\n".join((
        f"ID: {image['id']}",
        f"Type: {_field(image['type'])}",
        f"Description: {_field(image['description'])}",
        f"Architecture: {_field(image['architecture'])}",
        f"Status: {_field(image['status'])}",
        f"Size (GB): {_field(image['image_size'])}",
        f"Disk size (GB): {_field(image.get('disk_size'))}",
        f"Labels: {_format_labels(image.get('labels'))}",
        f"Source server: {_field(image['source_server_name'])}",
        f"Source server ID: {_field(image['source_server_id'])}",
        f"Delete protected: {_field(protection)}",
    ))


def format_image_list(images: list[dict[str, Any]]) -> str:
    """Show a compact inventory with IDs for the detail lookup."""
    if not images:
        return "No Hetzner snapshots or backups in project."
    return "\n".join([
        f"Hetzner Cloud snapshots and backups ({len(images)} total):",
        f"  {'ID':<12} {'Type':<10} {'Status':<12} Description",
        *(
            f"  {image['id']:<12} {_field(image['type']):<10} "
            f"{_field(image['status']):<12} {_field(image['description'])}"
            for image in images
        ),
    ])
