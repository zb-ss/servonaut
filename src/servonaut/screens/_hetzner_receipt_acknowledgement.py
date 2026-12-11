"""Typed local acknowledgement for a single unresolved Hetzner receipt."""

from __future__ import annotations

import json

from textual.binding import Binding

from servonaut.screens.confirm_action import ConfirmActionScreen
from servonaut.utils.markup import literal


class HetznerReceiptAcknowledgement(ConfirmActionScreen):
    BINDINGS = [
        Binding("escape", "action_cancel", "Cancel", show=True),
        Binding("ctrl+e,ctrl+shift+d", "acknowledgement_demo", "Demo mode", show=False, priority=True),
    ]

    def __init__(self, review: dict, *, repeat_warning: str | None = None) -> None:
        details = (
            f"Project · {review['account']}\nOperation · {review['operation']}\n"
            f"Target · {review['target']}\nReceipt · {review['marker']}\n"
        )
        if status := review.get("provider_status"):
            details += f"Provider status · {status}\n"
        details += "Check the earlier operation in Hetzner before continuing. Its effect may already have occurred."
        if overview := review.get("overview"):
            details += "\n\n" + json.dumps(overview, indent=2, ensure_ascii=False)
        if repeat_warning:
            details += f"\n\n{repeat_warning}"
        super().__init__(
            "Acknowledge unresolved receipt", literal(details),
            [
                "Record your acknowledgement on this device and release this receipt’s local write hold.",
                "Keep the provider outcome and evidence. A future change requires a fresh review.",
            ],
            review["confirmation_target"], "Acknowledge", severity="warning",
        )

    def action_acknowledgement_demo(self) -> None:
        app = self.app
        self.dismiss(False)
        app.action_toggle_demo()

    def refresh_after_demo_toggle(self) -> None:
        if self.is_current and getattr(self.app, "demo_mode", False):
            self.dismiss(False)
