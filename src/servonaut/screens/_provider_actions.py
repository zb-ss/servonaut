"""The action rail every provider manager shares.

AWS, OVH and Hetzner list a provider's servers and act on the selected one.
Their rails differ only in which actions exist, so each screen describes its
actions as :class:`ActionSpec` rows and this module builds the groups
(inventory, power, danger zone) and keeps their enabled state in step with
the selected row.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from textual.containers import Horizontal, Vertical
from textual.css.query import NoMatches
from textual.screen import Screen
from textual.widgets import Static

from servonaut.i18n import tr
from servonaut.screens._demo_resolve import (
    connection_instance,
    real_instance_id,
    row_source,
)
from servonaut.screens._footer_fit import fit_footer
from servonaut.widgets.action_button import ActionButton, ActionRole, ActionRow


@dataclass(frozen=True)
class ActionSpec:
    """One action in a provider manager's rail."""

    button_id: str
    text: str
    key: str | None = None
    role: ActionRole = "default"
    short: str | None = None
    # Row actions start disabled until a row is selected.
    disabled: bool = True
    # Shown while the action is available (a disabled action shows its reason instead).
    tooltip: str | None = None


def _button(spec: ActionSpec) -> ActionButton:
    button = ActionButton(
        spec.text, spec.key, role=spec.role, short=spec.short,
        id=spec.button_id, disabled=spec.disabled, tooltip=spec.tooltip,
    )
    button.available_tooltip = spec.tooltip
    return button


def action_buttons(specs: Sequence[ActionSpec], **kwargs: Any) -> ActionRow:
    return ActionRow(*(_button(spec) for spec in specs), keep_hints=True, **kwargs)


def _group(label: str, specs: Sequence[ActionSpec], *, classes: str = "") -> Horizontal:
    return Horizontal(
        Static(label, classes="provider-manager-action-label", markup=False),
        action_buttons(specs, classes="provider-manager-buttons"),
        classes=f"provider-manager-action-group {classes}".strip(),
    )


def action_rail(
    rail_id: str,
    *,
    inventory: Sequence[ActionSpec],
    selection: Vertical,
    inspect: Sequence[ActionSpec] = (),
    power: Sequence[ActionSpec],
    danger: Sequence[ActionSpec],
    power_label: str = tr("Selected server"),
) -> Vertical:
    """The rail: inventory actions, the selection, power actions, then the danger zone.

    The danger zone is its own group, set apart from the everyday actions, and
    holds the actions that destroy something (their confirmation dialogs stay
    with the screens).
    """
    groups = [
        _group(tr("Inventory"), inventory),
        selection,
    ]
    if inspect:
        groups.append(_group(tr("Server workspace"), inspect))
    groups.extend([
        _group(power_label, power),
        _group(tr("Danger zone"), danger, classes="provider-manager-danger"),
    ])
    return Vertical(
        *groups,
        id=rail_id,
        classes="provider-manager-actions",
    )


class ProviderActionsMixin:
    """What every provider manager shares: compact buttons and one enabled-state rule.

    A manager implements :meth:`unavailable_actions`; the buttons and the
    keyboard shortcuts both follow it, so a shortcut can never do what its
    disabled button refuses.
    """

    FOOTER_PRIORITY: tuple[str, ...] = (
        "back",
        "open",
        "new",
        "refresh",
        "start",
        "power_on",
        "stop",
        "shutdown",
        "reboot",
        "power_off",
        "terminate",
        "delete",
    )

    @property
    def active_bindings(self):
        return fit_footer(super().active_bindings, self, self.FOOTER_PRIORITY)

    def unavailable_actions(self) -> Mapping[str, str | None]:
        """Button id -> why it cannot be used now (``None`` when it can)."""
        raise NotImplementedError

    def sync_action_buttons(self) -> None:
        sync_actions(self, self.unavailable_actions())

    def refuse_unavailable(self, button_id: str) -> bool:
        """Tell the user why *button_id* cannot run now; True when it was refused."""
        reason = self.unavailable_actions().get(button_id)
        if reason is None:
            return False
        self.notify(reason, severity="warning", markup=False)
        return True

    def sync_workspace_controls(self) -> None:
        super().sync_workspace_controls()
        self.sync_compact_actions()
        self.refresh_bindings()

    def _place_rail(self, narrow: bool) -> None:
        """Narrow: the rail comes before the table, so the actions are on the first screen."""
        body = next(iter(self.query(".provider-manager-body")), None)
        rail = next(iter(self.query(".provider-manager-rail")), None)
        inventory = next(iter(self.query(".provider-manager-inventory")), None)
        if body is None or rail is None or inventory is None:
            return
        first_is_rail = body.children[0] is rail
        if narrow and not first_is_rail:
            body.move_child(rail, before=inventory)
        elif not narrow and first_is_rail:
            body.move_child(rail, after=inventory)

    def sync_compact_actions(self) -> None:
        compact = self.has_class("-content-narrow")
        self._place_rail(compact)
        for button in self.query(ActionButton):
            button.compact = compact
        for row in self.query(ActionRow):
            row.fit()


def sync_actions(
    screen: Screen,
    unavailable: Mapping[str, str | None],
) -> None:
    """Enable each action that has no reason against it and explain the others.

    *unavailable* maps a button id to why it cannot be used now (``None`` when
    it can). A disabled button keeps its reason as its tooltip.
    """
    for button_id, reason in unavailable.items():
        try:
            button = screen.query_one(f"#{button_id}", ActionButton)
        except NoMatches:  # pragma: no cover - defensive
            continue
        button.disabled = reason is not None
        button.tooltip = reason or getattr(button, "available_tooltip", None)


def action_unavailable(has_row: bool, available: bool, reason: str) -> str | None:
    """Why an action cannot be used now, or ``None`` when it can.

    Without a selected row every action asks for one first; otherwise
    *reason* explains what the row's state lacks.
    """
    if not has_row:
        return tr("Select a server first.")
    return None if available else reason


def resolve_manager_instance(
    app: Any,
    provider: str,
    shown_rows: Sequence[Mapping[str, Any]],
    raw_rows: Sequence[Mapping[str, Any]],
    inst: Mapping[str, Any],
) -> dict[str, Any]:
    """Resolve a manager's selected row to the live fleet row in ``app.instances``.

    Does not mutate ``app.instances``, so opening Server actions never writes back
    stale manager snapshots or drops another account's rows.
    """
    raw: dict[str, Any] = dict(inst)
    shown_id = str(inst.get("id") or "")
    matched_idx = next((idx for idx, row in enumerate(shown_rows) if row is inst), None)
    if matched_idx is None and shown_id:
        want_acct = str(inst.get("account") or "")
        want_reg = str(inst.get("region") or "")
        matched_idx = next(
            (
                idx
                for idx, row in enumerate(shown_rows)
                if str(row.get("id") or "") == shown_id
                and (not want_acct or not row.get("account") or str(row.get("account")) == want_acct)
                and (not want_reg or not row.get("region") or str(row.get("region")) == want_reg)
            ),
            None,
        )
    if matched_idx is not None and 0 <= matched_idx < len(raw_rows):
        raw = dict(raw_rows[matched_idx])
    else:
        mapped_id = real_instance_id(app, shown_id)
        if mapped_id:
            raw = dict(
                next(
                    (row for row in raw_rows if str(row.get("id") or "") == mapped_id),
                    raw,
                )
            )
            if not raw.get("id"):
                raw["id"] = mapped_id

    real_id = str(raw.get("id") or "")
    real_id = real_instance_id(app, real_id) or real_id
    want_account = str(raw.get("account") or "")
    want_region = str(raw.get("region") or "")

    for candidate in getattr(app, "instances", None) or ():
        if not isinstance(candidate, Mapping):
            continue
        if row_source(dict(candidate)) != provider:
            continue
        real_cand = (
            connection_instance(app, candidate)
            if isinstance(candidate, dict)
            else dict(candidate)
        )
        raw_cand = real_cand if isinstance(real_cand, Mapping) else candidate
        cand_id = (
            real_instance_id(app, str(raw_cand.get("id") or ""))
            or str(raw_cand.get("id") or "")
        )
        if cand_id != real_id:
            continue
        cand_account = str(raw_cand.get("account") or "")
        cand_region = str(raw_cand.get("region") or "")
        if want_account and cand_account and cand_account != want_account:
            continue
        if want_region and cand_region and cand_region != want_region:
            continue
        return candidate if isinstance(candidate, dict) else dict(candidate)
    return dict(inst)
