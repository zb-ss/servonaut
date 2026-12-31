"""AST-based lint sweep: every call to .write() / .update() / .append_output()
/ .append_error() on user-influenced content in screens/*.py and widgets/*.py
must either appear in the _ALLOWLIST (with justification) or be accompanied by
a scrub_stream / redact_* call in the same function body.

Why AST and not grep?
  - grep gives false positives on dict.update(), logging calls, and general
    method calls that happen to be named ``update``.
  - The AST walk restricts to Call(func=Attribute(attr=X)) so only method calls
    match.
  - The allowlist documents WHY each unchecked call is intentionally safe,
    making it a living registry that breaks CI when new screens add raw writes.

Failure output lists the offending function+file+line so the developer can
immediately locate the missing guard.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import List, NamedTuple, Set

import pytest


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Method names that could write user-visible content to widgets.
# `add_row` is included because CloudTrail/CloudWatch/Memory rows are exactly
# how server-origin streaming data reaches the user in table screens.
_GUARDED_ATTRS: Set[str] = {"write", "update", "append_output", "append_error", "add_row", "load_text"}

# Demo-mode helpers whose names do not start with scrub or redact.
_KEY_FIELD_DISPLAYS = {"display_fingerprint", "display_key_id"}

# Root of the Python source tree
_SRC_ROOT = Path(__file__).parent.parent / "src" / "servonaut"
_SCREENS_DIR = _SRC_ROOT / "screens"
_WIDGETS_DIR = _SRC_ROOT / "widgets"

# Scan ALL screens and widgets so that new screens can't accidentally bypass
# the lint gate.  The allowlist documents why each un-guarded call is safe.
# (Previously an opt-in list of 9 files; inverted in iteration-3 to cover
# all 61 screens + all widgets by default.)
_TARGET_DIRS: tuple[str, ...] = ("screens", "widgets")


class AllowlistEntry(NamedTuple):
    file: str       # relative to src/servonaut/
    func: str       # enclosing function name (or "module" for top-level)
    attr: str       # method name from _GUARDED_ATTRS
    reason: str     # one-line justification


# ---------------------------------------------------------------------------
# Allowlist — calls that are intentionally NOT guarded by a redaction call.
# Each entry requires a one-line justification explaining why it is safe.
# ---------------------------------------------------------------------------

_ALLOWLIST: List[AllowlistEntry] = [
    AllowlistEntry("screens/vault_add_computer.py", "refresh_after_demo_toggle", "update",
                   "Redraws the computer's name through the scrubber the dialog was given."),
    AllowlistEntry("screens/vault_add_computer.py", "redraw", "update",
                   "Redraws values that demo mode replaces with a hidden mark."),
    AllowlistEntry("screens/_read_through.py", "_look", "update",
                   "Shows the app's own sentence that the list has to be read first."),
    AllowlistEntry("screens/vault_first_recipients.py", "_looked", "update",
                   "Shows the app's own sentence that the list has to be read first."),
    AllowlistEntry("screens/vault_first_recipients.py", "refresh_after_demo_toggle", "update",
                   "Redraws rows that demo mode replaces with scrubbed names and hidden numbers."),
    AllowlistEntry("screens/vault.py", "refresh_after_demo_toggle", "update",
                   "The approval question after the toggle: lines and vault name are scrubbed again, and every "
                   "safety number is hidden."),
    AllowlistEntry("screens/vault_recover.py", "refresh_after_demo_toggle", "update",
                   "Redraws texts through the scrubber the dialog was given; numbers are hidden in demo mode."),
    AllowlistEntry("screens/vault_import_modal.py", "refresh_after_demo_toggle", "update",
                   "Redraws the title, whose vault name goes through the dialog's scrubber."),
    AllowlistEntry("screens/vault_upgrade.py", "_say_numbers_hidden", "update",
                   "Shows the app's own sentence that demo mode hides the safety numbers."),
    AllowlistEntry("screens/vault_recover.py", "_looked", "update",
                   "Shows the app's own sentence that the text has to be read first."),
    AllowlistEntry("screens/vault_recovery_keys.py", "refresh_after_demo_toggle", "update",
                   "Redraws names the dialog gets from its caller already scrubbed for the current demo mode."),
    AllowlistEntry("widgets/fleet_notes.py", "_draw", "update",
                   "Draws rows the server list already redacted: demo mode gets each note's demo wording."),
    AllowlistEntry("screens/_hetzner_placement_display.py", "refresh_after_demo_toggle", "update",
                   "Rebuilds the review using redactable names and IDs for the current demo mode."),
    AllowlistEntry("screens/hetzner_create.py", "_render_placement_groups", "update",
                   "Shows fixed optional-group loading and error text without provider details."),
    AllowlistEntry("screens/hetzner_create.py", "_render_placement_receipt", "update",
                   "Renders fixed membership observations and redacted request, server and group IDs."),
    AllowlistEntry("screens/hetzner_create.py", "_render_ssh_keys", "add_row",
                   "Names, key IDs and fingerprints pass display helpers that redact in demo mode."),
    AllowlistEntry("screens/hetzner_placement_groups.py", "_redraw", "update",
                   "The details and result helpers redact identifiers and omit provider errors in demo mode."),
    AllowlistEntry("screens/hetzner_placement_groups.py", "_update_buttons", "update",
                   "Shows fixed action eligibility text without provider details."),
    AllowlistEntry("screens/hetzner_volume_dialogs.py", "refresh_after_demo_toggle", "update",
                   "Context and review text redact the project, resource names, IDs and recovery references."),
    AllowlistEntry("screens/hetzner_volume_dialogs.py", "on_button_pressed", "update",
                   "Only fixed field validation messages are written. Typed values are never echoed."),
    AllowlistEntry("screens/hetzner_volumes.py", "_render_table", "add_row",
                   "Volume names and IDs pass the current demo redactor. Size and provider location are public metadata."),
    AllowlistEntry("screens/hetzner_volumes.py", "_redraw", "update",
                   "Identifiers are redacted on each draw and provider error details are omitted in demo mode."),
    AllowlistEntry("screens/_hetzner_dns_dialogs.py", "on_button_pressed", "update",
                   "Renders a fixed validation message with no user input."),
    AllowlistEntry("screens/_hetzner_dns_dialogs.py", "refresh_after_demo_toggle", "update",
                   "dns_review_text redraws the target and redacts all provider and record fields."),
    AllowlistEntry("screens/hetzner_dns.py", "_render_detail", "update",
                   "Renders fixed copy or a DNS detail assembled from redacted names, IDs and record data."),
    AllowlistEntry("screens/_hetzner_storage_box_dialogs.py", "on_button_pressed", "update",
                   "Displays fixed form or password-policy errors without the submitted values."),
    AllowlistEntry("screens/_hetzner_storage_box_dialogs.py", "refresh_after_demo_toggle", "update",
                   "The Storage Box review redraws from a redacted view of its targets and details."),
    AllowlistEntry("screens/hetzner_storage_boxes.py", "_render_details", "update",
                   "Uses fixed copy or the detail renderer that redacts names, login attributes and identifiers."),
    AllowlistEntry("screens/bulk_action.py", "on_button_pressed", "update",
                   "Shows the preset note built by the caller from already redacted display "
                   "names; the modal adds no raw value."),
    AllowlistEntry("widgets/filterable_selection.py", "_update_count", "update",
                   "Writes only the selected/total/shown counts, never a row label."),
    AllowlistEntry("screens/aws_manager.py", "_update_resource_context", "update",
                   "Reads drawn _instances copied and redacted by DemoRowsMixin before "
                   "rendering; summary/empty text is counts or fixed copy, and raw API targets "
                   "stay separate."),
    AllowlistEntry("screens/hetzner_manager.py", "_update_resource_context", "update",
                   "Reads drawn _instances copied and redacted by DemoRowsMixin before "
                   "rendering; summary/empty text is counts or fixed copy, and raw API targets "
                   "stay separate."),
    AllowlistEntry("screens/hetzner_disposable_cleanup.py", "refresh_after_demo_toggle", "update",
                   "Redraws review IDs through the active redactor and hides the confirmation code in demo mode."),
    AllowlistEntry("screens/hetzner_disposable_cleanup.py", "_redraw", "update",
                   "Plan rows use the redacted details, and raw failures are suppressed in demo mode."),
    AllowlistEntry("screens/hetzner_images.py", "_set_status", "update",
                   "Writes list states or receipts and errors already scrubbed by callers."),
    AllowlistEntry("screens/confirm_action.py", "refresh_after_demo_toggle", "update",
                   "Uses the caller's literal, redacted preview renderer for this dialog."),
    AllowlistEntry("screens/hetzner_load_balancers.py", "refresh_after_demo_toggle", "update",
                   "The chooser rebuilds its project and resource names with the active demo redactor."),
    AllowlistEntry("screens/hetzner_load_balancers.py", "_render_workspace", "add_row",
                   "Load balancer names and IDs pass shown() and other cells contain location and counts."),
    AllowlistEntry("screens/hetzner_load_balancers.py", "_redraw", "update",
                   "Displays fixed status text and omits provider error details in demo mode."),
    AllowlistEntry("screens/hetzner_load_balancers.py", "_render_detail", "update",
                   "Uses redactable configuration and receipt formatters before rendering the detail pane."),
    AllowlistEntry("screens/hetzner_load_balancer_dialogs.py", "refresh_after_demo_toggle", "update",
                   "Recomputes the project label and full review through the active demo redactor."),
    AllowlistEntry("screens/hetzner_load_balancer_dialogs.py", "on_button_pressed", "update",
                   "Displays fixed local validation messages without echoing input values."),
    AllowlistEntry("screens/hetzner_networks.py", "_set_status", "update",
                   "Status is fixed text or is rendered by _show_result or _show_error, "
                   "which redraw provider identifiers and errors on demo toggles."),
    AllowlistEntry("screens/hetzner_network_dialogs.py", "_arguments", "update",
                   "Form validation writes only fixed text about missing inputs."),
    AllowlistEntry("screens/_hetzner_firewall_dialogs.py", "refresh_after_demo_toggle", "update",
                   "Rebuilds project and review text with names, selectors, CIDRs and IDs masked for demo mode."),
    AllowlistEntry("screens/_hetzner_firewall_dialogs.py", "on_button_pressed", "update",
                   "Displays fixed form validation messages without echoing the submitted values."),
    AllowlistEntry("screens/hetzner_firewalls.py", "refresh_after_demo_toggle", "update",
                   "The choice dialog recomputes the project and firewall labels with the active redactor."),
    AllowlistEntry("screens/hetzner_firewalls.py", "_render_table", "add_row",
                   "Firewall ID and name pass shown() before rendering alongside public counts."),
    AllowlistEntry("screens/hetzner_firewalls.py", "_render_detail", "update",
                   "Details and action receipts pass through the firewall redaction formatters."),
    AllowlistEntry("screens/hetzner_firewalls.py", "_set_status", "update",
                   "Writes fixed operational states and the inventory count, without raw provider errors."),
    AllowlistEntry("screens/hetzner_floating_ips.py", "_draw", "add_row",
                   "The shared shown() and server_label() formatters redact addresses and server identities."),
    AllowlistEntry("screens/hetzner_floating_ips.py", "_render_detail", "update",
                   "Project, address, server and receipt values pass through the workspace demo formatters."),
    AllowlistEntry("screens/hetzner_floating_ips.py", "_status", "update",
                   "Writes fixed workspace messages and a row count. Provider errors stay off screen."),
    AllowlistEntry("screens/_hetzner_floating_ip_dialogs.py", "_update_form", "update",
                   "The eligible target summary uses the shared redaction formatters and fixed validation copy."),
    AllowlistEntry("screens/ovh_manager.py", "_update_resource_context", "update",
                   "Reads drawn _instances copied and redacted by DemoRowsMixin before "
                   "rendering; summary/empty text is counts or fixed copy, and raw API targets "
                   "stay separate."),
    AllowlistEntry("screens/cloudtrail_browser.py", "_apply_filters", "update",
                   "Only resets the detail pane to a fixed selection hint when the selected "
                   "event no longer matches; no event/filter value is interpolated."),
    AllowlistEntry("screens/memory.py", "_update_record_detail", "load_text",
                   "Reads the display cache rebuilt by _render_modules on every redraw/toggle; "
                   "observed and declared values are scrubbed before caching, while taxonomy and "
                   "probe metadata stay literal."),
    AllowlistEntry("screens/same_server_modal.py", "_fit_answers", "update",
                   "The only value is the team name, which passes Shown.name (demo mode's "
                   "stand-in) before it is shown; the rest is fixed text."),
    AllowlistEntry("screens/ovh_snapshots.py", "_update_selected_context", "update",
                   "Both selected name and ID pass _display_snapshot_name before display; the "
                   "empty-selection hint is fixed text."),
    AllowlistEntry("screens/ovh_storage.py", "_update_selected_resource", "update",
                   "Selected names and IDs pass _display_name and every attachment ID passes "
                   "_display_instance_id; the empty-selection hint is fixed text."),
    AllowlistEntry("screens/bug_report.py", "_render_consent_summary", "update",
                   "Only fixed consent labels, included/excluded choices and one of two fixed "
                   "destination labels."),
    AllowlistEntry("screens/log_picker.py", "_render_path_context", "update",
                   "Selected path passes display_text (known identifiers and stream scrubbing), "
                   "then terminal_safe before the literal update."),
    AllowlistEntry("screens/log_picker.py", "refresh_after_demo_toggle", "update",
                   "_header_text applies display_text and terminal_safe; the path redraw uses "
                   "the same protected display pipeline."),
    AllowlistEntry("screens/login.py", "_show_logged_out_state", "update",
                   "Writes only fixed signed-out guidance, without account or authorization "
                   "data."),
    AllowlistEntry("screens/login.py", "_show_device_flow_state", "update",
                   "Writes only fixed authorization-progress guidance, never a device code or "
                   "browser URL."),
    AllowlistEntry("screens/login.py", "_show_no_httpx_state", "update",
                   "Writes only the fixed authentication-unavailable label."),
    AllowlistEntry("screens/team_management.py", "_show_no_auth_state", "update",
                   "Writes only fixed sign-in guidance, without team names or account data."),
    AllowlistEntry("screens/team_management.py", "_load_teams", "update",
                   "Both summary updates are fixed unavailable/failure guidance; no provider "
                   "exception is interpolated."),
    AllowlistEntry("screens/vault_start_over.py", "_paint", "update",
                   "Every write passes _scrub (demo redaction); names, labels, server names and fingerprints "
                   "are replaced where the lines are built."),
    AllowlistEntry("screens/_vault_questions.py", "refresh_after_demo_toggle", "update",
                   "Redraws the open question after the toggle; the vault's name, the lines, the notice and the "
                   "prompt all pass the screen's scrub_text again, and fingerprints are hidden."),
    AllowlistEntry("screens/_read_through.py", "_look", "update",
                   "Adds row numbers to a set of seen rows; writes no text."),
    AllowlistEntry("screens/vault_upgrade.py", "_paint", "update",
                   "Every name is scrubbed or replaced by a stand-in by the screen's own helpers; "
                   "a demo toggle repaints."),
    AllowlistEntry("screens/vault_upgrade.py", "_looked", "update",
                   "Writes the fixed hint about reading the whole list, without vault or member data."),
    AllowlistEntry("screens/vault_key_change.py", "_looked", "update",
                   "Writes the fixed hint about reading the whole list, without vault or member data."),
    AllowlistEntry("screens/vault_key_change.py", "_sync_continue", "update",
                   "Writes the fixed hint about reading the whole list, without vault or member data."),
    AllowlistEntry("screens/vault_key_change.py", "refresh_after_demo_toggle", "update",
                   "Redraws the open question after the toggle; the vault's name, the account, people, item names "
                   "and the service's reasons are built again through the demo redaction, fingerprints hidden."),
    AllowlistEntry("screens/_vault_key_change_part.py", "_offer_next", "update",
                   "Writes the fixed label of the next step, without vault or member data."),
    AllowlistEntry("screens/vault.py", "_records_heading", "update",
                   "Heading labels are fixed call-site strings; context contains counts and "
                   "scoped names protected by _display_record_name and scrub_for_display."),
    AllowlistEntry("screens/vault.py", "_sync_facts", "update",
                   "The facts are built by the per-view fact builders, which pass every record "
                   "value through scrub_text (demo redaction and terminal-safe text)."),
    AllowlistEntry("screens/vault.py", "_show_mismatch", "update",
                   "Writes fixed product copy naming recovery-group numbers, never the key or "
                   "anything the user typed."),
    AllowlistEntry("screens/vault.py", "_show_device_step", "update",
                   "Writes the fixed product copy 'Next: Approve device', without record data."),
    AllowlistEntry("screens/vault.py", "_identity_summary", "update",
                   "All caller state labels and selected action button labels are fixed product "
                   "copy, without identity metadata."),
    AllowlistEntry("widgets/relay_indicator.py", "update", "update",
                   "Backend publisher receives fixed copy or literal Content built from "
                   "display_text-protected errors/heartbeat and existing demo-redacted client "
                   "IDs."),
    AllowlistEntry("screens/tool_confirm_modal.py", "_show_overflow_cue", "update",
                   "Only a fixed sentence and a line count; the arguments themselves "
                   "are shown in the scroll box and are not part of this text."),
    AllowlistEntry("screens/bulk_action.py", "refresh_after_demo_toggle", "update",
                   "Descriptions are fixed copy or supplied by domain builders that "
                   "redact names and server labels individually before returning plain Text."),
    AllowlistEntry("screens/bulk_action.py", "_update_submit", "update",
                   "Only selection counts and fixed client confirmation phrases; "
                   "record labels are rendered separately with a demo guard."),
    AllowlistEntry("screens/vault_rename_key_modal.py", "_submit", "update",
                   "Only fixed required-name and length-validation messages; "
                   "no key name, secret or server data is interpolated."),
    AllowlistEntry("screens/key_management.py", "refresh_after_demo_toggle", "update",
                   "Clears the ssh-add listing with an empty string constant."),
    AllowlistEntry("screens/bw_vault_manager.py", "refresh_after_demo_toggle", "update",
                   "_intro_text() scrubs _item_name through self.scrub_text() and renders with markup=False."),
    AllowlistEntry("screens/ovh_firewall.py", "_render_title", "update",
                   "Renders the displayed row's name; the app redacts and "
                   "restores that dict in place on every demo toggle."),
    AllowlistEntry("screens/memory.py", "_render_title", "update",
                   "Renders the displayed row's name; the app redacts and "
                   "restores that dict in place on every demo toggle."),
    AllowlistEntry("screens/server_actions.py", "_render_server_info", "update",
                   "Renders _build_server_info(): displayed-row fields (redacted "
                   "in place by the app) plus _display_reverse_dns(), which "
                   "redacts the rDNS host in demo mode."),

    AllowlistEntry("screens/_ca_revoke_modal.py", "_render_list", "update",
                   "Writes the shown/total counts and _message(), which is fixed copy "
                   "around a load failure reason passed through scrub_for_display."),
    AllowlistEntry("screens/_ca_revoke_modal.py", "_render_rows", "update",
                   "Writes only the fixed column names; row values are scrubbed in _cells."),

    # db_scan_roots.py — the scan-roots editor is an interactive config screen,
    # not part of any demo-recording flow. _render_roots' flagged updates write
    # only a root count + static guidance; the operator's own typed paths go
    # into the OptionList (not a streaming .update).
    AllowlistEntry("screens/db_scan_roots.py", "_render_roots", "update",
                   "Config editor (not a recorded surface); writes only a "
                   "root count and static guidance, no server-origin data."),
    # db_scan_roots.py — _set_status writes static, code-controlled guidance
    # strings (all call sites pass literal messages).
    AllowlistEntry("screens/db_scan_roots.py", "_set_status", "update",
                   "Writes only static, code-controlled guidance strings — "
                   "no user/server-origin data is interpolated."),

    # status_bar.py — _update_display writes instance counts, cache age, and
    # filter status; no user-origin streaming data.  The DEMO badge itself is
    # only added here when demo_mode is True and comes from a constant string.
    AllowlistEntry("widgets/status_bar.py", "_update_display", "update",
                   "Only displays instance counts, cache age, filter state, "
                   "and the DEMO badge constant — no user-origin streaming data."),

    # fleet_values.py — the selected server's values come from the fleet
    # table's own rows, which are already redacted in demo mode; the same
    # strings are what gets copied.
    AllowlistEntry("screens/instance_list.py", "_draw", "update",
                   "Draws the filter summary: counts and fixed words, never server text."),
    AllowlistEntry("widgets/fleet_values.py", "_show_copied", "update",
                   "Draws a fixed confirmation word in place of the value."),
    AllowlistEntry("widgets/fleet_values.py", "_paint", "update",
                   "Draws values taken from the fleet table's selected row, which "
                   "holds the redacted stand-ins in demo mode; fixed labels and "
                   "the copy confirmation are constants."),

    # safe_header.py — _refresh_title renders the app and screen titles,
    # which come from code-controlled TITLE / SUB_TITLE constants; it only
    # replaces the refresh Textual's own Header performs.
    AllowlistEntry("widgets/safe_header.py", "_refresh_title", "update",
                   "Renders the code-controlled app and screen titles, the same "
                   "text Textual's Header shows — no user/server-origin data."),





    # tool_confirm_modal.py — _confirm_or_reprompt updates the error Static
    # with a fixed 'Type RUN to confirm' hint. The string is a code constant
    # with no user/model/server data, so redaction is a no-op.
    AllowlistEntry("screens/tool_confirm_modal.py", "_confirm_or_reprompt", "update",
                   "Writes a static 'Type RUN to confirm' hint constant — "
                   "no user/model/server-origin data to redact."),

    AllowlistEntry("screens/tool_confirm_modal.py", "_show_time_left", "update",
                   "Writes the seconds left of a countdown — a number, no "
                   "user/model/server-origin data to redact."),

    # ip_ban.py — _load_audit_log: the line `audit_log.write(...)` that
    # writes the '[dim]No audit log entries yet.[/dim]' placeholder is safe.
    # The writes with real IP/msg data are guarded by the demo-mode check.
    AllowlistEntry("screens/ip_ban.py", "_load_audit_log", "write",
                   "Contains both a guarded write (IP/msg scrubbed) and an "
                   "unguarded placeholder write ('[dim]No audit log...[/dim]') "
                   "which is a code-controlled constant string, not user data."),

    # ip_ban.py — error write inside the except block writes a static error msg.
    AllowlistEntry("screens/ip_ban.py", "_load_audit_log", "write",
                   "The except-block write is a static error message with "
                   "the exception type — not raw audit data."),

    # cloudwatch_browser.py — _show_event_detail's update call is guarded
    # inside the method; the allowlist entry covers `update` calls within this
    # function only for Static status messages (e.g., 'Looking up info...')
    # that use display_ip, not raw ip.
    AllowlistEntry("screens/cloudwatch_browser.py", "action_ip_info", "update",
                   "Uses display_ip (already redacted) in the status message "
                   "text — not the raw IP."),

    # chat_panel.py — _update_thinking_status uses update() to show the live
    # streaming text. The token handler now always scrubs display_accumulated
    # on every token before passing it here (C1 fix — heuristic removed).
    AllowlistEntry("widgets/chat_panel.py", "_update_thinking_status", "update",
                   "Receives display_accumulated which is fully scrubbed on every "
                   "token by the token handler (C1: always-scrub, heuristic removed). "
                   "escape_markup also applied inside _update_thinking_status."),

    # chat_panel.py — _show_welcome writes static UI placeholder content.
    AllowlistEntry("widgets/chat_panel.py", "_show_welcome", "update",
                   "Writes static welcome/empty-state content — no user/server data."),

    # Various screens that render instance-dict fields: instance fields are
    # already redacted by on_mount / redact_instances before any screen sees them.
    AllowlistEntry("screens/server_actions.py", "_update_header", "update",
                   "Renders instance dict fields (name, IP) that are already "
                   "redacted in-place by on_mount redact_instances()."),


    # Memory screen — module-name and key columns are taxonomy (scrub is intentionally
    # skipped for those). obs_str and decl_str ARE scrubbed inside _render_table.
    AllowlistEntry("screens/memory.py", "_render_modules", "add_row",
                   "obs_str and decl_str are scrubbed inside _render_modules before "
                   "add_row. module_name and key are taxonomy — not scrubbed by "
                   "design (plan §8 item 7)."),
    # Notes and agent findings: authored text and team names are redacted by
    # the helpers in screens/memory_authored.py, which receive
    # Redact.for_app() (scrub_stream / redact_name in demo mode).
    AllowlistEntry("screens/memory.py", "_render_authored", "update",
                   "notes_renderable() redacts the notes and the team label with "
                   "Redact.for_app() before the panel is updated."),
    AllowlistEntry("screens/memory.py", "_render_findings", "add_row",
                   "finding_rows() redacts titles and team labels with "
                   "Redact.for_app() before the cells reach add_row."),
    AllowlistEntry("screens/memory.py", "_render_findings", "update",
                   "The heading shows counts only; the empty line is fixed text."),
    AllowlistEntry("screens/memory.py", "_show_own_shares", "update",
                   "shared_with_text() gets redaction_service.redact_name in demo mode "
                   "for the team names; the roles and the hint are fixed text."),
    AllowlistEntry("screens/memory_authored.py", "_show_redacted", "update",
                   "Every field goes through Redact.for_app(self.app) (scrub_stream / "
                   "redact_name in demo mode); the server name is the displayed row, "
                   "which the app redacts in place. Re-run on each demo toggle."),

    # fleet_memory.py — shows module status summary (count of modules, last probe
    # time) — no raw output values.
    AllowlistEntry("screens/fleet_memory.py", "_render_fleet_table", "add_row",
                   "Fleet memory table shows module-count summaries and timestamps "
                   "only — no raw_output values that require scrubbing."),
    AllowlistEntry("screens/fleet_memory.py", "_update_row_for_instance", "update",
                   "Live per-row scan update writes the fresh/stale/opted-out count "
                   "summary line (integers) only; status/module/age cells go through "
                   "update_cell_at and carry status markup + counts, not server text."),
    AllowlistEntry("screens/fleet_memory.py", "action_toggle_mark", "update",
                   "Writes _status_line(): the mark count and the status counts "
                   "(integers) only; the name cell goes through update_cell_at with "
                   "the displayed row's name, which the app redacts in place."),
    AllowlistEntry("screens/fleet_memory.py", "_refresh_auto_scan_status", "update",
                   "Writes the auto-scan indicator string derived purely from local "
                   "config ints (enabled flag, interval, last-run epoch) — no "
                   "server-origin data."),
    AllowlistEntry("screens/fleet_memory.py", "action_toggle_auto_scan", "update",
                   "Refreshes the auto-scan indicator after toggling the local config "
                   "flag — code/config-derived markup only, no server-origin data."),

    # ai_analysis.py — status updates are all hard-coded or contain only
    # token counts and line counts (integers), not raw log content.
    AllowlistEntry("screens/ai_analysis.py", "on_mount", "update",
                   "Writes a hard-coded '[dim]Text loaded...[/dim]' status string "
                   "— no user-origin streaming data."),
    AllowlistEntry("screens/ai_analysis.py", "_update_provider_info", "update",
                   "Updates provider picker block with entitlement/plan labels "
                   "— code-controlled strings, not streamed log content."),
    AllowlistEntry("screens/ai_analysis.py", "_update_token_estimate", "update",
                   "Updates token count label with integer estimates — "
                   "code-controlled numeric output, not raw log data."),
    AllowlistEntry("screens/ai_analysis.py", "_fetch_recent_logs", "update",
                   "Writes a hard-coded 'Probing available logs...' status string "
                   "— not log content."),
    AllowlistEntry("screens/ai_analysis.py", "_do_probe_and_pick", "update",
                   "Writes hard-coded status/error strings (no IP, 'No readable log "
                   "files found', 'Error: ...') — exception str may carry exc type "
                   "but not raw log streaming data."),
    AllowlistEntry("screens/ai_analysis.py", "_fetch_log_file", "update",
                   "Writes '[dim]Fetching <log_path>...[/dim]' where log_path is the "
                   "user-chosen path from the config picker — not streamed content."),
    AllowlistEntry("screens/ai_analysis.py", "_run_analysis", "update",
                   "Clears the status widget with an empty string before analysis "
                   "starts — no user data involved."),




    # fleet_memory.py — _populate_table (local path) uses already-redacted
    # instance dicts from self.app.instances (in-place redacted by on_mount).
    AllowlistEntry("screens/fleet_memory.py", "_populate_table", "add_row",
                   "Renders instance dict fields (name, id, provider) from "
                   "self.app.instances which are already redacted in-place by "
                   "on_mount redact_instances()."),
    AllowlistEntry("screens/fleet_memory.py", "_populate_table", "update",
                   "Updates status footer with hard-coded count labels (fresh/stale "
                   "integers) — code-controlled strings, not streaming data."),

    # fleet_memory.py — the onboarding card and banner show fixed product text
    # or the scan's plain progress note ("Scanning N of M…"), never server text.
    AllowlistEntry("screens/fleet_memory.py", "_sync_onboarding_text", "update",
                   "Writes the fixed empty-state / banner sentences or the scan "
                   "progress note, which carries only completed/total counts — "
                   "no server-origin data."),

    # fleet_memory.py — _set_progress writes scan progress markup. The
    # just_finished name embedded in the template is scrubbed at source in
    # scan_one() before being appended to succeeded/failed and passed here.
    AllowlistEntry("screens/fleet_memory.py", "_set_progress", "update",
                   "Progress markup embeds `just_finished` name which is scrubbed "
                   "at source in scan_one() via redact_name() — safe by the time "
                   "it reaches this template."),

    # server_actions.py — _fetch_rdns now scrubs the rDNS hostname via
    # redact_hostname() before embedding it in the info widget — no allowlist entry
    # needed; the lint passes naturally due to the redact_hostname guard.

    # cloudtrail_browser.py — pager update writes static page/total-count strings.
    AllowlistEntry("screens/cloudtrail_browser.py", "_update_pager", "update",
                   "Pager shows 'Page N of M (K events total)' — code-controlled "
                   "count integers, not user streaming data."),

    # cloudtrail_browser.py — the event table draws rows already scrubbed.
    AllowlistEntry("screens/cloudtrail_browser.py", "_populate_table", "add_row",
                   "Draws the rows _event_row() builds, which scrubs usernames, "
                   "source addresses and resource names in demo mode."),

    # cloudtrail_browser.py — fetch status messages are hard-coded strings.
    AllowlistEntry("screens/cloudtrail_browser.py", "action_fetch", "update",
                   "Writes a hard-coded 'Fetching...' status string — no user data."),
    AllowlistEntry("screens/cloudtrail_browser.py", "_fetch_events", "update",
                   "Writes hard-coded status/error strings ('Loading...', 'Error: ...') "
                   "— the error message includes an exception str, not raw AWS data."),

    # cloudwatch_browser.py — pager update and fetch status messages.
    AllowlistEntry("screens/cloudwatch_browser.py", "_update_pager", "update",
                   "Pager writes hard-coded 'Page N of M' count strings — no user data."),
    AllowlistEntry("screens/cloudwatch_browser.py", "action_fetch", "update",
                   "Writes a hard-coded 'Fetching...' status string — no user data."),
    AllowlistEntry("screens/cloudwatch_browser.py", "_fetch_events", "update",
                   "Writes hard-coded status/error strings — exception str only, "
                   "not raw log content."),
    AllowlistEntry("screens/cloudwatch_browser.py", "_cycle_ip_filter", "update",
                   "Writes 'Filter: <label>' where label is from a hard-coded "
                   "tuple of action names — not user-streaming data."),
    AllowlistEntry("screens/cloudwatch_browser.py", "on_account_picker_changed", "update",
                   "Resets the detail pane to its hard-coded placeholder when the "
                   "account changes — no user data."),


    # team_management.py — the Shared Configs pull preview Static contains
    # counts, code-controlled text and entry names that go through
    # _names_for_display, which redacts them in demo mode. (The push form
    # lists server and profile names; it redacts them.)
    AllowlistEntry("screens/team_management.py", "_show_pull_config_form", "update",
                   "Pull preview Static — renders local→remote counts per section "
                   "from diff_against_local; names are redacted by _names_for_display."),
    AllowlistEntry("screens/team_management.py", "_prefill_share_address", "update",
                   "Share Server address note — fixed explanatory text; the addresses "
                   "are only in the picker's options, redacted by _display_server_address."),
    AllowlistEntry("screens/team_management.py", "_refresh_onboarding_strip", "update",
                   "Writes fixed onboarding guidance strings — no server or user values."),
    AllowlistEntry("screens/custom_servers.py", "_show_post_save_row", "update",
                   "Writes a fixed prompt string — no server or user values."),

    # memory.py — sync status and AI summary update UI labels, not raw data.
    AllowlistEntry(
        "screens/memory.py",
        "_refresh_sync_status",
        "update",
        "Updates sync-status labels (last sync time, sync state badge) "
        "— code-controlled status strings, not memory raw_output.",
    ),
    AllowlistEntry(
        "screens/memory.py",
        "_refresh_local_memory_status",
        "update",
        "Updates the local scan freshness label with module counts and "
        "timestamps — never memory raw_output content.",
    ),
    AllowlistEntry(
        "screens/memory.py",
        "_do_ai_summary_flow",
        "update",
        "Updates AI summary UI label with a code-controlled status/error "
        "string — not memory raw_output content.",
    ),
    AllowlistEntry(
        "screens/memory.py",
        "_after_consent",
        "update",
        "Updates AI summary UI label (same function body as "
        "_do_ai_summary_flow due to nested def) — code-controlled string.",
    ),
    AllowlistEntry(
        "screens/memory.py",
        "_refresh_ai_status",
        "update",
        "Updates optional-AI labels from code-controlled provider IDs and "
        "fixed guidance text; never renders summary content.",
    ),
    AllowlistEntry(
        "screens/memory.py",
        "_open_hosted_summary",
        "update",
        "Updates the hosted-summary badge with the fixed ready state; "
        "the decrypted Markdown is rendered separately.",
    ),
    AllowlistEntry(
        "screens/memory_summary.py",
        "on_select_changed",
        "update",
        "Updates consent disclosure from a closed provider-label map; "
        "no user or server content is interpolated.",
    ),
    # fleet_memory.py — shared rows hold a module count, an age and fixed labels;
    # a memory-only row's name, id and provider are redacted when it is built
    # (_memory_only_row) and the redraw only writes those display values.
    AllowlistEntry("screens/fleet_memory.py", "_sync_shared_rows", "update",
                   "dict.update of row fields (count, age, fixed labels); not a widget write."),
    AllowlistEntry("screens/fleet_memory.py", "_redraw_table", "update",
                   "Summary counts only; no server or team name is rendered."),
    AllowlistEntry("screens/fleet_memory.py", "_redraw_table", "add_row",
                   "Writes the rows' display values, which are redacted when the row is built."),
    # chat_panel.py — banner, stats, quota, and consent modal UI labels.
    AllowlistEntry("widgets/chat_panel.py", "_update_memory_banner", "update",
                   "Updates memory injection status banner with a hard-coded "
                   "label string — not streaming AI response content."),
    AllowlistEntry("widgets/chat_panel.py", "_update_stats", "update",
                   "Updates token count/session stats label with numeric counts "
                   "— code-controlled integers, not AI response content."),
    AllowlistEntry("widgets/chat_panel.py", "_update_quota_footer", "update",
                   "Updates quota/entitlement footer label with plan name and "
                   "usage counts — code-controlled strings, not AI content."),
    AllowlistEntry("widgets/chat_panel.py", "_set_banner", "update",
                   "Updates a UI banner with hard-coded status/warning strings "
                   "— not streaming AI content or user data."),
    AllowlistEntry("widgets/chat_panel.py", "_record_consent_answer", "update",
                   "Saves the consent dialog's answer (config flags) and shows a "
                   "hard-coded notification string — not streaming data."),

    # ---------------------------------------------------------------------------
    # Scope-inversion additions (iteration-3): all screens + widgets now linted.
    # Each entry below documents why the un-guarded call is safe.
    # ---------------------------------------------------------------------------

    # ai_conversations_screen.py — on_mount writes empty-string placeholders;
    # _show_empty writes hard-coded no-conversations hints; _set_status writes
    # hard-coded count integers; _set_local_status same pattern.
    AllowlistEntry("screens/ai_conversations_screen.py", "on_mount", "update",
                   "Writes empty-string placeholder ('') to clear the status "
                   "widget on mount — no user-origin data."),
    AllowlistEntry("screens/ai_conversations_screen.py", "_show_empty", "update",
                   "Writes hard-coded 'No previous chats yet' / 'No conversations "
                   "match your filter' hint strings — code-controlled constants."),
    AllowlistEntry("screens/ai_conversations_screen.py", "_set_status", "update",
                   "Writes hard-coded count integers ('N conversations shown') "
                   "— no user-origin streaming data."),
    AllowlistEntry("screens/ai_conversations_screen.py", "_set_local_status", "update",
                   "Writes hard-coded count integers for local session tab "
                   "— same pattern as _set_status."),

    # backup_restore.py — table shows timestamps, file sizes, and config counts
    # (integers + booleans from local file metadata); _set_status writes static
    # result strings.  No server-origin streaming data.
    AllowlistEntry("screens/backup_restore.py", "_render_table", "add_row",
                   "Rows contain only timestamps, byte-sizes, and boolean flags "
                   "from local backup-file metadata — no server-origin streaming data."),
    AllowlistEntry("screens/backup_restore.py", "_set_status", "update",
                   "Writes hard-coded status strings (e.g., 'Restored.') "
                   "— code-controlled constants."),

    # bug_report.py — all update() calls are hard-coded status strings, a
    # redacted-category list (categories are taxonomy like 'ip_address'), a
    # receipt URL/ID, or empty-string clears.  The preview.update(markdown) renders
    # a markdown blob that the bug-report service has already redacted internally
    # (the service redacts before building the payload; _refresh_preview renders
    # that already-redacted payload).
    AllowlistEntry("screens/bug_report.py", "_start_collect", "update",
                   "Writes 'Diagnostics: collecting...' — hard-coded string."),
    AllowlistEntry("screens/bug_report.py", "_do_collect", "update",
                   "Writes hard-coded status strings and a redacted-category list "
                   "(taxonomy like 'ip_address') — no raw server data."),
    AllowlistEntry("screens/bug_report.py", "_refresh_preview", "update",
                   "Renders bug-report preview markdown built by the service after "
                   "its own internal redaction pass — payload is pre-redacted."),
    AllowlistEntry("screens/bug_report.py", "_do_submit", "update",
                   "Writes hard-coded 'Submitting...' and failure retry strings "
                   "— code-controlled constants."),
    AllowlistEntry("screens/bug_report.py", "_show_submission_error", "update",
                   "Writes submission error message via _esc() — exception type "
                   "string from network layer, not raw server data."),
    AllowlistEntry("screens/bug_report.py", "_clear_submission_error", "update",
                   "Writes empty string to clear the error panel "
                   "— no user data involved."),
    AllowlistEntry("screens/bug_report.py", "_show_receipt", "update",
                   "Writes receipt URL and report ID from the Servonaut backend "
                   "— not user-origin server data. URL is a servonaut.io link, "
                   "not a customer hostname."),

    # hetzner_create.py — server types, images, and locations are provider
    # taxonomy from the Hetzner API (product names like 'cx22', 'ubuntu-22.04',
    # 'fsn1'). The renderers for image descriptions and SSH key names redact
    # the user-defined fields before drawing them.
    AllowlistEntry("screens/hetzner_create.py", "_load_server_types", "add_row",
                   "Renders Hetzner product taxonomy (server type names, cores, "
                   "memory, price) — provider-defined strings, not user PII."),
    AllowlistEntry("screens/hetzner_create.py", "_load_locations", "add_row",
                   "Renders Hetzner datacenter taxonomy (fsn1, nbg1 etc.) "
                   "— provider-defined strings, not user PII."),

    # The cloud managers fill their tables from display rows, redacted before
    # rendering. _set_status writes only static count strings.
    AllowlistEntry("screens/_cloud_columns.py", "fill_inventory", "add_row",
                   "Draws the rows the AWS and Hetzner managers pass in, built from "
                   "their display rows (redacted copies in demo mode)."),
    AllowlistEntry("screens/hetzner_manager.py", "_set_status", "update",
                   "Writes hard-coded count strings ('N servers.') or error "
                   "messages that are scrubbed via scrub_stream in the callers "
                   "(_load_instances, _do_lifecycle, _do_delete)."),

    # hetzner_setup.py — connection test writes hard-coded status/result strings.
    # The 'detail' in _do_test_connection is a project label from the API (ok=True
    # path) or an error message (ok=False path). Both are acceptable leakage for
    # a setup screen that is not in scope for demo recording.
    AllowlistEntry("screens/hetzner_setup.py", "_test_connection", "update",
                   "Writes 'Testing connection...' — hard-coded string."),
    AllowlistEntry("screens/hetzner_setup.py", "_do_test_connection", "update",
                   "Writes hard-coded success/failure strings and project label "
                   "from Hetzner API — setup wizard not in demo recording scope."),

    # hetzner_ssh_keys.py — _set_status writes only static count/error strings;
    # key names are scrubbed in _load_keys (CRITICAL-3.7 addition).
    AllowlistEntry("screens/hetzner_ssh_keys.py", "_set_status", "update",
                   "Writes hard-coded count strings ('N keys.') — no user PII."),

    # key_management.py — _check_agent_status writes code-controlled 'Running' /
    # 'Not Running' / 'Unknown' status labels.  on_worker_state_changed scrubs the
    # ssh-add -l output (key file paths + key comments) via scrub_stream before
    # rendering — no allowlist entry needed for on_worker_state_changed.
    AllowlistEntry("screens/key_management.py", "_check_agent_status", "update",
                   "Writes code-controlled SSH agent status labels ('Running', "
                   "'Not Running', 'Unknown') — no user PII."),

    # text_editor_modal.py — _show_warning renders the editor's own prompts.
    AllowlistEntry("screens/text_editor_modal.py", "_show_warning", "update",
                   "Fixed editor prompts plus secret-category labels from "
                   "scan_for_secrets — never the edited text or server data."),

    # log_picker.py — _rebuild_options writes count integers only.
    AllowlistEntry("screens/log_picker.py", "_rebuild_options", "update",
                   "Writes 'N matches (of M total)' count label — "
                   "code-controlled integers, not file content."),

    # login.py — the update() calls below write hard-coded login-flow status
    # strings (OAuth device flow URL, 'Logging in...'). The 'Logged in as'
    # email in _show_logged_in_state / _validate_session is reachable in demo
    # mode (the Account panel is a sidebar entry) and carries its own guard.
    AllowlistEntry("screens/login.py", "_submit", "update",
                   "Writes hard-coded 'Logging in...' / 'Invalid credentials' "
                   "strings — code-controlled login-flow status."),
    AllowlistEntry("screens/login.py", "_show_sign_in_code", "update",
                   "Writes the one-time sign-in code and the sign-in page's address — "
                   "short-lived, issued for this sign-in, no account or server data."),

    # main_menu.py — _update_stats writes server counts (integers, not names).
    AllowlistEntry("screens/main_menu.py", "_update_stats", "update",
                   "Writes total/running/stopped integer counts — "
                   "no server names or IPs involved."),

    # memory_consent_modal.py — _toggle_details shows/hides static detail text.
    AllowlistEntry("screens/memory_consent_modal.py", "_toggle_details", "update",
                   "Toggles display of hard-coded consent detail text "
                   "— code-controlled static content."),

    # memory_export.py — action_start_export writes static 'not available' error.
    AllowlistEntry("screens/memory_export.py", "action_start_export", "update",
                   "Writes '[red]Export service not available.[/red]' — "
                   "hard-coded error string, no user data."),
    AllowlistEntry("screens/memory_export.py", "_sync_open_sync_button", "update",
                   "Writes hard-coded export prompt constants — "
                   "static UI guidance, no user or host data."),

    # memory_keys.py — _update_validation shows local rules and validation results.
    AllowlistEntry("screens/memory_keys.py", "_update_validation", "update",
                   "Only local rules, scores, and validation messages. "
                   "No passphrase values or server data."),

    # memory_share.py — _do_share writes hard-coded status strings for each
    # phase of the share operation; exception is escaped before embedding.
    AllowlistEntry("screens/memory_share.py", "_do_share", "update",
                   "Writes hard-coded phase-status strings ('Fetching member keys', "
                   "'Sharing...', 'Shared successfully') and an _esc()-wrapped "
                   "exception string — no raw memory content."),

    # memory_sync_setup.py — _set_status writes static Rich markup status;
    # _show_setup_error writes escaped exception type; _set_busy writes a
    # caller-supplied message that is always a code-controlled string.
    AllowlistEntry("screens/memory_sync_setup.py", "_set_status", "update",
                   "Writes hard-coded sync-setup status markup from _render_state "
                   "— code-controlled constants, not memory raw_output."),
    AllowlistEntry("screens/memory_sync_setup.py", "_show_setup_error", "update",
                   "Writes escaped exception message from setup flow — exception "
                   "type, not raw server data."),
    AllowlistEntry("screens/memory_sync_setup.py", "_on_move_step", "update",
                   "Writes fixed step labels of the move to the vault — "
                   "code-controlled constants, no server or memory data."),
    AllowlistEntry("screens/memory_sync_setup.py", "_set_busy", "update",
                   "Writes a busy-state message passed from _do_setup — "
                   "always a code-controlled string constant."),
    AllowlistEntry("screens/memory_sync_setup.py", "_do_rotate", "update",
                   "The flagged .update() calls are config_manager.update(memory=...) "
                   "— config persistence of the remember flag, NOT a widget/UI write; "
                   "no server-origin data."),
    AllowlistEntry("screens/memory_sync_setup.py", "_do_forget", "update",
                   "config_manager.update(memory=...) to reset the remember flag — "
                   "config write, not a widget/UI write; no server-origin data."),
    AllowlistEntry("screens/memory_sync_setup.py", "_set_sync_disabled", "update",
                   "config_manager.update(memory=...) persists the Disable sync "
                   "flag — config write, not a widget/UI write."),
    AllowlistEntry("screens/memory_sync_setup.py", "_store_remembered_passphrase", "update",
                   "config_manager.update(memory=...) persists the device-unlock "
                   "expiry — config write, not a widget/UI write."),

    AllowlistEntry("screens/ovh_storage.py", "_load_volumes", "add_row",
                   "Names and attachment IDs pass through demo-aware display "
                   "helpers; remaining columns are size and provider taxonomy."),

    # Billing formatters receive the demo flag; arbitrary errors go through
    # _display_error. Invoice rendering has its own directly detectable guard.
    AllowlistEntry("screens/ovh_billing.py", "_load_current_usage", "update",
                   "Passes demo_mode to _format_current_usage, which hides totals; "
                   "provider errors are shown as a fixed message."),
    AllowlistEntry("screens/ovh_billing.py", "_load_invoices", "update",
                   "Passes demo_mode to _format_spend_history, which hides totals "
                   "and bars; provider errors are shown as a fixed message."),
    AllowlistEntry("screens/ovh_billing.py", "_show_card_error", "update",
                   "Writes a fixed message built from a literal label; the "
                   "provider's error text is only logged."),
    AllowlistEntry("screens/ovh_billing.py", "_show_unreadable_bill", "update",
                   "Writes a fixed message built from a literal label; the "
                   "unreadable bill data is only logged."),
    AllowlistEntry("screens/ovh_billing.py", "refresh_after_demo_toggle", "update",
                   "Only writes the literal Loading placeholder while clearing "
                   "old billing values before guarded reloads."),
    AllowlistEntry("screens/ovh_billing.py", "_reload", "update",
                   "Only writes the literal Loading placeholder while clearing "
                   "the previous account's billing values before guarded reloads."),

    # ovh_cloud_create.py — flavors and images are provider taxonomy.
    AllowlistEntry("screens/ovh_cloud_create.py", "_load_flavors", "add_row",
                   "Renders OVH flavor taxonomy (b2-7, c2-7 etc.) — "
                   "provider-defined product names, not user PII."),
    AllowlistEntry("screens/ovh_cloud_create.py", "_load_images", "add_row",
                   "Renders OVH image taxonomy (Ubuntu 22.04 etc.) — "
                   "provider-defined strings, not user PII."),

    # ovh_dns.py — _show_rdns_form displays an IP and IP block the user just
    # selected from the table (those values are already scrubbed in _load_rdns).
    AllowlistEntry("screens/ovh_dns.py", "_show_rdns_form", "update",
                   "Displays IP and IP block from a row already scrubbed in "
                   "_load_rdns when demo_mode is on — safe by the time the form "
                   "is populated."),
    AllowlistEntry("screens/ovh_dns.py", "on_account_picker_changed", "update",
                   "Clears the selected-zone label with an empty string when "
                   "another account is picked."),

    # ovh_firewall.py — _update_status_widget writes hard-coded
    # 'Firewall: Enabled/Disabled' strings.
    AllowlistEntry("screens/ovh_firewall.py", "_update_status_widget", "update",
                   "Writes '[green]Firewall: Enabled[/green]' or "
                   "'[red]Firewall: Disabled[/red]' — hard-coded status strings."),

    # ovh_manager.py — _render_table feeds from self._instances which is now
    # redacted in-place before rendering (CRITICAL-3.2 fix). _set_status writes
    # static count strings or error messages scrubbed in callers.
    AllowlistEntry("screens/ovh_manager.py", "_render_table", "add_row",
                   "self._instances are the display rows display_rows() derives "
                   "from the fetched ones (redacted copies in demo mode) — safe "
                   "by the time they reach add_row."),
    AllowlistEntry("screens/ovh_manager.py", "_set_status", "update",
                   "Writes hard-coded count strings or error messages that are "
                   "scrubbed via scrub_stream in the callers."),

    # ovh_reinstall.py / ovh_resize.py — images and models are taxonomy.
    AllowlistEntry("screens/ovh_reinstall.py", "_load_images", "add_row",
                   "Renders OVH reinstall image taxonomy "
                   "— provider-defined strings, not user PII."),
    AllowlistEntry("screens/ovh_resize.py", "_load_models", "add_row",
                   "Renders OVH resize model taxonomy (VPS plan names) "
                   "— provider-defined strings, not user PII."),

    # ovh_setup.py — connection test and consumer-key request write hard-coded
    # status and result strings.
    AllowlistEntry("screens/ovh_setup.py", "_do_request_consumer_key", "update",
                   "Writes hard-coded consumer-key request status strings "
                   "— code-controlled constants."),
    AllowlistEntry("screens/ovh_setup.py", "_test_connection", "update",
                   "Writes 'Testing connection...' — hard-coded string."),
    AllowlistEntry("screens/ovh_setup.py", "_do_test_connection", "update",
                   "Writes hard-coded success/failure strings from OVH setup "
                   "— setup wizard not in demo recording scope."),

    # ovh_snapshots.py — _load_vps_backup_status writes hard-coded
    # 'No backup' / 'Enabled' status strings.
    AllowlistEntry("screens/ovh_snapshots.py", "_load_vps_backup_status", "update",
                   "Writes hard-coded backup-status strings ('No automated backup "
                   "configured', state label) — code-controlled constants."),

    # ovh_ssh_keys.py — _refresh writes a status label; _set_status writes
    # count/error strings.  Key names are scrubbed in _load_keys.
    AllowlistEntry("screens/ovh_ssh_keys.py", "_render_project_label", "update",
                   "Writes the project id through _display_project_id(), which "
                   "returns the demo-mode stand-in when demo mode is on."),
    AllowlistEntry("screens/ovh_ssh_keys.py", "_set_status", "update",
                   "Writes hard-coded count strings ('N keys.') "
                   "— no user PII."),
    AllowlistEntry("screens/ovh_ssh_keys.py", "on_account_picker_changed", "update",
                   "Clears the project label with an empty string when another "
                   "account is picked."),

    # scan_results.py — status messages (_load_cached_results, action_scan_now,
    # on_worker_state_changed) are count-based or hard-coded; _populate_table
    # is now scrubbed.
    AllowlistEntry("screens/scan_results.py", "_load_cached_results", "update",
                   "Writes 'Loaded N cached results' (count integer) or "
                   "'No scan results.' — code-controlled strings."),
    AllowlistEntry("screens/scan_results.py", "action_scan_now", "update",
                   "Writes 'Scanning server...' — hard-coded string."),
    AllowlistEntry("screens/scan_results.py", "on_worker_state_changed", "update",
                   "Writes 'Scan completed: N results found' (count integer) or "
                   "hard-coded failure/empty strings — no raw content."),

    # secrets.py — _render_cards writes hard-coded card-placeholder markup;
    # _render_unauthenticated / _render_free_tier / _render_bitwarden /
    # _render_local write hard-coded configuration-state labels (no secret values,
    # only provider/plan indicators).
    AllowlistEntry("screens/secrets.py", "_render_cards", "update",
                   "Writes hard-coded card-placeholder markup for the secrets "
                   "provider state — no secret values, only status labels."),
    AllowlistEntry("screens/secrets.py", "_render_unauthenticated", "update",
                   "Writes hard-coded 'login required' markup "
                   "— code-controlled string."),
    AllowlistEntry("screens/secrets.py", "_render_free_tier", "update",
                   "Writes hard-coded 'upgrade required' markup "
                   "— code-controlled string."),
    AllowlistEntry("screens/secrets.py", "_render_bitwarden", "update",
                   "Writes hard-coded Bitwarden config-state labels "
                   "(project name from config shown in _render_bitwarden is a "
                   "user-chosen label, but secrets config screens are excluded "
                   "from demo recording scope per spec §2)."),
    AllowlistEntry("screens/secrets.py", "_render_local", "update",
                   "Writes hard-coded 'local store' provider label "
                   "— code-controlled string."),

    # findings.py — the inbox's state/pill/progress writers emit
    # code-controlled markup only: gate-state labels, severity/status
    # counts, filter names, and scan-progress lines whose only dynamic
    # part is the Servonaut-defined detector module name. Finding
    # titles / instance ids / evidence (the user-infra-bearing strings)
    # flow through _populate_table and _render_finding, which call the
    # redact_demo_* helpers and are therefore guard-detected.
    AllowlistEntry("screens/findings.py", "_render_gate", "update",
                   "Writes hard-coded unavailable-state pill markup "
                   "— code-controlled string."),
    AllowlistEntry("screens/findings.py", "_render_unauthenticated", "update",
                   "Writes hard-coded 'sign in required' markup "
                   "— code-controlled string."),
    AllowlistEntry("screens/findings.py", "_render_upgrade", "update",
                   "Writes hard-coded 'upgrade required' markup plus the "
                   "escaped server entitlement reason (plan copy, no "
                   "user-infra strings)."),
    AllowlistEntry("screens/findings.py", "_load_worker", "update",
                   "Writes hard-coded loading/failure pill labels "
                   "— code-controlled strings."),
    AllowlistEntry("screens/findings.py", "_update_pill", "update",
                   "Renders severity names + numeric counts only "
                   "— no hostnames, IPs, or instance identifiers."),
    AllowlistEntry("screens/findings.py", "_update_filter_line", "update",
                   "Renders filter values from the fixed status/severity "
                   "vocabularies plus numeric paging counts."),
    AllowlistEntry("screens/findings.py", "_set_progress", "update",
                   "Renders scan-progress lines whose only dynamic part is "
                   "the Servonaut-defined detector module name and numeric "
                   "counts — no user-infra strings."),

    # secrets_list.py — _render_loading writes a static placeholder.
    AllowlistEntry("screens/secrets_list.py", "_render_loading", "update",
                   "Writes '[dim]Loading names…[/dim]' — hard-coded placeholder."),

    # NOTE: the former monolithic screens/settings.py was split into the
    # screens/settings/ package (one panel module per category under
    # screens/settings/panels/).  The streaming-write lint scans the top level
    # of screens/ and widgets/ only (non-recursive glob), so panel modules are
    # not lint targets and need no allowlist entries here.  The migrated panels
    # preserve their demo-mode guards where they render server-origin data
    # (e.g. BwSshPanel._refresh_bw_ssh_status still replaces vault_url with
    # "[redacted]" before update() when demo_mode is active).

    # snapshot_manager.py — _submit writes static validation error strings;
    # _set_status writes hard-coded count/result strings.
    AllowlistEntry("screens/snapshot_manager.py", "_submit", "update",
                   "Writes hard-coded label validation error strings "
                   "('Label cannot be empty', 'Label must be 100 chars') "
                   "— code-controlled constants."),
    AllowlistEntry("screens/snapshot_manager.py", "_set_status", "update",
                   "Writes hard-coded count strings ('N snapshots.') or static "
                   "error messages — no server-origin data."),

    # instance_table.py — _refresh_table feeds from self._filtered_instances
    # which comes from self.app.instances already redacted in-place by
    # on_mount/redact_instances() — safe by the time add_row is called.
    AllowlistEntry("widgets/instance_table.py", "_refresh_table", "add_row",
                   "Feeds from self._filtered_instances from self.app.instances "
                   "which is already redacted in-place by on_mount redact_instances() "
                   "— safe by the time add_row is called."),

    # progress_indicator.py — start() receives a caller-supplied message that is
    # always a hard-coded string constant at all call sites; stop() writes ''.
    AllowlistEntry("widgets/progress_indicator.py", "start", "update",
                   "Receives message from callers that are always hard-coded "
                   "string constants (e.g., 'Loading...') — no user-origin data."),
    AllowlistEntry("widgets/progress_indicator.py", "stop", "update",
                   "Writes empty string to hide the indicator — no user data."),

    # Local state/PID are product metadata; error reasons use the same
    # known-identifier and stream display redaction as backend diagnostics.
    AllowlistEntry("widgets/relay_indicator.py", "_refresh_local", "update",
                   "Writes state and owner PID/mode plus a reason protected by "
                   "display_text before literal Content assembly."),

    # server_actions.py — _run_ssh_probe writes a private key to a tmpfile
    # (tempfile.NamedTemporaryFile). `tf.write(private_key_body)` is a filesystem
    # write, not a widget write — no user-visible UI widget is involved, and the
    # key material comes from the local Bitwarden vault (not streamed server data).
    AllowlistEntry("screens/server_actions.py", "_run_ssh_probe", "write",
                   "tf.write() is a tempfile filesystem write of the BW private key "
                   "— not a widget write. No user-visible UI surface involved."),

    # server_actions.py — dashboard focus-help line writes the description of the
    # focused action button from the _ACTION_HELP constant dict (hard-coded
    # strings) plus a code-controlled "click to run" suffix. No server data.
    AllowlistEntry("screens/server_actions.py", "on_descendant_focus", "update",
                   "Writes the focused action's description from the _ACTION_HELP "
                   "constant dict — hard-coded strings, no server-origin data."),

    # server_actions.py — live resource monitor. _set_live_text renders the
    # formatted CPU/RAM/load/disk/uptime panel: numeric metrics from /proc, free
    # and df with no hostnames or IPs.
    # action_toggle_live and _stop_live_stats write hard-coded status/idle strings.
    AllowlistEntry("screens/server_actions.py", "_set_live_text", "update",
                   "Renders numeric CPU/RAM/load/disk/uptime metrics from /proc, "
                   "free and df — structured numbers, no hostnames or IPs."),
    AllowlistEntry("screens/server_actions.py", "action_toggle_live", "update",
                   "Writes a hard-coded 'Live stats: connecting…' status string "
                   "— code-controlled constant, no server data."),
    AllowlistEntry("screens/server_actions.py", "_stop_live_stats", "update",
                   "Writes the hard-coded idle text ('Live stats: off — press w…') "
                   "— code-controlled constant, no server data."),

    # ---------------------------------------------------------------------------
    # load_text — TextArea content (added to _GUARDED_ATTRS in iteration-4)
    # ---------------------------------------------------------------------------

    # ai_analysis.py — on_mount loads self._text into the TextArea. self._text is
    # the text passed by the caller at construction time; it comes from
    # log_viewer's scrubbed _content_buffer (already scrubbed before passing here).
    AllowlistEntry("screens/ai_analysis.py", "on_mount", "load_text",
                   "Loads self._text which is supplied by the caller from "
                   "log_viewer's already-scrubbed _content_buffer — safe at "
                   "the point of load_text."),

    # ai_analysis.py — _apply_filter loads filtered lines from self._raw_text.
    # self._raw_text is assigned only from display_log_text which is scrubbed
    # via scrub_stream in _do_fetch_log before being stored — safe.
    AllowlistEntry("screens/ai_analysis.py", "_apply_filter", "load_text",
                   "_raw_text is scrubbed at assignment in _do_fetch_log "
                   "via scrub_stream before being stored — filtered view is safe."),

    # ai_analysis.py — _clear_filter restores self._raw_text directly.
    # Same reasoning as _apply_filter above.
    AllowlistEntry("screens/ai_analysis.py", "_clear_filter", "load_text",
                   "_raw_text is scrubbed at assignment in _do_fetch_log "
                   "via scrub_stream — restoring the unfiltered view is safe."),

    # ai_analysis.py — _run_analysis clears the output TextArea with an empty
    # string before analysis starts — no user data involved.
    AllowlistEntry("screens/ai_analysis.py", "_run_analysis", "load_text",
                   "Loads empty string ('') to clear the output TextArea before "
                   "analysis — no user data."),

    # instance_list.py — _update_detail_panel loads either '' (no selection)
    # or a formatted string built from self._instances fields. All three callers
    # of _update_table() (fetch_instances/background_refresh, ovh_refresh,
    # hetzner_refresh) apply redact_instances() before calling _update_table(),
    # so every path that adds data to self._instances redacts it first. All
    # fields are fake by the time load_text is called.
    AllowlistEntry("screens/instance_list.py", "_update_detail_panel", "load_text",
                   "Loads '' (no selection) or instance fields from "
                   "self._instances. All three populate-callers redact their "
                   "fresh provider data before calling _update_table(); safe "
                   "by the time load_text is called."),

    # instance_list.py — _update_inspector_panel writes either a fixed
    # "No server selected" line or the header for the selected row of
    # self._instances. Every path that fills self._instances goes through
    # replace_instances(), which redacts in demo mode, and a demo toggle
    # redraws through refresh_after_demo_toggle(), so the header only ever
    # shows redacted values.
    AllowlistEntry("screens/instance_list.py", "_update_inspector_panel", "update",
                   "Writes a fixed placeholder or the selected row of "
                   "self._instances. Rows enter the list through "
                   "replace_instances(), which redacts in demo mode; proven "
                   "per row by test_fleet_inspector's demo-mode test."),

    # instance_list.py — the filter summary and the "updated ago" label are
    # built from fixed words and numbers only (counts, filter names, an age);
    # no server text is placed in them.
    AllowlistEntry("screens/instance_list.py", "_sync_summary", "update",
                   "Fixed words and counts; never server text."),
    AllowlistEntry("screens/instance_list.py", "_sync_updated", "update",
                   "A fixed 'Updated/Cached <age>' phrase; never server text."),

    # instance_list.py — _mark_changes merges into a plain dict of server id ->
    # marker word; it is dict.update, not a widget write.
    AllowlistEntry("screens/instance_list.py", "_mark_changes", "update",
                   "dict.update on the marker map; not a widget write."),

    # instance_list.py — _render_load shows each provider's failure reason, the
    # one piece of server-origin text in the load report. It reaches the
    # widget only after display_text() (the demo-mode redaction of free text)
    # and is placed as literal content; the demo-mode test in
    # test_fleet_filters_behaviour proves it.
    AllowlistEntry("screens/instance_list.py", "_render_load", "update",
                   "Failure reasons pass through display_text() before they "
                   "are placed; the rest is fixed words and counts."),

    # chat_panel.py — _send clears the chat input TextArea with '' after reading
    # the user's message — no server-origin data involved.
    AllowlistEntry("widgets/chat_panel.py", "_send", "load_text",
                   "Loads empty string ('') to clear the chat input field after "
                   "reading the user's own message — no server-origin data."),

    # aws_manager.py — _render_table feeds from self._instances which is
    # redacted in-place by redact_instances() in _load_instances() before
    # _render_table is called. _set_status writes only hard-coded count strings
    # or error messages already scrubbed via scrub_stream() in callers.
    AllowlistEntry("screens/aws_manager.py", "_set_status", "update",
                   "Writes hard-coded count strings ('N instances.') or error "
                   "messages already scrubbed via scrub_stream() in the callers "
                   "(_load_instances, _do_lifecycle, _do_terminate)."),

    # bw_vault_manager.py — _render_table scrubs item/server names via
    # scrub_stream in demo mode before add_row; _set_status writes static count
    # strings or error messages already scrubbed via _demo_safe() in _load.
    AllowlistEntry("screens/bw_vault_manager.py", "_set_status", "update",
                   "Writes hard-coded status/count strings or error messages "
                   "already scrubbed via _demo_safe() (scrub_stream) in _load; "
                   "the folder name is local user config, escaped for markup."),

    # vault_auto_bind.py — the intro above the review table.
    AllowlistEntry("screens/vault_auto_bind.py", "_load", "update",
                   "Static intro text; in team mode it names the team only "
                   "through scrub_for_display (display_text, which runs "
                   "redact_display_text), so the team name is scrubbed."),

    # aws_create.py — EC2 launch wizard outside demo recording scope.
    # Region names, AMI IDs/names, instance type names, and VPC resource IDs
    # are AWS infrastructure taxonomy (provider-defined strings). Key pair
    # names are user-controlled but this wizard runs before demo recording.
    AllowlistEntry("screens/aws_create.py", "_load_regions", "add_row",
                   "Renders AWS region names (us-east-1, eu-west-1 etc.) "
                   "— provider-defined taxonomy, no user PII."),
    AllowlistEntry("screens/aws_create.py", "_load_amis", "add_row",
                   "Renders AMI IDs and names (provider taxonomy, e.g. "
                   "al2023-ami-*, ubuntu/images/*) — setup wizard outside "
                   "demo recording scope per §7 of the demo-mode spec."),
    AllowlistEntry("screens/aws_create.py", "_load_instance_types", "add_row",
                   "Renders EC2 instance type taxonomy (t3.micro, m6i.large etc.) "
                   "— provider-defined strings, not user PII."),
    AllowlistEntry("screens/aws_create.py", "_load_subnets", "add_row",
                   "Renders VPC subnet IDs, AZs, and CIDR blocks "
                   "— provider-defined infrastructure taxonomy; setup wizard "
                   "outside demo recording scope per §7 of the demo-mode spec."),
    AllowlistEntry("screens/aws_create.py", "_load_security_groups", "add_row",
                   "Renders security group IDs and names — provider-defined "
                   "infrastructure taxonomy; setup wizard outside demo recording "
                   "scope per §7 of the demo-mode spec."),

    # object_storage.py — _set_status writes only code-controlled count strings
    # ("N bucket(s)", "N folder(s), M object(s)") or loading/error status text
    # whose error payload is pre-scrubbed by scrub() in callers before being
    # passed to _set_status.
    AllowlistEntry("screens/object_storage.py", "_set_status", "update",
                   "Writes hard-coded count strings ('N buckets.') or loading "
                   "status text. Error payloads are pre-scrubbed via scrub() "
                   "in callers before being passed here — no raw user data."),
    AllowlistEntry("screens/theme_name_prompt.py", "_show_error", "update",
                   "Local validation messages for a new theme file name: fixed "
                   "text plus the name the user is typing, which is limited to "
                   "[a-z0-9-] — no server, account or service data."),
    # agent_activity.py — header/summary and pager only display numeric counts,
    # elapsed ms, and fixed enum labels (origins, transport names, command
    # categories); table rows and detail text scrub through scrub_text().
    AllowlistEntry("screens/agent_activity.py", "_render_header_and_summary", "update",
                   "Renders numeric call counts, query latency, and fixed enum "
                   "labels (origin, transport, command category) — no hosts or PII."),
    AllowlistEntry("screens/agent_activity.py", "_update_pager", "update",
                   "Renders page index and total match count ('Page X of Y') — "
                   "numeric pagination chrome only."),
    AllowlistEntry("screens/agent_activity.py", "_set_loading_state", "update",
                   "Writes static 'Loading activity...' status text only — "
                   "no user or server data."),

    # Console and Files (the screens that replaced the command overlay, the
    # log viewer, the file browser and the transfer screen).
    AllowlistEntry("screens/console.py", "_apply_narrow_labels", "update",
                   "Switches the Run hint between two fixed strings for the width class."),
    AllowlistEntry("screens/console.py", "_update_prompt", "update",
                   "_prompt shows the server label and working folder through display_text "
                   "(known identifiers and stream scrubbing) before the literal update."),
    AllowlistEntry("widgets/console_tab.py", "_write_entry", "write",
                   "Writes entries of the tab's own buffer: stream lines are scrubbed on the "
                   "reader thread before they are stored, local lines in write_line, and "
                   "refresh_after_demo_toggle scrubs the buffer again before it redraws."),
    AllowlistEntry("widgets/console_tab.py", "_update_count", "update",
                   "Writes the filter's 'N of M' counts, never a line."),
    AllowlistEntry("widgets/console_tab.py", "_update_status", "update",
                   "The followed path passes display_text; the other parts are fixed state "
                   "words, an exit code and the filter's hidden-line count."),
    AllowlistEntry("screens/files.py", "_set_state", "update",
                   "The title carries the server name through _shown_server (display_text) "
                   "and a fixed connection state word."),
    AllowlistEntry("screens/files.py", "_refresh_names", "update",
                   "Redraws the same title built by _title_content, whose server name passes "
                   "display_text."),
    AllowlistEntry("screens/files.py", "_save_sort", "update",
                   "config_manager.update(files_sort=...) saves the panes' column order to "
                   "config.json; nothing is drawn."),
    AllowlistEntry("screens/files_dialogs.py", "_refresh_preview", "update",
                   "The full resulting path passes _shown (display_text, single line, literal); "
                   "the problem text is one of two fixed messages."),
    AllowlistEntry("screens/files_dialogs.py", "_submit", "update",
                   "Shows a fixed validation message; the typed value is not echoed."),
    AllowlistEntry("widgets/file_pane.py", "_render_all", "add_row",
                   "Row names pass _display (display_text) in _row_cells; size, date and "
                   "permission cells are not identifiers."),
    AllowlistEntry("widgets/file_pane.py", "_render_chrome", "update",
                   "The path, source label and listing error pass _display; the marks and "
                   "item counts are numbers."),
    AllowlistEntry("screens/listed_twice.py", "_draw", "add_row",
                   "Every cell comes from _cells, which takes demo mode's stand-in rows."),
    AllowlistEntry("screens/listed_twice.py", "_follow_cursor", "update",
                   "Shows cells of _cells (demo stand-ins) or a fixed sentence."),
    AllowlistEntry("screens/listed_twice.py", "action_back", "update",
                   "Adds pair keys to a set; nothing is drawn."),
    AllowlistEntry("widgets/transfer_queue_panel.py", "_draw", "update",
                   "File name, destination and status text all pass display_text (single "
                   "line, literal) before they are drawn."),
    AllowlistEntry("widgets/transfer_queue_panel.py", "_sync_chrome", "update",
                   "Writes transfer counts, and the one-line summary whose running file name "
                   "passes display_text."),
]

# Build a fast lookup set: (relative_file_path, func_name, attr_name)
_ALLOWLIST_SET: Set[tuple] = {
    (e.file, e.func, e.attr) for e in _ALLOWLIST
}

# Some function names appear in the allowlist for multiple attrs
_ALLOWLIST_FUNC_ATTR_SET: Set[tuple] = {
    (e.file, e.func, e.attr) for e in _ALLOWLIST
}


# ---------------------------------------------------------------------------
# AST analysis helpers
# ---------------------------------------------------------------------------


class _GuardedCallFinder(ast.NodeVisitor):
    """Finds all method calls matching _GUARDED_ATTRS and checks for a
    scrub_stream / redact_* call in the same function body.

    LIMITATION (intentional): the check is function-scoped, not
    call-site-scoped. A function that contains one guarded scrub_stream
    call AND a separate unguarded streaming write in the same body will
    PASS. This sweep catches "a screen forgot demo mode entirely"; it
    does NOT catch "row A was scrubbed, row B in the same method was
    not". Per-call dataflow analysis is out of scope — treat a green
    lint as necessary, not sufficient. Per-call correctness is the job
    of the per-screen coverage tests and the security review.
    """

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.violations: List[str] = []
        self._current_func: str = "module"
        self._func_stack: List[str] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node.name)
        self._current_func = node.name
        # Collect all Call nodes in this function body
        calls_in_func = [
            n for n in ast.walk(node)
            if isinstance(n, ast.Call)
        ]
        guarded_calls = [
            c for c in calls_in_func
            if (
                isinstance(c.func, ast.Attribute)
                and c.func.attr in _GUARDED_ATTRS
            )
        ]
        # Check whether this function also contains a scrub/redact call
        has_redaction = any(
            (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and (
                    n.func.attr.startswith("scrub")
                    or n.func.attr.startswith("redact")
                )
            )
            or (
                isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name)
                and (
                    n.func.id.startswith("scrub")
                    or n.func.id.startswith("redact")
                    or n.func.id in _KEY_FIELD_DISPLAYS
                )
            )
            or (
                # demo_mode guard check — presence of the guard is sufficient signal
                isinstance(n, ast.If)
                and _contains_demo_mode_check(n)
            )
            for n in ast.walk(node)
        )

        for call in guarded_calls:
            attr = call.func.attr
            key = (self.rel_path, node.name, attr)
            if key in _ALLOWLIST_FUNC_ATTR_SET:
                continue  # Explicitly allow-listed
            if not has_redaction:
                self.violations.append(
                    f"{self.rel_path}::{node.name}() uses .{attr}() "
                    f"(line {call.lineno}) without a scrub/redact guard "
                    f"— add demo-mode guard or add to _ALLOWLIST with justification."
                )

        self.generic_visit(node)
        self._func_stack.pop()
        self._current_func = self._func_stack[-1] if self._func_stack else "module"

    # Also handle async functions
    visit_AsyncFunctionDef = visit_FunctionDef


def _contains_demo_mode_check(node: ast.If) -> bool:
    """Return True if the If-test references demo_mode (heuristic)."""
    src = ast.unparse(node.test) if hasattr(ast, "unparse") else ""
    return "demo_mode" in src


def _find_violations(path: Path) -> List[str]:
    """Parse one Python file and return lint violations."""
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return [f"SyntaxError in {path}: {exc}"]

    rel_path = str(path.relative_to(_SRC_ROOT))
    finder = _GuardedCallFinder(rel_path)
    finder.visit(tree)
    return finder.violations


# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------


def _collect_target_files() -> List[Path]:
    """Return all .py files under screens/ and widgets/, excluding __init__.py."""
    paths: List[Path] = []
    for d in _TARGET_DIRS:
        paths.extend(sorted((_SRC_ROOT / d).glob("*.py")))
    return [p for p in paths if p.name != "__init__.py"]


def test_no_unguarded_streaming_writes() -> None:
    """Every .write()/.update()/.append_output()/.append_error() on streaming
    content must either have a demo-mode guard or appear in _ALLOWLIST.
    """
    target_files = _collect_target_files()
    assert target_files, "No target files found — check _SCREENS_DIR / _WIDGETS_DIR paths"

    all_violations: List[str] = []
    for path in target_files:
        violations = _find_violations(path)
        all_violations.extend(violations)

    if all_violations:
        report = "\n".join(f"  - {v}" for v in all_violations)
        pytest.fail(
            f"Demo-mode lint: {len(all_violations)} unguarded streaming write(s) found:\n"
            f"{report}\n\n"
            "Fix: add a demo-mode guard (if self.app.demo_mode and self.app.redaction_service:)\n"
            "  OR add an AllowlistEntry to _ALLOWLIST in tests/test_demo_mode_lint.py\n"
            "  with a one-line justification."
        )


def test_allowlist_entries_reference_real_files() -> None:
    """Every allowlist entry must reference an existing file to catch stale entries."""
    missing = []
    for entry in _ALLOWLIST:
        full_path = _SRC_ROOT / entry.file
        if not full_path.exists():
            missing.append(f"{entry.file} (allowlist entry for {entry.func}.{entry.attr})")
    if missing:
        report = "\n".join(f"  - {m}" for m in missing)
        pytest.fail(
            f"Stale _ALLOWLIST entries point to non-existent files:\n{report}\n"
            "Remove or update the entry."
        )


# ---------------------------------------------------------------------------
# Demo-toggle lint: screens that redact must redraw when demo mode flips
# ---------------------------------------------------------------------------
#
# ctrl+shift+d flips demo mode while screens are open. The app then calls
# ``refresh_after_demo_toggle()`` on every screen on the stack; a screen
# without it keeps showing what it drew for the previous mode — real names
# and addresses on a recording. Every screen or settings panel that renders
# redactable data (it consults demo mode or the redaction helpers) must
# implement the hook, inherit it, or be listed here with a reason.

_REDACTION_MARKERS = re.compile(
    r"demo_mode|redaction_service|scrub_stream|\bredact_\w+\(|display_rows\("
    r"|connection_instance\(|real_instance_id\(|shown_label\("
)

_REOPEN = (
    "Opened for one task from a row or action; not redrawn on toggle yet — "
    "close and reopen it after switching demo mode."
)
_TOGGLE_HOOK_ALLOWLIST = {
    ("screens/ai_analysis.py", "AIAnalysisScreen"): _REOPEN,
    ("screens/ai_conversations_screen.py", "AIConversationsScreen"): _REOPEN,
    ("screens/bug_report.py", "BugReportScreen"):
        "The preview is scrubbed of the server inventory in and out of demo "
        "mode, so nothing on it depends on the toggle.",
    ("screens/bw_dir_picker.py", "BwDirPickerModal"): _REOPEN,
    ("screens/bw_item_picker.py", "BwItemPickerModal"): _REOPEN,
    ("screens/db_coverage_view.py", "DbCoverageScreen"): _REOPEN,
    ("screens/db_credential_scan.py", "DbCredentialScanScreen"): _REOPEN,
    ("screens/db_fleet_scan.py", "DbFleetScanScreen"): _REOPEN,
    ("screens/db_scan_roots.py", "DbScanRootsScreen"): _REOPEN,
    ("screens/findings.py", "FindingDetailScreen"): _REOPEN,
    ("screens/fleet_memory.py", "FleetScanSummaryModal"): _REOPEN,
    ("screens/login.py", "LoginScreen"): _REOPEN,
    ("screens/main_menu.py", "MainMenuScreen"): _REOPEN,
    ("screens/memory_drift.py", "DriftDiffScreen"): _REOPEN,
    ("screens/memory_export.py", "MemoryExportScreen"): _REOPEN,
    ("screens/object_storage.py", "ObjectStorageScreen"): _REOPEN,
    ("screens/ovh_cloud_create.py", "OVHCloudCreateScreen"): _REOPEN,
    ("screens/ovh_reinstall.py", "OVHReinstallScreen"): _REOPEN,
    ("screens/ovh_resize.py", "OVHResizeScreen"): _REOPEN,
    ("screens/ovh_snapshots.py", "OVHSnapshotsScreen"): _REOPEN,
    ("screens/ovh_storage.py", "OVHStorageScreen"): _REOPEN,
    ("screens/scan_results.py", "ScanResultsScreen"): _REOPEN,
    ("screens/secrets_setup.py", "SecretsSetupScreen"): _REOPEN,
    ("screens/snapshot_manager.py", "SnapshotManagerScreen"): _REOPEN,
    ("screens/ssh_ref_editor.py", "SshRefEditorModal"): _REOPEN,
    ("screens/team_management.py", "TeamManagementScreen"): _REOPEN,
}

_HOOK = "refresh_after_demo_toggle"


class _ScreenClass(NamedTuple):
    rel_path: str
    name: str
    bases: tuple
    source: str
    defines_hook: bool


def _screen_like(bases: tuple) -> bool:
    return any("Screen" in base or "SettingsPanel" in base for base in bases)


def _screen_classes() -> List[_ScreenClass]:
    classes: List[_ScreenClass] = []
    for path in sorted((_SRC_ROOT / "screens").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            bases = tuple(ast.unparse(base) for base in node.bases)
            defines = any(
                isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name == _HOOK
                for item in node.body
            )
            classes.append(_ScreenClass(
                str(path.relative_to(_SRC_ROOT)), node.name, bases,
                ast.get_source_segment(source, node) or "", defines,
            ))
    return classes


def _has_hook(cls: _ScreenClass, by_name: dict) -> bool:
    if cls.defines_hook:
        return True
    for base in cls.bases:
        parent = by_name.get(base.split("[")[0].split(".")[-1])
        if parent is not None and parent is not cls and _has_hook(parent, by_name):
            return True
    return False


def test_screens_that_redact_redraw_on_demo_toggle() -> None:
    classes = _screen_classes()
    by_name = {cls.name: cls for cls in classes}
    missing = [
        f"{cls.rel_path}::{cls.name}"
        for cls in classes
        if _screen_like(cls.bases)
        and _REDACTION_MARKERS.search(cls.source)
        and not _has_hook(cls, by_name)
        and (cls.rel_path, cls.name) not in _TOGGLE_HOOK_ALLOWLIST
    ]
    if missing:
        pytest.fail(
            "These screens render redactable data but do not redraw when demo "
            "mode is toggled:\n  - " + "\n  - ".join(missing) + "\n\n"
            f"Fix: implement {_HOOK}() (redraw from the data already loaded; "
            "the app calls it on every screen on the stack), or add the class "
            "to _TOGGLE_HOOK_ALLOWLIST in tests/test_demo_mode_lint.py with a reason."
        )


def test_toggle_hook_allowlist_is_current() -> None:
    """An entry must name a real class that still lacks the hook."""
    classes = _screen_classes()
    by_name = {cls.name: cls for cls in classes}
    known = {(cls.rel_path, cls.name): cls for cls in classes}
    stale = [
        f"{path}::{name}"
        for path, name in _TOGGLE_HOOK_ALLOWLIST
        if (path, name) not in known or _has_hook(known[(path, name)], by_name)
    ]
    assert not stale, f"Remove these _TOGGLE_HOOK_ALLOWLIST entries: {stale}"


def test_the_app_redraws_every_screen_on_the_stack() -> None:
    """The toggle must walk the whole stack, not just the active screen.

    ``App.query`` never reaches widgets on screens, and a suspended screen
    must be right when the user returns to it.
    """
    source = (_SRC_ROOT / "app.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    method = next(
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and node.name == "_refresh_screens_after_demo_toggle"
    )
    body = ast.unparse(method)
    assert "self.screen_stack" in body
    assert _HOOK in body


# Settings fields whose id names an identifier of the user's infrastructure:
# key paths, logins, hosts, account/project/collection ids, ARNs, URLs and
# file paths (a path can carry a login or a customer's name).
_IDENTIFIER_FIELD = re.compile(
    r"ssh_key|default_key|username|_user$|host|project|bastion|subscription"
    r"|resource_group|client_id|(^|_)arns?(_|$)|external_id|_id$|_ids$"
    r"|_url$|_path$|collection|vault_(url|folder)"
)
_SETTINGS_FIELD_ALLOWLIST = {
    ("connections.py", "pf_bastion_host"):
        "Profile form: only filled for editing, which demo mode refuses; "
        "the profiles table redacts bastion host and user.",
    ("connections.py", "pf_bastion_user"): "Profile form: see pf_bastion_host.",
    ("connections.py", "pf_bastion_key"): "Profile form: see pf_bastion_host.",
    ("connections.py", "pf_username"): "Profile form: see pf_bastion_host.",
    ("ip_ban.py", "ipban_input_ip_set_id"):
        "Config form: only filled by editing or AWS discovery, both refused "
        "in demo mode; the table shows stand-ins.",
    ("ip_ban.py", "ipban_input_sg_id"): "Config form: see ipban_input_ip_set_id.",
    ("ip_ban.py", "ipban_input_nacl_id"): "Config form: see ipban_input_ip_set_id.",
    ("hetzner.py", "hetzner_require_ssh_keys"): "A switch, not an identifier.",
    ("ssh_keys.py", "ssh_keys_count"): "A count of mappings, not an identifier.",
    ("ssh_keys.py", "ssh_keys_open"): "A button.",
}


def _demo_redacted_fields(tree: ast.Module) -> Set[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "DEMO_REDACTED_FIELDS" for t in node.targets
        ):
            return set(ast.literal_eval(node.value))
    return set()


def test_settings_identifier_fields_are_redacted_in_demo_mode() -> None:
    """A settings field that holds a key path, login, host or account id must
    be listed in its panel's DEMO_REDACTED_FIELDS, so demo mode shows a
    stand-in and saving still writes the real value."""
    missing = []
    for path in sorted((_SRC_ROOT / "screens" / "settings" / "panels").glob("*.py")):
        source = path.read_text(encoding="utf-8")
        redacted = _demo_redacted_fields(ast.parse(source))
        for field_id in re.findall(r'id="([a-z0-9_]+)"', source):
            if not _IDENTIFIER_FIELD.search(field_id):
                continue
            if field_id in redacted or (path.name, field_id) in _SETTINGS_FIELD_ALLOWLIST:
                continue
            missing.append(f"{path.name}: {field_id}")
    assert not missing, (
        "Settings fields showing identifiers in clear in demo mode (add them "
        f"to the panel's DEMO_REDACTED_FIELDS): {missing}"
    )


def test_settings_tables_redact_their_rows_in_demo_mode() -> None:
    """Every settings table row goes through a redactor or a demo-mode check.

    (The streaming-write sweep above does not cover the settings package:
    its ``config_manager.update(...)`` calls would drown the signal.)
    """
    unguarded = []
    for path in sorted((_SRC_ROOT / "screens" / "settings").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            rows = [
                n for n in ast.walk(func)
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "add_row"
            ]
            if rows and "demo_mode" not in ast.unparse(func) and "redact" not in ast.unparse(func):
                unguarded.append(f"{path.relative_to(_SRC_ROOT)}::{func.name}")
    assert not unguarded, f"Settings tables drawn without demo-mode redaction: {unguarded}"


# Row fields that hold a key fingerprint or a provider's id of a key, and what
# makes them safe to draw.  A name redactor alone does not cover them.
_KEY_FIELDS = {"fingerprint", "public_fingerprint", "key_pair_id"}
_DRAWS_CHOICES = {"add_row", "set_options", "append", "_refresh_select"}
_KEY_FIELD_ALLOWLIST = {
    "screens/ca.py::_break_glass_options":
        "Builds the picker's labels; CAScreen scrubs every label when it is set.",
    "screens/vault_import_modal.py::_record_import":
        "Keeps the reference of an imported key; _display scrubs it where it is drawn.",
}
_KEY_FIELD_GUARDS = re.compile(
    r"display_fingerprint|display_key_id|placement_display|redact_key_fingerprint"
    r"|redact_key_id|redact_vault_id|scrub|_hidden\b|_display\b|_display_name\b|\('Hidden'\)"
)


def _reads_key_field(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
        key = node.slice
    elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
          and node.func.attr == "get" and node.args):
        key = node.args[0]
    else:
        return False
    return isinstance(key, ast.Constant) and key.value in _KEY_FIELDS


def test_drawn_key_fingerprints_and_ids_are_redacted_in_demo_mode() -> None:
    """A function that lists a key's fingerprint or provider id passes it
    through a redactor that knows these values."""
    unguarded = []
    for directory in _TARGET_DIRS:
        for path in sorted((_SRC_ROOT / directory).rglob("*.py")):
            for func in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                nodes = list(ast.walk(func))
                draws = any(
                    isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr in _DRAWS_CHOICES
                    for n in nodes
                )
                if draws and any(map(_reads_key_field, nodes)) \
                        and not _KEY_FIELD_GUARDS.search(ast.unparse(func)):
                    unguarded.append(f"{path.relative_to(_SRC_ROOT)}::{func.name}")
    unguarded = [name for name in unguarded if name not in _KEY_FIELD_ALLOWLIST]
    assert not unguarded, f"Key fingerprints or ids drawn in clear in demo mode: {unguarded}"
