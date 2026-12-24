"""AI log analysis screen for Servonaut."""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Optional, Dict, List

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical
from textual.content import Content
from textual.events import TextSelected
from textual.timer import Timer
from textual.widgets import Footer, Static, Button, TextArea, Input, Label


from servonaut.config.secrets import resolve_secret, is_secret_ref
from servonaut.i18n import tr, trc, trn
from servonaut.screens._binding_guard import check_action_passthrough
from servonaut.screens.log_picker import LogPickerModal, AddPathModal, ADD_PATH_SENTINEL
from servonaut.utils.formatting import format_tokens_remaining
from servonaut.utils.markup import escape_markup as escape, literal, message_content
from servonaut.utils.ssh_names import SSHRefusal
from servonaut.utils.ssh_utils import run_ssh_subprocess
from servonaut.widgets.progress_indicator import ProgressIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.screens._demo_resolve import connection_instance, fleet_rows, team_rows

logger = logging.getLogger(__name__)

# Debounce delay for token estimate updates (seconds)
_TOKEN_DEBOUNCE = 0.2


class AIAnalysisScreen(WorkspaceScreen):
    """Screen for AI-powered log analysis using OpenAI, Anthropic, Ollama, or Gemini.

    Accepts text to analyze and displays AI-generated insights including
    summaries, errors, security concerns, and recommended actions.
    """

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 64
    CONTENT_NARROW_WIDTH = 90

    BINDINGS = [
        Binding("escape", "back", tr("Back"), show=True),
        Binding("f5", "run_analyze", tr("Analyze"), show=True),
        Binding("y", "copy_output", trc("verb", "Copy"), show=True),
    ]

    def __init__(self, text: str = "", instance: Optional[Dict] = None) -> None:
        super().__init__()
        self._text = text
        self._instance = instance
        # Filter state
        self._raw_text: str = text
        self._filter_pattern: str = ""
        # Log picker state
        self._available_logs: List[str] = []
        self._discovered_logs: List[str] = []
        self._scan_complete: bool = False
        # Track AI analysis output for clipboard
        self._output_text: str = ""
        # Debounce timer for token estimate updates
        self._token_debounce_timer: Optional[Timer] = None

    def compose(self) -> ComposeResult:
        yield SafeHeader()
        yield WorkspaceControls(tr("AI log analysis"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Container(id="ai_container", classes="workspace-content"):
                yield Static(tr("[bold $text-accent]AI log analysis[/bold $text-accent]"), id="ai_header")
                yield Static("", id="ai_provider_info")
                with Horizontal(id="ai_workbench"):
                    with Vertical(id="ai_source_panel"):
                        yield TextArea("", id="ai_text_input", tab_behavior="focus", soft_wrap=False)
                        yield Horizontal(
                            Input(
                                placeholder=tr("Filter lines (substring or /regex/)"),
                                id="ai_filter_input",
                            ),
                            Button(tr("Apply"), id="btn_filter_apply", variant="default"),
                            Button(tr("Clear"), id="btn_filter_clear", variant="default"),
                            id="ai_filter_row",
                        )
                        yield Static("", id="ai_token_estimate")
                    with Vertical(id="ai_result_panel"):
                        yield ProgressIndicator()
                        yield Static("", id="ai_status")
                        yield TextArea("", id="ai_output", read_only=True, soft_wrap=True)
                yield Static("", id="ai_cost_info")
                with Container(id="ai_run_controls"):
                    with Vertical(id="ai_prompt_control"):
                        yield Label(tr("Analysis instructions"), classes="analysis_field_label")
                        yield Input(
                            placeholder=tr("Custom prompt (leave empty for default analysis)"),
                            id="ai_user_prompt",
                        )
                    with Horizontal(id="ai_action_row"):
                        yield Button(tr("Fetch logs"), id="btn_fetch_logs", variant="default")
                        yield Button(tr("Analyze ({key})", key="F5"), id="btn_analyze", variant="primary")
                        yield Button(tr("Back"), id="btn_back")
        yield Footer()

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if self.navigation_focused:
            return super().check_action(action, parameters)
        return check_action_passthrough(self, action, parameters)

    def on_mount(self) -> None:
        self.query_one("#ai_source_panel").border_title = tr("Source text")
        self.query_one("#ai_result_panel").border_title = tr("Analysis output")
        self._update_provider_info()

        if not self._instance:
            self.query_one("#btn_fetch_logs").display = False

        # Deferred text load
        if self._text:
            text_area = self.query_one("#ai_text_input", TextArea)
            text_area.load_text(self._text)
            self._raw_text = self._text

            status = self.query_one("#ai_status", Static)
            status.update(Content.assemble(tr("Text loaded. Press Analyze or {key} to start.", key="F5")))

            tokens = self.app.ai_analysis_service.estimate_tokens(self._text)
            if tokens > 8000:
                self.app.notify(
                    trn(
                        "~{count} token is a large input. Analysis may be slow or costly.",
                        "~{count} tokens is a large input. Analysis may be slow or costly.",
                        count=tokens,
                    ),
                    severity="warning",
                )

        self._update_token_estimate()

    def _update_provider_info(self) -> None:
        """Render the provider picker block.

        First line: a "Servonaut AI" row showing entitlement state + quota
        inline (or a lock icon + reason when locked). Second line: the
        currently active local provider (existing behaviour). Both lines
        come from :meth:`_compose_provider_picker_lines` so the same
        renderer can be reused on the Settings screen.
        """
        lines = self._compose_provider_picker_lines()
        self.query_one("#ai_provider_info", Static).update("\n".join(lines))

    def _compose_provider_picker_lines(self) -> List[str]:
        """Build the rich-markup lines for the provider picker.

        Reused by :meth:`_update_provider_info` here and by the Settings
        screen's AI Provider section so the two surfaces stay in sync.

        All user-influenced strings (model names from server, provider
        labels from config) are passed through :func:`escape_markup`
        before interpolation (Rich-markup escaping convention).
        """
        config = self.app.config_manager.get()
        ai_config = config.ai_provider
        auth = getattr(self.app, "auth_service", None)

        lines: List[str] = []
        lines.append(self._compose_servonaut_row(auth))

        # Local provider row (existing display logic).
        provider = escape(ai_config.provider or "")
        model = escape(
            ai_config.model or self._default_model_for(ai_config.provider)
        )
        key_status = self._key_status_markup(ai_config)

        selection = tr(
            "Provider: [$text-accent]{provider}[/$text-accent]  "
            "Model: [$text-accent]{model}[/$text-accent]",
            provider=provider,
            model=model,
        )
        lines.append(f"{selection}  {key_status}")
        return lines

    @staticmethod
    def _key_status_markup(ai_config) -> str:
        """Rich markup for the "API Key" field of the selected provider.

        Reads the key via ``key_for`` so per-provider keys count (the
        legacy shared field is only a fallback). Ollama needs a key only
        for Ollama Cloud, so an empty one is "n/a" rather than missing.
        """
        provider = (ai_config.provider or "").strip().lower()
        if provider == "servonaut":
            return tr("API Key: [dim]OAuth bearer[/dim]")
        api_key = ai_config.key_for(provider)
        if not api_key:
            if provider == "ollama":
                return tr("API Key: [dim]n/a[/dim]")
            return tr("API Key: [$text-error]not set[/$text-error]")
        if is_secret_ref(api_key) and not resolve_secret(api_key):
            return tr("API Key: [$text-warning]ref unresolved[/$text-warning]")
        return tr("API Key: [$text-success]set[/$text-success]")

    def _compose_servonaut_row(self, auth) -> str:
        """Render the dedicated "Servonaut AI" row at the top of the picker.

        States:
          - Authenticated + ``premium_ai`` → green check + inline quota.
          - Authenticated, no ``premium_ai`` → lock icon + "Solo or Teams" hint.
          - Unauthenticated → lock icon + "Login required" hint.

        The quota is read from :class:`AuthToken.entitlements["quota"]` (or
        nested ``["features"]["quota"]``) — best-effort: if the shape changes
        we fall back to a dim placeholder rather than crash the picker.
        """
        if auth is None or not getattr(auth, "is_authenticated", False):
            return tr(
                "[bold]Servonaut AI[/bold]: [$text-warning]🔒[/$text-warning] "
                "[dim]Login required[/dim]"
            )
        try:
            has_premium = bool(auth.has_feature("premium_ai"))
        except Exception:
            has_premium = False
        if not has_premium:
            return tr(
                "[bold]Servonaut AI[/bold]: [$text-warning]🔒[/$text-warning] "
                "[dim]Solo or Teams[/dim]"
            )

        quota_str = self._inline_quota_summary(auth)
        if quota_str:
            return (
                "[bold]Servonaut AI[/bold]: [$text-success]✓[/$text-success] "  # not-ui: product name and a tick
                f"{quota_str}"
            )
        return tr("[bold]Servonaut AI[/bold]: [$text-success]✓[/$text-success] [dim]ready[/dim]")

    @staticmethod
    def _inline_quota_summary(auth) -> str:
        """Return ``"14.5M tokens left"`` style summary or empty string.

        Defensive: any unexpected shape returns ``""`` so the picker still
        renders.
        """
        token = getattr(auth, "_token", None)
        if token is None:
            return ""
        ents = getattr(token, "entitlements", None) or {}
        if not isinstance(ents, dict):
            return ""
        quota = ents.get("quota")
        if not isinstance(quota, dict):
            features = ents.get("features")
            if isinstance(features, dict):
                quota = features.get("quota")
        if not isinstance(quota, dict):
            return ""
        try:
            used = int(quota.get("tokens_used") or 0)
            limit = int(quota.get("tokens_limit") or 0)
            topup = int(quota.get("tokens_topup_remaining") or 0)
        except (TypeError, ValueError):
            return ""
        rendered = format_tokens_remaining(used, limit, topup)
        if not rendered or rendered == "—":
            return ""
        return tr("[$text-accent]{tokens}[/$text-accent] tokens left", tokens=escape(rendered))

    def _update_token_estimate(self) -> None:
        text = self._get_input_text()
        service = self.app.ai_analysis_service
        tokens = service.estimate_tokens(text)
        chunks = len(service.chunk_text(text))
        parts = [message_content(
            trn(
                "Input: ~[bold]{tokens}[/bold] token",
                "Input: ~[bold]{tokens}[/bold] tokens",
                count=tokens,
                tokens="${tokens}",
            ),
            tokens=tokens,
        )]
        if chunks > 1:
            parts += ["  ", trn("({count} chunk)", "({count} chunks)", count=chunks)]

        # Show filtered line count when filter is active
        if self._filter_pattern:
            filtered_count = len(text.splitlines()) if text else 0
            total_count = len(self._raw_text.splitlines()) if self._raw_text else 0
            parts += ["  ", tr("({shown}/{total} lines)", shown=filtered_count, total=total_count)]

        self.query_one("#ai_token_estimate", Static).update(Content.assemble(*parts))

    def _get_input_text(self) -> str:
        return self.query_one("#ai_text_input", TextArea).text

    def _default_model_for(self, provider: str) -> str:
        defaults = {
            'openai': 'gpt-4o-mini',
            'anthropic': 'claude-sonnet-4-20250514',
            'ollama': 'llama3',
            'gemini': 'gemini-2.0-flash',
            # Servonaut server's ModelRouter chooses the actual model — the
            # placeholder mirrors ``ServonautProvider.DEFAULT_MODEL``.
            'servonaut': 'servonaut-auto',
        }
        return defaults.get(provider, trc("model name", "unknown"))

    def action_run_analyze(self) -> None:
        self._run_analysis()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn_analyze":
            self._run_analysis()
        elif event.button.id == "btn_fetch_logs":
            self._fetch_recent_logs()
        elif event.button.id == "btn_filter_apply":
            self._apply_filter()
        elif event.button.id == "btn_filter_clear":
            self._clear_filter()
        elif event.button.id == "btn_back":
            self.action_back()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "ai_filter_input":
            self._apply_filter()

    def on_text_area_changed(self, event: TextArea.Changed) -> None:
        # Debounce all processing to avoid blocking the event loop on every keystroke
        if self._token_debounce_timer is not None:
            self._token_debounce_timer.stop()
        self._token_debounce_timer = self.set_timer(
            _TOKEN_DEBOUNCE, self._on_text_debounced
        )

    def _on_text_debounced(self) -> None:
        """Runs after typing settles — sync raw text and update token estimate."""
        if not self._filter_pattern:
            self._raw_text = self.query_one("#ai_text_input", TextArea).text
        self._update_token_estimate()

    def _set_buttons_disabled(self, disabled: bool) -> None:
        self.query_one("#btn_analyze", Button).disabled = disabled
        self.query_one("#btn_fetch_logs", Button).disabled = disabled
        self.query_one("#btn_filter_apply", Button).disabled = disabled
        self.query_one("#btn_filter_clear", Button).disabled = disabled

    # --- Filter logic ---

    def _apply_filter(self) -> None:
        """Filter lines from _raw_text by pattern and display in TextArea."""
        filter_input = self.query_one("#ai_filter_input", Input)
        pattern = filter_input.value.strip()
        if not pattern:
            self.app.notify(tr("Enter a filter pattern first."), severity="warning")
            return

        if not self._raw_text.strip():
            self.app.notify(tr("No text to filter."), severity="warning")
            return

        # Parse regex syntax: /pattern/
        regex_match = re.match(r'^/(.+)/$', pattern)
        if regex_match:
            try:
                compiled = re.compile(regex_match.group(1), re.IGNORECASE)
            except re.error as e:
                self.app.notify(tr("Invalid regex: {error}", error=e), severity="error", markup=False)
                return
            filtered = [
                line for line in self._raw_text.splitlines()
                if compiled.search(line)
            ]
        else:
            # Case-insensitive substring match
            pattern_lower = pattern.lower()
            filtered = [
                line for line in self._raw_text.splitlines()
                if pattern_lower in line.lower()
            ]

        self._filter_pattern = pattern
        text_area = self.query_one("#ai_text_input", TextArea)
        text_area.load_text("\n".join(filtered))
        text_area.read_only = True
        self._update_token_estimate()

    def _clear_filter(self) -> None:
        """Restore original unfiltered text."""
        self._filter_pattern = ""
        text_area = self.query_one("#ai_text_input", TextArea)
        text_area.read_only = False
        text_area.load_text(self._raw_text)
        self.query_one("#ai_filter_input", Input).value = ""
        self._update_token_estimate()

    # --- Log fetching with picker ---

    def _fetch_recent_logs(self) -> None:
        if not self._instance:
            self.app.notify(tr("No server context available."), severity="warning")
            return

        self.query_one("#ai_status", Static).update(Content.assemble(tr("Probing available logs...")))

        progress = self.query_one(ProgressIndicator)
        progress.start(tr("Probing logs..."))

        self._set_buttons_disabled(True)
        self.run_worker(self._do_probe_and_pick(), name="fetch_logs", exclusive=True)

    async def _do_probe_and_pick(self) -> None:
        """Probe log paths, then open the log picker modal."""
        progress = self.query_one(ProgressIndicator)
        status = self.query_one("#ai_status", Static)

        try:
            service = self.app.log_viewer_service

            # Resolve connection first to check host
            conn = service._resolve_connection(
                connection_instance(self.app, self._instance),
                self.app.ssh_service,
                self.app.connection_service,
            )
            if not conn["host"]:
                status.update(Content.assemble((tr("No IP address available for this instance."), "bold")))
                return

            # Probe for readable log files
            available = await service.probe_log_paths(
                self._instance,
                self.app.ssh_service,
                self.app.connection_service,
                rows=fleet_rows(self.app),
            )
            self._available_logs = available

            if not available:
                status.update(Content.assemble((tr("No readable log files found on this server."), "bold")))
                return

            progress.stop()
            status.update(Content.assemble(""))

            # Open log picker modal
            self.app.push_screen(
                LogPickerModal(
                    available_logs=self._available_logs,
                    discovered_logs=self._discovered_logs,
                    classify_fn=service.classify_log_file,
                ),
                callback=self._on_log_picked,
            )

            # Kick off background directory scan if not done yet
            if not self._scan_complete:
                self.run_worker(
                    self._background_scan(), name="bg_scan", exclusive=False
                )

        except SSHRefusal as exc:
            # A connection Servonaut will not start: say why, as it is.
            logger.warning("Log probe refused: %s", exc)
            message = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                message = self.app.redaction_service.scrub_stream(message)
            status.update(literal(message, "$text-error"))
            self.app.notify(message, severity="error", markup=False)
        except Exception as exc:
            logger.error("Error probing logs: %s", exc)
            # Demo-mode: exception strings can carry hostnames / IPs from SSH.
            # Scrub before embedding in the status widget.
            exc_str = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_str = self.app.redaction_service.scrub_stream(exc_str)
            status.update(message_content(
                tr("[bold]Error:[/bold] {error}", error="${error}"), error=exc_str,
            ))
        finally:
            progress.stop()
            self._set_buttons_disabled(False)

    async def _background_scan(self) -> None:
        """Scan remote directories in the background to discover more log files."""
        try:
            discovered = await self.app.log_viewer_service.scan_log_directories(
                self._instance,
                self.app.ssh_service,
                self.app.connection_service,
                rows=fleet_rows(self.app),
            )
            self._discovered_logs = discovered
            self._scan_complete = True
        except Exception as e:
            logger.error("Background log scan failed: %s", e)

    def _on_log_picked(self, result: Optional[str]) -> None:
        """Handle the result from LogPickerModal."""
        if result is None:
            return

        if result == ADD_PATH_SENTINEL:
            self.app.push_screen(
                AddPathModal(),
                callback=self._on_custom_path_added,
            )
            return

        # Fetch the selected log
        self._fetch_log_file(result)

    def _on_custom_path_added(self, result: Optional[str]) -> None:
        """Handle the result from AddPathModal."""
        if not result:
            return
        if result not in self._available_logs:
            self._available_logs.append(result)
        self._fetch_log_file(result)

    def _fetch_log_file(self, log_path: str) -> None:
        """Fetch a specific log file from the server."""
        self.query_one("#ai_status", Static).update(
            Content.assemble(tr("Fetching {path}...", path=log_path))
        )

        progress = self.query_one(ProgressIndicator)
        progress.start(tr("Fetching log..."))

        self._set_buttons_disabled(True)
        self.run_worker(
            self._do_fetch_log(log_path), name="fetch_log", exclusive=True
        )

    async def _do_fetch_log(self, log_path: str) -> None:
        """Worker to fetch a specific log file via SSH."""
        progress = self.query_one(ProgressIndicator)
        status = self.query_one("#ai_status", Static)
        text_area = self.query_one("#ai_text_input", TextArea)

        try:
            service = self.app.log_viewer_service
            # Applies the server's vault credential (VaultCredentialError is
            # reported like any other fetch failure below).
            conn = await service.resolve_connection(
                connection_instance(self.app, self._instance),
                self.app.ssh_service,
                self.app.connection_service,
                team_rows=team_rows(self.app),
                rows=fleet_rows(self.app),
            )

            # Use get_read_command for compressed/rotated, tail for active
            classification = service.classify_log_file(log_path)
            if classification == "compressed":
                read_cmd = service.get_read_command(log_path) + " | tail -n 200"
            else:
                read_cmd = service.get_tail_command(
                    log_path, num_lines=200, follow=False
                )

            from servonaut.services.ssh_credentials import ssh_identity_kwargs

            ssh_cmd = self.app.ssh_service.build_ssh_command(
                host=conn["host"],
                username=conn["username"],
                key_path=conn["key_path"],
                proxy_args=conn["proxy_args"],
                remote_command=read_cmd,
                port=conn["port"],
                extra_options=conn.get("extra_options") or [],
                **{key: value for key, value in ssh_identity_kwargs(conn).items() if value},
            )

            stdout, stderr = await run_ssh_subprocess(ssh_cmd, timeout=30)

            log_text = stdout.decode("utf-8", errors="replace").strip()
            if log_text:
                # Clear any active filter before loading new text
                self._filter_pattern = ""
                text_area.read_only = False
                self.query_one("#ai_filter_input", Input).value = ""

                # Demo-mode: scrub before loading into the editor and before
                # storing in _raw_text (which feeds the filter / copy path).
                # On-disk log file is not touched — display-only.
                display_log_text = log_text
                display_log_path = log_path
                if self.app.demo_mode and self.app.redaction_service:
                    display_log_text = self.app.redaction_service.scrub_stream(log_text)
                    display_log_path = self.app.redaction_service.scrub_stream(log_path)
                text_area.load_text(display_log_text)
                self._raw_text = display_log_text
                self._update_token_estimate()
                status.update(message_content(
                    trn(
                        "Fetched {count} line from {path}. Press [bold]Analyze[/bold] to send to AI.",
                        "Fetched {count} lines from {path}. Press [bold]Analyze[/bold] to send to AI.",
                        count=len(display_log_text.splitlines()),
                        path="${path}",
                    ),
                    path=display_log_path,
                ))
            else:
                err_text = stderr.decode("utf-8", errors="replace").strip()
                if err_text:
                    # Demo-mode: SSH stderr can carry hostnames, IPs, or paths.
                    # Scrub before embedding in the status widget.
                    if self.app.demo_mode and self.app.redaction_service:
                        err_text = self.app.redaction_service.scrub_stream(err_text)
                    status.update(message_content(
                        tr("[bold]No logs fetched.[/bold] {error}", error="${error}"),
                        error=err_text,
                    ))
                else:
                    status.update(
                        Content.assemble((tr("Log file is empty or not readable."), "bold"))
                    )

        except asyncio.TimeoutError:
            status.update(Content.assemble((tr("Timed out fetching logs from server."), "bold")))
        except SSHRefusal as exc:
            # A connection Servonaut will not start: say why, as it is.
            logger.warning("Log fetch refused: %s", exc)
            message = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                message = self.app.redaction_service.scrub_stream(message)
            status.update(Content.assemble((message, "bold")))
            self.app.notify(message, severity="error", markup=False)
        except Exception as exc:
            logger.error("Error fetching log %s: %s", log_path, exc)
            # Demo-mode: exception messages can carry paths, IPs, or account IDs
            # from the underlying SSH call. Mirror the pattern from _do_analysis.
            exc_str = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_str = self.app.redaction_service.scrub_stream(exc_str)
            status.update(message_content(
                tr("[bold]Error:[/bold] {error}", error="${error}"), error=exc_str,
            ))
        finally:
            progress.stop()
            self._set_buttons_disabled(False)

    # --- Analysis ---

    def _run_analysis(self) -> None:
        text = self._get_input_text()
        if not text.strip():
            self.app.notify(
                tr("No text to analyze. Paste text or press 'Fetch logs'."),
                severity="warning",
            )
            return

        # Read custom prompt if provided
        user_prompt = self.query_one("#ai_user_prompt", Input).value.strip()

        self.query_one("#ai_status", Static).update(Content.assemble(""))
        self.query_one("#ai_cost_info", Static).update(Content.assemble(""))
        self.query_one("#ai_output", TextArea).load_text("")
        self._output_text = ""

        progress = self.query_one(ProgressIndicator)
        progress.start(tr("Analyzing with AI..."))

        self._set_buttons_disabled(True)
        self.run_worker(
            self._do_analysis(text, system_prompt=user_prompt),
            name="analyze",
            exclusive=True,
        )

    async def _do_analysis(self, text: str, system_prompt: str = "") -> None:
        progress = self.query_one(ProgressIndicator)
        output = self.query_one("#ai_output", TextArea)
        cost_info = self.query_one("#ai_cost_info", Static)
        status = self.query_one("#ai_status", Static)

        try:
            result = await self.app.ai_analysis_service.analyze_text(
                text, system_prompt=system_prompt
            )
            status.update(message_content(tr("[bold]Analysis complete.[/bold] Select text to copy.")))
            # Demo-mode: scrub AI output before displaying and before storing
            # in _output_text (which feeds action_copy_output). Display-only.
            ai_content = result['content']
            if self.app.demo_mode and self.app.redaction_service:
                ai_content = self.app.redaction_service.scrub_stream(ai_content)
            output.load_text(ai_content)
            self._output_text = ai_content

            input_tok = result.get('input_tokens', 0)
            output_tok = result.get('output_tokens', 0)
            total_tok = result.get('tokens_used', 0)
            model = result.get('model', '')
            cost = result.get('estimated_cost')

            if cost is None:
                cost_field = message_content(tr("Est. cost: [bold]pricing unavailable[/bold]"))
            elif cost == 0:
                cost_field = message_content(tr("Est. cost: [bold]free (local)[/bold]"))
            else:
                cost_field = message_content(
                    tr("Est. cost: [bold]{cost}[/bold]", cost="${cost}"),
                    cost=f"${cost:.4f}",
                )
            usage_field = message_content(
                tr(
                    "Tokens: [bold]{input}[/bold] in / [bold]{output}[/bold] out "
                    "([bold]{total}[/bold] total)",
                    input="${input}",
                    output="${output}",
                    total="${total}",
                ),
                input=input_tok,
                output=output_tok,
                total=total_tok,
            )
            model_field = message_content(
                tr("Model: [bold]{model}[/bold]", model="${model}"), model=model,
            )
            cost_info.update(
                Content.assemble(usage_field, "  ", model_field, "  ", cost_field)
            )
        except Exception as exc:
            # Demo-mode: scrub exception text before constructing status content.
            # Exception strings can carry paths, IPs, or account IDs from
            # the underlying AI service call.
            exc_str = str(exc)
            if self.app.demo_mode and self.app.redaction_service:
                exc_str = self.app.redaction_service.scrub_stream(exc_str)
            status.update(message_content(
                tr("[bold]Error:[/bold] {error}", error="${error}"), error=exc_str,
            ))
        finally:
            progress.stop()
            self._set_buttons_disabled(False)

    def on_text_selected(self, event: TextSelected) -> None:
        """Keep output copying literal and let other selections reach the app."""
        output = self.query_one("#ai_output", TextArea)
        if self.focused is not output or self.get_selected_text():
            return

        # Own this selection once, including an empty output selection:
        # older editor selections must not become a clipboard fallback.
        event.stop()
        selected = output.selected_text
        if selected:
            from servonaut.utils.platform_utils import copy_to_clipboard
            if copy_to_clipboard(selected):
                self.notify(tr("Copied to clipboard"))
            else:
                self.app.copy_to_clipboard(selected)
                self.notify(tr("Copied to clipboard"))

    def action_copy_output(self) -> None:
        """Copy selected text (or full output) to the clipboard."""
        output = self.query_one("#ai_output", TextArea)
        selected = output.selected_text
        if selected:
            self.app.copy_to_clipboard(selected)
            self.notify(tr("Selection copied to clipboard"))
        elif self._output_text:
            self.app.copy_to_clipboard(self._output_text)
            self.notify(tr("Full output copied to clipboard"))
        else:
            self.notify(tr("Nothing to copy"), severity="warning")

    def action_back(self) -> None:
        self.app.pop_screen()
