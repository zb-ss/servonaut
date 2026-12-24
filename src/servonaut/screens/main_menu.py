"""Main menu screen for Servonaut v2.0."""

from __future__ import annotations

from importlib.metadata import version as pkg_version

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Vertical, Horizontal, Grid
from textual.widgets import Static, Button, Footer

from servonaut.i18n import tr, trn
from servonaut.widgets.progress_indicator import ProgressIndicator
from servonaut.widgets.safe_header import SafeHeader
from servonaut.widgets.sidebar import Sidebar
from servonaut.widgets.workspace import WorkspaceControls, WorkspaceScreen
from servonaut.screens._demo_resolve import (
    connection_instance,
    real_instance_id,
    replace_instances,
)
from servonaut.services.scan_service import ScanConnectionError, is_scannable


class MainMenuScreen(WorkspaceScreen):
    """Modern Dashboard screen with sidebar navigation."""

    CHAT_REFLOW = True
    CHAT_MIN_CONTENT_WIDTH = 76
    CONTENT_NARROW_WIDTH = 96

    BINDINGS = [
        Binding("1", "option_1", tr("List instances"), show=False),
        Binding("2", "option_2", tr("SSH keys"), show=False),
        Binding("3", "option_3", tr("Scan servers"), show=False),
        Binding("4", "option_4", tr("Settings"), show=False),
        Binding("5", "option_5", tr("Custom servers"), show=False),
        Binding("6", "option_6", "CloudTrail", show=False),  # not-ui: product name
        Binding("7", "option_7", tr("IP ban manager"), show=False),
        Binding("8", "option_8", "CloudWatch", show=False),  # not-ui: product name
        Binding("0", "quit", tr("Quit"), show=False),
        Binding("q", "quit", tr("Quit"), show=True),
        Binding("question_mark", "show_help", tr("Help"), show=True),
    ]

    def on_mount(self) -> None:
        """Initialize the dashboard and check for updates."""
        # Version checks must not cancel the local statistics update.
        self.run_worker(self._update_stats(), name="update_stats", group="dashboard_stats")
        self.run_worker(self._check_update(), name="version_check", exclusive=True)
        # Focus the list instances button in the main area by default
        try:
            self.query_one("#card_list", Button).focus()
        except Exception:
            pass

    async def _update_stats(self) -> None:
        """Update dashboard statistics."""
        instances = self.app.instances
        
        # If no instances loaded yet, try to load from cache
        if not instances and self.app.cache_service:
            cached = self.app.cache_service.load_any()
            if cached:
                instances = replace_instances(self.app, None, cached)
                
        total = len(instances)
        running = sum(1 for i in instances if i.get("state") == "running")
        stopped = sum(1 for i in instances if i.get("state") == "stopped")
        
        # Update UI safely
        try:
            self.query_one("#stat-total", Static).update(
                tr("[bold $text-accent]{total}[/bold $text-accent]\nTotal servers", total=total)
            )
            self.query_one("#stat-running", Static).update(
                tr("[bold $text-success]{running}[/bold $text-success]\nRunning", running=running)
            )
            self.query_one("#stat-stopped", Static).update(
                tr("[bold $text-warning]{stopped}[/bold $text-warning]\nStopped", stopped=stopped)
            )
        except Exception:
            pass

    def compose(self) -> ComposeResult:
        """Lead with server access, with inventory and inspection nearby."""
        yield SafeHeader()
        yield WorkspaceControls(tr("Dashboard"))
        with Horizontal(id="main-layout", classes="workspace-chat-layout"):
            yield self.workspace_sidebar()
            with Vertical(id="dashboard-content", classes="workspace-content"):
                with Container(id="dashboard-header"):
                    yield Static(tr("Your server workspace"), id="dashboard-title")
                    yield Static(tr("Connect, inspect, and manage your fleet."), id="dashboard-subtitle")
                with Horizontal(id="dashboard-overview"):
                    with Vertical(id="dashboard-servers"):
                        yield Static(tr("Server access"), classes="dashboard-section-title")
                        with Vertical(id="dashboard-primary-actions"):
                            yield Button(
                                tr("Instances explorer\nConnect to a server, browse files, or run commands"),
                                id="card_list", classes="action-card dashboard-primary",
                            )
                            with Horizontal(id="dashboard-secondary-actions"):
                                yield Button(tr("Custom servers"), id="card_custom_servers", classes="action-card")
                                yield Button(tr("SSH keys"), id="card_keys", classes="action-card")
                                yield Button(tr("Settings"), id="card_settings", classes="action-card")
                    with Vertical(id="dashboard-inventory"):
                        yield Static(tr("Loaded inventory"), classes="dashboard-section-title")
                        with Horizontal(id="stats-row"):
                            yield Static(tr("...\nTotal servers"), id="stat-total", classes="stat-card")
                            yield Static(tr("...\nRunning"), id="stat-running", classes="stat-card")
                            yield Static(tr("...\nStopped"), id="stat-stopped", classes="stat-card")
                        yield Static(
                            tr("Refresh the live server list in Instances explorer."),
                            id="dashboard-inventory-note",
                        )
                with Vertical(id="dashboard-tools"):
                    yield Static(tr("Inspect & protect"), classes="dashboard-section-title")
                    with Grid(id="actions-grid"):
                        yield Button(tr("CloudWatch logs\nSearch log streams"), id="card_cloudwatch", classes="action-card")
                        yield Button(tr("IP ban manager\nReview traffic blocking"), id="card_ip_ban", classes="action-card")
                        yield Button(tr("CloudTrail events\nInspect AWS API activity"), id="card_cloudtrail", classes="action-card")
                        yield Button(tr("Scan servers\nFind configured keywords"), id="card_scan", classes="action-card")
                yield ProgressIndicator()
        yield Footer()

    async def _check_update(self) -> None:
        """Check for updates in the background."""
        import asyncio
        latest = await asyncio.to_thread(self.app.update_service.check_for_update)
        if latest:
            # Update sidebar button
            try:
                btn = self.query_one("#nav_update", Button)
                btn.label = tr("⬇️ Update to v{version}", version=latest)
                btn.remove_class("hidden")
            except Exception:
                pass

            self.app.notify(
                tr(
                    "Update available: v{latest} (you have v{current})",
                    latest=latest, current=self.app.update_service.current_version,
                ),
                severity="information",
                timeout=8,
            )

    def on_sidebar_navigation_requested(self, message: Sidebar.NavigationRequested) -> None:
        """Handle navigation events from the sidebar."""
        self._route_navigation(message.target_id)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle dashboard card button presses."""
        # Convert card IDs to match routing logic
        card_id = event.button.id
        if card_id and card_id.startswith("card_"):
            nav_id = card_id.replace("card_", "nav_")
            self._route_navigation(nav_id)
            
    def _route_navigation(self, target_id: str | None) -> None:
        """Route to the appropriate screen based on button ID."""
        if not target_id:
            return
            
        if target_id == "nav_list":
            self.action_option_1()
        elif target_id == "nav_keys":
            self.action_option_2()
        elif target_id == "nav_scan":
            self.action_option_3()
        elif target_id == "nav_settings":
            self.action_option_4()
        elif target_id == "nav_custom_servers":
            self.action_option_5()
        elif target_id == "nav_cloudtrail":
            self.action_option_6()
        elif target_id == "nav_ip_ban":
            self.action_option_7()
        elif target_id == "nav_cloudwatch":
            self.action_option_8()
        elif target_id == "nav_update":
            self.action_update()
        elif target_id == "nav_quit":
            self.call_later(self.action_quit)

    # --- Actions (Same as before, just triggered differently) ---

    def action_option_1(self) -> None:
        from servonaut.screens.instance_list import InstanceListScreen
        self.app.push_screen(InstanceListScreen())

    def action_option_2(self) -> None:
        from servonaut.screens.key_management import KeyManagementScreen
        self.app.push_screen(KeyManagementScreen())

    def action_option_3(self) -> None:
        progress = self.query_one(ProgressIndicator)
        progress.start(tr("Preparing scan..."))
        # Disable scan buttons
        for btn in self.query("Button"):
            if "scan" in str(btn.id):
                btn.disabled = True
        self.run_worker(self._scan_all_servers(), name="scan_all", exclusive=True)

    async def _scan_all_servers(self) -> None:
        progress = self.query_one(ProgressIndicator)
        instances = self.app.instances
        if not instances:
            progress.start(tr("Loading instances from AWS..."))
            instances = replace_instances(
                self.app, None, await self.app.aws_service.fetch_instances_cached()
            )

        targets = [i for i in instances if is_scannable(i)]
        if not targets:
            progress.stop()
            for btn in self.query("Button"):
                if "scan" in str(btn.id):
                    btn.disabled = False
            self.app.notify(tr("No running servers to scan"), severity="warning")
            return

        total = len(targets)
        scanned = 0
        unreachable = []
        for idx, instance in enumerate(targets, 1):
            name = instance.get('name') or instance.get('id', tr("unknown"))
            progress.start(tr("Scanning {index}/{total}: {name}...", index=idx, total=total, name=name))
            try:
                results = await self.app.scan_service.scan_server(
                    connection_instance(self.app, instance),
                    self.app.ssh_service, self.app.connection_service
                )
                if results:
                    self.app.keyword_store.save_results(
                        real_instance_id(self.app, instance['id']), results
                    )
                    scanned += 1
            except ScanConnectionError as e:
                unreachable.append(name)
                reason = e.describe(redact=bool(getattr(self.app, "demo_mode", False)))
                self.app.notify(
                    tr("Could not connect to {name}: {reason}", name=name, reason=reason),
                    severity="warning", markup=False,
                )
            except Exception as e:
                # markup=False: a host-key message carries "[host]:port".
                self.app.notify(
                    tr("Scan failed for {name}: {error}", name=name, error=e),
                    severity="error", markup=False,
                )

        progress.stop()
        for btn in self.query("Button"):
            if "scan" in str(btn.id):
                btn.disabled = False
        summary = trn(
            "Scan complete. {scanned}/{count} server scanned.",
            "Scan complete. {scanned}/{count} servers scanned.",
            count=total, scanned=scanned,
        )
        if unreachable:
            missed = tr("Could not connect to: {servers}.", servers=", ".join(unreachable))
            summary = " ".join((summary, missed))
        self.app.notify(
            summary, severity="warning" if unreachable else "information", markup=False
        )

    def action_option_4(self) -> None:
        from servonaut.screens.settings import SettingsScreen
        self.app.push_screen(SettingsScreen())

    def action_option_5(self) -> None:
        from servonaut.screens.custom_servers import CustomServersScreen
        self.app.push_screen(CustomServersScreen())

    def action_option_6(self) -> None:
        from servonaut.screens.cloudtrail_browser import CloudTrailBrowserScreen
        self.app.push_screen(CloudTrailBrowserScreen())

    def action_option_7(self) -> None:
        from servonaut.screens.ip_ban import IPBanScreen
        self.app.push_screen(IPBanScreen())

    def action_option_8(self) -> None:
        from servonaut.screens.cloudwatch_browser import CloudWatchBrowserScreen
        self.app.push_screen(CloudWatchBrowserScreen())

    def action_update(self) -> None:
        btn = self.query_one("#nav_update", Button)
        if btn.has_class("hidden"):
            self.app.notify(tr("Already up to date!"), severity="information")
            return
        btn.disabled = True
        progress = self.query_one(ProgressIndicator)
        progress.start(tr("Updating Servonaut..."))
        self.run_worker(self._run_update(), name="update", exclusive=True)

    async def _run_update(self) -> None:
        progress = self.query_one(ProgressIndicator)
        success, message = await self.app.update_service.run_upgrade()
        progress.stop()
        self.query_one("#nav_update", Button).disabled = False
        severity = "information" if success else "error"
        self.app.notify(message, severity=severity, timeout=10, markup=False)

    async def action_quit(self) -> None:
        # The app's own quit asks first when transfers are still running.
        await self.app.action_quit()

    def action_show_help(self) -> None:
        from servonaut.screens.help import HelpScreen
        self.app.push_screen(HelpScreen())
