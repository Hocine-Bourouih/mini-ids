"""Real-time terminal dashboard using Rich."""

import time
from datetime import datetime
from threading import Thread

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src.rules import Alert, Severity


class Dashboard:
    """Real-time terminal dashboard for Mini-IDS."""

    def __init__(self, config: dict):
        dash_config = config.get("dashboard", {})
        self.refresh_interval = dash_config.get("refresh_interval", 1.0)
        self.max_alerts = dash_config.get("max_alerts_display", 50)
        self.show_ml_scores = dash_config.get("show_ml_scores", True)
        self.console = Console()

        # State references (set by main.py)
        self.capture_stats: dict = {}
        self.rule_stats: dict = {}
        self.ml_stats: dict = {}
        self.alert_stats: dict = {}
        self.recent_alerts: list[Alert] = []
        self.ml_anomalies: list[dict] = []
        self._running = False

    def _severity_color(self, severity: Severity) -> str:
        return {
            Severity.LOW: "cyan",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "red",
            Severity.CRITICAL: "bold red",
        }.get(severity, "white")

    def _build_header(self) -> Panel:
        header = Text("MINI-IDS | Network Intrusion Detection System", style="bold cyan", justify="center")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        header.append(f"\n{now}", style="dim")
        return Panel(header, style="cyan")

    def _build_capture_panel(self) -> Panel:
        table = Table(show_header=False, expand=True, box=None)
        table.add_column("Key", style="bold")
        table.add_column("Value", style="green")

        stats = self.capture_stats
        table.add_row("Packets Captured", str(stats.get("packets_captured", 0)))
        table.add_row("Packets/sec", str(stats.get("packets_per_second", 0)))
        table.add_row("Elapsed", f"{stats.get('elapsed_seconds', 0)}s")
        table.add_row("Buffer", str(stats.get("buffer_usage", "0/0")))
        table.add_row("Dropped", str(stats.get("packets_dropped", 0)))

        return Panel(table, title="Capture Stats", border_style="blue")

    def _build_detection_panel(self) -> Panel:
        table = Table(show_header=False, expand=True, box=None)
        table.add_column("Key", style="bold")
        table.add_column("Value", style="green")

        r_stats = self.rule_stats
        table.add_row("Rule Alerts", str(r_stats.get("total_alerts", 0)))

        by_rule = r_stats.get("by_rule", {})
        for rule_name, count in sorted(by_rule.items(), key=lambda x: -x[1])[:5]:
            table.add_row(f"  {rule_name}", str(count))

        if self.show_ml_scores:
            m_stats = self.ml_stats
            table.add_row("", "")
            table.add_row("ML Predictions", str(m_stats.get("total_predictions", 0)))
            table.add_row("ML Anomalies", str(m_stats.get("anomalies_detected", 0)))
            table.add_row("ML Trained", str(m_stats.get("is_trained", False)))
            table.add_row("Training Samples", str(m_stats.get("training_samples", 0)))

        return Panel(table, title="Detection Engine", border_style="magenta")

    def _build_alerts_table(self) -> Panel:
        table = Table(expand=True)
        table.add_column("Time", style="dim", width=10)
        table.add_column("Severity", width=10)
        table.add_column("Rule", style="bold", width=16)
        table.add_column("Source", width=16)
        table.add_column("Target", width=16)
        table.add_column("Description")

        for alert in reversed(self.recent_alerts[-self.max_alerts:]):
            color = self._severity_color(alert.severity)
            ts = datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
            table.add_row(
                ts,
                Text(alert.severity.value.upper(), style=color),
                alert.rule_name,
                alert.src_ip,
                alert.dst_ip,
                alert.description,
            )

        return Panel(table, title=f"Alerts ({len(self.recent_alerts)})", border_style="red")

    def _build_layout(self) -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(self._build_header(), size=4),
            Layout(name="body"),
            Layout(self._build_alerts_table(), name="alerts", ratio=2),
        )
        layout["body"].split_row(
            Layout(self._build_capture_panel()),
            Layout(self._build_detection_panel()),
        )
        return layout

    def start(self, capture_ref, rule_engine_ref, ml_engine_ref, alert_manager_ref):
        """Start the live dashboard."""
        self._running = True

        with Live(self._build_layout(), console=self.console, refresh_per_second=2) as live:
            while self._running:
                try:
                    self.capture_stats = capture_ref.get_stats()
                    self.rule_stats = rule_engine_ref.get_stats()
                    self.ml_stats = ml_engine_ref.get_stats()
                    self.alert_stats = alert_manager_ref.get_stats()
                    self.recent_alerts = alert_manager_ref.get_recent(self.max_alerts)
                    live.update(self._build_layout())
                    time.sleep(self.refresh_interval)
                except KeyboardInterrupt:
                    self._running = False
                    break

    def stop(self):
        self._running = False
