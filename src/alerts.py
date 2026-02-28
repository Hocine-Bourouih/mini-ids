"""Alert management, deduplication, and export (CSV/JSON)."""

import csv
import json
import logging
import time
from dataclasses import asdict
from pathlib import Path

from src.rules import Alert, Severity

logger = logging.getLogger("mini-ids")


class AlertManager:
    """Manages alerts with deduplication and export capabilities."""

    def __init__(self, config: dict):
        alert_config = config.get("alerts", {})
        self.min_severity = Severity(alert_config.get("min_severity", "low"))
        self.dedup_window = alert_config.get("dedup_window", 30)
        self.export_format = alert_config.get("export_format", "both")
        self.export_dir = Path(alert_config.get("export_dir", "logs"))
        self.export_dir.mkdir(parents=True, exist_ok=True)

        self.alerts: list[Alert] = []
        self._dedup_cache: dict[str, float] = {}

        # Severity ordering for filtering
        self._severity_order = {
            Severity.LOW: 0,
            Severity.MEDIUM: 1,
            Severity.HIGH: 2,
            Severity.CRITICAL: 3,
        }

    def _severity_value(self, severity: Severity) -> int:
        return self._severity_order.get(severity, 0)

    def _dedup_key(self, alert: Alert) -> str:
        """Generate deduplication key for an alert."""
        return f"{alert.rule_name}:{alert.src_ip}:{alert.dst_ip}"

    def _is_duplicate(self, alert: Alert) -> bool:
        """Check if an alert is a duplicate within the dedup window."""
        key = self._dedup_key(alert)
        now = time.time()

        if key in self._dedup_cache:
            if now - self._dedup_cache[key] < self.dedup_window:
                return True

        self._dedup_cache[key] = now

        # Clean old entries
        expired = [k for k, v in self._dedup_cache.items() if now - v > self.dedup_window]
        for k in expired:
            del self._dedup_cache[k]

        return False

    def process_alert(self, alert: Alert) -> bool:
        """
        Process an alert: filter, deduplicate, store, and log.
        Returns True if the alert was accepted.
        """
        # Severity filter
        if self._severity_value(alert.severity) < self._severity_value(self.min_severity):
            return False

        # Deduplication
        if self._is_duplicate(alert):
            return False

        self.alerts.append(alert)
        self._log_alert(alert)
        return True

    def _log_alert(self, alert: Alert):
        """Log alert to console with color coding."""
        colors = {
            Severity.LOW: "\033[36m",       # Cyan
            Severity.MEDIUM: "\033[33m",     # Yellow
            Severity.HIGH: "\033[31m",       # Red
            Severity.CRITICAL: "\033[91;1m", # Bright red bold
        }
        reset = "\033[0m"
        color = colors.get(alert.severity, "")

        logger.warning(
            f"{color}[{alert.severity.value.upper()}] {alert.rule_name} | "
            f"{alert.src_ip} -> {alert.dst_ip} | {alert.description}{reset}"
        )

    def export_csv(self, filepath: str | None = None):
        """Export all alerts to a CSV file."""
        if not self.alerts:
            return

        path = Path(filepath) if filepath else self.export_dir / "alerts.csv"
        path.parent.mkdir(parents=True, exist_ok=True)

        with open(path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "timestamp", "rule_name", "severity", "src_ip", "dst_ip", "description",
            ])
            for alert in self.alerts:
                writer.writerow([
                    alert.timestamp,
                    alert.rule_name,
                    alert.severity.value,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.description,
                ])
        logger.info(f"Exported {len(self.alerts)} alerts to {path}")

    def export_json(self, filepath: str | None = None):
        """Export all alerts to a JSON file."""
        if not self.alerts:
            return

        path = Path(filepath) if filepath else self.export_dir / "alerts.json"
        path.parent.mkdir(parents=True, exist_ok=True)

        data = []
        for alert in self.alerts:
            entry = {
                "timestamp": alert.timestamp,
                "rule_name": alert.rule_name,
                "severity": alert.severity.value,
                "src_ip": alert.src_ip,
                "dst_ip": alert.dst_ip,
                "description": alert.description,
                "details": alert.details,
            }
            data.append(entry)

        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        logger.info(f"Exported {len(self.alerts)} alerts to {path}")

    def export(self):
        """Export alerts based on configured format."""
        if self.export_format in ("csv", "both"):
            self.export_csv()
        if self.export_format in ("json", "both"):
            self.export_json()

    def get_recent(self, count: int = 50) -> list[Alert]:
        """Get the most recent alerts."""
        return self.alerts[-count:]

    def get_stats(self) -> dict:
        """Return alert statistics."""
        from collections import Counter
        severity_counts = Counter(a.severity.value for a in self.alerts)
        rule_counts = Counter(a.rule_name for a in self.alerts)
        return {
            "total": len(self.alerts),
            "by_severity": dict(severity_counts),
            "by_rule": dict(rule_counts),
            "deduplicated": len(self._dedup_cache),
        }
