"""Alert dispatching for Mini-IDS."""

import json
import logging
from datetime import datetime, timezone
from dataclasses import dataclass, asdict
from pathlib import Path

from mini_ids.rules import Rule, Severity

logger = logging.getLogger("mini-ids")


@dataclass
class Alert:
    rule_id: str
    description: str
    severity: str
    source: str
    matched_data: str
    timestamp: str

    def to_dict(self) -> dict:
        return asdict(self)


class AlertDispatcher:
    def __init__(self, log_file: str | Path | None = None, min_severity: Severity = Severity.LOW):
        self.log_file = Path(log_file) if log_file else None
        self.min_severity = min_severity
        self.alert_history: list[Alert] = []

    def create_alert(self, rule: Rule, source: str, matched_data: str) -> Alert:
        return Alert(
            rule_id=rule.id,
            description=rule.description,
            severity=rule.severity.value,
            source=source,
            matched_data=matched_data[:200],
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    def dispatch(self, rule: Rule, source: str, matched_data: str):
        if rule.severity < self.min_severity:
            return

        alert = self.create_alert(rule, source, matched_data)
        self.alert_history.append(alert)

        self._log_to_console(alert)
        if self.log_file:
            self._log_to_file(alert)

    def _log_to_console(self, alert: Alert):
        color = {
            "low": "\033[34m",
            "medium": "\033[33m",
            "warning": "\033[33m",
            "high": "\033[31m",
            "critical": "\033[91m",
        }
        reset = "\033[0m"
        c = color.get(alert.severity, "")
        logger.warning(
            f"{c}[ALERT][{alert.severity.upper()}] {alert.rule_id}: "
            f"{alert.description} | source={alert.source} | "
            f"data={alert.matched_data!r}{reset}"
        )

    def _log_to_file(self, alert: Alert):
        with open(self.log_file, "a") as f:
            f.write(json.dumps(alert.to_dict()) + "\n")
