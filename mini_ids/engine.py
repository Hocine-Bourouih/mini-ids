"""Core detection engine for Mini-IDS."""

import time
import logging
from collections import defaultdict

from mini_ids.rules import Rule, RuleType, RuleSet
from mini_ids.alerts import AlertDispatcher

logger = logging.getLogger("mini-ids")


class DetectionEngine:
    """Processes events against rules and dispatches alerts."""

    def __init__(self, ruleset: RuleSet, dispatcher: AlertDispatcher):
        self.ruleset = ruleset
        self.dispatcher = dispatcher
        # Track threshold counters: rule_id -> list of timestamps
        self._counters: dict[str, list[float]] = defaultdict(list)

    def process_event(self, source: str, data: str):
        matched_rules = self.ruleset.match_all(data)

        for rule in matched_rules:
            if rule.rule_type == RuleType.SIGNATURE:
                self._handle_signature(rule, source, data)
            elif rule.rule_type == RuleType.THRESHOLD:
                self._handle_threshold(rule, source, data)

    def _handle_signature(self, rule: Rule, source: str, data: str):
        self.dispatcher.dispatch(rule, source, data)

    def _handle_threshold(self, rule: Rule, source: str, data: str):
        now = time.time()
        key = rule.id
        self._counters[key].append(now)

        # Remove events outside the time window
        cutoff = now - rule.window
        self._counters[key] = [t for t in self._counters[key] if t > cutoff]

        if len(self._counters[key]) >= rule.threshold:
            self.dispatcher.dispatch(rule, source, data)
            # Reset counter after alert
            self._counters[key] = []

    def get_stats(self) -> dict:
        return {
            "total_rules": len(self.ruleset.rules),
            "total_alerts": len(self.dispatcher.alert_history),
            "active_counters": {k: len(v) for k, v in self._counters.items()},
        }
