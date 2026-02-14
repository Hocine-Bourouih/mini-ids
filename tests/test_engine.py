"""Tests for the detection engine."""

import time

from mini_ids.rules import Rule, RuleType, Severity, RuleSet
from mini_ids.alerts import AlertDispatcher
from mini_ids.engine import DetectionEngine


def _make_engine(rules: list[Rule]) -> tuple[DetectionEngine, AlertDispatcher]:
    ruleset = RuleSet()
    for rule in rules:
        ruleset.add_rule(rule)
    dispatcher = AlertDispatcher()
    engine = DetectionEngine(ruleset, dispatcher)
    return engine, dispatcher


def test_signature_detection():
    rule = Rule(
        id="SIG_TEST",
        description="Signature test",
        rule_type=RuleType.SIGNATURE,
        pattern="Failed password",
        severity=Severity.HIGH,
    )
    engine, dispatcher = _make_engine([rule])

    engine.process_event("test.log", "Failed password for root from 10.0.0.1")
    assert len(dispatcher.alert_history) == 1
    assert dispatcher.alert_history[0].rule_id == "SIG_TEST"


def test_signature_no_match():
    rule = Rule(
        id="SIG_TEST",
        description="Signature test",
        rule_type=RuleType.SIGNATURE,
        pattern="Failed password",
        severity=Severity.HIGH,
    )
    engine, dispatcher = _make_engine([rule])

    engine.process_event("test.log", "Accepted publickey for user")
    assert len(dispatcher.alert_history) == 0


def test_threshold_detection():
    rule = Rule(
        id="THRESH_TEST",
        description="Threshold test",
        rule_type=RuleType.THRESHOLD,
        pattern="failed login",
        severity=Severity.HIGH,
        threshold=3,
        window=60,
    )
    engine, dispatcher = _make_engine([rule])

    # Send events below threshold
    engine.process_event("auth.log", "failed login from 10.0.0.1")
    engine.process_event("auth.log", "failed login from 10.0.0.2")
    assert len(dispatcher.alert_history) == 0

    # Third event triggers the alert
    engine.process_event("auth.log", "failed login from 10.0.0.3")
    assert len(dispatcher.alert_history) == 1


def test_threshold_resets_after_alert():
    rule = Rule(
        id="THRESH_RESET",
        description="Threshold reset test",
        rule_type=RuleType.THRESHOLD,
        pattern="error",
        severity=Severity.MEDIUM,
        threshold=2,
        window=60,
    )
    engine, dispatcher = _make_engine([rule])

    engine.process_event("app.log", "error occurred")
    engine.process_event("app.log", "error occurred")
    assert len(dispatcher.alert_history) == 1

    # Counter was reset, need 2 more
    engine.process_event("app.log", "error occurred")
    assert len(dispatcher.alert_history) == 1

    engine.process_event("app.log", "error occurred")
    assert len(dispatcher.alert_history) == 2


def test_get_stats():
    rule = Rule(
        id="STAT_TEST",
        description="Stats test",
        rule_type=RuleType.SIGNATURE,
        pattern="test",
        severity=Severity.LOW,
    )
    engine, dispatcher = _make_engine([rule])

    engine.process_event("test.log", "test event")
    stats = engine.get_stats()
    assert stats["total_rules"] == 1
    assert stats["total_alerts"] == 1


def test_min_severity_filtering():
    rule = Rule(
        id="LOW_RULE",
        description="Low severity rule",
        rule_type=RuleType.SIGNATURE,
        pattern="info message",
        severity=Severity.LOW,
    )
    ruleset = RuleSet()
    ruleset.add_rule(rule)

    dispatcher = AlertDispatcher(min_severity=Severity.HIGH)
    engine = DetectionEngine(ruleset, dispatcher)

    engine.process_event("test.log", "info message here")
    assert len(dispatcher.alert_history) == 0
