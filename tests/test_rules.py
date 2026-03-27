"""Tests for the rules module."""

import json
import tempfile
from pathlib import Path

from mini_ids.rules import Rule, RuleType, Severity, RuleSet


def test_rule_match_signature():
    rule = Rule(
        id="TEST_SSH",
        description="Test SSH rule",
        rule_type=RuleType.SIGNATURE,
        pattern="Failed password.*ssh",
        severity=Severity.HIGH,
    )
    assert rule.match("Failed password for user from 10.0.0.1 port 22 ssh2")
    assert not rule.match("Accepted password for user")


def test_rule_match_case_insensitive():
    rule = Rule(
        id="TEST_XSS",
        description="Test XSS rule",
        rule_type=RuleType.SIGNATURE,
        pattern="<script>",
        severity=Severity.HIGH,
    )
    assert rule.match("<SCRIPT>alert(1)</SCRIPT>")
    assert rule.match("<script>alert(1)</script>")


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.LOW
    assert Severity.LOW < Severity.HIGH
    assert Severity.MEDIUM >= Severity.MEDIUM
    assert Severity.HIGH >= Severity.MEDIUM


def test_ruleset_load_from_file():
    rules_data = {
        "rules": [
            {
                "id": "TEST_1",
                "description": "Test rule 1",
                "type": "signature",
                "pattern": "error",
                "severity": "low",
            },
            {
                "id": "TEST_2",
                "description": "Test rule 2",
                "type": "threshold",
                "pattern": "failed login",
                "severity": "high",
                "threshold": 3,
                "window": 30,
            },
        ]
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        json.dump(rules_data, f)
        tmp_path = f.name

    ruleset = RuleSet()
    ruleset.load_from_file(tmp_path)

    assert len(ruleset.rules) == 2
    assert ruleset.rules[0].id == "TEST_1"
    assert ruleset.rules[1].threshold == 3
    assert ruleset.rules[1].window == 30

    Path(tmp_path).unlink()


def test_ruleset_match_all():
    ruleset = RuleSet()
    ruleset.add_rule(Rule(
        id="R1", description="Rule 1", rule_type=RuleType.SIGNATURE,
        pattern="error", severity=Severity.LOW,
    ))
    ruleset.add_rule(Rule(
        id="R2", description="Rule 2", rule_type=RuleType.SIGNATURE,
        pattern="critical error", severity=Severity.HIGH,
    ))
    ruleset.add_rule(Rule(
        id="R3", description="Rule 3", rule_type=RuleType.SIGNATURE,
        pattern="warning", severity=Severity.MEDIUM,
    ))

    matches = ruleset.match_all("a critical error occurred")
    assert len(matches) == 2
    matched_ids = {m.id for m in matches}
    assert "R1" in matched_ids
    assert "R2" in matched_ids


def test_load_default_rules():
    default_path = Path(__file__).parent.parent / "rules" / "default.json"
    ruleset = RuleSet()
    ruleset.load_from_file(default_path)
    assert len(ruleset.rules) >= 5
