"""Rule definitions and matching logic for Mini-IDS."""

import json
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    WARNING = "warning"
    HIGH = "high"
    CRITICAL = "critical"

    def __ge__(self, other):
        order = list(Severity)
        return order.index(self) >= order.index(other)

    def __gt__(self, other):
        order = list(Severity)
        return order.index(self) > order.index(other)

    def __le__(self, other):
        order = list(Severity)
        return order.index(self) <= order.index(other)

    def __lt__(self, other):
        order = list(Severity)
        return order.index(self) < order.index(other)


class RuleType(Enum):
    SIGNATURE = "signature"
    THRESHOLD = "threshold"


@dataclass
class Rule:
    id: str
    description: str
    rule_type: RuleType
    pattern: str
    severity: Severity
    threshold: int = 1
    window: int = 60
    _compiled: re.Pattern = field(init=False, repr=False, default=None)

    def __post_init__(self):
        self._compiled = re.compile(self.pattern, re.IGNORECASE)

    def match(self, text: str) -> bool:
        return bool(self._compiled.search(text))


class RuleSet:
    def __init__(self):
        self.rules: list[Rule] = []

    def add_rule(self, rule: Rule):
        self.rules.append(rule)

    def load_from_file(self, path: str | Path):
        path = Path(path)
        with open(path) as f:
            data = json.load(f)

        for entry in data.get("rules", []):
            rule = Rule(
                id=entry["id"],
                description=entry["description"],
                rule_type=RuleType(entry["type"]),
                pattern=entry["pattern"],
                severity=Severity(entry["severity"]),
                threshold=entry.get("threshold", 1),
                window=entry.get("window", 60),
            )
            self.add_rule(rule)

    def match_all(self, text: str) -> list[Rule]:
        return [rule for rule in self.rules if rule.match(text)]
