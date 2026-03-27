"""Command-line interface for Mini-IDS."""

import argparse
import logging
import sys
from pathlib import Path

from mini_ids.rules import RuleSet, Severity
from mini_ids.alerts import AlertDispatcher
from mini_ids.engine import DetectionEngine
from mini_ids.monitor import LogMonitor, NetworkMonitor


def setup_logging(verbose: bool = False):
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def get_default_rules_path() -> Path:
    return Path(__file__).parent.parent / "rules" / "default.json"


def main():
    parser = argparse.ArgumentParser(
        prog="mini-ids",
        description="Mini-IDS: A lightweight Intrusion Detection System",
    )
    parser.add_argument(
        "--mode",
        choices=["log", "network"],
        required=True,
        help="Monitoring mode: 'log' for log files, 'network' for packet sniffing",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target to monitor (file path for log mode, interface name for network mode)",
    )
    parser.add_argument(
        "--rules",
        default=None,
        help="Path to rules JSON file (default: rules/default.json)",
    )
    parser.add_argument(
        "--level",
        choices=["low", "medium", "warning", "high", "critical"],
        default="low",
        help="Minimum alert severity level (default: low)",
    )
    parser.add_argument(
        "--alert-log",
        default=None,
        help="Path to alert log file (JSON lines format)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose/debug output",
    )

    args = parser.parse_args()
    setup_logging(args.verbose)

    logger = logging.getLogger("mini-ids")

    # Load rules
    rules_path = Path(args.rules) if args.rules else get_default_rules_path()
    if not rules_path.exists():
        logger.error(f"Rules file not found: {rules_path}")
        sys.exit(1)

    ruleset = RuleSet()
    ruleset.load_from_file(rules_path)
    logger.info(f"Loaded {len(ruleset.rules)} rules from {rules_path}")

    # Setup alert dispatcher
    min_severity = Severity(args.level)
    dispatcher = AlertDispatcher(log_file=args.alert_log, min_severity=min_severity)

    # Create engine
    engine = DetectionEngine(ruleset, dispatcher)

    # Start monitoring
    logger.info(f"Starting Mini-IDS in {args.mode} mode...")
    if args.mode == "log":
        monitor = LogMonitor(engine, args.target)
        monitor.start()
    elif args.mode == "network":
        monitor = NetworkMonitor(engine, args.target)
        monitor.start()


if __name__ == "__main__":
    main()
