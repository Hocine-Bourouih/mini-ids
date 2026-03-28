#!/usr/bin/env python3
"""
Mini-IDS - Lightweight Network Intrusion Detection System

Usage:
    Live capture:   sudo python main.py --interface eth0
    PCAP analysis:  python main.py --pcap capture.pcap
    With dashboard: sudo python main.py --interface eth0 --dashboard
    Custom config:  sudo python main.py --interface eth0 --config my_config.yaml
"""

import argparse
import logging
import signal
import sys
from pathlib import Path

import yaml

from src.capture import PacketCapture
from src.analyzer import PacketAnalyzer
from src.rules import RuleEngine
from src.ml_engine import MLEngine
from src.alerts import AlertManager
from src.dashboard import Dashboard


def load_config(path: str = "config.yaml") -> dict:
    """Load configuration from YAML file."""
    config_path = Path(path)
    if not config_path.exists():
        logging.warning(f"Config file {path} not found, using defaults.")
        return {}
    with open(config_path) as f:
        return yaml.safe_load(f) or {}


def setup_logging(verbose: bool = False):
    """Configure logging."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def main():
    parser = argparse.ArgumentParser(
        description="Mini-IDS: Lightweight Network Intrusion Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "-i", "--interface",
        help="Network interface for live capture (e.g., eth0, wlan0)",
    )
    group.add_argument(
        "-p", "--pcap",
        help="Path to PCAP file for offline analysis",
    )
    parser.add_argument(
        "-c", "--config",
        default="config.yaml",
        help="Path to config file (default: config.yaml)",
    )
    parser.add_argument(
        "-d", "--dashboard",
        action="store_true",
        help="Enable real-time Rich dashboard",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose/debug output",
    )
    parser.add_argument(
        "--no-ml",
        action="store_true",
        help="Disable ML anomaly detection",
    )
    parser.add_argument(
        "--export",
        choices=["csv", "json", "both"],
        default=None,
        help="Export alerts on exit (overrides config)",
    )

    args = parser.parse_args()
    setup_logging(args.verbose)
    logger = logging.getLogger("mini-ids")

    # Load config
    config = load_config(args.config)
    if args.no_ml:
        config.setdefault("ml_engine", {})["enabled"] = False
    if args.export:
        config.setdefault("alerts", {})["export_format"] = args.export

    logger.info("=" * 60)
    logger.info("  Mini-IDS - Network Intrusion Detection System")
    logger.info("=" * 60)

    # Initialize components
    capture_config = config.get("capture", {})
    capture = PacketCapture(
        buffer_size=capture_config.get("buffer_size", 1000),
        snap_len=capture_config.get("snap_len", 65535),
        bpf_filter=capture_config.get("bpf_filter", ""),
    )
    analyzer = PacketAnalyzer()
    rule_engine = RuleEngine(config)
    ml_engine = MLEngine(config)
    alert_manager = AlertManager(config)

    def process_packet(packet):
        """Main packet processing pipeline."""
        # 1. Extract features
        features = analyzer.analyze(packet)

        # 2. Rule-based detection
        rule_alerts = rule_engine.evaluate(packet, features)
        for alert in rule_alerts:
            alert_manager.process_alert(alert)

        # 3. ML anomaly detection
        if ml_engine.enabled:
            is_anomaly, score = ml_engine.predict(features)
            if is_anomaly:
                from src.rules import Alert, Severity
                import time
                ml_alert = Alert(
                    rule_name="ML_ANOMALY",
                    severity=Severity.MEDIUM,
                    src_ip=features.src_ip,
                    dst_ip=features.dst_ip,
                    description=f"ML anomaly detected (score: {score:.4f})",
                    timestamp=time.time(),
                    details={"anomaly_score": score},
                )
                alert_manager.process_alert(ml_alert)

    # Register packet processing callback
    capture.register_callback(process_packet)

    # Graceful shutdown
    def signal_handler(sig, frame):
        logger.info("\nShutting down Mini-IDS...")
        capture.stop()
        alert_manager.export()

        # Print summary
        stats = capture.get_stats()
        logger.info(f"Packets captured: {stats['packets_captured']}")
        logger.info(f"Rule alerts: {rule_engine.get_stats()['total_alerts']}")
        logger.info(f"ML anomalies: {ml_engine.get_stats()['anomalies_detected']}")
        logger.info(f"Total alerts (after dedup): {alert_manager.get_stats()['total']}")
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Start capture
    if args.pcap:
        logger.info(f"Analyzing PCAP file: {args.pcap}")
        packets = capture.read_pcap(args.pcap)
        logger.info(f"Processed {len(packets)} packets from PCAP.")

        # Export and summary
        alert_manager.export()
        stats = capture.get_stats()
        logger.info(f"\n{'='*60}")
        logger.info("  Analysis Complete")
        logger.info(f"{'='*60}")
        logger.info(f"  Packets analyzed:   {stats['packets_captured']}")
        logger.info(f"  Rule alerts:        {rule_engine.get_stats()['total_alerts']}")
        logger.info(f"  ML anomalies:       {ml_engine.get_stats()['anomalies_detected']}")
        logger.info(f"  Unique alerts:      {alert_manager.get_stats()['total']}")

        a_stats = alert_manager.get_stats()
        if a_stats["by_severity"]:
            logger.info(f"  By severity:        {a_stats['by_severity']}")
        if a_stats["by_rule"]:
            logger.info(f"  By rule:            {a_stats['by_rule']}")
        logger.info(f"{'='*60}")

    elif args.interface:
        logger.info(f"Starting live capture on: {args.interface}")

        if args.dashboard:
            dashboard = Dashboard(config)
            capture.start_live(args.interface)
            dashboard.start(capture, rule_engine, ml_engine, alert_manager)
        else:
            capture.start_live(args.interface)
            logger.info("Press Ctrl+C to stop...")
            # Keep main thread alive
            signal.pause()


if __name__ == "__main__":
    main()
