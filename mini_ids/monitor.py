"""Network and log file monitors for Mini-IDS."""

import logging
import time
from pathlib import Path

from mini_ids.engine import DetectionEngine

logger = logging.getLogger("mini-ids")


class LogMonitor:
    """Monitors a log file for new entries and feeds them to the detection engine."""

    def __init__(self, engine: DetectionEngine, path: str | Path):
        self.engine = engine
        self.path = Path(path)

    def start(self):
        if not self.path.exists():
            logger.error(f"Log file not found: {self.path}")
            return

        logger.info(f"Monitoring log file: {self.path}")
        try:
            with open(self.path) as f:
                # Seek to end of file
                f.seek(0, 2)
                while True:
                    line = f.readline()
                    if line:
                        line = line.strip()
                        if line:
                            self.engine.process_event(str(self.path), line)
                    else:
                        time.sleep(0.5)
        except KeyboardInterrupt:
            logger.info("Log monitoring stopped.")

    def process_lines(self, lines: list[str]):
        """Process a list of lines (useful for testing and batch processing)."""
        for line in lines:
            line = line.strip()
            if line:
                self.engine.process_event(str(self.path), line)


class NetworkMonitor:
    """Monitors a network interface using scapy."""

    def __init__(self, engine: DetectionEngine, interface: str):
        self.engine = engine
        self.interface = interface

    def start(self):
        try:
            from scapy.all import sniff
        except ImportError:
            logger.error("scapy is required for network monitoring. Install with: pip install scapy")
            return

        logger.info(f"Monitoring network interface: {self.interface}")
        try:
            sniff(iface=self.interface, prn=self._process_packet, store=False)
        except KeyboardInterrupt:
            logger.info("Network monitoring stopped.")
        except PermissionError:
            logger.error("Network monitoring requires root/admin privileges.")

    def _process_packet(self, packet):
        summary = packet.summary()
        self.engine.process_event(self.interface, summary)

        # Also check for specific layers
        if packet.haslayer("TCP"):
            tcp = packet["TCP"]
            flags = str(tcp.flags)
            detail = f"TCP {packet['IP'].src}:{tcp.sport} -> {packet['IP'].dst}:{tcp.dport} [{flags}]"
            self.engine.process_event(self.interface, detail)
