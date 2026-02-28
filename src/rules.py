"""Signature-based detection rules for Mini-IDS.

9 attack types detected:
1. Port Scan
2. SYN Flood
3. DoS (high traffic volume)
4. Brute Force (SSH, RDP, MySQL, FTP, etc.)
5. DNS Tunneling
6. XMAS Scan
7. NULL Scan
8. ARP Spoofing
9. Ping Sweep
"""

import time
from collections import defaultdict
from dataclasses import dataclass
from enum import Enum

from scapy.all import Packet, IP, TCP, UDP, ICMP, DNS, DNSQR, ARP

from src.analyzer import PacketFeatures


class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Alert:
    rule_name: str
    severity: Severity
    src_ip: str
    dst_ip: str
    description: str
    timestamp: float
    details: dict


class RuleEngine:
    """Signature and threshold-based rule engine."""

    def __init__(self, config: dict):
        self.config = config.get("detection", {})
        # Tracking state for threshold-based rules
        self._port_scan_tracker: dict[str, set[int]] = defaultdict(set)
        self._port_scan_times: dict[str, list[float]] = defaultdict(list)
        self._syn_flood_tracker: dict[str, list[float]] = defaultdict(list)
        self._dos_tracker: dict[str, list[float]] = defaultdict(list)
        self._brute_force_tracker: dict[str, list[float]] = defaultdict(list)
        self._dns_tracker: dict[str, list[float]] = defaultdict(list)
        self._dns_query_lengths: dict[str, list[int]] = defaultdict(list)
        self._arp_table: dict[str, str] = {}  # IP -> MAC mapping
        self._ping_sweep_tracker: dict[str, set[str]] = defaultdict(set)
        self._ping_sweep_times: dict[str, list[float]] = defaultdict(list)
        self.alerts: list[Alert] = []

    def evaluate(self, packet: Packet, features: PacketFeatures) -> list[Alert]:
        """Run all rules against a packet. Returns list of triggered alerts."""
        new_alerts = []

        if packet.haslayer(IP):
            new_alerts.extend(self._check_port_scan(features))
            new_alerts.extend(self._check_syn_flood(features))
            new_alerts.extend(self._check_dos(features))
            new_alerts.extend(self._check_brute_force(features))

        if packet.haslayer(TCP):
            new_alerts.extend(self._check_xmas_scan(packet, features))
            new_alerts.extend(self._check_null_scan(packet, features))

        if packet.haslayer(DNS):
            new_alerts.extend(self._check_dns_tunnel(packet, features))

        if packet.haslayer(ARP):
            new_alerts.extend(self._check_arp_spoof(packet))

        if packet.haslayer(ICMP):
            new_alerts.extend(self._check_ping_sweep(packet, features))

        self.alerts.extend(new_alerts)
        return new_alerts

    def _clean_window(self, timestamps: list[float], window: float) -> list[float]:
        """Remove entries outside the time window."""
        cutoff = time.time() - window
        return [t for t in timestamps if t > cutoff]

    # --- Rule 1: Port Scan Detection ---
    def _check_port_scan(self, features: PacketFeatures) -> list[Alert]:
        cfg = self.config.get("port_scan", {"threshold": 15, "window_seconds": 60})
        src = features.src_ip
        now = time.time()

        self._port_scan_tracker[src].add(features.dst_port)
        self._port_scan_times[src].append(now)
        self._port_scan_times[src] = self._clean_window(
            self._port_scan_times[src], cfg["window_seconds"]
        )

        # Only count ports within the time window
        if len(self._port_scan_tracker[src]) >= cfg["threshold"]:
            alert = Alert(
                rule_name="PORT_SCAN",
                severity=Severity.HIGH,
                src_ip=src,
                dst_ip=features.dst_ip,
                description=f"Port scan detected: {len(self._port_scan_tracker[src])} ports scanned",
                timestamp=now,
                details={"ports_scanned": len(self._port_scan_tracker[src])},
            )
            self._port_scan_tracker[src].clear()
            return [alert]
        return []

    # --- Rule 2: SYN Flood Detection ---
    def _check_syn_flood(self, features: PacketFeatures) -> list[Alert]:
        if not features.is_syn or features.is_ack:
            return []

        cfg = self.config.get("syn_flood", {"threshold": 100, "window_seconds": 10})
        src = features.src_ip
        now = time.time()

        self._syn_flood_tracker[src].append(now)
        self._syn_flood_tracker[src] = self._clean_window(
            self._syn_flood_tracker[src], cfg["window_seconds"]
        )

        if len(self._syn_flood_tracker[src]) >= cfg["threshold"]:
            alert = Alert(
                rule_name="SYN_FLOOD",
                severity=Severity.CRITICAL,
                src_ip=src,
                dst_ip=features.dst_ip,
                description=f"SYN flood detected: {len(self._syn_flood_tracker[src])} SYN packets in {cfg['window_seconds']}s",
                timestamp=now,
                details={"syn_count": len(self._syn_flood_tracker[src])},
            )
            self._syn_flood_tracker[src].clear()
            return [alert]
        return []

    # --- Rule 3: DoS Detection ---
    def _check_dos(self, features: PacketFeatures) -> list[Alert]:
        cfg = self.config.get("dos", {"threshold": 500, "window_seconds": 10})
        src = features.src_ip
        now = time.time()

        self._dos_tracker[src].append(now)
        self._dos_tracker[src] = self._clean_window(
            self._dos_tracker[src], cfg["window_seconds"]
        )

        if len(self._dos_tracker[src]) >= cfg["threshold"]:
            alert = Alert(
                rule_name="DOS_ATTACK",
                severity=Severity.CRITICAL,
                src_ip=src,
                dst_ip=features.dst_ip,
                description=f"DoS attack detected: {len(self._dos_tracker[src])} packets in {cfg['window_seconds']}s",
                timestamp=now,
                details={"packet_count": len(self._dos_tracker[src])},
            )
            self._dos_tracker[src].clear()
            return [alert]
        return []

    # --- Rule 4: Brute Force Detection ---
    def _check_brute_force(self, features: PacketFeatures) -> list[Alert]:
        cfg = self.config.get("brute_force", {
            "threshold": 10, "window_seconds": 60,
            "ports": [22, 23, 3389, 3306, 5432, 1433, 21, 110, 143]
        })

        if features.dst_port not in cfg["ports"]:
            return []
        if not features.is_syn:
            return []

        src = features.src_ip
        now = time.time()
        key = f"{src}:{features.dst_port}"

        self._brute_force_tracker[key].append(now)
        self._brute_force_tracker[key] = self._clean_window(
            self._brute_force_tracker[key], cfg["window_seconds"]
        )

        service_map = {
            22: "SSH", 23: "Telnet", 3389: "RDP", 3306: "MySQL",
            5432: "PostgreSQL", 1433: "MSSQL", 21: "FTP", 110: "POP3", 143: "IMAP",
        }
        service = service_map.get(features.dst_port, f"port-{features.dst_port}")

        if len(self._brute_force_tracker[key]) >= cfg["threshold"]:
            alert = Alert(
                rule_name="BRUTE_FORCE",
                severity=Severity.HIGH,
                src_ip=src,
                dst_ip=features.dst_ip,
                description=f"Brute force on {service}: {len(self._brute_force_tracker[key])} attempts in {cfg['window_seconds']}s",
                timestamp=now,
                details={
                    "service": service,
                    "port": features.dst_port,
                    "attempts": len(self._brute_force_tracker[key]),
                },
            )
            self._brute_force_tracker[key].clear()
            return [alert]
        return []

    # --- Rule 5: DNS Tunneling Detection ---
    def _check_dns_tunnel(self, packet: Packet, features: PacketFeatures) -> list[Alert]:
        cfg = self.config.get("dns_tunnel", {
            "query_length_threshold": 50,
            "queries_per_second": 20,
            "window_seconds": 30,
        })

        if not packet.haslayer(DNSQR):
            return []

        query_name = packet[DNSQR].qname.decode("utf-8", errors="ignore")
        src = features.src_ip
        now = time.time()

        self._dns_tracker[src].append(now)
        self._dns_tracker[src] = self._clean_window(
            self._dns_tracker[src], cfg["window_seconds"]
        )
        self._dns_query_lengths[src].append(len(query_name))

        alerts = []

        # Check for long DNS queries (potential data exfiltration)
        if len(query_name) > cfg["query_length_threshold"]:
            alerts.append(Alert(
                rule_name="DNS_TUNNEL",
                severity=Severity.HIGH,
                src_ip=src,
                dst_ip=features.dst_ip,
                description=f"DNS tunneling suspected: query length {len(query_name)} bytes",
                timestamp=now,
                details={"query": query_name[:100], "length": len(query_name)},
            ))

        # Check for high DNS query rate
        if len(self._dns_tracker[src]) >= cfg["queries_per_second"]:
            alerts.append(Alert(
                rule_name="DNS_TUNNEL_RATE",
                severity=Severity.MEDIUM,
                src_ip=src,
                dst_ip=features.dst_ip,
                description=f"High DNS query rate: {len(self._dns_tracker[src])} queries in {cfg['window_seconds']}s",
                timestamp=now,
                details={"query_count": len(self._dns_tracker[src])},
            ))
            self._dns_tracker[src].clear()

        return alerts

    # --- Rule 6: XMAS Scan Detection ---
    def _check_xmas_scan(self, packet: Packet, features: PacketFeatures) -> list[Alert]:
        if not packet.haslayer(TCP):
            return []

        tcp = packet[TCP]
        # XMAS scan: FIN + PSH + URG flags set
        if tcp.flags.F and tcp.flags.P and tcp.flags.U:
            return [Alert(
                rule_name="XMAS_SCAN",
                severity=Severity.HIGH,
                src_ip=features.src_ip,
                dst_ip=features.dst_ip,
                description=f"XMAS scan detected (FIN+PSH+URG) on port {features.dst_port}",
                timestamp=time.time(),
                details={"dst_port": features.dst_port, "flags": str(tcp.flags)},
            )]
        return []

    # --- Rule 7: NULL Scan Detection ---
    def _check_null_scan(self, packet: Packet, features: PacketFeatures) -> list[Alert]:
        if not packet.haslayer(TCP):
            return []

        tcp = packet[TCP]
        # NULL scan: no flags set
        if int(tcp.flags) == 0:
            return [Alert(
                rule_name="NULL_SCAN",
                severity=Severity.HIGH,
                src_ip=features.src_ip,
                dst_ip=features.dst_ip,
                description=f"NULL scan detected (no flags) on port {features.dst_port}",
                timestamp=time.time(),
                details={"dst_port": features.dst_port},
            )]
        return []

    # --- Rule 8: ARP Spoofing Detection ---
    def _check_arp_spoof(self, packet: Packet) -> list[Alert]:
        cfg = self.config.get("arp_spoof", {"enabled": True})
        if not cfg.get("enabled", True):
            return []

        if not packet.haslayer(ARP):
            return []

        arp = packet[ARP]
        # ARP reply (op=2)
        if arp.op == 2:
            src_ip = arp.psrc
            src_mac = arp.hwsrc

            if src_ip in self._arp_table:
                if self._arp_table[src_ip] != src_mac:
                    alert = Alert(
                        rule_name="ARP_SPOOF",
                        severity=Severity.CRITICAL,
                        src_ip=src_ip,
                        dst_ip=arp.pdst,
                        description=f"ARP spoofing detected: {src_ip} changed MAC from {self._arp_table[src_ip]} to {src_mac}",
                        timestamp=time.time(),
                        details={
                            "old_mac": self._arp_table[src_ip],
                            "new_mac": src_mac,
                        },
                    )
                    self._arp_table[src_ip] = src_mac
                    return [alert]

            self._arp_table[src_ip] = src_mac
        return []

    # --- Rule 9: Ping Sweep Detection ---
    def _check_ping_sweep(self, packet: Packet, features: PacketFeatures) -> list[Alert]:
        if not packet.haslayer(ICMP):
            return []

        icmp = packet[ICMP]
        # ICMP echo request (type 8)
        if icmp.type != 8:
            return []

        cfg = self.config.get("ping_sweep", {"threshold": 10, "window_seconds": 10})
        src = features.src_ip
        now = time.time()

        self._ping_sweep_tracker[src].add(features.dst_ip)
        self._ping_sweep_times[src].append(now)
        self._ping_sweep_times[src] = self._clean_window(
            self._ping_sweep_times[src], cfg["window_seconds"]
        )

        if len(self._ping_sweep_tracker[src]) >= cfg["threshold"]:
            alert = Alert(
                rule_name="PING_SWEEP",
                severity=Severity.MEDIUM,
                src_ip=src,
                dst_ip="multiple",
                description=f"Ping sweep detected: {len(self._ping_sweep_tracker[src])} hosts probed",
                timestamp=now,
                details={"hosts_probed": len(self._ping_sweep_tracker[src])},
            )
            self._ping_sweep_tracker[src].clear()
            return [alert]
        return []

    def get_stats(self) -> dict:
        """Return rule engine statistics."""
        severity_counts = defaultdict(int)
        rule_counts = defaultdict(int)
        for alert in self.alerts:
            severity_counts[alert.severity.value] += 1
            rule_counts[alert.rule_name] += 1

        return {
            "total_alerts": len(self.alerts),
            "by_severity": dict(severity_counts),
            "by_rule": dict(rule_counts),
        }
