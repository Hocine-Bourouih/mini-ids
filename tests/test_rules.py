"""Unit tests for the rule engine - 11 tests covering all 9 attack types."""

import time
import pytest
from unittest.mock import MagicMock
from scapy.all import IP, TCP, UDP, ICMP, ARP, DNS, DNSQR, Ether, Raw

from src.analyzer import PacketFeatures, extract_features
from src.rules import RuleEngine, Severity


@pytest.fixture
def engine():
    config = {
        "detection": {
            "port_scan": {"threshold": 5, "window_seconds": 60},
            "syn_flood": {"threshold": 10, "window_seconds": 10},
            "dos": {"threshold": 20, "window_seconds": 10},
            "brute_force": {
                "threshold": 3,
                "window_seconds": 60,
                "ports": [22, 3389, 3306],
            },
            "dns_tunnel": {
                "query_length_threshold": 50,
                "queries_per_second": 5,
                "window_seconds": 30,
            },
            "arp_spoof": {"enabled": True},
            "ping_sweep": {"threshold": 3, "window_seconds": 10},
        }
    }
    return RuleEngine(config)


def _make_tcp_packet(src="10.0.0.1", dst="192.168.1.1", sport=12345, dport=80, flags="S"):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)


def _make_features(src="10.0.0.1", dst="192.168.1.1", sport=12345, dport=80, is_syn=True, is_ack=False):
    return PacketFeatures(
        timestamp=time.time(),
        src_ip=src,
        dst_ip=dst,
        src_port=sport,
        dst_port=dport,
        protocol=6,
        packet_size=64,
        is_syn=is_syn,
        is_ack=is_ack,
    )


# --- Test 1: Port Scan Detection ---
def test_port_scan_detection(engine):
    """Detect port scan when same IP hits multiple ports."""
    alerts = []
    for port in range(5):
        pkt = _make_tcp_packet(dport=port + 1000)
        features = _make_features(dport=port + 1000)
        alerts.extend(engine.evaluate(pkt, features))

    assert any(a.rule_name == "PORT_SCAN" for a in alerts)


# --- Test 2: SYN Flood Detection ---
def test_syn_flood_detection(engine):
    """Detect SYN flood when excessive SYN packets from same source."""
    alerts = []
    for i in range(10):
        pkt = _make_tcp_packet(dport=80, flags="S")
        features = _make_features(dport=80, is_syn=True, is_ack=False)
        alerts.extend(engine.evaluate(pkt, features))

    assert any(a.rule_name == "SYN_FLOOD" for a in alerts)


# --- Test 3: DoS Detection ---
def test_dos_detection(engine):
    """Detect DoS when packet volume exceeds threshold."""
    alerts = []
    for i in range(20):
        pkt = _make_tcp_packet(dport=80, flags="A")
        features = _make_features(dport=80, is_syn=False, is_ack=True)
        alerts.extend(engine.evaluate(pkt, features))

    assert any(a.rule_name == "DOS_ATTACK" for a in alerts)


# --- Test 4: Brute Force SSH Detection ---
def test_brute_force_ssh(engine):
    """Detect brute force on SSH (port 22)."""
    alerts = []
    for i in range(3):
        pkt = _make_tcp_packet(dport=22, flags="S")
        features = _make_features(dport=22, is_syn=True)
        alerts.extend(engine.evaluate(pkt, features))

    assert any(a.rule_name == "BRUTE_FORCE" for a in alerts)
    brute = [a for a in alerts if a.rule_name == "BRUTE_FORCE"][0]
    assert brute.details["service"] == "SSH"


# --- Test 5: Brute Force RDP Detection ---
def test_brute_force_rdp(engine):
    """Detect brute force on RDP (port 3389)."""
    alerts = []
    for i in range(3):
        pkt = _make_tcp_packet(dport=3389, flags="S")
        features = _make_features(dport=3389, is_syn=True)
        alerts.extend(engine.evaluate(pkt, features))

    brute_alerts = [a for a in alerts if a.rule_name == "BRUTE_FORCE"]
    assert len(brute_alerts) > 0
    assert brute_alerts[0].details["service"] == "RDP"


# --- Test 6: XMAS Scan Detection ---
def test_xmas_scan_detection(engine):
    """Detect XMAS scan (FIN+PSH+URG flags)."""
    pkt = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(dport=80, flags="FPU")
    features = extract_features(pkt)
    alerts = engine.evaluate(pkt, features)

    assert any(a.rule_name == "XMAS_SCAN" for a in alerts)


# --- Test 7: NULL Scan Detection ---
def test_null_scan_detection(engine):
    """Detect NULL scan (no TCP flags)."""
    pkt = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(dport=80, flags="")
    features = extract_features(pkt)
    alerts = engine.evaluate(pkt, features)

    assert any(a.rule_name == "NULL_SCAN" for a in alerts)


# --- Test 8: DNS Tunneling (long query) ---
def test_dns_tunnel_long_query(engine):
    """Detect DNS tunneling via suspiciously long query."""
    long_name = "a" * 60 + ".evil.com"
    pkt = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=long_name))
    features = _make_features(src="10.0.0.1", dst="8.8.8.8", dport=53, is_syn=False)
    alerts = engine.evaluate(pkt, features)

    assert any(a.rule_name == "DNS_TUNNEL" for a in alerts)


# --- Test 9: ARP Spoofing Detection ---
def test_arp_spoof_detection(engine):
    """Detect ARP spoofing when MAC changes for same IP."""
    # First ARP reply - establishes mapping
    pkt1 = ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:01", pdst="192.168.1.2")
    engine._check_arp_spoof(pkt1)

    # Second ARP reply from same IP but different MAC
    pkt2 = ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:02", pdst="192.168.1.2")
    alerts = engine._check_arp_spoof(pkt2)

    assert len(alerts) == 1
    assert alerts[0].rule_name == "ARP_SPOOF"


# --- Test 10: Ping Sweep Detection ---
def test_ping_sweep_detection(engine):
    """Detect ping sweep hitting multiple hosts."""
    alerts = []
    for i in range(3):
        pkt = IP(src="10.0.0.1", dst=f"192.168.1.{i+1}") / ICMP(type=8)
        features = _make_features(src="10.0.0.1", dst=f"192.168.1.{i+1}", is_syn=False)
        alerts.extend(engine.evaluate(pkt, features))

    assert any(a.rule_name == "PING_SWEEP" for a in alerts)


# --- Test 11: No false positive on normal traffic ---
def test_no_false_positive_normal_traffic(engine):
    """Normal HTTP traffic should not trigger alerts."""
    pkt = _make_tcp_packet(src="10.0.0.1", dst="93.184.216.34", dport=80, flags="A")
    features = _make_features(src="10.0.0.1", dst="93.184.216.34", dport=80, is_syn=False, is_ack=True)
    alerts = engine.evaluate(pkt, features)

    # Single normal packet should not trigger any alert
    assert len(alerts) == 0
