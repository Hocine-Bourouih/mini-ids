"""Unit tests for the packet analyzer - 8 tests for feature extraction."""

import pytest
from scapy.all import IP, TCP, UDP, ICMP, Raw, Ether

from src.analyzer import (
    PacketFeatures,
    PacketAnalyzer,
    extract_features,
    calculate_entropy,
)


# --- Test 1: Feature extraction from TCP packet ---
def test_extract_tcp_features():
    """Extract features from a basic TCP SYN packet."""
    pkt = IP(src="10.0.0.1", dst="192.168.1.1", ttl=64) / TCP(sport=12345, dport=80, flags="S")
    features = extract_features(pkt)

    assert features.src_ip == "10.0.0.1"
    assert features.dst_ip == "192.168.1.1"
    assert features.src_port == 12345
    assert features.dst_port == 80
    assert features.protocol == 6  # TCP
    assert features.ttl == 64
    assert features.is_syn is True
    assert features.is_ack is False


# --- Test 2: Feature extraction from UDP packet ---
def test_extract_udp_features():
    """Extract features from a UDP packet."""
    pkt = IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=54321, dport=53)
    features = extract_features(pkt)

    assert features.src_port == 54321
    assert features.dst_port == 53
    assert features.protocol == 17  # UDP
    assert features.is_syn is False


# --- Test 3: Feature extraction with payload ---
def test_extract_payload_features():
    """Extract features from a packet with payload."""
    payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
    pkt = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(dport=80) / Raw(load=payload)
    features = extract_features(pkt)

    assert features.payload_size == len(payload)
    assert features.entropy > 0


# --- Test 4: Entropy calculation ---
def test_entropy_calculation():
    """Test Shannon entropy calculation."""
    # All same bytes = 0 entropy
    assert calculate_entropy(b"\x00" * 100) == 0.0

    # Random-ish data should have high entropy
    data = bytes(range(256))
    entropy = calculate_entropy(data)
    assert entropy == 8.0  # Maximum entropy for 256 unique values

    # Empty data
    assert calculate_entropy(b"") == 0.0


# --- Test 5: Feature vector conversion ---
def test_feature_vector():
    """Test conversion of features to numeric vector."""
    pkt = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(dport=80, flags="S")
    features = extract_features(pkt)
    vector = features.to_vector()

    assert isinstance(vector, list)
    assert len(vector) == 18  # 18 features
    assert all(isinstance(v, (int, float)) for v in vector)


# --- Test 6: Feature names ---
def test_feature_names():
    """Verify feature names list matches vector length."""
    names = PacketFeatures.feature_names()
    pkt = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(dport=80)
    vector = extract_features(pkt).to_vector()

    assert len(names) == len(vector) == 18


# --- Test 7: Packet analyzer flow tracking ---
def test_analyzer_flow_tracking():
    """Test that analyzer correctly tracks flows."""
    analyzer = PacketAnalyzer()

    for i in range(5):
        pkt = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(dport=80 + i)
        analyzer.analyze(pkt)

    assert analyzer.total_analyzed == 5

    stats = analyzer.get_flow_stats("10.0.0.1", "192.168.1.1")
    assert stats["packet_count"] == 5
    assert stats["unique_dst_ports"] == 5


# --- Test 8: TCP flags extraction ---
def test_tcp_flags_extraction():
    """Test extraction of various TCP flag combinations."""
    # SYN-ACK
    pkt_sa = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(flags="SA")
    f_sa = extract_features(pkt_sa)
    assert f_sa.is_syn is True
    assert f_sa.is_ack is True
    assert f_sa.is_fin is False

    # FIN
    pkt_f = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(flags="F")
    f_f = extract_features(pkt_f)
    assert f_f.is_fin is True
    assert f_f.is_syn is False

    # RST
    pkt_r = IP(src="10.0.0.1", dst="192.168.1.1") / TCP(flags="R")
    f_r = extract_features(pkt_r)
    assert f_r.is_rst is True
