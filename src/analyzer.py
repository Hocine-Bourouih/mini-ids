"""Packet analyzer - extracts 18 features from each packet for ML engine."""

import time
from dataclasses import dataclass, field

from scapy.all import Packet, IP, TCP, UDP, ICMP, DNS, ARP, Raw


@dataclass
class PacketFeatures:
    """18 features extracted from a network packet."""
    timestamp: float = 0.0
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 0              # IP protocol number
    packet_size: int = 0           # Total packet length
    header_size: int = 0           # IP header length
    payload_size: int = 0          # Payload length
    ttl: int = 0                   # Time to live
    tcp_flags: int = 0             # TCP flags as integer
    tcp_window_size: int = 0       # TCP window size
    is_syn: bool = False           # SYN flag set
    is_ack: bool = False           # ACK flag set
    is_fin: bool = False           # FIN flag set
    is_rst: bool = False           # RST flag set
    is_fragmented: bool = False    # IP fragmentation
    entropy: float = 0.0           # Payload entropy

    def to_vector(self) -> list[float]:
        """Convert features to a numeric vector for ML."""
        return [
            self.protocol,
            self.packet_size,
            self.header_size,
            self.payload_size,
            self.ttl,
            self.tcp_flags,
            self.tcp_window_size,
            float(self.is_syn),
            float(self.is_ack),
            float(self.is_fin),
            float(self.is_rst),
            float(self.is_fragmented),
            self.entropy,
            self.src_port,
            self.dst_port,
            float(self.src_port < 1024),   # Is well-known source port
            float(self.dst_port < 1024),   # Is well-known dest port
            float(self.dst_port in (80, 443, 8080, 8443)),  # Is HTTP/S
        ]

    @staticmethod
    def feature_names() -> list[str]:
        return [
            "protocol", "packet_size", "header_size", "payload_size",
            "ttl", "tcp_flags", "tcp_window_size",
            "is_syn", "is_ack", "is_fin", "is_rst", "is_fragmented",
            "entropy", "src_port", "dst_port",
            "is_wellknown_src", "is_wellknown_dst", "is_http",
        ]


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte data."""
    if not data:
        return 0.0
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for count in byte_counts:
        if count > 0:
            freq = count / length
            entropy -= freq * (freq and __import__("math").log2(freq))
    return round(entropy, 4)


def extract_features(packet: Packet) -> PacketFeatures:
    """Extract all 18 features from a Scapy packet."""
    features = PacketFeatures(timestamp=time.time())

    if packet.haslayer(IP):
        ip = packet[IP]
        features.src_ip = ip.src
        features.dst_ip = ip.dst
        features.protocol = ip.proto
        features.packet_size = len(packet)
        features.header_size = (ip.ihl or 5) * 4
        features.ttl = ip.ttl or 0
        features.is_fragmented = bool(ip.flags.MF) or (ip.frag or 0) > 0

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        features.src_port = tcp.sport
        features.dst_port = tcp.dport
        features.tcp_flags = int(tcp.flags)
        features.tcp_window_size = tcp.window
        flags = tcp.flags
        features.is_syn = bool(flags.S)
        features.is_ack = bool(flags.A)
        features.is_fin = bool(flags.F)
        features.is_rst = bool(flags.R)

    elif packet.haslayer(UDP):
        udp = packet[UDP]
        features.src_port = udp.sport
        features.dst_port = udp.dport

    if packet.haslayer(Raw):
        payload = bytes(packet[Raw].load)
        features.payload_size = len(payload)
        features.entropy = calculate_entropy(payload)
    else:
        features.payload_size = 0
        features.entropy = 0.0

    return features


class PacketAnalyzer:
    """Stateful packet analyzer that tracks flows and extracts features."""

    def __init__(self):
        self.flow_table: dict[str, list[PacketFeatures]] = {}
        self.total_analyzed = 0

    def analyze(self, packet: Packet) -> PacketFeatures:
        """Analyze a packet, extract features, and update flow table."""
        features = extract_features(packet)
        self.total_analyzed += 1

        # Track by flow (src_ip -> dst_ip)
        flow_key = f"{features.src_ip}->{features.dst_ip}"
        if flow_key not in self.flow_table:
            self.flow_table[flow_key] = []
        self.flow_table[flow_key].append(features)

        # Keep flow table manageable
        if len(self.flow_table[flow_key]) > 1000:
            self.flow_table[flow_key] = self.flow_table[flow_key][-500:]

        return features

    def get_flow_stats(self, src_ip: str, dst_ip: str) -> dict:
        """Get statistics for a specific flow."""
        key = f"{src_ip}->{dst_ip}"
        flow = self.flow_table.get(key, [])
        if not flow:
            return {"packet_count": 0}

        return {
            "packet_count": len(flow),
            "unique_dst_ports": len({f.dst_port for f in flow}),
            "syn_count": sum(1 for f in flow if f.is_syn),
            "avg_packet_size": sum(f.packet_size for f in flow) / len(flow),
            "first_seen": flow[0].timestamp,
            "last_seen": flow[-1].timestamp,
        }
