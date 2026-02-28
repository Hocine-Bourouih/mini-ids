"""Packet capture module using Scapy with buffer and callbacks."""

import threading
import time
from collections import deque
from typing import Callable

from scapy.all import sniff, rdpcap, Packet


class PacketCapture:
    """Captures packets from a network interface or PCAP file."""

    def __init__(self, buffer_size: int = 1000, snap_len: int = 65535, bpf_filter: str = ""):
        self.buffer_size = buffer_size
        self.snap_len = snap_len
        self.bpf_filter = bpf_filter
        self.packet_buffer: deque = deque(maxlen=buffer_size)
        self.callbacks: list[Callable[[Packet], None]] = []
        self._running = False
        self._capture_thread: threading.Thread | None = None
        self.stats = {
            "packets_captured": 0,
            "packets_dropped": 0,
            "start_time": None,
        }

    def register_callback(self, callback: Callable[[Packet], None]):
        """Register a callback function to be called for each captured packet."""
        self.callbacks.append(callback)

    def _process_packet(self, packet: Packet):
        """Process a single captured packet through all callbacks."""
        self.stats["packets_captured"] += 1
        self.packet_buffer.append(packet)
        for callback in self.callbacks:
            try:
                callback(packet)
            except Exception as e:
                self.stats["packets_dropped"] += 1

    def start_live(self, interface: str):
        """Start live packet capture on a network interface."""
        self._running = True
        self.stats["start_time"] = time.time()

        def _capture():
            sniff(
                iface=interface,
                prn=self._process_packet,
                store=False,
                stop_filter=lambda _: not self._running,
                filter=self.bpf_filter if self.bpf_filter else None,
            )

        self._capture_thread = threading.Thread(target=_capture, daemon=True)
        self._capture_thread.start()

    def stop(self):
        """Stop the live capture."""
        self._running = False
        if self._capture_thread:
            self._capture_thread.join(timeout=5)

    def read_pcap(self, filepath: str) -> list[Packet]:
        """Read packets from a PCAP file and process them."""
        self.stats["start_time"] = time.time()
        packets = rdpcap(filepath)
        for packet in packets:
            self._process_packet(packet)
        return list(packets)

    def get_stats(self) -> dict:
        """Return capture statistics."""
        elapsed = 0
        if self.stats["start_time"]:
            elapsed = time.time() - self.stats["start_time"]
        return {
            **self.stats,
            "elapsed_seconds": round(elapsed, 2),
            "packets_per_second": round(self.stats["packets_captured"] / max(elapsed, 0.001), 2),
            "buffer_usage": f"{len(self.packet_buffer)}/{self.buffer_size}",
        }

    @property
    def is_running(self) -> bool:
        return self._running
