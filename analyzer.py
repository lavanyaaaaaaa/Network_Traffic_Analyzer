from collections import defaultdict, deque
import time
from scapy.layers.inet import IP, TCP, UDP, ICMP

class TrafficAnalyzer:
    def __init__(self, max_packets: int = 2000) -> None:
        self.max_packets = max_packets
        self.reset_stats()
        self.packets = deque(maxlen=max_packets)

    def reset_stats(self) -> None:
        self.start_time = time.time()
        self.total_packets = 0
        self.protocols = defaultdict(int)
        self.top_talkers = defaultdict(int)
        self.alerts = []

    def _proto_of(self, pkt) -> str:
        if TCP in pkt: return "TCP"
        if UDP in pkt: return "UDP"
        if ICMP in pkt: return "ICMP"
        return "OTHER"

    def on_packet(self, pkt) -> None:
        now = time.time()
        proto = self._proto_of(pkt)
        src = pkt[IP].src if IP in pkt else None
        dst = pkt[IP].dst if IP in pkt else None

        self.total_packets += 1
        self.protocols[proto] += 1
        if src:
            self.top_talkers[src] += 1

        self.packets.append({
            "ts": now,
            "src": src,
            "dst": dst,
            "proto": proto,
            "len": int(len(pkt)),
        })

        elapsed = max(1e-6, now - self.start_time)
        rate = self.total_packets / elapsed
        if rate > 500 and (not self.alerts or "High PPS" not in self.alerts[-1]):
            self.alerts.append("High PPS")
        if self.protocols["ICMP"] > 500 and (not self.alerts or "ICMP spike" not in self.alerts[-1]):
            self.alerts.append("ICMP spike")

    def get_packets(self):
        return list(self.packets)

    def get_stats(self) -> dict:
        now = time.time()
        elapsed = max(1e-6, now - self.start_time)
        return {
            "since": int(self.start_time),
            "elapsed_sec": elapsed,
            "total_packets": self.total_packets,
            "packets_per_sec": self.total_packets / elapsed,
            "protocols": dict(self.protocols),
            "top_talkers": sorted(((ip, c) for ip, c in self.top_talkers.items()),
                                  key=lambda x: x[1], reverse=True)[:10],
            "alerts": self.alerts[-10:],
        }
