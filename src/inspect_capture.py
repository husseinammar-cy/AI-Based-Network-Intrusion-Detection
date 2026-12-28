from scapy.all import rdpcap, IP, TCP
from collections import Counter
from pathlib import Path

file = Path("data/traffic_capture.pcap")

if not file.exists():
    print("[!] Capture file not found!")
    raise SystemExit

packets = rdpcap(str(file))

print("=== PCAP ANALYSIS ===")
print("Total packets:", len(packets))

tcp_packets = [p for p in packets if IP in p and TCP in p]
print("TCP packets:", len(tcp_packets))

print("\n=== FIRST 10 PACKETS ===")

for p in tcp_packets[:10]:
    print(
        f"Source: {p[IP].src}:{p[TCP].sport} | "
        f"Destination: {p[IP].dst}:{p[TCP].dport} | "
        f"Flags: {p[TCP].flags} | "
        f"Size: {len(p)}"
    )

print("\n=== DESTINATION PORTS ===")
print(Counter(p[TCP].dport for p in tcp_packets))

print("\n=== TCP FLAGS ===")
print(Counter(str(p[TCP].flags) for p in tcp_packets))