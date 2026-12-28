from scapy.all import rdpcap, IP, TCP
from pathlib import Path
from collections import Counter

CAPTURE_DIR = Path("data/captures")

print("========== SYN ANALYSIS ==========")

for file in sorted(CAPTURE_DIR.glob("*.pcap")):

    packets = rdpcap(str(file))

    syn_packets = [
        p for p in packets
        if IP in p and TCP in p
        and "S" in p[TCP].flags
        and "A" not in p[TCP].flags
    ]

    ports = Counter(
        p[TCP].dport for p in syn_packets
    )

    timestamps = [float(p.time) for p in syn_packets]

    print(f"\n--- {file.name} ---")
    print("SYN requests:", len(syn_packets))
    print("Unique target ports:", len(ports))
    print("Target ports:", dict(ports))

    if len(timestamps) > 1:
        print(
            "SYN duration:",
            round(max(timestamps) - min(timestamps), 3),
            "seconds"
        )