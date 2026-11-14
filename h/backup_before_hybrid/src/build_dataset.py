from scapy.all import rdpcap, IP, TCP
import pandas as pd
from pathlib import Path

FILES = {
    "normal": "data/normal.pcap",
    "port_scan": "data/port_scan.pcap"
}

rows = []

for label, filename in FILES.items():

    packets = rdpcap(filename)

    for packet in packets:

        if IP not in packet or TCP not in packet:
            continue

        tcp = packet[TCP]

        rows.append({
            "packet_size": len(packet),
            "payload_size": len(tcp.payload),
            "syn": int("S" in tcp.flags),
            "ack": int("A" in tcp.flags),
            "fin": int("F" in tcp.flags),
            "rst": int("R" in tcp.flags),
            "psh": int("P" in tcp.flags),
            "ttl": packet[IP].ttl,
            "label": label
        })

df = pd.DataFrame(rows)

Path("data").mkdir(exist_ok=True)
df.to_csv("data/dataset.csv", index=False)

print("=== NEW DATASET ===")
print("Total records:", len(df))
print(df["label"].value_counts())
print("\n[+] Dataset saved successfully!")