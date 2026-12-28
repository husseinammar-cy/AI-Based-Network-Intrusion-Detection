from scapy.all import rdpcap, IP, TCP
from pathlib import Path
from collections import deque, Counter
import pandas as pd

# ==========================================
# AI-NIDS Research Dataset Builder
# Static vs Dynamic vs Hybrid
# ==========================================

CAPTURE_DIR = Path("data/captures")
OUTPUT_DIR = Path("data")

WINDOW_SECONDS = 5.0

STATIC_FEATURES = [
    "packet_size",
    "payload_size",
    "syn",
    "ack",
    "fin",
    "rst",
    "psh",
    "ttl"
]

DYNAMIC_FEATURES = [
    "window_packet_count_5s",
    "window_syn_count_5s",
    "window_unique_syn_dst_ports_5s",
    "window_syn_rate_5s",
    "inter_arrival_time"
]


def extract_session(file_path):

    label = "normal" if file_path.name.startswith("normal_") else "port_scan"

    packets = rdpcap(str(file_path))

    tcp_packets = sorted(
        [
            packet for packet in packets
            if IP in packet and TCP in packet
        ],
        key=lambda packet: float(packet.time)
    )

    rows = []

    # Rolling window data
    window = deque()
    syn_port_counts = Counter()

    previous_timestamp = None

    for packet in tcp_packets:

        timestamp = float(packet.time)
        tcp = packet[TCP]
        ip = packet[IP]

        is_syn = (
            "S" in tcp.flags and
            "A" not in tcp.flags
        )

        # Remove packets older than 5 seconds
        while window and timestamp - window[0][0] > WINDOW_SECONDS:

            old_time, old_port, old_is_syn = window.popleft()

            if old_is_syn:
                syn_port_counts[old_port] -= 1

                if syn_port_counts[old_port] <= 0:
                    del syn_port_counts[old_port]

        # Add current packet
        window.append((
            timestamp,
            int(tcp.dport),
            is_syn
        ))

        if is_syn:
            syn_port_counts[int(tcp.dport)] += 1

        # Static features
        static = {
            "packet_size": len(packet),
            "payload_size": len(tcp.payload),
            "syn": int("S" in tcp.flags),
            "ack": int("A" in tcp.flags),
            "fin": int("F" in tcp.flags),
            "rst": int("R" in tcp.flags),
            "psh": int("P" in tcp.flags),
            "ttl": int(ip.ttl)
        }

        # Dynamic features
        packet_count = len(window)

        syn_count = sum(
            1 for _, _, syn_flag in window
            if syn_flag
        )

        unique_syn_ports = len(syn_port_counts)

        if previous_timestamp is None:
            inter_arrival = 0.0
        else:
            inter_arrival = max(
                0.0,
                timestamp - previous_timestamp
            )

        dynamic = {
            "window_packet_count_5s": packet_count,
            "window_syn_count_5s": syn_count,
            "window_unique_syn_dst_ports_5s": unique_syn_ports,
            "window_syn_rate_5s": syn_count / WINDOW_SECONDS,
            "inter_arrival_time": inter_arrival
        }

        row = {
            **static,
            **dynamic,
            "capture_id": file_path.stem,
            "label": label
        }

        rows.append(row)

        previous_timestamp = timestamp

    return rows


def main():

    all_rows = []

    files = sorted(CAPTURE_DIR.glob("*.pcap"))

    if not files:
        print("[!] No PCAP files found!")
        return

    print("========== RESEARCH DATASET BUILDER ==========")

    for file_path in files:

        rows = extract_session(file_path)

        all_rows.extend(rows)

        print(
            f"{file_path.name}: "
            f"{len(rows)} TCP records"
        )

    df = pd.DataFrame(all_rows)

    if df.empty:
        print("[!] No valid TCP records found!")
        return

    # Build three datasets
    static_df = df[
        STATIC_FEATURES + ["capture_id", "label"]
    ].copy()

    dynamic_df = df[
        DYNAMIC_FEATURES + ["capture_id", "label"]
    ].copy()

    hybrid_df = df[
        STATIC_FEATURES +
        DYNAMIC_FEATURES +
        ["capture_id", "label"]
    ].copy()

    # Save datasets
    static_df.to_csv(
        OUTPUT_DIR / "static_dataset.csv",
        index=False
    )

    dynamic_df.to_csv(
        OUTPUT_DIR / "dynamic_dataset.csv",
        index=False
    )

    hybrid_df.to_csv(
        OUTPUT_DIR / "hybrid_dataset.csv",
        index=False
    )

    print("\n========== DATASET RESULTS ==========")

    print("Total records:", len(df))

    print("\nClass distribution:")
    print(df["label"].value_counts())

    print("\nDataset sizes:")
    print("Static:", len(STATIC_FEATURES), "features")
    print("Dynamic:", len(DYNAMIC_FEATURES), "features")
    print("Hybrid:", len(STATIC_FEATURES) + len(DYNAMIC_FEATURES), "features")

    print("\nCapture sessions:")
    print(df.groupby(["capture_id", "label"]).size())

    print("\n[+] All research datasets saved successfully!")


if __name__ == "__main__":
    main()