import pandas as pd
import numpy as np

from pathlib import Path
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import pairwise_distances


ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = ROOT / "data" / "hybrid_dataset.csv"
OUTPUT_DIR = ROOT / "results"

OUTPUT_DIR.mkdir(exist_ok=True)


def main():

    print("=" * 55)
    print("       ATTACK BEHAVIOR FINGERPRINTING")
    print("=" * 55)

    df = pd.read_csv(INPUT_FILE)

    # Build one behavioral fingerprint per capture session
    fingerprints = df.groupby(
        ["capture_id", "label"]
    ).agg(

        packet_count=("packet_size", "count"),

        avg_packet_size=("packet_size", "mean"),
        std_packet_size=("packet_size", "std"),

        avg_payload_size=("payload_size", "mean"),

        total_syn_packets=("syn", "sum"),
        total_rst_packets=("rst", "sum"),

        avg_window_packet_count=(
            "window_packet_count_5s", "mean"
        ),

        avg_window_syn_count=(
            "window_syn_count_5s", "mean"
        ),

        max_window_syn_count=(
            "window_syn_count_5s", "max"
        ),

        max_unique_syn_ports=(
            "window_unique_syn_dst_ports_5s", "max"
        ),

        avg_syn_rate=(
            "window_syn_rate_5s", "mean"
        ),

        avg_inter_arrival=(
            "inter_arrival_time", "mean"
        ),

        std_inter_arrival=(
            "inter_arrival_time", "std"
        )

    ).reset_index()

    fingerprints = fingerprints.fillna(0).round(4)

    # Save fingerprints
    fingerprint_file = (
        OUTPUT_DIR / "behavioral_fingerprints.csv"
    )

    fingerprints.to_csv(fingerprint_file, index=False)

    print("\n[+] Behavioral fingerprints generated")

    print(fingerprints.to_string(index=False))

    # Compare Port Scan fingerprints only
    attacks = fingerprints[
        fingerprints["label"] == "port_scan"
    ].copy()

    feature_columns = [
        col for col in fingerprints.columns
        if col not in ["capture_id", "label"]
    ]

    X = attacks[feature_columns].values

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    distances = pairwise_distances(
        X_scaled,
        metric="euclidean"
    )

    max_distance = distances.max()

    if max_distance == 0:
        similarity = np.ones_like(distances) * 100
    else:
        similarity = (
            1 - distances / max_distance
        ) * 100

    # Save pairwise similarity results
    rows = []

    for i in range(len(attacks)):
        for j in range(i + 1, len(attacks)):

            rows.append({
                "session_1": attacks.iloc[i]["capture_id"],
                "session_2": attacks.iloc[j]["capture_id"],
                "similarity_score": round(
                    similarity[i, j], 2
                )
            })

    similarity_df = pd.DataFrame(rows)

    similarity_file = (
        OUTPUT_DIR / "attack_similarity.csv"
    )

    similarity_df.to_csv(
        similarity_file,
        index=False
    )

    print("\n" + "=" * 55)
    print("       ATTACK SIMILARITY ANALYSIS")
    print("=" * 55)

    print(similarity_df.to_string(index=False))

    print("\n[+] Files saved:")
    print(fingerprint_file)
    print(similarity_file)

    print("\n[+] Fingerprinting completed successfully!")


if __name__ == "__main__":
    main()