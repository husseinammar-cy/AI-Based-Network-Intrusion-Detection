import pandas as pd
import joblib

from pathlib import Path

DATASETS = {
    "Static": {
        "data": "data/static_dataset.csv",
        "model": "models/static_rf.pkl"
    },
    "Dynamic": {
        "data": "data/dynamic_dataset.csv",
        "model": "models/dynamic_rf.pkl"
    },
    "Hybrid": {
        "data": "data/hybrid_dataset.csv",
        "model": "models/hybrid_rf.pkl"
    }
}

OUTPUT_DIR = Path("results")
OUTPUT_DIR.mkdir(exist_ok=True)

print("=" * 60)
print("FEATURE IMPORTANCE ANALYSIS")
print("=" * 60)

all_importance = {}

for name, config in DATASETS.items():

    print(f"\n========== {name.upper()} ==========")

    df = pd.read_csv(config["data"])

    X = df.drop(columns=["capture_id", "label"])

    model = joblib.load(config["model"])

    importance = pd.DataFrame({
        "Feature": X.columns,
        "Importance": model.feature_importances_
    })

    importance = importance.sort_values(
        by="Importance",
        ascending=False
    ).reset_index(drop=True)

    importance["Importance_Percent"] = (
        importance["Importance"] * 100
    ).round(2)

    print(importance.to_string(index=False))

    all_importance[name] = importance

    importance.to_csv(
        OUTPUT_DIR / f"{name.lower()}_feature_importance.csv",
        index=False
    )

# ==============================
# HYBRID FEATURE GROUP ANALYSIS
# ==============================

print("\n========== HYBRID GROUP ANALYSIS ==========")

hybrid = all_importance["Hybrid"]

static_features = [
    "packet_size", "payload_size", "syn", "ack",
    "fin", "rst", "psh", "ttl"
]

dynamic_features = [
    "window_packet_count_5s",
    "window_syn_count_5s",
    "window_unique_syn_dst_ports_5s",
    "window_syn_rate_5s",
    "inter_arrival_time"
]

static_importance = hybrid[
    hybrid["Feature"].isin(static_features)
]["Importance"].sum()

dynamic_importance = hybrid[
    hybrid["Feature"].isin(dynamic_features)
]["Importance"].sum()

print(f"Static Features Contribution: {static_importance * 100:.2f}%")
print(f"Dynamic Features Contribution: {dynamic_importance * 100:.2f}%")

print("\n[+] Feature importance analysis completed!")
print("[+] CSV reports saved in results/")