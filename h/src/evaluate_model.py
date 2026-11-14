import pandas as pd
import joblib

from scapy.all import rdpcap, IP, TCP
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

model = joblib.load("models/random_forest.pkl")

TEST_FILES = {
    "normal": "data/test_normal.pcap",
    "port_scan": "data/test_scan.pcap"
}

rows = []

for label, filename in TEST_FILES.items():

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

X_test = df.drop("label", axis=1)
y_test = df["label"]

predictions = model.predict(X_test)

print("\n=== NEW MODEL EVALUATION ===")
print("Total records:", len(df))

print(
    "Accuracy:",
    round(accuracy_score(y_test, predictions) * 100, 2),
    "%"
)

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(
    y_test,
    predictions,
    labels=["normal", "port_scan"]
))