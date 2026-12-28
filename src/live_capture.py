import joblib
import pandas as pd
import csv
from pathlib import Path
from datetime import datetime
from scapy.all import sniff, IP, TCP

model = joblib.load("models/random_forest.pkl")

INTERFACE = r"\Device\NPF_Loopback"
OUTPUT = Path("data/live_predictions.csv")

OUTPUT.parent.mkdir(exist_ok=True)

def process_packet(packet):

    if IP not in packet or TCP not in packet:
        return

    tcp = packet[TCP]

    features = pd.DataFrame([{
        "packet_size": len(packet),
        "payload_size": len(tcp.payload),
        "syn": int("S" in tcp.flags),
        "ack": int("A" in tcp.flags),
        "fin": int("F" in tcp.flags),
        "rst": int("R" in tcp.flags),
        "psh": int("P" in tcp.flags),
        "ttl": packet[IP].ttl
    }])

    prediction = model.predict(features)[0]

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    record = {
        "time": timestamp,
        "source": packet[IP].src,
        "destination": packet[IP].dst,
        "size": len(packet),
        "prediction": prediction
    }

    file_exists = OUTPUT.exists()

    with open(OUTPUT, "a", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=record.keys())

        if not file_exists or OUTPUT.stat().st_size == 0:
            writer.writeheader()

        writer.writerow(record)

    print(f"[LIVE] {timestamp} | {record['source']} -> "
          f"{record['destination']} | {prediction}")


print("[+] Live AI Capture Started")
print("[+] Saving predictions to:", OUTPUT)

sniff(
    iface=INTERFACE,
    filter="tcp",
    prn=process_packet,
    store=False
)