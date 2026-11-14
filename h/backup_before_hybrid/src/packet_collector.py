from scapy.all import AsyncSniffer, wrpcap, IP, TCP, conf
from pathlib import Path
import argparse

conf.use_pcap = True

INTERFACE = r"\Device\NPF_Loopback"

parser = argparse.ArgumentParser()
parser.add_argument(
    "--scenario",
    choices=["normal", "login", "scan"],
    required=True
)
parser.add_argument("--output", required=True)

args = parser.parse_args()

output = Path(args.output)
output.parent.mkdir(parents=True, exist_ok=True)

print("=== AI-NIDS Packet Collector ===")
print("Scenario:", args.scenario)
print("Output:", output)

sniffer = AsyncSniffer(
    iface=INTERFACE,
    store=True
)

try:
    sniffer.start()

    print("\n[+] Capture started successfully.")
    print("[+] Run the matching traffic generator.")
    input("[+] Press ENTER after generation finishes...")

    packets = sniffer.stop()

    if not packets:
        print("[!] No packets captured!")
        raise SystemExit

    wrpcap(str(output), packets)

    tcp_count = sum(
        1 for p in packets if IP in p and TCP in p
    )

    print("\n========== RESULTS ==========")
    print("Scenario:", args.scenario)
    print("Total packets:", len(packets))
    print("TCP packets:", tcp_count)
    print("Saved:", output.resolve())

except Exception as error:
    print("[!] Capture failed:", error)