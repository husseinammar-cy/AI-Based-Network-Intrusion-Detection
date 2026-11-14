"""
loopback_test.py - Phase 1: verify that Scapy + Npcap can SEE local loopback traffic.

Self-contained. It:
  1. finds the Npcap Loopback interface,
  2. starts a tiny TCP test server on 127.0.0.1:8000,
  3. starts a Scapy sniffer on the loopback interface,
  4. generates (a) normal HTTP-like requests, (b) connections to CLOSED ports
     (port-scan-like, should produce RST),
  5. reports what was actually captured. Nothing is assumed.

Traffic direction is judged by PORT numbers only (client -> server port 8000
is "outgoing", server port 8000 -> client is "incoming"), never by IP address.

Run in CMD as Administrator:
    python loopback_test.py --list
    python loopback_test.py
    python loopback_test.py --iface 5      (if auto-detection fails)
"""
import argparse
import socket
import threading
import time
from collections import Counter

from scapy.all import AsyncSniffer, conf, IP, TCP

SERVER_IP = "127.0.0.1"
SERVER_PORT = 8000
CLOSED_PORTS = [9001, 9002, 9003, 9004, 9005]

try:
    conf.use_pcap = True          # use Npcap/libpcap for loopback support
except Exception as exc:           # not fatal, we only warn
    print(f"[!] Could not enable conf.use_pcap: {exc}")


def list_interfaces():
    print("\nInterfaces seen by Scapy:")
    for i, iface in enumerate(conf.ifaces.values()):
        print(f"  [{i}] name={iface.name}")
        print(f"       desc={getattr(iface, 'description', '')}  ip={getattr(iface, 'ip', '')}")
    print()


def find_loopback(arg):
    ifaces = list(conf.ifaces.values())
    if arg is not None:
        return ifaces[int(arg)]
    for iface in ifaces:
        text = " ".join(str(getattr(iface, a, "")) for a in ("name", "description", "network_name")).lower()
        if "loopback" in text:
            return iface
    return None


def tcp_server(stop):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((SERVER_IP, SERVER_PORT))
    srv.listen(10)
    srv.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        with conn:
            try:
                conn.recv(1024)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            except OSError:
                pass
    srv.close()


def http_request():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect((SERVER_IP, SERVER_PORT))
        s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s.recv(1024)
        return True
    except OSError as exc:
        print(f"    request failed: {exc}")
        return False
    finally:
        s.close()


def probe_closed_port(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect((SERVER_IP, port))
    except OSError:
        pass                      # expected: connection refused / timeout
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--iface", help="interface number from --list")
    args = ap.parse_args()

    if args.list:
        list_interfaces()
        return

    iface = find_loopback(args.iface)
    if iface is None:
        print("[X] No loopback interface found in Scapy's list.")
        print("    Run --list and send me the output. Check that Npcap is installed")
        print("    (version 1.0+ includes loopback support) and Python runs as Administrator.")
        return
    print(f"[+] Loopback interface: {iface.name}")

    seen = Counter()
    samples = []

    def on_packet(pkt):
        seen["total"] += 1
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            seen["non_ip_tcp"] += 1
            return
        tcp = pkt[TCP]
        flags = int(tcp.flags)
        if tcp.dport == SERVER_PORT:
            seen["to_server_8000 (client->server)"] += 1
            if flags & 0x02 and not flags & 0x10:
                seen["syn_to_8000"] += 1
        if tcp.sport == SERVER_PORT:
            seen["from_server_8000 (server->client)"] += 1
        if tcp.dport in CLOSED_PORTS and flags & 0x02 and not flags & 0x10:
            seen["syn_to_closed_ports"] += 1
        if tcp.sport in CLOSED_PORTS and flags & 0x04:
            seen["rst_from_closed_ports"] += 1
        if len(samples) < 12 and ({tcp.sport, tcp.dport} & ({SERVER_PORT} | set(CLOSED_PORTS))):
            samples.append(pkt.summary())

    stop = threading.Event()
    threading.Thread(target=tcp_server, args=(stop,), daemon=True).start()
    sniffer = AsyncSniffer(iface=iface, prn=on_packet, store=False)
    sniffer.start()
    time.sleep(2)                 # let the sniffer start

    print("[+] Generating normal requests (127.0.0.1 -> :8000) ...")
    ok = sum(http_request() for _ in range(5))
    print(f"    successful requests: {ok}/5")

    print("[+] Probing closed ports (port-scan-like) ...")
    for p in CLOSED_PORTS:
        probe_closed_port(p)

    time.sleep(2)
    sniffer.stop()
    stop.set()

    print("\n========== CAPTURE RESULT (real counts) ==========")
    for key in ["total", "non_ip_tcp",
                "to_server_8000 (client->server)", "from_server_8000 (server->client)",
                "syn_to_8000", "syn_to_closed_ports", "rst_from_closed_ports"]:
        print(f"  {key:<36}: {seen[key]}")
    print("\nSample packets:")
    for line in samples:
        print("   ", line)

    print("\n========== VERDICT ==========")
    if seen["total"] == 0:
        print("ZERO packets captured on this interface. Wrong interface, Npcap issue, or not Administrator.")
    elif seen["to_server_8000 (client->server)"] == 0:
        print("Packets seen, but none of the test traffic. Interface may be wrong; try --list / --iface.")
    else:
        print("Test HTTP traffic IS visible on the loopback interface.")
        both = seen["from_server_8000 (server->client)"] > 0
        print("Both directions visible (port-based direction possible):", "YES" if both else "NO")
        print("Port-scan SYN visible   :", "YES" if seen["syn_to_closed_ports"] else "NO")
        print("Port-scan RST visible   :", "YES" if seen["rst_from_closed_ports"] else "NO")


if __name__ == "__main__":
    main()
