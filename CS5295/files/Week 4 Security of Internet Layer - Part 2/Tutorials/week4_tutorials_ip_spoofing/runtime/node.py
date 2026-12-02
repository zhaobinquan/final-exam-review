"""Provided Linux-container worker: bounded sending, real sockets, real capture.

Never run on the host. The expected role address on eth0 is checked first.
The notebook reaches this worker through `docker compose exec -T`, not a
published network service. The three nodes have separate network namespaces.
"""
from __future__ import annotations
import fcntl
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import sys
import threading
import time

from common import (
    A, S, V, ADDRESSES, SERVICE_PORT, CLIENT_PORT, REQUEST, RESPONSE,
    validate_request,
)

ROLE = os.environ.get("ROLE", "")
READY_FILE = Path("/tmp/lab-ready")


def check_role() -> str:
    if ROLE not in ADDRESSES:
        raise RuntimeError("Run this worker in the provided Compose service; ROLE is missing.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        raw = fcntl.ioctl(control.fileno(), 0x8915, struct.pack("256s", b"eth0"))
    actual = socket.inet_ntoa(raw[20:24])
    if actual != ADDRESSES[ROLE]:
        raise RuntimeError(f"Wrong network: eth0={actual}, expected {ADDRESSES[ROLE]}.")
    return actual


def serve() -> None:
    own = check_role()
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    sockets = []
    threads = []
    try:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sockets.append(udp)
        udp.bind((own, SERVICE_PORT if ROLE == "server" else CLIENT_PORT))
        udp.settimeout(0.25)

        def udp_loop() -> None:
            last_reply = -float("inf")
            while not stop.is_set():
                try:
                    data, peer = udp.recvfrom(128)
                except socket.timeout:
                    continue
                except OSError:
                    break
                # Attacker and victim are passive UDP receivers. No UDP reply loops.
                if ROLE != "server":
                    continue
                # At most one small response per second; no general-purpose reflector.
                if (peer[0] in (A, V) and peer[1] == CLIENT_PORT
                        and data == REQUEST and time.monotonic() - last_reply >= 1.0):
                    udp.sendto(RESPONSE, peer)
                    last_reply = time.monotonic()

        threads.append(threading.Thread(target=udp_loop, daemon=True))
        if ROLE == "server":
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sockets.append(tcp)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind((S, SERVICE_PORT))
            tcp.listen(4)
            tcp.settimeout(0.25)

            def tcp_loop() -> None:
                while not stop.is_set():
                    try:
                        conn, _ = tcp.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(0.5)
                        try:
                            conn.recv(1)
                        except (socket.timeout, ConnectionError):
                            pass
            threads.append(threading.Thread(target=tcp_loop, daemon=True))
        for thread in threads:
            thread.start()
        READY_FILE.write_text(ROLE, encoding="utf-8")
        print(f"{ROLE}: ready at {own}", flush=True)
        while not stop.wait(0.5):
            if not all(thread.is_alive() for thread in threads):
                raise RuntimeError("A service thread exited; restart the lab.")
    finally:
        READY_FILE.unlink(missing_ok=True)
        stop.set()
        for sock in sockets:
            sock.close()
        for thread in threads:
            thread.join(timeout=1)


def probe() -> None:
    own = check_role()
    if not READY_FILE.exists():
        raise RuntimeError("The lab service is not ready. Check docker compose logs.")
    # CAP_NET_RAW is needed even though Scapy was already used in an earlier lab.
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW):
        pass
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)):
        pass
    print(json.dumps({"role": ROLE, "ip": own, "raw_sockets": True}))


def capture() -> None:
    check_role()
    from scapy.all import AsyncSniffer, IP, ICMP, UDP, TCP, conf
    conf.sniff_promisc = False
    ready = threading.Event()

    def relevant(packet) -> bool:
        if IP not in packet:
            return False
        ip = packet[IP]
        if ip.src not in ADDRESSES.values() or ip.dst not in ADDRESSES.values():
            return False
        return ((ICMP in packet and packet[ICMP].type in (0, 8))
                or (UDP in packet and SERVICE_PORT in (packet[UDP].sport, packet[UDP].dport))
                or (TCP in packet and SERVICE_PORT in (packet[TCP].sport, packet[TCP].dport)))

    sniffer = AsyncSniffer(iface="eth0", lfilter=relevant, store=True,
                           count=64, started_callback=ready.set)
    sniffer.start()
    if not ready.wait(5):
        raise RuntimeError("Capture could not start; check CAP_NET_RAW and eth0.")
    print("READY", flush=True)
    try:
        # No immortal capture process if a notebook kernel is closed.
        readable, _, _ = select.select([sys.stdin], [], [], 20)
        if readable:
            sys.stdin.readline()
    finally:
        if sniffer.running:
            packets = sniffer.stop()
        else:
            sniffer.join(timeout=1)
            packets = sniffer.results
    print(json.dumps({"role": ROLE, "packets": [
        {"hex": bytes(p).hex(), "time": float(p.time)} for p in (packets or [])
    ]}), flush=True)


def send_one() -> None:
    check_role()
    if ROLE != "attacker":
        raise RuntimeError("Only the attacker service can originate the lab requests.")
    from scapy.all import IP, send
    payload = json.loads(sys.stdin.read(4096))
    packet = IP(bytes.fromhex(payload["packet_hex"]))
    kind = validate_request(packet)
    marker = Path("/tmp/last-lab-send")
    try:
        previous = float(marker.read_text())
    except (FileNotFoundError, ValueError):
        previous = 0.0
    time.sleep(max(0.0, 1.1 - (time.monotonic() - previous)))
    marker.write_text(str(time.monotonic()))
    send(packet, verbose=False, count=1)
    print(json.dumps({"sent": 1, "kind": kind, "actual_sender": A,
                      "claimed_source": packet.src}))


def connect_once() -> None:
    own = check_role()
    if ROLE != "attacker":
        raise RuntimeError("Only the attacker service performs the normal TCP control.")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.bind((own, 0))
        client.connect((S, SERVICE_PORT))
        port = client.getsockname()[1]
        time.sleep(0.15)
    print(json.dumps({"connected": True, "source_port": port,
                      "actual_sender": A, "kind": "tcp-normal"}))


def main() -> None:
    commands = {"serve": serve, "probe": probe, "capture": capture,
                "send": send_one, "connect": connect_once}
    if len(sys.argv) != 2:
        raise SystemExit("Expected one worker command.")
    if sys.argv[1] == "health":
        raise SystemExit(0 if READY_FILE.exists() else 1)
    if sys.argv[1] not in commands:
        raise SystemExit("Unknown worker command.")
    commands[sys.argv[1]]()


if __name__ == "__main__":
    main()
