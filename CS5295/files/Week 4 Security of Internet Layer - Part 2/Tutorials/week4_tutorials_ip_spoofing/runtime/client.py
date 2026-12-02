"""Notebook-side orchestration of real per-container packet captures.

No raw socket is opened on the student's host. Docker runs the three lab nodes.
"""
from __future__ import annotations
from dataclasses import dataclass
import json
from pathlib import Path
import queue
import re
import shutil
import struct
import subprocess
import threading
import time
from typing import Callable

from scapy.all import Ether, IP, ICMP, UDP, TCP
from .common import (
    S, ADDRESSES, SERVICE_PORT, validate_request,
)


@dataclass
class Trace:
    mode: str
    label: str
    captures: dict
    paths: dict
    event: dict


def write_pcap(path: Path, packets: list) -> None:
    """Write a conventional Ethernet pcap, including a valid empty-file header."""
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for packet in packets:
            data = bytes(packet)
            stamp = float(packet.time)
            sec = int(stamp)
            usec = min(999999, max(0, round((stamp - sec) * 1_000_000)))
            out.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            out.write(data)


def packet_rows(trace: Trace, role: str = "server") -> list[dict]:
    rows = []
    for index, packet in enumerate(trace.captures[role], 1):
        if IP not in packet:
            continue
        detail, proto = "", "IP"
        if ICMP in packet:
            proto = "ICMP"
            detail = f"type={packet[ICMP].type}, id={packet[ICMP].id}, seq={packet[ICMP].seq}"
        elif UDP in packet:
            udp = packet[UDP]
            proto = "UDP"
            detail = f"{udp.sport} -> {udp.dport}; payload={int(udp.len) - 8} B"
        elif TCP in packet:
            tcp = packet[TCP]
            proto = "TCP"
            detail = f"{tcp.sport} -> {tcp.dport}; {tcp.flags}; seq={tcp.seq}; ack={tcp.ack}"
        rows.append({"#": index, "source": packet[IP].src,
                     "destination": packet[IP].dst, "protocol": proto,
                     "IPv4 bytes": int(packet[IP].len), "detail": detail})
    return rows


def show_trace(trace: Trace | None, role: str = "server") -> None:
    if trace is None:
        print("Complete the preceding TODO and rerun its check first.")
        return
    from html import escape
    from IPython.display import HTML, display
    print(f"{trace.mode.upper()} | {trace.label} | capture point: {role}")
    rows = packet_rows(trace, role)
    if rows:
        headings = list(rows[0])
        head = "".join(f"<th>{escape(str(h))}</th>" for h in headings)
        body = "".join("<tr>" + "".join(
            f"<td>{escape(str(row[h]))}</td>" for h in headings) + "</tr>" for row in rows)
        display(HTML(f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"))
    else:
        print("No matching IP packets at this capture point.")
    print("Wireshark file:", trace.paths[role])


def udp_metrics(trace: Trace) -> dict:
    requests = [p for p in trace.captures["server"] if UDP in p
                and p[IP].dst == S and p[UDP].dport == SERVICE_PORT]
    replies = [p for p in trace.captures["server"] if UDP in p
               and p[IP].src == S and p[UDP].sport == SERVICE_PORT]
    if not requests or not replies:
        raise RuntimeError("Missing UDP request/reply. Check service health, then retry once.")
    request, reply = requests[0], replies[0]
    return {
        "request_source": request[IP].src,
        "reply_destination": reply[IP].dst,
        "request_payload_bytes": int(request[UDP].len) - 8,
        "reply_payload_bytes": int(reply[UDP].len) - 8,
        "request_IP_bytes": int(request[IP].len),
        "reply_IP_bytes": int(reply[IP].len),
    }


def tcp_metrics(trace: Trace) -> dict:
    packets = trace.captures["server"]
    syns = [p for p in packets if TCP in p and p[IP].dst == S
            and p[TCP].dport == SERVICE_PORT and (int(p[TCP].flags) & 0x12) == 0x02]
    if not syns:
        raise RuntimeError("No SYN observed at the server capture point.")
    syn = syns[0]
    src, sport = syn[IP].src, syn[TCP].sport
    synacks = [p for p in packets if TCP in p and p[IP].src == S
               and p[IP].dst == src and p[TCP].sport == SERVICE_PORT
               and p[TCP].dport == sport and (int(p[TCP].flags) & 0x12) == 0x12]
    if not synacks:
        raise RuntimeError("No SYN-ACK observed; verify the server's TCP listener.")
    synack = synacks[0]
    expected_ack = (synack[TCP].seq + 1) % (2**32)
    third = [p for p in packets if TCP in p and p[IP].src == src and p[IP].dst == S
             and p[TCP].sport == sport and p[TCP].dport == SERVICE_PORT
             and (int(p[TCP].flags) & 0x17) == 0x10 and p[TCP].ack == expected_ack
             and p[TCP].seq == (syn[TCP].seq + 1) % (2**32)]
    resets = [p for p in packets if TCP in p and p[IP].src == src
              and p[IP].dst == S and p[TCP].sport == sport and int(p[TCP].flags) & 4]
    attacker_synacks = [p for p in trace.captures["attacker"] if TCP in p
                        and p[IP].src == S and p[IP].dst == src
                        and p[TCP].dport == sport and (int(p[TCP].flags) & 0x12) == 0x12]
    return {"SYN_source": src, "SYN_ACK_destination": synack[IP].dst,
            "server_ISN_raw": int(synack[TCP].seq),
            "third_handshake_ACK_seen": bool(third),
            "reset_seen_from_claimed_source": bool(resets),
            "SYN_ACK_seen_at_attacker": bool(attacker_synacks)}


def run_task(label: str, action: Callable):
    """Only unfinished exercises are caught; real runtime errors remain visible."""
    try:
        return action()
    except NotImplementedError as exc:
        print(f"{label}: {exc}")
        return None


class Lab:
    def __init__(self, root: Path | str | None = None):
        self.mode = "live"
        self.root = Path(root).resolve() if root else Path(__file__).resolve().parents[1]
        if not (self.root / "compose.yaml").is_file():
            raise FileNotFoundError("Unzip the complete student pack; keep runtime/ next to compose.yaml.")
        self.output = self.root / "evidence"
        self.output.mkdir(parents=True, exist_ok=True)
        self._runs = 0

    def _base_command(self) -> list[str]:
        executable = shutil.which("docker")
        if not executable:
            raise RuntimeError("Docker CLI not found. Start Docker and follow the notebook's Setup section.")
        return [executable, "compose", "--project-name", "cs5295-spoofing",
                "--file", str(self.root / "compose.yaml")]

    def _command(self, role: str, operation: str) -> list[str]:
        return self._base_command() + ["exec", "-T", role, "python", "-u", "/lab/node.py", operation]

    def _call(self, role: str, operation: str, value: dict | None = None) -> dict:
        result = subprocess.run(self._command(role, operation), cwd=self.root,
                                input=None if value is None else json.dumps(value),
                                text=True, capture_output=True, timeout=12)
        if result.returncode:
            raise RuntimeError(f"{role}/{operation} failed:\n{result.stderr.strip()}\n"
                               "Check docker compose ps and docker compose logs.")
        try:
            return json.loads(result.stdout.strip())
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Unexpected worker output: {result.stdout[:500]}") from exc

    def preflight(self) -> dict:
        results = {role: self._call(role, "probe") for role in ADDRESSES}
        for role, result in results.items():
            if result.get("ip") != ADDRESSES[role] or not result.get("raw_sockets"):
                raise RuntimeError(f"Failed preflight for {role}.")
        print("Ready: three node addresses and raw-socket permissions checked.")
        print("Packet captures will be saved to:", self.output)
        return results

    @staticmethod
    def _wait_ready(process: subprocess.Popen, role: str) -> None:
        result = queue.Queue(maxsize=1)
        def read_line() -> None:
            try:
                result.put(process.stdout.readline())
            except Exception as exc:
                result.put(exc)
        threading.Thread(target=read_line, daemon=True).start()
        try:
            line = result.get(timeout=8)
        except queue.Empty as exc:
            raise RuntimeError(f"{role} capture did not become ready within 8 seconds.") from exc
        if isinstance(line, Exception) or str(line).strip() != "READY":
            raise RuntimeError(f"{role} capture startup failed: {line!r}")

    def _live(self, packet, normal_tcp: bool) -> tuple[dict, dict]:
        processes = {}
        captures = {}
        try:
            # All capture points are ready BEFORE the single request is sent.
            for role in ADDRESSES:
                process = subprocess.Popen(self._command(role, "capture"), cwd=self.root,
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, text=True, bufsize=1)
                processes[role] = process
                self._wait_ready(process, role)
            event = (self._call("attacker", "connect") if normal_tcp else
                     self._call("attacker", "send", {"packet_hex": bytes(packet).hex()}))
            time.sleep(1.25)  # bounded observation window, not a flood
            for role, process in processes.items():
                stdout, stderr = process.communicate(input="STOP\n", timeout=8)
                if process.returncode:
                    raise RuntimeError(f"{role} capture failed: {stderr.strip()}")
                data = json.loads(stdout.strip())
                packets = []
                for entry in data["packets"]:
                    frame = Ether(bytes.fromhex(entry["hex"]))
                    frame.time = float(entry["time"])
                    packets.append(frame)
                captures[role] = packets
            return captures, event
        finally:
            for process in processes.values():
                if process.poll() is None:
                    try:
                        process.communicate(input="STOP\n", timeout=2)
                    except (subprocess.TimeoutExpired, BrokenPipeError, ValueError):
                        process.kill()
                        process.communicate(timeout=2)

    def run(self, packet=None, *, label: str, normal_tcp: bool = False) -> Trace:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", label):
            raise ValueError("Use a short alphanumeric label, optionally with '-' or '_'.")
        if self._runs >= 20:
            raise RuntimeError("This Lab instance is limited to 20 one-request trials. Ask the tutor before restarting.")
        if not normal_tcp:
            validate_request(packet)
        elif packet is not None:
            raise ValueError("The normal TCP control uses an OS socket, not a supplied raw packet.")
        self._runs += 1
        captures, event = self._live(packet, normal_tcp)
        paths = {}
        for role, packets in captures.items():
            path = self.output / f"{label}_{role}.pcap"
            write_pcap(path, packets)
            paths[role] = str(path.resolve())
        metadata = {"mode": self.mode, "label": label, "event": event,
                    "source": "live interface captures",
                    "capture_points": {r: len(p) for r, p in captures.items()}}
        (self.output / f"{label}_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        return Trace(self.mode, label, captures, paths, event)

    def cleanup(self) -> None:
        result = subprocess.run(self._base_command() + ["down", "--remove-orphans"],
                                cwd=self.root, text=True, capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError(result.stderr.strip())
        print("Lab containers and their network removed. Evidence files have been retained.")
