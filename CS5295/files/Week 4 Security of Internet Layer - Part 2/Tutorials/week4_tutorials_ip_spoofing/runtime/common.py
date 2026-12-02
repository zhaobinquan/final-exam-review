"""Fixed, isolated lab parameters. No public target or traffic-rate arguments."""
from __future__ import annotations

A = "10.77.53.10"
S = "10.77.53.20"
V = "10.77.53.30"
ADDRESSES = {"attacker": A, "server": S, "victim": V}
SERVICE_PORT = 49000
CLIENT_PORT = 49100
SYN_PORT = 49120
CLIENT_ISN = 1000
REQUEST = b"W3-PING!"          # 8 bytes
RESPONSE = b"W3-REPLY" * 4    # 32 bytes; intentionally small
ICMP_DATA = b"W3-ICMP!"


def validate_request(packet, expected_kind: str | None = None) -> str:
    """Validate the finite, private-lab request before any transmission.

    This is a teaching harness guardrail, not a security boundary against
    someone deliberately editing the code. Docker network isolation is separate.
    """
    from scapy.layers.inet import IP, ICMP, UDP, TCP
    from scapy.packet import Packet

    if packet is None:
        raise NotImplementedError("Replace the TODO's None with a Scapy packet, then rerun that cell.")
    if not isinstance(packet, Packet) or not isinstance(packet, IP):
        raise ValueError("Build an IPv4 packet with IP(...) as its outer layer.")
    if packet.src not in (A, V) or packet.dst != S:
        raise ValueError("Only source A or V and destination S are allowed in this lab.")
    if packet.version != 4 or packet.options or int(packet.frag) or int(packet.flags):
        raise ValueError("Use IPv4 without options or fragmentation.")
    if len(bytes(packet)) > 128:
        raise ValueError("The one-packet lab request must be at most 128 bytes.")
    if isinstance(packet.payload, ICMP):
        kind = "icmp"
        if int(packet[ICMP].type) != 8 or bytes(packet[ICMP].payload) != ICMP_DATA:
            raise ValueError("ICMP requests must be Echo Request with the supplied ICMP_DATA.")
    elif isinstance(packet.payload, UDP):
        kind = "udp"
        if (packet[UDP].sport, packet[UDP].dport) != (CLIENT_PORT, SERVICE_PORT):
            raise ValueError("Keep UDP source CLIENT_PORT and destination SERVICE_PORT.")
        if bytes(packet[UDP].payload) != REQUEST:
            raise ValueError("Use the supplied 8-byte REQUEST unchanged.")
    elif isinstance(packet.payload, TCP):
        kind = "tcp"
        tcp = packet[TCP]
        if (tcp.sport, tcp.dport) != (SYN_PORT, SERVICE_PORT):
            raise ValueError("Keep TCP source SYN_PORT and destination SERVICE_PORT.")
        if int(tcp.flags) != 2 or tcp.seq != CLIENT_ISN or tcp.ack != 0 or bytes(tcp.payload):
            raise ValueError("Only one empty SYN with seq=CLIENT_ISN and ack=0 is allowed.")
    else:
        raise ValueError("Only the supplied ICMP, UDP and TCP SYN exercises are supported.")
    if expected_kind is not None and kind != expected_kind:
        raise ValueError(f"This activity requires {expected_kind}, not {kind}.")
    return kind
