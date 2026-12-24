"""Modbus/TCP fixture packets and expected ProtocolEvent records.

Wire format: MBAP header (transaction id, protocol id 0, length = unit id + PDU
bytes, unit id) over TCP 502, then the PDU (function code + data). Traffic models
the P1 chain from PLAN.md: an engineering workstation reads and then writes
registers and coils on a Modicon-class PLC.

Deterministic: fixed epoch base, fixed MACs/IPs/ports, fixed sequence numbers.
Regenerate with `uv run python lab/generate_fixtures.py --out tests/fixtures --zeek tests/fixtures/zeek`.
"""

import struct

from scapy.all import Ether, IP, TCP

EPOCH_BASE = 1700000000.0  # fixed epoch base shared by every fixture module

EWS_IP = "192.168.10.50"
EWS_MAC = "00:1b:21:5c:8a:10"  # Intel corporate OUI: engineering workstation
PLC_IP = "192.168.10.10"
PLC_MAC = "00:00:54:21:4a:07"  # Schneider Electric OUI: Modicon-class PLC
SPORT = 49212
DPORT = 502

EVENT_FIELDS = [
    "src_ip", "dst_ip", "src_mac", "dst_mac", "src_port", "dst_port",
    "proto", "action", "service", "ts", "properties",
]


def _event(action, service, ts, properties):
    """ProtocolEvent record with exactly the golden-file field names."""
    return {
        "src_ip": EWS_IP,
        "dst_ip": PLC_IP,
        "src_mac": EWS_MAC,
        "dst_mac": PLC_MAC,
        "src_port": SPORT,
        "dst_port": DPORT,
        "proto": "modbus",
        "action": action,
        "service": service,
        "ts": ts,
        "properties": properties,
    }


def _tcp_flow(payloads, base=EPOCH_BASE):
    """Full TCP conversation: handshake, alternating data, teardown.

    payloads: list of (direction, bytes), direction "c" client->server or "s"
    server->client. Timing: handshake at +0.0/+0.1/+0.2, request i at
    base + 0.3 + 0.5*i, response 0.1s after its request. Returns the packets
    with .time set.
    """
    cseq, sseq = 1000, 5000
    pkts = []

    def mk(who, flags, payload=b""):
        nonlocal cseq, sseq
        step = 1 if ("S" in flags or "F" in flags) else 0
        if who == "c":
            p = (Ether(src=EWS_MAC, dst=PLC_MAC) / IP(src=EWS_IP, dst=PLC_IP) /
                 TCP(sport=SPORT, dport=DPORT, flags=flags, seq=cseq, ack=sseq) / payload)
            cseq += len(payload) + step
        else:
            p = (Ether(src=PLC_MAC, dst=EWS_MAC) / IP(src=PLC_IP, dst=EWS_IP) /
                 TCP(sport=DPORT, dport=SPORT, flags=flags, seq=sseq, ack=cseq) / payload)
            sseq += len(payload) + step
        return p

    t = base
    for who, flags in (("c", "S"), ("s", "SA"), ("c", "A")):
        pkts.append(mk(who, flags))
        pkts[-1].time = t
        t += 0.1
    for who, payload in payloads:
        pkts.append(mk(who, "PA", payload))
        pkts[-1].time = t
        t += 0.1 if who == "s" else 0.4
    for who, flags in (("c", "FA"), ("s", "A"), ("s", "FA"), ("c", "A")):
        t += 0.1
        pkts.append(mk(who, flags))
        pkts[-1].time = t
    return pkts


def _mbap(tid, unit, pdu):
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


UNIT = 1

# (function code, request PDU, response PDU, action, event properties)
PAIRS = [
    (3, "read",
     bytes([3]) + struct.pack(">HH", 1024, 10),
     bytes([3, 20]) + bytes(range(20)),
     {"unit_id": UNIT, "start_addr": 1024, "qty": 10}),
    (6, "write",
     bytes([6]) + struct.pack(">HH", 1024, 1337),
     bytes([6]) + struct.pack(">HH", 1024, 1337),
     {"unit_id": UNIT, "reg_addr": 1024, "value": 1337}),
    (16, "write",
     bytes([16]) + struct.pack(">HH", 1030, 4) + bytes([8]) + bytes(range(8)),
     bytes([16]) + struct.pack(">HH", 1030, 4),
     {"unit_id": UNIT, "start_addr": 1030, "qty": 4}),
    (5, "write",
     bytes([5]) + struct.pack(">HH", 64, 0xFF00),
     bytes([5]) + struct.pack(">HH", 64, 0xFF00),
     {"unit_id": UNIT, "coil_addr": 64, "value": 1}),
    (1, "read",
     bytes([1]) + struct.pack(">HH", 0, 16),
     bytes([1, 2]) + b"\xaa\x55",
     {"unit_id": UNIT, "start_addr": 0, "qty": 16}),
]

FUNC_NAMES = {
    1: "Read Coils",
    3: "Read Holding Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    16: "Write Multiple Registers",
}


def build_packets():
    payloads = []
    for i, (fc, _action, req, resp, _props) in enumerate(PAIRS):
        payloads.append(("c", _mbap(100 + i, UNIT, req)))
        payloads.append(("s", _mbap(100 + i, UNIT, resp)))
    return _tcp_flow(payloads)


def build_events():
    events = []
    for i, (fc, action, _req, _resp, props) in enumerate(PAIRS):
        events.append(_event(action, "FC%d" % fc, EPOCH_BASE + 0.3 + 0.5 * i, props))
    return events


if __name__ == "__main__":
    for i, (fc, action, req, _resp, _props) in enumerate(PAIRS):
        print("0.3+%.1f FC%-2d %-5s req=%s" % (0.5 * i, fc, action, req.hex()))
