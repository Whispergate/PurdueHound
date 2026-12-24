"""Tests for the OPC UA binary parser: unit PDUs plus end-to-end pcap fixture."""

import os
import struct
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scapy.all import PcapReader, IP, Raw, TCP

from purduehound.protocols.opcua import parse_pdu  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

ARGS = dict(
    src_ip="192.168.50.9", dst_ip="192.168.50.30",
    src_mac="aa:aa:aa:aa:aa:aa", dst_mac="bb:bb:bb:bb:bb:bb",
    src_port=50000, dst_port=4840, ts=1700000000.0, direction="c2s",
)


def opcua_msg(service_body, seq=100, req_id=1):
    payload = (struct.pack("<I", 1) + struct.pack("<I", 1)
               + struct.pack("<I", seq) + struct.pack("<I", req_id) + service_body)
    return b"MSGF" + struct.pack("<I", 8 + len(payload)) + payload


def hel():
    body = struct.pack("<IIIII", 0, 8192, 8192, 0, 0)
    return b"HELF" + struct.pack("<I", 8 + len(body)) + body


def four_byte_node_id(ident):
    return b"\x01\x00" + struct.pack("<H", ident)


def numeric_node_id(ident):
    return b"\x02" + struct.pack("<H", 2) + struct.pack("<I", ident)


def tls_client_hello():
    return (b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03"
            + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01\x01\x00")


def reassemble_streams(pcap_path):
    """Minimal seq-ordered TCP reassembly keyed on the 4-tuple."""
    streams = {}
    with PcapReader(pcap_path) as pr:
        for pkt in pr:
            if IP not in pkt or TCP not in pkt or Raw not in pkt:
                continue
            ip, t = pkt[IP], pkt[TCP]
            payload = bytes(pkt[Raw])
            if not payload:
                continue
            streams.setdefault((ip.src, t.sport, ip.dst, t.dport), []).append(
                (t.seq, payload))
    return {k: b"".join(p for _, p in sorted(v, key=lambda s: s[0]))
            for k, v in streams.items()}


def split_opcua(buf: bytes):
    out, off = [], 0
    while off + 8 <= len(buf):
        size = struct.unpack("<I", buf[off + 4:off + 8])[0]
        out.append(buf[off:off + size])
        off += size
    return out


# ---------- unit tests ----------

def test_read_is_read():
    ev = parse_pdu(opcua_msg(four_byte_node_id(631) + b"\x00\x00\x00"), **ARGS)[0]
    assert (ev.proto, ev.action, ev.service) == ("opcua", "read", "Read")
    assert ev.properties["node_id"] == 631


def test_browse_is_read():
    ev = parse_pdu(opcua_msg(four_byte_node_id(527)), **ARGS)[0]
    assert (ev.action, ev.service) == ("read", "Browse")


def test_write_is_write():
    ev = parse_pdu(opcua_msg(numeric_node_id(673)), **ARGS)[0]
    assert (ev.action, ev.service) == ("write", "Write")


def test_call_is_operate():
    ev = parse_pdu(opcua_msg(four_byte_node_id(712)), **ARGS)[0]
    assert (ev.action, ev.service) == ("operate", "Call")


def test_hello_and_closed_yield_no_event():
    assert parse_pdu(hel(), **ARGS) == []
    assert parse_pdu(b"CLOF\x08\x00\x00\x00", **ARGS) == []


def test_tls_handshake_yields_no_event():
    assert parse_pdu(tls_client_hello(), **ARGS) == []


def test_unmapped_service_yields_no_event():
    assert parse_pdu(opcua_msg(four_byte_node_id(461)), **ARGS) == []


def test_s2c_direction_yields_no_event():
    assert parse_pdu(opcua_msg(four_byte_node_id(631)), **{**ARGS, "direction": "s2c"}) == []


def test_garbage_yields_no_event():
    assert parse_pdu(b"MSGF\x02\x00", **ARGS) == []
    assert parse_pdu(b"XXXX\x08\x00\x00\x00", **ARGS) == []
    assert parse_pdu(b"", **ARGS) == []


# ---------- end-to-end pcap fixture ----------

def test_pcap_fixture_end_to_end():
    streams = reassemble_streams(os.path.join(FIXTURES, "opcua_pcap.pcap"))
    c2s_key = ("192.168.50.9", 50000, "192.168.50.30", 4840)
    events = []
    for msg_bytes in split_opcua(streams[c2s_key]):
        events.extend(parse_pdu(msg_bytes, **ARGS))
    assert [(e.action, e.service) for e in events] == [
        ("read", "Read"),
        ("read", "Browse"),
        ("write", "Write"),
        ("operate", "Call"),
    ]
