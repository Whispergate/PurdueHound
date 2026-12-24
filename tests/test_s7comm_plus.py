"""Tests for the s7comm-plus parser: unit PDUs plus end-to-end pcap fixture."""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scapy.all import PcapReader, IP, Raw, TCP

from purduehound.protocols.s7comm_plus import parse_pdu  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

ARGS = dict(
    src_ip="192.168.10.60", dst_ip="192.168.10.11",
    src_mac="aa:aa:aa:aa:aa:aa", dst_mac="bb:bb:bb:bb:bb:bb",
    src_port=52100, dst_port=102, ts=1700000000.0, direction="c2s",
)


def s7p(opcode, func, body=b""):
    inner = bytes([opcode]) + func.to_bytes(2, "big") + body
    return bytes([0x72, 0x02]) + (2 + len(inner)).to_bytes(2, "big") + inner


def strip_cotp(pdu: bytes) -> bytes:
    if not pdu:
        return b""
    return pdu[1 + pdu[0]:]


def split_tpkt(buf: bytes):
    out, off = [], 0
    while off + 4 <= len(buf):
        ln = int.from_bytes(buf[off + 2:off + 4], "big")
        if ln < 4 or off + ln > len(buf):
            break
        out.append(buf[off + 4:off + ln])
        off += ln
    return out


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


# ---------- unit tests ----------

# Real function codes per the Wireshark moki-ics dissector / BlackHat EU 2017
# paper; request opcode 0x31.

def test_get_multi_variables_is_read():
    ev = parse_pdu(s7p(0x31, 0x054C), **ARGS)[0]
    assert (ev.proto, ev.action, ev.service) == ("s7comm_plus", "read", "GetMultiVariables")


def test_get_var_sub_streamed_is_read():
    assert parse_pdu(s7p(0x31, 0x0586), **ARGS)[0].action == "read"


def test_explore_and_get_link_are_read():
    assert parse_pdu(s7p(0x31, 0x04BB), **ARGS)[0].action == "read"
    assert parse_pdu(s7p(0x31, 0x0524), **ARGS)[0].action == "read"


def test_set_multi_variables_is_write():
    ev = parse_pdu(s7p(0x31, 0x0542), **ARGS)[0]
    assert (ev.action, ev.service) == ("write", "SetMultiVariables")
    assert ev.properties["function"] == 0x0542


def test_set_variables_is_write():
    assert parse_pdu(s7p(0x31, 0x04F2), **ARGS)[0].action == "write"


def test_object_and_invoke_verbs():
    ev = parse_pdu(s7p(0x31, 0x04CA), **ARGS)[0]
    assert (ev.action, ev.service) == ("program", "CreateObject")
    assert parse_pdu(s7p(0x31, 0x04D4), **ARGS)[0].action == "program"
    ev = parse_pdu(s7p(0x31, 0x056B), **ARGS)[0]
    assert (ev.action, ev.service) == ("operate", "Invoke")


def test_response_opcode_yields_no_event():
    assert parse_pdu(s7p(0x32, 0x054C), **ARGS) == []
    assert parse_pdu(s7p(0x33, 0x054C), **ARGS) == []


def test_garbage_yields_no_event():
    assert parse_pdu(b"\x00\x01\x02\x03\x04", **ARGS) == []
    assert parse_pdu(b"\x72\x01", **ARGS) == []
    assert parse_pdu(s7p(0x31, 0x9999), **ARGS) == []


# ---------- end-to-end pcap fixture ----------

def test_pcap_fixture_end_to_end():
    streams = reassemble_streams(os.path.join(FIXTURES, "s7comm_plus_pcap.pcap"))
    c2s_key = ("192.168.10.60", 52100, "192.168.10.11", 102)
    events = []
    for pdu in split_tpkt(streams[c2s_key]):
        body = strip_cotp(pdu)
        if body:
            events.extend(parse_pdu(body, **ARGS))
    assert [(e.action, e.service) for e in events] == [
        ("read", "GetMultiVariables"),
        ("read", "GetVarSubStreamed"),
        ("write", "SetMultiVariables"),
        ("program", "CreateObject"),
        ("program", "DeleteObject"),
        ("operate", "Invoke"),
    ]
