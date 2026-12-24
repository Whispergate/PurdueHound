"""Tests for the Niagara Fox parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols import fox

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import fox_make  # noqa: E402


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        direction = "c2s" if int(pkt[TCP].dport) == 1911 else "s2c"
        events = fox.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=int(pkt[TCP].dport),
            ts=float(pkt.time), direction=direction)
        out.append(events)
    return out


def test_action_matrix():
    events = _feed(fox_make.FIXTURE)
    assert len(events) == 6
    first = [(evs[0].action, evs[0].service) if evs else None
             for evs in events]
    assert first == [
        ("inventory", "hello"),
        ("read", "fox_read"),
        ("write", "fox_write"),
        ("operate", "fox_invoke"),
        None,  # non-Fox ASCII tolerated
        None,  # TLS-looking binary tolerated
    ]


def test_hello_properties():
    events = _feed(fox_make.FIXTURE)
    ev = events[0][0]
    assert ev.properties["fox_op"] == "hello"
    assert ev.properties["fox.version"] == "s:1.0"


def test_garbage_never_raises():
    blobs = (b"", b"fox", b"fox a", b"fox a 1 -1 fox bogus\n{};;\n",
             b"fox a 1 -1 fox hello", b"\x16\x03\x01")
    for blob in blobs:
        assert isinstance(fox.parse_pdu(blob, src_ip=None, dst_ip=None,
                                        src_mac=None, dst_mac=None, src_port=1,
                                        dst_port=1911, ts=0.0,
                                        direction="c2s"), list)
