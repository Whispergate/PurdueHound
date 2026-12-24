"""Tests for the Omron FINS parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, UDP, rdpcap

from purduehound.protocols import fins

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import fins_make  # noqa: E402


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt:
            continue
        if TCP in pkt and bytes(pkt[TCP].payload):
            sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
            payload = bytes(pkt[TCP].payload)
        elif UDP in pkt and bytes(pkt[UDP].payload):
            sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
            payload = bytes(pkt[UDP].payload)
        else:
            continue
        direction = "c2s" if dport == 9600 else "s2c"
        events = fins.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=sport, dst_port=dport, ts=float(pkt.time),
            direction=direction)
        out.append(events)
    return out


def test_action_matrix():
    events = _feed(fins_make.FIXTURE)
    assert len(events) == 8
    first = [(evs[0].action, evs[0].service) if evs else None for evs in events]
    assert first == [
        ("read", "memory_area_read"),
        ("write", "memory_area_write"),
        ("reset", "mode_change"),      # RUN mode change -> CanReset
        ("program", "program_transfer"),
        None,                          # TCP handshake tolerated
        ("read", "memory_area_read"),  # s2c response
        ("read", "memory_area_read"),  # UDP bare frame
        None,                          # UDP garbage tolerated
    ]


def test_mode_change_property():
    events = _feed(fins_make.FIXTURE)
    ev = events[2][0]
    assert ev.properties["fins_mode"] == "run"
    assert ev.properties["fins_mrc"] == "0x04"


def test_s2c_response_flags_and_orientation():
    events = _feed(fins_make.FIXTURE)
    ev = events[5][0]
    assert ev.properties["fins_response"] is True
    assert ev.src_ip == fins_make.CLIENT_IP
    assert ev.dst_ip == fins_make.SERVER_IP


def test_tcp_handshake_command_skipped():
    assert fins.parse_pdu(fins_make.HANDSHAKE, src_ip=None, dst_ip=None,
                          src_mac=None, dst_mac=None, src_port=5, dst_port=9600,
                          ts=0.0, direction="c2s") == []


def test_garbage_never_raises():
    blobs = (b"", b"FINS", b"FINS\x00\x00\x00\x02", b"FINS" + b"\x00" * 12,
             b"\x80\x00\x02" + b"\x00" * 10)
    for blob in blobs:
        assert isinstance(fins.parse_pdu(blob, src_ip=None, dst_ip=None,
                                         src_mac=None, dst_mac=None, src_port=1,
                                         dst_port=9600, ts=0.0,
                                         direction="c2s"), list)
