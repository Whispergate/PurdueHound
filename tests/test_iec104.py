"""Tests for the IEC 60870-5-104 parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols import iec104

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import iec104_make  # noqa: E402


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        events = iec104.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=int(pkt[TCP].dport),
            ts=float(pkt.time), direction="c2s")
        out.append(events)
    return out


def test_u_format_reach():
    events = _feed(iec104_make.FIXTURE)
    startdt = events[0][0]
    assert (startdt.proto, startdt.action, startdt.service) == \
        ("iec104", "reach", "startdt")
    assert startdt.properties["startdt"] is True
    testfr = events[1][0]
    assert testfr.action == "reach" and testfr.service == "testfr"


def test_command_asdu_actions():
    events = _feed(iec104_make.FIXTURE)
    actions = [(evs[0].action, evs[0].service) if evs else None
               for evs in events]
    assert actions == [
        ("reach", "startdt"),
        ("reach", "testfr"),
        ("read", "interrogation"),
        ("operate", "single_command"),
        ("write", "setpoint_scaled"),
        ("reset", "reset_process"),
        None,  # S-format: no ASDU
        None,  # garbage tolerated
    ]


def test_asdu_properties():
    events = _feed(iec104_make.FIXTURE)
    ev = events[2][0]
    assert ev.properties["asdu_type"] == 0x64
    assert ev.properties["num_objects"] == 1


def test_garbage_never_raises():
    blobs = (b"", b"\x68", b"\x68\x02", b"\x68\x00\x07\x00\x07\x00",
             b"\x68\xff\x07\x00\x07\x00", b"\x68\x10\x07\x00\x07\x00" + b"\x00" * 4)
    for blob in blobs:
        assert isinstance(iec104.parse_pdu(blob, src_ip=None, dst_ip=None,
                                           src_mac=None, dst_mac=None,
                                           src_port=1, dst_port=2404, ts=0.0,
                                           direction="c2s"), list)
