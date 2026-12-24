"""Tests for the CODESYS V2/V3 parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols import codesys

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import codesys_make  # noqa: E402


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        dport = int(pkt[TCP].dport)
        direction = "c2s" if dport in (2455, 1200) else "s2c"
        events = codesys.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=dport,
            ts=float(pkt.time), direction=direction)
        out.append(events)
    return out


def test_v3_service_matrix():
    events = _feed(codesys_make.FIXTURE)
    assert len(events) == 10
    first = [(evs[0].action, evs[0].service) if evs else None
             for evs in events]
    assert first == [
        ("inventory", "login"),           # CmpDevice AUTH
        ("inventory", "login"),           # reply bit variant
        ("inventory", "device_info"),     # CmpDevice info
        ("program", "app_download"),      # CmpApp download
        ("program", "online_change"),     # CmpApp online change
        ("read", "file_transfer"),        # CmpFileTransfer (conservative)
        ("write", "var_write"),           # CmpIecVarAccess write
        ("inventory", "login"),           # block-driver framing variant
        None,                             # undocumented V2 tolerated
        None,                             # garbage tolerated
    ]


def test_properties():
    events = _feed(codesys_make.FIXTURE)
    ev = events[0][0]
    assert ev.properties["codesys_service_group"] == 1
    assert ev.properties["codesys_service_id"] == 2
    assert ev.properties["codesys_reply"] is False
    assert ev.properties["codesys_session"] == 0
    assert events[1][0].properties["codesys_reply"] is True


def test_unknown_service_group_skipped():
    assert codesys.parse_pdu(codesys_make.v3_plain(0x18, 1), src_ip=None,
                             dst_ip=None, src_mac=None, dst_mac=None,
                             src_port=5, dst_port=2455, ts=0.0,
                             direction="c2s") == []


def test_garbage_never_raises():
    blobs = (b"", b"\x00", b"\x10\x00\x00\x00", b"\x00\xe8\x17\x01",
             b"\x00\xe8\x17\x01\x00\x00\x00\xff", b"\xcd\x55" + b"\x00" * 14)
    for blob in blobs:
        assert isinstance(codesys.parse_pdu(blob, src_ip=None, dst_ip=None,
                                            src_mac=None, dst_mac=None,
                                            src_port=5, dst_port=2455, ts=0.0,
                                            direction="c2s"), list)
