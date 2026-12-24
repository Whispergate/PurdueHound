"""Tests for the MELSEC MC protocol (3E/4E) parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols import melsec

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import melsec_make  # noqa: E402

SERVER_PORT = 5006


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        direction = "c2s" if int(pkt[TCP].dport) == SERVER_PORT else "s2c"
        events = melsec.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=int(pkt[TCP].dport),
            ts=float(pkt.time), direction=direction)
        out.append(events)
    return out


def test_action_matrix():
    events = _feed(melsec_make.FIXTURE)
    assert len(events) == 6
    first = [(evs[0].action, evs[0].service) if evs else None for evs in events]
    assert first == [
        ("read", "batch_read_word"),      # 3E 0401
        ("write", "batch_write_word"),    # 4E 1401
        ("reset", "remote_run"),          # PLAN order: RUN -> CanReset
        ("operate", "remote_stop"),       # STOP -> CanOperate
        None,                             # garbage tolerated
        ("read", "batch_read_word"),      # s2c response
    ]


def test_frame_type_property():
    events = _feed(melsec_make.FIXTURE)
    assert events[0][0].properties["mc_frame"] == "3e"
    assert events[1][0].properties["mc_frame"] == "4e"
    assert events[0][0].properties["mc_command"] == "0x0401"


def test_s2c_response_oriented_client_to_device():
    events = _feed(melsec_make.FIXTURE)
    ev = events[5][0]
    assert ev.src_ip == melsec_make.CLIENT_IP
    assert ev.dst_ip == melsec_make.SERVER_IP


def test_unknown_command_tolerated():
    frame = melsec_make.frame3e(b"\x00\x09", 0x0501, 0x0000, b"\x00\x00")
    assert melsec.parse_pdu(frame, src_ip=None, dst_ip=None, src_mac=None,
                            dst_mac=None, src_port=1, dst_port=5006, ts=0.0,
                            direction="c2s") == []


def test_garbage_never_raises():
    blobs = (b"", b"\x00", b"\x00" * 20, b"\xff" * 30, b"\x00\x01\x00\xff")
    for blob in blobs:
        assert isinstance(melsec.parse_pdu(blob, src_ip=None, dst_ip=None,
                                           src_mac=None, dst_mac=None,
                                           src_port=1, dst_port=5006, ts=0.0,
                                           direction="c2s"), list)
