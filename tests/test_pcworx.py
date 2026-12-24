"""Tests for the Phoenix Contact PCWorx parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols import pcworx

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import pcworx_make  # noqa: E402


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        direction = "c2s" if int(pkt[TCP].dport) == 1962 else "s2c"
        events = pcworx.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=int(pkt[TCP].dport),
            ts=float(pkt.time), direction=direction)
        out.append(events)
    return out


def test_identification_request_inventory():
    events = _feed(pcworx_make.FIXTURE)
    ev = events[0][0]
    assert (ev.proto, ev.action, ev.service) == \
        ("pcworx", "inventory", "identification")
    assert ev.properties["pcworx_client_id"] == "IBETH01N0_M"
    assert ev.src_ip == pcworx_make.CLIENT_IP


def test_response_carries_plc_type():
    events = _feed(pcworx_make.FIXTURE)
    ev = events[1][0]
    assert ev.properties["plc_type"] == "ILC 151 ETH"
    assert ev.src_ip == pcworx_make.CLIENT_IP  # s2c oriented client -> device


def test_garbage_skipped():
    events = _feed(pcworx_make.FIXTURE)
    assert events[2] == []


def test_garbage_never_raises():
    blobs = (b"", b"\x01", b"\x01\x01\xff\xff", b"\x01\x01\x00\x04\x00\x00",
             b"IBETH01N0_M")
    for blob in blobs:
        assert isinstance(pcworx.parse_pdu(blob, src_ip=None, dst_ip=None,
                                           src_mac=None, dst_mac=None,
                                           src_port=1, dst_port=1962, ts=0.0,
                                           direction="c2s"), list)
