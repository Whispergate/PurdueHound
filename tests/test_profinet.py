"""Tests for the PROFINET DCP/RPC parser (raw L2 frames + UDP 34964)."""
import os
import sys

from scapy.all import Ether, IP, UDP, rdpcap

from purduehound.protocols import profinet

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import profinet_make  # noqa: E402


def _feed(path):
    """Yield (events, kind) for raw L2 frames and UDP 34964 payloads."""
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt:
            continue
        if IP not in pkt:
            # DCP path: raw Ethernet frame, no ports, MAC-only endpoints.
            events = profinet.parse_pdu(
                bytes(pkt), src_ip=None, dst_ip=None,
                src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
                src_port=0, dst_port=0, ts=float(pkt.time), direction="c2s")
            out.append((events, "dcp"))
        elif UDP in pkt and bytes(pkt[UDP].payload) and 34964 in (
                int(pkt[UDP].sport), int(pkt[UDP].dport)):
            events = profinet.parse_pdu(
                bytes(pkt[UDP].payload), src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
                src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
                src_port=int(pkt[UDP].sport), dst_port=int(pkt[UDP].dport),
                ts=float(pkt.time), direction="c2s")
            out.append((events, "rpc"))
    return out


def test_dcp_identify_inventory_with_station_name():
    events = _feed(profinet_make.FIXTURE)
    ev = events[0][0][0]
    assert (ev.proto, ev.action, ev.service) == \
        ("profinet", "inventory", "dcp_identify")
    assert ev.properties["name_of_station"] == "plc-line-1"
    assert ev.src_ip is None and ev.dst_ip is None
    assert ev.src_mac == profinet_make.CLIENT_MAC


def test_dcp_set_and_reset_to_factory():
    events = _feed(profinet_make.FIXTURE)
    assert events[1][0][0].action == "write"
    assert events[1][0][0].service == "dcp_set"
    assert events[2][0][0].action == "reset"
    assert events[2][0][0].service == "dcp_reset_to_factory"


def test_non_profinet_frame_skipped():
    events = _feed(profinet_make.FIXTURE)
    # First RPC payload parses as an acyclic read...
    assert events[3][0][0].action == "read"
    # ...and UDP traffic on other ports is not parsed at all.
    assert profinet.parse_pdu(profinet_make.NOT_PROFINET, src_ip=None,
                              dst_ip=None, src_mac=None, dst_mac=None,
                              src_port=1234, dst_port=5678, ts=0.0,
                              direction="c2s") == []


def test_rpc_acyclic_opnums():
    events = _feed(profinet_make.FIXTURE)
    rpc = [evs for evs, kind in events if kind == "rpc"]
    assert len(rpc) == 3
    assert (rpc[0][0].action, rpc[0][0].service) == ("read", "rpc_acyclic_read")
    assert (rpc[1][0].action, rpc[1][0].service) == ("write", "rpc_acyclic_write")
    assert rpc[2][0].action == "reach"
    assert rpc[0][0].properties["rpc_opnum"] == 3
    assert rpc[0][0].src_ip == profinet_make.CLIENT_IP


def test_garbage_never_raises():
    blobs = (b"", b"\xfe\xfe", b"\xfe\xfe\x05\x04\x00\x00",
             b"\x00" * 14 + b"\x88\x92" + b"\xfe\xfe\x05\x04" + b"\x00" * 6,
             b"\x10\x00\x00\x00", b"\x05\x00\x02\x00\x10\x00\x00\x00")
    for blob in blobs:
        assert isinstance(profinet.parse_pdu(blob, src_ip=None, dst_ip=None,
                                             src_mac=None, dst_mac=None,
                                             src_port=0, dst_port=0, ts=0.0,
                                             direction="c2s"), list)
        assert isinstance(profinet.parse_pdu(blob, src_ip=None, dst_ip=None,
                                             src_mac=None, dst_mac=None,
                                             src_port=50000, dst_port=34964,
                                             ts=0.0, direction="c2s"), list)
