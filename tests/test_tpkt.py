"""Tests for the port-102 TPKT/COTP demuxer (PLAN.md section 9 lock)."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols.tpkt import classify, parse_pdu

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
sys.path.insert(0, FIXTURES)
import tpkt_make  # noqa: E402


def _tcp_payloads(path):
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        direction = "c2s" if int(pkt[TCP].dport) == 102 else "s2c"
        yield payload, dict(
            src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=int(pkt[TCP].dport),
            ts=float(pkt.time), direction=direction)


def test_classify_routes_protocol_ids():
    assert classify(b"\x32\x01") == "s7comm"
    assert classify(b"\x72\x01") == "s7comm_plus"
    assert classify(b"\x33\x02") == "mms"
    assert classify(b"\x61\x81") == "mms"
    assert classify(b"\x13\x04") == "mms"
    assert classify(b"\x99\x88") is None
    assert classify(b"") is None


def test_mixed_stream_demux():
    """P3 exit criterion: demux proven on a mixed s7comm + MMS stream."""
    actions = []
    for payload, kw in _tcp_payloads(tpkt_make.FIXTURE):
        for ev in parse_pdu(payload, **kw):
            actions.append((ev.proto, ev.action))
    assert ("s7comm", "read") in actions
    assert ("s7comm", "write") in actions
    assert ("mms", "read") in actions
    assert ("tpkt", "reach") in actions


def test_s7comm_plus_routing():
    for payload, kw in _tcp_payloads(tpkt_make.FIXTURE):
        if len(payload) > 7 and payload[7] == 0x72:
            events = parse_pdu(payload, **kw)
            assert events, "s7comm-plus payload must route to its parser"
            assert events[0].proto == "s7comm_plus"
            assert events[0].action == "read"


def test_unclassified_payload_flags_proto_unparsed():
    found = False
    for payload, kw in _tcp_payloads(tpkt_make.FIXTURE):
        if len(payload) > 7 and payload[7] == 0x99:
            events = parse_pdu(payload, **kw)
            assert len(events) == 1
            ev = events[0]
            assert ev.proto == "tpkt" and ev.action == "reach"
            assert ev.properties["proto_unparsed"] is True
            assert ev.properties["first_byte"] == "0x99"
            found = True
    assert found


def test_multiple_tpkt_records_in_one_buffer():
    buf = tpkt_make.tpkt(tpkt_make.S7_READ) + tpkt_make.tpkt(tpkt_make.MMS_READ)
    events = parse_pdu(buf, src_ip="1.1.1.1", dst_ip="2.2.2.2", src_mac=None,
                       dst_mac=None, src_port=5, dst_port=102, ts=1.0,
                       direction="c2s")
    assert [(e.proto, e.action) for e in events] == \
        [("s7comm", "read"), ("mms", "read")]


def test_cotp_handshake_yields_no_events():
    # Connection Request TPDU (li=0x0b, class 0, variable part) carries no
    # service evidence.
    cr = (b"\x03\x00\x00\x10" + b"\x0b\xe0" + b"\x00\x00\x00\x00" + b"\x00"
          + b"\xc1\x02\x80\x00\x00")
    assert parse_pdu(cr, src_ip=None, dst_ip=None, src_mac=None, dst_mac=None,
                     src_port=5, dst_port=102, ts=0.0, direction="c2s") == []


def test_garbage_never_raises():
    blobs = (b"", b"\x03", b"\x03\x00\x00", b"\x03\x00\x00\x03",
             b"\x99" * 10, b"\x03\x00\xff\xff\x02\xf0\x80", b"\x03\x00\x00\x08\x01")
    for blob in blobs:
        events = parse_pdu(blob, src_ip=None, dst_ip=None, src_mac=None,
                           dst_mac=None, src_port=1, dst_port=102, ts=0.0,
                           direction="c2s")
        assert isinstance(events, list)
