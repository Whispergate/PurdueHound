"""Tests for the IEC 61850 MMS parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols import mms

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import mms_make  # noqa: E402


def _feed(path, server_port=102):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        direction = "c2s" if int(pkt[TCP].dport) == server_port else "s2c"
        events = mms.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=int(pkt[TCP].dport),
            ts=float(pkt.time), direction=direction)
        out.append(events)
    return out


def test_service_matrix():
    events = _feed(mms_make.FIXTURE)
    assert len(events) == 7
    first = [(evs[0].action, evs[0].service) if evs else None for evs in events]
    assert first == [
        ("inventory", "get_name_list"),
        ("read", "read"),
        ("write", "write"),
        ("read", "file_service"),
        ("program", "domain_transfer"),
        None,  # malformed PDU tolerated
        ("read", "read"),  # s2c read response
    ]


def test_multi_byte_service_tags():
    events = _feed(mms_make.FIXTURE)
    file_open = events[3][0]
    assert file_open.properties["mms_service_id"] == 72
    download = events[4][0]
    assert download.properties["mms_service_id"] == 43


def test_s2c_response_oriented_client_to_device():
    events = _feed(mms_make.FIXTURE)
    ev = events[6][0]
    assert ev.src_ip == mms_make.CLIENT_IP
    assert ev.dst_ip == mms_make.SERVER_IP


def test_initiate_yields_inventory():
    pdu = b"\xad\x02\x01\x00"  # initiate-request, minimal
    events = mms.parse_pdu(pdu, src_ip="1.1.1.1", dst_ip="2.2.2.2",
                           src_mac=None, dst_mac=None, src_port=5, dst_port=102,
                           ts=0.0, direction="c2s")
    assert len(events) == 1
    assert (events[0].action, events[0].service) == ("inventory", "initiate")


def test_unconfirmed_information_report_is_read():
    pdu = b"\xab\x03\xa0\x01\x01"
    events = mms.parse_pdu(pdu, src_ip="2.2.2.2", dst_ip="1.1.1.1",
                           src_mac=None, dst_mac=None, src_port=102,
                           dst_port=5, ts=0.0, direction="s2c")
    assert len(events) == 1
    assert events[0].action == "read"
    assert events[0].service == "information_report"


def test_garbage_never_raises():
    blobs = (b"", b"\x33", b"\x33\x02\x00\xff", b"\x03\x07\xa8\xff",
             b"\xa8\xff\xff", b"\x03\x00\x00\x10\x02\xf0\x80\x33\x02\x00\x05",
             b"\xa8\x05\x80\x01\x01\xbf\x48")  # truncated multi-byte service
    for blob in blobs:
        assert isinstance(mms.parse_pdu(blob, src_ip=None, dst_ip=None,
                                        src_mac=None, dst_mac=None, src_port=1,
                                        dst_port=102, ts=0.0,
                                        direction="c2s"), list)
