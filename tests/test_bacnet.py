"""Tests for the BACnet/IP parser: unit PDUs plus end-to-end pcap fixture."""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scapy.all import PcapReader, IP, Raw, UDP

from purduehound.protocols.bacnet import parse_pdu  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

ARGS = dict(
    src_ip="192.168.40.5", dst_ip="192.168.40.20",
    src_mac="aa:aa:aa:aa:aa:aa", dst_mac="bb:bb:bb:bb:bb:bb",
    src_port=47808, dst_port=47808, ts=1700000000.0, direction="c2s",
)


def bacnet_ip(apdu, bvlc_func=0x0A, control=0x24):
    npdu = b"\x01" + bytes([control]) + apdu
    return b"\x81" + bytes([bvlc_func]) + (4 + len(npdu)).to_bytes(2, "big") + npdu


def confirmed_request(invoke, service, args=b""):
    return bytes([0x05, invoke, service]) + args


def load_udp_messages(pcap_path):
    msgs = []
    with PcapReader(pcap_path) as pr:
        for pkt in pr:
            if IP in pkt and UDP in pkt and Raw in pkt:
                payload = bytes(pkt[Raw])
                if payload:
                    msgs.append((pkt[IP].src, pkt[IP].dst, payload))
    return msgs


# ---------- unit tests ----------

def test_read_property_is_read():
    apdu = confirmed_request(1, 12, b"\x0c\x02\x3f\xff\xff\x08\x19\x55\x3f\xff")
    ev = parse_pdu(bacnet_ip(apdu), **ARGS)[0]
    assert (ev.proto, ev.action, ev.service) == ("bacnet", "read", "ReadProperty")
    assert ev.properties["invoke_id"] == 1


def test_write_property_is_write():
    apdu = confirmed_request(2, 15, b"\x0c\x02\x3f\xff\xff\x0a\x19\x01\x3e")
    ev = parse_pdu(bacnet_ip(apdu), **ARGS)[0]
    assert (ev.action, ev.service) == ("write", "WriteProperty")


def test_device_communication_control_is_operate():
    apdu = confirmed_request(3, 16, b"\x3e\x00\x00\x00\x3c\x00\x80\x00\x00")
    ev = parse_pdu(bacnet_ip(apdu), **ARGS)[0]
    assert (ev.action, ev.service) == ("operate", "DeviceCommunicationControl")


def test_reinitialize_device_is_reset():
    apdu = confirmed_request(4, 20, b"\x22\x01\x80\x00\x00")
    ev = parse_pdu(bacnet_ip(apdu), **ARGS)[0]
    assert (ev.action, ev.service) == ("reset", "ReinitializeDevice")


def test_broadcast_bvlc_function_parses():
    apdu = confirmed_request(5, 12)
    ev = parse_pdu(bacnet_ip(apdu, bvlc_func=0x0B), **ARGS)[0]
    assert ev.action == "read"


def test_unconfirmed_apdu_yields_no_event():
    apdu = bytes([0x10, 0x08])  # unconfirmed Who-Is
    assert parse_pdu(bacnet_ip(apdu), **ARGS) == []


def test_unmapped_service_yields_no_event():
    assert parse_pdu(bacnet_ip(confirmed_request(6, 8)), **ARGS) == []


def test_s2c_direction_yields_no_event():
    apdu = confirmed_request(7, 12)
    assert parse_pdu(bacnet_ip(apdu), **{**ARGS, "direction": "s2c"}) == []


def test_garbage_yields_no_event():
    assert parse_pdu(b"\x04\x00", **ARGS) == []
    assert parse_pdu(b"\x04\x00\x02\x00\x02\x00", **ARGS) == []  # not an NPDU
    assert parse_pdu(b"", **ARGS) == []


# ---------- end-to-end pcap fixture ----------

def test_pcap_fixture_end_to_end():
    msgs = load_udp_messages(os.path.join(FIXTURES, "bacnet_pcap.pcap"))
    events = []
    for src, dst, payload in msgs:
        kw = dict(ARGS, src_ip=src, dst_ip=dst)
        events.extend(parse_pdu(payload, **kw))
    assert [(e.action, e.service) for e in events] == [
        ("read", "ReadProperty"),
        ("write", "WriteProperty"),
        ("operate", "DeviceCommunicationControl"),
        ("reset", "ReinitializeDevice"),
        ("read", "ReadProperty"),
    ]
