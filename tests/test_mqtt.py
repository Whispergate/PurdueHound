"""Tests for the MQTT parser."""
import os
import sys

from scapy.all import Ether, IP, TCP, rdpcap

from purduehound.protocols import mqtt

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import mqtt_make  # noqa: E402


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt or IP not in pkt or TCP not in pkt:
            continue
        payload = bytes(pkt[TCP].payload)
        if not payload:
            continue
        direction = "c2s" if int(pkt[TCP].dport) == 1883 else "s2c"
        events = mqtt.parse_pdu(
            payload, src_ip=pkt[IP].src, dst_ip=pkt[IP].dst,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=int(pkt[TCP].sport), dst_port=int(pkt[TCP].dport),
            ts=float(pkt.time), direction=direction)
        out.append(events)
    return out


def test_action_matrix():
    events = _feed(mqtt_make.FIXTURE)
    first = [(evs[0].action, evs[0].service) if evs else None
             for evs in events]
    assert first == [
        ("inventory", "connect"),
        ("read", "subscribe"),
        ("write", "publish"),
        ("inventory", "connect"),  # batch: two frames in one segment
        None,                      # malformed varint tolerated
    ]
    assert len(events[3]) == 2
    assert events[3][1].service == "publish"


def test_topic_evidence():
    events = _feed(mqtt_make.FIXTURE)
    assert events[1][0].properties["topic"] == "plant/+/temp"
    assert events[2][0].properties["topic"] == "plant/pump/cmd"
    assert events[2][0].properties["qos"] == 0


def test_connect_client_id():
    events = _feed(mqtt_make.FIXTURE)
    assert events[0][0].properties["client_id"] == "dev01"
    assert events[0][0].properties["keepalive"] == 60


def test_garbage_never_raises():
    blobs = (b"", b"\x10", b"\x10\xff\xff\xff\xff\xff", b"\x10\x05\x00\x04",
             b"\xd0\x00")  # PINGREQ -> no events
    for blob in blobs:
        assert isinstance(mqtt.parse_pdu(blob, src_ip=None, dst_ip=None,
                                         src_mac=None, dst_mac=None,
                                         src_port=1, dst_port=1883, ts=0.0,
                                         direction="c2s"), list)
