"""Tests for the raw L2 GOOSE parser."""
import os
import sys

from scapy.all import Ether, rdpcap

from purduehound.protocols import goose

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
if FIXTURES not in sys.path:
    sys.path.insert(0, FIXTURES)
import goose_make  # noqa: E402


def _feed(path):
    out = []
    for pkt in rdpcap(path):
        if Ether not in pkt:
            continue
        events = goose.parse_pdu(
            bytes(pkt), src_ip=None, dst_ip=None,
            src_mac=pkt[Ether].src, dst_mac=pkt[Ether].dst,
            src_port=0, dst_port=0, ts=float(pkt.time), direction="c2s")
        out.append(events)
    return out


def test_status_dataset_not_control():
    events = _feed(goose_make.FIXTURE)
    ev = events[0][0]
    assert (ev.proto, ev.action, ev.service) == \
        ("goose", "operate", "goose_publish")
    assert ev.properties["goose_control"] is False
    assert ev.properties["gocb_ref"] == "statGocb01"
    assert ev.properties["dat_set"] == "Dataset01"
    assert ev.properties["st_num"] == 5


def test_trip_dataset_flagged_control():
    """PLAN.md open decision: trip datasets are operate-like, flagged only."""
    events = _feed(goose_make.FIXTURE)
    ev = events[1][0]
    assert ev.properties["goose_control"] is True


def test_mac_only_endpoints():
    events = _feed(goose_make.FIXTURE)
    ev = events[0][0]
    assert ev.src_ip is None and ev.dst_ip is None
    assert ev.src_port == 0 and ev.dst_port == 0
    assert ev.src_mac == goose_make.PUB_MAC
    assert ev.dst_mac == goose_make.SUB_MAC


def test_vlan_tagged_frame():
    events = _feed(goose_make.FIXTURE)
    assert len(events[2]) == 1
    assert events[2][0].properties["gocb_ref"] == "statGocb01"


def test_stripped_pdu_accepted():
    events = goose.parse_pdu(goose_make.GOOSE_STATUS, src_ip=None, dst_ip=None,
                             src_mac="aa:bb:cc:dd:ee:ff",
                             dst_mac="01:0c:cd:01:00:0a", src_port=0,
                             dst_port=0, ts=0.0, direction="c2s")
    assert len(events) == 1
    assert events[0].action == "operate"


def test_garbage_never_raises():
    blobs = (b"", b"\x04", b"\x04\x30", b"\x04\x30" + b"\xff" * 30,
             b"\x00" * 20, b"\x04\x30\x00\x40" + b"\x80")
    for blob in blobs:
        assert isinstance(goose.parse_pdu(blob, src_ip=None, dst_ip=None,
                                          src_mac=None, dst_mac=None,
                                          src_port=0, dst_port=0, ts=0.0,
                                          direction="c2s"), list)


def test_non_goose_ethertype_skipped():
    frame = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x00" + b"\x00" * 20
    assert goose.parse_pdu(frame, src_ip=None, dst_ip=None, src_mac=None,
                           dst_mac=None, src_port=0, dst_port=0, ts=0.0,
                           direction="c2s") == []
