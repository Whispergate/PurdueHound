"""Tests for the DNP3 parser: unit PDUs plus end-to-end pcap fixture."""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scapy.all import PcapReader, IP, Raw, TCP

from purduehound.protocols.dnp3 import parse_pdu  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

ARGS = dict(
    src_ip="192.168.30.5", dst_ip="192.168.30.20",
    src_mac="aa:aa:aa:aa:aa:aa", dst_mac="bb:bb:bb:bb:bb:bb",
    src_port=40000, dst_port=20000, ts=1700000000.0, direction="c2s",
)


def dnp3_crc(data: bytes) -> bytes:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA6BC
            else:
                crc >>= 1
    return crc.to_bytes(2, "little")


def link_frame(ctrl, dst, src, user):
    head = bytes([5 + len(user), ctrl]) + dst.to_bytes(2, "big") + src.to_bytes(2, "big")
    frame = b"\x05\x64" + head + dnp3_crc(head)
    off = 0
    while off < len(user):
        block = user[off:off + 16]
        frame += block + dnp3_crc(block)
        off += 16
    return frame


def app_request(func, objs=b"", seq=4):
    """Transport function byte + application control + function + objects."""
    return bytes([0xC0 | seq, 0xC0 | seq, func]) + objs


def reassemble_streams(pcap_path):
    """Minimal seq-ordered TCP reassembly keyed on the 4-tuple."""
    streams = {}
    with PcapReader(pcap_path) as pr:
        for pkt in pr:
            if IP not in pkt or TCP not in pkt or Raw not in pkt:
                continue
            ip, t = pkt[IP], pkt[TCP]
            payload = bytes(pkt[Raw])
            if not payload:
                continue
            streams.setdefault((ip.src, t.sport, ip.dst, t.dport), []).append(
                (t.seq, payload))
    return {k: b"".join(p for _, p in sorted(v, key=lambda s: s[0]))
            for k, v in streams.items()}


def split_link_frames(buf: bytes):
    out, off = [], 0
    while off + 5 <= len(buf):
        length = buf[off + 2]
        # frame = start(2) + len(1) + ctrl(1) + dst(2) + src(2) + crc(2)
        #         + user data + block crc(2)  =>  total = length + 7
        total = 7 + length
        out.append(buf[off:off + total])
        off += total
    return out


# ---------- unit tests ----------

def test_read_is_read():
    frame = link_frame(0x44, 4, 3, app_request(0x01, b"\x3c\x01\x06"))
    ev = parse_pdu(frame, **ARGS)[0]
    assert (ev.proto, ev.action, ev.service) == ("dnp3", "read", "Read")
    assert ev.properties["function"] == 0x01
    assert ev.src_ip == "192.168.30.5" and ev.dst_ip == "192.168.30.20"


def test_write_is_write():
    frame = link_frame(0x44, 4, 3, app_request(0x02, b"\x28\x02"))
    assert parse_pdu(frame, **ARGS)[0].action == "write"


def test_select_operate_directoperate_are_operate():
    for func, name in ((0x03, "Select"), (0x04, "Operate"),
                       (0x05, "DirectOperate"), (0x06, "DirectOperateNoAck")):
        ev = parse_pdu(link_frame(0x44, 4, 3, app_request(func)), **ARGS)[0]
        assert (ev.action, ev.service) == ("operate", name)


def test_restarts_are_reset():
    assert parse_pdu(link_frame(0x44, 4, 3, app_request(0x13)), **ARGS)[0].action == "reset"
    assert parse_pdu(link_frame(0x44, 4, 3, app_request(0x14)), **ARGS)[0].action == "reset"


def test_bare_application_header_also_parses():
    # link framing already stripped: data starts at the application header
    ev = parse_pdu(bytes([0xC0, 0x05]), **ARGS)[0]
    assert (ev.action, ev.service) == ("operate", "DirectOperate")


def test_bad_crc_yields_no_event():
    frame = bytearray(link_frame(0x44, 4, 3, app_request(0x01)))
    frame[-1] ^= 0xFF
    assert parse_pdu(bytes(frame), **ARGS) == []


def test_response_function_yields_no_event():
    frame = link_frame(0x44, 4, 3, app_request(0x81))
    assert parse_pdu(frame, **ARGS) == []


def test_s2c_direction_yields_no_event():
    frame = link_frame(0x44, 4, 3, app_request(0x01))
    assert parse_pdu(frame, **{**ARGS, "direction": "s2c"}) == []


def test_garbage_yields_no_event():
    assert parse_pdu(b"\x05\x64\x02\x00", **ARGS) == []
    assert parse_pdu(b"", **ARGS) == []


# ---------- end-to-end pcap fixture ----------

def test_pcap_fixture_end_to_end():
    streams = reassemble_streams(os.path.join(FIXTURES, "dnp3_pcap.pcap"))
    c2s_key = ("192.168.30.5", 40000, "192.168.30.20", 20000)
    events = []
    for frame in split_link_frames(streams[c2s_key]):
        events.extend(parse_pdu(frame, **ARGS))
    assert [(e.action, e.service) for e in events] == [
        ("read", "Read"),
        ("operate", "Select"),
        ("operate", "Operate"),
        ("operate", "DirectOperate"),
        ("operate", "DirectOperateNoAck"),
        ("write", "Write"),
        ("reset", "ColdRestart"),
        ("reset", "WarmRestart"),
    ]
