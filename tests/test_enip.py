"""Tests for the EtherNet/IP + CIP parser: unit PDUs plus end-to-end pcap fixture."""

import os
import struct
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scapy.all import PcapReader, IP, Raw, TCP, UDP

from purduehound.protocols.enip import parse_pdu  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

ARGS = dict(
    src_ip="192.168.20.30", dst_ip="192.168.20.10",
    src_mac="aa:aa:aa:aa:aa:aa", dst_mac="bb:bb:bb:bb:bb:bb",
    src_port=44818, dst_port=44818, ts=1700000000.0, direction="c2s",
)


def enip(command, data, session=0):
    header = (command.to_bytes(2, "big") + len(data).to_bytes(2, "big")
              + session.to_bytes(4, "big") + b"\x00" * 4 + b"\x00" * 8 + b"\x00" * 4)
    return header + data


def send_rr_data(cip: bytes) -> bytes:
    items = (struct.pack(">HH", 0, 0)
             + struct.pack(">HH", 0x00B1, len(cip)) + cip)
    body = struct.pack(">I", 0) + struct.pack(">H", 0) + struct.pack(">H", 2) + items
    return enip(0x006F, body, session=0x11223344)


def cip(service, path=b"\x24\x01"):
    return bytes([service, (len(path) + 1) // 2]) + path


def reassemble_streams(pcap_path):
    """Minimal reassembly: seq-ordered TCP streams plus one-shot UDP payloads."""
    streams = {}
    with PcapReader(pcap_path) as pr:
        for pkt in pr:
            if IP not in pkt or Raw not in pkt:
                continue
            ip = pkt[IP]
            payload = bytes(pkt[Raw])
            if not payload:
                continue
            if TCP in pkt:
                t = pkt[TCP]
                key = (ip.src, t.sport, ip.dst, t.dport)
                streams.setdefault(key, []).append((t.seq, payload))
            elif UDP in pkt:
                u = pkt[UDP]
                streams[(ip.src, u.sport, ip.dst, u.dport)] = [("udp", payload)]
    out = {}
    for key, segs in streams.items():
        if segs[0][0] == "udp":
            out[key] = segs[0][1]
        else:
            out[key] = b"".join(p for _, p in sorted(segs, key=lambda s: s[0]))
    return out


def split_enip(buf: bytes):
    out, off = [], 0
    while off + 24 <= len(buf):
        ln = int.from_bytes(buf[off + 2:off + 4], "big")
        out.append(buf[off:off + 24 + ln])
        off += 24 + ln
    return out


# ---------- unit tests ----------

def test_register_session_is_inventory():
    ev = parse_pdu(enip(0x0065, struct.pack(">HH", 1, 0)), **ARGS)[0]
    assert (ev.proto, ev.action, ev.service) == ("enip", "inventory", "RegisterSession")


def test_cip_read_tag_is_read():
    ev = parse_pdu(send_rr_data(cip(0x4C)), **ARGS)[0]
    assert (ev.action, ev.service) == ("read", "ReadTag")
    assert ev.properties["cip_service"] == 0x4C


def test_cip_read_fragmented_is_read():
    assert parse_pdu(send_rr_data(cip(0x4D)), **ARGS)[0].action == "read"


def test_cip_write_services_are_write():
    for svc, name in ((0x10, "SetAttributeSingle"), (0x4E, "WriteTag"),
                      (0x4F, "WriteTagFragmented")):
        ev = parse_pdu(send_rr_data(cip(svc)), **ARGS)[0]
        assert (ev.action, ev.service) == ("write", name)


def test_cip_reset_is_reset():
    ev = parse_pdu(send_rr_data(cip(0x05)), **ARGS)[0]
    assert (ev.action, ev.service) == ("reset", "Reset")


def test_cip_download_services_are_program():
    for svc in (0x54, 0x55):
        assert parse_pdu(send_rr_data(cip(svc)), **ARGS)[0].action == "program"


def test_cip_response_service_yields_no_event():
    assert parse_pdu(send_rr_data(bytes([0x80 | 0x4C, 0x00])), **ARGS) == []


def test_unmapped_service_yields_no_event():
    assert parse_pdu(send_rr_data(cip(0x01)), **ARGS) == []


def test_s2c_direction_yields_no_event():
    assert parse_pdu(enip(0x0065, struct.pack(">HH", 1, 0)),
                     **{**ARGS, "direction": "s2c"}) == []


def test_garbage_yields_no_event():
    assert parse_pdu(b"\x65\x00", **ARGS) == []
    assert parse_pdu(b"\x00" * 24, **ARGS) == []


# ---------- end-to-end pcap fixture ----------

def test_pcap_fixture_end_to_end():
    streams = reassemble_streams(os.path.join(FIXTURES, "enip_pcap.pcap"))
    c2s_key = ("192.168.20.30", 44818, "192.168.20.10", 44818)
    events = []
    for pkt in split_enip(streams[c2s_key]):
        events.extend(parse_pdu(pkt, **ARGS))
    assert [(e.action, e.service) for e in events] == [
        ("inventory", "RegisterSession"),
        ("read", "ReadTag"),
        ("write", "WriteTag"),
        ("write", "SetAttributeSingle"),
        ("reset", "Reset"),
        ("program", "DownloadStart"),
        ("program", "DownloadSegment"),
    ]
    # UDP 2222 ListIdentity broadcast -> inventory
    udp_key = ("192.168.20.40", 2222, "192.168.20.255", 2222)
    udp_events = parse_pdu(streams[udp_key], **{
        **ARGS, "src_ip": udp_key[0], "dst_ip": udp_key[2],
        "src_port": 2222, "dst_port": 2222})
    assert [(e.action, e.service) for e in udp_events] == [
        ("inventory", "ListIdentity")]
