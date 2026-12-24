"""Tests for the S7comm parser: unit PDUs plus end-to-end pcap fixture."""

import os
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scapy.all import PcapReader, IP, Raw, TCP

from purduehound.protocols.s7comm import parse_pdu  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

ARGS = dict(
    src_ip="192.168.10.50", dst_ip="192.168.10.10",
    src_mac="aa:aa:aa:aa:aa:aa", dst_mac="bb:bb:bb:bb:bb:bb",
    src_port=52000, dst_port=102, ts=1700000000.0, direction="c2s",
)


def s7(rosctr, pdu_ref, params, data=b""):
    return (bytes([0x32, rosctr]) + b"\x00\x00" + pdu_ref.to_bytes(2, "big")
            + len(params).to_bytes(2, "big") + len(data).to_bytes(2, "big")
            + params + data)


def strip_cotp(pdu: bytes) -> bytes:
    if not pdu:
        return b""
    return pdu[1 + pdu[0]:]


def split_tpkt(buf: bytes):
    out, off = [], 0
    while off + 4 <= len(buf):
        ln = int.from_bytes(buf[off + 2:off + 4], "big")
        if ln < 4 or off + ln > len(buf):
            break
        out.append(buf[off + 4:off + ln])
        off += ln
    return out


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


# ---------- unit tests ----------

def test_read_var_is_read():
    pdu = s7(0x01, 1, bytes([0x04, 0x01, 0x12, 0x0A, 0x10, 0x02, 0x00, 0x0A]))
    events = parse_pdu(pdu, **ARGS)
    assert len(events) == 1
    ev = events[0]
    assert (ev.proto, ev.action, ev.service) == ("s7comm", "read", "ReadVar")
    assert ev.src_ip == "192.168.10.50" and ev.dst_ip == "192.168.10.10"


def test_write_var_is_write():
    pdu = s7(0x01, 2, bytes([0x05, 0x01, 0x12, 0x0A, 0x10, 0x02, 0x00, 0x0A]))
    assert parse_pdu(pdu, **ARGS)[0].action == "write"


def test_function_0x28_is_program():
    pdu = s7(0x01, 3, bytes([0x28, 0x01]))
    ev = parse_pdu(pdu, **ARGS)[0]
    assert (ev.action, ev.service) == ("program", "InsertBlock")


def test_download_jobs_are_program():
    for func in (0x1A, 0x1F):
        pdu = s7(0x01, 4, bytes([func, 0x00, 0x00, 0x00]))
        assert parse_pdu(pdu, **ARGS)[0].action == "program"


def test_plc_control_is_reset():
    params = bytes([0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09]) + b"P_PROGRAM"
    ev = parse_pdu(s7(0x01, 5, params), **ARGS)[0]
    assert (ev.action, ev.service) == ("reset", "PlcControl")
    assert "P_PROGRAM" in ev.properties["plc_control"]


def s7_userdata(pdu_ref, params, data=b""):
    """Userdata PDU: 12-byte header (extra error class/code pair) + params."""
    return (bytes([0x32, 0x07]) + b"\x00\x00" + pdu_ref.to_bytes(2, "big")
            + len(params).to_bytes(2, "big") + len(data).to_bytes(2, "big")
            + b"\x00\x00" + params + data)


def test_userdata_szl_read_is_read():
    params = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x04, 0x01, 0x00])
    ev = parse_pdu(s7_userdata(6, params), **ARGS)[0]
    assert (ev.action, ev.service) == ("read", "SzlRead")
    assert ev.properties["group"] == 0x04
    assert ev.properties["subfunction"] == 0x01


def test_ack_data_yields_no_event():
    pdu = s7(0x03, 7, bytes([0x00, 0x00]))
    assert parse_pdu(pdu, **ARGS) == []


def test_garbage_and_truncated_yield_no_event():
    assert parse_pdu(b"\x00" * 10, **ARGS) == []
    assert parse_pdu(b"\x32\x01\x00", **ARGS) == []
    assert parse_pdu(s7(0x01, 8, b""), **ARGS) == []
    assert parse_pdu(bytes([0x32, 0x01]) + b"\x00\x00\x00\x01\x00\x00\x00\x00"
                     + bytes([0x99]), **ARGS) == []


def test_s2c_swaps_endpoints():
    pdu = s7(0x01, 9, bytes([0x04, 0x01]))
    ev = parse_pdu(pdu, **{**ARGS, "direction": "s2c"})[0]
    assert ev.src_ip == "192.168.10.10" and ev.dst_ip == "192.168.10.50"


# ---------- end-to-end pcap fixture ----------

def test_pcap_fixture_end_to_end():
    streams = reassemble_streams(os.path.join(FIXTURES, "s7comm_pcap.pcap"))
    c2s_key = ("192.168.10.50", 52000, "192.168.10.10", 102)
    events = []
    for pdu in split_tpkt(streams[c2s_key]):
        body = strip_cotp(pdu)
        if not body or body[0] != 0x32:
            continue  # COTP CR/CC, no S7 PDU
        events.extend(parse_pdu(body, **ARGS))
    assert [(e.action, e.service) for e in events] == [
        ("read", "ReadVar"),
        ("write", "WriteVar"),
        ("program", "RequestDownload"),
        ("program", "DownloadBlock"),
        ("reset", "PlcControl"),
        ("read", "SzlRead"),
    ]
