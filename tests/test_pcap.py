"""Tests for the native pcap reader: reassembly, VLAN, reach, fragments."""

import pytest

from purduehound.protocols import ACTION_REACH, ACTION_WRITE
from purduehound.pcap import read_pcap
from tests.conftest import fixture, make_tcp_pkt, modbus_frame

SCAPY = pytest.importorskip("scapy")

CLIENT = "10.0.0.10"
PLC = "10.0.1.50"


def _write_pcap(path, packets):
    from scapy.all import wrpcap
    wrpcap(str(path), packets)
    return path


def _modbus_packets(client, plc, fc, body, tid=1, start_seq=1000, vlan=None):
    frame = modbus_frame(tid, 1, fc, body)
    half = len(frame) // 2
    # SYN, then the frame split across two segments.
    return [
        make_tcp_pkt(client, 49152, plc, 502, start_seq - 1, b"", flags="S",
                     vlan=vlan),
        make_tcp_pkt(client, 49152, plc, 502, start_seq, frame[:half],
                     vlan=vlan),
        make_tcp_pkt(client, 49152, plc, 502, start_seq + half, frame[half:],
                     ack=2, vlan=vlan),
    ]


def test_split_modbus_write_reassembles(tmp_path):
    packets = _modbus_packets(CLIENT, PLC, 6, b"\x00\x01\x00\x02")
    events = read_pcap(_write_pcap(tmp_path / "split.pcap", packets))
    writes = [e for e in events if e.action == ACTION_WRITE]
    assert len(writes) == 1
    assert writes[0].service == "FC6"
    assert writes[0].dst_ip == PLC
    # Every flow yields reach, including the modbus ones.
    assert any(e.action == ACTION_REACH for e in events)


def test_vlan_tagged_modbus(tmp_path):
    packets = _modbus_packets(CLIENT, PLC, 16, b"\x00\x01\x00\x02\x00\x03",
                              vlan=100)
    events = read_pcap(_write_pcap(tmp_path / "vlan.pcap", packets))
    writes = [e for e in events if e.action == ACTION_WRITE]
    assert len(writes) == 1


def test_non_protocol_flow_yields_reach(tmp_path):
    packets = [
        make_tcp_pkt(CLIENT, 51000, "10.0.9.9", 80, 500, b"GET / HTTP/1.1\r\n"),
    ]
    events = read_pcap(_write_pcap(tmp_path / "http.pcap", packets))
    assert len(events) == 1
    assert events[0].action == ACTION_REACH
    assert events[0].proto == "reach"
    assert events[0].src_port == 51000 and events[0].dst_port == 80


def test_ip_fragments_skipped_with_warning(tmp_path, capsys):
    from scapy.all import IP, TCP, Ether, fragment
    pkt = Ether() / IP(src=CLIENT, dst=PLC) / \
        TCP(sport=49152, dport=502, flags="PA", seq=1) / b"x" * 40
    packets = fragment(pkt, fragsize=16)
    assert len(packets) > 1  # sanity: this really produces fragments
    events = read_pcap(_write_pcap(tmp_path / "frag.pcap", packets))
    assert events == []
    assert "fragment" in capsys.readouterr().err.lower()


def test_out_of_order_segments(tmp_path):
    frame = modbus_frame(1, 1, 6, b"\x00\x01\x00\x02")
    packets = [
        make_tcp_pkt(CLIENT, 49152, PLC, 502, 1000 + 4, frame[4:]),
        make_tcp_pkt(CLIENT, 49152, PLC, 502, 1000, frame[:4]),
    ]
    events = read_pcap(_write_pcap(tmp_path / "ooo.pcap", packets))
    assert any(e.action == ACTION_WRITE for e in events)


def test_stream_buffer_cap_resyncs(tmp_path, capsys, monkeypatch):
    import purduehound.pcap as pcap_mod
    monkeypatch.setattr(pcap_mod, "STREAM_BUFFER_CAP", 16)
    monkeypatch.setattr(pcap_mod._DirectionBuffer, "__init__",
                        lambda self, cap=16: _small_buf(self, cap))
    frame = modbus_frame(1, 1, 6, b"\x00\x01" * 40)
    packets = [
        make_tcp_pkt(CLIENT, 49152, PLC, 502, 1000, b""),
        make_tcp_pkt(CLIENT, 49152, PLC, 502, 1000, frame),
    ]
    events = read_pcap(_write_pcap(tmp_path / "cap.pcap", packets))
    assert not any(e.action == ACTION_WRITE for e in events)
    assert "cap exceeded" in capsys.readouterr().err


def _small_buf(self, cap):
    self.cap = cap
    self.next_seq = None
    self.data = bytearray()
    self.pending = {}
    self.dropped = False


def test_fixture_modbus_pcap(tmp_path):
    pcap = fixture("modbus_pcap.pcap")
    events = read_pcap(pcap)
    assert events, "fixture pcap produced no events"


def test_sll_and_reach(tmp_path):
    from scapy.all import IP, TCP, wrpcap
    try:
        from scapy.layers.l2 import SLL as CookedLinux
    except ImportError:
        from scapy.layers.l2 import CookedLinux
    pkt = CookedLinux(lladdrlen=6, src=b"\x11\x22\x33\x44\x55\x66") / \
        IP(src=CLIENT, dst=PLC) / \
        TCP(sport=49000, dport=502, flags="S", seq=1)
    path = tmp_path / "sll.pcap"
    wrpcap(str(path), [pkt])
    events = read_pcap(path)
    assert len(events) == 1
    assert events[0].action == ACTION_REACH
    assert events[0].src_mac == "11:22:33:44:55:66"
