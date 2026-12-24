"""Generate goose_pcap.pcap: raw layer-2 GOOSE frames (EtherType 0x88b8).

Covers a plain status dataset (goose_control False), a trip dataset
(goose_control True per PLAN.md open decision), a VLAN-tagged frame and
malformed tolerance. GOOSE frames carry MACs only: src_ip/dst_ip None.

Rebuild with: python goose_make.py
"""
import os

from scapy.all import Ether, Dot1Q, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "goose_pcap.pcap")
PUB_MAC, SUB_MAC = "00:1c:23:aa:bb:01", "01:0c:cd:01:00:0a"


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag, len(value)]) + value


def goose_pdu(gocb: bytes, datset: bytes, goid: bytes, st: int, sq: int) -> bytes:
    body = tlv(0x80, gocb) + tlv(0x81, b"\x00\x00\x1f\x90") + tlv(0x82, datset)
    body += tlv(0x83, goid) + tlv(0x84, b"\x00" * 8)
    body += tlv(0x85, st.to_bytes(4, "big")) + tlv(0x86, sq.to_bytes(4, "big"))
    body += tlv(0x87, b"\x00") + tlv(0x88, b"\x00\x01") + tlv(0x89, b"\x00")
    body += tlv(0x8a, b"\x02")
    body += tlv(0x8b, b"\x83\x01\x01\x83\x01\x00")  # two boolean-ish entries
    n = len(body)
    header = b"\x04\x30" + n.to_bytes(2, "big") + n.to_bytes(2, "big") + \
        n.to_bytes(3, "big") + b"\x00" * 4
    return header + body


GOOSE_STATUS = goose_pdu(b"statGocb01", b"Dataset01", b"statGo01", st=5, sq=1)
GOOSE_TRIP = goose_pdu(b"tripGocb01", b"TripCmd01", b"tripGo01", st=9, sq=0)
GARBAGE = b"\x04\x30\x00\x40" + b"\xff" * 20  # truncated TLV


def build():
    pkts = []
    t = 1700000600.0

    def stamp(p):
        nonlocal t
        t += 0.01
        p.time = t
        return p

    pkts.append(stamp(Ether(src=PUB_MAC, dst=SUB_MAC, type=0x88b8) /
                      raw(GOOSE_STATUS)))
    pkts.append(stamp(Ether(src=PUB_MAC, dst=SUB_MAC, type=0x88b8) /
                      raw(GOOSE_TRIP)))
    pkts.append(stamp(Ether(src=PUB_MAC, dst=SUB_MAC, type=0x8100) /
                      Dot1Q(vlan=10, type=0x88b8) / raw(GOOSE_STATUS)))
    pkts.append(stamp(Ether(src=PUB_MAC, dst=SUB_MAC, type=0x88b8) /
                      raw(GARBAGE)))
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
