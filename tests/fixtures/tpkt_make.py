"""Generate tpkt_pcap.pcap: mixed s7comm + s7comm-plus + MMS on TCP 102.

Exercises the PLAN.md section 9 port-102 demux requirement: one client
stream interleaves a classic S7comm read job, a write job, an MMS Read
request and an unclassifiable payload; a second stream carries a
s7comm-plus (0x72) CreateObject request.

Rebuild with: python tpkt_make.py
"""
import os

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tpkt_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.0.0.5", "10.0.0.10"
CLIENT_MAC, SERVER_MAC = "00:0c:29:aa:00:01", "00:0c:29:aa:00:02"
C_PORT, S_PORT = 49200, 102


def tpkt(payload: bytes) -> bytes:
    """Wrap one payload in a TPKT record + COTP DT data header."""
    total = 4 + 3 + len(payload)
    return b"\x03\x00" + total.to_bytes(2, "big") + b"\x02\xf0\x80" + payload


# Classic S7comm: 0x32, ROSCTR job, param func 0x04 (Read Var).
S7_READ = b"\x32\x01\x00\x00\x04\x00\x00\x08\x00\x00" \
    + b"\x04\x01\x12\x0a\x10\x02\x00\x0a"
# Classic S7comm write job (param func 0x05).
S7_WRITE = b"\x32\x01\x00\x00\x05\x00\x00\x08\x00\x00" \
    + b"\x05\x01\x12\x0a\x10\x02\x00\x0a"
# s7comm-plus: 0x72 protocol id, pdu_type 0x02, request opcode 0x31,
# GetMultiVariables (0x054c), then the 4-byte 0x72 trailer.
S7_PLUS = b"\x72\x02\x00\x0e\x31\x05\x4c\x00\x00\x00\x01\x00\x00\x00\x00" \
    + b"\x72\x01\x00\x00"
# MMS Read request after COTP: session GDC + presentation PDV + confirmed PDU.
MMS_READ = b"\x33\x02\x00\x09\x03\x07\xa8\x05\x80\x01\x01\xa4\x00"
# Unclassifiable first byte: demux must degrade to a reach event.
UNKNOWN = b"\x99\x88\x77"


def build():
    pkts = []
    t = 1700000000.0
    seq_c, seq_d = 1000, 2000

    def tcp(src, dst, sport, dport, payload, seq):
        nonlocal t
        t += 0.01
        p = Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) / \
            IP(src=src, dst=dst) / TCP(sport=sport, dport=dport,
                                       flags="PA", seq=seq) / raw(payload)
        p.time = t
        return p

    # Client stream A: interleaved protocols on one port-102 connection.
    pkts.append(tcp(CLIENT_IP, SERVER_IP, C_PORT, S_PORT, tpkt(S7_READ), seq_c))
    seq_c += len(S7_READ) + 7
    pkts.append(tcp(CLIENT_IP, SERVER_IP, C_PORT, S_PORT, tpkt(MMS_READ), seq_c))
    seq_c += len(MMS_READ) + 7
    pkts.append(tcp(CLIENT_IP, SERVER_IP, C_PORT, S_PORT, tpkt(S7_WRITE), seq_c))
    seq_c += len(S7_WRITE) + 7
    pkts.append(tcp(CLIENT_IP, SERVER_IP, C_PORT, S_PORT, tpkt(UNKNOWN), seq_c))
    seq_c += len(UNKNOWN) + 7
    # Client stream B: s7comm-plus on its own connection.
    pkts.append(tcp(CLIENT_IP, SERVER_IP, C_PORT + 1, S_PORT, tpkt(S7_PLUS), 3000))
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
