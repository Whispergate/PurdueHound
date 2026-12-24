"""Generate tests/fixtures/s7comm_plus_pcap.pcap: synthetic s7comm-plus traffic.

EWS 192.168.10.60 -> S7-1500 192.168.10.11 on TCP 102. TPKT + COTP framing with
correct TPKT length fields; s7comm-plus PDUs start with protocol id 0x72.
"""

import os

from scapy.all import Ether, IP, Raw, TCP, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "s7comm_plus_pcap.pcap")

CLIENT = ("192.168.10.60", 52100)
SERVER = ("192.168.10.11", 102)


def tpkt(payload: bytes) -> bytes:
    return b"\x03\x00" + (4 + len(payload)).to_bytes(2, "big") + payload


def cotp_dt() -> bytes:
    return b"\x02\xf0\x80"


def s7p_request(func: int, body: bytes = b"") -> bytes:
    """s7comm-plus request: id 0x72, pdu_type 0x02, len, opcode 0x31, function."""
    inner = bytes([0x31]) + func.to_bytes(2, "big") + body
    return bytes([0x72, 0x02]) + (2 + len(inner)).to_bytes(2, "big") + inner


def s7p_response(func: int, body: bytes = b"") -> bytes:
    inner = bytes([0x32]) + func.to_bytes(2, "big") + body
    return bytes([0x72, 0x02]) + (2 + len(inner)).to_bytes(2, "big") + inner


def main():
    pkgs = []
    cseq = [3000]
    sseq = [4000]

    def c2s(payload, flags="PA"):
        seg = (Ether() / IP(src=CLIENT[0], dst=SERVER[0])
               / TCP(sport=CLIENT[1], dport=SERVER[1], flags=flags,
                     seq=cseq[0], ack=sseq[0]) / Raw(load=payload))
        cseq[0] += len(payload)
        pkgs.append(seg)

    def s2c(payload, flags="PA"):
        seg = (Ether() / IP(src=SERVER[0], dst=CLIENT[0])
               / TCP(sport=SERVER[1], dport=CLIENT[1], flags=flags,
                     seq=sseq[0], ack=cseq[0]) / Raw(load=payload))
        sseq[0] += len(payload)
        pkgs.append(seg)

    flows = [
        # read: GetMultiVariables (0x054c)
        (s7p_request(0x054C, b"\x01\xa0\x00\x01\x00\x00\x00\x00"),
         s7p_response(0x054C, b"\x01\xa0\x00\x00\x00\x00\x00\x00")),
        # read: GetVarSubStreamed (0x0586)
        (s7p_request(0x0586, b"\x01\xa0\x00\x02\x00\x00\x00\x00"),
         s7p_response(0x0586, b"\x01\xa0\x00\x00\x00\x00\x00\x00")),
        # write: SetMultiVariables (0x0542)
        (s7p_request(0x0542, b"\x01\xa1\x00\x01\x00\x00\x00\x00\xff\x04\x00\x10"
                              b"\x05\x00\x01\x08\x41\x93\x00\x00"),
         s7p_response(0x0542, b"\x01\xa1\x00\x00\x00\x00\x00\x00")),
        # program: CreateObject (0x04ca)
        (s7p_request(0x04CA, b"\x0b\x02\x00\x0c\x01\x00\x0f\x01\x00\x00\x00\x00"),
         s7p_response(0x04CA, b"\x0b\x00\x00\x00")),
        # program: DeleteObject (0x04d4)
        (s7p_request(0x04D4, b"\x00\x00\x00\x00\x00\x00\x00\x00"),
         s7p_response(0x04D4, b"\x00\x00\x00\x00")),
        # operate: Invoke (0x056b)
        (s7p_request(0x056B, b"\x00\x01" + b"\x41\x41\x41\x41" * 4),
         s7p_response(0x056B, b"\x00\x00")),
    ]

    c2s(b"", "S")
    s2c(b"", "SA")
    for req, resp in flows:
        c2s(tpkt(cotp_dt() + req))
        s2c(tpkt(cotp_dt() + resp))
    s2c(b"", "FA")
    c2s(b"", "FA")

    wrpcap(OUT, pkgs)
    print("wrote", OUT, len(pkgs), "packets")


if __name__ == "__main__":
    main()
