"""Generate tests/fixtures/s7comm_pcap.pcap: synthetic S7comm traffic.

EWS 192.168.10.50 -> S7 PLC 192.168.10.10 on TCP 102. TPKT + COTP framing with
correct TPKT length fields; S7 PDUs are realistic request layouts.
"""

import os

from scapy.all import Ether, IP, Raw, TCP, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "s7comm_pcap.pcap")

CLIENT = ("192.168.10.50", 52000)
SERVER = ("192.168.10.10", 102)


def tpkt(payload: bytes) -> bytes:
    """TPKT: version 3, reserved 0, total length (including TPKT header)."""
    return b"\x03\x00" + (4 + len(payload)).to_bytes(2, "big") + payload


def cotp_dt() -> bytes:
    return b"\x02\xf0\x80"


def cotp_cr() -> bytes:
    return bytes([0x06, 0xE0]) + b"\x00\x00" + b"\x10\x01" + b"\x00"


def cotp_cc() -> bytes:
    return bytes([0x06, 0xD0]) + b"\x10\x01" + b"\x00\x02" + b"\x00"


def s7_header(rosctr: int, pdu_ref: int, param_len: int, data_len: int) -> bytes:
    return (bytes([0x32, rosctr]) + b"\x00\x00"
            + pdu_ref.to_bytes(2, "big")
            + param_len.to_bytes(2, "big")
            + data_len.to_bytes(2, "big"))


def s7_read_var(pdu_ref=1):
    params = bytes([0x04, 0x01, 0x12, 0x0A, 0x10, 0x02, 0x00, 0x0A, 0x00, 0x01,
                    0x84, 0x00, 0x00, 0x00])
    return s7_header(0x01, pdu_ref, len(params), 0) + params


def s7_write_var(pdu_ref=2):
    params = bytes([0x05, 0x01, 0x12, 0x0A, 0x10, 0x02, 0x00, 0x0A, 0x00, 0x01,
                    0x84, 0x00, 0x00, 0x00])
    data = bytes([0x00, 0x03, 0x00, 0x01, 0x00]) + b"\xaa"
    return s7_header(0x01, pdu_ref, len(params), len(data)) + params + data


def s7_request_download(pdu_ref=3):
    params = bytes([0x1A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0xF0, 0x05, 0x00,
                    0x00, 0x00])
    return s7_header(0x01, pdu_ref, len(params), 0) + params


def s7_download_block(pdu_ref=4):
    params = bytes([0x1F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09])
    data = b"\x70\x70\x00\x00\x00" + b"\xde\xad\xbe\xef" * 8
    return s7_header(0x01, pdu_ref, len(params), len(data)) + params + data


def s7_plc_stop(pdu_ref=5):
    params = bytes([0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09]) + b"P_PROGRAM"
    return s7_header(0x01, pdu_ref, len(params), 0) + params


def s7_szl_read(pdu_ref=6):
    # userdata: 12-byte header, then param block with group 0x04 sub 0x01
    params = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x04, 0x01, 0x00])
    data = bytes([0x00, 0x0A, 0x00, 0x00, 0x00])
    return (s7_header(0x07, pdu_ref, len(params), len(data))
            + b"\x00\x00" + params + data)


def s7_ack(pdu_ref, data_len=0):
    return s7_header(0x03, pdu_ref, 2, data_len) + bytes([0x00, 0x00])


def main():
    pkgs = []
    cseq = [1000]
    sseq = [2000]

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

    # handshake
    c2s(b"", "S")
    s2c(b"", "SA")
    c2s(tpkt(cotp_cr()), "PA")
    s2c(tpkt(cotp_cc()), "PA")
    # read var
    c2s(tpkt(cotp_dt() + s7_read_var()))
    s2c(tpkt(cotp_dt() + s7_ack(1, 8)))
    # write var
    c2s(tpkt(cotp_dt() + s7_write_var()))
    s2c(tpkt(cotp_dt() + s7_ack(2)))
    # program: request download + download block
    c2s(tpkt(cotp_dt() + s7_request_download()))
    s2c(tpkt(cotp_dt() + s7_ack(3, 8)))
    c2s(tpkt(cotp_dt() + s7_download_block()))
    s2c(tpkt(cotp_dt() + s7_ack(4, 8)))
    # reset: PLC STOP
    c2s(tpkt(cotp_dt() + s7_plc_stop()))
    s2c(tpkt(cotp_dt() + s7_ack(5)))
    # userdata SZL read
    c2s(tpkt(cotp_dt() + s7_szl_read()))
    s2c(tpkt(cotp_dt() + s7_ack(6, 4)))
    # teardown
    s2c(b"", "FA")
    c2s(b"", "FA")

    wrpcap(OUT, pkgs)
    print("wrote", OUT, len(pkgs), "packets")


if __name__ == "__main__":
    main()
