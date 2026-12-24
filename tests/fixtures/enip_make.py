"""Generate tests/fixtures/enip_pcap.pcap: synthetic EtherNet/IP + CIP traffic.

EWS 192.168.20.30 -> Logix PLC 192.168.20.10: TCP 44818 (RegisterSession,
SendRRData carrying CIP read/write/reset/download services) plus a UDP 2222
ListIdentity request. Encapsulation lengths are correct.
"""

import os
import struct

from scapy.all import Ether, IP, Raw, TCP, UDP, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "enip_pcap.pcap")

CLIENT = ("192.168.20.30", 44818)
SERVER = ("192.168.20.10", 44818)


def enip(command: int, data: bytes, session: int = 0, status: int = 0) -> bytes:
    header = (command.to_bytes(2, "big") + len(data).to_bytes(2, "big")
              + session.to_bytes(4, "big") + status.to_bytes(4, "big")
              + b"\x00" * 8 + b"\x00" * 4)
    return header + data


def register_session() -> bytes:
    return enip(0x0065, struct.pack(">HH", 1, 0))


def register_session_ok(session=0x11223344) -> bytes:
    return enip(0x0065, struct.pack(">HH", 1, 0), session=session)


def send_rr_data(cip: bytes, session=0x11223344) -> bytes:
    items = (struct.pack(">HH", 0x0000, 0)  # null address item
             + struct.pack(">HH", 0x00B1, len(cip)) + cip)
    body = (struct.pack(">I", 0) + struct.pack(">H", 0)
            + struct.pack(">H", 2) + items)
    return enip(0x006F, body, session=session)


def cip(service: int, path: bytes = b"\x24\x01") -> bytes:
    """CIP request: service byte, path length in words, path."""
    return bytes([service, (len(path) + 1) // 2]) + path


def list_identity() -> bytes:
    return enip(0x0063, b"")


def main():
    pkgs = []
    cseq = [5000]
    sseq = [6000]

    def tcp_c2s(payload, flags="PA"):
        seg = (Ether() / IP(src=CLIENT[0], dst=SERVER[0])
               / TCP(sport=CLIENT[1], dport=SERVER[1], flags=flags,
                     seq=cseq[0], ack=sseq[0]) / Raw(load=payload))
        cseq[0] += len(payload)
        pkgs.append(seg)

    def tcp_s2c(payload, flags="PA"):
        seg = (Ether() / IP(src=SERVER[0], dst=CLIENT[0])
               / TCP(sport=SERVER[1], dport=CLIENT[1], flags=flags,
                     seq=sseq[0], ack=cseq[0]) / Raw(load=payload))
        sseq[0] += len(payload)
        pkgs.append(seg)

    tcp_c2s(b"", "S")
    tcp_s2c(b"", "SA")
    # register session -> inventory
    tcp_c2s(register_session())
    tcp_s2c(register_session_ok())
    # CIP Read Tag -> read
    tcp_c2s(send_rr_data(cip(0x4C, b"\x91\x02\x54\x41\x24\x01")))  # 'T' symbolic
    tcp_s2c(send_rr_data(bytes([0xCC]) + b"\xc0\x00\x00\x00\x00"))
    # CIP Write Tag -> write
    tcp_c2s(send_rr_data(cip(0x4E, b"\x91\x02\x54\x41\x24\x01") + b"\xc0\x00\x04\x00\x01\x00\x02\x00"))
    tcp_s2c(send_rr_data(bytes([0xCE, 0x00])))
    # CIP Set_Attribute_Single -> write
    tcp_c2s(send_rr_data(cip(0x10, b"\x20\x02\x24\x01") + b"\xc4\x02\x01\x00"))
    tcp_s2c(send_rr_data(bytes([0x90, 0x00])))
    # CIP Reset -> reset
    tcp_c2s(send_rr_data(cip(0x05, b"\x20\x02\x24\x01")))
    tcp_s2c(send_rr_data(bytes([0x85, 0x00])))
    # CIP download-class services -> program
    tcp_c2s(send_rr_data(cip(0x54, b"\x20\x02\x24\x01")))
    tcp_s2c(send_rr_data(bytes([0xD4, 0x00])))
    tcp_c2s(send_rr_data(cip(0x55, b"\x20\x02\x24\x01") + b"\x00\x01\x04\x00\xbe\xef\xbe\xef"))
    tcp_s2c(send_rr_data(bytes([0xD5, 0x00])))
    tcp_s2c(b"", "FA")
    tcp_c2s(b"", "FA")
    # UDP 2222 ListIdentity request -> inventory
    udp = (Ether() / IP(src="192.168.20.40", dst="192.168.20.255")
           / UDP(sport=2222, dport=2222) / Raw(load=list_identity()))
    pkgs.append(udp)

    wrpcap(OUT, pkgs)
    print("wrote", OUT, len(pkgs), "packets")


if __name__ == "__main__":
    main()
