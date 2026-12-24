"""Generate tests/fixtures/opcua_pcap.pcap: synthetic OPC UA binary traffic.

Client 192.168.50.9 -> server 192.168.50.30 on TCP 4840: HEL handshake, MSG
chunks carrying Read/Write/Call service requests (numeric NodeIds, LE encoding),
an unmapped service, and one TLS ClientHello that must yield no events.
"""

import os
import struct

from scapy.all import Ether, IP, Raw, TCP, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "opcua_pcap.pcap")

CLIENT = ("192.168.50.9", 50000)
SERVER = ("192.168.50.30", 4840)


def hel() -> bytes:
    body = struct.pack("<IIIII", 0, 8192, 8192, 0, 0)
    return b"HELF" + struct.pack("<I", 8 + len(body)) + body


def msg(service_body: bytes, seq: int, req_id: int = 1) -> bytes:
    """MSGF chunk: secure channel id, token id, sequence, request id, body."""
    payload = (struct.pack("<I", 1) + struct.pack("<I", 1)
               + struct.pack("<I", seq) + struct.pack("<I", req_id) + service_body)
    return b"MSGF" + struct.pack("<I", 8 + len(payload)) + payload


def four_byte_node_id(ident: int) -> bytes:
    """FourByte NodeId: encoding 0x01, ns 0x00, UInt16 LE identifier."""
    return b"\x01\x00" + struct.pack("<H", ident)


def numeric_node_id(ident: int) -> bytes:
    """Numeric NodeId: encoding 0x02, ns UInt16 LE, UInt32 LE identifier."""
    return b"\x02" + struct.pack("<H", 2) + struct.pack("<I", ident)


def tls_client_hello() -> bytes:
    return (b"\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03"
            + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01\x01\x00")


def main():
    pkgs = []
    cseq = [9000]
    sseq = [10000]

    def c2s(payload, flags="PA"):
        seg = (Ether() / IP(src=CLIENT[0], dst=SERVER[0])
               / TCP(sport=CLIENT[1], dport=SERVER[1], flags=flags,
                     seq=cseq[0], ack=sseq[0]) / Raw(load=payload))
        cseq[0] += len(payload)
        pkgs.append(seg)

    c2s(b"", "S")
    c2s(hel())
    # Read (631), FourByte node id
    c2s(msg(four_byte_node_id(631) + b"\x00\x00\x00\x00" + b"\x00\x00", 100))
    # Browse (527)
    c2s(msg(four_byte_node_id(527) + b"\x00\x00\x00\x00\x00\x00\x00\x00", 101))
    # Write (673), numeric node id encoding
    c2s(msg(numeric_node_id(673) + b"\x00\x00\x00\x00", 102))
    # Call (712)
    c2s(msg(four_byte_node_id(712) + b"\x00\x00\x00\x00\x00\x00", 103))
    # unmapped service (CreateSession 461) -> no event
    c2s(msg(four_byte_node_id(461) + b"\x00\x00\x00\x00", 104))
    # TLS ClientHello -> no events (reach handled by pcap.py)
    c2s(tls_client_hello())

    wrpcap(OUT, pkgs)
    print("wrote", OUT, len(pkgs), "packets")


if __name__ == "__main__":
    main()
