"""Generate tests/fixtures/dnp3_pcap.pcap: synthetic DNP3 master traffic.

Master 192.168.30.5 -> RTU 192.168.30.20 on TCP 20000. Each application request
is carried in a complete FT12 link frame with valid CRC-16 per block.
"""

import os

from scapy.all import Ether, IP, Raw, TCP, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dnp3_pcap.pcap")

MASTER = ("192.168.30.5", 40000)
RTU = ("192.168.30.20", 20000)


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


def link_frame(ctrl: int, dst: int, src: int, user: bytes) -> bytes:
    """FT12 frame: 0564 LEN CTRL DST SRC CRC user-block(s) with CRCs."""
    head = bytes([5 + len(user), ctrl]) + dst.to_bytes(2, "big") + src.to_bytes(2, "big")
    frame = b"\x05\x64" + head + dnp3_crc(head)
    off = 0
    while off < len(user):
        block = user[off:off + 16]
        frame += block + dnp3_crc(block)
        off += 16
    return frame


def app_request(func: int, objs: bytes = b"", seq: int = 4) -> bytes:
    """Transport function byte + application control + function + objects."""
    return bytes([0xC0 | seq, 0xC0 | seq, func]) + objs


def main():
    pkgs = []
    cseq = [7000]
    sseq = [8000]

    def c2s(payload, flags="PA"):
        seg = (Ether() / IP(src=MASTER[0], dst=RTU[0])
               / TCP(sport=MASTER[1], dport=RTU[1], flags=flags,
                     seq=cseq[0], ack=sseq[0]) / Raw(load=payload))
        cseq[0] += len(payload)
        pkgs.append(seg)

    # handshake
    c2s(b"", "S")
    # integrity poll: Read (group 60 var 1, qty 6) -> read
    c2s(link_frame(0x44, 4, 3, app_request(0x01, b"\x3c\x01\x06", seq=4)))
    # Select (group 12 var 1) -> operate
    c2s(link_frame(0x44, 4, 3, app_request(0x03, b"\x0c\x01\x28\x01\x00\x00\x01\x00\x01", seq=5)))
    # Operate -> operate
    c2s(link_frame(0x44, 4, 3, app_request(0x04, b"\x0c\x01\x28\x01\x00\x00\x01\x00\x01", seq=6)))
    # DirectOperate -> operate
    c2s(link_frame(0x44, 4, 3, app_request(0x05, b"\x0c\x01\x28\x01\x00\x00\x01\x00\x01", seq=7)))
    # DirectOperateNoAck -> operate
    c2s(link_frame(0x44, 4, 3, app_request(0x06, b"\x0c\x01\x28\x01\x00\x00\x01\x00\x01", seq=0)))
    # Write (analog output) -> write
    c2s(link_frame(0x44, 4, 3, app_request(0x02, b"\x28\x02\x28\x01\x00\x00\x01\x00\xc8\x00", seq=1)))
    # Cold restart -> reset
    c2s(link_frame(0x44, 4, 3, app_request(0x13, b"", seq=2)))
    # Warm restart -> reset
    c2s(link_frame(0x44, 4, 3, app_request(0x14, b"", seq=3)))

    wrpcap(OUT, pkgs)
    print("wrote", OUT, len(pkgs), "packets")


if __name__ == "__main__":
    main()
