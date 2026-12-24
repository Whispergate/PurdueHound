"""Generate codesys_pcap.pcap: CODESYS V3 on TCP 2455 and V2 on TCP 1200.

Covers the documented V3 services: CmpDevice login/device info
(inventory), CmpApp download and online change (program),
CmpFileTransfer (read), CmpIecVarAccess read/write, the 0x8000 reply
bit, the CmpBlkDrvTcp block-driver framing variant, and tolerance for
undocumented V2 frames and garbage.

Rebuild with: python codesys_make.py
"""
import os
import struct

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "codesys_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.5.0.1", "10.5.0.2"
CLIENT_MAC, SERVER_MAC = "00:0c:29:ff:00:01", "00:0c:29:ff:00:02"
C_PORT, S_PORT = 5400, 2455
V2_PORT = 1200

TLV = b"\x01\x00"


def header_tag(sgroup: int, service: int, reply: bool = False,
               session: int = 0) -> bytes:
    sg = sgroup | (0x8000 if reply else 0)
    return struct.pack("<HHHHII", 0xCD55, 16, sg, service, session, len(TLV))


def v3_plain(sgroup: int, service: int, reply: bool = False) -> bytes:
    payload = header_tag(sgroup, service, reply) + b"\x00\x00\x00\x00" + TLV
    return len(payload).to_bytes(4, "little") + payload


def v3_block(sgroup: int, service: int) -> bytes:
    """CmpBlkDrvTcp variant: 0xE8170100 LE magic + 32-bit LE total length."""
    payload = header_tag(sgroup, service) + b"\x00\x00\x00\x00" + TLV
    total = 8 + len(payload)
    return struct.pack("<II", 0xE8170100, total) + payload


V3_LOGIN = v3_plain(0x01, 2)
V3_LOGIN_REPLY = v3_plain(0x01, 2, reply=True)
V3_DEVICE_INFO = v3_plain(0x01, 1)
V3_DOWNLOAD = v3_plain(0x02, 5)
V3_ONLINE_CHANGE = v3_plain(0x02, 6)
V3_FILE_TRANSFER = v3_plain(0x08, 1)
V3_VAR_WRITE = v3_plain(0x09, 4)
V3_BLOCK = v3_block(0x01, 2)
V2_UNDOCUMENTED = b"\x02\x03\x00\x10\x00\x00\x00\x00\x01\x02\x03\x04"
GARBAGE = b"\x00\x00\x00\x05\x99\x99"


def build():
    pkts = []
    t = 1700000700.0
    payloads = [(V3_LOGIN, S_PORT), (V3_LOGIN_REPLY, S_PORT),
                (V3_DEVICE_INFO, S_PORT), (V3_DOWNLOAD, S_PORT),
                (V3_ONLINE_CHANGE, S_PORT), (V3_FILE_TRANSFER, S_PORT),
                (V3_VAR_WRITE, S_PORT), (V3_BLOCK, S_PORT),
                (V2_UNDOCUMENTED, V2_PORT), (GARBAGE, S_PORT)]
    for payload, dport in payloads:
        t += 0.01
        p = Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) / \
            IP(src=CLIENT_IP, dst=SERVER_IP) / \
            TCP(sport=C_PORT, dport=dport, flags="PA") / raw(payload)
        p.time = t
        pkts.append(p)
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
