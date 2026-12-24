"""Generate fins_pcap.pcap: Omron FINS on TCP 9600 and UDP 9600.

Covers memory-area read/write, mode change (RUN), program transfer,
TCP handshake tolerance, an s2c response and UDP bare frames.

Rebuild with: python fins_make.py
"""
import os

from scapy.all import Ether, IP, TCP, UDP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fins_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.2.0.11", "10.2.0.12"
CLIENT_MAC, SERVER_MAC = "00:0c:29:dd:00:01", "00:0c:29:dd:00:02"
C_PORT, S_PORT = 5300, 9600

READ_TAIL = b"\x82\x00\x00\x00\x00\x02"          # D-word area D0, 2 words
WRITE_TAIL = b"\x82\x00\x00\x00\x00\x02\x11\x22"  # D0, 2 words, values
MODE_TAIL = b"\x00\x02\x00\x00"                  # remote RUN control data
PROG_TAIL = b"\x00\x01\x00\x01\x00\x00"          # program area/network args


def fins_frame(icf: int, mrc: int, src: int, tail: bytes) -> bytes:
    return bytes([icf, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
                  mrc, src]) + tail


def fins_tcp(frame: bytes, command: int = 2) -> bytes:
    ln = 4 + 4 + len(frame)
    return b"FINS" + ln.to_bytes(4, "big") + command.to_bytes(4, "big") + \
        b"\x00\x00\x00\x00" + frame


READ_REQ = fins_tcp(fins_frame(0x80, 0x01, 0x01, READ_TAIL))
READ_RESP = fins_tcp(fins_frame(0xC0, 0x01, 0x01, READ_TAIL + b"\x11\x22\x33\x44"))
WRITE_REQ = fins_tcp(fins_frame(0x80, 0x01, 0x02, WRITE_TAIL))
MODE_RUN = fins_tcp(fins_frame(0x80, 0x04, 0x01, MODE_TAIL))
PROG_TRANSFER = fins_tcp(fins_frame(0x80, 0x05, 0x01, PROG_TAIL))
HANDSHAKE = b"FINS" + (12).to_bytes(4, "big") + (3).to_bytes(4, "big")
UDP_READ = fins_frame(0x80, 0x01, 0x01, READ_TAIL)
UDP_GARBAGE = b"\x80\x00\x00\x00\x00\x00"  # GCT sanity byte wrong


def build():
    pkts = []
    t = 1700000300.0

    def eth(src, dst, l4):
        nonlocal t
        t += 0.01
        p = Ether(src=CLIENT_MAC if src == CLIENT_IP else SERVER_MAC,
                  dst=SERVER_MAC if dst == SERVER_IP else CLIENT_MAC,
                  type=0x0800) / IP(src=src, dst=dst) / l4
        p.time = t
        return p

    for payload in (READ_REQ, WRITE_REQ, MODE_RUN, PROG_TRANSFER, HANDSHAKE):
        pkts.append(eth(CLIENT_IP, SERVER_IP,
                        TCP(sport=C_PORT, dport=S_PORT, flags="PA") / raw(payload)))
    pkts.append(eth(SERVER_IP, CLIENT_IP,
                    TCP(sport=S_PORT, dport=C_PORT, flags="PA") / raw(READ_RESP)))
    pkts.append(eth(CLIENT_IP, SERVER_IP,
                    UDP(sport=C_PORT, dport=S_PORT) / raw(UDP_READ)))
    pkts.append(eth(CLIENT_IP, SERVER_IP,
                    UDP(sport=C_PORT, dport=S_PORT) / raw(UDP_GARBAGE)))
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
