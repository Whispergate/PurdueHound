"""Generate melsec_pcap.pcap: MELSEC MC protocol 3E/4E frames on TCP 5006.

Covers batch read, 4E batch write, remote RUN/STOP, an s2c read
response and malformed tolerance.

Rebuild with: python melsec_make.py
"""
import os

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "melsec_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.2.0.1", "10.2.0.2"
CLIENT_MAC, SERVER_MAC = "00:0c:29:cc:00:01", "00:0c:29:cc:00:02"
C_PORT, S_PORT = 5100, 5006

READ_TAIL = b"\x00\x00\x00\xa8\x00\x0a"      # device D0, 10 points
WRITE_TAIL = b"\x00\x00\x00\xa8\x00\x02\x11\x22"
RUN_TAIL = b"\x00\x01\x00\x00"              # remote RUN, clear mode
STOP_TAIL = b"\x00\x01\x00\x00"             # remote STOP


def frame3e(serial: bytes, cmd: int, sub: int, tail: bytes) -> bytes:
    head = serial + b"\x00\xff\x03\xff\x00"  # net, pc, module IO, station
    dl = 2 + 2 + 2 + len(tail)  # timer + command + subcommand + tail
    return head + dl.to_bytes(2, "big") + b"\x00\x10" + \
        cmd.to_bytes(2, "big") + sub.to_bytes(2, "big") + tail


def frame4e(serial: bytes, cmd: int, sub: int, tail: bytes) -> bytes:
    head = serial + b"\x00\xff\x03\xff\x00"
    dl = 2 + 2 + 2 + len(tail)
    return head + dl.to_bytes(2, "big") + b"\x00\x10" + \
        cmd.to_bytes(2, "big") + sub.to_bytes(2, "big") + tail


READ_REQ = frame3e(b"\x00\x01", 0x0401, 0x0000, READ_TAIL)
READ_RESP = frame3e(b"\x00\x01", 0x0401, 0x0000, READ_TAIL + b"\x11\x22")
WRITE_REQ = frame4e(b"\x00\x00\x00\x02", 0x1401, 0x0000, WRITE_TAIL)
REMOTE_RUN = frame3e(b"\x00\x03", 0x1001, 0x0000, RUN_TAIL)
REMOTE_STOP = frame3e(b"\x00\x04", 0x1002, 0x0000, STOP_TAIL)
GARBAGE = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe\x01\x02\x03\x04"


def build():
    pkts = []
    t = 1700000200.0

    def tcp(src, dst, sport, dport, payload):
        nonlocal t
        t += 0.01
        p = Ether(src=CLIENT_MAC if src == CLIENT_IP else SERVER_MAC,
                  dst=SERVER_MAC if dst == SERVER_IP else CLIENT_MAC,
                  type=0x0800) / IP(src=src, dst=dst) / \
            TCP(sport=sport, dport=dport, flags="PA") / raw(payload)
        p.time = t
        return p

    for payload in (READ_REQ, WRITE_REQ, REMOTE_RUN, REMOTE_STOP, GARBAGE):
        pkts.append(tcp(CLIENT_IP, SERVER_IP, C_PORT, S_PORT, payload))
    pkts.append(tcp(SERVER_IP, CLIENT_IP, S_PORT, C_PORT, READ_RESP))
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
