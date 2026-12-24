"""Generate pcworx_pcap.pcap: Phoenix Contact PCWorx on TCP 1962.

Covers the identification request ('IBETH01N0_M' client id -> inventory
evidence) and a device info response (PLC type string at the documented
offset), plus garbage tolerance. Program-transfer telegrams are not
positively identifiable from public docs and are conservatively
skipped, so no fixture carries one.

Rebuild with: python pcworx_make.py
"""
import os

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pcworx_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.6.0.1", "10.6.0.2"
CLIENT_MAC, SERVER_MAC = "00:0c:29:10:20:01", "00:0c:29:10:20:02"
C_PORT, S_PORT = 5500, 1962


def identification_request() -> bytes:
    return bytes([0x01, 0x01]) + (26).to_bytes(2, "big") + b"\x00\x00\x00\x00" \
        + bytes([0x78, 0x80, 0x00, 0x03]) + (12).to_bytes(2, "big") \
        + b"IBETH01N0_M\x00"


def identification_response() -> bytes:
    buf = bytearray(92)
    buf[0:2] = b"\x01\x01"
    buf[2:4] = (88).to_bytes(2, "big")
    buf[30:42] = b"ILC 151 ETH\x00"
    buf[66:70] = b"4.60\x00"
    return bytes(buf)


REQ = identification_request()
RESP = identification_response()
GARBAGE = b"\x99\x99\x99\x99"


def build():
    pkts = []
    t = 1700000800.0

    def stamp(p):
        nonlocal t
        t += 0.01
        p.time = t
        return p

    pkts.append(stamp(Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) /
                      IP(src=CLIENT_IP, dst=SERVER_IP) /
                      TCP(sport=C_PORT, dport=S_PORT, flags="PA") / raw(REQ)))
    pkts.append(stamp(Ether(src=SERVER_MAC, dst=CLIENT_MAC, type=0x0800) /
                      IP(src=SERVER_IP, dst=CLIENT_IP) /
                      TCP(sport=S_PORT, dport=C_PORT, flags="PA") / raw(RESP)))
    pkts.append(stamp(Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) /
                      IP(src=CLIENT_IP, dst=SERVER_IP) /
                      TCP(sport=C_PORT, dport=S_PORT, flags="PA") / raw(GARBAGE)))
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
