"""Generate iec104_pcap.pcap: IEC 60870-5-104 on TCP 2404.

Covers STARTDT/TESTFR (reach), interrogation (read), single command
(operate), setpoint (write), reset process, S-format tolerance and
malformed tolerance.

Rebuild with: python iec104_make.py
"""
import os

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "iec104_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.4.0.1", "10.4.0.2"
CLIENT_MAC, SERVER_MAC = "00:0c:29:ee:00:01", "00:0c:29:ee:00:02"
C_PORT, S_PORT = 5200, 2404


def apdu(ctrl: bytes, asdu: bytes = b"") -> bytes:
    body = ctrl + asdu
    return b"\x68" + (len(body)).to_bytes(1, "big") + body


STARTDT_ACT = apdu(b"\x07\x00\x07\x00")
TESTFR_ACT = apdu(b"\x43\x00\x43\x00")
S_FORMAT = apdu(b"\x01\x00\x03\x00")  # supervisory (bit0=1, bit1=0), no ASDU
# I-format ASDUs: type, VSQ, COT, common addr, info objects.
INTERROGATION = apdu(b"\x00\x00\x02\x00",
                     b"\x64\x01\x06\x00\x01\x00" + b"\x01\x00\x00\x00\x14")
SINGLE_CMD = apdu(b"\x04\x00\x06\x00",
                  b"\x2d\x01\x06\x00\x01\x00" + b"\x01\x00\x00\x00\x01\x00")
SETPOINT_SCALED = apdu(b"\x06\x00\x08\x00",
                       b"\x31\x01\x06\x00\x01\x00" + b"\x01\x00\x00\x00\x05\x01\x02\x03")
RESET_PROCESS = apdu(b"\x08\x00\x0a\x00",
                     b"\x6e\x01\x06\x00\x01\x00" + b"\x01\x00\x00\x00")
GARBAGE = b"\x68\x04\x99\x00\x99\x00\x00\x00"


def build():
    pkts = []
    t = 1700000400.0
    for payload in (STARTDT_ACT, TESTFR_ACT, INTERROGATION, SINGLE_CMD,
                    SETPOINT_SCALED, RESET_PROCESS, S_FORMAT, GARBAGE):
        t += 0.01
        p = Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) / \
            IP(src=CLIENT_IP, dst=SERVER_IP) / \
            TCP(sport=C_PORT, dport=S_PORT, flags="PA") / raw(payload)
        p.time = t
        pkts.append(p)
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
