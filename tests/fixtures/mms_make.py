"""Generate mms_pcap.pcap: IEC 61850 MMS services on TCP 102.

Covers the PLAN.md section 2.1 MMS edge extraction: GetNameList ->
inventory, Read -> read, Write -> write, fileOpen -> read, domain
download -> program, plus an s2c read response and a malformed PDU.

Rebuild with: python mms_make.py
"""
import os

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mms_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.1.0.3", "10.1.0.4"
CLIENT_MAC, SERVER_MAC = "00:0c:29:bb:00:01", "00:0c:29:bb:00:02"
C_PORT, S_PORT = 49300, 102


def mms_payload(service_tag: bytes, invoke: int = 1) -> bytes:
    """Session GDC + presentation PDV + confirmed-request PDU."""
    body = b"\x80\x01" + bytes([invoke]) + service_tag
    pdu = b"\xa8" + len(body).to_bytes(1, "big") + body
    pdv = b"\x03" + len(pdu).to_bytes(1, "big") + pdu
    return b"\x33\x02" + len(pdv).to_bytes(2, "big") + pdv


def mms_response(service_tag: bytes, invoke: int = 1) -> bytes:
    body = b"\x80\x01" + bytes([invoke]) + service_tag
    pdu = b"\xa9" + len(body).to_bytes(1, "big") + body
    pdv = b"\x03" + len(pdu).to_bytes(1, "big") + pdu
    return b"\x33\x02" + len(pdv).to_bytes(2, "big") + pdv


def tpkt(payload: bytes) -> bytes:
    total = 4 + 3 + len(payload)
    return b"\x03\x00" + total.to_bytes(2, "big") + b"\x02\xf0\x80" + payload


GET_NAME_LIST = mms_payload(b"\xa1\x00")
READ_REQ = mms_payload(b"\xa4\x00", invoke=2)
WRITE_REQ = mms_payload(b"\xa5\x00", invoke=3)
FILE_OPEN = mms_payload(b"\xbf\x48\x00", invoke=4)
DOMAIN_DOWNLOAD = mms_payload(b"\xbf\x2b\x00", invoke=5)
READ_RESP = mms_response(b"\xa4\x00", invoke=2)
MALFORMED = b"\x33\x02\x00\xff\x03\x07"  # truncated presentation PDV


def build():
    pkts = []
    t = 1700000100.0

    def tcp(src, dst, sport, dport, payload):
        nonlocal t
        t += 0.01
        p = Ether(src=CLIENT_MAC if src == CLIENT_IP else SERVER_MAC,
                  dst=SERVER_MAC if dst == SERVER_IP else CLIENT_MAC,
                  type=0x0800) / IP(src=src, dst=dst) / \
            TCP(sport=sport, dport=dport, flags="PA") / raw(payload)
        p.time = t
        return p

    for payload in (GET_NAME_LIST, READ_REQ, WRITE_REQ, FILE_OPEN,
                    DOMAIN_DOWNLOAD, MALFORMED):
        pkts.append(tcp(CLIENT_IP, SERVER_IP, C_PORT, S_PORT, tpkt(payload)))
    pkts.append(tcp(SERVER_IP, CLIENT_IP, S_PORT, C_PORT, tpkt(READ_RESP)))
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
