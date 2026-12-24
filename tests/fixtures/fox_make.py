"""Generate fox_pcap.pcap: Niagara Fox on TCP 1911.

Covers hello (inventory), read (read), write (write), invoke (operate),
a non-Fox payload and a TLS-record-looking binary payload (no events).

Rebuild with: python fox_make.py
"""
import os

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fox_pcap.pcap")
CLIENT_IP, SERVER_IP = "10.7.0.1", "10.7.0.2"
CLIENT_MAC, SERVER_MAC = "00:0c:29:30:40:01", "00:0c:29:30:40:02"
C_PORT, S_PORT = 5600, 1911

HELLO = b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n"
READ = b"fox a 2 5 -1 fox read\n{\ncurry=s:s:0\ndis=s:config:Station\n};;\n"
WRITE = b"fox a 3 6 -1 fox write\n{\ncurry=s:s:0\nsetVal=b:true\n};;\n"
INVOKE = b"fox a 4 7 -1 fox invoke\n{\ntarget=s:drivers\n};;\n"
NOT_FOX = b"HTTP/1.1 200 OK\r\n\r\n"
TLS_BYTES = b"\x16\x03\x01\x00\x80\x01\x00\x7c"


def build():
    pkts = []
    t = 1700000900.0
    for payload in (HELLO, READ, WRITE, INVOKE, NOT_FOX, TLS_BYTES):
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
