"""Generate profinet_pcap.pcap: PROFINET DCP (EtherType 0x8892, raw L2)
and RPC acyclic read/write (UDP 34964).

Covers DCP Identify (inventory + NameOfStation), DCP Set (write),
DCP Reset-to-factory (reset), RPC acyclic opnum 3 (read) and 4
(write), and tolerance for non-PROFINET frames.

Rebuild with: python profinet_make.py
"""
import os

from scapy.all import Ether, IP, UDP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "profinet_pcap.pcap")
CLIENT_MAC, SERVER_MAC = "00:1e:cf:11:22:33", "00:0e:8c:44:55:66"
CLIENT_IP, SERVER_IP = "10.3.0.1", "10.3.0.2"
C_PORT, S_PORT = 50000, 34964


def dcp_block(option: int, sub: int, value: bytes) -> bytes:
    pad = (-len(value)) % 2
    v = value + b"\x00" * pad
    return bytes([option, sub]) + (2 + len(v)).to_bytes(2, "big") + b"\x00\x00" + v


def dcp_frame(service_id: int, service_type: int, blocks: bytes) -> bytes:
    return (b"\xfe\xfe" + bytes([service_id, service_type]) +
            (0x0001).to_bytes(4, "big") + b"\x00\x00" +
            len(blocks).to_bytes(2, "big") + blocks)


DCP_IDENTIFY = dcp_frame(0x05, 0x04, dcp_block(0x02, 0x03, b"plc-line-1"))
DCP_SET_NAME = dcp_frame(0x04, 0x04, dcp_block(0x02, 0x03, b"renamed-plc"))
DCP_RESET_FACTORY = dcp_frame(0x04, 0x04, dcp_block(0x02, 0x06, b"\x00\x01"))
NOT_PROFINET = b"\x00\x01\x02\x03"


def rta_rpc(opnum: int) -> bytes:
    """PN-RTA request wrapping a DCOM/NDR RPC header with the given opnum."""
    rta = b"\x05\x00\x02\x00\x00\x00\x00\x12\x00\x00\x00\x02"
    rpc = b"\x05\x00\x00\x20" + b"\x10\x00\x00\x00" + b"\x00\x00\x00\x00\x00\x00"
    rpc += b"\x11" * 16 + b"\x22" * 16 + b"\x33" * 16
    rpc += opnum.to_bytes(2, "big")
    return rta + rpc


RPC_READ = rta_rpc(0x0003)   # CRead
RPC_WRITE = rta_rpc(0x0004)  # CWrite
RPC_CONTROL = rta_rpc(0x0005)  # CControl -> reach


def build():
    pkts = []
    t = 1700000500.0

    def stamp(p):
        nonlocal t
        t += 0.01
        p.time = t
        return p

    # DCP over raw Ethernet (no IP).
    for payload in (DCP_IDENTIFY, DCP_SET_NAME, DCP_RESET_FACTORY):
        pkts.append(stamp(Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x8892) /
                          raw(payload)))
    pkts.append(stamp(Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) /
                      IP(src=CLIENT_IP, dst=SERVER_IP) /
                      UDP(sport=1234, dport=5678) / raw(NOT_PROFINET)))
    # RPC acyclic over UDP 34964.
    for payload in (RPC_READ, RPC_WRITE, RPC_CONTROL):
        pkts.append(stamp(Ether(src=CLIENT_MAC, dst=SERVER_MAC, type=0x0800) /
                          IP(src=CLIENT_IP, dst=SERVER_IP) /
                          UDP(sport=C_PORT, dport=S_PORT) / raw(payload)))
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
