"""Generate tests/fixtures/bacnet_pcap.pcap: synthetic BACnet/IP traffic.

BMS 192.168.40.5 -> controller 192.168.40.20 on UDP 47808, using BVLC
Original-Unicast-NPDU (0x04) frames with correct BVLC length fields.
"""

import os

from scapy.all import Ether, IP, Raw, UDP, wrpcap

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bacnet_pcap.pcap")

CLIENT = ("192.168.40.5", 47808)
SERVER = ("192.168.40.20", 47808)


def bvlc(npdu: bytes, func: int = 0x0A) -> bytes:
    """BVLL: type 0x81, function, 2-byte length of the whole message (4 + NPDU)."""
    return b"\x81" + bytes([func]) + (4 + len(npdu)).to_bytes(2, "big") + npdu


def npdu(apdu: bytes, control: int = 0x24) -> bytes:
    """Version 1 NPDU; control 0x24 = network layer message not present,
    expecting reply, normal priority."""
    return b"\x01" + bytes([control]) + apdu


def confirmed_request(invoke: int, service: int, args: bytes) -> bytes:
    """APDU type 0 (confirmed request), max-segments/max-resp nibble 0x5."""
    return bytes([0x05, invoke, service]) + args


def main():
    pkgs = []

    def send(apdu, invoke_ctrl=(0x0A, 0x24)):
        pkt = (Ether() / IP(src=CLIENT[0], dst=SERVER[0])
               / UDP(sport=CLIENT[1], dport=SERVER[1])
               / Raw(load=bvlc(npdu(apdu, invoke_ctrl[1]), invoke_ctrl[0])))
        pkgs.append(pkt)

    # ReadProperty: object analog-input 1, property 85 (present-value)
    send(confirmed_request(1, 12, b"\x0c\x02\x3f\xff\xff\x08\x19\x55\x3f\xff"))
    # WriteProperty: analog-output 1 present-value
    send(confirmed_request(2, 15, b"\x0c\x02\x3f\xff\xff\x0a\x19\x01\x3e\x44\x42\xc8\x00\x00\x3f\xff"))
    # DeviceCommunicationControl: 60 min, no password
    send(confirmed_request(3, 16, b"\x3e\x00\x00\x00\x3c\x00\x80\x00\x00"))
    # ReinitializeDevice: coldstart
    send(confirmed_request(4, 20, b"\x22\x01\x80\x00\x00"))

    # broadcast variant (Original-Broadcast-NPDU 0x0B) ReadProperty
    pkt = (Ether() / IP(src=CLIENT[0], dst="192.168.40.255")
           / UDP(sport=CLIENT[1], dport=SERVER[1])
           / Raw(load=bvlc(npdu(confirmed_request(5, 12, b"\x0c\x02\x3f\xff\xff\x08\x19\x55\x3f\xff")), 0x0B)))
    pkgs.append(pkt)

    wrpcap(OUT, pkgs)
    print("wrote", OUT, len(pkgs), "packets")


if __name__ == "__main__":
    main()
