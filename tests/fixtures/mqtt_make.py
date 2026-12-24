"""Generate mqtt_pcap.pcap: MQTT 3.1.1 on TCP 1883.

Covers CONNECT (inventory with client id), SUBSCRIBE (read with topic),
PUBLISH (write with topic), two frames concatenated in one segment,
and malformed varint tolerance.

Rebuild with: python mqtt_make.py
"""
import os

from scapy.all import Ether, IP, TCP, raw, wrpcap

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mqtt_pcap.pcap")
CLIENT_IP, BROKER_IP = "10.8.0.1", "10.8.0.2"
CLIENT_MAC, BROKER_MAC = "00:0c:29:50:60:01", "00:0c:29:50:60:02"
C_PORT, S_PORT = 5700, 1883


def _u16(val: int) -> bytes:
    return val.to_bytes(2, "big")


CONNECT = b"\x10\x11" + _u16(4) + b"MQTT" + b"\x04\x02" + _u16(60) + _u16(5) + b"dev01"
SUBSCRIBE = b"\x82\x11" + _u16(1) + _u16(12) + b"plant/+/temp" + b"\x01"
PUBLISH = b"\x30\x12" + _u16(14) + b"plant/pump/cmd" + b"ON"
# Two frames in one TCP segment: CONNECT + PUBLISH.
CONNECTED_BATCH = CONNECT + PUBLISH
GARBAGE = b"\x30\xff\xff\xff\xff\xff"  # unterminated varint


def build():
    pkts = []
    t = 1700001000.0
    for payload in (CONNECT, SUBSCRIBE, PUBLISH, CONNECTED_BATCH, GARBAGE):
        t += 0.01
        p = Ether(src=CLIENT_MAC, dst=BROKER_MAC, type=0x0800) / \
            IP(src=CLIENT_IP, dst=BROKER_IP) / \
            TCP(sport=C_PORT, dport=S_PORT, flags="PA") / raw(payload)
        p.time = t
        pkts.append(p)
    return pkts


if __name__ == "__main__":
    wrpcap(FIXTURE, build())
    print("wrote", FIXTURE)
