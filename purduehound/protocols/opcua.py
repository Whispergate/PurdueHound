"""OPC UA binary protocol parser (TCP 4840).

``parse_pdu`` receives one complete OPC UA binary message: 3-byte message type,
chunk type 'F', u32 LE message size, then secure channel/token/sequence/request
headers, then the service NodeId. Classification per PLAN.md section 2.1:

- Read (631) / Browse (527) / BrowseNext (530) / HistoryRead (664) -> read
- Write (673)                                                      -> write
- Call (712)                                                       -> operate

HEL/OPN/CLO and TLS handshakes produce no events; pcap.py handles reach for
those sessions. Only client requests (c2s) produce events.
"""

import struct

from purduehound.protocols import ProtocolEvent, register

MSG_HEADER_LEN = 8

# Service node id (numeric, standard OPC UA) -> (action, service)
SERVICES = {
    631: ("read", "Read"),
    527: ("read", "Browse"),
    530: ("read", "BrowseNext"),
    664: ("read", "HistoryRead"),
    673: ("write", "Write"),
    712: ("operate", "Call"),
}


@register("opcua", (4840,))
class OpcUaParser:
    """Registered OPC UA parser class; pcap dispatch entry point."""

    name = "opcua"
    ports = (4840,)

    @staticmethod
    def pdu_len(data: bytes):
        """Total binary message length at data[0], for the pcap feeder."""
        if len(data) < 8:
            return None
        if data[0] == 0x16:
            raise ValueError("TLS handshake, not an OPC UA binary message")
        if data[0:3] not in (b"HEL", b"MSG", b"OPN", b"CLO", b"ROR", b"ERR"):
            raise ValueError("not an OPC UA binary message")
        size = struct.unpack("<I", data[4:8])[0]
        if size < 8:
            raise ValueError("OPC UA message size too small")
        return size

    @staticmethod
    def parse_pdu(data, **kwargs):
        """Delegate to the module-level parse_pdu."""
        return parse_pdu(data, **kwargs)


def parse_pdu(data: bytes, *, src_ip, dst_ip, src_mac, dst_mac, src_port,
              dst_port, ts, direction) -> list:
    """Parse one OPC UA binary message into ProtocolEvent objects."""
    if len(data) < MSG_HEADER_LEN:
        return []
    msg_type = data[0:3]
    if msg_type == b"\x16\x03" or data[0] == 0x16:
        return []  # TLS handshake: reach only, no service attribution
    if msg_type != b"MSG" or data[3:4] != b"F":
        return []
    size = struct.unpack("<I", data[4:8])[0]
    if size < 24 or size > len(data):
        return []
    body = data[24:size]  # channel(4) + token(4) + seq(4) + request id(4)
    if not body:
        return []
    encoding = body[0]
    try:
        if encoding == 0x00:  # TwoByte NodeId
            ident = body[1]
        elif encoding == 0x01:  # FourByte NodeId: nsbyte + UInt16 LE
            ident = struct.unpack("<H", body[2:4])[0]
        elif encoding == 0x02:  # Numeric NodeId: ns UInt16 LE + UInt32 LE
            ident = struct.unpack("<I", body[3:7])[0]
        else:
            return []
    except (IndexError, struct.error):
        return []
    if ident not in SERVICES:
        return []
    if direction != "c2s":
        return []
    action, service_name = SERVICES[ident]
    if direction == "s2c":
        src_ip, dst_ip = dst_ip, src_ip
        src_mac, dst_mac = dst_mac, src_mac
        src_port, dst_port = dst_port, src_port
    return [ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port, proto="opcua", action=action,
        service=service_name, ts=ts,
        properties={"node_id": ident},
    )]
