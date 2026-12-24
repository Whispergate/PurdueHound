"""EtherNet/IP (ENIP) encapsulation and CIP parser (TCP/UDP 44818, 2222).

``parse_pdu`` receives a complete ENIP encapsulation packet (24-byte header
included; for TCP the pcap reassembler has already split the stream into
encapsulation packets). Classification per PLAN.md section 2.1:

- RegisterSession (0x0065) / ListIdentity (0x0063) -> inventory
- CIP service 0x4C / 0x4D (Read Tag)               -> read
- CIP service 0x10 / 0x4E / 0x4F (Write)           -> write
- CIP service 0x05 (Reset)                         -> reset
- CIP download-class services 0x54 / 0x55          -> program

Only client requests (c2s, response bit clear) produce events.
"""

from purduehound.protocols import ProtocolEvent, register

ENIP_HEADER_LEN = 24

COMMANDS = {
    0x0065: "RegisterSession",
    0x0066: "UnregisterSession",
    0x0063: "ListIdentity",
    0x0004: "ListServices",
    0x006F: "SendRRData",
    0x0072: "SendUnitData",
}

COMMAND_ACTIONS = {
    0x0065: "inventory",
    0x0063: "inventory",
}

# CIP service code -> (action, service); download-class codes are vendor
# (Logix) program-transfer services, mapped to program per PLAN.md 2.1.
CIP_SERVICES = {
    0x4C: ("read", "ReadTag"),
    0x4D: ("read", "ReadTagFragmented"),
    0x10: ("write", "SetAttributeSingle"),
    0x4E: ("write", "WriteTag"),
    0x4F: ("write", "WriteTagFragmented"),
    0x05: ("reset", "Reset"),
    0x54: ("program", "DownloadStart"),
    0x55: ("program", "DownloadSegment"),
}

CIP_DATA_ITEM_TYPES = (0x00B1, 0x00B2)  # unconnected / connected data items


@register("enip", (44818, 2222))
class EnipParser:
    """Registered EtherNet/IP parser class; pcap dispatch entry point."""

    name = "enip"
    ports = (44818, 2222)

    @staticmethod
    def pdu_len(data: bytes):
        """Total encapsulation packet length at data[0], for the pcap feeder."""
        if len(data) < 4:
            return None
        if int.from_bytes(data[0:2], "big") not in COMMANDS:
            raise ValueError("unknown ENIP command, not an encapsulation packet")
        return ENIP_HEADER_LEN + int.from_bytes(data[2:4], "big")

    @staticmethod
    def parse_pdu(data, **kwargs):
        """Delegate to the module-level parse_pdu."""
        return parse_pdu(data, **kwargs)


def _make_event(direction, action, service, ts, *, src_ip, dst_ip, src_mac,
                dst_mac, src_port, dst_port, properties):
    if direction == "s2c":
        src_ip, dst_ip = dst_ip, src_ip
        src_mac, dst_mac = dst_mac, src_mac
        src_port, dst_port = dst_port, src_port
    return ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port, proto="enip", action=action,
        service=service, ts=ts, properties=properties,
    )


def _cip_events(data, ts, **kw):
    """Extract CIP request events from SendRRData/SendUnitData body."""
    body = data[ENIP_HEADER_LEN:]
    if len(body) < 8:
        return []
    item_count = int.from_bytes(body[6:8], "big")
    off = 8
    events = []
    for _ in range(item_count):
        if off + 4 > len(body):
            break
        item_type = int.from_bytes(body[off:off + 2], "big")
        item_len = int.from_bytes(body[off + 2:off + 4], "big")
        off += 4
        if off + item_len > len(body):
            break
        if item_type in CIP_DATA_ITEM_TYPES:
            cip = body[off:off + item_len]
            if cip:
                service = cip[0]
                if not service & 0x80 and service in CIP_SERVICES:
                    action, service_name = CIP_SERVICES[service]
                    events.append(_make_event(
                        "c2s", action, service_name, ts, **kw,
                        properties={"cip_service": service}))
        off += item_len
    return events


def parse_pdu(data: bytes, *, src_ip, dst_ip, src_mac, dst_mac, src_port,
              dst_port, ts, direction) -> list:
    """Parse one ENIP encapsulation packet into ProtocolEvent objects."""
    if len(data) < ENIP_HEADER_LEN:
        return []
    command = int.from_bytes(data[0:2], "big")
    length = int.from_bytes(data[2:4], "big")
    if length + ENIP_HEADER_LEN > len(data):
        return []
    data = data[:ENIP_HEADER_LEN + length]
    kw = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
              src_port=src_port, dst_port=dst_port)

    if direction != "c2s":
        return []  # only client requests drive edge attribution

    if command in COMMAND_ACTIONS:
        return [_make_event(direction, COMMAND_ACTIONS[command],
                            COMMANDS.get(command, hex(command)), ts, **kw,
                            properties={"command": command})]
    if command in (0x006F, 0x0072):
        return _cip_events(data, ts, **kw)
    return []
