"""BACnet/IP parser (UDP 47808): BVLC -> NPDU -> APDU confirmed services.

``parse_pdu`` receives a complete BACnet/IP message (BVLC header included).
Confirmed request APDUs are classified per PLAN.md section 2.1:

- service 12 ReadProperty               -> read
- service 15 WriteProperty              -> write
- service 16 DeviceCommunicationControl -> operate
- service 20 ReinitializeDevice         -> reset

Only client requests (c2s direction) produce events.
"""

from purduehound.protocols import ProtocolEvent, register

BVLC_TYPE = 0x81  # every BACnet/IP message starts with the BVLL type byte
BVLC_NPDU_FUNCTIONS = (0x09, 0x0A, 0x0B)  # functions followed by an NPDU
# (other BVLC functions are B/DT/FT control messages, no actionable APDU)

# APDU confirmed-request service choice -> (action, service)
SERVICES = {
    12: ("read", "ReadProperty"),
    15: ("write", "WriteProperty"),
    16: ("operate", "DeviceCommunicationControl"),
    20: ("reset", "ReinitializeDevice"),
}


@register("bacnet", (47808,))
class BacnetParser:
    """Registered BACnet/IP parser class; pcap dispatch entry point."""

    name = "bacnet"
    ports = (47808,)

    @staticmethod
    def parse_pdu(data, **kwargs):
        """Delegate to the module-level parse_pdu."""
        return parse_pdu(data, **kwargs)


def _npdu_offset(npdu: bytes):
    """Return the offset of the APDU inside the NPDU, skipping routing fields."""
    if len(npdu) < 2 or npdu[0] != 0x01:
        return None
    control = npdu[1]
    off = 2
    if control & 0x80:  # destination specifier: DNET(2) DLEN(1) [DADR] HOP(1)
        if len(npdu) < off + 3:
            return None
        dlen = npdu[off + 2]
        off += 3 + (dlen if dlen > 0 else 0) + 1  # +1 hop count
    if control & 0x40:  # source specifier: SNET(2) SLEN(1) [SADR]
        if len(npdu) < off + 3:
            return None
        slen = npdu[off + 2]
        off += 3 + slen
    return off


def parse_pdu(data: bytes, *, src_ip, dst_ip, src_mac, dst_mac, src_port,
              dst_port, ts, direction) -> list:
    """Parse one BACnet/IP message into ProtocolEvent objects."""
    if len(data) < 4 or data[0] != BVLC_TYPE:
        return []
    bvlc_func = data[1]
    if bvlc_func not in BVLC_NPDU_FUNCTIONS:
        return []
    blen = int.from_bytes(data[2:4], "big")
    if blen < 4 or blen > len(data):
        return []
    npdu = data[4:blen]
    off = _npdu_offset(npdu)
    if off is None:
        return []
    apdu = npdu[off:]
    if len(apdu) < 3:
        return []
    if apdu[0] >> 4 != 0x0:
        return []  # only confirmed requests carry actionable services
    if direction != "c2s":
        return []
    service = apdu[2]
    if service not in SERVICES:
        return []
    action, service_name = SERVICES[service]
    if direction == "s2c":
        src_ip, dst_ip = dst_ip, src_ip
        src_mac, dst_mac = dst_mac, src_mac
        src_port, dst_port = dst_port, src_port
    return [ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port, proto="bacnet", action=action,
        service=service_name, ts=ts,
        properties={"service_choice": service, "invoke_id": apdu[1]},
    )]
