"""S7comm-plus protocol parser (TIA Portal / S7-1200 / S7-1500, TCP port 102).

Wire format (Wireshark moki-ics/s7commwireshark packet-s7comm_plus.c and the
BlackHat EU 2017 "The Spear To Break The Security Wall Of S7CommPlus" paper):

    0x72 | pdu_type (1) | data_len (2, BE) | opcode (1) | function (2, BE) | ...

Opcode 0x31 is a request, 0x32 a response, 0x33 a notification, 0x02 a
legacy V13 response. Only requests produce events. Real captures differ on
whether one or two reserved bytes sit between opcode and function (the
s7commplus Rust crate carries a u32 function field), so the function code is
located by scanning a few bytes after the opcode for a known code in both
u16 positions. Function codes follow the Wireshark dissector exactly:

- 0x04bb Explore, 0x0524 GetLink, 0x054c GetMultiVariables,
  0x0586 GetVarSubStreamed             -> read
- 0x04f2 SetVariable, 0x0542 SetMultiVariables -> write
- 0x04ca CreateObject, 0x04d4 DeleteObject     -> program
- 0x056b Invoke                       -> operate

CreateObject caveat: 0x04ca is both the download kickoff and the session
setup verb, so a plain TIA/WinCC connection that never downloads still
yields one program event. Documented limitation, not hidden.

The shared port-102 demuxer (tpkt.py) strips TPKT/COTP; parse_pdu receives
data starting at the 0x72 protocol id byte. Events are oriented client ->
device (s2c endpoints are swapped).
"""

from purduehound.protocols import ProtocolEvent, register

PROTOCOL_ID = 0x72
OPCODE_REQUEST = 0x31
OPCODE_RESPONSE = 0x32
PDUTYPE_KEEPALIVE = 0xFF

# Wireshark dissector function codes -> (action, service)
FUNCTIONS = {
    0x04BB: ("read", "Explore"),
    0x0524: ("read", "GetLink"),
    0x054C: ("read", "GetMultiVariables"),
    0x0586: ("read", "GetVarSubStreamed"),
    0x04F2: ("write", "SetVariable"),
    0x0542: ("write", "SetMultiVariables"),
    0x04CA: ("program", "CreateObject"),
    0x04D4: ("program", "DeleteObject"),
    0x056B: ("operate", "Invoke"),
}

# Byte offsets after the opcode byte where the u16 function code may sit.
_FUNC_OFFSETS = (1, 2, 3, 4)
# Positions where the opcode byte may sit after the 0x72 protocol id
# (header variants: 72|ver|len2|type|op... and 72|type|len2|op...).
_OPCODE_OFFSETS = (2, 3, 4, 5, 6)


@register("s7comm_plus", (102,))
class S7commPlusParser:
    """Registered s7comm-plus parser class; pcap dispatch entry point."""

    name = "s7comm_plus"
    ports = (102,)

    @staticmethod
    def parse_pdu(data, **kwargs):
        """Delegate to the module-level parse_pdu (expects post-COTP data)."""
        return parse_pdu(data, **kwargs)


def _make_event(direction, action, service, ts, *, src_ip, dst_ip, src_mac,
                dst_mac, src_port, dst_port, properties):
    if direction == "s2c":
        src_ip, dst_ip = dst_ip, src_ip
        src_mac, dst_mac = dst_mac, src_mac
        src_port, dst_port = dst_port, src_port
    return ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port, proto="s7comm_plus", action=action,
        service=service, ts=ts, properties=properties,
    )


def _find_function(data, op_pos):
    """Locate the function code after the opcode; None when absent."""
    for off in _FUNC_OFFSETS:
        pos = op_pos + off
        if pos + 2 <= len(data):
            func = int.from_bytes(data[pos:pos + 2], "big")
            if func in FUNCTIONS:
                return func
    return None


def parse_pdu(data: bytes, *, src_ip, dst_ip, src_mac, dst_mac, src_port,
              dst_port, ts, direction) -> list:
    """Parse one s7comm-plus PDU (after TPKT/COTP) into ProtocolEvent objects."""
    if len(data) < 6 or data[0] != PROTOCOL_ID:
        return []
    op_pos = None
    for pos in _OPCODE_OFFSETS:
        if pos < len(data) and data[pos] == OPCODE_REQUEST:
            op_pos = pos
            break
    if op_pos is None:
        return []  # response (0x32), notification, keepalive, or garbage
    func = _find_function(data, op_pos)
    if func is None:
        return []
    action, service = FUNCTIONS[func]
    if direction == "s2c":
        src_ip, dst_ip = dst_ip, src_ip
        src_mac, dst_mac = dst_mac, src_mac
        src_port, dst_port = dst_port, src_port
    return [ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port, proto="s7comm_plus",
        action=action, service=service, ts=ts,
        properties={"function": func},
    )]
