"""Phoenix Contact PCWorx protocol parser (TCP 1962).

PLAN.md section 2.1 Tier 2: program transfer -> CanProgram; known weak
or absent authentication. The public wire documentation covers only the
initial identification handshake (a 26-byte client identification
carrying 'IBETH01N0_M' and the fixed-offset device info response with
PLC type, firmware and model strings). Per the task this parser is
minimal and conservative: the identification handshake yields inventory
evidence; deeper program-transfer telegrams are not positively
identifiable from public docs and are tolerated (no events, no
exceptions).

Identification request signature: 01 01 <u16 length> ... where the
length equals the remaining bytes; response carries the same framing
plus device info strings.
"""

from purduehound.protocols import ProtocolEvent, register

_CLIENT_ID = b"IBETH01N0_M"


@register("pcworx", [1962])
class Pcworx:
    """Registry marker for the PCWorx parser; logic lives in parse_pdu."""


def _oriented(kwargs):
    if kwargs.get("direction") == "s2c":
        return (kwargs["dst_ip"], kwargs["src_ip"], kwargs["dst_mac"],
                kwargs["src_mac"], kwargs["dst_port"], kwargs["src_port"])
    return (kwargs["src_ip"], kwargs["dst_ip"], kwargs["src_mac"],
            kwargs["dst_mac"], kwargs["src_port"], kwargs["dst_port"])


def _looks_like_pcworx(data: bytes) -> bool:
    if len(data) < 6 or data[0] != 0x01 or data[1] != 0x01:
        return False
    declared = int.from_bytes(data[2:4], "big")
    # Tolerate trailing link-layer padding after the declared length.
    return 6 <= declared <= len(data) - 4


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one PCWorx payload; conservative, tolerate and skip unknown."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    if not _looks_like_pcworx(data) and _CLIENT_ID not in data:
        return []
    s_ip, d_ip, s_mac, d_mac, s_port, d_port = _oriented(kwargs)
    props = {}
    if _CLIENT_ID in data:
        props["pcworx_client_id"] = _CLIENT_ID.decode("ascii")
    # Device info strings on responses live at fixed offsets; extract the
    # first printable one when present (PLC type, e.g. 'ILC 151 ETH').
    if kwargs.get("direction") == "s2c" and len(data) > 30:
        chunk = data[30:66]
        text = chunk.split(b"\x00")[0]
        if text and all(32 <= b < 127 for b in text):
            props["plc_type"] = text.decode("ascii")
    return [ProtocolEvent(
        src_ip=s_ip, dst_ip=d_ip, src_mac=s_mac, dst_mac=d_mac,
        src_port=s_port, dst_port=d_port,
        proto="pcworx", action="inventory", service="identification",
        ts=kwargs["ts"], properties=props,
    )]
