"""CODESYS V2/V3 runtime protocol parser (TCP 1200 / TCP 2455).

PLAN.md section 2.1 Tier 2: login -> inventory evidence; POU
download/create/delete -> CanProgram (the classic CODESYS primitive);
file read -> CanRead.

CODESYS V3 (TCP 2455) is parseable and documented via public research:
a 4-byte little-endian length header (or, on the block-driver variant,
the 0xE8170100 LE magic + 32-bit LE total length) wraps a service
HEADER_TAG: protocol_id (u16 LE, 0xCD55 plaintext), header_size (u16
LE, 16), service_group (u16 LE), service_id (u16 LE), session_id (u32
LE), service_length (u32 LE). Mapping follows the published component
table (CmpDevice=0x01, CmpApp=0x02, CmpFileTransfer=0x08,
CmpIecVarAccess=0x09):
  CmpDevice service 2 (AUTH) or 1 (device info) -> inventory (login)
  CmpApp service 5 (download) / 6 (online change) -> program
  CmpFileTransfer (any) -> read (conservative)
  CmpIecVarAccess service 3 (read) -> read; service 4 (write) -> write

CODESYS V2 (TCP 1200) has no public wire documentation of comparable
quality; per the tolerate-and-skip rule V2 frames produce no events in
v1 and the parser never raises on them.
"""

import struct

from purduehound.protocols import ProtocolEvent, register

_BLOCK_MAGIC = 0xE8170100  # CmpBlkDrvTcp frame magic, little-endian
_PROTO_ID_PLAIN = 0xCD55
_HEADER_TAG_LEN = 16
_REPLY_BIT = 0x8000

# service_group -> {service_id: (action, service)}
_V3_SERVICES = {
    0x01: {1: ("inventory", "device_info"),
           2: ("inventory", "login")},
    0x02: {5: ("program", "app_download"),
           6: ("program", "online_change")},
    0x08: {},  # CmpFileTransfer: any service id -> read
    0x09: {1: ("read", "var_subscribe"),
           3: ("read", "var_read"),
           4: ("write", "var_write")},
}


@register("codesys", [1200, 2455])
class Codesys:
    """Registry marker for the CODESYS parser; logic lives in parse_pdu."""


def _oriented(kwargs):
    if kwargs.get("direction") == "s2c":
        return (kwargs["dst_ip"], kwargs["src_ip"], kwargs["dst_mac"],
                kwargs["src_mac"], kwargs["dst_port"], kwargs["src_port"])
    return (kwargs["src_ip"], kwargs["dst_ip"], kwargs["src_mac"],
            kwargs["dst_mac"], kwargs["src_port"], kwargs["dst_port"])


def _event(kwargs, action, service, props):
    s_ip, d_ip, s_mac, d_mac, s_port, d_port = _oriented(kwargs)
    return ProtocolEvent(
        src_ip=s_ip, dst_ip=d_ip, src_mac=s_mac, dst_mac=d_mac,
        src_port=s_port, dst_port=d_port,
        proto="codesys", action=action, service=service,
        ts=kwargs["ts"], properties=dict(props),
    )


def _parse_v3_payload(payload: bytes, kwargs):
    """Classify a service message (HEADER_TAG + tags)."""
    if len(payload) < _HEADER_TAG_LEN:
        return []
    proto_id, hlen, sgroup, service, session, slen = struct.unpack_from(
        "<HHHHII", payload, 0)
    if proto_id != _PROTO_ID_PLAIN or hlen < _HEADER_TAG_LEN:
        return []
    is_reply = bool(sgroup & _REPLY_BIT)
    sgroup &= ~_REPLY_BIT
    table = _V3_SERVICES.get(sgroup)
    if table is None:
        return []
    if sgroup == 0x08:  # CmpFileTransfer: conservative read mapping
        action, service_name = "read", "file_transfer"
    else:
        mapped = table.get(service)
        if mapped is None:
            return []
        action, service_name = mapped
    props = {"codesys_service_group": sgroup, "codesys_service_id": service,
             "codesys_session": session, "codesys_reply": is_reply}
    return [_event(kwargs, action, service_name, props)]


def _parse_v3(data: bytes, kwargs):
    if len(data) < 8:
        return []
    magic, total = struct.unpack_from("<II", data, 0)
    if magic == _BLOCK_MAGIC:
        if total < 8 or total > len(data):
            return []
        return _parse_v3_payload(data[8:total], kwargs)
    # Plain 4-byte little-endian length header + service tags.
    ln = int.from_bytes(data[0:4], "little")
    if ln < _HEADER_TAG_LEN or 4 + ln > len(data):
        return []
    return _parse_v3_payload(data[4:4 + ln], kwargs)


def _parse_v2(data: bytes, kwargs):
    """CODESYS V2 wire format is undocumented; tolerate and skip."""
    return []


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one CODESYS V3 (2455) or V2 (1200) payload."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    if 2455 in (src_port, dst_port):
        return _parse_v3(data, kwargs)
    return _parse_v2(data, kwargs)
