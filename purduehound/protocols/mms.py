"""IEC 61850 MMS (ISO 9506) parser for TCP 102, demuxed via tpkt.py.

PLAN.md section 2.1 Tier 2: GetNameList -> inventory; Read -> CanRead;
Write -> CanWrite; file services -> CanRead (file write/delete ->
CanWrite, conservatively); domain upload/download -> CanProgram;
DeleteDomain -> CanReset.

The parser accepts either the payload after COTP (as handed over by the
tpkt demuxer) or a full TPKT+COTP blob (defensive: some dispatchers send
port-102 traffic straight here). It peels the ISO 8327 session header
and the ISO 8823 presentation PDV, then reads the MMS PDU CHOICE tag and
the confirmed-service tag. Unknown service tags are tolerated and
skipped; malformed bytes never raise.

Mapping notes:
- Confirmed-RequestPDU and Confirmed-ResponsePDU map to the same action:
  a response still proves the requester exercised the service. Event
  endpoints are oriented client -> device using the direction argument.
- Initiate PDUs (session setup) produce inventory evidence only.
- Service tags 31+ (file services 72-79, domain services 43-54) use
  multi-byte BER tags (0xBF <id> constructed / 0x9F <id> primitive).
"""

from purduehound.protocols import ProtocolEvent, register

# MMS PDU CHOICE tags (context, constructed).
_PDU_CONFIRMED_REQUEST = 0xA8
_PDU_CONFIRMED_RESPONSE = 0xA9
_PDU_CONFIRMED_ERROR = 0xAA
_PDU_UNCONFIRMED = 0xAB
_PDU_INITIATE_REQUEST = 0xAD
_PDU_INITIATE_RESPONSE = 0xAE
_MMS_PDU_TAGS = frozenset({_PDU_CONFIRMED_REQUEST, _PDU_CONFIRMED_RESPONSE,
                           _PDU_CONFIRMED_ERROR, _PDU_UNCONFIRMED,
                           _PDU_INITIATE_REQUEST, _PDU_INITIATE_RESPONSE})

# Single-byte confirmed-service tags (tag numbers 0-30, constructed).
_SERVICE_NAMES = {
    0xA0: "information_report",
    0xA1: "get_name_list",
    0xA2: "identify",
    0xA4: "read",
    0xA5: "write",
}
_SERVICE_ACTIONS = {
    0xA0: "read",        # unsolicited InformationReport from the device
    0xA1: "inventory",
    0xA2: "inventory",
    0xA4: "read",
    0xA5: "write",
}

# Multi-byte service tags (tag number > 30): 0xBF <id> / 0x9F <id>.
_FILE_READ = {72, 73, 78, 79}      # fileOpen, fileRead, fileDirectory, obtainFile
_FILE_WRITE = {74, 77}             # fileWrite, fileDelete
_DOMAIN_PROGRAM = set(range(43, 53))  # download/upload sequences, load/store domain
_DOMAIN_RESET = {53}               # deleteDomain
_DOMAIN_INVENTORY = {54}           # getDomainAttributes


@register("mms", [102])
class Mms:
    """Registry marker for the MMS parser; logic lives in parse_pdu."""


def _ber_len(data: bytes, off: int):
    """Read a BER length at off. Returns (length, next_off) or (None, off)."""
    if off >= len(data):
        return None, off
    b = data[off]
    if b < 0x80:
        return b, off + 1
    n = b & 0x7F
    if n == 0 or n > 4 or off + 1 + n > len(data):
        return None, off
    val = int.from_bytes(data[off + 1:off + 1 + n], "big")
    return val, off + 1 + n


def _oriented(kwargs):
    """Orient event endpoints client -> device based on direction."""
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
        proto="mms", action=action, service=service,
        ts=kwargs["ts"], properties=dict(props),
    )


def _strip_tpkt_cotp(data: bytes):
    """Strip one TPKT record and the COTP header if present."""
    if len(data) >= 4 and data[0] == 0x03 and data[1] == 0x00:
        total = int.from_bytes(data[2:4], "big")
        data = data[4:total] if total >= 4 else data[4:]
    if data:
        li = data[0]
        if 2 <= li and 1 + li <= len(data) and (data[1] & 0xF0) in (0xF0, 0xE0, 0xD0, 0x80):
            data = data[1 + li:]
    return data


def _peel_transport(data: bytes):
    """Peel session/presentation headers until an MMS PDU tag is visible.

    Returns the MMS PDU bytes or b'' when the stack cannot be peeled.
    Accepts both ISO 8327 length encodings: a plain 1-byte length and the
    extended form (0x33 0x02 <16-bit length>) seen on real MMS traffic.
    """
    for _ in range(4):  # at most session + presentation layers to peel
        if not data:
            return b""
        if data[0] in _MMS_PDU_TAGS:
            return data
        tag = data[0]
        if tag == 0x33 and len(data) >= 4 and data[1] == 0x02:
            # Extended session length: 0x33 0x02 <length hi> <length lo>.
            ln = int.from_bytes(data[2:4], "big")
            data = data[4:4 + ln] if ln else b""
            continue
        if tag == 0x03 and len(data) >= 2 and data[1] < 0x80:
            # Presentation data PDV: context id 0x03 + short-form length.
            ln = data[1]
            data = data[2:2 + ln] if ln else b""
            continue
        if tag in (0x01, 0x0D, 0x13, 0x19, 0x1D, 0x21, 0x23, 0x2D, 0x31):
            # Other session SPDUs: try plain 1-byte length peel.
            ln = data[1]
            data = data[2:2 + ln] if ln else b""
            continue
        return b""  # unknown layer; not positively MMS
    return b""


def _parse_service(pdu: bytes, kwargs):
    """Parse the invokeID + service CHOICE of a confirmed request/response."""
    off = 0
    n = len(pdu)
    # Invoke ID: context primitive tag 0x80-0x83 with an integer value.
    if off < n and 0x80 <= pdu[off] <= 0x83:
        ln, off = _ber_len(pdu, off + 1)
        if ln is None:
            return []
        off += ln
    if off >= n:
        return []
    # Service tag: single byte 0xA0-0xBE, or multi-byte 0xBF/0x9F <id>.
    tag = pdu[off]
    props = {}
    if tag in _SERVICE_ACTIONS:
        service = _SERVICE_NAMES[tag]
        action = _SERVICE_ACTIONS[tag]
    elif tag in (0xBF, 0x9F) and off + 1 < n:
        svc_id = pdu[off + 1]
        if svc_id in _FILE_READ:
            service, action = "file_service", "read"
        elif svc_id in _FILE_WRITE:
            service, action = "file_service", "write"
        elif svc_id in _DOMAIN_PROGRAM:
            service, action = "domain_transfer", "program"
        elif svc_id in _DOMAIN_RESET:
            service, action = "delete_domain", "reset"
        elif svc_id in _DOMAIN_INVENTORY:
            service, action = "get_domain_attributes", "inventory"
        else:
            return []
        props["mms_service_id"] = svc_id
    else:
        return []  # unknown service: tolerate and skip
    props["mms_pdu"] = "confirmed_response" if tag >= 0xA0 and kwargs.get(
        "_is_response") else "confirmed_request"
    return [_event(kwargs, action, service, props)]


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one MMS PDU (post-COTP payload or full TPKT+COTP blob)."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    pdu = _peel_transport(_strip_tpkt_cotp(data))
    if not pdu or pdu[0] not in _MMS_PDU_TAGS:
        return []
    tag = pdu[0]
    ln, off = _ber_len(pdu, 1)
    if ln is None:
        return []
    body = pdu[off:off + ln] if ln else pdu[off:]
    if tag in (_PDU_INITIATE_REQUEST, _PDU_INITIATE_RESPONSE):
        return [_event(kwargs, "inventory", "initiate", {})]
    if tag in (_PDU_CONFIRMED_REQUEST, _PDU_CONFIRMED_RESPONSE):
        kwargs["_is_response"] = tag == _PDU_CONFIRMED_RESPONSE
        return _parse_service(body, kwargs)
    if tag == _PDU_UNCONFIRMED:
        # InformationReport: [0] IMPLICIT -> tag 0xA0.
        if body and body[0] == 0xA0:
            return [_event(kwargs, "read", "information_report", {})]
        return []
    return []  # confirmed-error and unknown PDU types: tolerate
