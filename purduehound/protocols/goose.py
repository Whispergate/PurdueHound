"""IEC 61850 GOOSE parser (raw layer 2, EtherType 0x88b8).

PLAN.md section 2.1 Tier 2 and open decisions: GOOSE publishes state,
not commands; a trip GOOSE is operate-like but publisher->subscriber
CanOperate overstates intent for pure status publication. v1 therefore
emits the edge with properties['goose_control'] set True only when the
gocbRef/datSet/goID names suggest a command/trip dataset (keywords:
trip, ctl, cmd, command, interlock, protect, blk), else False.

This parser receives RAW ETHERNET FRAMES: call parse_pdu with the raw
frame bytes and src_port/dst_port 0. GOOSE has no IP: src_ip/dst_ip are
None and nodes key on the MAC addresses (PLAN.md section 9). A
publisher -> subscriber operate event is emitted per GOOSE PDU.
"""

from purduehound.protocols import ProtocolEvent, register

_ETHERTYPE_GOOSE = 0x88B8
# GOOSE header: flags1(1) flags2(1) length1(2) length2(2) length3(3)
# reserved(4) = 13 bytes, then BER-tagged TLVs.
_HEADER_LEN = 13

_CONTROL_KEYWORDS = ("trip", "ctl", "cmd", "command", "interlock",
                     "protect", "blk")

# TLV tags of interest inside the GOOSE PDU.
_TAG_GOCB_REF = 0x80
_TAG_DAT_SET = 0x82
_TAG_GO_ID = 0x83


@register("goose", [])
class Goose:
    """Registry marker for the GOOSE parser; logic lives in parse_pdu."""


def _ber_len(data: bytes, off: int):
    """Read a BER length. Returns (length, next_off) or (None, off)."""
    if off >= len(data):
        return None, off
    b = data[off]
    if b < 0x80:
        return b, off + 1
    n = b & 0x7F
    if n == 0 or off + 1 + n > len(data):
        return None, off
    return int.from_bytes(data[off + 1:off + 1 + n], "big"), off + 1 + n


def _is_control(dataset_names: str) -> bool:
    lowered = dataset_names.lower()
    return any(k in lowered for k in _CONTROL_KEYWORDS)


def _parse_goose_pdu(pdu: bytes, kwargs):
    if len(pdu) < _HEADER_LEN:
        return []
    off = _HEADER_LEN
    strings = {"gocb_ref": None, "dat_set": None, "go_id": None}
    props = {}
    while off + 2 <= len(pdu):
        tag = pdu[off]
        ln, next_off = _ber_len(pdu, off + 1)
        if ln is None:
            break
        value = pdu[next_off:next_off + ln]
        if tag == _TAG_GOCB_REF:
            strings["gocb_ref"] = value.decode("ascii", "replace")
        elif tag == _TAG_DAT_SET:
            strings["dat_set"] = value.decode("ascii", "replace")
        elif tag == _TAG_GO_ID:
            strings["go_id"] = value.decode("ascii", "replace")
        elif tag == 0x85 and len(value) >= 4:  # stNum
            props["st_num"] = int.from_bytes(value[-4:], "big")
        elif tag == 0x86 and len(value) >= 4:  # sqNum
            props["sq_num"] = int.from_bytes(value[-4:], "big")
        off = next_off + ln
    named = {k: v for k, v in strings.items() if v}
    props.update({"gocb_ref": strings["gocb_ref"], "dat_set": strings["dat_set"],
                  "go_id": strings["go_id"]})
    props = {k: v for k, v in props.items() if v is not None}
    props["goose_control"] = _is_control(" ".join(
        v for v in strings.values() if v))
    return [ProtocolEvent(
        src_ip=None, dst_ip=None, src_mac=kwargs["src_mac"],
        dst_mac=kwargs["dst_mac"], src_port=0, dst_port=0,
        proto="goose", action="operate", service="goose_publish",
        ts=kwargs["ts"], properties=props,
    )]


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse a raw Ethernet GOOSE frame (or an already-stripped GOOSE PDU)."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    if len(data) >= 14 and data[0:2] != b"\x04\x30":
        et_off = 12
        if int.from_bytes(data[et_off:et_off + 2], "big") == 0x8100:
            et_off += 4
        if len(data) < et_off + 2:
            return []
        if int.from_bytes(data[et_off:et_off + 2], "big") != _ETHERTYPE_GOOSE:
            return []
        data = data[et_off + 2:]
    elif len(data) >= 2 and data[0:2] == b"\x04\x30":
        pass  # already a stripped GOOSE PDU
    else:
        return []
    return _parse_goose_pdu(data, kwargs)
