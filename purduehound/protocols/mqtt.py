"""MQTT / Sparkplug B parser for TCP 1883/8883.

PLAN.md section 2.1 Tier 2: CONNECT/SUBSCRIBE -> CanRead; PUBLISH ->
CanWrite, with topic strings recorded as evidence (semantics
unprovable). TLS on 8883 is binary and yields no events.

Framing: fixed header byte (type<<4 | flags) + remaining length varint
(1-4 bytes, 7 bits each, continuation bit 0x80). CONNECT carries a
client id; SUBSCRIBE and PUBLISH carry topic strings. One buffer may
contain several concatenated MQTT frames; all are parsed. Malformed
frames are tolerated (no events, no exceptions).
"""

from purduehound.protocols import ProtocolEvent, register

_CONNECT, _CONNACK, _PUBLISH, _SUBSCRIBE = 1, 2, 3, 8


@register("mqtt", [1883, 8883])
class Mqtt:
    """Registry marker for the MQTT parser; logic lives in parse_pdu."""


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
        proto="mqtt", action=action, service=service,
        ts=kwargs["ts"], properties=dict(props),
    )


def _read_u16(data: bytes, off: int):
    if off + 2 > len(data):
        return None
    return int.from_bytes(data[off:off + 2], "big")


def _read_varint(data: bytes, off: int):
    """MQTT remaining-length varint. Returns (value, next_off) or None."""
    value = 0
    for i in range(4):
        if off + i >= len(data):
            return None
        byte = data[off + i]
        value |= (byte & 0x7F) << (7 * i)
        if not byte & 0x80:
            return value, off + i + 1
    return None


def _parse_one(data: bytes, kwargs):
    if not data:
        return []
    ptype = data[0] >> 4
    flags = data[0] & 0x0F
    varint = _read_varint(data, 1)
    if varint is None:
        return []
    remaining, off = varint
    if off + remaining > len(data):
        remaining = len(data) - off  # tolerate a truncated tail
    body = data[off:off + remaining]
    if ptype == _CONNECT:
        props = {}
        if len(body) >= 10:
            cid_len = _read_u16(body, 10)
            if cid_len:
                cid = body[12:12 + cid_len]
                if cid:
                    props["client_id"] = cid.decode("utf-8", "replace")
            props["keepalive"] = int.from_bytes(body[8:10], "big")
        return [_event(kwargs, "inventory", "connect", props)]
    if ptype == _SUBSCRIBE:
        props = {}
        pid = _read_u16(body, 0)
        if pid is not None:
            props["packet_id"] = pid
            tlen = _read_u16(body, 2)
            if tlen:
                props["topic"] = body[4:4 + tlen].decode("utf-8", "replace")
        return [_event(kwargs, "read", "subscribe", props)]
    if ptype == _PUBLISH:
        props = {"qos": (flags >> 1) & 0x03}
        tlen = _read_u16(body, 0)
        if tlen:
            props["topic"] = body[2:2 + tlen].decode("utf-8", "replace")
        return [_event(kwargs, "write", "publish", props)]
    return []


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one or more MQTT frames (transport framing stripped)."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    events = []
    off = 0
    while off < len(data):
        chunk = data[off:]
        varint = _read_varint(chunk, 1)
        if varint is None or len(data) < 2:
            break
        remaining, hdr = varint
        consumed = hdr + remaining
        events.extend(_parse_one(chunk[:consumed], kwargs))
        off += consumed
    return events
