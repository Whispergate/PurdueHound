"""Tridium Niagara Fox protocol parser (TCP 1911 / TLS 4911).

PLAN.md section 2.1 Tier 2: fox read -> CanRead; write/point ops ->
CanWrite; hello -> inventory (station identity evidence). Fox is an
ASCII-framed protocol: a first line 'fox a <ver> <msgid> <auth> <op>'
followed by a serialized body terminated by '};;'. Ops:
  hello -> inventory; read -> read; write -> write;
  invoke -> operate (method call on a station component).
TLS sessions on 4911 are binary and produce no events (reach only).
Unknown ops and malformed frames are tolerated (no events).
"""

from purduehound.protocols import ProtocolEvent, register

_KNOWN_OPS = {
    "hello": ("inventory", "hello"),
    "read": ("read", "fox_read"),
    "write": ("write", "fox_write"),
    "invoke": ("operate", "fox_invoke"),
}


@register("fox", [1911, 4911])
class Fox:
    """Registry marker for the Fox parser; logic lives in parse_pdu."""


def _oriented(kwargs):
    if kwargs.get("direction") == "s2c":
        return (kwargs["dst_ip"], kwargs["src_ip"], kwargs["dst_mac"],
                kwargs["src_mac"], kwargs["dst_port"], kwargs["src_port"])
    return (kwargs["src_ip"], kwargs["dst_ip"], kwargs["src_mac"],
            kwargs["dst_mac"], kwargs["src_port"], kwargs["dst_port"])


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one Fox ASCII message (transport framing stripped)."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    if not data.startswith(b"fox "):
        return []
    try:
        text = data.decode("latin-1")
    except Exception:
        return []
    first_line = text.split("\n", 1)[0]
    parts = first_line.split()
    # Expect: fox <a|c> <ver> <msgid> <op...> where the op is the last
    # token and may span two words ("fox hello", "fox read").
    if len(parts) < 5 or parts[0] != "fox":
        return []
    op = parts[-1].lower()
    mapped = _KNOWN_OPS.get(op)
    if mapped is None:
        return []
    action, service = mapped
    s_ip, d_ip, s_mac, d_mac, s_port, d_port = _oriented(kwargs)
    props = {"fox_op": op, "fox_version": parts[2]}
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("fox.version=") or line.startswith("station.name=") \
                or line.startswith("hostName="):
            key, _, value = line.partition("=")
            props[key] = value.strip()
    return [ProtocolEvent(
        src_ip=s_ip, dst_ip=d_ip, src_mac=s_mac, dst_mac=d_mac,
        src_port=s_port, dst_port=d_port,
        proto="fox", action=action, service=service,
        ts=kwargs["ts"], properties=props,
    )]
