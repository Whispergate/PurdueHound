"""TPKT/COTP port-102 demuxer shared by s7comm, s7comm-plus and MMS.

PLAN.md section 9 design lock: S7comm (protocol id 0x32), s7comm-plus
(protocol id 0x72) and IEC 61850 MMS (ISO 8327 session / ISO 8650 ACSE
framing) all ride TPKT/COTP on TCP 102. This demuxer sniffs the first
byte after the COTP header and routes the stripped payload to the right
parser. Misrouting would produce garbage edges, so unclassifiable
payloads degrade to a reach-level event with properties['proto_unparsed'].

The s7comm and s7comm-plus modules are imported lazily inside the demux
function: when they are absent the demux degrades gracefully to a
reach-level event that still records the positive classification.
"""

from purduehound.protocols import ProtocolEvent, register

# ISO 8327-1 session SPDU tags seen on MMS-over-102 traffic.
_SESSION_TAGS = frozenset({0x01, 0x0D, 0x13, 0x19, 0x1D, 0x21, 0x23, 0x2D, 0x31, 0x33})
# ISO 8650 ACSE BER tags (A-ASSOCIATE family) and presentation CP-type.
_ACSE_TAGS = frozenset({0x60, 0x61, 0x62})

# COTP PDU types we understand (byte after the length indicator).
_COTP_DT = 0xF0
_COTP_CR = 0xE0
_COTP_CC = 0xD0
_COTP_DR = 0x80


@register("tpkt", [102])
class Tpkt:
    """Registry marker for the port-102 demuxer; logic lives in parse_pdu."""

    @staticmethod
    def pdu_len(data: bytes):
        """Total TPKT record length at data[0], for the pcap PDU feeder."""
        if len(data) < 4:
            return None
        if data[0] != 0x03 or data[1] != 0x00:
            raise ValueError("not a TPKT record")
        total = int.from_bytes(data[2:4], "big")
        if total < 7:
            raise ValueError("TPKT length too small")
        return total


def classify(payload: bytes):
    """Classify the bytes after COTP. Returns the parser name or None."""
    if not payload:
        return None
    first = payload[0]
    if first == 0x32:
        return "s7comm"
    if first == 0x72:
        return "s7comm_plus"
    if first in _SESSION_TAGS or first in _ACSE_TAGS:
        return "mms"
    return None


def _unparsed(kwargs, classified, first_byte):
    return ProtocolEvent(
        src_ip=kwargs["src_ip"], dst_ip=kwargs["dst_ip"],
        src_mac=kwargs["src_mac"], dst_mac=kwargs["dst_mac"],
        src_port=kwargs["src_port"], dst_port=kwargs["dst_port"],
        proto="tpkt", action="reach", service="unparsed",
        ts=kwargs["ts"],
        properties={"proto_unparsed": True, "classified": classified,
                    "first_byte": "0x%02x" % first_byte},
    )


def _call_remote(module_name, payload, kwargs):
    """Call a sibling parser's parse_pdu, degrading on ImportError."""
    try:
        module = __import__("purduehound.protocols.%s" % module_name,
                            fromlist=["parse_pdu"])
    except ImportError:
        return [_unparsed(kwargs, module_name, payload[0] if payload else 0)]
    try:
        return module.parse_pdu(payload, **kwargs)
    except Exception:
        return [_unparsed(kwargs, module_name, payload[0] if payload else 0)]


def _parse_record(record, kwargs):
    """Parse one TPKT record (or a bare COTP PDU) and return events."""
    # Strip TPKT (RFC 1006): version 3, reserved 0, 16-bit big-endian length.
    if len(record) >= 4 and record[0] == 0x03 and record[1] == 0x00:
        record = record[4:]
    if not record:
        return []
    # COTP: 1-byte length indicator, 1-byte PDU type, then variable part.
    li = record[0]
    if li < 2 or 1 + li > len(record):
        return [_unparsed(kwargs, None, record[0])]
    tpdu_type = record[1]
    if tpdu_type == _COTP_CR or tpdu_type == _COTP_CC or tpdu_type == _COTP_DR:
        # Connection handshake: the pcap layer already emits reachability.
        return []
    if tpdu_type != _COTP_DT:
        return [_unparsed(kwargs, None, tpdu_type)]
    payload = record[1 + li:]
    if not payload:
        return []
    which = classify(payload)
    if which is None:
        return [_unparsed(kwargs, None, payload[0])]
    kwargs = dict(kwargs)
    kwargs["direction"] = kwargs.get("direction", "c2s")
    if which == "mms":
        from purduehound.protocols import mms as local
        try:
            return local.parse_pdu(payload, **kwargs)
        except Exception:
            return [_unparsed(kwargs, which, payload[0])]
    return _call_remote(which, payload, kwargs)


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Demux one port-102 TCP payload (possibly several TPKT records)."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    events = []
    off = 0
    n = len(data)
    # A single buffer can carry several TPKT records after reassembly.
    while off < n:
        if off + 4 <= n and data[off] == 0x03 and data[off + 1] == 0x00:
            total = int.from_bytes(data[off + 2:off + 4], "big")
            if total < 4:
                break  # malformed TPKT length; tolerate and stop
            record = data[off:off + total]
            off += total if off + total <= n else n
        else:
            # Bare COTP+payload (TPKT already stripped by the caller).
            record = data[off:]
            off = n
        events.extend(_parse_record(record, kwargs))
    return events
