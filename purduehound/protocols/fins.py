"""Omron FINS parser for TCP/UDP 9600.

PLAN.md section 2.1 Tier 2: memory-area read -> CanRead; memory-area
write -> CanWrite; program transfer -> CanProgram; mode change
(RUN/MONITOR/PROGRAM) -> CanReset.

FINS/TCP framing: ASCII magic 'FINS' + 32-bit big-endian length +
32-bit command. Command 0x00000002 is a FINS frame send and carries a
4-byte reserved field before the FINS frame; commands 1 and 3-6 are
connection/node handshake and produce no events (the pcap layer already
emits reachability). FINS/UDP on 9600 carries the bare FINS frame.

FINS frame layout:
  ICF(1) RSV(1) GCT(1) DNA(1) DA1(1) DA2(1) SA1(1) SA2(1) SID(1)
  MRC(1) SRC(1) data...
GCT is always 0x02 and is used as a sanity check on UDP payloads.
Responses (ICF bit 0x80) classify like their requests and endpoints are
oriented client -> device via the direction argument.
"""

from purduehound.protocols import ProtocolEvent, register

_FINS_MAGIC = b"FINS"
_TCP_CMD_FINS_SEND = 0x00000002

# (MRC, SRC) -> (action, service). Unknown MRCs are tolerated and skipped.
_COMMANDS = {
    (0x01, 0x01): ("read", "memory_area_read"),
    (0x01, 0x02): ("write", "memory_area_write"),
    (0x01, 0x03): ("write", "memory_area_fill"),
    (0x01, 0x04): ("read", "memory_area_multi_read"),
    (0x01, 0x05): ("write", "memory_area_multi_write"),
    (0x02, 0x01): ("read", "parameter_area_read"),
    (0x02, 0x02): ("write", "parameter_area_write"),
    (0x02, 0x03): ("reset", "parameter_area_clear"),
    (0x03, 0x06): ("read", "program_area_read"),
    (0x03, 0x07): ("program", "program_area_write"),
    (0x03, 0x08): ("reset", "program_area_clear"),
    (0x05, 0x01): ("program", "program_transfer"),
    (0x06, 0x01): ("read", "file_memory_read"),
    (0x06, 0x02): ("write", "file_memory_write"),
}


@register("fins", [9600])
class Fins:
    """Registry marker for the FINS parser; logic lives in parse_pdu."""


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
        proto="fins", action=action, service=service,
        ts=kwargs["ts"], properties=dict(props),
    )


def _parse_fins_frame(frame: bytes, kwargs):
    if len(frame) < 11 or frame[2] != 0x02:  # GCT sanity check
        return []
    icf = frame[0]
    mrc, src = frame[9], frame[10]
    mapped = _COMMANDS.get((mrc, src))
    if mapped is None:
        if mrc == 0x04:  # MODE CHANGE: RUN/MONITOR/PROGRAM -> CanReset
            mode_names = {0x01: "run", 0x02: "stop", 0x03: "monitor",
                          0x04: "program"}
            return [_event(kwargs, "reset", "mode_change",
                           {"fins_mode": mode_names.get(src, "0x%02x" % src),
                            "fins_mrc": "0x%02x" % mrc,
                            "fins_src": "0x%02x" % src})]
        return []
    action, service = mapped
    props = {"fins_mrc": "0x%02x" % mrc, "fins_src": "0x%02x" % src}
    if icf & 0x80:
        props["fins_response"] = True
    return [_event(kwargs, action, service, props)]


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one FINS/TCP or FINS/UDP payload."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    if data[:4] == _FINS_MAGIC:
        # FINS/TCP: 'FINS' + length(4) + command(4) [+ reserved(4)] + frame.
        if len(data) < 12:
            return []
        command = int.from_bytes(data[8:12], "big")
        if command != _TCP_CMD_FINS_SEND:
            return []  # node/connection handshake: reachability only
        off = 16  # skip 4-byte reserved field present on frame sends
        if len(data) <= off:
            return []
        return _parse_fins_frame(data[off:], kwargs)
    # FINS/UDP: bare frame.
    return _parse_fins_frame(data, kwargs)
