"""Mitsubishi MELSEC MC protocol (QnA 3E/4E frames) over TCP 5006/5007.

PLAN.md section 2.1 Tier 2: batch/random read -> CanRead; write ->
CanWrite; remote RUN/STOP -> CanReset/CanOperate. Following the PLAN
order (RUN/STOP -> CanReset/CanOperate), remote RUN maps to CanReset
(restart capability) and remote STOP to CanOperate; remote latch clear
also maps to CanReset.

Binary frame layout (request and response share it):
  3E: serial(2) net(1) pc(1) io(2) station(1) datalen(2) timer(2)
      command(2) subcommand(2) data...
  4E: serial(4) net(1) pc(1) io(2) station(1) datalen(2) timer(2)
      command(2) subcommand(2) data...
datalen counts every byte after its own field (timer + main data), so
the frame type is validated against the total payload length. Frames
that match neither layout are tolerated (no events, never an exception).
"""

from purduehound.protocols import ProtocolEvent, register

_READ_CMDS = {0x0401, 0x0402, 0x0403, 0x0404, 0x0406}
_WRITE_CMDS = {0x1401, 0x1402, 0x1403, 0x1404, 0x1406}
_REMOTE_RUN = 0x1001
_REMOTE_STOP = 0x1002
_LATCH_CLEAR = 0x1006
_READ_TYPE = 0x1003

_SERVICE_NAMES = {
    0x0401: "batch_read_word",
    0x0402: "batch_read_dword",
    0x0403: "random_read",
    0x0404: "batch_read_16point",
    0x0406: "random_read_word",
    0x1401: "batch_write_word",
    0x1402: "batch_write_dword",
    0x1403: "random_write",
    0x1404: "batch_write_16point",
    0x1406: "random_write_word",
    0x1001: "remote_run",
    0x1002: "remote_stop",
    0x1003: "read_plc_type",
    0x1006: "latch_clear",
}


@register("melsec", [5006, 5007])
class Melsec:
    """Registry marker for the MELSEC parser; logic lives in parse_pdu."""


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
        proto="melsec", action=action, service=service,
        ts=kwargs["ts"], properties=dict(props),
    )


def _match_3e(data: bytes):
    if len(data) < 15:
        return None
    if int.from_bytes(data[7:9], "big") != len(data) - 9:
        return None
    return int.from_bytes(data[11:13], "big")


def _match_4e(data: bytes):
    if len(data) < 17:
        return None
    if int.from_bytes(data[9:11], "big") != len(data) - 11:
        return None
    return int.from_bytes(data[13:15], "big")


def _classify(cmd: int):
    if cmd in _READ_CMDS or cmd == _READ_TYPE:
        return "read"
    if cmd in _WRITE_CMDS:
        return "write"
    if cmd in (_REMOTE_RUN, _LATCH_CLEAR):
        return "reset"
    if cmd == _REMOTE_STOP:
        return "operate"
    return None


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one MC protocol 3E/4E frame (transport framing stripped)."""
    if not data:
        return []
    cmd = _match_3e(data)
    frame = "3e"
    if cmd is None:
        cmd = _match_4e(data)
        frame = "4e"
    if cmd is None:
        return []
    action = _classify(cmd)
    if action is None:
        return []
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    service = _SERVICE_NAMES.get(cmd, "mc_0x%04x" % cmd)
    props = {"mc_command": "0x%04x" % cmd, "mc_frame": frame}
    if len(data) >= (15 if frame == "3e" else 17):
        sub_off = 13 if frame == "3e" else 15
        props["mc_subcommand"] = "0x%04x" % int.from_bytes(
            data[sub_off:sub_off + 2], "big")
    return [_event(kwargs, action, service, props)]
