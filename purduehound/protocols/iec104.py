"""IEC 60870-5-104 telecontrol parser for TCP 2404.

PLAN.md section 2.1 Tier 2: interrogation (C_IC_NA_1) -> CanRead;
command ASDUs -> CanOperate/CanWrite; STARTDT from an unexpected master
is itself an anomaly worth an edge (reach with properties['startdt']).
U-format TESTFR and STOPDT also degrade to reach. C_RP_NA_1 (reset
process) maps to CanReset.

APCI framing: start byte 0x68, 1-byte APDU length, 4 control bytes:
  I-format (ctrl1 & 0x01 == 0): carries one ASDU after the control field
  S-format (ctrl1 & 0x03 == 2): supervisory, no ASDU
  U-format (ctrl1 & 0x03 == 3): STARTDT/STOPDT/TESTFR act/con
ASDU: type(1) VSQ(1) COT(2) common-address(2) + info objects.

Single/double/regulating point commands (C_SC/C_DC/C_RC) map to
CanOperate; setpoint commands (C_SE_*) map to CanWrite (a setpoint
modifies a process data point). Response ASDUs classify like their
requests and endpoints are oriented client -> device.
"""

from purduehound.protocols import ProtocolEvent, register

_START_BYTE = 0x68

# APCI U-format command codes (control field byte 1).
_U_STARTDT_ACT = 0x07
_U_STARTDT_CON = 0x0B
_U_STOPDT_ACT = 0x13
_U_TESTFR_ACT = 0x43

# ASDU type ids -> (action, service).
_ASDU_TYPES = {
    0x64: ("read", "interrogation"),          # C_IC_NA_1
    0x2D: ("operate", "single_command"),      # C_SC_NA_1
    0x2E: ("operate", "double_command"),      # C_DC_NA_1
    0x2F: ("operate", "regulating_command"),  # C_RC_NA_1
    0x30: ("write", "setpoint_normal"),       # C_SE_NA_1
    0x31: ("write", "setpoint_scaled"),       # C_SE_NB_1
    0x32: ("write", "setpoint_short_float"),  # C_SE_NC_1
    0x6E: ("reset", "reset_process"),         # C_RP_NA_1
}


@register("iec104", [2404])
class Iec104:
    """Registry marker for the IEC 104 parser; logic lives in parse_pdu."""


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
        proto="iec104", action=action, service=service,
        ts=kwargs["ts"], properties=dict(props),
    )


def _parse_asdu(asdu: bytes, kwargs):
    if len(asdu) < 6:
        return []
    type_id = asdu[0]
    vsq = asdu[1]
    cot = int.from_bytes(asdu[2:4], "big")
    mapped = _ASDU_TYPES.get(type_id)
    if mapped is None:
        return []
    action, service = mapped
    props = {"asdu_type": type_id, "cot": cot, "num_objects": vsq & 0x7F}
    return [_event(kwargs, action, service, props)]


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse one IEC 104 APDU (transport framing stripped)."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    if len(data) < 6 or data[0] != _START_BYTE:
        return []
    apdu_len = data[1]
    if apdu_len < 4:
        return []
    ctrl = int.from_bytes(data[2:6], "big")
    c1 = data[2]
    if c1 & 0x03 == 0x03:  # U-format
        if c1 == _U_STARTDT_ACT:
            return [_event(kwargs, "reach", "startdt", {"startdt": True})]
        if c1 == _U_STARTDT_CON:
            return [_event(kwargs, "reach", "startdt", {"startdt_con": True})]
        if c1 == _U_STOPDT_ACT:
            return [_event(kwargs, "reach", "stopdt", {"stopdt": True})]
        return [_event(kwargs, "reach", "testfr", {"testfr": True})]
    if c1 & 0x03 == 0x01:  # S-format supervisory: no service evidence
        return []
    if c1 & 0x01 == 0:  # I-format: ASDU follows the 4 control bytes
        return _parse_asdu(data[6:], kwargs)
    return []
