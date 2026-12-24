"""PROFINET DCP + RPC acyclic parser.

PLAN.md section 2.1 Tier 2: DCP Identify -> inventory props; DCP Set ->
config write; Reset-to-factory -> CanReset; RPC acyclic read/write over
UDP 34964 -> CanRead/CanWrite. RT cyclic traffic is Tier 3 and is not
parsed.

This parser receives ETHERNET FRAMES, not IP PDUs, for the DCP path:
call parse_pdu with the raw frame bytes and src_port/dst_port left 0
(raw-L2 frames carry MACs only; src_ip/dst_ip are None and node
identity keys on the MAC, per PLAN.md section 9). The RPC acyclic path
receives the UDP payload with src_port/dst_port 34964.

DCP (EtherType 0x8892, FrameID 0xFEFE):
  service_id(1) service_type(1) xid(4) reserved(2) dcp_len(2) blocks...
  service_id 0x05 = Identify (also HELLO with service_type 0x06),
  service_id 0x04 = Set. Blocks: option(1) suboption(1) len(2) info(2)
  value(len-2); option 2 suboption 3 = NameOfStation, option 2
  suboption 6 = ResetToFactory signal.

RPC acyclic (PN-RTA wrapping a DCOM/NDR request): the opnum is located
via the NDR data-representation signature; opnum 3 = CRead -> CanRead,
opnum 4 = CWrite -> CanWrite, everything else degrades to reach.
Unknown or malformed bytes never raise; they yield no events.
"""

from purduehound.protocols import ProtocolEvent, register

_ETHertype_PROFINET = 0x8892
_DCP_FRAME_ID = 0xFEFE
_DCP_SERVICE_IDENTIFY = 0x05
_DCP_SERVICE_SET = 0x04
_DCP_TYPE_HELLO = 0x06

_OPT_DEV_PROPERTIES = 0x02
_SUB_NAME_OF_STATION = 0x03
_SUB_RESET_TO_FACTORY = 0x06


@register("profinet", [34964])
class Profinet:
    """Registry marker for the PROFINET parser; logic lives in parse_pdu."""


def _event(kwargs, action, service, props, s_ip=None, d_ip=None):
    return ProtocolEvent(
        src_ip=kwargs["src_ip"] if s_ip is None else s_ip,
        dst_ip=kwargs["dst_ip"] if d_ip is None else d_ip,
        src_mac=kwargs["src_mac"], dst_mac=kwargs["dst_mac"],
        src_port=kwargs["src_port"], dst_port=kwargs["dst_port"],
        proto="profinet", action=action, service=service,
        ts=kwargs["ts"], properties=dict(props),
    )


def _ethertype_offset(frame: bytes):
    """Find the EtherType offset, tolerating one 802.1Q VLAN tag."""
    if len(frame) < 14:
        return None
    off = 12
    if int.from_bytes(frame[off:off + 2], "big") == 0x8100:
        off += 4
        if len(frame) < off + 2:
            return None
    return off


def _parse_dcp(frame: bytes, kwargs):
    et_off = _ethertype_offset(frame)
    if et_off is None:
        return []
    if int.from_bytes(frame[et_off:et_off + 2], "big") != _ETHertype_PROFINET:
        return []
    dcp = frame[et_off + 2:]
    if len(dcp) < 10 or int.from_bytes(dcp[0:2], "big") != _DCP_FRAME_ID:
        return []
    service_id = dcp[2]
    service_type = dcp[3]
    dcp_len = int.from_bytes(dcp[8:10], "big")
    props = {"dcp_service_type": service_type, "dcp_xid":
             "0x%08x" % int.from_bytes(dcp[4:8], "big")}
    if service_type == _DCP_TYPE_HELLO or (
            service_id == _DCP_SERVICE_IDENTIFY):
        props["dcp_service"] = "hello" if service_type == _DCP_TYPE_HELLO \
            else "identify"
        name = _find_block(dcp, 12, _OPT_DEV_PROPERTIES,
                           _SUB_NAME_OF_STATION)
        if name is not None:
            props["name_of_station"] = name
        return [_event(kwargs, "inventory", "dcp_identify", props)]
    if service_id == _DCP_SERVICE_SET:
        if _find_block(dcp, 12, _OPT_DEV_PROPERTIES,
                       _SUB_RESET_TO_FACTORY) is not None:
            props["dcp_service"] = "reset_to_factory"
            return [_event(kwargs, "reset", "dcp_reset_to_factory", props)]
        props["dcp_service"] = "set"
        return [_event(kwargs, "write", "dcp_set", props)]
    return []  # GET and other services: tolerate and skip


def _find_block(dcp: bytes, off: int, option: int, suboption: int):
    """Scan DCP blocks for option/suboption; return the string value."""
    while off + 4 <= len(dcp):
        opt, sub = dcp[off], dcp[off + 1]
        blen = int.from_bytes(dcp[off + 2:off + 4], "big")
        if blen < 2 or off + 4 + blen > len(dcp):
            return None  # malformed block; stop scanning
        if opt == option and sub == suboption:
            value = dcp[off + 6:off + 4 + blen]  # skip 2-byte block info
            return value.split(b"\x00")[0].decode("latin-1", "replace")
        off += 4 + blen
    return None


def _parse_rpc(data: bytes, kwargs):
    """Classify a PN-RTA wrapped acyclic RPC request/response."""
    sig = b"\x10\x00\x00\x00"  # NDR data representation
    pos = data.find(sig)
    if pos < 4:
        return []
    packet_type = data[pos - 2]
    if packet_type not in (0x00, 0x02):  # DCOM Request / Response
        return []
    # opnum sits 54 bytes after the drep signature (floaties 2, nonnfrag 2,
    # serialnum 2, then objuuid/ifaceuuid/activityuuid 16 each).
    op_off = pos + 4 + 54
    if op_off + 2 > len(data):
        return []
    opnum = int.from_bytes(data[op_off:op_off + 2], "big")
    props = {"rpc_opnum": opnum, "rpc_acyclic": True}
    if opnum == 0x0003:
        return [_event(kwargs, "read", "rpc_acyclic_read", props)]
    if opnum == 0x0004:
        return [_event(kwargs, "write", "rpc_acyclic_write", props)]
    return [_event(kwargs, "reach", "rpc_acyclic", props)]


def parse_pdu(data: bytes, *, src_ip=None, dst_ip=None, src_mac=None,
              dst_mac=None, src_port=0, dst_port=0, ts=0.0,
              direction="c2s") -> list:
    """Parse a raw Ethernet frame (DCP) or a UDP 34964 payload (RPC)."""
    kwargs = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac,
                  dst_mac=dst_mac, src_port=src_port, dst_port=dst_port,
                  ts=ts, direction=direction)
    if src_port == 0 and dst_port == 0:
        # Raw ethernet frame path (DCP); no IP endpoints on these frames.
        return _parse_dcp(data, kwargs)
    if 34964 in (src_port, dst_port):
        return _parse_rpc(data, kwargs)
    return []
