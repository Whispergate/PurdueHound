"""S7comm protocol parser (Siemens S7 over ISO-on-TCP, TCP port 102).

The pcap demuxer strips TPKT and COTP framing, so ``parse_pdu`` receives data
starting at the S7 protocol id byte (0x32). Client requests are classified per
PLAN.md section 2.1:

- function 0x04 Read Var                -> read
- function 0x05 Write Var               -> write
- function 0x28 Insert Block            -> program
- function 0x1A / 0x1F download jobs    -> program
- function 0x29 PLC START/STOP control  -> reset
- userdata SZL read (group 0x04)        -> read

Events are always oriented client -> device: when ``direction`` is 's2c' the
endpoints are swapped so the emitted edge still points at the client that
initiated the conversation.
"""

from purduehound.protocols import ProtocolEvent, register

PROTOCOL_ID = 0x32
ROSCTR_JOB = 0x01
ROSCTR_ACK = 0x02
ROSCTR_ACK_DATA = 0x03
ROSCTR_USERDATA = 0x07

# S7 function code -> (action, service)
FUNCTIONS = {
    0x04: ("read", "ReadVar"),
    0x05: ("write", "WriteVar"),
    0x28: ("program", "InsertBlock"),  # block insertion is a program change
    0x1A: ("program", "RequestDownload"),
    0x1F: ("program", "DownloadBlock"),
    0x29: ("reset", "PlcControl"),
}

SZL_GROUP_READ = 0x04

SZL_HEADER_LEN = 12  # userdata PDU header carries an extra error class/code pair


@register("s7comm", (102,))
class S7commParser:
    """Registered S7comm parser class; pcap dispatch entry point."""

    name = "s7comm"
    ports = (102,)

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

    @staticmethod
    def parse_pdu(data, **kwargs):
        """pcap path entry: one TPKT record or a bare post-COTP PDU.

        Delegates to the shared tpkt demuxer (single port-102 demux since the
        reconciliation): it strips TPKT/COTP and routes on the first byte
        after COTP - 0x32 stays here, 0x72 goes to s7comm-plus, session/ACSE
        tags go to the MMS parser.
        """
        from purduehound.protocols import tpkt
        return tpkt.parse_pdu(data, **kwargs)


# The demux constants and routing live in tpkt.py (single port-102 demux).


def _make_event(direction, action, service, ts, *, src_ip, dst_ip, src_mac,
                dst_mac, src_port, dst_port, properties):
    if direction == "s2c":
        src_ip, dst_ip = dst_ip, src_ip
        src_mac, dst_mac = dst_mac, src_mac
        src_port, dst_port = dst_port, src_port
    return ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port, proto="s7comm", action=action,
        service=service, ts=ts, properties=properties,
    )


def parse_pdu(data: bytes, *, src_ip, dst_ip, src_mac, dst_mac, src_port,
              dst_port, ts, direction) -> list:
    """Parse one S7comm PDU (after TPKT/COTP) into ProtocolEvent objects."""
    if len(data) < 10 or data[0] != PROTOCOL_ID:
        return []
    rosctr = data[1]
    param_len = int.from_bytes(data[6:8], "big")

    kw = dict(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
              src_port=src_port, dst_port=dst_port)

    if rosctr == ROSCTR_JOB:
        params = data[10:10 + param_len]
        if param_len == 0 or not params:
            return []
        func = params[0]
        if func not in FUNCTIONS:
            return []
        action, service = FUNCTIONS[func]
        props = {"function": func}
        if func == 0x29 and len(params) >= 5:
            # PLC control payload carries ASCII like 'P_PROGRAM' / 'P_START'
            props["plc_control"] = params[4:].decode("ascii", "replace").strip("\x00")
        return [_make_event(direction, action, service, ts, **kw, properties=props)]

    if rosctr == ROSCTR_USERDATA:
        if len(data) < SZL_HEADER_LEN:
            return []
        params = data[SZL_HEADER_LEN:SZL_HEADER_LEN + param_len]
        # param block layout: 00 01 12 <len> 11 <group> <subfunction> ...
        if (len(params) >= 7 and params[0] == 0x00 and params[4] == 0x11
                and params[5] == SZL_GROUP_READ):
            return [_make_event(direction, "read", "SzlRead", ts, **kw,
                                properties={"group": params[5],
                                            "subfunction": params[6]})]
        return []

    return []
