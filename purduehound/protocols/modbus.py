"""Modbus/TCP parser: MBAP header parse and function code classification.

FC 1-4 are reads, FC 5/6/15/16 are writes. Exception function codes (0x80 and
up) are ignored as responses. Requests (c2s) carry the edge; responses are
skipped since the request already attributes the action to the client.

Parser contract (applies to every module in purduehound.protocols): each
module exposes parse_pdu(data, *, src_ip, dst_ip, src_mac, dst_mac, src_port,
dst_port, ts, direction) -> list[ProtocolEvent]. direction is 'c2s'
(client-to-server/request) or 's2c'. The pcap reader reassembles TCP streams
and calls parsers with COMPLETE PDUs only (it strips framing). A parser class
may also expose pdu_len(data) -> int | None giving the total byte length of
the PDU starting at data[0] (None = need more bytes; raise ValueError to
drop the stream buffer and resync). Without pdu_len the parser only receives
the full stream buffer when the stream closes.
"""

from . import ACTION_READ, ACTION_WRITE, ProtocolEvent, register

READ_FCS = frozenset((1, 2, 3, 4))
WRITE_FCS = frozenset((5, 6, 15, 16))

MBAP_HEADER_LEN = 7


def pdu_len(data: bytes):
    """Return the total MBAP frame length at data[0], or None if incomplete."""
    if len(data) < 6:
        return None
    protocol_id = int.from_bytes(data[2:4], "big")
    if protocol_id != 0:
        raise ValueError("MBAP protocol id is not 0, not a Modbus frame")
    length = int.from_bytes(data[4:6], "big")
    if length < 2:
        raise ValueError("MBAP length field too small")
    total = 6 + length
    if total > len(data):
        return None
    return total


@register("modbus", (502,))
class ModbusParser:
    """Classifies Modbus/TCP function codes into read/write actions."""

    pdu_len = staticmethod(pdu_len)  # framing hook for the pcap reader

    @staticmethod
    def parse_pdu(data, *, src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port,
                  ts, direction):
        if direction != "c2s":
            return []
        events = []
        buf = bytes(data)
        # Defensive loop: parse_pdu is called with one complete PDU, but
        # tolerate coalesced frames.
        while len(buf) >= MBAP_HEADER_LEN + 1:
            try:
                total = pdu_len(buf)
            except ValueError:
                break
            if total is None or len(buf) < total:
                break
            frame, buf = buf[:total], buf[total:]
            event = _parse_frame(
                frame,
                src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
                src_port=src_port, dst_port=dst_port, ts=ts,
            )
            if event is not None:
                events.append(event)
        return events


def _parse_frame(frame, *, src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port, ts):
    unit_id = frame[6]
    fc = frame[7]
    if fc & 0x80:
        return None
    if fc in READ_FCS:
        action = ACTION_READ
    elif fc in WRITE_FCS:
        action = ACTION_WRITE
    else:
        return None
    transaction_id = int.from_bytes(frame[0:2], "big")
    return ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port,
        proto="modbus", action=action, service=f"FC{fc}", ts=ts,
        properties={"unit_id": unit_id, "fc": fc, "transaction_id": transaction_id},
    )
