"""DNP3 parser (TCP/UDP 20000): FT12 data-link, pseudo-transport, application.

``parse_pdu`` receives either a complete FT12 link frame (starting with the
0x0564 START bytes, CRC validated per block) or, when link framing was already
stripped upstream, data starting directly at the application header. The
pseudo-transport byte is skipped for link-framed data. Client (master) requests
are classified per PLAN.md section 2.1:

- function 0x01 Read                                    -> read
- function 0x02 Write                                   -> write
- function 0x03 Select / 0x04 Operate / 0x05 / 0x06
  DirectOperate                                         -> operate
- function 0x13 Cold Restart / 0x14 Warm Restart        -> reset
"""

from purduehound.protocols import ProtocolEvent, register

LINK_START = b"\x05\x64"
LINK_HEADER_LEN = 10  # start(2) + len(1) + ctrl(1) + dst(2) + src(2) + crc(2)

# Application function code -> (action, service)
FUNCTIONS = {
    0x01: ("read", "Read"),
    0x02: ("write", "Write"),
    0x03: ("operate", "Select"),
    0x04: ("operate", "Operate"),
    0x05: ("operate", "DirectOperate"),
    0x06: ("operate", "DirectOperateNoAck"),
    0x13: ("reset", "ColdRestart"),
    0x14: ("reset", "WarmRestart"),
}


@register("dnp3", (20000,))
class Dnp3Parser:
    """Registered DNP3 parser class; pcap dispatch entry point."""

    name = "dnp3"
    ports = (20000,)

    @staticmethod
    def pdu_len(data: bytes):
        """Total FT12 link frame length at data[0], for the pcap feeder."""
        if len(data) < 4:
            return None
        if data[0] != 0x05 or data[1] != 0x64:
            raise ValueError("not a DNP3 FT12 link frame")
        length = data[2]
        if length < 5:
            raise ValueError("FT12 length byte too small")
        return 5 + length

    @staticmethod
    def parse_pdu(data, **kwargs):
        """Delegate to the module-level parse_pdu."""
        return parse_pdu(data, **kwargs)


def _crc(data: bytes) -> bytes:
    """DNP3 CRC-16 (reflected polynomial 0xA6BC, init 0xFFFF), little-endian."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA6BC
            else:
                crc >>= 1
    return crc.to_bytes(2, "little")


def _link_user_data(data: bytes):
    """Extract and CRC-validate user data from an FT12 link frame, else None.

    User data is split into 16-byte blocks, each immediately followed by its
    own 2-byte CRC, so the blocks must be walked in the full frame.
    """
    if len(data) < LINK_HEADER_LEN or data[0:2] != LINK_START:
        return None
    length = data[2]
    if length < 5:
        return None
    if _crc(data[2:8]) != data[8:10]:
        return None
    remaining = length - 5
    pos = LINK_HEADER_LEN
    chunks = []
    while remaining > 0:
        blen = min(16, remaining)
        block = data[pos:pos + blen]
        if len(block) < blen:
            return None
        if _crc(block) != data[pos + blen:pos + blen + 2]:
            return None
        chunks.append(block)
        pos += blen + 2
        remaining -= blen
    return b"".join(chunks)


def parse_pdu(data: bytes, *, src_ip, dst_ip, src_mac, dst_mac, src_port,
              dst_port, ts, direction) -> list:
    """Parse one DNP3 link frame or application header into ProtocolEvent objects."""
    if len(data) >= LINK_HEADER_LEN and data[0:2] == LINK_START:
        user = _link_user_data(data)
        if user is None:
            return []
        if user and user[0] & 0x80:
            user = user[1:]  # skip the pseudo-transport function byte
    else:
        user = data  # assume data starts at the application header
    if len(user) < 2:
        return []
    func = user[1]
    if func not in FUNCTIONS:
        return []
    if direction != "c2s":
        return []  # only master requests drive edge attribution
    action, service = FUNCTIONS[func]
    if direction == "s2c":
        src_ip, dst_ip = dst_ip, src_ip
        src_mac, dst_mac = dst_mac, src_mac
        src_port, dst_port = dst_port, src_port
    return [ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
        src_port=src_port, dst_port=dst_port, proto="dnp3", action=action,
        service=service, ts=ts,
        properties={"function": func, "app_seq": user[0] & 0x0F},
    )]
