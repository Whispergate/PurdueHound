"""Shared test helpers.

Fixtures under tests/fixtures/ are owned by another agent: tests reference
them by path and skip gracefully when a file is absent, so the suite passes
standalone. Synthetic pcaps for these tests are built with scapy into
tmp_path, never into the fixtures directory.
"""

from pathlib import Path

import pytest

FIXTURE_DIR = Path(__file__).parent / "fixtures"


def fixture(name):
    """Return a fixture path, skipping the test if the file is absent."""
    path = FIXTURE_DIR / name
    if not path.exists():
        pytest.skip(f"fixture {name} not present")
    return path


def modbus_frame(transaction, unit, fc, body=b""):
    """Build a complete Modbus/TCP MBAP frame."""
    length = 1 + 1 + len(body)  # unit id + function code + body
    header = (
        transaction.to_bytes(2, "big")
        + b"\x00\x00"
        + length.to_bytes(2, "big")
        + bytes([unit, fc])
    )
    return header + body


def make_tcp_pkt(src, sport, dst, dport, seq, payload, ack=1,
                 flags="PA", src_mac=None, dst_mac=None, vlan=None):
    """Build a TCP packet with optional 802.1Q tag and MAC addresses."""
    from scapy.all import Ether, IP, TCP
    from scapy.layers.l2 import Dot1Q

    eth = Ether(src=src_mac or "02:00:00:00:00:01",
                dst=dst_mac or "02:00:00:00:00:02")
    if vlan is not None:
        eth = eth / Dot1Q(vlan=vlan)
    return eth / IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / payload
