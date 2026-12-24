"""Tests for the Modbus/TCP parser."""

import pytest

from purduehound.protocols import ACTION_READ, ACTION_WRITE
from purduehound.protocols.modbus import ModbusParser, pdu_len
from tests.conftest import modbus_frame

CLIENT_IP = "10.0.0.10"
PLC_IP = "10.0.1.50"
TS = 1700000000.0


def parse(data, direction="c2s", sport=49152, dport=502):
    return ModbusParser.parse_pdu(
        data,
        src_ip=CLIENT_IP, dst_ip=PLC_IP,
        src_mac="02:00:00:00:00:01", dst_mac="02:00:00:00:00:02",
        src_port=sport, dst_port=dport, ts=TS, direction=direction,
    )


def test_pdu_len_incomplete_header():
    assert pdu_len(b"\x00\x01\x00") is None


def test_pdu_len_incomplete_body():
    frame = modbus_frame(1, 1, 3, b"\x00\x00\x00\x0a")
    assert pdu_len(frame[:-2]) is None
    assert pdu_len(frame) == len(frame)


def test_pdu_len_rejects_non_modbus():
    with pytest.raises(ValueError):
        pdu_len(b"\x00\x01\xde\xad\x00\x04\x01\x03")


def test_read_fc3_event():
    events = parse(modbus_frame(7, 1, 3, b"\x00\x00\x00\x0a"))
    assert len(events) == 1
    ev = events[0]
    assert ev.action == ACTION_READ
    assert ev.proto == "modbus"
    assert ev.service == "FC3"
    assert ev.src_ip == CLIENT_IP and ev.dst_ip == PLC_IP
    assert ev.src_port == 49152 and ev.dst_port == 502
    assert ev.ts == TS
    assert ev.properties["fc"] == 3
    assert ev.properties["unit_id"] == 1
    assert ev.properties["transaction_id"] == 7


@pytest.mark.parametrize("fc", [1, 2, 3, 4])
def test_read_fcs(fc):
    events = parse(modbus_frame(1, 1, fc))
    assert events[0].action == ACTION_READ


@pytest.mark.parametrize("fc", [5, 6, 15, 16])
def test_write_fcs(fc):
    events = parse(modbus_frame(1, 1, fc, b"\x00\x01\x00\x02"))
    assert events[0].action == ACTION_WRITE
    assert events[0].service == f"FC{fc}"


def test_exception_response_ignored():
    # FC 0x83 = exception reply to FC 3.
    assert parse(modbus_frame(1, 1, 0x83, b"\x02"), direction="s2c") == []


def test_responses_skipped():
    assert parse(modbus_frame(1, 1, 3), direction="s2c") == []


def test_unknown_fc_ignored():
    # FC 43 (14 device identification) has no edge mapping.
    assert parse(modbus_frame(1, 1, 43, b"\x0e\x01\x00")) == []


def test_coalesced_frames():
    data = modbus_frame(1, 1, 6, b"\x00\x01\x00\x02") + \
        modbus_frame(2, 1, 3, b"\x00\x00\x00\x0a")
    events = parse(data)
    assert [ev.action for ev in events] == [ACTION_WRITE, ACTION_READ]
