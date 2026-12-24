"""Tests for the Zeek log readers (JSON and tabular)."""

import json

from purduehound.zeek import read_zeek_dir, read_log, parse_log_file
from purduehound.protocols import (ACTION_OPERATE, ACTION_READ, ACTION_REACH,
                                   ACTION_RESET, ACTION_WRITE)

TS = 1700000000.0


def _write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


TABULAR_CONN = (
    "#separator \\x09\n"
    "#set_separator\t,\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
    f"{TS}\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\ttcp\n"
    f"{TS + 1}\tC2\t10.0.0.11\t5000\t10.0.9.9\t80\ttcp\n"
    f"{TS + 2}\tC3\t10.0.0.10\t49153\t10.0.1.50\t502\ttcp\n"
)

TABULAR_MODBUS = (
    "#separator \\x09\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tfunc\n"
    f"{TS}\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\tWRITE_SINGLE_REGISTER\n"
    f"{TS + 1}\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\t3\n"
    f"{TS + 2}\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\t-\n"
)


def test_tabular_conn_log_reach(tmp_path):
    path = _write(tmp_path, "conn.log", TABULAR_CONN)
    events = read_log(path)
    assert len(events) == 3
    ev = events[0]
    assert ev.action == ACTION_REACH
    assert ev.proto == "reach"
    assert ev.src_ip == "10.0.0.10" and ev.dst_ip == "10.0.1.50"
    assert ev.src_port == 49152 and ev.dst_port == 502
    assert ev.ts == TS


def test_tabular_modbus_log_actions(tmp_path):
    path = _write(tmp_path, "modbus.log", TABULAR_MODBUS)
    events = read_log(path)
    actions = [e.action for e in events]
    assert ACTION_WRITE in actions and ACTION_READ in actions
    # the "-" (unset) func row yields no event
    assert len(events) == 2
    write = [e for e in events if e.action == ACTION_WRITE][0]
    assert write.service == "FC6"


def test_json_logs(tmp_path):
    conn = [
        {"ts": TS, "uid": "C1", "id.orig_h": "10.0.0.10",
         "id.orig_p": 49152, "id.resp_h": "10.0.1.50", "id.resp_p": 502,
         "proto": "tcp"},
    ]
    modbus = [
        {"ts": TS, "uid": "C1", "id.orig_h": "10.0.0.10", "id.orig_p": 49152,
         "id.resp_h": "10.0.1.50", "id.resp_p": 502, "func": "6"},
    ]
    _write(tmp_path, "conn.log",
           "\n".join(json.dumps(r) for r in conn) + "\n")
    _write(tmp_path, "modbus.log",
           "\n".join(json.dumps(r) for r in modbus) + "\n")
    events = read_zeek_dir(tmp_path)
    reach = [e for e in events if e.action == ACTION_REACH]
    modbus_events = [e for e in events if e.proto == "modbus"]
    assert len(reach) == 1 and len(modbus_events) == 1
    assert modbus_events[0].action == ACTION_WRITE


def test_missing_log_is_not_an_error(tmp_path):
    _write(tmp_path, "conn.log", TABULAR_CONN)
    # dnp3.log and others absent: no error, no events from them
    events = read_zeek_dir(tmp_path)
    assert all(e.proto in ("reach", "modbus") for e in events)


def test_unknown_log_skipped(tmp_path):
    _write(tmp_path, "weird.log", "garbage\n")
    _write(tmp_path, "conn.log", TABULAR_CONN)
    events = read_zeek_dir(tmp_path)
    assert len(events) == 3


def test_dnp3_log(tmp_path):
    dnp3 = (
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tfc_request\n"
        f"{TS}\tC1\t10.0.0.10\t20000\t10.0.1.60\t20000\tDNP3_FC_DIRECT_OPERATE\n"
        f"{TS + 1}\tC1\t10.0.0.10\t20000\t10.0.1.60\t20000\tDNP3_FC_COLD_RESTART\n"
        f"{TS + 2}\tC1\t10.0.0.10\t20000\t10.0.1.60\t20000\tDNP3_FC_READ\n"
    )
    path = _write(tmp_path, "dnp3.log", dnp3)
    events = parse_log_file(path, "dnp3")
    actions = [e.action for e in events]
    assert actions == [ACTION_OPERATE, ACTION_RESET, ACTION_READ]
    assert all(e.proto == "dnp3" for e in events)


def test_nested_json_id_objects(tmp_path):
    conn = [
        {"ts": TS, "id": {"orig_h": "10.0.0.10", "orig_p": 49152,
                          "resp_h": "10.0.1.50", "resp_p": 502},
         "proto": "tcp"},
    ]
    path = _write(tmp_path, "conn.log", json.dumps(conn[0]) + "\n")
    events = read_log(path)
    assert events[0].src_ip == "10.0.0.10"


def test_corrupt_lines_tolerated(tmp_path):
    _write(tmp_path, "conn.log",
           "#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
           "not a real line with too few fields\n"
           f"{TS}\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\ttcp\n")
    events = read_log(tmp_path / "conn.log")
    assert len(events) == 1
