"""Zeek log readers for JSON and default tabular formats.

conn.log rows become ACTION_REACH events. Protocol logs such as modbus.log
are mapped to protocol events per PLAN.md section 2.1. A missing log file is
a missing source, never an error. Tabular files are recognized by their
#fields directive line, JSON files by a leading '{' on the first line. Zeek
unset values ("-") are treated as absent. In every log the originator
(id.orig_h) is the client and the responder (id.resp_h) is the server.
"""

import json
import os

from .protocols import (ACTION_OPERATE, ACTION_PROGRAM, ACTION_READ,
                        ACTION_RESET, ACTION_WRITE, ProtocolEvent)

# Zeek function name to Modbus function code, and FC to action.
MODBUS_FC_NAMES = {
    "READ_COILS": 1,
    "READ_DISCRETE_INPUTS": 2,
    "READ_HOLDING_REGISTERS": 3,
    "READ_INPUT_REGISTERS": 4,
    "WRITE_SINGLE_COIL": 5,
    "WRITE_SINGLE_REGISTER": 6,
    "WRITE_MULTIPLE_COILS": 15,
    "WRITE_MULTIPLE_REGISTERS": 16,
}
MODBUS_FC_ACTIONS = {
    1: ACTION_READ, 2: ACTION_READ, 3: ACTION_READ, 4: ACTION_READ,
    5: ACTION_WRITE, 6: ACTION_WRITE, 15: ACTION_WRITE, 16: ACTION_WRITE,
}

# DNP3 request function code names from Zeek's dnp3.log.
DNP3_FC_ACTIONS = {
    "DNP3_FC_READ": ACTION_READ,
    "DNP3_FC_OPERATE": ACTION_OPERATE,
    "DNP3_FC_DIRECT_OPERATE": ACTION_OPERATE,
    "DNP3_FC_DIRECT_OPERATE_NR": ACTION_OPERATE,
    "DNP3_FC_SELECT": ACTION_OPERATE,
    "DNP3_FC_COLD_RESTART": ACTION_RESET,
    "DNP3_FC_WARM_RESTART": ACTION_RESET,
    "DNP3_FC_INITIALIZE_DATA": ACTION_PROGRAM,
    "DNP3_FC_INITIALIZE_FILE": ACTION_PROGRAM,
}

# Fields inspected (in order) by the generic protocol log handler.
GENERIC_SERVICE_FIELDS = (
    "func", "function", "svc", "service", "command", "opcode", "verb",
    "rossvc", "reason", "bvlc_function", "apdu_type",
)

GENERIC_ACTION_KEYWORDS = (
    (("read", "browse", "get_multi", "getmulti"), ACTION_READ),
    (("write", "set_multi", "writemulti"), ACTION_WRITE),
    (("download", "upload", "program", "pou", "transfer"), ACTION_PROGRAM),
    (("operate", "command", "call", "method", "startdt", "control"), ACTION_OPERATE),
    (("reset", "restart", "reinit", "stop", "start"), ACTION_RESET),
)

# Log stems with protocol-specific handlers. Other known protocol logs fall
# through to the generic keyword handler.
STEM_PROTOCOLS = {
    "dnp3": "dnp3", "enip": "enip", "s7comm": "s7comm",
    "s7comm_plus": "s7comm_plus", "bacnet": "bacnet", "opcua": "opcua",
    "melsec": "melsec", "fins": "fins", "iec104": "iec104",
    "profinet": "profinet", "mms": "mms", "codesys": "codesys",
    "pcworx": "pcworx", "fox": "fox", "mqtt": "mqtt", "modbus": "modbus",
}


def read_zeek_dir(directory):
    """Read every recognized Zeek log in a directory. Returns events."""
    events = []
    for entry in sorted(os.listdir(directory)):
        path = os.path.join(directory, entry)
        if not os.path.isfile(path):
            continue
        stem = entry.split(".")[0]
        try:
            events.extend(parse_log_file(path, stem))
        except (OSError, ValueError, KeyError):
            # A broken log is a degraded source, never a fatal error.
            continue
    return events


def read_log(path):
    """Read a Zeek log file; the stem determines the log type."""
    stem = os.path.basename(path).split(".")[0]
    return parse_log_file(path, stem)


def parse_log_file(path, stem):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    if not lines:
        return []
    if lines[0].startswith("#"):
        records = _parse_tabular(lines)
    else:
        records = _parse_json(lines)
    handler = _row_handler(stem)
    events = []
    # Transaction logs (modbus, dnp3) may carry a REQ and a RESP row for the
    # same uid/tid pair when a log was written per-message rather than per
    # transaction; the pair is ONE event. Dedupe on (uid, tid); real Zeek
    # output (one row per pair) is unaffected.
    seen_pairs = set()
    for rec in records:
        pair = _transaction_key(rec)
        if pair is not None:
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
        event = handler(stem, rec)
        if event is not None:
            events.append(event)
    return events


def _transaction_key(rec):
    uid = _get(rec, "uid")
    tid = _get(rec, "tid")
    if uid is None or tid is None:
        return None
    return (uid, tid)


def _parse_tabular(lines):
    fields = None
    records = []
    for line in lines:
        line = line.rstrip("\n")
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if line.startswith("#") or not line:
            continue
        if fields is None:
            continue
        values = line.split("\t")
        rec = {}
        for name, value in zip(fields, values):
            rec[name] = None if value == "-" else value
        records.append(rec)
    return records


def _parse_json(lines):
    records = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict):
            records.append(rec)
    return records


def _get(rec, name):
    """Fetch a Zeek field, tolerating flat ("id.orig_h") and nested forms."""
    if name in rec and rec[name] is not None:
        return rec[name]
    prefix, _, leaf = name.partition(".")
    nested = rec.get(prefix)
    if isinstance(nested, dict):
        return nested.get(leaf)
    return None


def _num(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _ts(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _row_handler(stem):
    if stem == "conn":
        return _conn_row
    if stem == "modbus":
        return _modbus_row
    if stem == "dnp3":
        return _dnp3_row
    if stem in STEM_PROTOCOLS:
        return _generic_row
    return lambda stem, rec: None  # unrecognized log: skipped source


def _conn_row(stem, rec):
    src_ip = _get(rec, "id.orig_h")
    dst_ip = _get(rec, "id.resp_h")
    if not src_ip or not dst_ip:
        return None
    return ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip,
        src_mac=_get(rec, "orig_l2_addr"), dst_mac=_get(rec, "resp_l2_addr"),
        src_port=_num(_get(rec, "id.orig_p")), dst_port=_num(_get(rec, "id.resp_p")),
        proto="reach", action="reach", service="connect", ts=_ts(_get(rec, "ts")),
        properties={"transport": _get(rec, "proto") or "tcp"},
    )


def _modbus_row(stem, rec):
    raw = _get(rec, "func")
    fc = _modbus_fc(raw)
    action = MODBUS_FC_ACTIONS.get(fc)
    if action is None:
        return None
    props = {"func": raw}
    if _get(rec, "exception") is not None:
        props["exception"] = _get(rec, "exception")
    return ProtocolEvent(
        src_ip=_get(rec, "id.orig_h"), dst_ip=_get(rec, "id.resp_h"),
        src_mac=_get(rec, "orig_l2_addr"), dst_mac=_get(rec, "resp_l2_addr"),
        src_port=_num(_get(rec, "id.orig_p")), dst_port=_num(_get(rec, "id.resp_p")),
        proto="modbus", action=action, service=f"FC{fc}", ts=_ts(_get(rec, "ts")),
        properties=props,
    )


def _modbus_fc(raw):
    if raw is None:
        return None
    text = str(raw).strip()
    if text.lstrip("-").isdigit():
        return int(text) & 0x7F
    return MODBUS_FC_NAMES.get(text.upper())


def _dnp3_row(stem, rec):
    src_ip = _get(rec, "id.orig_h")
    dst_ip = _get(rec, "id.resp_h")
    if not src_ip or not dst_ip:
        return None
    fc = _get(rec, "fc_request")
    action = DNP3_FC_ACTIONS.get(str(fc).upper()) if fc else None
    if action is None:
        return None
    return ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip,
        src_mac=_get(rec, "orig_l2_addr"), dst_mac=_get(rec, "resp_l2_addr"),
        src_port=_num(_get(rec, "id.orig_p")), dst_port=_num(_get(rec, "id.resp_p")),
        proto="dnp3", action=action, service=str(fc), ts=_ts(_get(rec, "ts")),
        properties={"fc_request": fc},
    )


def _generic_row(stem, rec):
    src_ip = _get(rec, "id.orig_h")
    dst_ip = _get(rec, "id.resp_h")
    if not src_ip or not dst_ip:
        return None
    service = None
    for field in GENERIC_SERVICE_FIELDS:
        value = _get(rec, field)
        if isinstance(value, str) and value:
            service = value
            break
    if service is None:
        return None
    action = _keyword_action(service)
    if action is None:
        return None
    return ProtocolEvent(
        src_ip=src_ip, dst_ip=dst_ip,
        src_mac=_get(rec, "orig_l2_addr"), dst_mac=_get(rec, "resp_l2_addr"),
        src_port=_num(_get(rec, "id.orig_p")), dst_port=_num(_get(rec, "id.resp_p")),
        proto=STEM_PROTOCOLS[stem], action=action, service=service,
        ts=_ts(_get(rec, "ts")), properties={"service": service},
    )


def _keyword_action(service):
    lowered = service.lower()
    for keywords, action in GENERIC_ACTION_KEYWORDS:
        for keyword in keywords:
            if keyword in lowered:
                return action
    return None
