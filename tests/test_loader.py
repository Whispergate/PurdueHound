"""Tests for the inventory loader and merging."""

import textwrap

from purduehound.loader import (Inventory, load_inventory_csv,
                                load_process_map)
from purduehound.protocols import ACTION_REACH, ACTION_WRITE, ProtocolEvent


def ev(src, dst, sport=49152, dport=502, proto="modbus", action=ACTION_WRITE,
       ts=100.0, src_mac=None, dst_mac=None):
    return ProtocolEvent(
        src_ip=src, dst_ip=dst, src_mac=src_mac, dst_mac=dst_mac,
        src_port=sport, dst_port=dport, proto=proto, action=action,
        service="test", ts=ts, properties={},
    )


def test_merge_by_mac_upgrades_ip_key():
    inv = Inventory()
    inv.add_event(ev("10.0.0.10", "10.0.1.50"))
    inv.add_event(ev("10.0.0.10", "10.0.1.50", ts=200.0,
                     src_mac=None, dst_mac="AA:BB:CC:DD:EE:01"))
    devices = inv.finalize()
    plc = [d for d in devices if d["ips"] == ["10.0.1.50"]]
    assert len(plc) == 1
    assert plc[0]["mac"] == "AA:BB:CC:DD:EE:01"
    keys = {d["key"] for d in devices}
    assert "AABBCCDDEE01" in keys
    assert "10.0.1.50" not in keys


def test_ip_history_and_first_last_seen():
    inv = Inventory()
    # One MAC-keyed PLC seen at two IPs across rotated captures.
    inv.add_event(ev("10.0.0.10", "10.0.1.50", ts=100.0,
                     dst_mac="AA:BB:CC:DD:EE:01"))
    inv.add_event(ev("10.0.0.10", "10.0.1.51", ts=300.0,
                     dst_mac="AA:BB:CC:DD:EE:01"))
    inv.add_event(ev("10.0.0.10", "10.0.1.50", ts=200.0,
                     dst_mac="AA:BB:CC:DD:EE:01"))
    devices = inv.finalize()
    assert len(devices) == 2  # client plus one MAC-keyed PLC
    plc = [d for d in devices if d["mac"]][0]
    assert plc["first_seen"] == 100.0
    assert plc["last_seen"] == 300.0
    assert plc["ip_history"] == ["10.0.1.50", "10.0.1.51"]


def test_access_counts_and_protocols():
    inv = Inventory()
    for ts in (1.0, 2.0, 3.0):
        inv.add_event(ev("10.0.0.10", "10.0.1.50", ts=ts))
    inv.add_event(ev("10.0.0.10", "10.0.1.50", proto="reach",
                     action=ACTION_REACH, ts=4.0))
    devices = inv.finalize()
    client = devices[0]
    entry = client["access"]["10.0.1.50"]
    assert entry["count"] == 4
    assert entry["actions"][ACTION_WRITE] == 3
    assert entry["actions"][ACTION_REACH] == 1
    assert client["protocols"] == {"modbus"}
    assert devices[1]["serves"] == {"modbus"}


def test_inventory_csv(tmp_path):
    csv = tmp_path / "devices.csv"
    csv.write_text(textwrap.dedent("""\
        ip,mac,name,role,zone,notes
        10.0.1.50,AA:BB:CC:DD:EE:01,plc01,plc,Level 2,test note
        10.0.0.10,,hmi01,hmi,,
    """), encoding="utf-8")
    inv = Inventory()
    load_inventory_csv(csv, inv)
    devices = inv.finalize()
    assert len(devices) == 2
    plc = [d for d in devices if d["name"] == "plc01"][0]
    assert plc["role"] == "plc"
    assert plc["zone"] == "Level 2"
    assert plc["notes"] == "test note"
    assert plc["mac"] == "AA:BB:CC:DD:EE:01"


def test_csv_role_survives_events(tmp_path):
    csv = tmp_path / "devices.csv"
    csv.write_text("ip,mac,name,role,zone,notes\n10.0.1.50,,plc01,plc,,\n",
                   encoding="utf-8")
    inv = Inventory()
    load_inventory_csv(csv, inv)
    inv.add_event(ev("10.0.0.10", "10.0.1.50"))
    devices = inv.finalize()
    assert [d for d in devices if d["name"] == "plc01"][0]["role"] == "plc"


def test_mark_owned():
    inv = Inventory()
    inv.add_event(ev("10.0.0.10", "10.0.1.50",
                     src_mac="AA:BB:CC:DD:EE:02", dst_mac="AA:BB:CC:DD:EE:01"))
    inv.mark_owned(["10.0.0.10"])
    devices = inv.finalize()
    by_key = {d["key"]: d for d in devices}
    assert by_key["AABBCCDDEE02"]["owned"] is True
    assert by_key["AABBCCDDEE01"]["owned"] is False
    inv.mark_owned(["AA:BB:CC:DD:EE:01"])
    devices = inv.finalize()
    by_key = {d["key"]: d for d in devices}
    assert by_key["AABBCCDDEE01"]["owned"] is True


def test_process_map(tmp_path):
    csv = tmp_path / "map.csv"
    csv.write_text("device,asset\n10.0.1.50,boiler-01\n", encoding="utf-8")
    assert load_process_map(csv) == {"10.0.1.50": "boiler-01"}


def test_self_event_dropped():
    inv = Inventory()
    inv.add_event(ev("10.0.0.10", "10.0.0.10"))
    assert inv.finalize()[0]["access"] == {}
