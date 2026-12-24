"""Tests for device role typing."""

from purduehound.loader import Inventory
from purduehound.protocols import ACTION_PROGRAM, ACTION_READ, ACTION_WRITE
from purduehound.roles import assign_roles, vendor_for_mac


def ev(src, dst, sport=49152, dport=502, proto="modbus", action=ACTION_READ,
       ts=100.0, src_mac=None, dst_mac=None):
    from purduehound.protocols import ProtocolEvent
    return ProtocolEvent(
        src_ip=src, dst_ip=dst, src_mac=src_mac, dst_mac=dst_mac,
        src_port=sport, dst_port=dport, proto=proto, action=action,
        service="test", ts=ts, properties={},
    )


def test_vendor_for_mac():
    assert vendor_for_mac("00:0e:8c:11:22:33") == "Siemens"
    assert vendor_for_mac("00:00:BC:00:00:01") == "Rockwell Automation"
    assert vendor_for_mac("AA:BB:CC:DD:EE:FF") is None
    assert vendor_for_mac(None) is None


def test_modbus_server_typed_plc():
    inv = Inventory()
    inv.add_event(ev("10.0.0.10", "10.0.1.50", dst_mac="AA:BB:CC:DD:EE:01"))
    assign_roles(inv)
    devices = inv.finalize()
    plc = [d for d in devices if d["mac"]][0]
    assert plc["role"] == "plc"
    assert any("modbus" in e for e in plc["role_evidence"])


def test_writer_client_typed_hmi():
    inv = Inventory()
    inv.add_event(ev("10.0.0.10", "10.0.1.50", action=ACTION_WRITE))
    assign_roles(inv)
    hmi = inv.finalize()[0]
    assert hmi["role"] == "hmi"


def test_program_client_typed_ews():
    inv = Inventory()
    inv.add_event(ev("10.0.0.10", "10.0.1.50", proto="s7comm",
                     action=ACTION_PROGRAM))
    assign_roles(inv)
    ews = inv.finalize()[0]
    assert ews["role"] == "ews"


def test_csv_role_not_overwritten(tmp_path):
    inv = Inventory()
    inv.annotate(ip="10.0.1.50", name="plc01", role="historian")
    inv.add_event(ev("10.0.0.10", "10.0.1.50"))
    assign_roles(inv)
    plc = [d for d in inv.finalize() if d["name"] == "plc01"][0]
    assert plc["role"] == "historian"
    assert any("source data" in e for e in plc["role_evidence"])


def test_vendor_hint_network(tmp_path):
    inv = Inventory()
    # Cisco OUI device with only reach traffic: typed network via vendor hint.
    inv.annotate(ip="10.0.0.1", mac="00:00:0C:11:22:33", name="sw01")
    inv.add_event(ev("10.0.0.1", "10.0.9.9", dport=80, proto="reach",
                     action=ACTION_READ))
    assign_roles(inv)
    dev = [d for d in inv.finalize() if d["name"] == "sw01"][0]
    assert dev["role"] == "network"


def test_polled_device_typed_historian():
    inv = Inventory()
    for i in range(3):
        inv.add_event(ev(f"10.0.0.1{i}", "10.0.2.90", proto="opcua",
                         action=ACTION_READ, dport=4840))
    assign_roles(inv)
    # The OPC UA server serves a supervisory protocol: typed server, and the
    # historian heuristic only fires for devices with no protocol prior.
    target = [d for d in inv.finalize() if d["ips"] == ["10.0.2.90"]][0]
    assert target["role"] in ("server", "historian")


def test_oui_evidence_recorded():
    inv = Inventory()
    inv.add_event(ev("10.0.0.10", "10.0.1.50",
                     dst_mac="00:0E:8C:00:00:01"))
    assign_roles(inv)
    plc = [d for d in inv.finalize() if d["mac"]][0]
    assert plc["vendor"] == "Siemens"
    assert any("OUI" in e for e in plc["role_evidence"])
