"""Tests for the OpenGraph builder (PLAN.md section 3 rules)."""

from purduehound.loader import Inventory
from purduehound.opengraph import EDGE_KINDS, build_graph
from purduehound.protocols import ACTION_REACH, ACTION_WRITE, ProtocolEvent


def make_devices():
    inv = Inventory()
    # HMI client writes to a MAC-keyed PLC three times plus a reach.
    for ts in (1.0, 2.0, 3.0):
        inv.add_event(ProtocolEvent(
            src_ip="10.0.0.10", dst_ip="10.0.1.50",
            src_mac=None, dst_mac="AA:BB:CC:DD:EE:01",
            src_port=49152, dst_port=502, proto="modbus",
            action=ACTION_WRITE, service="FC6", ts=ts, properties={},
        ))
    inv.add_event(ProtocolEvent(
        src_ip="10.0.0.10", dst_ip="10.0.1.50",
        src_mac=None, dst_mac="AA:BB:CC:DD:EE:01",
        src_port=49152, dst_port=502, proto="reach",
        action=ACTION_REACH, service="connect", ts=4.0, properties={},
    ))
    inv.annotate(ip="10.0.0.10", name="HMI01", role="hmi")
    roles_devices = inv.finalize()
    return roles_devices


def test_node_id_mac_else_ip_uppercase_no_colons():
    graph = build_graph(make_devices())
    ids = {n["id"] for n in graph["graph"]["nodes"]}
    assert "AABBCCDDEE01" in ids
    assert "10.0.0.10" in ids
    assert all(":" not in i for i in ids)


def test_tool_tag_kind_on_all_nodes():
    graph = build_graph(make_devices())
    for node in graph["graph"]["nodes"]:
        assert "PurdueHound" in node["kinds"]
        assert node["kinds"][0].startswith("Purdue_")


def test_edge_kinds_within_plan():
    graph = build_graph(make_devices())
    for edge in graph["graph"]["edges"]:
        assert edge["kind"] in EDGE_KINDS


def test_write_and_reach_edges_with_properties():
    graph = build_graph(make_devices(), min_connections=1)
    edges = {(e["kind"], e["start"]["value"], e["end"]["value"])
             for e in graph["graph"]["edges"]}
    assert ("Purdue_CanWrite", "10.0.0.10", "AABBCCDDEE01") in edges
    assert ("Purdue_CanReach", "10.0.0.10", "AABBCCDDEE01") in edges
    write_edge = [e for e in graph["graph"]["edges"]
                  if e["kind"] == "Purdue_CanWrite"][0]
    assert write_edge["start"]["match_by"] == "id"
    assert write_edge["end"]["match_by"] == "id"
    assert "modbus" in write_edge["properties"]["proto"]


def test_min_connections_filters_reach():
    graph = build_graph(make_devices(), min_connections=5)
    kinds = {e["kind"] for e in graph["graph"]["edges"]}
    assert "Purdue_CanReach" not in kinds
    assert "Purdue_CanWrite" in kinds  # protocol edges are not thresholded


def test_no_stub_edges():
    graph = build_graph(make_devices(), min_connections=1)
    node_ids = {n["id"] for n in graph["graph"]["nodes"]}
    for edge in graph["graph"]["edges"]:
        if edge["start"]["match_by"] == "id":
            assert edge["start"]["value"] in node_ids
        if edge["end"]["match_by"] == "id":
            assert edge["end"]["value"] in node_ids


def test_owned_flag():
    graph = build_graph(make_devices(), owned=("10.0.0.10",))
    props = {n["id"]: n["properties"] for n in graph["graph"]["nodes"]}
    assert props["10.0.0.10"]["owned"] is True
    assert props["AABBCCDDEE01"]["owned"] is False


def test_zone_nodes_and_hosted_in():
    devices = make_devices()
    for dev in devices:
        if dev["ips"] == ["10.0.1.50"]:
            dev["zone"] = "Level 2 Process"
            dev["purdue_level"] = 2
    graph = build_graph(devices)
    zones = [n for n in graph["graph"]["nodes"]
             if n["kinds"][0] == "Purdue_Zone"]
    assert len(zones) == 1
    assert zones[0]["id"] == "LEVEL 2 PROCESS"
    hosted = [e for e in graph["graph"]["edges"]
              if e["kind"] == "Purdue_HostedIn"]
    assert len(hosted) == 1
    assert hosted[0]["end"]["value"] == "LEVEL 2 PROCESS"


def test_process_map_creates_controls_edge():
    graph = build_graph(make_devices(),
                        process_map={"10.0.1.50": "boiler-01"})
    assets = [n for n in graph["graph"]["nodes"]
              if n["kinds"][0] == "Purdue_ProcessAsset"]
    assert len(assets) == 1
    controls = [e for e in graph["graph"]["edges"]
                if e["kind"] == "Purdue_Controls"]
    assert len(controls) == 1
    assert controls[0]["start"]["value"] == "AABBCCDDEE01"
    assert controls[0]["end"]["value"] == "BOILER01"


def test_process_map_unmatched_is_skipped(capsys):
    graph = build_graph(make_devices(), process_map={"10.9.9.9": "x"})
    assert not any(e["kind"] == "Purdue_Controls"
                   for e in graph["graph"]["edges"])
    assert "process map" in capsys.readouterr().err


def test_it_bridge_match_by_property():
    devices = make_devices()
    # The HMI is named, serves no control protocol, and talks to the PLC.
    for dev in devices:
        if dev["ips"] == ["10.0.0.10"]:
            dev["role"] = "server"
    graph = build_graph(devices, it_bridge=True)
    bridges = [e for e in graph["graph"]["edges"]
               if e["kind"] == "Purdue_CanBridge"]
    assert len(bridges) == 1
    assert bridges[0]["start"]["match_by"] == "property"
    matcher = bridges[0]["start"]["property_matchers"][0]
    assert matcher == {"key": "name", "operator": "equals", "value": "HMI01"}
    assert bridges[0]["start"]["kind"] == "Computer"
    assert bridges[0]["end"]["value"] == "AABBCCDDEE01"


def test_it_bridge_off_by_default():
    graph = build_graph(make_devices())
    assert not any(e["kind"] == "Purdue_CanBridge"
                   for e in graph["graph"]["edges"])
