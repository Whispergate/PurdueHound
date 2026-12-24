"""Tests for the CLI: export flow and graceful degradation."""

import json
from pathlib import Path

import pytest

from purduehound.cli import main
from tests.conftest import fixture, make_tcp_pkt, modbus_frame

scapy = pytest.importorskip("scapy")
from scapy.all import wrpcap  # noqa: E402


def _build_environment(tmp_path):
    """Synthetic OT capture plus supporting files."""
    packets = [
        # HMI 10.0.0.10 writes holding register on PLC 10.0.1.50 (3x)
        make_tcp_pkt("10.0.0.10", 49152, "10.0.1.50", 502, 1,
                     modbus_frame(1, 1, 6, b"\x00\x01\x00\x02")),
        make_tcp_pkt("10.0.0.10", 49152, "10.0.1.50", 502, 29,
                     modbus_frame(2, 1, 6, b"\x00\x01\x00\x03")),
        make_tcp_pkt("10.0.0.10", 49152, "10.0.1.50", 502, 57,
                     modbus_frame(3, 1, 6, b"\x00\x01\x00\x04")),
        # Reach only: HMI talks to an unregistered service
        make_tcp_pkt("10.0.0.10", 51000, "10.0.1.60", 8080, 1, b"GET /"),
    ]
    pcap = tmp_path / "lab.pcap"
    wrpcap(str(pcap), packets)

    (tmp_path / "devices.csv").write_text(
        "ip,mac,name,role,zone,notes\n"
        "10.0.1.50,AA:BB:CC:DD:EE:01,plc01,plc,,\n",
        encoding="utf-8")
    (tmp_path / "zones.yaml").write_text(
        "zones:\n"
        "  - name: Process\n"
        "    level: 2\n"
        "    subnets: [10.0.1.0/24]\n",
        encoding="utf-8")
    (tmp_path / "map.csv").write_text("device,asset\n10.0.1.50,boiler\n",
                                      encoding="utf-8")
    return pcap


def _export(tmp_path, pcap, *extra):
    out = tmp_path / "out.json"
    rc = main(["export", "--pcap", str(pcap), "--inventory",
               str(tmp_path / "devices.csv"), "--zones",
               str(tmp_path / "zones.yaml"), "--process-map",
               str(tmp_path / "map.csv"), "--min-connections", "1",
               "-o", str(out), *extra])
    return rc, out


def test_export_end_to_end(tmp_path):
    pcap = _build_environment(tmp_path)
    rc, out = _export(tmp_path, pcap)
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "graph" in data
    nodes = data["graph"]["nodes"]
    edges = data["graph"]["edges"]
    # The HMI is MAC-keyed (default synthetic NICs); the PLC keeps its CSV MAC.
    ids = {n["id"] for n in nodes}
    assert "AABBCCDDEE01" in ids and "020000000001" in ids and "BOILER" in ids
    kinds = {e["kind"] for e in edges}
    assert "Purdue_CanWrite" in kinds
    assert "Purdue_CanReach" in kinds
    assert "Purdue_Controls" in kinds
    assert "Purdue_HostedIn" in kinds
    plc = [n for n in nodes if n["id"] == "AABBCCDDEE01"][0]
    assert plc["properties"]["name"] == "plc01"
    assert plc["properties"]["zone"] == "Process"
    assert plc["properties"]["owned"] is False


def test_export_owned_flag(tmp_path):
    pcap = _build_environment(tmp_path)
    rc, out = _export(tmp_path, pcap, "--owned", "10.0.0.10")
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    props = {n["id"]: n["properties"] for n in data["graph"]["nodes"]}
    assert props["020000000001"]["owned"] is True


def test_export_fixture_pcap(tmp_path):
    pcap = fixture("modbus_pcap.pcap")
    out = tmp_path / "out.json"
    assert main(["export", "--pcap", str(pcap), "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["graph"]["nodes"]


def test_export_missing_pcap_file(tmp_path, capsys):
    rc = main(["export", "--pcap", str(tmp_path / "absent.pcap"),
               "-o", str(tmp_path / "out.json")])
    assert rc == 2
    assert "cannot read" in capsys.readouterr().err


def test_export_missing_zeek_dir(tmp_path, capsys):
    pcap = _build_environment(tmp_path)
    rc = main(["export", "--pcap", str(pcap), "--zeek",
               str(tmp_path / "nozeek"), "-o", str(tmp_path / "o.json")])
    assert rc == 2


def test_unavailable_subcommands_report_cleanly(tmp_path, capsys, monkeypatch):
    # icons/clear/queries hit a BloodHound API; against an unreachable
    # server the CLI must exit with code 2 and a message, not a traceback.
    for command in ("icons", "clear"):
        rc = main([command, "--url", "http://bh.invalid:8080",
                   "--token-id", "id", "--token-key", "key"])
        assert rc == 2
        assert "failed" in capsys.readouterr().err.lower()
    # queries with no findable .cypher directory exits nonzero with a hint
    import purduehound.queries as queries_mod
    monkeypatch.setattr(queries_mod, "find_query_dir", lambda explicit=None: None)
    rc = main(["queries", "-o", str(tmp_path / "q.zip")])
    assert rc == 2
    assert "no .cypher query directory" in capsys.readouterr().err
    # With the repo checkout present, queries succeeds (exit 0, not the count).
    monkeypatch.setattr(queries_mod, "find_query_dir",
                        lambda explicit=None: str(Path(__file__).resolve().parents[1] / "queries"))
    rc = main(["queries", "-o", str(tmp_path / "q.zip")])
    assert rc == 0


def test_export_requires_output(tmp_path):
    with pytest.raises(SystemExit):
        main(["export", "--pcap", str(tmp_path / "x.pcap")])


def test_pcap_and_zeek_produce_same_edges(tmp_path):
    """Golden-file cross-check: identical traffic via pcap and via Zeek
    logs must yield identical non-reach edges (PLAN.md P1 exit criteria)."""
    pcap = tmp_path / "same.pcap"
    wrpcap(str(pcap), [
        make_tcp_pkt("10.0.0.10", 49152, "10.0.1.50", 502, 1,
                     modbus_frame(1, 1, 6, b"\x00\x01\x00\x02")),
        make_tcp_pkt("10.0.0.10", 49152, "10.0.1.50", 502, 13,
                     modbus_frame(2, 1, 3, b"\x00\x00\x00\x0a")),
    ])
    zeek_dir = tmp_path / "zeek"
    zeek_dir.mkdir()
    # orig_l2_addr/resp_l2_addr carry the same MACs as the synthetic NICs so
    # both paths key devices identically.
    (zeek_dir / "conn.log").write_text(
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto"
        "\torig_l2_addr\tresp_l2_addr\n"
        "1700000000.0\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\ttcp"
        "\t02:00:00:00:00:01\t02:00:00:00:00:02\n",
        encoding="utf-8")
    (zeek_dir / "modbus.log").write_text(
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tfunc"
        "\torig_l2_addr\tresp_l2_addr\n"
        "1700000000.0\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\t6"
        "\t02:00:00:00:00:01\t02:00:00:00:00:02\n"
        "1700000001.0\tC1\t10.0.0.10\t49152\t10.0.1.50\t502\t3"
        "\t02:00:00:00:00:01\t02:00:00:00:00:02\n",
        encoding="utf-8")

    edges = {}
    for label, args in (
        ("pcap", ["export", "--pcap", str(pcap), "-o", str(tmp_path / "p.json")]),
        ("zeek", ["export", "--zeek", str(zeek_dir), "-o", str(tmp_path / "z.json")]),
    ):
        assert main(args) == 0, label
        data = json.loads((tmp_path / ("p.json" if label == "pcap" else "z.json"))
                          .read_text(encoding="utf-8"))
        edges[label] = {
            (e["kind"], e["start"]["value"], e["end"]["value"])
            for e in data["graph"]["edges"]
        }
    pcap_edges = {k for k in edges["pcap"] if k[0] != "Purdue_CanReach"}
    zeek_edges = {k for k in edges["zeek"] if k[0] != "Purdue_CanReach"}
    assert pcap_edges == zeek_edges
    assert {"Purdue_CanWrite", "Purdue_CanRead"} <= {k[0] for k in pcap_edges}
