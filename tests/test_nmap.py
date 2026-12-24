"""Tests for the nmap XML parser."""

import textwrap

from purduehound.nmap import load_nmap_xml, parse_script_fields

NMAP_XML = textwrap.dedent("""\
    <?xml version="1.0"?>
    <nmaprun>
      <host>
        <address addr="10.0.1.50" addrtype="ipv4"/>
        <address addr="00:0E:8C:11:22:33" addrtype="mac" vendor="Siemens AG"/>
        <hostnames>
          <hostname name="plc01.lab" type="PTR"/>
          <hostname name="plc01" type="user"/>
        </hostnames>
        <os><osmatch name="Siemens S7 1200" accuracy="90"/></os>
        <ports>
          <port protocol="tcp" portid="102">
            <script id="s7-info" output="device_id=Siemens, ES2 Module: TSAP 02"/>
          </port>
        </ports>
      </host>
      <host>
        <address addr="10.0.1.60" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="502">
            <script id="modbus-discover" output="device_id=Sagacity Water PLC v1"/>
          </port>
        </ports>
      </host>
    </nmaprun>
""")


def test_load_nmap(tmp_path):
    path = tmp_path / "scan.xml"
    path.write_text(NMAP_XML, encoding="utf-8")
    devices = load_nmap_xml(path)
    assert len(devices) == 2
    plc = devices[0]
    assert plc["ips"] == ["10.0.1.50"]
    assert plc["mac"] == "00:0E:8C:11:22:33"
    assert plc["vendor"] == "Siemens AG"
    assert plc["name"] == "plc01"  # user hostname preferred over PTR
    assert plc["os"] == "Siemens S7 1200"
    assert plc["protocols"] == {"s7comm"}
    assert any("s7-info" in e for e in plc["evidence"])


def test_modbus_script_maps_protocol(tmp_path):
    path = tmp_path / "scan.xml"
    path.write_text(NMAP_XML, encoding="utf-8")
    devices = load_nmap_xml(path)
    assert devices[1]["protocols"] == {"modbus"}
    assert "modbus-discover" in devices[1]["scripts"]


def test_parse_script_fields():
    fields = parse_script_fields("device_id=Siemens, module: TSAP 02")
    assert fields["device_id"] == "Siemens"
    assert fields["module"] == "TSAP 02"


def test_no_hosts(tmp_path):
    path = tmp_path / "scan.xml"
    path.write_text('<nmaprun><host/></nmaprun>', encoding="utf-8")
    assert load_nmap_xml(path) == []
