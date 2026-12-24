"""Tests for zones.yaml parsing and subnet assignment."""

import textwrap

import pytest

from purduehound.zones import assign, load_zones, parse_zones_text

YAML_INLINE = textwrap.dedent("""\
    zones:
      - name: Level 3 Site Operations
        level: 3
        subnets: [10.0.3.0/24, 10.0.4.0/24]
      - name: Level 2 Process
        level: 2
        subnets:
          - 10.0.2.0/24
""")

YAML_BLOCK = textwrap.dedent("""\
    zones:
      - name: Level 1 Safety
        level: 1  # safety zone
        subnets:
          - 10.1.0.0/16
""")


def test_parse_inline_list():
    zones = parse_zones_text(YAML_INLINE)
    assert [z.name for z in zones] == ["Level 3 Site Operations",
                                       "Level 2 Process"]
    assert [z.level for z in zones] == [3, 2]
    assert len(zones[0].networks) == 2


def test_parse_block_list_and_comments():
    zones = parse_zones_text(YAML_BLOCK)
    assert len(zones) == 1
    assert zones[0].name == "Level 1 Safety"
    assert zones[0].level == 1


def test_assign_longest_prefix():
    zones = parse_zones_text(textwrap.dedent("""\
        zones:
          - name: Wide
            level: 3
            subnets: [10.0.0.0/8]
          - name: Narrow
            level: 2
            subnets: [10.0.2.0/24]
    """))
    assert assign(zones, "10.0.2.55") == ("Narrow", 2)
    assert assign(zones, "10.9.0.1") == ("Wide", 3)
    assert assign(zones, "192.168.1.1") == (None, None)


def test_load_zones_from_file(tmp_path):
    path = tmp_path / "zones.yaml"
    path.write_text(YAML_INLINE, encoding="utf-8")
    zones = load_zones(path)
    assert len(zones) == 2


def test_bad_subnet_ignored():
    zones = parse_zones_text(textwrap.dedent("""\
        zones:
          - name: Broken
            level: 2
            subnets: [not-a-subnet, 10.0.2.0/24]
    """))
    # the malformed entry is skipped, valid entries still match
    assert assign(zones, "10.0.2.1") == ("Broken", 2)
    assert assign(zones, "192.168.0.1") == (None, None)


def test_missing_file_raises(tmp_path):
    with pytest.raises(OSError):
        load_zones(tmp_path / "absent.yaml")
