import json
import re
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from purduehound.queries import PREFIX, find_query_dir, build_bundle, parse_query

QUERY_DIR = Path(__file__).resolve().parents[1] / "queries"
ROOT = QUERY_DIR.parent
SCHEMA_DIR = ROOT / "schema"
FIXTURE = Path(__file__).parent / "fixtures" / "bundle_schema_expectations.json"


def _load(name):
    with open(SCHEMA_DIR / name, encoding="utf-8") as fh:
        return json.load(fh)


def _query_bodies():
    # The saved query keeps its // comment header, but these checks are about the
    # executable Cypher, so strip comment lines before scanning for kinds etc.
    for path in sorted(Path(QUERY_DIR).glob("*.cypher")):
        body = parse_query(str(path))["query"]
        code = "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith("//"))
        yield path.name, code


def test_starter_pack_has_exactly_the_ten_queries():
    files = sorted(p.name for p in Path(QUERY_DIR).glob("*.cypher"))
    assert len(files) == 10
    assert files == [f"{n:02d}-{name}.cypher" for n, name in enumerate([
        "all-ot-devices-by-purdue-level",
        "who-can-write-to-plcs",
        "ews-to-plc-program-paths",
        "it-hosts-bridging-into-ot",
        "owned-hosts-to-process-assets",
        "plcs-reachable-from-it",
        "read-and-write-full-control",
        "zone-crossing-edges",
        "historians-exposed-to-level-2",
        "plcs-without-write-access",
    ], 1)]
    assert [f[:2] for f in files] == [f"{n:02d}" for n in range(1, 11)]


def test_find_query_dir_prefers_explicit_over_cwd(tmp_path, monkeypatch):
    # The installed wheel ships no queries; resolution must be explicit-dir
    # > $PURDUEDHOUND_QUERIES > ./queries > source checkout.
    real = find_query_dir()
    assert real and (Path(real) / "01-all-ot-devices-by-purdue-level.cypher").exists()
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PURDUEDHOUND_QUERIES", raising=False)
    # No ./queries in tmp_path: falls through to the source checkout.
    assert Path(find_query_dir()).resolve() == QUERY_DIR.resolve()
    custom = tmp_path / "custom"
    custom.mkdir()
    (custom / "01-x.cypher").write_text("// x\nRETURN 1")
    assert Path(find_query_dir(str(custom))) == custom
    monkeypatch.setenv("PURDUEDHOUND_QUERIES", str(custom))
    assert Path(find_query_dir()) == custom


def test_parse_query_keeps_comment_header_in_query(tmp_path):
    # A number outside the starter pack falls back to the derived name.
    f = tmp_path / "42-contoso-gaps.cypher"
    text = "// First line.\n// Second line.\nMATCH (n:Purdue_PLC)\nRETURN n\n"
    f.write_text(text)
    assert parse_query(str(f)) == {
        "name": "PurdueHound 42 contoso gaps",
        "query": "// First line.\n// Second line.\nMATCH (n:Purdue_PLC)\nRETURN n",
        "description": "First line. Second line.",
    }


def test_parse_query_uses_the_curated_display_name(tmp_path):
    # Starter pack numbers get BloodHound-style display names, no tool prefix.
    f = tmp_path / "07-read-and-write-full-control.cypher"
    f.write_text("// x\nRETURN 1\n")
    assert parse_query(str(f))["name"] == "Read and Write Access to the Same Device"


def test_bundle_has_one_json_per_query(tmp_path):
    out = tmp_path / "q.zip"
    assert build_bundle(str(QUERY_DIR), str(out)) == 10
    with zipfile.ZipFile(out) as zf:
        names = zf.namelist()
        saved = [json.loads(zf.read(n)) for n in names]
    cypher = sorted(p.name for p in Path(QUERY_DIR).glob("*.cypher"))
    assert names == [c.replace(".cypher", ".json") for c in cypher]
    for q in saved:
        assert set(q) == {"name", "query", "description"}
        assert q["query"].startswith("//")
        assert "RETURN" in q["query"].upper()
        assert q["name"].strip()


def test_queries_name_only_kinds_the_model_defines():
    # A typo in a kind is a runtime error in BloodHound ("unable to map kinds").
    expectations = json.loads(FIXTURE.read_text())
    known = set(expectations["node_kinds"]) | set(expectations["relationship_kinds"]) | {"Computer"}
    seen = set()
    for name, body in _query_bodies():
        kinds = set(re.findall(r"\bPurdue_[A-Za-z]+\b", body))
        assert kinds, f"{name} names no Purdue kind"
        assert kinds <= known, f"{name}: unknown kinds {sorted(kinds - known)}"
        seen |= kinds
    assert len(seen) >= 12


def test_no_query_uses_union():
    # BloodHound CE rejects UNION ("oC_Union rule is not supported").
    for name, body in _query_bodies():
        assert not re.search(r"\bUNION\b", body, re.IGNORECASE), name


def test_query_05_anchors_at_owned_nodes():
    body = dict(_query_bodies())["05-owned-hosts-to-process-assets.cypher"]
    assert "owned = true" in body or "owned, false) = true" in body
    assert "Purdue_ProcessAsset" in body


def test_query_08_requires_different_zone_properties():
    body = dict(_query_bodies())["08-zone-crossing-edges.cypher"]
    assert "a.zone <> b.zone" in body
    assert "a.zone IS NOT NULL" in body and "b.zone IS NOT NULL" in body
    assert "Purdue_HostedIn" not in body


def test_query_10_finds_plcs_with_no_write_edges():
    body = dict(_query_bodies())["10-plcs-without-write-access.cypher"]
    assert "NOT (plc)-[:Purdue_CanWrite]-()" in body


def test_schema_json_matches_the_model():
    expectations = json.loads(FIXTURE.read_text())
    schema = _load("schema.json")
    assert set(schema) == {"schema", "node_kinds", "relationship_kinds"}
    assert schema["schema"]["name"] == expectations["schema_name"]
    assert schema["schema"]["namespace"] == expectations["namespace"]
    assert re.fullmatch(r"v\d+\.\d+\.\d+", schema["schema"]["version"])
    # Every node kind defined, with its icon from the model, nothing extra.
    node_names = [n["name"] for n in schema["node_kinds"]]
    assert node_names == list(expectations["node_kinds"])
    for node in schema["node_kinds"]:
        for field in ("display_name", "description", "is_display_kind", "icon", "color"):
            assert field in node, f"{node['name']}: missing {field}"
        assert node["icon"] == expectations["node_kinds"][node["name"]]
        assert node["is_display_kind"] is True
        assert not node["icon"].startswith("fa-")
    # Every edge kind defined and traversable, with abuse guidance, nothing extra.
    edge_names = [e["name"] for e in schema["relationship_kinds"]]
    assert edge_names == expectations["relationship_kinds"]
    for edge in schema["relationship_kinds"]:
        assert edge["is_traversable"] is True, edge["name"]
        assert set(edge["info"]) >= {"abuse", "overview"}, edge["name"]
        for section in ("abuse", "overview"):
            content = edge["info"][section]["markdown"]["content"]
            assert len(content) > 40, f"{edge['name']}: empty {section} section"


def test_schema_json_does_not_embed_optional_components():
    # BloodHound rejects a bundled schema.json that embeds pz_rules or queries.
    schema = _load("schema.json")
    assert "pz_rules" not in schema and "queries" not in schema


def test_pz_rules_seed_plcs_into_tier_zero():
    bundle = _load("pz_rules.json")
    assert set(bundle) == {"pz_rules"}
    rules = bundle["pz_rules"]
    assert len(rules) == 1
    rule = rules[0]
    assert rule["key"].startswith("Purdue_")
    assert rule["name"].strip()
    assert len(rule["seeds"]) == 1
    seed = rule["seeds"][0]
    assert seed["type"] == 2
    assert "Purdue_PLC" in seed["value"] and "RETURN" in seed["value"].upper()


def test_saved_queries_bundle_matches_the_cypher_files():
    bundle = _load("saved_queries.json")
    assert set(bundle) == {"queries"}
    queries = bundle["queries"]
    assert len(queries) == 10
    keys = [q["query_key"] for q in queries]
    assert len(set(keys)) == 10
    for q in queries:
        # Keys carry the extension NAMESPACE prefix, validated on bundle upload
        # ("privilege zone rule key ... is missing extension namespace prefix").
        assert q["query_key"].startswith("Purdue_")
        assert q["name"].strip()
        assert q["query"].strip()
        assert q["category"]
    # The bundled query text must be exactly what the .cypher file holds.
    for q in queries:
        number = q["query_key"].split("_")[1]
        path = next(Path(QUERY_DIR).glob(f"{number}-*.cypher"))
        assert q["query"] == parse_query(str(path))["query"]


def test_bundle_is_assemblable_and_well_formed():
    # All three components must be valid JSON at the ZIP root, and nothing else.
    components = ("schema.json", "pz_rules.json", "saved_queries.json")
    for name in components:
        _load(name)  # raises on invalid JSON
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in components:
            zf.writestr(name, (SCHEMA_DIR / name).read_text(encoding="utf-8"))
    with zipfile.ZipFile(io.BytesIO(buf.getvalue())) as zf:
        assert zf.namelist() == list(components)
