import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.build_bundle import build

SCHEMA_DIR = Path(__file__).resolve().parents[1] / "schema"


def test_build_bundle_names_the_zip_after_the_schema_version(tmp_path):
    # With no --out, the bundle is named after the schema version.
    out = build(str(SCHEMA_DIR), "")
    out_path = Path(out)
    assert out_path.name == "PurdueHound-v0.1.1.zip"
    with zipfile.ZipFile(out_path) as zf:
        assert zf.namelist() == ["schema.json", "pz_rules.json", "saved_queries.json"]


def test_build_bundle_honors_a_custom_out_path(tmp_path):
    out = build(str(SCHEMA_DIR), str(tmp_path / "bundle.zip"))
    with zipfile.ZipFile(out) as zf:
        assert zf.namelist() == ["schema.json", "pz_rules.json", "saved_queries.json"]
        schema = json.loads(zf.read("schema.json"))
        assert schema["schema"]["version"].startswith("v")


def test_build_bundle_refuses_a_broken_component(tmp_path):
    broken = tmp_path / "schema"
    broken.mkdir()
    (broken / "schema.json").write_text("{not json")
    import pytest
    with pytest.raises(SystemExit):
        build(str(broken), str(tmp_path / "bundle.zip"))
