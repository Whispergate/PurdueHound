"""Build the BloodHound extension bundle ZIP from the schema/ directory.

The bundle is what BloodHound CE v9.9+ installs through OpenGraph management
or PUT /api/v2/extensions: schema.json, pz_rules.json and saved_queries.json
at the ZIP root, named PurdueHound-v<version>.zip after the version in
schema.json.

Usage:
    python scripts/build_bundle.py                     # writes PurdueHound-v0.1.1.zip
    python scripts/build_bundle.py --out my-bundle.zip # custom output path
"""

import argparse
import json
import os
import sys
import zipfile

COMPONENTS = ("schema.json", "pz_rules.json", "saved_queries.json")


def build(schema_dir: str, out: str) -> str:
    for name in COMPONENTS:
        path = os.path.join(schema_dir, name)
        if not os.path.isfile(path):
            print(f"build_bundle: missing component {path}", file=sys.stderr)
            sys.exit(2)
        try:
            json.load(open(path, encoding="utf-8"))
        except ValueError as exc:
            print(f"build_bundle: {path} is not valid JSON: {exc}", file=sys.stderr)
            sys.exit(2)
    version = json.load(open(os.path.join(schema_dir, "schema.json"),
                             encoding="utf-8"))["schema"]["version"]
    if not out:
        out = f"PurdueHound-{version}.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in COMPONENTS:
            zf.write(os.path.join(schema_dir, name), name)
    return out


def main():
    parser = argparse.ArgumentParser(description="Build the extension bundle ZIP")
    parser.add_argument("--schema-dir", default="schema",
                        help="directory holding schema.json, pz_rules.json, saved_queries.json")
    parser.add_argument("--out", default="",
                        help="output ZIP path (default: PurdueHound-<version>.zip)")
    args = parser.parse_args()
    out = build(args.schema_dir, args.out)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
