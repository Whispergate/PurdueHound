"""Build a BloodHound CE saved-query import bundle from the .cypher files.

BloodHound CE imports a ZIP of JSON files through Explore > Cypher > Saved Queries
> Import, or POST /api/v2/saved-queries/import. Each JSON file holds one query:
{"name": ..., "query": ..., "description": ...}.

The .cypher files are data, not code, so they are not packaged inside the
installed wheel. The query directory is resolved in order: an explicit
directory argument, $PURDUEDHOUND_QUERIES, a ./queries directory in the
current working directory (the repo-clone workflow), and finally the
source checkout next to the module for editable installs.
"""
import json
import os
import zipfile

PREFIX = "PurdueHound"


def find_query_dir(explicit: str | None = None) -> str | None:
    """Locate the .cypher query directory; None when nothing exists."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("PURDUEDHOUND_QUERIES")
    if env:
        candidates.append(env)
    candidates.append(os.path.join(os.getcwd(), "queries"))
    # Editable / source installs keep the package one level below the repo root.
    candidates.append(os.path.join(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))), "queries"))
    for candidate in candidates:
        if candidate and os.path.isdir(candidate) \
                and any(f.endswith(".cypher") for f in os.listdir(candidate)):
            return candidate
    return None


def parse_query(path: str) -> dict:
    """Turn a .cypher file into a saved query. The leading // lines become the
    description; the query keeps the full file text, comment header included, so
    the docs are visible when the saved query opens in the Cypher editor.
    BloodHound CE's Cypher parser accepts leading // comment lines."""
    stem = os.path.splitext(os.path.basename(path))[0]
    with open(path) as fh:
        text = fh.read()
    comment = []
    for line in text.splitlines():
        if line.lstrip().startswith("//"):
            comment.append(line.lstrip()[2:].strip())
        else:
            break
    number, _, rest = stem.partition("-")
    return {
        "name": f"{PREFIX} {number} {rest.replace('-', ' ')}".strip(),
        "query": text.strip(),
        "description": " ".join(comment),
    }


def build_bundle(query_dir: str, output: str) -> int:
    """Write one JSON file per .cypher file into a ZIP. Return the number of queries."""
    files = sorted(f for f in os.listdir(query_dir) if f.endswith(".cypher"))
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in files:
            saved = parse_query(os.path.join(query_dir, name))
            zf.writestr(os.path.splitext(name)[0] + ".json", json.dumps(saved, indent=2))
    return len(files)
