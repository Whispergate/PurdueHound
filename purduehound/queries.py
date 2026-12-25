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

# Display names in BloodHound's saved-query style (compare "All Domain
# Admins", "Map domain trusts"): no tool prefix, no file number. The
# query_key keeps the stable number for ordering and updates.
NAME_TITLES = {
    "01": "All OT Devices by Purdue Level",
    "02": "Who Can Write to PLCs",
    "03": "EWS Program Paths into PLCs",
    "04": "IT Hosts Bridging into OT",
    "05": "Owned Host to Process Asset Paths",
    "06": "PLCs Reachable from IT",
    "07": "Read and Write Access to the Same Device",
    "08": "Zone Crossing Traffic",
    "09": "Historians Exposed to Level 2 and Below",
    "10": "PLCs Without Observed Write Access",
}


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
        "name": NAME_TITLES.get(number, f"{PREFIX} {number} {rest.replace('-', ' ')}".strip()),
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
