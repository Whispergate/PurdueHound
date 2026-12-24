"""Command line interface, shaped after CAPHound: export / icons / clear /
queries.

The icons, clear and queries subcommands depend on purduehound.icons,
purduehound.clear and purduehound.queries; while those modules are not yet
present the subcommands report that and exit with code 2 instead of
crashing. Protocol parser modules are imported through
purduehound.pcap.load_parsers with missing modules skipped, so the export
path works before every protocol parser has been delivered.
"""

import argparse
import importlib
import os
import sys

from . import __version__
from .loader import Inventory, load_inventory_csv, load_process_map
from .opengraph import build_graph, write_graph
from . import roles as roles_mod
from . import zones as zones_mod
from . import zeek as zeek_mod
from . import nmap as nmap_mod


def _optional_module(name):
    try:
        return importlib.import_module(f"purduehound.{name}")
    except ImportError:
        return None


def build_parser():
    parser = argparse.ArgumentParser(
        prog="purduehound",
        description="BloodHound OpenGraph collector for OT/ICS device data",
    )
    parser.add_argument("--version", action="version",
                        version=f"purduehound {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_export = sub.add_parser("export", help="merge sources and build the graph")
    p_export.add_argument("--pcap", action="append", default=[],
                          metavar="FILE", help="pcap or pcapng capture, repeatable")
    p_export.add_argument("--zeek", metavar="DIR",
                          help="directory of Zeek logs (json or tabular)")
    p_export.add_argument("--nmap", metavar="FILE",
                          help="nmap XML from an ICS NSE scan (opt-in, active scanning)")
    p_export.add_argument("--inventory", metavar="CSV",
                          help="device inventory CSV (ip,mac,name,role,zone,notes)")
    p_export.add_argument("--zones", metavar="YAML",
                          help="zones.yaml mapping subnets to Purdue zones")
    p_export.add_argument("--process-map", metavar="CSV",
                          help="process map CSV (device,asset) for Purdue_Controls edges")
    p_export.add_argument("--owned", action="append", default=[],
                          metavar="IP|MAC|NAME", help="mark a device as owned, repeatable")
    p_export.add_argument("--it-bridge", action="store_true",
                          help="emit Purdue_CanBridge edges to AD Computers")
    p_export.add_argument("--min-connections", type=int, default=3, metavar="N",
                          help="minimum connections for a Purdue_CanReach edge (default 3)")
    p_export.add_argument("-o", "--output", required=True, metavar="FILE",
                          help="output OpenGraph JSON file")
    p_export.set_defaults(func=cmd_export)

    p_icons = sub.add_parser("icons", help="apply node icons in BloodHound")
    _api_arguments(p_icons)
    p_icons.add_argument("--color", action="store_true")
    p_icons.set_defaults(func=cmd_icons, module="icons", args=("--url", "--token-id", "--token-key"))

    p_clear = sub.add_parser("clear", help="delete all Purdue_* edges in BloodHound")
    _api_arguments(p_clear)
    p_clear.set_defaults(func=cmd_clear)

    p_queries = sub.add_parser("queries", help="build the saved queries ZIP bundle")
    p_queries.add_argument("-o", "--output", default="purduehound-queries.zip")
    p_queries.add_argument("--queries-dir", default=None,
                           help="directory of .cypher files (default: ./queries, "
                                "$PURDUEDHOUND_QUERIES, then the source checkout)")
    p_queries.set_defaults(func=cmd_queries)

    return parser


def cmd_export(args):
    inventory = Inventory()
    zone_list = []
    if args.zones:
        zone_list = zones_mod.load_zones(args.zones)
    if args.inventory:
        load_inventory_csv(args.inventory, inventory)
    if args.nmap:
        _merge_nmap(args.nmap, inventory)

    try:
        from .pcap import load_parsers, read_pcap
    except ImportError as exc:
        print(f"purduehound: pcap support unavailable: {exc}", file=sys.stderr)
        read_pcap = None

    if read_pcap is not None:
        load_parsers()
        for path in args.pcap:
            try:
                inventory.add_events(read_pcap(path), source="pcap")
            except OSError as exc:
                print(f"purduehound: cannot read {path}: {exc}", file=sys.stderr)
                return 2

    if args.zeek:
        if not _isdir(args.zeek):
            print(f"purduehound: Zeek log directory not found: {args.zeek}",
                  file=sys.stderr)
            return 2
        inventory.add_events(zeek_mod.read_zeek_dir(args.zeek), source="zeek")

    inventory.assign_zones(zone_list)
    roles_mod.assign_roles(inventory)
    inventory.mark_owned(args.owned)
    devices = inventory.finalize()

    process_map = load_process_map(args.process_map) if args.process_map else None
    graph = build_graph(
        devices,
        owned=args.owned,
        it_bridge=args.it_bridge,
        min_connections=args.min_connections,
        process_map=process_map,
    )
    write_graph(graph, args.output)
    nodes = len(graph["graph"]["nodes"])
    edges = len(graph["graph"]["edges"])
    print(f"wrote {nodes} nodes and {edges} edges to {args.output}")
    return 0


def _merge_nmap(path, inventory):
    import xml.etree.ElementTree as ET
    try:
        devices = nmap_mod.load_nmap_xml(path)
    except (OSError, ET.ParseError) as exc:
        print(f"purduehound: cannot parse nmap XML {path}: {exc}", file=sys.stderr)
        return
    for rec in devices:
        inventory.annotate(
            ip=rec["ips"][0] if rec["ips"] else None,
            mac=rec["mac"],
            name=rec["name"],
            vendor=rec["vendor"],
            notes=f"nmap os: {rec['os']}" if rec.get("os") else None,
            evidence=rec["evidence"],
            protocols=rec["protocols"],
            source="nmap",
        )


def _isdir(path):
    import os
    return os.path.isdir(path)


def _api_arguments(parser):
    """BloodHound API auth arguments shared by icons and clear.

    Accepts an API token (id + key) or a session JWT, from flags or the
    BH_TOKEN_ID / BH_TOKEN_KEY / BH_JWT environment variables, matching the
    CAPHound CLI."""
    parser.add_argument("--url", required=True,
                        help="BloodHound base URL, for example http://bloodhound:8080")
    parser.add_argument("--token-id", default=os.environ.get("BH_TOKEN_ID"),
                        help="API token ID (or BH_TOKEN_ID)")
    parser.add_argument("--token-key", default=os.environ.get("BH_TOKEN_KEY"),
                        help="API token key (or BH_TOKEN_KEY)")
    parser.add_argument("--jwt", default=os.environ.get("BH_JWT"),
                        help="session JWT instead of an API token (or BH_JWT)")


def _bloodhound_client(module, args):
    """Build the module's API client, or print why auth is missing."""
    client_cls = getattr(module, "Client", None)
    if client_cls is None:
        from .icons import Client as client_cls
    if not args.jwt and not (args.token_id and args.token_key):
        print("purduehound: give --token-id and --token-key, or --jwt "
              "(or set BH_TOKEN_ID/BH_TOKEN_KEY/BH_JWT)", file=sys.stderr)
        return None
    return client_cls(args.url, token_id=args.token_id,
                      token_key=args.token_key, jwt=args.jwt)


def cmd_icons(args):
    module = _optional_module("icons")
    if module is None:
        print("purduehound: 'icons' is not available yet: purduehound.icons "
              "is not implemented", file=sys.stderr)
        return 2
    client = _bloodhound_client(module, args)
    if client is None:
        return 1
    # apply_icons defaults to its own COLOR constant; --color is accepted for
    # CAPHound CLI parity and currently maps to that default.
    try:
        return module.apply_icons(client)
    except OSError as exc:
        print(f"purduehound: BloodHound request failed: {exc}", file=sys.stderr)
        return 2


def cmd_clear(args):
    module = _optional_module("clear")
    if module is None:
        print("purduehound: 'clear' is not available yet: purduehound.clear "
              "is not implemented", file=sys.stderr)
        return 2
    client = _bloodhound_client(module, args)
    if client is None:
        return 1
    try:
        return module.clear_database(client)
    except OSError as exc:
        print(f"purduehound: BloodHound request failed: {exc}", file=sys.stderr)
        return 2


def cmd_queries(args):
    module = _optional_module("queries")
    if module is None:
        print("purduehound: 'queries' is not available yet: purduehound.queries "
              "is not implemented", file=sys.stderr)
        return 2
    query_dir = module.find_query_dir(getattr(args, "queries_dir", None))
    if query_dir is None:
        print("purduehound: no .cypher query directory found. Run from a repo "
              "clone (./queries), set PURDUEDHOUND_QUERIES, or pass --queries-dir",
              file=sys.stderr)
        return 2
    try:
        count = module.build_bundle(query_dir, args.output)
    except OSError as exc:
        print(f"purduehound: cannot build query bundle: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {count} saved queries to {args.output}")
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except BrokenPipeError:
        return 1


if __name__ == "__main__":
    sys.exit(main())
