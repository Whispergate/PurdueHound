"""BloodHound OpenGraph JSON builder (PLAN.md section 3).

Nodes are Purdue_* device nodes plus Purdue_Zone and Purdue_ProcessAsset
containers. Every node carries the tool tag kind "PurdueHound" as its second
kind (kinds-based tagging instead of metadata.source_kind, so SharpHound and
AzureHound data are never retagged). Node ids are MAC-else-IP with colons
stripped, uppercased. Edges reference endpoints by id; the AD Computer
bridge edge uses match_by property on the name. Edges are never emitted to
targets absent from the collected data (no stub nodes).

Edge direction follows the attack, not the protocol conversation: the client
that writes, programs, operates or reads attacks the device it talks to.
"""

import sys

from .protocols import (ACTION_OPERATE, ACTION_PROGRAM, ACTION_READ,
                        ACTION_REACH, ACTION_RESET, ACTION_WRITE)

EDGE_KINDS = (
    "Purdue_CanReach",
    "Purdue_CanWrite",
    "Purdue_CanProgram",
    "Purdue_CanOperate",
    "Purdue_CanRead",
    "Purdue_CanReset",
    "Purdue_Controls",
    "Purdue_HostedIn",
    "Purdue_CanBridge",
)

ACTION_TO_EDGE = {
    ACTION_REACH: "Purdue_CanReach",
    ACTION_READ: "Purdue_CanRead",
    ACTION_WRITE: "Purdue_CanWrite",
    ACTION_PROGRAM: "Purdue_CanProgram",
    ACTION_OPERATE: "Purdue_CanOperate",
    ACTION_RESET: "Purdue_CanReset",
}

ROLE_KINDS = {
    "plc": "Purdue_PLC",
    "hmi": "Purdue_HMI",
    "ews": "Purdue_EWS",
    "historian": "Purdue_Historian",
    "server": "Purdue_Server",
    "network": "Purdue_NetworkDevice",
    "process_asset": "Purdue_ProcessAsset",
}

DEFAULT_KIND = "Purdue_Server"
TOOL_TAG = "PurdueHound"


def normalize_id(value):
    """Node id form: no colons or dashes, uppercase."""
    return value.replace(":", "").replace("-", "").strip().upper() if value else None


def node_id(dev):
    """MAC preferred over IP, survives DHCP."""
    if dev.get("mac"):
        return normalize_id(dev["mac"])
    if dev["ips"]:
        return dev["ips"][0].upper()
    return dev["key"].upper()


def _kind_for(dev):
    role = dev.get("role")
    if role in ROLE_KINDS:
        return ROLE_KINDS[role]
    if dev.get("serves"):
        return "Purdue_PLC"
    return DEFAULT_KIND


def _clean_props(props):
    return {k: v for k, v in props.items() if v is not None and v != []}


def _device_node(dev, owned_ids=None):
    dev_id = node_id(dev)
    owned = dev.get("owned", False)
    if owned_ids:
        tokens = {dev["key"], normalize_id(dev.get("mac") or "")}
        tokens.update(normalize_id(ip) for ip in dev["ips"])
        tokens.add(normalize_id(dev.get("name") or ""))
        if tokens & owned_ids:
            owned = True
    props = {
        "name": dev.get("name") or dev_id,
        "ip_addresses": sorted(dev.get("ips") or []),
        "mac": dev.get("mac"),
        "vendor": dev.get("vendor"),
        "purdue_level": dev.get("purdue_level"),
        "zone": dev.get("zone"),
        "protocols": sorted(dev.get("protocols") or ()),
        "first_seen": dev.get("first_seen"),
        "last_seen": dev.get("last_seen"),
        "owned": owned,
        "role_evidence": list(dev.get("role_evidence") or ()),
    }
    if len(dev.get("ip_history") or []) > 1:
        props["ip_history"] = sorted(set(dev["ip_history"]))
    if dev.get("notes"):
        props["notes"] = dev["notes"]
    kind = _kind_for(dev)
    return {"id": dev_id, "kinds": [kind, TOOL_TAG],
            "properties": _clean_props(props)}, kind


def _zone_id(zone_name):
    return normalize_id(zone_name)


def _asset_id(asset_name):
    return normalize_id(asset_name)


def _match_device(devices, token):
    norm = normalize_id(token)
    for dev in devices:
        keys = {dev["key"], normalize_id(dev.get("mac") or "")}
        keys.update(ip.upper() for ip in dev["ips"])
        keys.add(normalize_id(dev.get("name") or ""))
        if norm in keys:
            return dev
    return None


def build_graph(devices, *, owned=(), it_bridge=False, min_connections=3,
                process_map=None):
    """Build the OpenGraph payload dict from finalized device records.

    devices: list of device dicts from loader.Inventory.finalize().
    owned: repeatable ip/mac/name tokens marking operator-controlled hosts.
    it_bridge: emit Purdue_CanBridge edges from named IT-side hosts.
    min_connections: minimum aggregated connections for Purdue_CanReach.
    process_map: {device token: asset name} filling Purdue_Controls edges.
    """
    owned_ids = {normalize_id(t) for t in owned if t} or None
    index = {node_id(dev): dev for dev in devices}
    nodes = []
    edges = {}
    zone_nodes = {}

    for dev in devices:
        node, kind = _device_node(dev, owned_ids)
        nodes.append(node)
        if dev.get("zone"):
            zid = _zone_id(dev["zone"])
            if zid not in zone_nodes:
                zone_nodes[zid] = {
                    "id": zid,
                    "kinds": ["Purdue_Zone", TOOL_TAG],
                    "properties": _clean_props({
                        "name": dev["zone"],
                        "purdue_level": dev.get("purdue_level"),
                    }),
                }
            _add_edge(edges, "Purdue_HostedIn", node["id"], zid,
                      {"proto": "zone"})

    # Access-derived edges: client -> device, per action.
    for dev in devices:
        src_id = node_id(dev)
        for peer_key, entry in dev.get("access", {}).items():
            peer = index.get(peer_key)
            if peer is None:
                continue  # never emit stub edges to unseen targets
            dst_id = node_id(peer)
            for action, count in entry["actions"].items():
                kind = ACTION_TO_EDGE.get(action)
                if kind is None:
                    continue
                if kind == "Purdue_CanReach" and count < min_connections:
                    continue
                _add_edge(edges, kind, src_id, dst_id, {
                    "proto": ",".join(sorted(entry["protos"])),
                    "count": count,
                })

    # Process asset nodes and Purdue_Controls edges (CSV annotation only).
    for token, asset in (process_map or {}).items():
        dev = _match_device(devices, token)
        if dev is None:
            print(f"purduehound: process map entry '{token}' matched no device",
                  file=sys.stderr)
            continue
        aid = _asset_id(asset)
        if not any(n["id"] == aid for n in nodes):
            nodes.append({
                "id": aid,
                "kinds": ["Purdue_ProcessAsset", TOOL_TAG],
                "properties": _clean_props({"name": asset}),
            })
        _add_edge(edges, "Purdue_Controls", node_id(dev), aid,
                  {"proto": "process_map"})

    if it_bridge:
        bridge_edges = _add_bridge_edges(devices, index, edges)
    else:
        bridge_edges = []

    nodes.extend(zone_nodes.values())
    nodes.sort(key=lambda n: n["id"])
    edge_list = [
        {
            "kind": kind,
            "start": {"match_by": "id", "value": start},
            "end": {"match_by": "id", "value": end},
            "properties": props,
        }
        for (kind, start, end), props in sorted(edges.items())
    ]
    edge_list.extend(bridge_edges)
    return {"graph": {"nodes": nodes, "edges": edge_list}}


def _add_edge(edges, kind, start, end, props):
    key = (kind, start, end)
    existing = edges.get(key)
    if existing is None:
        edges[key] = dict(props)
        return
    existing["count"] = existing.get("count", 1) + props.get("count", 1)
    protos = set()
    for record in (existing, props):
        for proto in (record.get("proto") or "").split(","):
            if proto:
                protos.add(proto)
    existing["proto"] = ",".join(sorted(protos))


def _add_bridge_edges(devices, index, edges):
    """Purdue_CanBridge: named IT-side host -> observed OT device.

    An IT-side host is a device that serves no control protocol and is typed
    ews/server/network, seen talking to a device that serves control
    protocols. The start endpoint matches an AD Computer by name, so the
    edge only lands where the operator has AD data ingested.
    """
    it_roles = {"ews", "server", "network"}
    bridge_edges = []
    for dev in devices:
        if dev.get("serves") or dev.get("role") not in it_roles:
            continue
        if not dev.get("name"):
            continue
        for peer_key, entry in dev.get("access", {}).items():
            peer = index.get(peer_key)
            if peer is None or not peer.get("serves"):
                continue
            bridge_edges.append({
                "kind": "Purdue_CanBridge",
                "start": {
                    "match_by": "property",
                    "property_matchers": [{
                        "key": "name", "operator": "equals",
                        "value": dev["name"].upper(),
                    }],
                    "kind": "Computer",
                },
                "end": {"match_by": "id", "value": node_id(peer)},
                "properties": {
                    "proto": ",".join(sorted(entry["protos"])),
                },
            })
    return bridge_edges


def write_graph(graph, path):
    """Write the OpenGraph payload to a JSON file. Returns the path."""
    import json
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(graph, fh, indent=2)
    return path
