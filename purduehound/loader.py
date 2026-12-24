"""Merging of collection sources into one device inventory.

Devices are keyed by MAC when known, else IP, matching the graph node id
rules in PLAN.md section 3.1. Events from any source (pcap parsers, Zeek
logs) merge into the same devices, with ip_history, protocol sets and
first_seen/last_seen spanning across sources. MAC to IP linkage comes from
events that carry both, from the inventory CSV, or from nmap data; devices
first seen by IP are upgraded to a MAC key when a MAC appears.
"""

import csv

from .protocols import ACTION_REACH

REACH = ACTION_REACH


def normalize_mac(mac):
    return mac.replace(":", "").replace("-", "").upper() if mac else None


def normalize_id(value):
    return value.replace(":", "").replace("-", "").strip().upper() if value else None


def new_device(key):
    return {
        "key": key, "mac": None, "ips": [], "ip_history": [],
        "name": None, "role": None, "zone": None, "purdue_level": None,
        "notes": None, "vendor": None,
        "protocols": set(), "serves": set(),
        "first_seen": None, "last_seen": None,
        "owned": False, "role_evidence": [], "sources": set(),
        "access": {},
    }


class Inventory:
    """Device inventory with alias resolution for MAC/IP identity."""

    def __init__(self):
        self.devices = {}
        # endpoint key ("m:AABB..." or "i:IP") -> device key
        self.aliases = {}
        # device key history: old key -> new key after MAC upgrades
        self.migrated = {}

    def endpoint(self, ip=None, mac=None):
        """Register (or fetch) a device for an endpoint, returns the device."""
        norm_mac = normalize_mac(mac) if mac else None
        key_ip = ip.upper() if ip else None
        key_mac = norm_mac
        mac_dev = self.devices[self.aliases[f"m:{key_mac}"]] \
            if key_mac and f"m:{key_mac}" in self.aliases else None
        ip_dev = self.devices[self.aliases[f"i:{key_ip}"]] \
            if key_ip and f"i:{key_ip}" in self.aliases else None
        dev = mac_dev or ip_dev
        if dev is None:
            dev = new_device(key_mac or key_ip)
            self.devices[dev["key"]] = dev
        elif mac_dev and ip_dev and mac_dev is not ip_dev:
            # A MAC and a previously standalone IP resolve to one device.
            self._absorb(mac_dev, ip_dev)
        if key_mac and key_ip:
            self.aliases[f"i:{key_ip}"] = dev["key"]
            if dev["key"] == key_ip and key_mac != key_ip:
                self._rekey(dev, key_mac)
            self.aliases[f"m:{key_mac}"] = dev["key"]
        elif key_mac:
            self.aliases[f"m:{key_mac}"] = dev["key"]
        elif key_ip:
            self.aliases[f"i:{key_ip}"] = dev["key"]
        if mac and dev["mac"] is None:
            dev["mac"] = mac
        if ip and ip not in dev["ips"]:
            dev["ips"].append(ip)
        if ip and ip not in dev["ip_history"]:
            dev["ip_history"].append(ip)
        return dev

    def _absorb(self, base, other):
        """Fold another device record into base, tracking the key migration."""
        old_key = other["key"]
        _merge_device(base, other)
        self.devices.pop(old_key, None)
        self.migrated[old_key] = base["key"]
        for endpoint_key, target in list(self.aliases.items()):
            if target == old_key:
                self.aliases[endpoint_key] = base["key"]

    def _rekey(self, dev, new_key):
        """Move a device to a new key, tracking the migration."""
        old_key = dev["key"]
        if old_key == new_key:
            return
        self.devices.pop(old_key, None)
        self.devices[new_key] = dev
        dev["key"] = new_key
        self.migrated[old_key] = new_key
        for endpoint, target in list(self.aliases.items()):
            if target == old_key:
                self.aliases[endpoint] = new_key

    def resolve_key(self, key):
        while key in self.migrated:
            key = self.migrated[key]
        return key

    def add_event(self, ev, source=None):
        """Merge one ProtocolEvent into the inventory."""
        src = self.endpoint(ip=ev.src_ip, mac=ev.src_mac)
        dst = self.endpoint(ip=ev.dst_ip, mac=ev.dst_mac)
        if src is None or dst is None or src is dst:
            return
        ts = ev.ts
        for dev in (src, dst):
            dev["sources"].add(source or "event")
            if ts is not None:
                if dev["first_seen"] is None or ts < dev["first_seen"]:
                    dev["first_seen"] = ts
                if dev["last_seen"] is None or ts > dev["last_seen"]:
                    dev["last_seen"] = ts
            if ev.proto != REACH:
                dev["protocols"].add(ev.proto)
        if ev.proto != REACH:
            dst["serves"].add(ev.proto)
        peer_key = self.resolve_key(dst["key"])
        acc = src["access"].setdefault(
            peer_key, {"count": 0, "actions": {}, "protos": set()})
        acc["count"] += 1
        acc["actions"][ev.action] = acc["actions"].get(ev.action, 0) + 1
        acc["protos"].add(ev.proto)

    def add_events(self, events, source=None):
        for ev in events:
            self.add_event(ev, source=source)

    def annotate(self, ip=None, mac=None, name=None, role=None, zone=None,
                 notes=None, vendor=None, level=None, evidence=None,
                 protocols=(), source="manual"):
        """Merge manual or nmap-derived attributes into a device."""
        dev = self.endpoint(ip=ip, mac=mac)
        if dev is None:
            return None
        dev["sources"].add(source)
        if name and not dev["name"]:
            dev["name"] = name
        if role and not dev["role"]:
            dev["role"] = role
            dev["role_evidence"].append("role from source data")
        if zone and not dev["zone"]:
            dev["zone"] = zone
        if level is not None and dev["purdue_level"] is None:
            dev["purdue_level"] = level
        if notes:
            dev["notes"] = f"{dev['notes']}; {notes}" if dev["notes"] else notes
        if vendor and not dev["vendor"]:
            dev["vendor"] = vendor
        for proto in protocols:
            dev["protocols"].add(proto)
        for item in evidence or ():
            if item not in dev["role_evidence"]:
                dev["role_evidence"].append(item)
        return dev

    def mark_owned(self, tokens):
        """Mark devices matching any ip, mac or name token as owned."""
        normalized = {normalize_id(t) for t in tokens if t}
        if not normalized:
            return
        for dev in self.devices.values():
            keys = {dev["key"], normalize_id(dev.get("mac"))}
            keys.update(normalize_id(ip) for ip in dev["ips"])
            keys.add(normalize_id(dev.get("name") or ""))
            if keys & normalized:
                dev["owned"] = True

    def assign_zones(self, zone_list):
        """Assign zone and Purdue level from a zones.Zone list."""
        if not zone_list:
            return
        from .zones import assign  # local import avoids a cycle
        for dev in self.devices.values():
            for ip in dev["ips"]:
                zone_name, level = assign(zone_list, ip)
                if zone_name:
                    if not dev["zone"]:
                        dev["zone"] = zone_name
                    if dev["purdue_level"] is None and level is not None:
                        dev["purdue_level"] = level
                    break

    def finalize(self):
        """Resolve aliases and return devices sorted by key."""
        resolved = {}
        for key, dev in self.devices.items():
            final_key = self.resolve_key(key)
            merged = resolved.get(final_key)
            if merged is None:
                resolved[final_key] = dev
                dev["key"] = final_key
            else:
                _merge_device(merged, dev)
        devices = sorted(resolved.values(), key=lambda d: d["key"])
        for dev in devices:
            merged_access = {}
            for peer_key, entry in dev["access"].items():
                peer = self.resolve_key(peer_key)
                if peer == dev["key"]:
                    continue  # self edges carry no information
                target = merged_access.setdefault(
                    peer, {"count": 0, "actions": {}, "protos": set()})
                target["count"] += entry["count"]
                for action, count in entry["actions"].items():
                    target["actions"][action] = \
                        target["actions"].get(action, 0) + count
                target["protos"].update(entry["protos"])
            dev["access"] = merged_access
            dev["role_evidence"] = list(dict.fromkeys(dev["role_evidence"]))
        return devices


def _merge_device(base, extra):
    """Fold a duplicate device record into another."""
    if extra["mac"] and not base["mac"]:
        base["mac"] = extra["mac"]
    for ip in extra["ips"]:
        if ip not in base["ips"]:
            base["ips"].append(ip)
    for ip in extra["ip_history"]:
        if ip not in base["ip_history"]:
            base["ip_history"].append(ip)
    if extra["name"] and not base["name"]:
        base["name"] = extra["name"]
    if extra["role"] and not base["role"]:
        base["role"] = extra["role"]
    if extra["zone"] and not base["zone"]:
        base["zone"] = extra["zone"]
    if extra["purdue_level"] is not None and base["purdue_level"] is None:
        base["purdue_level"] = extra["purdue_level"]
    if extra["notes"]:
        base["notes"] = f"{base['notes']}; {extra['notes']}" if base["notes"] \
            else extra["notes"]
    if extra["vendor"] and not base["vendor"]:
        base["vendor"] = extra["vendor"]
    for peer_key, entry in extra["access"].items():
        target = base["access"].setdefault(
            peer_key, {"count": 0, "actions": {}, "protos": set()})
        target["count"] += entry["count"]
        for action, count in entry["actions"].items():
            target["actions"][action] = target["actions"].get(action, 0) + count
        target["protos"].update(entry["protos"])
    base["protocols"].update(extra["protocols"])
    base["serves"].update(extra["serves"])
    base["sources"].update(extra["sources"])
    base["role_evidence"].extend(extra["role_evidence"])
    base["owned"] = base["owned"] or extra["owned"]
    for field in ("first_seen", "last_seen"):
        values = [base[field], extra[field]]
        values = [v for v in values if v is not None]
        if values:
            base[field] = min(values) if field == "first_seen" else max(values)


def load_inventory_csv(path, inventory):
    """Load an inventory CSV with columns ip,mac,name,role,zone,notes.

    Rows with more fields than the header (unquoted commas in a notes column)
    collapse the spillover into notes instead of erroring out.
    """
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            clean = {}
            for k, v in row.items():
                if isinstance(v, list):
                    v = ",".join(str(item) for item in v)
                clean[(k or "notes").strip().lower()] = (v or "").strip()
            inventory.annotate(
                ip=clean.get("ip") or None,
                mac=clean.get("mac") or None,
                name=clean.get("name") or None,
                role=clean.get("role") or None,
                zone=clean.get("zone") or None,
                notes=clean.get("notes") or None,
            )


def load_process_map(path):
    """Load a process map CSV (device,asset) -> {device: asset}."""
    mapping = {}
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            row = {(k or "").strip().lower(): (v or "").strip()
                   for k, v in row.items()}
            device = row.get("device")
            asset = row.get("asset")
            if device and asset:
                mapping[device] = asset
    return mapping
