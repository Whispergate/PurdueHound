"""Purdue zone assignment from a zones.yaml file.

Only a small YAML subset is supported, deliberately, so the tool has no
YAML library dependency. The accepted shape is a list of zones, each with a
name, an optional numeric level (Purdue level, 0 to 5) and a list of subnets,
given either inline or as block items:

    zones:
      - name: Level 3 Site Operations
        level: 3
        subnets: [10.0.3.0/24, 10.0.4.0/24]
      - name: Level 2 Process
        level: 2
        subnets:
          - 10.0.2.0/24

Comments (#) and quotes are ignored. Subnet to device assignment uses the
longest matching prefix.
"""

import ipaddress


class Zone:
    def __init__(self, name, level, subnets):
        self.name = name
        self.level = level
        self.networks = []
        for subnet in subnets:
            try:
                self.networks.append(ipaddress.ip_network(subnet, strict=False))
            except ValueError:
                # A malformed subnet entry is a missing source, not an error.
                continue

    def matches(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net in self.networks:
            if addr in net:
                return net.prefixlen
        return None


def parse_zones_text(text):
    """Parse the supported zones.yaml subset into Zone objects."""
    raw_zones = []
    current = None
    current_list_key = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if stripped == "zones:":
            continue
        if stripped.startswith("- "):
            item = stripped[2:].strip()
            if current is not None and current_list_key == "subnets":
                current["subnets"].append(_unquote(item))
                continue
            current = {"subnets": []}
            current_list_key = None
            raw_zones.append(current)
            if ":" in item:
                key, _, value = item.partition(":")
                current[key.strip()] = _unquote(value.strip())
            continue
        if ":" not in stripped or current is None:
            continue
        key, _, value = stripped.partition(":")
        key = key.strip()
        value = value.strip()
        if not value:
            current_list_key = key
            continue
        if value.startswith("[") and value.endswith("]"):
            items = [v.strip() for v in value[1:-1].split(",") if v.strip()]
            if key == "subnets":
                current["subnets"].extend(_unquote(v) for v in items)
            else:
                current[key] = _unquote(value)
            current_list_key = None
            continue
        current[key] = _unquote(value)
        current_list_key = None

    zones = []
    for raw in raw_zones:
        name = raw.get("name")
        if not name:
            continue
        level = None
        if raw.get("level") is not None:
            try:
                level = int(raw["level"])
            except ValueError:
                level = None
        zones.append(Zone(name, level, raw.get("subnets", [])))
    return zones


def _unquote(value):
    return value.strip().strip('"').strip("'")


def load_zones(path):
    """Load zones from a YAML file path."""
    with open(path, "r", encoding="utf-8") as fh:
        return parse_zones_text(fh.read())


def assign(zones, ip):
    """Return (zone_name, level) for an IP via longest prefix, or (None, None)."""
    best = None
    best_prefix = -1
    for zone in zones:
        prefix = zone.matches(ip)
        if prefix is not None and prefix > best_prefix:
            best, best_prefix = zone, prefix
    if best is None:
        return None, None
    return best.name, best.level
