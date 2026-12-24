"""nmap XML parser with ICS NSE script extraction.

Reads nmap -oX output and extracts hostnames, MAC addresses, vendors, OS
guesses and the output of ICS NSE scripts (modbus-discover, s7-info,
enip-info, bacnet-info, dnp3-info, plc5, allen-bradley-info and similar).
Script ids are mapped to protocol registry keys so nmap evidence merges into
the same device records as passive captures. nmap ingestion is opt-in by
design: active scanning can crash legacy ICS devices (PLAN.md section 2).
"""

import re

# xml.etree is used deliberately: the input is the operator's own nmap -oX
# output, not untrusted third-party XML, and ElementTree does not resolve
# external entities (it raises on undefined entity references). defusedxml
# would add a second runtime dependency, which the build disallows.
import xml.etree.ElementTree as ET

# NSE script id to protocol registry key.
SCRIPT_PROTOCOLS = {
    "modbus-discover": "modbus",
    "s7-info": "s7comm",
    "enip-info": "enip",
    "bacnet-info": "bacnet",
    "dnp3-info": "dnp3",
    "plc5": "enip",
    "allen-bradley-info": "enip",
    "pcworx-info": "pcworx",
    "s7comm-plus-info": "s7comm_plus",
}

# key=value and key: value pairs inside NSE script output.
_KEY_VALUE_RE = re.compile(r"([A-Za-z][A-Za-z0-9_ -]*)\s*[=:]\s*([^,\n\r]+)")


def parse_script_fields(output):
    """Extract key/value pairs from an NSE script output string."""
    fields = {}
    for match in _KEY_VALUE_RE.finditer(output or ""):
        key = match.group(1).strip().lower().replace(" ", "_")
        value = match.group(2).strip()
        if key and value:
            fields[key] = value
    return fields


def load_nmap_xml(path):
    """Parse an nmap XML file into a list of device dicts."""
    tree = ET.parse(path)
    devices = []
    for host in tree.getroot().iter("host"):
        rec = {
            "ips": [], "mac": None, "vendor": None, "name": None,
            "os": None, "protocols": set(), "scripts": {}, "fields": {},
            "evidence": [],
        }
        for addr in host.findall("address"):
            addrtype = addr.get("addrtype")
            if addrtype in ("ipv4", "ipv6"):
                rec["ips"].append(addr.get("addr"))
            elif addrtype == "mac":
                rec["mac"] = addr.get("addr")
                rec["vendor"] = addr.get("vendor") or None
        rec["name"] = _hostname(host)
        rec["os"] = _os_guess(host)
        for script in host.iter("script"):
            sid = script.get("id")
            output = script.get("output") or ""
            if not sid or not output:
                continue
            rec["scripts"][sid] = output
            rec["fields"].update(parse_script_fields(output))
            rec["evidence"].append(f"nmap script {sid}: {output}")
            proto = SCRIPT_PROTOCOLS.get(sid)
            if proto:
                rec["protocols"].add(proto)
        if rec["ips"] or rec["mac"]:
            devices.append(rec)
    return devices


def _hostname(host):
    container = host.find("hostnames")
    if container is None:
        return None
    names = container.findall("hostname")
    for candidate in names:
        if candidate.get("type") == "user":
            return candidate.get("name")
    return names[0].get("name") if names else None


def _os_guess(host):
    os_elem = host.find("os")
    if os_elem is None:
        return None
    match = os_elem.find("osmatch")
    if match is not None:
        return match.get("name")
    return None
