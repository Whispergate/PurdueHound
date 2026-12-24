"""Device role typing heuristics.

Roles are inferred from protocol priors (what a device serves), vendor OUI
lookup from the MAC, and traffic patterns such as who polls whom. Devices
with a CSV-provided role keep it; every inference appends a string to
role_evidence so the typing is auditable in the graph.
"""

from .protocols import (ACTION_PROGRAM, ACTION_WRITE,
                        ACTION_OPERATE, ACTION_READ)

# Small embedded table of common ICS vendor OUIs (IEEE registry). Keys are
# the first three MAC octets, uppercased, without separators. Extend as
# needed; unknown OUIs simply yield no vendor evidence.
OUI_VENDORS = {
    "00000C": "Cisco Systems",
    "0000BC": "Rockwell Automation",
    "001D9C": "Rockwell Automation",
    "F45433": "Rockwell Automation",
    "000E8C": "Siemens",
    "001B1B": "Siemens",
    "286336": "Siemens",
    "000054": "Schneider Electric",
    "0080F4": "Schneider Electric",
    "000105": "Beckhoff",
    "000D5A": "Beckhoff",
    "0030DE": "Wago",
    "001087": "Mitsubishi Electric",
    "00110E": "Mitsubishi Electric",
    "00000A": "Omron",
    "008011": "Omron",
    "000A46": "Phoenix Contact",
    "00905A": "Red Lion",
    "0020B5": "Yaskawa",
    "000A79": "Bosch Rexroth",
}

# Vendor hints that independently suggest a role.
VENDOR_ROLE_HINTS = {"Cisco Systems": "network"}

# Protocols whose server side is a controller in practice.
CONTROLLER_PROTOCOLS = {
    "modbus", "s7comm", "s7comm_plus", "enip", "dnp3", "bacnet", "melsec",
    "fins", "iec104", "codesys", "pcworx", "mms",
}

# Protocols whose server side is a supervisory server, historian or broker.
SERVER_PROTOCOLS = {"opcua", "fox", "mqtt"}

# Distinct clients reading from a device before it is typed as a historian.
HISTORIAN_POLLER_THRESHOLD = 3


def vendor_for_mac(mac):
    """Look up the vendor for a MAC address, or None."""
    if not mac:
        return None
    oui = mac.replace(":", "").replace("-", "").upper()[:6]
    return OUI_VENDORS.get(oui)


def assign_roles(inventory):
    """Type every device in an Inventory (in place)."""
    devices = inventory.devices
    readers_of = _count_readers(devices)
    for dev in devices.values():
        _type_device(dev, readers_of)


def _count_readers(devices):
    """Map device key -> number of distinct clients that read from it."""
    readers = {}
    for dev in devices.values():
        for peer_key, entry in dev["access"].items():
            if entry["actions"].get(ACTION_READ):
                readers[peer_key] = readers.get(peer_key, 0) + 1
    return readers


def _type_device(dev, readers_of):
    vendor = dev.get("vendor") or vendor_for_mac(dev.get("mac"))
    if vendor and not dev.get("vendor"):
        dev["vendor"] = vendor
        dev["role_evidence"].append(f"MAC OUI indicates {vendor}")

    serves = dev["serves"]
    controllers = sorted(serves & CONTROLLER_PROTOCOLS)
    servers = sorted(serves & SERVER_PROTOCOLS)

    if dev["role"]:
        dev["role_evidence"].append("role kept from source data")
        return

    if controllers:
        dev["role"] = "plc"
        dev["role_evidence"].append(
            f"serves {' and '.join(controllers)} on a control protocol port")
        return
    if servers:
        dev["role"] = "server"
        dev["role_evidence"].append(
            f"serves {' and '.join(servers)} on a supervisory service port")
        return

    # Traffic patterns on the client side.
    actions = set()
    for entry in dev["access"].values():
        actions.update(entry["actions"])
    if ACTION_PROGRAM in actions:
        dev["role"] = "ews"
        dev["role_evidence"].append("issued program/download operations to control devices")
        return

    # Vendor hints outrank generic client patterns: a network vendor device
    # that merely reads a web page is a network device, not an HMI.
    for vendor_name, role in VENDOR_ROLE_HINTS.items():
        if dev.get("vendor") == vendor_name:
            dev["role"] = role
            dev["role_evidence"].append(f"vendor {vendor_name} suggests {role}")
            return

    if {ACTION_WRITE, ACTION_OPERATE, ACTION_READ} & actions:
        dev["role"] = "hmi"
        dev["role_evidence"].append("issues read/write/operate commands to control devices")
        return

    if readers_of.get(dev["key"], 0) >= HISTORIAN_POLLER_THRESHOLD:
        dev["role"] = "historian"
        dev["role_evidence"].append(
            f"polled by {readers_of[dev['key']]} distinct clients")
        return
