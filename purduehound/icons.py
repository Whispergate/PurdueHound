"""Set BloodHound CE display icons for the PurdueHound node kinds.

BloodHound CE accepts only Font Awesome icon names for custom node kinds.
"""
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

COLOR = "#d33115"
# Per-kind colors, matching schema/schema.json so a generic-graph install
# (custom-nodes) and a structured-graph install (extension bundle) render alike.
COLORS = {
    "Purdue_PLC": "#d33115",           # red: process-critical
    "Purdue_HMI": "#e67e22",           # orange: operator surface
    "Purdue_EWS": "#f4b400",           # amber: engineering access
    "Purdue_Historian": "#3f51b5",     # indigo: archive
    "Purdue_Server": "#607d8b",        # blue-gray: app servers
    "Purdue_NetworkDevice": "#2980b9", # blue: network layer
    "Purdue_ProcessAsset": "#2e7d32",  # green: the physical process
    "Purdue_Zone": "#8e44ad",          # purple: segmentation containers
}
# BloodHound CE resolves a custom-node icon by name at render time with Font
# Awesome findIconDefinition({prefix: "fas", iconName}); a name it cannot resolve
# yields no icon. These names are all in the free solid set, so they are known
# to render. The POST/PUT to /api/v2/custom-nodes does not validate the name,
# so a bad one would still report success.
ICONS = {
    "Purdue_PLC": "microchip",
    "Purdue_HMI": "desktop",
    "Purdue_EWS": "laptop-code",
    "Purdue_Historian": "database",
    "Purdue_Server": "server",
    "Purdue_NetworkDevice": "network-wired",
    "Purdue_ProcessAsset": "industry",
    "Purdue_Zone": "layer-group",
}

# Most BloodHound CE instances run on a self-signed certificate.
VERIFY_TLS = False


def icon_config(name: str, color: str | None = None) -> dict:
    """One kind's icon payload; color defaults to the kind's entry in COLORS."""
    return {"icon": {"type": "font-awesome", "name": name,
                     "color": color or COLORS.get(name, COLOR)}}


def sign(method: str, path: str, body: bytes, token_id: str, token_key: str, now=None) -> dict:
    """Headers for BloodHound API token (HMAC) authentication."""
    stamp = (now or datetime.datetime.now().astimezone()).isoformat("T")
    digest = hmac.new(token_key.encode(), f"{method}{path}".encode(), hashlib.sha256).digest()
    digest = hmac.new(digest, stamp[:13].encode(), hashlib.sha256).digest()
    digest = hmac.new(digest, body or b"", hashlib.sha256).digest()
    return {"Authorization": f"bhesignature {token_id}", "RequestDate": stamp,
            "Signature": base64.b64encode(digest).decode()}


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _suppress_tls_warnings() -> None:
    """Silence the InsecureRequestWarning when verify=False, if urllib3 is around."""
    try:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except ImportError:
        pass


class Client:
    def __init__(self, url: str, token_id=None, token_key=None, jwt=None, verify: bool = VERIFY_TLS):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"the URL must start with http:// or https://: {url}")
        if jwt and parts.scheme == "http" and not _is_loopback(parts.hostname):
            print(f"[!] the JWT goes to {parts.hostname} over plain HTTP, where anyone on the "
                  "network path can read it. Use https or an API token.", file=sys.stderr)
        self.url = url.rstrip("/")
        self.token_id, self.token_key, self.jwt = token_id, token_key, jwt
        self.verify = verify
        if not verify:
            _suppress_tls_warnings()

    def _context(self):
        """SSL context for the request; unverified when verify is False."""
        if self.verify:
            return None
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    def request(self, method: str, path: str, payload=None):
        """Return (status, parsed JSON body or None)."""
        body = json.dumps(payload).encode() if payload is not None else b""
        headers = {"Content-Type": "application/json"}
        if self.jwt:
            headers["Authorization"] = f"Bearer {self.jwt}"
        else:
            headers.update(sign(method, path, body, self.token_id, self.token_key))
        req = urllib.request.Request(self.url + path, data=body or None, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30, context=self._context()) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as err:
            status, raw = err.code, err.read()
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None


def apply_icons(client, icons=None, color: str | None = None) -> int:
    """Create or update every kind's icon.

    The POST to /api/v2/custom-nodes takes all custom types in one request and
    is atomic, but it fails with 409 "duplicate kind name" when any kind is
    already registered (BloodHound auto-registers kinds on payload ingest, so
    on every run after the first the POST alone cannot update). On 409 this
    falls back to one PUT per kind, which upserts. Colors default to the
    per-kind COLORS map; pass an explicit color to override all kinds
    uniformly. Return the number of failed kinds.
    """
    types = {kind: icon_config(name, color if color is not None
                               else COLORS.get(kind, COLOR))
             for kind, name in (icons or ICONS).items()}
    status, body = client.request("POST", "/api/v2/custom-nodes", {"custom_types": types})
    if status in (200, 201):
        print(f"[+] {len(types)} Purdue node kinds: per-kind colors" if color is None
              else f"[+] {len(types)} Purdue node kinds: icon {color}")
        return 0
    if status != 409:
        print(f"[!] custom-nodes: HTTP {status} {json.dumps(body)[:300]}", file=sys.stderr)
        return 1
    failed = 0
    for kind, config in types.items():
        # The PUT upsert takes the icon wrapped in a "config" object; the bare
        # icon dict answers 400 "invalid icon type".
        status, body = client.request("PUT", f"/api/v2/custom-nodes/{kind}",
                                      {"config": config})
        if status in (200, 201):
            print(f"[+] {kind}: icon updated")
        elif status == 404:
            # The kind has no nodes yet, so BloodHound has nothing to style;
            # the schema bundle carries the icon for when it appears.
            print(f"[i] {kind}: not registered yet, skipped")
        else:
            failed += 1
            print(f"[!] {kind}: HTTP {status} {json.dumps(body or {})[:200]}", file=sys.stderr)
    if failed:
        print(f"[!] {failed} kinds failed to update", file=sys.stderr)
    return failed
