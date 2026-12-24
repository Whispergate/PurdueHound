import base64
import datetime
import hashlib
import hmac
import json
import ssl
import sys
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from purduehound.icons import COLOR, ICONS, Client, apply_icons, icon_config, sign
import pytest


NODE_KINDS = {"Purdue_PLC", "Purdue_HMI", "Purdue_EWS", "Purdue_Historian",
              "Purdue_Server", "Purdue_NetworkDevice", "Purdue_ProcessAsset", "Purdue_Zone"}


def test_icon_set_covers_every_node_kind():
    assert set(ICONS) == NODE_KINDS
    # All names are Font Awesome free solid, without the fa- prefix.
    for name in ICONS.values():
        assert name and not name.startswith("fa-")


def test_icon_config_shape():
    config = icon_config("microchip")
    assert config == {"icon": {"type": "font-awesome", "name": "microchip", "color": COLOR}}


def test_apply_icons_posts_all_kinds_in_one_request():
    client = unittest.mock.Mock()
    client.request.return_value = (201, {"data": []})
    assert apply_icons(client) == 0
    client.request.assert_called_once()
    method, path, payload = client.request.call_args.args
    assert (method, path) == ("POST", "/api/v2/custom-nodes")
    assert set(payload["custom_types"]) == NODE_KINDS
    from purduehound.icons import COLORS
    for kind in NODE_KINDS:
        config = payload["custom_types"][kind]
        assert config["icon"]["color"] == COLORS[kind]
        assert config["icon"]["name"] == ICONS[kind]


def test_apply_icons_respects_the_color_flag():
    client = unittest.mock.Mock()
    client.request.return_value = (200, {})
    apply_icons(client, color="#00ff00")
    payload = client.request.call_args.args[2]
    for config in payload["custom_types"].values():
        assert config["icon"]["color"] == "#00ff00"


def test_apply_icons_counts_a_failure():
    client = unittest.mock.Mock()
    client.request.return_value = (403, {"errors": [{"message": "forbidden"}]})
    assert apply_icons(client) == 1


def test_apply_icons_falls_back_to_per_kind_puts_on_duplicate():
    # BloodHound auto-registers kinds on payload ingest, so after the first
    # upload the atomic POST answers 409 "duplicate kind name". The fallback
    # must upsert each kind with its own PUT and count nothing as failed when
    # all of them land.
    client = unittest.mock.Mock()
    client.request.side_effect = [
        (409, {"errors": [{"message": "Conflict: duplicate kind name"}]}),
    ] + [(200, {"data": {"kindName": k}}) for k in ICONS]
    assert apply_icons(client) == 0
    methods = [c.args[0] for c in client.request.call_args_list]
    assert methods[0] == "POST"
    assert methods[1:] == ["PUT"] * len(ICONS)
    put_paths = [c.args[1] for c in client.request.call_args_list[1:]]
    assert put_paths == [f"/api/v2/custom-nodes/{k}" for k in ICONS]
    plc_put = client.request.call_args_list[1].args[2]
    assert plc_put["config"]["icon"]["name"] == "microchip"


def test_apply_icons_409_put_404_is_skipped_not_failed():
    # A kind with no nodes yet is not registered; skipping it is correct.
    client = unittest.mock.Mock()
    client.request.side_effect = [
        (409, {"errors": [{"message": "Conflict: duplicate kind name"}]}),
    ] + [(404, None)] + [(200, {}) for _ in range(len(ICONS) - 1)]
    assert apply_icons(client) == 0


def test_apply_icons_409_put_failure_is_counted():
    client = unittest.mock.Mock()
    client.request.side_effect = [
        (409, {"errors": [{"message": "Conflict: duplicate kind name"}]}),
    ] + [(500, {"errors": [{"message": "boom"}]})] * len(ICONS)
    assert apply_icons(client) == len(ICONS)


def test_sign_matches_bloodhound_hmac_scheme():
    now = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
    headers = sign("POST", "/api/v2/custom-nodes", b"{}", "tid", "key", now)
    d = hmac.new(b"key", b"POST/api/v2/custom-nodes", hashlib.sha256).digest()
    d = hmac.new(d, b"2026-01-02T03", hashlib.sha256).digest()
    d = hmac.new(d, b"{}", hashlib.sha256).digest()
    assert headers == {"Authorization": "bhesignature tid", "RequestDate": now.isoformat("T"),
                       "Signature": base64.b64encode(d).decode()}


def test_only_http_and_https_urls_are_accepted():
    for url in ("file:///etc/hosts", "ftp://bloodhound.contoso.com", "bloodhound.contoso.com:8080"):
        with pytest.raises(ValueError):
            Client(url, jwt="token")
    for url in ("http://bloodhound.contoso.com:8080", "https://bloodhound.contoso.com/"):
        assert Client(url, token_id="tid", token_key="key").url == url.rstrip("/")


def test_request_uses_bearer_for_jwt_and_signature_for_tokens():
    calls = []

    def fake_urlopen(req, timeout=None, context=None):
        calls.append((req, context))

        class Resp:
            status = 200
            def read(self):
                return b"{}"
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        return Resp()

    with unittest.mock.patch("urllib.request.urlopen", fake_urlopen):
        jwt_client = Client("https://bh.example.com", jwt="tok")
        assert jwt_client.request("GET", "/api/v2/datapipe/status") == (200, {})
        token_client = Client("https://bh.example.com", token_id="tid", token_key="key")
        assert token_client.request("GET", "/api/v2/datapipe/status") == (200, {})

    (jwt_req, _), (token_req, _) = calls
    # urllib capitalizes header names when it stores them, so compare lowercase.
    jwt_headers = {k.lower(): v for k, v in jwt_req.headers.items()}
    token_headers = {k.lower(): v for k, v in token_req.headers.items()}
    assert jwt_headers["authorization"] == "Bearer tok"
    assert token_headers["authorization"] == "bhesignature tid"
    assert "signature" in token_headers and "requestdate" in token_headers


def test_verify_false_uses_an_unverified_ssl_context():
    contexts = []

    def fake_urlopen(req, timeout=None, context=None):
        contexts.append(context)

        class Resp:
            status = 204
            def read(self):
                return b""
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        return Resp()

    req = ("POST", "/api/v2/custom-nodes", {"custom_types": {}})
    with unittest.mock.patch("urllib.request.urlopen", fake_urlopen):
        Client("https://bh.example.com", jwt="tok").request(*req)
        Client("https://bh.example.com", jwt="tok", verify=True).request(*req)

    insecure, verified = contexts
    assert insecure.verify_mode == ssl.CERT_NONE
    assert insecure.check_hostname is False
    assert verified is None


def test_request_returns_none_body_on_garbage_and_keeps_status():
    def fake_urlopen(req, timeout=None, context=None):
        class Resp:
            status = 200
            def read(self):
                return b"<html>not json</html>"
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
        return Resp()

    client = Client("https://bh.example.com", jwt="tok")
    with unittest.mock.patch("urllib.request.urlopen", fake_urlopen):
        assert client.request("GET", "/x") == (200, None)


def test_http_error_is_reported_not_raised():
    import urllib.error

    def fake_urlopen(req, timeout=None, context=None):
        raise urllib.error.HTTPError(req.full_url, 401, "unauthorized", {}, None)

    client = Client("https://bh.example.com", jwt="tok")
    with unittest.mock.patch("urllib.request.urlopen", fake_urlopen):
        status, _ = client.request("GET", "/x")
    assert status == 401


def test_icons_payload_json_round_trips():
    # The request body must serialize cleanly: BloodHound rejects malformed JSON
    # before it looks at any kind.
    payload = {"custom_types": {kind: icon_config(name) for kind, name in ICONS.items()}}
    assert json.loads(json.dumps(payload))["custom_types"]["Purdue_PLC"]["icon"]["name"] == "microchip"
