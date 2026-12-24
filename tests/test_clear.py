import sys
import time
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from purduehound.clear import EDGE_KINDS, clear_database, datapipe_status


EDGE_KIND_NAMES = {"Purdue_CanReach", "Purdue_CanWrite", "Purdue_CanProgram",
                   "Purdue_CanOperate", "Purdue_CanReset", "Purdue_CanRead",
                   "Purdue_Controls", "Purdue_HostedIn", "Purdue_CanBridge"}


def test_edge_kinds_are_exactly_the_nine_purdue_edges():
    assert set(EDGE_KINDS) == EDGE_KIND_NAMES
    assert len(EDGE_KINDS) == 9


class FakeDatapipeClient:
    """Scripted client: records every call, plays back canned responses."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        return self.responses.pop(0)


def _datapipe(status, done):
    return (200, {"data": {"status": status, "last_complete_analysis_at": done}})


def _clearing_client(analysis_at="2026-01-01T00:00:00Z"):
    # First GET: pre-delete status; then POST, then polling GETs that finish.
    return FakeDatapipeClient([
        _datapipe("running", analysis_at),
        (204, None),
        _datapipe("deleting", None),
        _datapipe("idle", "2026-01-01T00:05:00Z"),
    ])


def test_clear_posts_the_nine_edge_kinds_and_waits_for_idle(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)
    client = _clearing_client()
    assert clear_database(client, timeout=600, poll_interval=5) == 0
    assert ("GET", "/api/v2/datapipe/status") in [(m, p) for m, p, _ in client.calls]
    method, path, payload = next(c for c in client.calls if c[0] == "POST")
    assert (method, path) == ("POST", "/api/v2/clear-database")
    assert payload == {"deleteRelationships": list(EDGE_KINDS)}


def test_clear_waits_until_the_analysis_timestamp_changes(monkeypatch):
    # BloodHound reports idle during normal operation too, so success requires
    # the last_complete_analysis_at stamp to move, not just status == idle.
    monkeypatch.setattr(time, "sleep", lambda s: None)
    stamp = "2026-01-01T00:00:00Z"
    client = FakeDatapipeClient([
        _datapipe("idle", stamp),          # pre-delete
        (204, None),
        _datapipe("idle", stamp),          # still the old stamp: keep waiting
        _datapipe("running", stamp),       # delete queued, analysis restarted
        _datapipe("idle", "2026-01-01T09:00:00Z"),
    ])
    assert clear_database(client, timeout=600, poll_interval=1) == 0


def test_clear_times_out_when_analysis_never_finishes(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda s: None)
    ticks = iter([0, 1, 700])  # monotonic(): start, first poll, then past deadline
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    client = FakeDatapipeClient([
        _datapipe("idle", "2026-01-01T00:00:00Z"),
        (204, None),
        _datapipe("running", "2026-01-01T00:00:00Z"),
    ])
    assert clear_database(client, timeout=600, poll_interval=5) == 1


def test_clear_fails_when_the_delete_is_rejected():
    client = FakeDatapipeClient([
        _datapipe("idle", "2026-01-01T00:00:00Z"),
        (403, {"errors": [{"message": "forbidden"}]}),
    ])
    assert clear_database(client) == 1


def test_datapipe_status_tolerates_unexpected_bodies():
    for body in (None, {}, {"data": None}, {"data": "unexpected"}, {"errors": []}):
        client = FakeDatapipeClient([(200, body)])
        assert datapipe_status(client) == (None, None)
