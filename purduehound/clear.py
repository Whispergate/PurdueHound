"""Delete the PurdueHound edges from BloodHound CE before a new upload.

BloodHound deletes edges by kind with POST /api/v2/clear-database, so no node
is removed, and it runs a full analysis afterwards. The next upload must wait
for that analysis to finish, which the datapipe status reports.
"""
import json
import sys
import time

EDGE_KINDS = (
    "Purdue_CanReach",
    "Purdue_CanWrite",
    "Purdue_CanProgram",
    "Purdue_CanOperate",
    "Purdue_CanReset",
    "Purdue_CanRead",
    "Purdue_Controls",
    "Purdue_HostedIn",
    "Purdue_CanBridge",
)


def datapipe_status(client):
    """(status, time of the last complete analysis) of the BloodHound datapipe."""
    _, body = client.request("GET", "/api/v2/datapipe/status")
    data = body.get("data") if isinstance(body, dict) else None
    data = data if isinstance(data, dict) else {}
    return data.get("status"), data.get("last_complete_analysis_at")


def clear_database(client, timeout: int = 600, poll_interval: int = 5) -> int:
    """Delete every PurdueHound edge kind, then wait for the analysis to finish.

    An upload that is still in the queue when the delete starts is cancelled,
    so wait for the analysis before the next upload. Return 0 on success, 1 on
    failure or timeout.
    """
    _, before = datapipe_status(client)
    status, body = client.request("POST", "/api/v2/clear-database",
                                  {"deleteRelationships": list(EDGE_KINDS)})
    if status != 204:
        print(f"[!] HTTP {status} {json.dumps(body)[:300]}", file=sys.stderr)
        return 1
    print(f"[+] asked BloodHound to delete {len(EDGE_KINDS)} PurdueHound edge kinds: "
          f"{', '.join(EDGE_KINDS)}")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(poll_interval)
        state, done = datapipe_status(client)
        if state == "idle" and done and done != before:
            print(f"[+] edges deleted and analysis finished at {done}. Upload the new export now.")
            return 0
    print(f"[!] BloodHound did not finish the analysis in {timeout} seconds. "
          "Wait until it does before you upload.", file=sys.stderr)
    return 1
