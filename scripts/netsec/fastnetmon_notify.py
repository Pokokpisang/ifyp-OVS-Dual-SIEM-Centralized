#!/usr/bin/env python3
"""
FastNetMon notify script -> OVS netsec feed.

FastNetMon calls this as:   fastnetmon_notify.py <ip> <direction> <pps> <action>
  ip         the PROTECTED host IP FastNetMon flagged (the victim on this node,
             or the sender if direction is "outgoing"), not the attacker
  direction  incoming | outgoing
  pps        packets per second that tripped the threshold
  action     ban | unban

On "ban" FastNetMon writes attack details to stdin and expects them to be
read (it can crash otherwise), so stdin is always drained.

This script only REPORTS. It never touches nftables, so FastNetMon's "ban"
is just the detection hook here. Blocking is a later phase.

fastnetmon.conf:
    notify_script_path = /opt/ovs/netsec/fastnetmon_notify.py
    enable_ban = on          # needed for the hook to fire; no BGP/blackhole configured
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netsec_emit import emit  # noqa: E402

RAW_MAX = 6000


def build_event(argv, details: str) -> dict:
    ip, direction, pps, action = (argv + ["", "", "", ""])[:4]
    try:
        value = float(pps)
    except ValueError:
        value = None
    event_type = "attack_start" if action == "ban" else "attack_end"
    event = {
        "detector": "fastnetmon",
        "event_type": event_type,
        "metric": "pps",
        "value": value,
        "threshold": _threshold(),
        "scenario": f"{direction or 'unknown'}_flood",
        "raw": details[:RAW_MAX] if details else None,
    }
    # For incoming attacks the flagged IP is ours (the target). For outgoing,
    # our host is the one sending: record it as the source.
    if direction == "outgoing":
        event["source_ip"] = ip or None
    else:
        event["dest_ip"] = ip or None
    return event


def _threshold():
    raw = os.environ.get("OVS_FNM_PPS_THRESHOLD", "")
    try:
        return float(raw)
    except ValueError:
        return None


def main() -> int:
    details = ""
    if not sys.stdin.isatty():
        details = sys.stdin.read()  # always drain: FastNetMon expects it
    if len(sys.argv) < 5 or sys.argv[4] not in ("ban", "unban"):
        return 0  # unknown action: ignore, never fail FastNetMon
    try:
        emit(build_event(sys.argv[1:], details))
    except Exception as exc:  # reporting must never break detection
        print(f"ovs netsec emit failed: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
