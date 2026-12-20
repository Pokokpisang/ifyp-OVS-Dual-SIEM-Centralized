#!/usr/bin/env python3
"""
netsec_emit — append one OVS network-security event to the local JSONL feed.

The OVS agent tails this file (log_paths.netsec, default
/var/log/ovs/netsec.jsonl) and ships each line to the SIEM. Writing to a
local file keeps the node independent of the SIEM: if the SIEM is down or the
uplink is saturated, the agent queues events and sends them later.

Stdlib only (Ubuntu 22.04 python3). Used as a module by the other hook
scripts, or from a shell:

    netsec_emit.py '{"detector":"fastnetmon","event_type":"attack_start",...}'
"""
import fcntl
import json
import os
import sys
from datetime import datetime, timezone

NETSEC_LOG = os.environ.get("OVS_NETSEC_LOG", "/var/log/ovs/netsec.jsonl")
# Default for Phases 0-2. Set OVS_NETSEC_MODE=enforce only once the node
# really blocks (nftables set + DOCKER-USER rules), so the dashboard never
# claims a block that did not happen.
DEFAULT_MODE = os.environ.get("OVS_NETSEC_MODE", "alert_only")


def emit(event: dict, path: str = NETSEC_LOG) -> None:
    event = {k: v for k, v in event.items() if v is not None}
    event.setdefault("timestamp", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    event.setdefault("action", "alert")
    event.setdefault("mode", DEFAULT_MODE)
    line = json.dumps(event, separators=(",", ":"), default=str) + "\n"

    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        # Several hooks may fire at once; lock so lines never interleave.
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, line.encode())
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: netsec_emit.py '<json object>'", file=sys.stderr)
        sys.exit(2)
    emit(json.loads(sys.argv[1]))
