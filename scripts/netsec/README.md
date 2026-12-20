# OVS netsec hooks (Phase 0/1: alert-only)

These scripts feed host-level DDoS and abuse detections into the OVS SIEM's
**Network** page. Every detector writes one JSON line per event to
`/var/log/ovs/netsec.jsonl`; the OVS agent tails that file (`log_paths.netsec`)
and ships it to `POST /ingest/log` as `log_type=netsec`. If the SIEM is down or
the uplink is saturated, the agent keeps netsec events in its offline queue and
resends them once heartbeats succeed again.

**Nothing here blocks traffic.** The SIEM is read-only for this feed. In
Phases 0 to 2 every event is `action=alert`, `mode=alert_only`.

| File | Detector | Install to |
| --- | --- | --- |
| `netsec_emit.py` | shared writer (flock, JSONL) | `/opt/ovs/netsec/` |
| `fastnetmon_notify.py` | FastNetMon Community notify script | `/opt/ovs/netsec/` |
| `crowdsec-file-ovs.yaml` | CrowdSec file notification plugin | `/etc/crowdsec/notifications/` |
| `nftables_summary.py` + `ovs-netsec-nft-summary.{service,timer}` | nftables block set (Phase 3+) | `/opt/ovs/netsec/`, `/etc/systemd/system/` |
| `logrotate-ovs-netsec` | rotation for the feed | `/etc/logrotate.d/ovs-netsec` |
| `traffic_sampler.py` + `ovs-stats.nft` + `ovs-netsec-traffic-sampler.service` | traffic baselines (count only) | `/opt/ovs/netsec/`, `/etc/systemd/system/` |

## Event line format

```json
{"timestamp":"2026-12-20T08:00:00Z","detector":"fastnetmon","event_type":"attack_start",
 "dest_ip":"139.99.36.18","metric":"pps","value":48000,"threshold":20000,
 "action":"alert","mode":"alert_only","scenario":"incoming_flood","raw":"..."}
```

| Field | Values |
| --- | --- |
| `detector` | `fastnetmon`, `crowdsec`, `nftables` |
| `event_type` | `attack_start`, `attack_end`, `decision`, `block_summary` |
| `source_ip`, `dest_ip` | IPv4 or IPv6, optional |
| `dest_port`, `protocol` | optional |
| `metric` | `pps`, `bps`, `flows`, `conns`, `requests`, `packets` |
| `value`, `threshold` | non-negative numbers, optional |
| `action` | `alert` (default), `ban`, `unban` |
| `mode` | `alert_only` (default), `enforce` |
| `ttl` | seconds, optional |
| `scenario`, `raw` | free text / original payload, optional |

The node name is never read from the line; the SIEM takes it from the agent's
key. Invalid lines are kept in the Logs page (`log_type=netsec`) for debugging
and never reach the detection engine.

## Per-node setup (run by an operator, not automated)

1. Enroll the node as an OVS agent (Agents → Deploy) with **Network
   monitoring only (game node)** switched on. That install profile
   (`--profile netsec`) skips auditd and does not ship auth/syslog/audit
   lines, so a flood that fills syslog never turns into a flood of requests
   to the SIEM; the agent sends only `/var/log/ovs/netsec.jsonl` and metrics.
   Older installs need `netsec: "/var/log/ovs/netsec.jsonl"` under
   `log_paths:` in the agent config.
2. Copy the scripts:
   ```bash
   sudo install -d -m 755 /opt/ovs/netsec
   sudo install -m 755 netsec_emit.py fastnetmon_notify.py nftables_summary.py /opt/ovs/netsec/
   sudo install -m 644 logrotate-ovs-netsec /etc/logrotate.d/ovs-netsec
   ```
3. **FastNetMon (all four nodes).** In `/etc/fastnetmon.conf`, with AF_PACKET
   on the main NIC and the node's IPs in `networks_list`:
   ```
   enable_ban = on
   notify_script_path = /opt/ovs/netsec/fastnetmon_notify.py
   ```
   Do not configure BGP, ExaBGP or a blackhole: FastNetMon's "ban" is only the
   hook that calls the script. Optionally set `OVS_FNM_PPS_THRESHOLD` in the
   service environment so the threshold appears next to each value.

   On every attack FastNetMon passes the script a report (attack type,
   per-protocol pps/Mbps, and a sample of attack packets with source IPs and
   ports). The script ships it in `raw`, and the SIEM shows it on the attack
   details page (`/network/attacks/<id>`, linked from the Network page).
   `ban_details_records_count` (default 20) sets how many packets are sampled.

   FastNetMon runs its hook as the `fastnetmon` user, while the traffic
   sampler and CrowdSec run as root. Let it write to the feed:
   ```bash
   sudo groupadd -f ovs-netsec
   sudo usermod -aG ovs-netsec fastnetmon
   sudo install -d -m 2770 -g ovs-netsec /var/log/ovs
   sudo touch /var/log/ovs/netsec.jsonl
   sudo chgrp ovs-netsec /var/log/ovs/netsec.jsonl && sudo chmod 660 /var/log/ovs/netsec.jsonl
   sudo systemctl restart fastnetmon
   sudo -u fastnetmon test -w /var/log/ovs/netsec.jsonl && echo writable
   ```
   (`netsec_emit.py` creates the directory and file this way itself when the
   `ovs-netsec` group exists; the commands fix nodes where a root hook created
   them first.)
4. **CrowdSec (NODEONE first; optional on game nodes).** Install with the
   nginx, sshd and mail collections, **no bouncer**. Copy
   `crowdsec-file-ovs.yaml` to `/etc/crowdsec/notifications/`, add
   `- ovs_netsec` under `notifications:` in `/etc/crowdsec/profiles.yaml`, then
   `sudo systemctl restart crowdsec`.
5. Check the feed: `sudo tail -f /var/log/ovs/netsec.jsonl`, then the Network
   page in the SIEM.

6. **Traffic baselines (all four nodes, start on day one of Phase 0).**
   ```bash
   sudo install -m 755 traffic_sampler.py /opt/ovs/netsec/
   sudo install -m 644 ovs-stats.nft /opt/ovs/netsec/
   sudo install -m 644 ovs-netsec-traffic-sampler.service /etc/systemd/system/
   sudo systemctl daemon-reload && sudo systemctl enable --now ovs-netsec-traffic-sampler
   journalctl -u ovs-netsec-traffic-sampler -n 5   # "watching <your game IPs>"
   ```
   It adds a separate `inet ovs_stats` table with two count-only chains
   (policy accept, no drop anywhere): prerouting at raw priority sees inbound
   game traffic before Docker's DNAT, and postrouting at priority 300 sees
   outbound traffic after Docker's SNAT/masquerade, so both directions are
   counted by public game IP and port. It watches every public IPv4 on the host; set
   `OVS_GAME_IPS=...` in `/etc/default/ovs-netsec` to narrow that. Every
   5 minutes it writes one `traffic_sample` line. Stopping the service deletes
   the table. Results: **Network → Baselines** in the SIEM; suggested
   thresholds appear after 7 days (`BASELINE_MIN_COVERAGE_DAYS`).

**Updating the sampler** (for example to get outbound and per-port numbers):
copy the new `traffic_sampler.py` and `ovs-stats.nft` with the same
`install` lines, run `sudo nft -c -f /opt/ovs/netsec/ovs-stats.nft`, then
`sudo systemctl restart ovs-netsec-traffic-sampler`. The table is rebuilt on
start; samples written by an older sampler simply have no outbound columns
and show "—" for out.

The nftables timer is for Phase 3+ only, once the `ovs_ddos_block` set exists.
Until then it exits quietly; there is no need to enable it.

## To verify on the installed versions

- **ovs-stats.nft** was checked with `nft -c` and run against real UDP
  traffic on nftables 1.0.9. The nodes run Ubuntu 22.04 (nftables 1.0.2):
  run `sudo nft -c -f /opt/ovs/netsec/ovs-stats.nft` before enabling the
  service. Each packet to a game IP updates three dynamic sets, and each
  packet from one updates two; during a
  spoofed flood the source set fills at 65,536 entries and simply stops
  adding, which does not affect traffic.

- **FastNetMon target vs source.** FastNetMon's notify script receives the
  *protected* host IP (the victim on this node), not the attacker. The script
  records it as `dest_ip`. Attacker hints are only in the stdin details, kept
  in `raw`. Per-attacker banning needs those details parsed, which is a
  Phase 4 design question.
- **FastNetMon stdin.** On `ban` FastNetMon writes attack details to stdin and
  expects them to be read; the script always drains stdin.
- **CrowdSec template.** The `format` uses sprig `dict`/`toJson`, as in the
  plugin's default. Check one line with
  `cscli notifications test ovs_netsec` after install.
- **nftables JSON.** `nftables_summary.py` reads `expires` and `counter` per
  element (the same shape the traffic sampler was tested against); confirm
  with `nft -j list set inet ovs ovs_ddos_block` when the set is created.

Docs: [FastNetMon notify script](https://fastnetmon.com/notify-script-in-bash),
[CrowdSec file plugin](https://docs.crowdsec.net/docs/local_api/notification_plugins/file).
