# Single-VPS SIEM (API + Postgres + HTTPS)

A lean way to run the OVS SIEM on one small VPS (tested target: 1 vCPU,
2 GB RAM, 20 GB disk). It runs only what the dashboard, agents and the
network monitoring feed need:

| Service | Exposed | Memory cap |
| --- | --- | --- |
| `caddy` (automatic HTTPS) | 80, 443 | 128 MB |
| `api` (FastAPI) | 127.0.0.1:8000 only | 512 MB |
| `db` (Postgres 13) | not published | 512 MB |

Not included: OpenSearch, Data Prepper, OpenSearch Dashboards (several GB of
RAM; the dashboard does not need them). **Do not run `make up` on the VPS**:
it starts the full stack, publishes Postgres with a default password on the
public IP (Docker bypasses ufw), and starts a local agent.

## 1. DNS

Create an A record, e.g. `siem.yourdomain.com` → the VPS IP. If the zone is on
Cloudflare, set it to **DNS only** (grey cloud) so Caddy can get a Let's
Encrypt certificate and agents connect directly.

## 2. Install Docker and get the code

```bash
curl -fsSL https://get.docker.com | sudo sh
git clone https://github.com/Pokokpisang/ifyp-OVS-Dual-SIEM-Centralized.git ovs
cd ovs && git checkout Development   # after PR 49 is merged
# Private repo: clone with a GitHub personal access token or a read-only deploy key.
```

## 3. Configure

```bash
cp .env.example api/.env
cp deploy/single-vps/env.example deploy/single-vps/.env
```

In `deploy/single-vps/.env` set `SIEM_DOMAIN` and a random `POSTGRES_PASSWORD`
(`openssl rand -hex 24`).

In `api/.env` set:

- `SESSION_SECRET_KEY` — `openssl rand -hex 32`
- `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD_HASH`, generated without
  installing Python on the host:
  ```bash
  docker run --rm -it python:3.11-slim sh -c "pip install -q --root-user-action=ignore --disable-pip-version-check bcrypt && \
    python -c \"import bcrypt,base64,getpass; print(base64.b64encode(bcrypt.hashpw(getpass.getpass().encode(), bcrypt.gensalt())).decode())\""
  ```
  `-it` is required: the password prompt needs a terminal. Paste the printed
  value as `DASHBOARD_PASSWORD_HASH=...`.
- Retention, so a 20 GB disk cannot fill:
  `LOG_RETENTION_DAYS=14`, `METRICS_RETENTION_DAYS=7`,
  `NETWORK_EVENT_RETENTION_DAYS=90`, `TRAFFIC_SAMPLE_RETENTION_DAYS=45`

`DATABASE_URL`, `SIEM_SERVER_ADDRESS`, `DATA_PREPPER_URL` and
`ALLOWED_ORIGINS` are set by `docker-compose.yml`; values in `api/.env` are
overridden.

## 4. Build the agent binary the installer serves

```bash
docker run --rm -v "$PWD/agent:/src" -v "$PWD/api/downloads:/out" -w /src golang:1.22 \
  go build -o /out/ovs-agent-linux-amd64 ./cmd/agent
```

## 5. Start

```bash
cd deploy/single-vps
sudo docker compose up -d --build
sudo docker compose logs -f api     # wait for "Application startup complete"
```

Open `https://SIEM_DOMAIN/login`. Only ports 80 and 443 need to be open; do
not open 8000 or 5432.

## 6. Enroll the game nodes

Agents → Deploy in the dashboard, then run the shown `curl ... | sudo bash`
command on SG2, SG3 and SG4. Then follow `scripts/netsec/README.md` on each
node (FastNetMon hook, traffic sampler).

## Operating notes

- Stop everything and give the box back: `sudo docker compose down`
  (data stays in the `pgdata` volume; `down -v` deletes it).
- Upgrade: `git pull`, rebuild the agent binary (step 4), then
  `sudo docker compose up -d --build`.
- Watch disk: `df -h /` and `sudo docker system df`.
